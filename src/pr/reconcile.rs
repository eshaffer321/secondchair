//! Remote PR review reconciliation orchestration (`01 §4` rows 9–22).
//!
//! Fetches live pull request metadata, evicts stale/invalidated pending
//! receipts, fetches strictly the endpoints declared by
//! [`crate::pr::PrAdapter::evidence_requirements`], recovers `Submitting` /
//! `Unconfirmed` receipts via trusted comment markers or early vendor signals,
//! delegates settlement to [`crate::pr::transitions::reconcile_pending`], and
//! invokes the shared [`crate::pr::dispatch`] cascade helper when appropriate.

use std::collections::BTreeMap;

use tracing::warn;

use crate::clock::Clock;
use crate::error::{EngineError, GitHubError, StateError};
use crate::github::{GhIssueComment, select_eligible_markers};
use crate::pr::dispatch::{DispatchMode, LedgerCarryover, dispatch_loaded};
use crate::pr::github_var::GithubActionsVarStore;
use crate::pr::state::{PendingReceipt, PrState};
use crate::pr::transitions::{
    EvictionReason, ReconcileEvent, ReconcileTransition, reconcile_pending,
};
use crate::pr::{
    ConfiguredPrProvider, MarkerTrustCache, PagedResult, PrEngineConfig, PrEvidence, PrRuntime,
    ProbeVerdict, ReconcileBatchReport, ReconcileItemError, ReconcileOutcome, ReconcileSettlement,
    RemotePollState, evaluate_live_pr_skip_rules, validate_store_repo,
};
use crate::quota::QuotaLimits;
use crate::types::{AttemptStatus, CommitSha, PrNumber, ProviderName, RepoSlug, TriggerMode};

/// Options controlling [`reconcile_pr`], [`reconcile_sha`], and
/// [`reconcile_all_pending`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileOptions {
    /// When `true`, perform zero state writes, zero comment posts, and zero
    /// vendor triggers.
    pub dry_run: bool,
}

/// Reconciles the pending receipt for a single pull request, if one exists.
pub async fn reconcile_pr(
    repo: &RepoSlug,
    pr_number: PrNumber,
    config: &PrEngineConfig,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    options: ReconcileOptions,
) -> Result<ReconcileOutcome, EngineError> {
    reconcile_pr_with_state(repo, pr_number, config, store, rt, clock, options)
        .await
        .map(|(outcome, _)| outcome)
}

/// Internal variant of [`reconcile_pr`] returning the post-run [`PrState`]
/// alongside the outcome with zero extra API calls, clones, or locks.
pub(crate) async fn reconcile_pr_with_state(
    repo: &RepoSlug,
    pr_number: PrNumber,
    config: &PrEngineConfig,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    options: ReconcileOptions,
) -> Result<(ReconcileOutcome, PrState), EngineError> {
    config.validate()?;
    validate_store_repo(repo, store)?;
    let mut state = store.load().await?;
    if !state.pending_dispatches.contains_key(&pr_number) {
        return Ok((
            ReconcileOutcome {
                settlement: ReconcileSettlement::NoPending,
                cascade: None,
            },
            state,
        ));
    }

    let configured_limits = config.quota_limits_map();
    let mut trust_cache = MarkerTrustCache::default();
    let outcome = reconcile_one_pending(
        repo,
        pr_number,
        &mut state,
        config,
        &configured_limits,
        store,
        rt,
        clock,
        &mut trust_cache,
        options.dry_run,
    )
    .await?;
    Ok((outcome, state))
}

/// Reconciles all pending receipts matching `sha` in deterministic [`PrNumber`]
/// order.
///
/// Non-fatal per-PR errors are collected into [`ReconcileBatchReport::errors`]
/// while remaining PRs continue. Auth errors and `RepositoryMismatch` propagate
/// immediately.
pub async fn reconcile_sha(
    repo: &RepoSlug,
    sha: &CommitSha,
    config: &PrEngineConfig,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    options: ReconcileOptions,
) -> Result<ReconcileBatchReport, EngineError> {
    reconcile_sha_with_state(repo, sha, config, store, rt, clock, options)
        .await
        .map(|(report, _)| report)
}

/// Internal variant of [`reconcile_sha`] returning the post-run [`PrState`]
/// alongside the batch report with zero extra API calls, clones, or locks.
pub(crate) async fn reconcile_sha_with_state(
    repo: &RepoSlug,
    sha: &CommitSha,
    config: &PrEngineConfig,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    options: ReconcileOptions,
) -> Result<(ReconcileBatchReport, PrState), EngineError> {
    config.validate()?;
    validate_store_repo(repo, store)?;
    let mut state = store.load().await?;
    let targets: Vec<PrNumber> = state
        .pending_dispatches
        .iter()
        .filter_map(|(&pr, receipt)| (&receipt.sha == sha).then_some(pr))
        .collect();
    let report =
        reconcile_batch(repo, targets, &mut state, config, store, rt, clock, options).await?;
    Ok((report, state))
}

/// Reconciles every pending receipt in deterministic [`PrNumber`] order.
///
/// Non-fatal per-PR errors are collected into [`ReconcileBatchReport::errors`]
/// while remaining PRs continue. Auth errors and `RepositoryMismatch` propagate
/// immediately.
pub async fn reconcile_all_pending(
    repo: &RepoSlug,
    config: &PrEngineConfig,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    options: ReconcileOptions,
) -> Result<ReconcileBatchReport, EngineError> {
    reconcile_all_pending_with_state(repo, config, store, rt, clock, options)
        .await
        .map(|(report, _)| report)
}

/// Internal variant of [`reconcile_all_pending`] returning the post-run
/// [`PrState`] alongside the batch report with zero extra API calls, clones, or
/// locks.
pub(crate) async fn reconcile_all_pending_with_state(
    repo: &RepoSlug,
    config: &PrEngineConfig,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    options: ReconcileOptions,
) -> Result<(ReconcileBatchReport, PrState), EngineError> {
    config.validate()?;
    validate_store_repo(repo, store)?;
    let mut state = store.load().await?;
    let targets: Vec<PrNumber> = state.pending_dispatches.keys().copied().collect();
    let report =
        reconcile_batch(repo, targets, &mut state, config, store, rt, clock, options).await?;
    Ok((report, state))
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_batch(
    repo: &RepoSlug,
    targets: Vec<PrNumber>,
    state: &mut PrState,
    config: &PrEngineConfig,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    options: ReconcileOptions,
) -> Result<ReconcileBatchReport, EngineError> {
    let mut report = ReconcileBatchReport {
        results: Vec::new(),
        errors: Vec::new(),
    };
    if targets.is_empty() {
        return Ok(report);
    }

    let configured_limits = config.quota_limits_map();
    let mut trust_cache = MarkerTrustCache::default();

    for pr_number in targets {
        let provider = state
            .pending_dispatches
            .get(&pr_number)
            .map(|receipt| receipt.provider.clone());
        match reconcile_one_pending(
            repo,
            pr_number,
            state,
            config,
            &configured_limits,
            store,
            rt,
            clock,
            &mut trust_cache,
            options.dry_run,
        )
        .await
        {
            Ok(outcome) => report.results.push(outcome),
            Err(err) if is_fatal_batch_error(&err) => return Err(err),
            Err(err) => {
                warn!(
                    pr_number = pr_number.get(),
                    error = %err,
                    "per-PR error during batched reconcile; continuing remaining PRs"
                );
                report.errors.push(ReconcileItemError {
                    pr_number,
                    provider,
                    message: err.to_string(),
                });
            }
        }
    }

    Ok(report)
}

/// Auth errors, `RepositoryMismatch`, and remote-persistence failures
/// (`Conflict` / `StateError::GitHub`) abort the batch immediately: because
/// GitHub Actions variables are overwritten wholesale with no CAS header,
/// continuing after an ambiguous `PATCH` (e.g., server applied write before
/// response timeout) would resurrect the previous PR's stale receipt.
fn is_fatal_batch_error(err: &EngineError) -> bool {
    err.is_auth()
        || matches!(
            err,
            EngineError::State(
                StateError::RepositoryMismatch { .. }
                    | StateError::Conflict
                    | StateError::GitHub(_)
            )
        )
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_one_pending(
    repo: &RepoSlug,
    pr_number: PrNumber,
    state: &mut PrState,
    config: &PrEngineConfig,
    configured_limits: &BTreeMap<ProviderName, QuotaLimits>,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    trust_cache: &mut MarkerTrustCache,
    dry_run: bool,
) -> Result<ReconcileOutcome, EngineError> {
    // 1. Capture receipt target up front.
    let Some(receipt) = state.pending_dispatches.get(&pr_number).cloned() else {
        return Ok(ReconcileOutcome {
            settlement: ReconcileSettlement::NoPending,
            cascade: None,
        });
    };
    let target = receipt.target();

    // 2. Fetch live PR metadata and verify repository_id when revision > 0.
    let pr = rt.github_read.get_pull_request(repo, pr_number).await?;
    state.verify_repository_id(pr.repo_id)?;

    // 3. Check eviction conditions before fetching any adapter evidence.
    let eviction = if pr.merged {
        Some(EvictionReason::PrMerged)
    } else if !pr.is_open() {
        Some(EvictionReason::PrClosed)
    } else if pr.head_sha != receipt.sha {
        Some(EvictionReason::HeadShaChanged)
    } else if evaluate_live_pr_skip_rules(&pr, &config.triggers).is_some() {
        Some(EvictionReason::SkipRuleMatched)
    } else {
        match config.find_provider(&receipt.provider) {
            None => Some(EvictionReason::ProviderRemoved),
            Some(configured) if !configured.policy().enabled => {
                Some(EvictionReason::ProviderDisabled)
            }
            Some(configured)
                if configured.policy().kind != receipt.provider_kind
                    || configured.policy().trigger_mode != receipt.trigger_mode =>
            {
                Some(EvictionReason::ProviderKindChanged)
            }
            Some(_) => None,
        }
    };

    if let Some(reason) = eviction {
        let policy = config
            .find_provider(&receipt.provider)
            .map(ConfiguredPrProvider::policy);
        let tctx = config.transition_context(configured_limits, clock.now(), dry_run);
        let update = reconcile_pending(
            state,
            pr_number,
            target,
            &ReconcileEvent::Evict { reason },
            policy,
            &tctx,
        )?;
        if let Some(next) = update.next_state {
            store.save(&next).await?;
            *state = next;
        }
        return Ok(ReconcileOutcome {
            settlement: update.outcome.settlement,
            cascade: None,
        });
    }

    let configured = config
        .find_provider(&receipt.provider)
        .expect("provider presence checked above");
    let policy = configured.policy();
    let adapter = configured.adapter();

    // 4. Fetch ONLY endpoints declared by `adapter.evidence_requirements`.
    // For recoverable `Submitting`/`Unconfirmed` comment receipts, `dispatched_at`
    // comes from the runner's pre-POST clock rather than GitHub's clock, so pass
    // `since: None` (backward `rel="last"` walk) to avoid missing the trigger
    // marker under clock skew, and reuse that single fetched page for probing.
    let needs_marker_recovery = matches!(
        receipt.status,
        AttemptStatus::Submitting | AttemptStatus::Unconfirmed
    ) && receipt.trigger_mode == TriggerMode::Comment
        && config.routing.comment_marker_idempotency;
    let req = adapter.evidence_requirements(&receipt);
    let issue_comments = if req.issue_comments {
        let since = (!needs_marker_recovery).then_some(receipt.dispatched_at);
        fetch_optional_evidence(
            rt.github_read
                .list_issue_comments(repo, pr_number, since)
                .await,
            "list_issue_comments",
            pr_number,
        )?
    } else {
        None
    };
    let reviews = if req.pull_reviews {
        fetch_optional_evidence(
            rt.github_read.list_pull_reviews(repo, pr_number).await,
            "list_pull_reviews",
            pr_number,
        )?
    } else {
        None
    };
    let check_runs = if req.check_runs {
        fetch_optional_evidence(
            rt.github_read
                .list_check_runs(repo, &receipt.sha, req.check_name_filter.as_deref())
                .await,
            "list_check_runs",
            pr_number,
        )?
    } else {
        None
    };
    let commit_statuses = if req.commit_statuses {
        fetch_optional_evidence(
            rt.github_read
                .list_commit_statuses(repo, &receipt.sha)
                .await,
            "list_commit_statuses",
            pr_number,
        )?
    } else {
        None
    };
    let remote_poll = if req.remote_poll {
        match receipt.remote_review_id.as_deref() {
            Some(remote_id) => adapter.poll_remote(remote_id, rt).await,
            None => RemotePollState::NotRequested,
        }
    } else {
        RemotePollState::NotRequested
    };

    let evidence = PrEvidence {
        repo: repo.clone(),
        pr_number,
        head_sha: receipt.sha.clone(),
        captured_at: clock.now(),
        issue_comments,
        reviews,
        check_runs,
        commit_statuses,
        remote_poll,
    };
    let incomplete_evidence_reason = evidence.incomplete_reason(&req).map(str::to_owned);

    let mut carryover = LedgerCarryover::from_state(state, pr_number, &receipt.sha);
    carryover.record_attempt(&receipt.provider, receipt.attempt);

    // 5. Submitting / Unconfirmed recovery (`01 §4` rows 9–12).
    let transition = if matches!(
        receipt.status,
        AttemptStatus::Submitting | AttemptStatus::Unconfirmed
    ) {
        reconcile_unconfirmed(
            repo,
            pr_number,
            &receipt,
            configured,
            &req,
            &evidence,
            incomplete_evidence_reason,
            state,
            config,
            configured_limits,
            store,
            rt,
            trust_cache,
            dry_run,
        )
        .await?
    } else {
        // 6. Pending receipt probe (`01 §4` rows 14–22).
        let verdict = adapter.probe(&receipt, &evidence);
        // Share `evidence.captured_at` with `probe` so relative `retry_after`
        // durations never drift past their reset deadline during settlement.
        let tctx = config.transition_context(configured_limits, evidence.captured_at, dry_run);
        let update = reconcile_pending(
            state,
            pr_number,
            target,
            &ReconcileEvent::Probed {
                verdict,
                incomplete_evidence_reason,
            },
            Some(policy),
            &tctx,
        )?;
        if let Some(next) = update.next_state {
            store.save(&next).await?;
            *state = next;
        }
        update.outcome
    };

    // 7. Automatic failover cascade when settled disposition requests one.
    let cascade = if transition.should_cascade && !dry_run {
        carryover.merge_from_state(state, pr_number, &receipt.sha);
        Some(
            dispatch_loaded(
                repo,
                &pr,
                state,
                config,
                store,
                rt,
                clock,
                trust_cache,
                DispatchMode::Cascade(carryover),
                false,
            )
            .await?,
        )
    } else {
        None
    };

    Ok(ReconcileOutcome {
        settlement: transition.settlement,
        cascade,
    })
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_unconfirmed(
    repo: &RepoSlug,
    pr_number: PrNumber,
    receipt: &PendingReceipt,
    configured: &ConfiguredPrProvider,
    req: &crate::pr::EvidenceRequirements,
    evidence: &PrEvidence,
    incomplete_evidence_reason: Option<String>,
    state: &mut PrState,
    config: &PrEngineConfig,
    configured_limits: &BTreeMap<ProviderName, QuotaLimits>,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    trust_cache: &mut MarkerTrustCache,
    dry_run: bool,
) -> Result<ReconcileTransition, EngineError> {
    let policy = configured.policy();
    let adapter = configured.adapter();
    let target = receipt.target();

    if receipt.trigger_mode == TriggerMode::Comment && config.routing.comment_marker_idempotency {
        // Reuse already-fetched `issue_comments` when declared; otherwise fetch
        // once with `since: None` (without altering `evidence` passed to probe).
        let extra_comments: Option<PagedResult<GhIssueComment>> =
            if evidence.issue_comments.is_none() && !req.issue_comments {
                fetch_optional_evidence(
                    rt.github_read
                        .list_issue_comments(repo, pr_number, None)
                        .await,
                    "list_issue_comments",
                    pr_number,
                )?
            } else {
                None
            };

        let comments_slice = evidence
            .issue_comments
            .as_ref()
            .or(extra_comments.as_ref())
            .map(|page| page.items.as_slice());

        if let Some(items) = comments_slice {
            let trust = trust_cache
                .get_or_resolve(rt.github_write.as_ref(), &config.routing)
                .await?;
            let matched = select_eligible_markers(items, &receipt.sha, trust, |provider| {
                state.cleared_before_attempt(provider, receipt.pr_number, &receipt.sha)
            })
            .into_iter()
            .find(|selected| {
                selected.marker.provider.as_ref() == Some(&receipt.provider)
                    && selected.marker.attempt == receipt.attempt
            });

            if let Some(found) = matched {
                // Share `evidence.captured_at` with `probe` so trust-lookup I/O
                // cannot shift relative `retry_after` deadlines past reset.
                let tctx =
                    config.transition_context(configured_limits, evidence.captured_at, dry_run);
                let adopt_update = reconcile_pending(
                    state,
                    pr_number,
                    target,
                    &ReconcileEvent::TrustedMarkerFound {
                        comment_id: found.comment_id,
                        created_at: found.created_at,
                    },
                    Some(policy),
                    &tctx,
                )?;

                if let ReconcileSettlement::Adopted { receipt: aligned } =
                    adopt_update.outcome.settlement
                {
                    let verdict = adapter.probe(&aligned, evidence);
                    if matches!(
                        verdict,
                        ProbeVerdict::InProgress { .. } | ProbeVerdict::Resolved(_)
                    ) {
                        let aligned_target = aligned.target();
                        let probe_event = ReconcileEvent::Probed {
                            verdict,
                            incomplete_evidence_reason,
                        };
                        if let Some(adopted_state) = adopt_update.next_state {
                            let probe_update = reconcile_pending(
                                &adopted_state,
                                pr_number,
                                aligned_target,
                                &probe_event,
                                Some(policy),
                                &tctx,
                            )?;
                            let final_state = probe_update.next_state.unwrap_or(adopted_state);
                            store.save(&final_state).await?;
                            *state = final_state;
                            return Ok(probe_update.outcome);
                        }
                        // Dry-run preview against the clock-aligned receipt without mutating state.
                        let mut preview_state = state.clone();
                        preview_state
                            .pending_dispatches
                            .insert(pr_number, aligned.clone());
                        let probe_update = reconcile_pending(
                            &preview_state,
                            pr_number,
                            aligned_target,
                            &probe_event,
                            Some(policy),
                            &tctx,
                        )?;
                        return Ok(probe_update.outcome);
                    }

                    if let Some(next) = adopt_update.next_state {
                        store.save(&next).await?;
                        *state = next;
                    }
                    return Ok(ReconcileTransition {
                        settlement: ReconcileSettlement::Adopted { receipt: aligned },
                        should_cascade: false,
                        stale_receipt: false,
                    });
                }
            }
        }
    }

    let verdict = adapter.probe(receipt, evidence);
    let tctx = config.transition_context(configured_limits, evidence.captured_at, dry_run);
    let update = reconcile_pending(
        state,
        pr_number,
        target,
        &ReconcileEvent::Probed {
            verdict,
            incomplete_evidence_reason,
        },
        Some(policy),
        &tctx,
    )?;
    if let Some(next) = update.next_state {
        store.save(&next).await?;
        *state = next;
    }
    Ok(update.outcome)
}

fn fetch_optional_evidence<T>(
    result: Result<T, GitHubError>,
    endpoint: &'static str,
    pr_number: PrNumber,
) -> Result<Option<T>, GitHubError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.is_auth() => Err(err),
        Err(err) => {
            warn!(
                endpoint,
                pr_number = pr_number.get(),
                error = %err,
                "non-auth GitHub error fetching reconcile evidence; leaving source incomplete"
            );
            Ok(None)
        }
    }
}
