//! Remote PR review dispatch orchestration (`01 §4` steps 1–7, rows 1–8).
//!
//! Coordinates live PR inspection, skip-rule checks, cascade-safe marker
//! recovery, same-SHA baseline capture, and the durable `Submitting` protocol
//! (persisting intent *before* invoking [`crate::pr::PrAdapter::trigger`]), while
//! delegating all state mutations to the pure functions in
//! [`crate::pr::transitions`].

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use tracing::{debug, warn};

use crate::clock::Clock;
use crate::error::{EngineError, StateError, ValidationError};
use crate::github::{GhPullRequest, MAX_MARKER_ATTEMPT, append_marker, select_eligible_markers};
use crate::pr::github_var::GithubActionsVarStore;
use crate::pr::state::{
    AttemptLedgerEntry, BaselineIds, LedgerTerminalState, PendingReceipt, PrState, UNKNOWN_AUTHOR,
    classify_evidence_phrase, classify_noop_reason, classify_transient_reason,
    classify_uncertain_reason, format_attempt_id, normalize_author,
};
use crate::pr::transitions::{
    AdoptMarkerOutcome, BeginSubmitOutcome, DispatchPlan, DispatchRequest, OrphanedMarker,
    ProviderPolicy, SubmitRequest, TransitionContext, TriggerTransition, adopt_orphaned_marker,
    apply_trigger_result, begin_submit, evict_superseded_pending, mark_exhausted_notified,
    select_dispatch_candidate,
};
use crate::pr::{
    AttemptDisposition, ConfiguredPrProvider, DispatchReport, EXHAUSTED_COMMENT_BODY,
    MarkerTrustCache, PrDispatchContext, PrEngineConfig, PrRuntime, PrSkipReason, SkippedProvider,
    TriggerResult, evaluate_dispatch_skip_rules, evaluate_live_pr_skip_rules, validate_store_repo,
};
use crate::quota::{QuotaLimits, truncate_seconds};
use crate::types::{AttemptStatus, CommitSha, LimitScope, PrNumber, ProviderName, RepoSlug};

/// Options controlling [`dispatch_pr`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DispatchOptions<'a> {
    /// GitHub `pull_request` / `pull_request_target` event action (e.g.
    /// `"opened"`). `None` indicates a manual dispatch (retries cleared
    /// `attempted_providers` and clears a persisted `Uncertain` terminal state).
    pub event_action: Option<&'a str>,
    /// When `true`, perform zero state writes, zero comment posts, and zero
    /// vendor triggers.
    pub dry_run: bool,
}

/// Per-`(pr_number, sha)` attempt history carried in memory across settlement
/// and dispatch/cascade steps so tight `max_ledger_entries` compaction cannot
/// erase attempted providers, the monotonic attempt counter, or a recovered
/// `exhausted_notified` flag within a single orchestration operation.
#[derive(Debug, Default, Clone)]
pub(crate) struct LedgerCarryover {
    attempted_providers: Vec<ProviderName>,
    min_last_attempt: u32,
    exhausted_notified: bool,
}

impl LedgerCarryover {
    pub(crate) fn from_state(state: &PrState, pr_number: PrNumber, sha: &CommitSha) -> Self {
        let mut out = Self::default();
        out.merge_from_state(state, pr_number, sha);
        out
    }

    pub(crate) fn merge_from_state(
        &mut self,
        state: &PrState,
        pr_number: PrNumber,
        sha: &CommitSha,
    ) {
        if let Some(entry) = state.ledger_entry(pr_number, sha) {
            self.min_last_attempt = self.min_last_attempt.max(entry.last_attempt);
            self.exhausted_notified |= entry.exhausted_notified;
            for provider in &entry.attempted_providers {
                if !self.contains_provider(provider) {
                    self.attempted_providers.push(provider.clone());
                }
            }
        }
    }

    pub(crate) fn record_attempt(&mut self, provider: &ProviderName, attempt: u32) {
        self.min_last_attempt = self.min_last_attempt.max(attempt);
        if !self.contains_provider(provider) {
            self.attempted_providers.push(provider.clone());
        }
    }

    fn contains_provider(&self, provider: &ProviderName) -> bool {
        self.attempted_providers.iter().any(|p| p == provider)
    }

    fn is_empty(&self) -> bool {
        self.attempted_providers.is_empty()
            && self.min_last_attempt == 0
            && !self.exhausted_notified
    }
}

/// Internal caller mode distinguishing top-level `dispatch` from automatic
/// failover cascades initiated by [`crate::pr::reconcile`].
#[derive(Debug, Clone)]
pub(crate) enum DispatchMode<'a> {
    Direct { event_action: Option<&'a str> },
    Cascade(LedgerCarryover),
}

/// Executes remote PR dispatch ordering steps 1–7 for `pr_number` (`01 §4`).
///
/// Always fetches the live `head_sha` from `github_read.get_pull_request`
/// rather than trusting an event payload, validates `store.repo() == repo` and
/// `config.providers` is non-empty (`02 §4`), validates `state.repository_id`
/// when `revision > 0`, and persists a durable `Submitting` receipt before
/// invoking any adapter's `trigger()`.
pub async fn dispatch_pr(
    repo: &RepoSlug,
    pr_number: PrNumber,
    config: &PrEngineConfig,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    options: DispatchOptions<'_>,
) -> Result<DispatchReport, EngineError> {
    dispatch_pr_with_state(repo, pr_number, config, store, rt, clock, options)
        .await
        .map(|(report, _)| report)
}

/// Internal variant of [`dispatch_pr`] returning the post-run [`PrState`]
/// alongside the report with zero extra API calls, clones, or locks.
pub(crate) async fn dispatch_pr_with_state(
    repo: &RepoSlug,
    pr_number: PrNumber,
    config: &PrEngineConfig,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    options: DispatchOptions<'_>,
) -> Result<(DispatchReport, PrState), EngineError> {
    config.validate()?;
    validate_store_repo(repo, store)?;
    if config.providers.is_empty() {
        return Err(ValidationError::NoProvidersConfigured.into());
    }

    // Step 1: Fetch live PR metadata, load PrState, verify repository_id.
    let pr = rt.github_read.get_pull_request(repo, pr_number).await?;
    let mut state = store.load().await?;
    state.verify_repository_id(pr.repo_id)?;

    let mut trust_cache = MarkerTrustCache::default();
    let report = dispatch_loaded(
        repo,
        &pr,
        &mut state,
        config,
        store,
        rt,
        clock,
        &mut trust_cache,
        DispatchMode::Direct {
            event_action: options.event_action,
        },
        options.dry_run,
    )
    .await?;
    Ok((report, state))
}

/// Shared continuation used by both [`dispatch_pr`] and
/// [`crate::pr::reconcile`] cascades so cascades reuse the already-loaded
/// [`PrState`], live [`GhPullRequest`], and cached marker-trust policy without
/// redundant `GET` requests.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_loaded(
    repo: &RepoSlug,
    pr: &GhPullRequest,
    state: &mut PrState,
    config: &PrEngineConfig,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
    trust_cache: &mut MarkerTrustCache,
    mode: DispatchMode<'_>,
    dry_run: bool,
) -> Result<DispatchReport, EngineError> {
    let manual = matches!(mode, DispatchMode::Direct { event_action: None });
    let pr_number = pr.number;
    let head_sha = &pr.head_sha;

    // Step 2: Apply skip rules.
    let skip_reason = match &mode {
        DispatchMode::Direct { event_action } => {
            evaluate_dispatch_skip_rules(pr, *event_action, &config.triggers)
        }
        DispatchMode::Cascade(_) => evaluate_live_pr_skip_rules(pr, &config.triggers),
    };
    if let Some(reason) = skip_reason {
        return Ok(DispatchReport::Skipped {
            pr_number,
            reason: reason.as_str().to_owned(),
        });
    }

    let mut carryover = match mode {
        DispatchMode::Direct { .. } => LedgerCarryover::from_state(state, pr_number, head_sha),
        DispatchMode::Cascade(mut seeded) => {
            seeded.merge_from_state(state, pr_number, head_sha);
            seeded
        }
    };
    let mut pending_exhausted_notified_save = false;

    // Step 3: Short-circuit when a receipt is already active for this SHA
    // (including Submitting and Unconfirmed — never dispatch a second provider
    // while unresolved).
    if let Some(existing) = state.pending_dispatches.get(&pr_number)
        && &existing.sha == head_sha
    {
        return Ok(DispatchReport::AlreadyPending {
            receipt: existing.clone(),
        });
    }

    let configured_limits = config.quota_limits_map();

    // Step 4: Check attempt_ledger[(pr, head_sha)] for completed/terminal states.
    if let Some(entry) = state.ledger_entry(pr_number, head_sha) {
        if let Some(provider) = entry.completed_provider.clone() {
            let tctx = config.transition_context(&configured_limits, clock.now(), dry_run);
            maybe_evict_superseded_pending(state, pr_number, head_sha, &tctx, store).await?;
            return Ok(DispatchReport::AlreadyCompleted {
                pr_number,
                sha: head_sha.clone(),
                provider,
            });
        }
        if let Some(terminal) = entry.terminal_state
            && (terminal == LedgerTerminalState::NoOp || !manual)
        {
            let tctx = config.transition_context(&configured_limits, clock.now(), dry_run);
            maybe_evict_superseded_pending(state, pr_number, head_sha, &tctx, store).await?;
            return Ok(DispatchReport::Skipped {
                pr_number,
                reason: terminal.as_str().to_owned(),
            });
        }
    }

    let raw_author = pr
        .author
        .as_ref()
        .map_or(UNKNOWN_AUTHOR, |actor| actor.login.as_str());
    let pr_author = normalize_author(raw_author);

    // Step 5: Cascade-safe marker recovery when `pending_dispatches[pr]` is
    // absent or points to an older SHA — even if an attempt_ledger entry exists.
    if config.routing.comment_marker_idempotency {
        let trust = trust_cache
            .get_or_resolve(rt.github_write.as_ref(), &config.routing)
            .await?;
        let comments = rt
            .github_read
            .list_issue_comments(repo, pr_number, None)
            .await?;
        if comments.truncated {
            debug!(
                pr_number = pr_number.get(),
                "marker recovery comment tail fetch was truncated; proceeding with newest fetched pages"
            );
        }
        let candidates = select_eligible_markers(&comments.items, head_sha, trust, |provider| {
            state.cleared_before_attempt(provider, pr_number, head_sha)
        });
        for selected in candidates {
            let Some(ref provider_name) = selected.marker.provider else {
                // Stage `provider=none` exhaustion-marker recording in memory so
                // (a) tight compaction cannot lose it before `AllExhausted` posts
                // a duplicate comment, and (b) a subsequent `AttemptLimitExceeded`
                // still rejects with zero state writes.
                let already_persisted = state
                    .ledger_entry(pr_number, head_sha)
                    .is_some_and(|entry| entry.exhausted_notified);
                if !already_persisted {
                    pending_exhausted_notified_save = true;
                }
                carryover.exhausted_notified = true;
                continue;
            };

            if carryover.contains_provider(provider_name) {
                debug!(
                    pr_number = pr_number.get(),
                    attempt = selected.marker.attempt,
                    reason = "already_attempted",
                    "ignored eligible marker during dispatch recovery"
                );
                continue;
            }

            let orphaned = OrphanedMarker {
                repository_id: pr.repo_id,
                pr_number,
                sha: head_sha.clone(),
                provider: Some(provider_name.clone()),
                attempt: selected.marker.attempt,
                comment_id: selected.comment_id,
                created_at: selected.created_at,
                pr_author: pr_author.clone(),
            };
            let policy = config
                .find_provider(provider_name)
                .map(ConfiguredPrProvider::policy);
            let now = clock.now();
            let tctx = config.transition_context(&configured_limits, now, dry_run);
            let adopt_base = state_with_carryover(state, pr_number, head_sha, &carryover, now);
            let update = adopt_orphaned_marker(&adopt_base, &orphaned, policy, &tctx)?;
            match update.outcome {
                AdoptMarkerOutcome::Adopted { receipt } => {
                    if let Some(next) = update.next_state {
                        store.save(&next).await?;
                        *state = next;
                    }
                    return Ok(DispatchReport::AlreadyPending { receipt });
                }
                AdoptMarkerOutcome::AlreadyPending { receipt } => {
                    return Ok(DispatchReport::AlreadyPending { receipt });
                }
                AdoptMarkerOutcome::ExhaustedNotifiedRecorded => {
                    carryover.exhausted_notified = true;
                    pending_exhausted_notified_save = true;
                }
                AdoptMarkerOutcome::Ignored { reason } => {
                    debug!(
                        pr_number = pr_number.get(),
                        attempt = selected.marker.attempt,
                        reason,
                        "ignored eligible marker during dispatch recovery"
                    );
                }
            }
        }
    }

    // Step 6: Candidate selection (and dry-run short-circuit).
    let dispatch_req = DispatchRequest {
        repository_id: pr.repo_id,
        pr_number,
        head_sha: head_sha.clone(),
        pr_author: pr_author.clone(),
        manual,
    };

    if dry_run {
        let now = clock.now();
        let eval_state = state_with_carryover(state, pr_number, head_sha, &carryover, now);
        let all_policies: Vec<ProviderPolicy> = config
            .providers
            .iter()
            .map(|p| p.policy().clone())
            .collect();
        let plan = select_dispatch_candidate(
            &eval_state,
            &dispatch_req,
            &all_policies,
            &config.routing.policy,
            now,
        )?;
        if let DispatchPlan::Selected { attempt, .. } = &plan
            && *attempt > MAX_MARKER_ATTEMPT
        {
            return Err(EngineError::AttemptLimitExceeded {
                pr_number,
                attempt: *attempt,
                max: MAX_MARKER_ATTEMPT,
            });
        }
        return Ok(plan.into_dry_run_report());
    }

    // Step 7: Candidate loop using the durable `Submitting` protocol.
    // Track every provider attempted during this call so manual dispatches
    // (which permit retrying prior `attempted_providers`) can never loop
    // infinitely if a provider returns `Rejected(TransientFailure)`.
    let mut tried_this_call: BTreeSet<ProviderName> = BTreeSet::new();
    let mut skipped: Vec<SkippedProvider> = Vec::new();
    let mut seen_skipped: BTreeSet<ProviderName> = BTreeSet::new();
    let mut superseded: Option<PendingReceipt> = None;

    loop {
        let remaining_policies: Vec<ProviderPolicy> = config
            .providers
            .iter()
            .filter(|p| !tried_this_call.contains(&p.policy().name))
            .map(|p| p.policy().clone())
            .collect();

        let select_now = clock.now();
        let eval_state = state_with_carryover(state, pr_number, head_sha, &carryover, select_now);
        let plan = select_dispatch_candidate(
            &eval_state,
            &dispatch_req,
            &remaining_policies,
            &config.routing.policy,
            select_now,
        )?;

        match plan {
            DispatchPlan::AlreadyPending { receipt } => {
                return Ok(DispatchReport::AlreadyPending { receipt });
            }
            DispatchPlan::AlreadyCompleted { provider, .. } => {
                let tctx = config.transition_context(&configured_limits, clock.now(), false);
                maybe_evict_superseded_pending(state, pr_number, head_sha, &tctx, store).await?;
                return Ok(DispatchReport::AlreadyCompleted {
                    pr_number,
                    sha: head_sha.clone(),
                    provider,
                });
            }
            DispatchPlan::TerminalForSha {
                state: terminal, ..
            } => {
                let tctx = config.transition_context(&configured_limits, clock.now(), false);
                maybe_evict_superseded_pending(state, pr_number, head_sha, &tctx, store).await?;
                return Ok(DispatchReport::Skipped {
                    pr_number,
                    reason: terminal.as_str().to_owned(),
                });
            }
            DispatchPlan::AllExhausted {
                skipped: plan_skipped,
                ..
            } => {
                merge_skipped(&mut skipped, &mut seen_skipped, plan_skipped);
                let tctx = config.transition_context(&configured_limits, clock.now(), false);
                maybe_evict_superseded_pending(state, pr_number, head_sha, &tctx, store).await?;

                if is_all_auth_failed(&skipped) {
                    return Err(EngineError::AuthFailed);
                }

                let notified = maybe_post_exhausted_comment(
                    repo,
                    pr,
                    state,
                    &carryover,
                    pending_exhausted_notified_save,
                    config,
                    &configured_limits,
                    store,
                    rt,
                    clock,
                )
                .await?;
                return Ok(DispatchReport::AllExhausted {
                    pr_number,
                    sha: head_sha.clone(),
                    notified,
                    skipped,
                });
            }
            DispatchPlan::Selected {
                provider,
                attempt,
                skipped: plan_skipped,
                ..
            } => {
                merge_skipped(&mut skipped, &mut seen_skipped, plan_skipped);

                if attempt > MAX_MARKER_ATTEMPT {
                    return Err(EngineError::AttemptLimitExceeded {
                        pr_number,
                        attempt,
                        max: MAX_MARKER_ATTEMPT,
                    });
                }

                let configured = config
                    .find_provider(&provider)
                    .expect("selected provider exists in config");
                let policy = configured.policy();
                let adapter = configured.adapter();

                // `attempt == 1` intentionally skips `capture_baselines`:
                // `matches_check_run` already enforces `>= floor(dispatched_at)`,
                // auto-review-disabled `skipped` runs can also arrive *after*
                // dispatch (so baselines alone would not prevent the wedge), and
                // narrowing CodeRabbit's `PROVISIONAL_BENIGN_NOOP_CHECK_HEADERS`
                // eliminates the wedge without adding extra GitHub REST calls on
                // fresh dispatches.
                let needs_baselines = attempt > 1
                    || state.cleared_before_attempt(&policy.name, pr_number, head_sha) > 0;
                let baselines = if needs_baselines {
                    capture_baselines(
                        repo,
                        pr_number,
                        head_sha,
                        &pr_author,
                        attempt,
                        policy,
                        adapter.as_ref(),
                        rt,
                        clock,
                    )
                    .await?
                } else {
                    BaselineIds::default()
                };

                let submit_req = SubmitRequest {
                    repository_id: pr.repo_id,
                    pr_number,
                    sha: head_sha.clone(),
                    pr_author: pr_author.clone(),
                    baselines,
                    manual,
                };
                let begin_now = clock.now();
                let begin_tctx = config.transition_context(&configured_limits, begin_now, false);
                let submit_base =
                    state_with_carryover(state, pr_number, head_sha, &carryover, begin_now);
                let begin = begin_submit(&submit_base, &submit_req, policy, &begin_tctx)?;

                match begin.outcome {
                    BeginSubmitOutcome::Submitting {
                        receipt,
                        superseded: this_superseded,
                    } => {
                        let submitting_state = begin
                            .next_state
                            .expect("non-dry-run Submitting always yields next_state");
                        // Persist durable Submitting intent BEFORE calling `adapter.trigger()`.
                        store.save(&submitting_state).await?;
                        *state = submitting_state;
                        pending_exhausted_notified_save = false;
                        carryover.record_attempt(&policy.name, receipt.attempt);

                        if superseded.is_none() {
                            superseded = this_superseded;
                        }
                        tried_this_call.insert(policy.name.clone());

                        let dispatch_ctx = PrDispatchContext {
                            repo: repo.clone(),
                            repository_id: pr.repo_id,
                            pr_number,
                            head_sha: head_sha.clone(),
                            pr_author: pr_author.clone(),
                            attempt: receipt.attempt,
                            attempt_id: receipt.attempt_id.clone(),
                        };
                        let trigger_result = adapter.trigger(&dispatch_ctx, rt).await;

                        let after_tctx =
                            config.transition_context(&configured_limits, clock.now(), false);
                        let target = receipt.target();
                        let applied = apply_trigger_result(
                            state,
                            pr_number,
                            target,
                            &trigger_result,
                            policy,
                            &after_tctx,
                        )?;
                        // If saving fails after trigger(), return Err without cascading so
                        // the durable Submitting receipt remains on disk for `reconcile`.
                        if let Some(next) = applied.next_state {
                            store.save(&next).await?;
                            *state = next;
                        }

                        match applied.outcome {
                            TriggerTransition::Accepted { receipt } => {
                                return Ok(DispatchReport::Dispatched {
                                    receipt,
                                    superseded,
                                    skipped,
                                });
                            }
                            TriggerTransition::Ambiguous { receipt } => {
                                let reason = match &trigger_result {
                                    TriggerResult::Ambiguous { reason } => {
                                        classify_transient_reason(reason)
                                    }
                                    _ => "transient_failure",
                                };
                                return Ok(DispatchReport::Unconfirmed {
                                    receipt,
                                    reason: reason.to_owned(),
                                    skipped,
                                });
                            }
                            TriggerTransition::Rejected {
                                disposition,
                                should_cascade: true,
                            } => {
                                push_skipped(
                                    &mut skipped,
                                    &mut seen_skipped,
                                    SkippedProvider {
                                        provider: policy.name.clone(),
                                        reason: PrSkipReason::Rejected { disposition },
                                    },
                                );
                            }
                            TriggerTransition::Rejected {
                                disposition,
                                should_cascade: false,
                            } => {
                                let reason = match &disposition {
                                    AttemptDisposition::NoOp { reason } => {
                                        classify_noop_reason(reason)
                                    }
                                    AttemptDisposition::Uncertain { reason } => {
                                        classify_uncertain_reason(reason)
                                    }
                                    AttemptDisposition::Succeeded { evidence, .. } => {
                                        classify_evidence_phrase(evidence)
                                    }
                                    _ => "no_op",
                                };
                                return Ok(DispatchReport::Skipped {
                                    pr_number,
                                    reason: reason.to_owned(),
                                });
                            }
                            TriggerTransition::NoOpStaleReceipt => {
                                return Err(EngineError::State(StateError::Conflict));
                            }
                        }
                    }
                    BeginSubmitOutcome::Skipped(entry) => {
                        tried_this_call.insert(policy.name.clone());
                        push_skipped(&mut skipped, &mut seen_skipped, entry);
                    }
                    BeginSubmitOutcome::AlreadyPending { receipt } => {
                        return Ok(DispatchReport::AlreadyPending { receipt });
                    }
                    BeginSubmitOutcome::AlreadyCompleted { provider } => {
                        maybe_evict_superseded_pending(
                            state,
                            pr_number,
                            head_sha,
                            &begin_tctx,
                            store,
                        )
                        .await?;
                        return Ok(DispatchReport::AlreadyCompleted {
                            pr_number,
                            sha: head_sha.clone(),
                            provider,
                        });
                    }
                    BeginSubmitOutcome::TerminalForSha { state: terminal } => {
                        maybe_evict_superseded_pending(
                            state,
                            pr_number,
                            head_sha,
                            &begin_tctx,
                            store,
                        )
                        .await?;
                        return Ok(DispatchReport::Skipped {
                            pr_number,
                            reason: terminal.as_str().to_owned(),
                        });
                    }
                    BeginSubmitOutcome::DryRun { .. } => {
                        unreachable!("dry_run returns before step 7");
                    }
                }
            }
        }
    }
}

async fn maybe_evict_superseded_pending(
    state: &mut PrState,
    pr_number: PrNumber,
    new_sha: &CommitSha,
    tctx: &TransitionContext<'_>,
    store: &GithubActionsVarStore,
) -> Result<Option<PendingReceipt>, EngineError> {
    let update = evict_superseded_pending(state, pr_number, new_sha, tctx)?;
    if let Some(next) = update.next_state {
        store.save(&next).await?;
        *state = next;
    }
    Ok(update.outcome)
}

#[allow(clippy::too_many_arguments)]
async fn capture_baselines(
    repo: &RepoSlug,
    pr_number: PrNumber,
    head_sha: &CommitSha,
    pr_author: &str,
    attempt: u32,
    policy: &ProviderPolicy,
    adapter: &dyn crate::pr::PrAdapter,
    rt: &PrRuntime,
    clock: &dyn Clock,
) -> Result<BaselineIds, EngineError> {
    // Ephemeral template strictly for querying `evidence_requirements` before `begin_submit`.
    let template = PendingReceipt {
        attempt_id: format_attempt_id(pr_number, head_sha, attempt),
        pr_number,
        sha: head_sha.clone(),
        provider: policy.name.clone(),
        provider_kind: policy.kind,
        trigger_mode: policy.trigger_mode,
        attempt,
        status: AttemptStatus::Submitting,
        pr_author: pr_author.to_owned(),
        dispatched_at: truncate_seconds(clock.now()),
        first_in_progress_at: None,
        trigger_comment_id: None,
        baseline_check_run_id: None,
        baseline_status_id: None,
        baseline_review_id: None,
        remote_review_id: None,
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    };
    let req = adapter.evidence_requirements(&template);
    let mut baselines = BaselineIds::default();

    if req.check_runs {
        let page = rt
            .github_read
            .list_check_runs(repo, head_sha, req.check_name_filter.as_deref())
            .await?;
        baselines.check_run_id = page.items.iter().map(|run| run.id).max();
    }
    if req.commit_statuses {
        let page = rt.github_read.list_commit_statuses(repo, head_sha).await?;
        baselines.status_id = page.items.iter().map(|status| status.id).max();
    }
    if req.pull_reviews {
        let page = rt.github_read.list_pull_reviews(repo, pr_number).await?;
        baselines.review_id = page.items.iter().map(|review| review.id).max();
    }

    Ok(baselines)
}

#[allow(clippy::too_many_arguments)]
async fn maybe_post_exhausted_comment(
    repo: &RepoSlug,
    pr: &GhPullRequest,
    state: &mut PrState,
    carryover: &LedgerCarryover,
    pending_exhausted_notified_save: bool,
    config: &PrEngineConfig,
    configured_limits: &BTreeMap<ProviderName, QuotaLimits>,
    store: &GithubActionsVarStore,
    rt: &PrRuntime,
    clock: &dyn Clock,
) -> Result<bool, EngineError> {
    let already_notified = carryover.exhausted_notified
        || state
            .ledger_entry(pr.number, &pr.head_sha)
            .is_some_and(|entry| entry.exhausted_notified);
    if already_notified {
        if pending_exhausted_notified_save {
            persist_exhausted_notified_if_retained(
                pr,
                state,
                config,
                configured_limits,
                store,
                clock,
            )
            .await?;
        }
        return Ok(false);
    }
    if !config.routing.post_exhausted_comment {
        return Ok(false);
    }

    let body = append_marker(EXHAUSTED_COMMENT_BODY, None, &pr.head_sha, 1)
        .expect("attempt 1 is always a valid marker attempt");
    match rt
        .github_write
        .create_issue_comment(repo, pr.number, &body)
        .await
    {
        Ok(_) => {
            persist_exhausted_notified_if_retained(
                pr,
                state,
                config,
                configured_limits,
                store,
                clock,
            )
            .await?;
            Ok(true)
        }
        Err(err) => {
            warn!(
                pr_number = pr.number.get(),
                error = %err,
                "failed to post exhausted-providers comment; leaving exhausted_notified unset"
            );
            Ok(false)
        }
    }
}

async fn persist_exhausted_notified_if_retained(
    pr: &GhPullRequest,
    state: &mut PrState,
    config: &PrEngineConfig,
    configured_limits: &BTreeMap<ProviderName, QuotaLimits>,
    store: &GithubActionsVarStore,
    clock: &dyn Clock,
) -> Result<(), EngineError> {
    let tctx = config.transition_context(configured_limits, clock.now(), false);
    let update = mark_exhausted_notified(state, pr.repo_id, pr.number, &pr.head_sha, &tctx)?;
    if let Some(next) = update.next_state {
        if next
            .ledger_entry(pr.number, &pr.head_sha)
            .is_some_and(|entry| entry.exhausted_notified)
        {
            store.save(&next).await?;
            *state = next;
        } else {
            warn!(
                pr_number = pr.number.get(),
                "compaction evicted unreferenced exhausted_notified ledger entry; relying on marker recovery or increased max_ledger_entries to deduplicate across runs"
            );
        }
    }
    Ok(())
}

/// Returns `true` when at least one provider failed with non-billing
/// `auth_rejected` and every other skipped provider was either `Disabled` or
/// unavailable for the rest of its billing cycle (`BillingCycleExhausted`,
/// `MonthlyCapExceeded`, `ConfigError { billing_inactive: true }`, or
/// `BillingCycle` `QuotaDenied`) (`04 §4`, `05 §2` fork 15).
///
/// WHY: When the only other enabled provider(s) are already billing-exhausted
/// for the month, silently exiting `0` (`AllExhausted`) masks a broken
/// `SECONDCHAIR_GITHUB_TOKEN` or vendor API key across every subsequent PR,
/// while temporary rolling-window skips (`Cooldown`, `HourlyCapExceeded`,
/// `Rolling7dCapExceeded`) and prior attempts (`AlreadyAttempted`, including
/// `reconcile` cascades) still stay `AllExhausted`.
fn is_all_auth_failed(skipped: &[SkippedProvider]) -> bool {
    let mut saw_auth_failure = false;
    for entry in skipped {
        match &entry.reason {
            PrSkipReason::Disabled
            | PrSkipReason::BillingCycleExhausted { .. }
            | PrSkipReason::MonthlyCapExceeded { .. }
            | PrSkipReason::Rejected {
                disposition:
                    AttemptDisposition::ConfigError {
                        billing_inactive: true,
                        ..
                    }
                    | AttemptDisposition::QuotaDenied {
                        scope: LimitScope::BillingCycle,
                        ..
                    },
            } => {}
            PrSkipReason::Rejected {
                disposition:
                    AttemptDisposition::ConfigError {
                        reason,
                        billing_inactive: false,
                    },
            } if reason == "auth_rejected" => {
                saw_auth_failure = true;
            }
            _ => return false,
        }
    }
    saw_auth_failure
}

fn state_with_carryover<'a>(
    state: &'a PrState,
    pr_number: PrNumber,
    sha: &CommitSha,
    carryover: &LedgerCarryover,
    now: DateTime<Utc>,
) -> Cow<'a, PrState> {
    if carryover.is_empty() {
        return Cow::Borrowed(state);
    }
    if let Some(entry) = state.ledger_entry(pr_number, sha) {
        let up_to_date = entry.last_attempt >= carryover.min_last_attempt
            && (!carryover.exhausted_notified || entry.exhausted_notified)
            && carryover.attempted_providers.iter().all(|p| {
                entry
                    .attempted_providers
                    .iter()
                    .any(|existing| existing == p)
            });
        if up_to_date {
            return Cow::Borrowed(state);
        }
        let mut cloned = state.clone();
        let target = cloned
            .ledger_entry_mut(pr_number, sha)
            .expect("checked present");
        target.last_attempt = target.last_attempt.max(carryover.min_last_attempt);
        target.exhausted_notified |= carryover.exhausted_notified;
        for provider in &carryover.attempted_providers {
            if !target.attempted_providers.iter().any(|p| p == provider) {
                target.attempted_providers.push(provider.clone());
            }
        }
        return Cow::Owned(cloned);
    }

    let mut cloned = state.clone();
    cloned.attempt_ledger.push(AttemptLedgerEntry {
        pr_number,
        sha: sha.clone(),
        last_attempt: carryover.min_last_attempt,
        attempted_providers: carryover.attempted_providers.clone(),
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: carryover.exhausted_notified,
        updated_at: truncate_seconds(now),
    });
    Cow::Owned(cloned)
}

fn push_skipped(
    skipped: &mut Vec<SkippedProvider>,
    seen: &mut BTreeSet<ProviderName>,
    entry: SkippedProvider,
) {
    if seen.insert(entry.provider.clone()) {
        skipped.push(entry);
    }
}

fn merge_skipped(
    skipped: &mut Vec<SkippedProvider>,
    seen: &mut BTreeSet<ProviderName>,
    entries: Vec<SkippedProvider>,
) {
    for entry in entries {
        push_skipped(skipped, seen, entry);
    }
}
