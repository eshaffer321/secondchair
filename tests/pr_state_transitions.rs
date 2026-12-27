//! Integration tests for Slice 1B.1: `PrState` schema/validation/sanitization,
//! deterministic 4-step compaction, every row of the `01 §4` transition table,
//! dispatch/reset/adoption semantics, and crash-before/after-every-write replays.

use std::collections::BTreeMap;
use std::error::Error as _;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, TimeZone, Timelike, Utc};
use secondchair::env::EnvLookup;
use secondchair::error::StateError;
use secondchair::pr::compact::{
    CompactionConfig, CompactionMode, DEFAULT_MAX_BYTES, DEFAULT_RESERVE_HEADROOM_BYTES,
    compact_pr_state,
};
use secondchair::pr::state::{
    AttemptLedgerEntry, AuthorCooldown, BaselineIds, LedgerTerminalState, MAX_STORED_REASON_LEN,
    PR_STATE_SCHEMA_VERSION, PendingReceipt, PrProviderState, PrState, format_attempt_id,
    ledger_key, parse_ledger_key, sanitize_stored_reason,
};
use secondchair::pr::transitions::{
    AdoptMarkerOutcome, BeginSubmitOutcome, DispatchPlan, DispatchRequest, EvictionReason,
    OrphanedMarker, PrResetOptions, ProviderPolicy, ReconcileEvent, RoutingPolicy, SubmitRequest,
    TransitionContext, TriggerTransition, adopt_orphaned_marker, apply_trigger_result,
    begin_submit, check_provider_readiness, derived_sticky_provider, evict_superseded_pending,
    mark_exhausted_notified, reconcile_pending, reset_providers, select_dispatch_candidate,
};
use secondchair::pr::{
    AttemptDisposition, DispatchReport, EvidenceRequirements, PagedResult, PrEvidence, PrRuntime,
    PrSkipReason, ProbeVerdict, ReconcileBatchReport, ReconcileItemError, ReconcileOutcome,
    ReconcileSettlement, RemotePollPayload, RemotePollState, TriggerResult,
};
use secondchair::quota::{QuotaLimits, SEVEN_DAYS, check_rolling_window};
use secondchair::types::{
    AttemptStatus, BreakerScope, CommitSha, CooldownKind, LimitScope, PrNumber, ProviderKind,
    ProviderName, RepoSlug, ResetDay, TriggerMode,
};

const REPO_ID: u64 = 123_456_789;
const SENTINEL: &str = "sk-PrState-Secret-Sentinel-99421";

fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
}

fn nz(v: u32) -> NonZeroU32 {
    NonZeroU32::new(v).unwrap()
}

fn pr(n: u64) -> PrNumber {
    PrNumber::try_from(n).unwrap()
}

fn sha(hex_prefix: &str) -> CommitSha {
    let mut s = hex_prefix.to_owned();
    while s.len() < 40 {
        s.push('0');
    }
    s.truncate(40);
    CommitSha::try_from(s).unwrap()
}

fn sha_n(n: usize) -> CommitSha {
    CommitSha::try_from(format!("{n:08x}{:032}", 0)).unwrap()
}

fn pname(name: &str) -> ProviderName {
    ProviderName::try_from(name).unwrap()
}

fn coderabbit_policy() -> ProviderPolicy {
    ProviderPolicy {
        name: pname("coderabbit"),
        kind: ProviderKind::CodeRabbit,
        trigger_mode: TriggerMode::Comment,
        enabled: true,
        breaker_scope: BreakerScope::ProviderAuthor,
        cooldown_minutes_fallback: 60,
        timeout_seconds: None,
        limits: QuotaLimits::default(),
    }
}

fn greptile_policy(monthly_cap: Option<u32>, credits_per_dispatch: u32) -> ProviderPolicy {
    ProviderPolicy {
        name: pname("greptile"),
        kind: ProviderKind::Greptile,
        trigger_mode: TriggerMode::Api,
        enabled: true,
        breaker_scope: BreakerScope::Provider,
        cooldown_minutes_fallback: 60,
        timeout_seconds: None,
        limits: QuotaLimits {
            monthly_cap: monthly_cap.map(nz),
            reset_day: ResetDay::new(1).unwrap(),
            credits_per_dispatch: nz(credits_per_dispatch),
            ..QuotaLimits::default()
        },
    }
}

fn configured(policies: &[ProviderPolicy]) -> BTreeMap<ProviderName, QuotaLimits> {
    policies
        .iter()
        .map(|p| (p.name.clone(), p.limits))
        .collect()
}

fn ctx<'a>(
    cfg: &'a BTreeMap<ProviderName, QuotaLimits>,
    routing: &'a RoutingPolicy,
    compaction: &'a CompactionConfig,
    now: DateTime<Utc>,
    dry_run: bool,
) -> TransitionContext<'a> {
    TransitionContext {
        configured_providers: cfg,
        routing,
        compaction,
        now,
        dry_run,
    }
}

fn submit_req(pr_num: u64, commit: CommitSha, author: &str, manual: bool) -> SubmitRequest {
    SubmitRequest {
        repository_id: REPO_ID,
        pr_number: pr(pr_num),
        sha: commit,
        pr_author: author.to_owned(),
        baselines: BaselineIds::default(),
        manual,
    }
}

fn submit_and_commit(
    state: &PrState,
    pr_num: u64,
    commit: CommitSha,
    author: &str,
    policy: &ProviderPolicy,
    c: &TransitionContext<'_>,
) -> (PrState, PendingReceipt) {
    let upd = begin_submit(state, &submit_req(pr_num, commit, author, false), policy, c).unwrap();
    let next = upd.next_state.expect("expected state write");
    match upd.outcome {
        BeginSubmitOutcome::Submitting { receipt, .. } => (next, receipt),
        other => panic!("expected Submitting, got {other:?}"),
    }
}

fn assert_error_chain_redacts(err: &dyn std::error::Error, sentinel: &str, label: &str) {
    assert!(
        !err.to_string().contains(sentinel),
        "Display leaked sentinel in {label}: {err}"
    );
    assert!(
        !format!("{err:?}").contains(sentinel),
        "Debug leaked sentinel in {label}: {err:?}"
    );
    let mut cur = err.source();
    while let Some(src) = cur {
        assert!(!src.to_string().contains(sentinel), "source Display leaked");
        assert!(
            !format!("{src:?}").contains(sentinel),
            "source Debug leaked"
        );
        cur = src.source();
    }
}

fn empty_evidence(commit: CommitSha, now: DateTime<Utc>) -> PrEvidence {
    PrEvidence {
        repo: RepoSlug::try_from("acme/secondchair").unwrap(),
        pr_number: pr(1),
        head_sha: commit,
        captured_at: now,
        issue_comments: None,
        reviews: None,
        check_runs: None,
        commit_statuses: None,
        remote_poll: RemotePollState::NotRequested,
    }
}

// ============================================================================
// 1. PrState schema round-trip, validation, and secret sanitization
// ============================================================================

#[test]
fn design_doc_example_round_trips_and_serializes_compact_single_line() {
    let json = r#"{
  "schema_version": 1,
  "repository_id": 123456789,
  "revision": 42,
  "updated_at": "2026-12-17T16:24:47Z",
  "providers": {
    "coderabbit": {
      "cooldown_until": null,
      "cooldown_kind": null,
      "cooldown_reason": null,
      "exhausted_until": null,
      "exhausted_reason": null,
      "consecutive_timeouts": 0,
      "cleared_before_attempt": {},
      "dispatch_timestamps": ["2026-12-17T15:50:12Z", "2026-12-17T16:24:47Z"],
      "monthly_window_start": null,
      "monthly_count": 0,
      "last_dispatched_at": "2026-12-17T16:24:47Z",
      "last_succeeded_at": "2026-12-17T15:51:30Z"
    },
    "greptile": {
      "cooldown_until": null,
      "cooldown_kind": null,
      "cooldown_reason": null,
      "exhausted_until": null,
      "exhausted_reason": null,
      "consecutive_timeouts": 0,
      "cleared_before_attempt": {},
      "dispatch_timestamps": [],
      "monthly_window_start": "2026-12-01T00:00:00Z",
      "monthly_count": 12,
      "last_dispatched_at": null,
      "last_succeeded_at": null
    }
  },
  "pending_dispatches": {
    "128": {
      "attempt_id": "pr128-01234567-a1",
      "pr_number": 128,
      "sha": "0123456789abcdef0123456789abcdef01234567",
      "provider": "coderabbit",
      "provider_kind": "coderabbit",
      "trigger_mode": "comment",
      "attempt": 1,
      "status": "pending",
      "pr_author": "octocat",
      "dispatched_at": "2026-12-17T16:24:47Z",
      "first_in_progress_at": null,
      "trigger_comment_id": 2551009912,
      "charged_credits": 0,
      "reservation_settled": false
    }
  },
  "attempt_ledger": [
    {
      "pr_number": 128,
      "sha": "0123456789abcdef0123456789abcdef01234567",
      "last_attempt": 1,
      "attempted_providers": ["coderabbit"],
      "completed_provider": null,
      "exhausted_notified": false,
      "updated_at": "2026-12-17T16:24:47Z"
    }
  ]
}"#;

    let state = PrState::from_json_str(json).unwrap();
    assert_eq!(state.schema_version, PR_STATE_SCHEMA_VERSION);
    assert_eq!(state.repository_id, REPO_ID);
    assert_eq!(state.revision, 42);
    assert!(state.pending_dispatches.contains_key(&pr(128)));

    let compact = state.to_json_string().unwrap();
    assert!(!compact.contains('\n'));
    assert!(!compact.contains('\r'));
    // Empty author_cooldowns is omitted per skip_serializing_if.
    assert!(!compact.contains("author_cooldowns"));
    // Sample receipt stays near the measured ~377 B.
    let receipt_bytes = serde_json::to_vec(&state.pending_dispatches[&pr(128)])
        .unwrap()
        .len();
    assert!(
        (340..=410).contains(&receipt_bytes),
        "unexpected receipt byte count: {receipt_bytes}"
    );
    let reparsed = PrState::from_json_str(&compact).unwrap();
    assert_eq!(reparsed, state);
}

#[test]
fn pr_state_numeric_pr_keys_and_helpers_are_deterministic() {
    let now = utc(2026, 12, 17, 12, 0, 0);
    let mut state = PrState::empty_for_repo(REPO_ID, now);
    for num in [10u64, 2, 100] {
        let s = sha_n(num as usize);
        state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: pr(num),
            sha: s.clone(),
            last_attempt: 1,
            attempted_providers: vec![pname("coderabbit")],
            completed_provider: None,
            terminal_state: None,
            exhausted_notified: false,
            updated_at: now,
        });
        state.pending_dispatches.insert(
            pr(num),
            PendingReceipt {
                attempt_id: format_attempt_id(pr(num), &s, 1),
                pr_number: pr(num),
                sha: s,
                provider: pname("coderabbit"),
                provider_kind: ProviderKind::CodeRabbit,
                trigger_mode: TriggerMode::Comment,
                attempt: 1,
                status: AttemptStatus::Pending,
                pr_author: "octocat".to_owned(),
                dispatched_at: now,
                first_in_progress_at: None,
                trigger_comment_id: None,
                baseline_check_run_id: None,
                baseline_status_id: None,
                baseline_review_id: None,
                remote_review_id: None,
                charged_window_start: None,
                charged_credits: 0,
                reservation_settled: false,
            },
        );
    }
    let json = state.to_json_string().unwrap();
    let i2 = json.find("\"2\":{").unwrap();
    let i10 = json.find("\"10\":{").unwrap();
    let i100 = json.find("\"100\":{").unwrap();
    assert!(i2 < i10 && i10 < i100);
    assert_eq!(PrState::from_json_str(&json).unwrap(), state);

    // parse_ledger_key rejects non-canonical inputs.
    let s = sha("abcdef");
    assert_eq!(
        parse_ledger_key(&ledger_key(pr(7), &s)),
        Some((pr(7), s.clone()))
    );
    assert_eq!(parse_ledger_key(&format!("07:{s}")), None);
    assert_eq!(parse_ledger_key(&format!("+7:{s}")), None);
    assert_eq!(parse_ledger_key(&format!("0:{s}")), None);
    assert_eq!(parse_ledger_key("7:notasha"), None);
    assert_eq!(parse_ledger_key("7"), None);
}

#[test]
fn pr_state_rejects_invalid_schemas_and_never_leaks_secrets() {
    let unsupported = format!(r#"{{"schema_version":2,"future":"{SENTINEL}"}}"#);
    let err = PrState::from_json_str(&unsupported).unwrap_err();
    assert!(matches!(err, StateError::UnsupportedSchemaVersion(2)));
    assert_error_chain_redacts(&err, SENTINEL, "unsupported_schema");

    let valid_sha = "0123456789abcdef0123456789abcdef01234567";
    let valid_ledger = format!(
        r#"[{{"pr_number":1,"sha":"{valid_sha}","last_attempt":1,"attempted_providers":["p"],"completed_provider":null,"exhausted_notified":false,"updated_at":"2026-12-17T00:00:00Z"}}]"#
    );
    let valid_receipt = format!(
        r#"{{"attempt_id":"pr1-01234567-a1","pr_number":1,"sha":"{valid_sha}","provider":"p","provider_kind":"coderabbit","trigger_mode":"comment","attempt":1,"status":"pending","pr_author":"a","dispatched_at":"2026-12-17T00:00:00Z"}}"#
    );
    let over_160 = "a".repeat(MAX_STORED_REASON_LEN + 1);
    let bad_cases = [
        ("truncated", format!(r#"{{"schema_version":1,"x":"{SENTINEL}"#)),
        (
            "unknown_field",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{}},"attempt_ledger":[],"{SENTINEL}":1}}"#
            ),
        ),
        (
            "bad_provider_key",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{"{SENTINEL}":{{}}}},"pending_dispatches":{{}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "monthly_count_without_window",
            r#"{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{"p":{"monthly_count":1}},"pending_dispatches":{},"attempt_ledger":[]}"#.to_owned(),
        ),
        (
            "bad_monthly_window_day_29",
            r#"{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{"p":{"monthly_window_start":"2026-12-29T00:00:00Z","monthly_count":1}},"pending_dispatches":{},"attempt_ledger":[]}"#.to_owned(),
        ),
        (
            "cooldown_reason_without_until",
            r#"{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{"p":{"cooldown_reason":"rate_limited"}},"pending_dispatches":{},"attempt_ledger":[]}"#.to_owned(),
        ),
        (
            "exhausted_reason_without_until",
            r#"{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{"p":{"exhausted_reason":"CREDITS_EXHAUSTED"}},"pending_dispatches":{},"attempt_ledger":[]}"#.to_owned(),
        ),
        (
            "printable_secret_cooldown_reason",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{"p":{{"cooldown_until":"2026-12-18T00:00:00Z","cooldown_kind":"rate_limit","cooldown_reason":"Bearer {SENTINEL}"}}}},"pending_dispatches":{{}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "printable_secret_exhausted_reason",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{"p":{{"exhausted_until":"2026-12-18T00:00:00Z","exhausted_reason":"Bearer {SENTINEL}"}}}},"pending_dispatches":{{}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "printable_secret_author_cooldown_reason",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{"p":{{"author_cooldowns":{{"alice":{{"cooldown_until":"2026-12-18T00:00:00Z","reason":"Bearer {SENTINEL}"}}}}}}}},"pending_dispatches":{{}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "timeout_kind_with_rate_limit_reason",
            r#"{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{"p":{"cooldown_until":"2026-12-18T00:00:00Z","cooldown_kind":"timeout","cooldown_reason":"rate_limited"}},"pending_dispatches":{},"attempt_ledger":[]}"#.to_owned(),
        ),
        (
            "author_cooldown_with_timeout_reason",
            r#"{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{"p":{"author_cooldowns":{"alice":{"cooldown_until":"2026-12-18T00:00:00Z","reason":"timeout_breaker"}}}},"pending_dispatches":{},"attempt_ledger":[]}"#.to_owned(),
        ),
        (
            "reason_over_160",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{"p":{{"cooldown_until":"2026-12-18T00:00:00Z","cooldown_reason":"{over_160}"}}}},"pending_dispatches":{{}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "reason_control_char",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{"p":{{"cooldown_until":"2026-12-18T00:00:00Z","cooldown_reason":"bad\n{SENTINEL}"}}}},"pending_dispatches":{{}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "reason_non_ascii",
            r#"{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{"p":{"cooldown_until":"2026-12-18T00:00:00Z","cooldown_reason":"café"}},"pending_dispatches":{},"attempt_ledger":[]}"#.to_owned(),
        ),
        (
            "uppercase_author_cooldown",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{"p":{{"author_cooldowns":{{"{SENTINEL}":{{"cooldown_until":"2026-12-18T00:00:00Z","reason":"rate_limited"}}}}}}}},"pending_dispatches":{{}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "bad_cleared_key",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{"p":{{"cleared_before_attempt":{{"{SENTINEL}":1}}}}}},"pending_dispatches":{{}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "zero_cleared_watermark",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{"p":{{"cleared_before_attempt":{{"1:{valid_sha}":0}}}}}},"pending_dispatches":{{}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "zero_pr_key",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"0":{valid_receipt}}},"attempt_ledger":{valid_ledger}}}"#
            ),
        ),
        (
            "mismatched_pr_key",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"2":{valid_receipt}}},"attempt_ledger":{valid_ledger}}}"#
            ),
        ),
        (
            "bad_attempt_id",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{{"attempt_id":"{SENTINEL}","pr_number":1,"sha":"{valid_sha}","provider":"p","provider_kind":"coderabbit","trigger_mode":"comment","attempt":1,"status":"pending","pr_author":"a","dispatched_at":"2026-12-17T00:00:00Z"}}}},"attempt_ledger":{valid_ledger}}}"#
            ),
        ),
        (
            "attempt_zero",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{{"attempt_id":"pr1-01234567-a0","pr_number":1,"sha":"{valid_sha}","provider":"p","provider_kind":"coderabbit","trigger_mode":"comment","attempt":0,"status":"pending","pr_author":"a","dispatched_at":"2026-12-17T00:00:00Z"}}}},"attempt_ledger":{valid_ledger}}}"#
            ),
        ),
        (
            "local_provider_kind",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{{"attempt_id":"pr1-01234567-a1","pr_number":1,"sha":"{valid_sha}","provider":"p","provider_kind":"command","trigger_mode":"comment","attempt":1,"status":"pending","pr_author":"a","dispatched_at":"2026-12-17T00:00:00Z"}}}},"attempt_ledger":{valid_ledger}}}"#
            ),
        ),
        (
            "credits_without_window",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{{"attempt_id":"pr1-01234567-a1","pr_number":1,"sha":"{valid_sha}","provider":"p","provider_kind":"greptile","trigger_mode":"api","attempt":1,"status":"pending","pr_author":"a","dispatched_at":"2026-12-17T00:00:00Z","charged_credits":2}}}},"attempt_ledger":{valid_ledger}}}"#
            ),
        ),
        (
            "bad_remote_review_id",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{{"attempt_id":"pr1-01234567-a1","pr_number":1,"sha":"{valid_sha}","provider":"p","provider_kind":"greptile","trigger_mode":"api","attempt":1,"status":"pending","pr_author":"a","dispatched_at":"2026-12-17T00:00:00Z","remote_review_id":"bad {SENTINEL}"}}}},"attempt_ledger":{valid_ledger}}}"#
            ),
        ),
        (
            "pending_missing_ledger_entry",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{valid_receipt}}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "pending_attempt_exceeds_ledger_last_attempt",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{{"attempt_id":"pr1-01234567-a7","pr_number":1,"sha":"{valid_sha}","provider":"p","provider_kind":"coderabbit","trigger_mode":"comment","attempt":7,"status":"pending","pr_author":"a","dispatched_at":"2026-12-17T00:00:00Z"}}}},"attempt_ledger":{valid_ledger}}}"#
            ),
        ),
        (
            "pending_provider_missing_from_attempted",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{valid_receipt}}},"attempt_ledger":[{{"pr_number":1,"sha":"{valid_sha}","last_attempt":1,"attempted_providers":["other"],"completed_provider":null,"exhausted_notified":false,"updated_at":"2026-12-17T00:00:00Z"}}]}}"#
            ),
        ),
        (
            "pending_coexists_with_completed_ledger",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{valid_receipt}}},"attempt_ledger":[{{"pr_number":1,"sha":"{valid_sha}","last_attempt":1,"attempted_providers":["p"],"completed_provider":"p","exhausted_notified":false,"updated_at":"2026-12-17T00:00:00Z"}}]}}"#
            ),
        ),
        (
            "pending_coexists_with_terminal_ledger",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{valid_receipt}}},"attempt_ledger":[{{"pr_number":1,"sha":"{valid_sha}","last_attempt":1,"attempted_providers":["p"],"completed_provider":null,"terminal_state":"uncertain","exhausted_notified":false,"updated_at":"2026-12-17T00:00:00Z"}}]}}"#
            ),
        ),
        (
            "duplicate_pending_map_key",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{"1":{valid_receipt},"1":{valid_receipt}}},"attempt_ledger":{valid_ledger}}}"#
            ),
        ),
        (
            "duplicate_providers_map_key",
            r#"{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{"p":{},"p":{}},"pending_dispatches":{},"attempt_ledger":[]}"#.to_owned(),
        ),
        (
            "duplicate_author_cooldowns_map_key",
            r#"{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{"p":{"author_cooldowns":{"alice":{"cooldown_until":"2026-12-18T00:00:00Z","reason":"rate_limited"},"alice":{"cooldown_until":"2026-12-19T00:00:00Z","reason":"rate_limited"}}}},"pending_dispatches":{},"attempt_ledger":[]}"#.to_owned(),
        ),
        (
            "duplicate_cleared_before_attempt_map_key",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{"p":{{"cleared_before_attempt":{{"1:{valid_sha}":1,"1:{valid_sha}":2}}}}}},"pending_dispatches":{{}},"attempt_ledger":[]}}"#
            ),
        ),
        (
            "duplicate_ledger_entry",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{}},"attempt_ledger":[{{"pr_number":1,"sha":"{valid_sha}","last_attempt":1,"attempted_providers":["p"],"completed_provider":null,"exhausted_notified":false,"updated_at":"2026-12-17T00:00:00Z"}},{{"pr_number":1,"sha":"{valid_sha}","last_attempt":2,"attempted_providers":["p"],"completed_provider":null,"exhausted_notified":false,"updated_at":"2026-12-17T00:01:00Z"}}]}}"#
            ),
        ),
        (
            "duplicate_attempted_provider",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{}},"attempt_ledger":[{{"pr_number":1,"sha":"{valid_sha}","last_attempt":2,"attempted_providers":["p","p"],"completed_provider":null,"exhausted_notified":false,"updated_at":"2026-12-17T00:00:00Z"}}]}}"#
            ),
        ),
        (
            "ledger_completed_and_terminal",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{}},"attempt_ledger":[{{"pr_number":1,"sha":"{valid_sha}","last_attempt":1,"attempted_providers":["p"],"completed_provider":"p","terminal_state":"no_op","exhausted_notified":false,"updated_at":"2026-12-17T00:00:00Z"}}]}}"#
            ),
        ),
        (
            "ledger_last_attempt_zero_with_provider",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{}},"attempt_ledger":[{{"pr_number":1,"sha":"{valid_sha}","last_attempt":0,"attempted_providers":["p"],"completed_provider":null,"exhausted_notified":false,"updated_at":"2026-12-17T00:00:00Z"}}]}}"#
            ),
        ),
        (
            "ledger_last_attempt_zero_with_terminal",
            format!(
                r#"{{"schema_version":1,"repository_id":1,"revision":0,"updated_at":"2026-12-17T00:00:00Z","providers":{{}},"pending_dispatches":{{}},"attempt_ledger":[{{"pr_number":1,"sha":"{valid_sha}","last_attempt":0,"attempted_providers":[],"completed_provider":null,"terminal_state":"uncertain","exhausted_notified":false,"updated_at":"2026-12-17T00:00:00Z"}}]}}"#
            ),
        ),
    ];

    for (label, raw) in bad_cases {
        let err = PrState::from_json_str(&raw)
            .expect_err(&format!("expected error for case {label}: {raw}"));
        assert!(
            matches!(err, StateError::Serialize { .. }),
            "{label}: {err:?}"
        );
        assert_eq!(err.exit_code(), 1);
        assert!(err.source().is_none(), "{label} retained source error");
        assert_error_chain_redacts(&err, SENTINEL, label);
    }
}

struct SecretEnv(BTreeMap<String, String>);

impl EnvLookup for SecretEnv {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key).cloned()
    }

    fn vars_with_prefix(&self, prefix: &str) -> BTreeMap<String, String> {
        self.0
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

#[test]
fn transitions_and_runtime_never_leak_secrets_into_state_or_debug() {
    let env = SecretEnv(BTreeMap::from([(
        "GREPTILE_API_KEY".to_owned(),
        SENTINEL.to_owned(),
    )]));
    let gh_cfg = secondchair::github::client::GitHubClientConfig::default()
        .validate()
        .unwrap();
    let rt = PrRuntime {
        github_read: Arc::new(
            secondchair::github::client::GitHubReadHttpClient::new(
                &gh_cfg,
                &format!("ghs-{SENTINEL}"),
            )
            .unwrap(),
        ),
        github_write: Arc::new(
            secondchair::github::client::GitHubWriteHttpClient::new(
                &gh_cfg,
                &format!("ghp-{SENTINEL}"),
            )
            .unwrap(),
        ),
        http: secondchair::github::client::build_default_http_client().unwrap(),
        env: Arc::new(env),
    };
    let debug = format!("{rt:?}");
    assert!(!debug.contains(SENTINEL));
    assert!(debug.contains("[REDACTED]"));

    let now = utc(2026, 12, 17, 12, 0, 0);
    let cr = coderabbit_policy();
    let gr = greptile_policy(Some(10), 1);
    let cfg = configured(&[cr.clone(), gr.clone()]);
    let routing = RoutingPolicy::default();
    let comp = CompactionConfig::default();
    let c = ctx(&cfg, &routing, &comp, now, false);

    let s0 = PrState::empty(now);
    let (s1, r1) = submit_and_commit(&s0, 1, sha("a1"), "Alice", &cr, &c);
    let raw_qd = AttemptDisposition::QuotaDenied {
        retry_after: Some(Duration::from_secs(600)),
        scope: LimitScope::RollingWindow,
        reason: format!("Bearer {SENTINEL} rate limit"),
    };
    let upd_qd = apply_trigger_result(
        &s1,
        pr(1),
        r1.target(),
        &TriggerResult::Rejected(raw_qd.clone()),
        &cr,
        &c,
    )
    .unwrap();
    // Full StateUpdate Debug (including outcome) must never leak the sentinel.
    assert!(
        !format!("{upd_qd:?}").contains(SENTINEL),
        "sentinel leaked in StateUpdate Debug: {upd_qd:?}"
    );
    let s2 = upd_qd.next_state.unwrap();

    let (s3, r2) = submit_and_commit(&s2, 1, sha("a1"), "Alice", &gr, &c);
    let upd_cfg = apply_trigger_result(
        &s3,
        pr(1),
        r2.target(),
        &TriggerResult::Rejected(AttemptDisposition::ConfigError {
            reason: format!("invalid token {SENTINEL}"),
            billing_inactive: true,
        }),
        &gr,
        &c,
    )
    .unwrap();
    assert!(!format!("{upd_cfg:?}").contains(SENTINEL));
    let s4 = upd_cfg.next_state.unwrap();

    // Direct Debug + Serialize on every AttemptDisposition variant and TriggerResult/ProbeVerdict/RemotePollState/ReconcileEvent.
    let raw_dispositions = [
        AttemptDisposition::Succeeded {
            evidence: format!("token={SENTINEL}"),
            billable_credits: Some(1),
        },
        AttemptDisposition::NoOp {
            reason: format!("token={SENTINEL}"),
        },
        AttemptDisposition::Ineligible {
            reason: format!("token={SENTINEL}"),
        },
        AttemptDisposition::TransientFailure {
            reason: format!("token={SENTINEL}"),
        },
        AttemptDisposition::ConfigError {
            reason: format!("token={SENTINEL}"),
            billing_inactive: false,
        },
        AttemptDisposition::ConfigError {
            reason: format!("token={SENTINEL}"),
            billing_inactive: true,
        },
        raw_qd,
        AttemptDisposition::Uncertain {
            reason: format!("token={SENTINEL}"),
        },
    ];
    for disp in &raw_dispositions {
        assert!(!format!("{disp:?}").contains(SENTINEL), "disp Debug leaked");
        assert!(
            !serde_json::to_string(disp).unwrap().contains(SENTINEL),
            "disp JSON leaked"
        );
        // Reconcile output (Debug + serialized JSON settlement) also stays clean.
        let rec = reconcile_pending(
            &s1,
            pr(1),
            r1.target(),
            &ReconcileEvent::Probed {
                verdict: ProbeVerdict::Resolved(disp.clone()),
                incomplete_evidence_reason: None,
            },
            Some(&cr),
            &c,
        )
        .unwrap();
        assert!(!format!("{rec:?}").contains(SENTINEL));
        let rec_json = serde_json::to_string(&rec.outcome.settlement).unwrap();
        assert!(
            !rec_json.contains(SENTINEL),
            "settlement JSON leaked: {rec_json}"
        );
        if let ReconcileSettlement::Resolved { disposition, .. } = &rec.outcome.settlement {
            assert_eq!(disposition, &disp.sanitized());
        } else {
            panic!(
                "expected Resolved settlement, got {:?}",
                rec.outcome.settlement
            );
        }
    }
    let raw_amb = TriggerResult::Ambiguous {
        reason: format!("Bearer {SENTINEL}"),
    };
    assert!(!format!("{raw_amb:?}").contains(SENTINEL));
    let raw_poll = RemotePollState::FailedTransient(format!("Bearer {SENTINEL}"));
    assert!(!format!("{raw_poll:?}").contains(SENTINEL));
    let raw_ip_ev = ReconcileEvent::Probed {
        verdict: ProbeVerdict::InProgress {
            evidence: format!("Bearer {SENTINEL}"),
        },
        incomplete_evidence_reason: Some(format!("Bearer {SENTINEL}")),
    };
    assert!(!format!("{raw_ip_ev:?}").contains(SENTINEL));
    let rec_ip = reconcile_pending(&s1, pr(1), r1.target(), &raw_ip_ev, Some(&cr), &c).unwrap();
    assert!(
        !serde_json::to_string(&rec_ip.outcome.settlement)
            .unwrap()
            .contains(SENTINEL)
    );
    assert!(matches!(
        rec_ip.outcome.settlement,
        ReconcileSettlement::InProgress { ref evidence, .. } if evidence == "in_progress"
    ));
    let s1_pend = rec_ip.next_state.unwrap();
    // Waiting with raw sentinel in incomplete_evidence_reason at +300s -> DeferredPollIncomplete, sanitized.
    let s1_raw_pend = apply_trigger_result(
        &s1,
        pr(1),
        r1.target(),
        &TriggerResult::Accepted {
            trigger_comment_id: Some(1),
            dispatched_at_override: None,
            remote_review_id: None,
        },
        &cr,
        &c,
    )
    .unwrap()
    .next_state
    .unwrap();
    let rec_def = reconcile_pending(
        &s1_raw_pend,
        pr(1),
        s1_pend.pending_dispatches[&pr(1)].target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Waiting,
            incomplete_evidence_reason: Some(format!("Bearer {SENTINEL}")),
        },
        Some(&cr),
        &ctx(&cfg, &routing, &comp, now + TimeDelta::seconds(300), false),
    )
    .unwrap();
    let def_json = serde_json::to_string(&rec_def.outcome.settlement).unwrap();
    assert!(
        !def_json.contains(SENTINEL),
        "deferred JSON leaked: {def_json}"
    );
    assert!(matches!(
        rec_def.outcome.settlement,
        ReconcileSettlement::DeferredPollIncomplete { ref reason, .. } if reason == "incomplete_evidence"
    ));

    let json = s4.to_json_string().unwrap();
    assert!(
        !json.contains(SENTINEL),
        "sentinel leaked into PrState: {json}"
    );
    assert_eq!(
        s4.providers[&pname("coderabbit")].author_cooldowns["alice"].reason,
        "rate_limited"
    );
    assert_eq!(
        s4.providers[&pname("greptile")].exhausted_reason.as_deref(),
        Some("billing_inactive")
    );
    // `billing_denied` round-trips as an allowlisted exhausted reason.
    assert!(secondchair::pr::state::is_allowlisted_exhausted_reason(
        "billing_denied"
    ));
    let bd_state = PrState::empty(now);
    let (bd_state, bd_receipt) = submit_and_commit(&bd_state, 3, sha("c3"), "carol", &gr, &c);
    let bd_state = apply_trigger_result(
        &bd_state,
        pr(3),
        bd_receipt.target(),
        &TriggerResult::Rejected(AttemptDisposition::ConfigError {
            reason: "billing_denied".to_owned(),
            billing_inactive: true,
        }),
        &gr,
        &c,
    )
    .unwrap()
    .next_state
    .unwrap();
    let bd_roundtrip = PrState::from_json_str(&bd_state.to_json_string().unwrap()).unwrap();
    assert_eq!(
        bd_roundtrip.providers[&pname("greptile")]
            .exhausted_reason
            .as_deref(),
        Some("billing_denied")
    );
    // Allowlisted vendor enum strings pass through verbatim.
    let s5 = PrState::empty(now);
    let (s6, r3) = submit_and_commit(&s5, 2, sha("b2"), "bob", &gr, &c);
    let s7 = apply_trigger_result(
        &s6,
        pr(2),
        r3.target(),
        &TriggerResult::Rejected(AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::BillingCycle,
            reason: "CREDITS_EXHAUSTED".to_owned(),
        }),
        &gr,
        &c,
    )
    .unwrap()
    .next_state
    .unwrap();
    assert_eq!(
        s7.providers[&pname("greptile")].exhausted_reason.as_deref(),
        Some("CREDITS_EXHAUSTED")
    );

    // sanitize_stored_reason strips control chars / non-ASCII and clamps to 160.
    let sanitized =
        sanitize_stored_reason(&format!("hi\t\nthere 🚀 {}", "x".repeat(300)), "fallback");
    assert_eq!(sanitized.len(), MAX_STORED_REASON_LEN);
    assert!(sanitized.starts_with("hi there "));
    assert!(sanitized.bytes().all(|b| (0x20..=0x7E).contains(&b)));
    assert_eq!(sanitize_stored_reason("  \n\t🚀 ", "fallback"), "fallback");
}

#[test]
fn report_enums_and_pr_evidence_incomplete_check_behave_as_specified() {
    let now = utc(2026, 12, 17, 12, 0, 0);
    let mut ev = empty_evidence(sha("aa"), now);
    ev.issue_comments = Some(PagedResult {
        items: Vec::new(),
        truncated: true,
    });
    ev.remote_poll = RemotePollState::Ok(RemotePollPayload {
        status: "COMPLETED".to_owned(),
        ..RemotePollPayload::default()
    });

    // Greptile only declares remote_poll: truncated comments must NOT mark it incomplete.
    let remote_only = EvidenceRequirements {
        remote_poll: true,
        ..EvidenceRequirements::default()
    };
    assert_eq!(ev.incomplete_reason(&remote_only), None);
    assert!(!ev.has_incomplete_source(&remote_only));

    // CodeRabbit declares issue_comments: truncated comments mark it incomplete.
    let comment_req = EvidenceRequirements {
        issue_comments: true,
        ..EvidenceRequirements::default()
    };
    assert_eq!(
        ev.incomplete_reason(&comment_req),
        Some("issue_comments_truncated")
    );

    // Missing required source or FailedTransient remote poll marks incomplete.
    assert_eq!(
        ev.incomplete_reason(&EvidenceRequirements {
            check_runs: true,
            ..EvidenceRequirements::default()
        }),
        Some("check_runs_missing")
    );
    ev.remote_poll = RemotePollState::FailedTransient("503".to_owned());
    assert_eq!(
        ev.incomplete_reason(&remote_only),
        Some("remote_poll_failed_transient")
    );

    // Smoke-check report enum serialization tags from 01 §3.4.
    let report = DispatchReport::Skipped {
        pr_number: pr(1),
        reason: "draft".to_owned(),
    };
    assert!(
        serde_json::to_string(&report)
            .unwrap()
            .contains(r#""action":"skipped""#)
    );
    let batch = ReconcileBatchReport {
        results: vec![ReconcileOutcome {
            settlement: ReconcileSettlement::NoPending,
            cascade: None,
        }],
        errors: vec![ReconcileItemError {
            pr_number: pr(2),
            provider: None,
            message: "transient".to_owned(),
        }],
    };
    assert!(
        serde_json::to_string(&batch)
            .unwrap()
            .contains(r#""settlement":"no_pending""#)
    );
}

// ============================================================================
// 2. Complete 01 §4 transition table (all 22 rows)
// ============================================================================

#[test]
fn transition_rows_1_to_8_submitting_and_trigger_results() {
    let t0 = utc(2026, 12, 17, 12, 0, 0)
        .with_nanosecond(500_000_000)
        .unwrap();
    let t0_sec = utc(2026, 12, 17, 12, 0, 0);
    let dec1 = utc(2026, 12, 1, 0, 0, 0);
    let jan1 = utc(2027, 1, 1, 0, 0, 0);

    let cr = coderabbit_policy();
    let gr = greptile_policy(Some(10), 2);
    let cfg = configured(&[cr.clone(), gr.clone()]);
    let routing = RoutingPolicy::default();
    let comp = CompactionConfig::default();

    let s0 = PrState::empty(t0);

    // Row 1: save(Submitting) fails (BudgetExceeded) -> not reserved, no vendor call.
    let tiny = CompactionConfig {
        max_bytes: 200,
        reserve_headroom_bytes: 0,
        ..CompactionConfig::default()
    };
    let err = begin_submit(
        &s0,
        &submit_req(1, sha("11"), "Alice", false),
        &gr,
        &ctx(&cfg, &routing, &tiny, t0, false),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        StateError::BudgetExceeded { max_bytes: 200, .. }
    ));
    assert_eq!(s0.revision, 0);
    assert!(s0.providers.is_empty());

    // Row 2: save(Submitting) succeeds -> Submitting, reserves once, whole-second timestamp.
    let c0 = ctx(&cfg, &routing, &comp, t0, false);
    let (s_sub, r_sub) = submit_and_commit(&s0, 1, sha("11"), "Alice", &gr, &c0);
    assert_eq!(s_sub.revision, 1);
    assert_eq!(s_sub.repository_id, REPO_ID);
    assert_eq!(r_sub.status, AttemptStatus::Submitting);
    assert_eq!(r_sub.attempt, 1);
    assert_eq!(r_sub.attempt_id, "pr1-11000000-a1");
    assert_eq!(r_sub.pr_author, "alice");
    assert_eq!(r_sub.dispatched_at, t0_sec);
    assert_eq!(r_sub.charged_credits, 2);
    assert_eq!(r_sub.charged_window_start, Some(dec1));
    assert!(!r_sub.reservation_settled);
    assert_eq!(
        s_sub.providers[&pname("greptile")].dispatch_timestamps,
        vec![t0_sec]
    );
    assert_eq!(s_sub.providers[&pname("greptile")].monthly_count, 2);

    // Row 3: Submitting -> Accepted (with dispatched_at_override) -> Pending, timestamp realigned (no 2nd debit).
    let override_ts = utc(2026, 12, 17, 12, 0, 3);
    let upd_acc = apply_trigger_result(
        &s_sub,
        pr(1),
        r_sub.target(),
        &TriggerResult::Accepted {
            trigger_comment_id: Some(777),
            dispatched_at_override: Some(override_ts),
            remote_review_id: Some("rev-123".to_owned()),
        },
        &gr,
        &c0,
    )
    .unwrap();
    assert!(!upd_acc.outcome.should_cascade());
    let s_pend = upd_acc.next_state.unwrap();
    assert_eq!(
        s_pend.pending_dispatches[&pr(1)].status,
        AttemptStatus::Pending
    );
    assert_eq!(
        s_pend.pending_dispatches[&pr(1)].trigger_comment_id,
        Some(777)
    );
    assert_eq!(
        s_pend.pending_dispatches[&pr(1)]
            .remote_review_id
            .as_deref(),
        Some("rev-123")
    );
    assert_eq!(s_pend.pending_dispatches[&pr(1)].dispatched_at, override_ts);
    assert_eq!(
        s_pend.providers[&pname("greptile")].dispatch_timestamps,
        vec![override_ts]
    );
    assert_eq!(s_pend.providers[&pname("greptile")].monthly_count, 2);

    // Row 4: Submitting -> Accepted, runner crashes before save() -> persisted stays Submitting with reservation intact.
    assert_eq!(
        s_sub.pending_dispatches[&pr(1)].status,
        AttemptStatus::Submitting
    );
    assert_eq!(s_sub.providers[&pname("greptile")].monthly_count, 2);

    // Row 5: Submitting -> Ambiguous -> Unconfirmed, keep reservation, no cascade.
    let upd_amb = apply_trigger_result(
        &s_sub,
        pr(1),
        r_sub.target(),
        &TriggerResult::Ambiguous {
            reason: "502 bad gateway".to_owned(),
        },
        &gr,
        &c0,
    )
    .unwrap();
    assert!(!upd_amb.outcome.should_cascade());
    let s_unc = upd_amb.next_state.unwrap();
    assert_eq!(
        s_unc.pending_dispatches[&pr(1)].status,
        AttemptStatus::Unconfirmed
    );
    assert_eq!(s_unc.providers[&pname("greptile")].monthly_count, 2);

    // Row 6a: Submitting -> Rejected(QuotaDenied, BillingCycle) -> removed, refund, exhausted_until, cascade.
    let upd_qd_bc = apply_trigger_result(
        &s_sub,
        pr(1),
        r_sub.target(),
        &TriggerResult::Rejected(AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::BillingCycle,
            reason: "CREDITS_EXHAUSTED".to_owned(),
        }),
        &gr,
        &c0,
    )
    .unwrap();
    assert!(upd_qd_bc.outcome.should_cascade());
    let s_qd_bc = upd_qd_bc.next_state.unwrap();
    assert!(s_qd_bc.pending_dispatches.is_empty());
    assert!(
        s_qd_bc.providers[&pname("greptile")]
            .dispatch_timestamps
            .is_empty()
    );
    assert_eq!(s_qd_bc.providers[&pname("greptile")].monthly_count, 0);
    assert_eq!(
        s_qd_bc.providers[&pname("greptile")].exhausted_until,
        Some(jan1)
    );
    assert_eq!(s_qd_bc.providers[&pname("greptile")].cooldown_until, None);

    // Row 6b: Submitting -> Rejected(QuotaDenied, RollingWindow, ProviderAuthor) -> per-author cooldown only.
    let (s_cr_sub, r_cr) = submit_and_commit(&s0, 1, sha("11"), "Alice", &cr, &c0);
    let upd_qd_auth = apply_trigger_result(
        &s_cr_sub,
        pr(1),
        r_cr.target(),
        &TriggerResult::Rejected(AttemptDisposition::QuotaDenied {
            retry_after: Some(Duration::from_secs(900)),
            scope: LimitScope::RollingWindow,
            reason: "rate_limited".to_owned(),
        }),
        &cr,
        &c0,
    )
    .unwrap();
    assert!(upd_qd_auth.outcome.should_cascade());
    let s_qd_auth = upd_qd_auth.next_state.unwrap();
    let cr_state = &s_qd_auth.providers[&pname("coderabbit")];
    assert_eq!(cr_state.cooldown_until, None);
    assert_eq!(
        cr_state.author_cooldowns["alice"].cooldown_until,
        t0_sec + TimeDelta::seconds(900)
    );
    assert!(!cr_state.author_cooldowns.contains_key("bob"));
    // Bob is still ready; Alice is skipped.
    let plan_bob = select_dispatch_candidate(
        &s_qd_auth,
        &DispatchRequest {
            repository_id: REPO_ID,
            pr_number: pr(2),
            head_sha: sha("22"),
            pr_author: "Bob".to_owned(),
            manual: false,
        },
        std::slice::from_ref(&cr),
        &routing,
        t0_sec,
    )
    .unwrap();
    assert!(matches!(plan_bob, DispatchPlan::Selected { .. }));
    let plan_alice = select_dispatch_candidate(
        &s_qd_auth,
        &DispatchRequest {
            repository_id: REPO_ID,
            pr_number: pr(2),
            head_sha: sha("22"),
            pr_author: "alice".to_owned(),
            manual: false,
        },
        std::slice::from_ref(&cr),
        &routing,
        t0_sec,
    )
    .unwrap();
    assert!(matches!(
        plan_alice,
        DispatchPlan::AllExhausted { ref skipped, .. }
            if matches!(skipped[0].reason, PrSkipReason::AuthorCooldown { .. })
    ));

    // Row 6c: BillingCycle on ProviderAuthor stays provider-wide (NOT author_cooldowns).
    let upd_cr_bc = apply_trigger_result(
        &s_cr_sub,
        pr(1),
        r_cr.target(),
        &TriggerResult::Rejected(AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::BillingCycle,
            reason: "billing_cycle_exhausted".to_owned(),
        }),
        &cr,
        &c0,
    )
    .unwrap();
    let s_cr_bc = upd_cr_bc.next_state.unwrap();
    assert!(
        s_cr_bc.providers[&pname("coderabbit")]
            .author_cooldowns
            .is_empty()
    );
    assert!(
        s_cr_bc.providers[&pname("coderabbit")]
            .exhausted_until
            .is_some()
    );

    // Row 6d: RollingWindow on Provider scope sets provider-wide cooldown_until.
    let upd_gr_rl = apply_trigger_result(
        &s_sub,
        pr(1),
        r_sub.target(),
        &TriggerResult::Rejected(AttemptDisposition::QuotaDenied {
            retry_after: Some(Duration::from_secs(120)),
            scope: LimitScope::RollingWindow,
            reason: "rate_limited".to_owned(),
        }),
        &gr,
        &c0,
    )
    .unwrap()
    .next_state
    .unwrap();
    assert_eq!(
        upd_gr_rl.providers[&pname("greptile")].cooldown_kind,
        Some(CooldownKind::RateLimit)
    );
    assert_eq!(
        upd_gr_rl.providers[&pname("greptile")].cooldown_until,
        Some(t0_sec + TimeDelta::seconds(120))
    );

    // Row 7: Submitting -> Rejected(NoOp) -> removed, refund, NO breaker, NO cascade.
    let upd_noop = apply_trigger_result(
        &s_sub,
        pr(1),
        r_sub.target(),
        &TriggerResult::Rejected(AttemptDisposition::NoOp {
            reason: "NO_REVIEWABLE_FILES".to_owned(),
        }),
        &gr,
        &c0,
    )
    .unwrap();
    assert!(!upd_noop.outcome.should_cascade());
    let s_noop = upd_noop.next_state.unwrap();
    assert!(s_noop.pending_dispatches.is_empty());
    assert_eq!(s_noop.providers[&pname("greptile")].monthly_count, 0);
    assert!(
        s_noop.providers[&pname("greptile")]
            .dispatch_timestamps
            .is_empty()
    );
    assert_eq!(s_noop.providers[&pname("greptile")].cooldown_until, None);
    assert_eq!(s_noop.providers[&pname("greptile")].exhausted_until, None);

    // Row 8: Submitting -> Rejected(Ineligible | TransientFailure | ConfigError { billing_inactive: false | true }).
    for (disp, expect_exhausted) in [
        (
            AttemptDisposition::Ineligible {
                reason: "AUTHOR_NOT_COVERED".to_owned(),
            },
            false,
        ),
        (
            AttemptDisposition::TransientFailure {
                reason: "connect_error".to_owned(),
            },
            false,
        ),
        (
            AttemptDisposition::ConfigError {
                reason: "missing_env".to_owned(),
                billing_inactive: false,
            },
            false,
        ),
        (
            AttemptDisposition::ConfigError {
                reason: "SUBSCRIPTION_UNPAID".to_owned(),
                billing_inactive: true,
            },
            true,
        ),
    ] {
        let upd = apply_trigger_result(
            &s_sub,
            pr(1),
            r_sub.target(),
            &TriggerResult::Rejected(disp),
            &gr,
            &c0,
        )
        .unwrap();
        assert!(upd.outcome.should_cascade());
        let st = upd.next_state.unwrap();
        assert!(st.pending_dispatches.is_empty());
        assert_eq!(st.providers[&pname("greptile")].monthly_count, 0);
        assert!(
            st.providers[&pname("greptile")]
                .dispatch_timestamps
                .is_empty()
        );
        assert_eq!(
            st.providers[&pname("greptile")].exhausted_until.is_some(),
            expect_exhausted
        );
    }

    // Stale trigger result replay is a strict no-op (no double refund).
    let stale = apply_trigger_result(
        &s_qd_bc,
        pr(1),
        r_sub.target(),
        &TriggerResult::Rejected(AttemptDisposition::TransientFailure {
            reason: "retry".to_owned(),
        }),
        &gr,
        &c0,
    )
    .unwrap();
    assert_eq!(stale.next_state, None);
    assert_eq!(stale.outcome, TriggerTransition::NoOpStaleReceipt);
}

#[test]
fn transition_rows_9_to_12_submitting_and_unconfirmed_reconcile() {
    let t0 = utc(2026, 12, 17, 12, 0, 0);
    let gr = greptile_policy(Some(10), 2);
    let cfg = configured(std::slice::from_ref(&gr));
    let routing = RoutingPolicy {
        timeout_seconds: 300,
        hard_timeout_seconds: 900,
        ..RoutingPolicy::default()
    };
    let comp = CompactionConfig::default();

    let s0 = PrState::empty(t0);
    let (s_sub, r_sub) = submit_and_commit(
        &s0,
        1,
        sha("11"),
        "alice",
        &gr,
        &ctx(&cfg, &routing, &comp, t0, false),
    );
    let s_unc = apply_trigger_result(
        &s_sub,
        pr(1),
        r_sub.target(),
        &TriggerResult::Ambiguous {
            reason: "timeout".to_owned(),
        },
        &gr,
        &ctx(&cfg, &routing, &comp, t0, false),
    )
    .unwrap()
    .next_state
    .unwrap();

    for (label, base) in [("submitting", &s_sub), ("unconfirmed", &s_unc)] {
        // Row 9: TrustedMarkerFound -> Pending, keep reservation (no second debit), no cascade.
        let marker_ts = t0 + TimeDelta::seconds(5);
        let upd_m = reconcile_pending(
            base,
            pr(1),
            r_sub.target(),
            &ReconcileEvent::TrustedMarkerFound {
                comment_id: 999,
                created_at: marker_ts,
            },
            Some(&gr),
            &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(60), false),
        )
        .unwrap();
        assert!(!upd_m.outcome.should_cascade, "{label}");
        assert!(matches!(
            upd_m.outcome.settlement,
            ReconcileSettlement::Adopted { .. }
        ));
        let st_m = upd_m.next_state.unwrap();
        assert_eq!(
            st_m.pending_dispatches[&pr(1)].status,
            AttemptStatus::Pending
        );
        assert_eq!(
            st_m.pending_dispatches[&pr(1)].trigger_comment_id,
            Some(999)
        );
        assert_eq!(
            st_m.providers[&pname("greptile")].dispatch_timestamps,
            vec![marker_ts]
        );
        assert_eq!(st_m.providers[&pname("greptile")].monthly_count, 2);

        // Row 10: probe() -> InProgress -> Pending + first_in_progress_at = now, no cascade.
        let t_ip = t0 + TimeDelta::seconds(120);
        let upd_ip = reconcile_pending(
            base,
            pr(1),
            r_sub.target(),
            &ReconcileEvent::Probed {
                verdict: ProbeVerdict::InProgress {
                    evidence: "check_run".to_owned(),
                },
                incomplete_evidence_reason: None,
            },
            Some(&gr),
            &ctx(&cfg, &routing, &comp, t_ip, false),
        )
        .unwrap();
        assert!(!upd_ip.outcome.should_cascade, "{label}");
        let st_ip = upd_ip.next_state.unwrap();
        assert_eq!(
            st_ip.pending_dispatches[&pr(1)].status,
            AttemptStatus::Pending
        );
        assert_eq!(
            st_ip.pending_dispatches[&pr(1)].first_in_progress_at,
            Some(t_ip)
        );

        // Row 11: probe() -> Resolved(Succeeded) applies Pending row (settles billable_credits, completes ledger).
        let upd_ok = reconcile_pending(
            base,
            pr(1),
            r_sub.target(),
            &ReconcileEvent::Probed {
                verdict: ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                    evidence: "completed".to_owned(),
                    billable_credits: Some(3),
                }),
                incomplete_evidence_reason: None,
            },
            Some(&gr),
            &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(180), false),
        )
        .unwrap();
        assert!(!upd_ok.outcome.should_cascade, "{label}");
        let st_ok = upd_ok.next_state.unwrap();
        assert!(st_ok.pending_dispatches.is_empty());
        assert_eq!(st_ok.providers[&pname("greptile")].monthly_count, 3);
        assert_eq!(
            st_ok
                .ledger_entry(pr(1), &sha("11"))
                .unwrap()
                .completed_provider,
            Some(pname("greptile"))
        );

        // Row 11 (cascade case): probe() -> Resolved(QuotaDenied) refunds and cascades.
        let upd_qd = reconcile_pending(
            base,
            pr(1),
            r_sub.target(),
            &ReconcileEvent::Probed {
                verdict: ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                    retry_after: Some(Duration::from_secs(600)),
                    scope: LimitScope::RollingWindow,
                    reason: "rate_limited".to_owned(),
                }),
                incomplete_evidence_reason: None,
            },
            Some(&gr),
            &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(180), false),
        )
        .unwrap();
        assert!(upd_qd.outcome.should_cascade, "{label}");
        assert_eq!(
            upd_qd.next_state.unwrap().providers[&pname("greptile")].monthly_count,
            0
        );

        // Within provider_timeout (299s): stays Waiting, no write.
        let upd_wait = reconcile_pending(
            base,
            pr(1),
            r_sub.target(),
            &ReconcileEvent::Probed {
                verdict: ProbeVerdict::Waiting,
                incomplete_evidence_reason: None,
            },
            Some(&gr),
            &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(299), false),
        )
        .unwrap();
        assert_eq!(upd_wait.next_state, None, "{label}");
        assert!(!upd_wait.outcome.should_cascade);

        // Row 12: Waiting past provider_timeout (300s) -> removed as Uncertain, KEEP reservation, NO breaker, NO cascade.
        let upd_to = reconcile_pending(
            base,
            pr(1),
            r_sub.target(),
            &ReconcileEvent::Probed {
                verdict: ProbeVerdict::Waiting,
                incomplete_evidence_reason: Some("issue_comments_truncated".to_owned()),
            },
            Some(&gr),
            &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(300), false),
        )
        .unwrap();
        assert!(!upd_to.outcome.should_cascade, "{label}");
        assert!(matches!(
            upd_to.outcome.settlement,
            ReconcileSettlement::Resolved {
                disposition: AttemptDisposition::Uncertain { .. },
                ..
            }
        ));
        let st_to = upd_to.next_state.unwrap();
        assert!(st_to.pending_dispatches.is_empty());
        assert_eq!(st_to.providers[&pname("greptile")].monthly_count, 2);
        assert_eq!(st_to.providers[&pname("greptile")].consecutive_timeouts, 0);
        assert_eq!(st_to.providers[&pname("greptile")].cooldown_until, None);
    }
}

#[test]
fn transition_rows_13_to_22_pending_reconcile_and_timeout_escalation() {
    let t0 = utc(2026, 12, 17, 12, 0, 0);
    let gr = greptile_policy(Some(20), 2);
    let cfg = configured(std::slice::from_ref(&gr));
    let routing = RoutingPolicy {
        timeout_seconds: 300,
        hard_timeout_seconds: 900,
        timeout_breaker_threshold: 3,
        timeout_cooldown_minutes: 30,
        ..RoutingPolicy::default()
    };
    let comp = CompactionConfig::default();

    let s0 = PrState::empty(t0);
    let (s_sub, r_sub) = submit_and_commit(
        &s0,
        1,
        sha("11"),
        "alice",
        &gr,
        &ctx(&cfg, &routing, &comp, t0, false),
    );
    let s_pend = apply_trigger_result(
        &s_sub,
        pr(1),
        r_sub.target(),
        &TriggerResult::Accepted {
            trigger_comment_id: None,
            dispatched_at_override: Some(t0 + TimeDelta::seconds(2)),
            remote_review_id: Some("rev-1".to_owned()),
        },
        &gr,
        &ctx(&cfg, &routing, &comp, t0, false),
    )
    .unwrap()
    .next_state
    .unwrap();
    let t_disp = t0 + TimeDelta::seconds(2);

    // Row 13a: explicit eviction (closed/merged/head changed/skip rule).
    for reason in [
        EvictionReason::PrClosed,
        EvictionReason::PrMerged,
        EvictionReason::HeadShaChanged,
        EvictionReason::SkipRuleMatched,
    ] {
        let upd = reconcile_pending(
            &s_pend,
            pr(1),
            r_sub.target(),
            &ReconcileEvent::Evict { reason },
            Some(&gr),
            &ctx(
                &cfg,
                &routing,
                &comp,
                t_disp + TimeDelta::seconds(10),
                false,
            ),
        )
        .unwrap();
        assert!(!upd.outcome.should_cascade);
        assert!(matches!(
            upd.outcome.settlement,
            ReconcileSettlement::Evicted { .. }
        ));
        let st = upd.next_state.unwrap();
        assert!(st.pending_dispatches.is_empty());
        assert_eq!(st.providers[&pname("greptile")].monthly_count, 2);
        assert_eq!(st.providers[&pname("greptile")].consecutive_timeouts, 0);
    }

    // Row 13b: automatic eviction when provider removed, disabled, or kind replaced.
    let mut disabled = gr.clone();
    disabled.enabled = false;
    let mut replaced = gr.clone();
    replaced.kind = ProviderKind::CodeRabbit;
    for (pol, expected) in [
        (None, "provider_removed"),
        (Some(&disabled), "provider_disabled"),
        (Some(&replaced), "provider_kind_changed"),
    ] {
        let upd = reconcile_pending(
            &s_pend,
            pr(1),
            r_sub.target(),
            &ReconcileEvent::Probed {
                verdict: ProbeVerdict::Waiting,
                incomplete_evidence_reason: None,
            },
            pol,
            &ctx(
                &cfg,
                &routing,
                &comp,
                t_disp + TimeDelta::seconds(10),
                false,
            ),
        )
        .unwrap();
        assert!(!upd.outcome.should_cascade);
        assert!(matches!(
            upd.outcome.settlement,
            ReconcileSettlement::Evicted { ref reason, .. } if reason == expected
        ));
    }

    // Row 14: Waiting within timeout -> Pending, no write, no cascade.
    let upd_w = reconcile_pending(
        &s_pend,
        pr(1),
        r_sub.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Waiting,
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(
            &cfg,
            &routing,
            &comp,
            t_disp + TimeDelta::seconds(299),
            false,
        ),
    )
    .unwrap();
    assert_eq!(upd_w.next_state, None);
    assert!(!upd_w.outcome.should_cascade);
    assert!(matches!(
        upd_w.outcome.settlement,
        ReconcileSettlement::Waiting {
            elapsed_seconds: 299,
            ..
        }
    ));

    // Row 15: InProgress sets first_in_progress_at ONCE, does not overwrite on subsequent ticks,
    // and enforces hard_timeout_seconds after first_in_progress_at.
    let t_ip1 = t_disp + TimeDelta::seconds(100);
    let s_ip = reconcile_pending(
        &s_pend,
        pr(1),
        r_sub.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::InProgress {
                evidence: "running".to_owned(),
            },
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(&cfg, &routing, &comp, t_ip1, false),
    )
    .unwrap()
    .next_state
    .unwrap();
    assert_eq!(
        s_ip.pending_dispatches[&pr(1)].first_in_progress_at,
        Some(t_ip1)
    );
    // Past provider_timeout (400s > 300s) but within hard_timeout (300s < 900s): no write, keeps first_in_progress_at.
    let upd_ip2 = reconcile_pending(
        &s_ip,
        pr(1),
        r_sub.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::InProgress {
                evidence: "still running".to_owned(),
            },
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(
            &cfg,
            &routing,
            &comp,
            t_ip1 + TimeDelta::seconds(899),
            false,
        ),
    )
    .unwrap();
    assert_eq!(upd_ip2.next_state, None);
    // At first_in_progress_at + hard_timeout (900s): stuck InProgress times out.
    let upd_ip_to = reconcile_pending(
        &s_ip,
        pr(1),
        r_sub.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::InProgress {
                evidence: "stuck".to_owned(),
            },
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(
            &cfg,
            &routing,
            &comp,
            t_ip1 + TimeDelta::seconds(900),
            false,
        ),
    )
    .unwrap();
    assert!(upd_ip_to.outcome.should_cascade);
    assert!(matches!(
        upd_ip_to.outcome.settlement,
        ReconcileSettlement::TimedOut {
            breaker_tripped: false,
            ..
        }
    ));

    // Row 16: Succeeded reconciles billable_credits (2 -> 5), resets consecutive_timeouts, completes ledger, no cascade.
    let mut s_with_timeouts = s_pend.clone();
    s_with_timeouts
        .providers
        .get_mut(&pname("greptile"))
        .unwrap()
        .consecutive_timeouts = 2;
    let upd_ok = reconcile_pending(
        &s_with_timeouts,
        pr(1),
        r_sub.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "review_posted".to_owned(),
                billable_credits: Some(5),
            }),
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(
            &cfg,
            &routing,
            &comp,
            t_disp + TimeDelta::seconds(50),
            false,
        ),
    )
    .unwrap();
    assert!(!upd_ok.outcome.should_cascade);
    let st_ok = upd_ok.next_state.unwrap();
    assert_eq!(st_ok.providers[&pname("greptile")].monthly_count, 5);
    assert_eq!(st_ok.providers[&pname("greptile")].consecutive_timeouts, 0);
    assert_eq!(
        st_ok.providers[&pname("greptile")].last_succeeded_at,
        Some(t_disp + TimeDelta::seconds(50))
    );
    assert_eq!(
        st_ok
            .ledger_entry(pr(1), &sha("11"))
            .unwrap()
            .completed_provider,
        Some(pname("greptile"))
    );

    // Row 17: NoOp releases reservation (including realigned dispatched_at_override timestamp!), no cascade.
    let upd_noop = reconcile_pending(
        &s_pend,
        pr(1),
        r_sub.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Resolved(AttemptDisposition::NoOp {
                reason: "NO_REVIEW_NEEDED".to_owned(),
            }),
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(
            &cfg,
            &routing,
            &comp,
            t_disp + TimeDelta::seconds(50),
            false,
        ),
    )
    .unwrap();
    assert!(!upd_noop.outcome.should_cascade);
    let st_noop = upd_noop.next_state.unwrap();
    assert!(
        st_noop.providers[&pname("greptile")]
            .dispatch_timestamps
            .is_empty()
    );
    assert_eq!(st_noop.providers[&pname("greptile")].monthly_count, 0);

    // Row 18: Ineligible | TransientFailure | ConfigError.
    for (disp, expect_exhausted) in [
        (
            AttemptDisposition::Ineligible {
                reason: "x".to_owned(),
            },
            false,
        ),
        (
            AttemptDisposition::TransientFailure {
                reason: "x".to_owned(),
            },
            false,
        ),
        (
            AttemptDisposition::ConfigError {
                reason: "x".to_owned(),
                billing_inactive: false,
            },
            false,
        ),
        (
            AttemptDisposition::ConfigError {
                reason: "SUBSCRIPTION_INACTIVE".to_owned(),
                billing_inactive: true,
            },
            true,
        ),
    ] {
        let upd = reconcile_pending(
            &s_pend,
            pr(1),
            r_sub.target(),
            &ReconcileEvent::Probed {
                verdict: ProbeVerdict::Resolved(disp),
                incomplete_evidence_reason: None,
            },
            Some(&gr),
            &ctx(
                &cfg,
                &routing,
                &comp,
                t_disp + TimeDelta::seconds(50),
                false,
            ),
        )
        .unwrap();
        assert!(upd.outcome.should_cascade);
        let st = upd.next_state.unwrap();
        assert_eq!(st.providers[&pname("greptile")].monthly_count, 0);
        assert!(
            st.providers[&pname("greptile")]
                .dispatch_timestamps
                .is_empty()
        );
        assert_eq!(
            st.providers[&pname("greptile")].exhausted_until.is_some(),
            expect_exhausted
        );
    }

    // Row 19: QuotaDenied releases reservation, trips breaker, cascades.
    let upd_qd = reconcile_pending(
        &s_pend,
        pr(1),
        r_sub.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(300)),
                scope: LimitScope::RollingWindow,
                reason: "rate_limited".to_owned(),
            }),
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(
            &cfg,
            &routing,
            &comp,
            t_disp + TimeDelta::seconds(50),
            false,
        ),
    )
    .unwrap();
    assert!(upd_qd.outcome.should_cascade);
    let st_qd = upd_qd.next_state.unwrap();
    assert_eq!(st_qd.providers[&pname("greptile")].monthly_count, 0);
    assert!(
        st_qd.providers[&pname("greptile")]
            .dispatch_timestamps
            .is_empty()
    );
    assert!(st_qd.providers[&pname("greptile")].cooldown_until.is_some());

    // Row 20: Uncertain keeps reservation conservatively, no breaker, no cascade.
    let upd_unc = reconcile_pending(
        &s_pend,
        pr(1),
        r_sub.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Resolved(AttemptDisposition::Uncertain {
                reason: "head_commit_mismatch".to_owned(),
            }),
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(
            &cfg,
            &routing,
            &comp,
            t_disp + TimeDelta::seconds(50),
            false,
        ),
    )
    .unwrap();
    assert!(!upd_unc.outcome.should_cascade);
    let st_unc = upd_unc.next_state.unwrap();
    assert_eq!(st_unc.providers[&pname("greptile")].monthly_count, 2);
    assert_eq!(st_unc.providers[&pname("greptile")].cooldown_until, None);

    // Row 21: Waiting past timeout WITH incomplete evidence -> DeferredPollIncomplete until 300 + 900 = 1200s, then Uncertain.
    let upd_def = reconcile_pending(
        &s_pend,
        pr(1),
        r_sub.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Waiting,
            incomplete_evidence_reason: Some("remote_poll_failed_transient".to_owned()),
        },
        Some(&gr),
        &ctx(
            &cfg,
            &routing,
            &comp,
            t_disp + TimeDelta::seconds(1199),
            false,
        ),
    )
    .unwrap();
    assert_eq!(upd_def.next_state, None);
    assert!(!upd_def.outcome.should_cascade);
    assert!(matches!(
        upd_def.outcome.settlement,
        ReconcileSettlement::DeferredPollIncomplete { .. }
    ));
    let upd_def_unc = reconcile_pending(
        &s_pend,
        pr(1),
        r_sub.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Waiting,
            incomplete_evidence_reason: Some("remote_poll_failed_transient".to_owned()),
        },
        Some(&gr),
        &ctx(
            &cfg,
            &routing,
            &comp,
            t_disp + TimeDelta::seconds(1200),
            false,
        ),
    )
    .unwrap();
    assert!(!upd_def_unc.outcome.should_cascade);
    assert!(matches!(
        upd_def_unc.outcome.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::Uncertain { .. },
            ..
        }
    ));
    let st_def_unc = upd_def_unc.next_state.unwrap();
    assert!(st_def_unc.pending_dispatches.is_empty());
    assert_eq!(st_def_unc.providers[&pname("greptile")].monthly_count, 2);
    assert_eq!(
        st_def_unc.providers[&pname("greptile")].consecutive_timeouts,
        0
    );

    // Row 22: Timeout escalation is strictly provider-wide (even on ProviderAuthor!) at threshold = 3.
    let cr = coderabbit_policy();
    let cr_cfg = configured(std::slice::from_ref(&cr));
    let mut state = PrState::empty(t0);
    for (idx, author) in ["alice", "bob", "carol"].into_iter().enumerate() {
        let now_sub = t0 + TimeDelta::minutes((idx as i64) * 10);
        let (st_sub, r) = submit_and_commit(
            &state,
            (idx + 10) as u64,
            sha_n(idx + 10),
            author,
            &cr,
            &ctx(&cr_cfg, &routing, &comp, now_sub, false),
        );
        let st_p = apply_trigger_result(
            &st_sub,
            pr((idx + 10) as u64),
            r.target(),
            &TriggerResult::Accepted {
                trigger_comment_id: Some(idx as u64 + 1),
                dispatched_at_override: None,
                remote_review_id: None,
            },
            &cr,
            &ctx(&cr_cfg, &routing, &comp, now_sub, false),
        )
        .unwrap()
        .next_state
        .unwrap();
        let now_to = now_sub + TimeDelta::seconds(300);
        let upd = reconcile_pending(
            &st_p,
            pr((idx + 10) as u64),
            r.target(),
            &ReconcileEvent::Probed {
                verdict: ProbeVerdict::Waiting,
                incomplete_evidence_reason: None,
            },
            Some(&cr),
            &ctx(&cr_cfg, &routing, &comp, now_to, false),
        )
        .unwrap();
        assert!(upd.outcome.should_cascade);
        let expected_tripped = idx + 1 >= 3;
        assert!(matches!(
            upd.outcome.settlement,
            ReconcileSettlement::TimedOut { breaker_tripped, .. } if breaker_tripped == expected_tripped
        ));
        state = upd.next_state.unwrap();
        let ps = &state.providers[&pname("coderabbit")];
        assert_eq!(ps.consecutive_timeouts, (idx + 1) as u32);
        assert!(
            ps.author_cooldowns.is_empty(),
            "timeouts must stay provider-wide"
        );
        if expected_tripped {
            assert_eq!(ps.cooldown_kind, Some(CooldownKind::Timeout));
            assert_eq!(ps.cooldown_until, Some(now_to + TimeDelta::minutes(30)));
        } else {
            assert_eq!(ps.cooldown_until, None);
        }
    }
}

#[test]
fn dispatch_selection_repo_mismatch_stickiness_dry_run_and_reset_watermarks() {
    let t0 = utc(2026, 12, 17, 12, 0, 0);
    let cr = coderabbit_policy();
    let gr = greptile_policy(Some(10), 1);
    let policies = vec![cr.clone(), gr.clone()];
    let cfg = configured(&policies);
    let routing = RoutingPolicy::default();
    let comp = CompactionConfig::default();

    let s0 = PrState::empty(t0);
    let (s1, r1) = submit_and_commit(
        &s0,
        1,
        sha("01"),
        "alice",
        &gr,
        &ctx(&cfg, &routing, &comp, t0, false),
    );
    // Repository mismatch rejected once revision > 0.
    let mismatch = select_dispatch_candidate(
        &s1,
        &DispatchRequest {
            repository_id: 999,
            pr_number: pr(1),
            head_sha: sha("01"),
            pr_author: "alice".to_owned(),
            manual: false,
        },
        &policies,
        &routing,
        t0,
    )
    .unwrap_err();
    assert!(matches!(
        mismatch,
        StateError::RepositoryMismatch {
            expected: 999,
            actual: REPO_ID
        }
    ));

    // dry_run never mutates or returns next_state.
    let dry = begin_submit(
        &s0,
        &submit_req(1, sha("01"), "alice", false),
        &cr,
        &ctx(&cfg, &routing, &comp, t0, true),
    )
    .unwrap();
    assert_eq!(dry.next_state, None);
    assert!(matches!(dry.outcome, BeginSubmitOutcome::DryRun { .. }));

    // Complete PR 1 on greptile (index 1) -> becomes derived sticky provider for PR 1.
    let s2 = apply_trigger_result(
        &s1,
        pr(1),
        r1.target(),
        &TriggerResult::Accepted {
            trigger_comment_id: None,
            dispatched_at_override: None,
            remote_review_id: Some("rev-1".to_owned()),
        },
        &gr,
        &ctx(&cfg, &routing, &comp, t0, false),
    )
    .unwrap()
    .next_state
    .unwrap();
    let s3 = reconcile_pending(
        &s2,
        pr(1),
        r1.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "ok".to_owned(),
                billable_credits: Some(1),
            }),
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(30), false),
    )
    .unwrap()
    .next_state
    .unwrap();
    assert_eq!(
        derived_sticky_provider(&s3, pr(1)),
        Some(&pname("greptile"))
    );

    // Same SHA -> AlreadyCompleted.
    let done_plan = select_dispatch_candidate(
        &s3,
        &DispatchRequest {
            repository_id: REPO_ID,
            pr_number: pr(1),
            head_sha: sha("01"),
            pr_author: "alice".to_owned(),
            manual: false,
        },
        &policies,
        &routing,
        t0 + TimeDelta::seconds(60),
    )
    .unwrap();
    assert!(matches!(done_plan, DispatchPlan::AlreadyCompleted { .. }));

    // New SHA on PR 1 -> sticky promotes greptile ahead of coderabbit.
    let sticky_plan = select_dispatch_candidate(
        &s3,
        &DispatchRequest {
            repository_id: REPO_ID,
            pr_number: pr(1),
            head_sha: sha("02"),
            pr_author: "alice".to_owned(),
            manual: false,
        },
        &policies,
        &routing,
        t0 + TimeDelta::seconds(60),
    )
    .unwrap();
    assert!(matches!(
        sticky_plan,
        DispatchPlan::Selected { ref provider, attempt: 1, .. } if provider == &pname("greptile")
    ));

    // Manual dispatch retries attempted_providers once breaker clears; automatic does not.
    let (s4, r2) = submit_and_commit(
        &s3,
        1,
        sha("02"),
        "alice",
        &gr,
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(60), false),
    );
    let s5 = apply_trigger_result(
        &s4,
        pr(1),
        r2.target(),
        &TriggerResult::Rejected(AttemptDisposition::TransientFailure {
            reason: "err".to_owned(),
        }),
        &gr,
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(61), false),
    )
    .unwrap()
    .next_state
    .unwrap();
    let auto_plan = select_dispatch_candidate(
        &s5,
        &DispatchRequest {
            repository_id: REPO_ID,
            pr_number: pr(1),
            head_sha: sha("02"),
            pr_author: "alice".to_owned(),
            manual: false,
        },
        std::slice::from_ref(&gr),
        &routing,
        t0 + TimeDelta::seconds(62),
    )
    .unwrap();
    assert!(matches!(auto_plan, DispatchPlan::AllExhausted { .. }));
    let manual_plan = select_dispatch_candidate(
        &s5,
        &DispatchRequest {
            repository_id: REPO_ID,
            pr_number: pr(1),
            head_sha: sha("02"),
            pr_author: "alice".to_owned(),
            manual: true,
        },
        std::slice::from_ref(&gr),
        &routing,
        t0 + TimeDelta::seconds(62),
    )
    .unwrap();
    assert!(matches!(
        manual_plan,
        DispatchPlan::Selected { ref provider, attempt: 2, .. } if provider == &pname("greptile")
    ));

    // Provider-scoped reset with --clear-pending only touches cleared provider.
    let (sa, _) = submit_and_commit(
        &s0,
        10,
        sha("aa"),
        "alice",
        &cr,
        &ctx(&cfg, &routing, &comp, t0, false),
    );
    let (sb, _) = submit_and_commit(
        &sa,
        20,
        sha("bb"),
        "bob",
        &gr,
        &ctx(&cfg, &routing, &comp, t0, false),
    );
    // Without --clear-pending, neither pending receipt nor cleared_before_attempt is touched.
    let no_clear = reset_providers(
        &sb,
        &PrResetOptions {
            provider: Some(pname("coderabbit")),
            clear_pending: false,
        },
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(5), false),
    )
    .unwrap();
    assert_eq!(no_clear.next_state, None);
    // With --clear-pending for coderabbit: PR 10 cleared and watermarked; PR 20 (greptile) untouched.
    let cleared = reset_providers(
        &sb,
        &PrResetOptions {
            provider: Some(pname("coderabbit")),
            clear_pending: true,
        },
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(10), false),
    )
    .unwrap()
    .next_state
    .unwrap();
    assert!(!cleared.pending_dispatches.contains_key(&pr(10)));
    assert!(cleared.pending_dispatches.contains_key(&pr(20)));
    assert_eq!(
        cleared.cleared_before_attempt(&pname("coderabbit"), pr(10), &sha("aa")),
        1
    );
    assert_eq!(
        cleared.cleared_before_attempt(&pname("greptile"), pr(10), &sha("aa")),
        0
    );
    assert_eq!(
        cleared.cleared_before_attempt(&pname("greptile"), pr(20), &sha("bb")),
        0
    );
    // Old marker attempt=1 for coderabbit is ignored; greptile marker on PR 10 is NOT blocked.
    let ignored_marker = adopt_orphaned_marker(
        &cleared,
        &OrphanedMarker {
            repository_id: REPO_ID,
            pr_number: pr(10),
            sha: sha("aa"),
            provider: Some(pname("coderabbit")),
            attempt: 1,
            comment_id: 1,
            created_at: t0,
            pr_author: "alice".to_owned(),
        },
        Some(&cr),
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(11), false),
    )
    .unwrap();
    assert!(matches!(
        ignored_marker.outcome,
        AdoptMarkerOutcome::Ignored {
            reason: "cleared_before_attempt"
        }
    ));
    let adopted_other = adopt_orphaned_marker(
        &cleared,
        &OrphanedMarker {
            repository_id: REPO_ID,
            pr_number: pr(10),
            sha: sha("aa"),
            provider: Some(pname("greptile")),
            attempt: 1,
            comment_id: 2,
            created_at: t0,
            pr_author: "alice".to_owned(),
        },
        Some(&gr),
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(11), false),
    )
    .unwrap();
    assert!(matches!(
        adopted_other.outcome,
        AdoptMarkerOutcome::Adopted { ref receipt } if receipt.reservation_settled && receipt.charged_credits == 0
    ));
    // Rejecting an orphaned adopted receipt (reservation_settled=true) never refunds another dispatch's debit!
    let mut after_adopt = adopted_other.next_state.unwrap();
    assert_eq!(
        after_adopt.providers[&pname("greptile")]
            .dispatch_timestamps
            .len(),
        1
    );
    after_adopt = reconcile_pending(
        &after_adopt,
        pr(10),
        after_adopt.pending_dispatches[&pr(10)].target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
                reason: "err".to_owned(),
            }),
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(12), false),
    )
    .unwrap()
    .next_state
    .unwrap();
    assert_eq!(
        after_adopt.providers[&pname("greptile")]
            .dispatch_timestamps
            .len(),
        1
    );

    // Exhaustion marker (provider=none) sets exhausted_notified = true idempotently.
    let exh1 = adopt_orphaned_marker(
        &s0,
        &OrphanedMarker {
            repository_id: REPO_ID,
            pr_number: pr(99),
            sha: sha("99"),
            provider: None,
            attempt: 1,
            comment_id: 50,
            created_at: t0,
            pr_author: "alice".to_owned(),
        },
        None,
        &ctx(&cfg, &routing, &comp, t0, false),
    )
    .unwrap();
    assert_eq!(exh1.outcome, AdoptMarkerOutcome::ExhaustedNotifiedRecorded);
    let s_exh = exh1.next_state.unwrap();
    assert!(
        s_exh
            .ledger_entry(pr(99), &sha("99"))
            .unwrap()
            .exhausted_notified
    );
    let exh2 = mark_exhausted_notified(
        &s_exh,
        REPO_ID,
        pr(99),
        &sha("99"),
        &ctx(&cfg, &routing, &comp, t0, false),
    )
    .unwrap();
    assert_eq!(exh2.next_state, None);
    assert!(!exh2.outcome);
}

// ============================================================================
// 3. 4-step compaction, headroom, determinism, and M0.6 capacity sanity
// ============================================================================

#[test]
fn compaction_step1_routine_prune_and_orphan_retention() {
    let now = utc(2026, 12, 17, 12, 0, 0);
    let mut cfg = BTreeMap::new();
    cfg.insert(
        pname("active"),
        QuotaLimits {
            monthly_cap: Some(nz(50)),
            reset_day: ResetDay::new(1).unwrap(),
            ..QuotaLimits::default()
        },
    );
    cfg.insert(pname("uncapped"), QuotaLimits::default());

    let mut state = PrState::empty_for_repo(REPO_ID, now);
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(1),
        sha: sha("11"),
        last_attempt: 2,
        attempted_providers: vec![pname("active")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::hours(1),
    });

    let mut p_active = PrProviderState {
        cooldown_until: Some(now), // expired at boundary
        cooldown_kind: Some(CooldownKind::RateLimit),
        cooldown_reason: Some("rate_limited".to_owned()),
        exhausted_until: Some(now - TimeDelta::seconds(1)), // expired
        exhausted_reason: Some("CREDITS_EXHAUSTED".to_owned()),
        dispatch_timestamps: vec![
            now - SEVEN_DAYS,                         // exact boundary -> pruned
            now - SEVEN_DAYS + TimeDelta::seconds(1), // kept
        ],
        monthly_window_start: Some(utc(2026, 11, 1, 0, 0, 0)), // elapsed -> rolled to Dec 1
        monthly_count: 15,
        ..PrProviderState::default()
    };
    p_active.author_cooldowns.insert(
        "expired".to_owned(),
        AuthorCooldown {
            cooldown_until: now,
            reason: "rate_limited".to_owned(),
        },
    );
    p_active.author_cooldowns.insert(
        "still".to_owned(),
        AuthorCooldown {
            cooldown_until: now + TimeDelta::seconds(1),
            reason: "rate_limited".to_owned(),
        },
    );
    p_active
        .cleared_before_attempt
        .insert(ledger_key(pr(1), &sha("11")), 1); // kept
    p_active
        .cleared_before_attempt
        .insert(ledger_key(pr(2), &sha("22")), 1); // pruned (not in ledger)
    state.providers.insert(pname("active"), p_active);

    // Uncapped provider that previously had monthly accounting (cap removed) is cleared to None/0 (03 §4).
    state.providers.insert(
        pname("uncapped"),
        PrProviderState {
            monthly_window_start: Some(utc(2026, 12, 1, 0, 0, 0)),
            monthly_count: 12,
            ..PrProviderState::default()
        },
    );

    // Orphan providers: idle -> dropped; old monthly (>31d) -> dropped; recent monthly (<=30d) -> kept;
    // active author cooldown -> kept.
    state
        .providers
        .insert(pname("orphan_idle"), PrProviderState::default());
    state.providers.insert(
        pname("orphan_old_monthly"),
        PrProviderState {
            monthly_window_start: Some(utc(2026, 11, 1, 0, 0, 0)), // 46 days ago
            monthly_count: 5,
            ..PrProviderState::default()
        },
    );
    state.providers.insert(
        pname("orphan_recent_monthly"),
        PrProviderState {
            monthly_window_start: Some(utc(2026, 12, 1, 0, 0, 0)), // 16 days ago
            monthly_count: 5,
            ..PrProviderState::default()
        },
    );
    let mut orphan_ac = PrProviderState::default();
    orphan_ac.author_cooldowns.insert(
        "alice".to_owned(),
        AuthorCooldown {
            cooldown_until: now + TimeDelta::minutes(5),
            reason: "rate_limited".to_owned(),
        },
    );
    state.providers.insert(pname("orphan_ac"), orphan_ac);

    let report = compact_pr_state(
        &mut state,
        &cfg,
        &CompactionConfig::default(),
        CompactionMode::Standard,
        now,
    )
    .unwrap();
    assert_eq!(report.pruned_timestamps_7d, 1);
    assert_eq!(report.cleared_cooldowns, 1);
    assert_eq!(report.cleared_exhausted, 1);
    assert_eq!(report.cleared_author_cooldowns, 1);
    assert_eq!(report.pruned_cleared_watermarks, 1);
    assert_eq!(report.rolled_monthly_windows, 2);
    assert_eq!(report.dropped_orphan_providers, 2);

    let pa = &state.providers[&pname("active")];
    assert_eq!(
        pa.dispatch_timestamps,
        vec![now - SEVEN_DAYS + TimeDelta::seconds(1)]
    );
    assert_eq!(pa.monthly_window_start, Some(utc(2026, 12, 1, 0, 0, 0)));
    assert_eq!(pa.monthly_count, 0);
    assert_eq!(pa.author_cooldowns.len(), 1);
    assert!(pa.author_cooldowns.contains_key("still"));
    assert_eq!(pa.cleared_before_attempt.len(), 1);
    assert_eq!(
        state.providers[&pname("uncapped")].monthly_window_start,
        None
    );
    assert_eq!(state.providers[&pname("uncapped")].monthly_count, 0);
    assert!(!state.providers.contains_key("orphan_idle"));
    assert!(!state.providers.contains_key("orphan_old_monthly"));
    assert!(state.providers.contains_key("orphan_recent_monthly"));
    assert!(state.providers.contains_key("orphan_ac"));
}

#[test]
fn compaction_step2_trims_uncapped_over_1h_before_capped_and_preserves_rolling_7d_cap() {
    let now = utc(2026, 12, 17, 12, 0, 0);
    let mut cfg = BTreeMap::new();
    cfg.insert(pname("uncapped"), QuotaLimits::default());
    cfg.insert(
        pname("capped"),
        QuotaLimits {
            rolling_7d_cap: Some(nz(3)),
            ..QuotaLimits::default()
        },
    );

    let mut state = PrState::empty_for_repo(REPO_ID, now);
    // Uncapped: 20 timestamps > 1h old, 2 timestamps <= 1h old.
    let mut u_ts = Vec::new();
    for i in 2..22 {
        u_ts.push(now - TimeDelta::hours(i));
    }
    u_ts.push(now - TimeDelta::minutes(10));
    u_ts.push(now - TimeDelta::minutes(5));
    state.providers.insert(
        pname("uncapped"),
        PrProviderState {
            dispatch_timestamps: u_ts,
            ..PrProviderState::default()
        },
    );
    // Capped (cap = 3): 5 timestamps > 1h old, 1 timestamp <= 1h old -> must keep >= 3 newest (1 within 1h + 2 newest > 1h).
    let c_ts = vec![
        now - TimeDelta::hours(10),
        now - TimeDelta::hours(8),
        now - TimeDelta::hours(6),
        now - TimeDelta::hours(4),
        now - TimeDelta::hours(2),
        now - TimeDelta::minutes(5),
    ];
    let ready_before = check_rolling_window(&c_ts, now, SEVEN_DAYS, nz(3)).ready_at();
    state.providers.insert(
        pname("capped"),
        PrProviderState {
            dispatch_timestamps: c_ts,
            ..PrProviderState::default()
        },
    );
    // Ledger entry that must NOT be dropped while disposable uncapped >1h timestamps suffice.
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(1),
        sha: sha("11"),
        last_attempt: 1,
        attempted_providers: vec![pname("uncapped")],
        completed_provider: Some(pname("uncapped")),
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::days(1),
    });

    let full_len = state.to_json_bytes().unwrap().len();
    // Force trimming ~250 bytes (~11 timestamps): only uncapped >1h timestamps should be trimmed.
    let config = CompactionConfig {
        max_bytes: full_len - 250,
        reserve_headroom_bytes: 0,
        ..CompactionConfig::default()
    };
    let report =
        compact_pr_state(&mut state, &cfg, &config, CompactionMode::Standard, now).unwrap();
    assert!(report.trimmed_timestamps_over_1h >= 11);
    assert_eq!(
        state.providers[&pname("capped")].dispatch_timestamps.len(),
        6
    );
    assert_eq!(state.attempt_ledger.len(), 1);

    // Tighter budget: trims all remaining uncapped >1h (preserving 2 within 1h) AND excess capped >1h (preserving 3 newest).
    let tight = CompactionConfig {
        max_bytes: full_len - 560,
        reserve_headroom_bytes: 0,
        ..CompactionConfig::default()
    };
    let _ = compact_pr_state(&mut state, &cfg, &tight, CompactionMode::Standard, now).unwrap();
    assert_eq!(
        state.providers[&pname("uncapped")]
            .dispatch_timestamps
            .len(),
        2
    );
    assert_eq!(
        state.providers[&pname("capped")].dispatch_timestamps.len(),
        3
    );
    assert_eq!(
        check_rolling_window(
            &state.providers[&pname("capped")].dispatch_timestamps,
            now,
            SEVEN_DAYS,
            nz(3)
        )
        .ready_at(),
        ready_before
    );
}

#[test]
fn compaction_step3_and_4_ttl_stickiness_headroom_and_never_deletes_pending() {
    let now = utc(2026, 12, 17, 12, 0, 0);
    let cfg = BTreeMap::new();
    let mut state = PrState::empty_for_repo(REPO_ID, now);

    // Active pending PR 100 referencing an entry older than TTL (45 days old).
    let p_sha = sha("deadbeef");
    state.pending_dispatches.insert(
        pr(100),
        PendingReceipt {
            attempt_id: format_attempt_id(pr(100), &p_sha, 1),
            pr_number: pr(100),
            sha: p_sha.clone(),
            provider: pname("coderabbit"),
            provider_kind: ProviderKind::CodeRabbit,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "alice".to_owned(),
            dispatched_at: now - TimeDelta::days(45),
            first_in_progress_at: None,
            trigger_comment_id: None,
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        },
    );
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(100),
        sha: p_sha.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::days(45),
    });
    // Unreferenced expired entry (31 days old) -> dropped by TTL.
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(2),
        sha: sha("22"),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: Some(pname("coderabbit")),
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::days(31),
    });
    // PR 1 older completed SHA (29 days old) and newer completed SHA (5 days old),
    // PR 4 completed SHA (20 days old) and equal-timestamp incomplete SHA (5 days old on PR 1),
    // plus PR 3 recent incomplete SHA (1 hour old).
    // Eviction is oldest-first globally, with per-PR preference on ties for newest completed:
    // drop PR 1 1a (29d), PR 4 44 (20d), PR 1 1c (5d, incomplete tie) before PR 1 1b (5d, sticky)
    // and PR 3 33 (1h, newest overall)!
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(1),
        sha: sha("1a"),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: Some(pname("coderabbit")),
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::days(29),
    });
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(4),
        sha: sha("44"),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: Some(pname("coderabbit")),
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::days(20),
    });
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(1),
        sha: sha("1b"),
        last_attempt: 1,
        attempted_providers: vec![pname("greptile")],
        completed_provider: Some(pname("greptile")),
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::days(5),
    });
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(1),
        sha: sha("1c"),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::days(5),
    });
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(3),
        sha: sha("33"),
        last_attempt: 2,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::hours(1),
    });

    let config = CompactionConfig {
        max_bytes: DEFAULT_MAX_BYTES,
        reserve_headroom_bytes: DEFAULT_RESERVE_HEADROOM_BYTES,
        ledger_ttl_days: 30,
        max_ledger_entries: 3,
    };
    let report =
        compact_pr_state(&mut state, &cfg, &config, CompactionMode::Standard, now).unwrap();
    assert_eq!(report.dropped_ledger_ttl, 1);
    assert_eq!(report.dropped_ledger_cap, 3);
    assert!(state.pending_dispatches.contains_key(&pr(100)));
    assert!(state.ledger_entry(pr(100), &p_sha).is_some());
    assert!(state.ledger_entry(pr(1), &sha("1b")).is_some());
    assert!(state.ledger_entry(pr(3), &sha("33")).is_some());
    assert!(state.ledger_entry(pr(1), &sha("1a")).is_none());
    assert!(state.ledger_entry(pr(1), &sha("1c")).is_none());
    assert!(state.ledger_entry(pr(4), &sha("44")).is_none());
    assert_eq!(state.attempt_ledger.len(), 3);

    // 2,048 B headroom check: fits Standard, rejected by ReserveSubmitting.
    let size = state.to_json_bytes().unwrap().len();
    let headroom_cfg = CompactionConfig {
        max_bytes: size + 1_000, // fits Standard (size <= size + 1000), fails ReserveSubmitting (limit = size - 1048)
        reserve_headroom_bytes: DEFAULT_RESERVE_HEADROOM_BYTES,
        ledger_ttl_days: 30,
        max_ledger_entries: 200,
    };
    assert!(
        compact_pr_state(
            &mut state.clone(),
            &cfg,
            &headroom_cfg,
            CompactionMode::Standard,
            now
        )
        .is_ok()
    );
    let before = state.clone();
    let err = compact_pr_state(
        &mut state,
        &cfg,
        &headroom_cfg,
        CompactionMode::ReserveSubmitting,
        now,
    )
    .unwrap_err();
    assert!(matches!(err, StateError::BudgetExceeded { .. }));
    // Strongly exception-safe & never deletes pending_dispatches.
    assert_eq!(state, before);
    assert!(state.pending_dispatches.contains_key(&pr(100)));
}

#[test]
fn m06_capacity_sanity_100_prs_20_pending_500_timestamps_20_author_cooldowns() {
    let now = utc(2026, 12, 17, 12, 0, 0);
    let mut cfg = BTreeMap::new();
    cfg.insert(pname("coderabbit"), QuotaLimits::default());
    cfg.insert(
        pname("greptile"),
        QuotaLimits {
            monthly_cap: Some(nz(500)),
            reset_day: ResetDay::new(1).unwrap(),
            ..QuotaLimits::default()
        },
    );
    cfg.insert(pname("cubic"), QuotaLimits::default());
    cfg.insert(pname("sourcery"), QuotaLimits::default());

    let mut state = PrState::empty_for_repo(REPO_ID, now);
    state.revision = 1_000;

    let mut cr = PrProviderState::default();
    for i in 0..500usize {
        // 450 older than 1h (within 7d), 50 within 1h.
        let ts = if i < 50 {
            now - TimeDelta::seconds((i as i64) * 60 + 1)
        } else {
            now - TimeDelta::hours(2) - TimeDelta::seconds(i as i64)
        };
        cr.dispatch_timestamps.push(ts);
    }
    for i in 0..20usize {
        cr.author_cooldowns.insert(
            format!("author-{i:02}"),
            AuthorCooldown {
                cooldown_until: now + TimeDelta::minutes(30),
                reason: "rate_limited".to_owned(),
            },
        );
    }
    state.providers.insert(pname("coderabbit"), cr);
    state.providers.insert(
        pname("greptile"),
        PrProviderState {
            monthly_window_start: Some(utc(2026, 12, 1, 0, 0, 0)),
            monthly_count: 120,
            ..PrProviderState::default()
        },
    );
    state
        .providers
        .insert(pname("cubic"), PrProviderState::default());
    state
        .providers
        .insert(pname("sourcery"), PrProviderState::default());

    for i in 1..=100usize {
        let s = sha_n(i);
        let is_pending = i <= 20;
        state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: pr(i as u64),
            sha: s.clone(),
            last_attempt: 1,
            attempted_providers: vec![pname("coderabbit")],
            completed_provider: (!is_pending).then(|| pname("coderabbit")),
            terminal_state: None,
            exhausted_notified: false,
            updated_at: now - TimeDelta::minutes(i as i64),
        });
        if is_pending {
            state.pending_dispatches.insert(
                pr(i as u64),
                PendingReceipt {
                    attempt_id: format_attempt_id(pr(i as u64), &s, 1),
                    pr_number: pr(i as u64),
                    sha: s,
                    provider: pname("coderabbit"),
                    provider_kind: ProviderKind::CodeRabbit,
                    trigger_mode: TriggerMode::Comment,
                    attempt: 1,
                    status: AttemptStatus::Pending,
                    pr_author: format!("author-{:02}", i % 20),
                    dispatched_at: now - TimeDelta::minutes(i as i64),
                    first_in_progress_at: None,
                    trigger_comment_id: Some(1_000_000 + i as u64),
                    baseline_check_run_id: None,
                    baseline_status_id: None,
                    baseline_review_id: None,
                    remote_review_id: None,
                    charged_window_start: None,
                    charged_credits: 0,
                    reservation_settled: false,
                },
            );
        }
    }

    let raw_bytes = state.to_json_bytes().unwrap().len();
    assert!(
        (40_000..=48_000).contains(&raw_bytes),
        "M0.6 raw state size outside expected 40..=48 KB band: {raw_bytes}"
    );

    let config = CompactionConfig::default();
    let report = compact_pr_state(
        &mut state,
        &cfg,
        &config,
        CompactionMode::ReserveSubmitting,
        now,
    )
    .unwrap();
    let limit = config.effective_limit(CompactionMode::ReserveSubmitting);
    assert_eq!(limit, 41_952);
    assert!(report.serialized_bytes <= limit);
    assert_eq!(state.pending_dispatches.len(), 20);
    // Disposable >1h uncapped timestamps were trimmed FIRST so all 100 ledger entries survived!
    assert!(report.trimmed_timestamps_over_1h > 0);
    assert_eq!(state.attempt_ledger.len(), 100);
    assert_eq!(report.dropped_ledger_budget, 0);

    // Idempotent & deterministic on second run.
    let bytes_once = state.to_json_bytes().unwrap();
    compact_pr_state(
        &mut state,
        &cfg,
        &config,
        CompactionMode::ReserveSubmitting,
        now,
    )
    .unwrap();
    assert_eq!(state.to_json_bytes().unwrap(), bytes_once);
}

// ============================================================================
// 4. Crash-before/after-every-write replay tests (zero network)
// ============================================================================

#[test]
fn crash_before_and_after_every_write_and_cascade_replay() {
    let t0 = utc(2026, 12, 17, 12, 0, 0);
    let cr = coderabbit_policy();
    let gr = greptile_policy(Some(10), 2);
    let policies = vec![cr.clone(), gr.clone()];
    let cfg = configured(&policies);
    let routing = RoutingPolicy::default();
    let comp = CompactionConfig::default();
    let c0 = ctx(&cfg, &routing, &comp, t0, false);

    let mut persisted = PrState::empty(t0);

    // 1. Crash BEFORE save(Submitting): persisted untouched, retry starts cleanly at attempt 1.
    let planned = begin_submit(
        &persisted,
        &submit_req(7, sha("07"), "alice", false),
        &cr,
        &c0,
    )
    .unwrap();
    drop(planned.next_state);
    assert_eq!(persisted.revision, 0);
    assert!(persisted.pending_dispatches.is_empty());

    // 2. Save Submitting, crash AFTER trigger() Accepted and BEFORE save(Pending).
    let (after_sub, r1) = submit_and_commit(&persisted, 7, sha("07"), "alice", &cr, &c0);
    persisted = after_sub;
    let pending_write = apply_trigger_result(
        &persisted,
        pr(7),
        r1.target(),
        &TriggerResult::Accepted {
            trigger_comment_id: Some(500),
            dispatched_at_override: Some(t0 + TimeDelta::seconds(1)),
            remote_review_id: None,
        },
        &cr,
        &c0,
    )
    .unwrap();
    drop(pending_write.next_state); // simulated crash before save!

    // Duplicate dispatch while crashed in Submitting -> AlreadyPending (never triggers greptile!).
    assert!(matches!(
        select_dispatch_candidate(
            &persisted,
            &DispatchRequest {
                repository_id: REPO_ID,
                pr_number: pr(7),
                head_sha: sha("07"),
                pr_author: "alice".to_owned(),
                manual: false,
            },
            &policies,
            &routing,
            t0 + TimeDelta::seconds(10),
        )
        .unwrap(),
        DispatchPlan::AlreadyPending { .. }
    ));

    // Reconcile recovers via TrustedMarkerFound without double-debiting coderabbit.
    let adopted = reconcile_pending(
        &persisted,
        pr(7),
        r1.target(),
        &ReconcileEvent::TrustedMarkerFound {
            comment_id: 500,
            created_at: t0 + TimeDelta::seconds(1),
        },
        Some(&cr),
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(15), false),
    )
    .unwrap();
    persisted = adopted.next_state.unwrap();
    assert_eq!(
        persisted.providers[&pname("coderabbit")]
            .dispatch_timestamps
            .len(),
        1
    );
    assert_eq!(
        persisted.pending_dispatches[&pr(7)].status,
        AttemptStatus::Pending
    );

    // 3. Reconcile gets QuotaDenied -> crash BEFORE save, replay reconcile, save once, replay again (no double refund!).
    let qd_event = ReconcileEvent::Probed {
        verdict: ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
            retry_after: Some(Duration::from_secs(600)),
            scope: LimitScope::RollingWindow,
            reason: "rate_limited".to_owned(),
        }),
        incomplete_evidence_reason: None,
    };
    let c20 = ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(20), false);
    let qd_write_1 =
        reconcile_pending(&persisted, pr(7), r1.target(), &qd_event, Some(&cr), &c20).unwrap();
    assert!(qd_write_1.outcome.should_cascade);
    let snapshot_1 = qd_write_1.next_state.unwrap();
    // Simulate crash before commit and replay against `persisted`.
    let qd_write_2 =
        reconcile_pending(&persisted, pr(7), r1.target(), &qd_event, Some(&cr), &c20).unwrap();
    assert_eq!(qd_write_2.next_state.as_ref().unwrap(), &snapshot_1);
    persisted = qd_write_2.next_state.unwrap();
    assert!(
        persisted.providers[&pname("coderabbit")]
            .dispatch_timestamps
            .is_empty()
    );
    // Replay after commit is a strict NoPending no-op.
    let qd_replay =
        reconcile_pending(&persisted, pr(7), r1.target(), &qd_event, Some(&cr), &c20).unwrap();
    assert_eq!(qd_replay.next_state, None);
    assert_eq!(qd_replay.outcome.settlement, ReconcileSettlement::NoPending);

    // 4. Cascade to greptile (ledger already exists!) -> attempt increments to 2.
    let (after_gr_sub, r2) = submit_and_commit(&persisted, 7, sha("07"), "alice", &gr, &c20);
    assert_eq!(r2.attempt, 2);
    assert_eq!(r2.attempt_id, "pr7-07000000-a2");
    persisted = after_gr_sub;
    // Crash after Ambiguous before save(Unconfirmed): reconcile still resolves Succeeded directly (scenario 3).
    let amb = apply_trigger_result(
        &persisted,
        pr(7),
        r2.target(),
        &TriggerResult::Ambiguous {
            reason: "504".to_owned(),
        },
        &gr,
        &c20,
    )
    .unwrap();
    drop(amb.next_state);
    let ok = reconcile_pending(
        &persisted,
        pr(7),
        r2.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "done".to_owned(),
                billable_credits: Some(1),
            }),
            incomplete_evidence_reason: None,
        },
        Some(&gr),
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(40), false),
    )
    .unwrap();
    persisted = ok.next_state.unwrap();
    assert_eq!(persisted.providers[&pname("greptile")].monthly_count, 1);
    assert_eq!(
        persisted
            .ledger_entry(pr(7), &sha("07"))
            .unwrap()
            .completed_provider,
        Some(pname("greptile"))
    );

    // 5. Force-push evict_superseded_pending keeps reservation conservatively.
    let (s_new, _) = submit_and_commit(
        &persisted,
        7,
        sha("08"),
        "alice",
        &gr,
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(50), false),
    );
    assert_eq!(s_new.providers[&pname("greptile")].monthly_count, 3);
    let evicted = evict_superseded_pending(
        &s_new,
        pr(7),
        &sha("09"),
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(51), false),
    )
    .unwrap();
    assert!(evicted.outcome.is_some());
    let s_ev = evicted.next_state.unwrap();
    assert!(s_ev.pending_dispatches.is_empty());
    assert_eq!(s_ev.providers[&pname("greptile")].monthly_count, 3);
}

#[test]
fn uncertain_and_noop_block_subsequent_automatic_dispatch() {
    let t0 = utc(2026, 12, 17, 12, 0, 0);
    let cr = coderabbit_policy();
    let gr = greptile_policy(Some(10), 1);
    let policies = vec![cr.clone(), gr.clone()];
    let cfg = configured(&policies);
    let routing = RoutingPolicy::default();
    let comp = CompactionConfig::default();
    let c0 = ctx(&cfg, &routing, &comp, t0, false);

    // 1. Uncertain (via trigger Rejected, reconcile Resolved, Row 12 timeout, Row 21 defer ceiling)
    //    blocks subsequent automatic dispatch, ignores orphan markers, and allows manual retry.
    let s0 = PrState::empty(t0);
    let (s_sub, r1) = submit_and_commit(&s0, 1, sha("a1"), "alice", &cr, &c0);
    let s_unc = reconcile_pending(
        &s_sub,
        pr(1),
        r1.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Resolved(AttemptDisposition::Uncertain {
                reason: "unknown_skip_reason".to_owned(),
            }),
            incomplete_evidence_reason: None,
        },
        Some(&cr),
        &c0,
    )
    .unwrap()
    .next_state
    .unwrap();
    assert_eq!(
        s_unc
            .ledger_entry(pr(1), &sha("a1"))
            .unwrap()
            .terminal_state,
        Some(LedgerTerminalState::Uncertain)
    );
    let auto_plan = select_dispatch_candidate(
        &s_unc,
        &DispatchRequest {
            repository_id: REPO_ID,
            pr_number: pr(1),
            head_sha: sha("a1"),
            pr_author: "alice".to_owned(),
            manual: false,
        },
        &policies,
        &routing,
        t0 + TimeDelta::seconds(5),
    )
    .unwrap();
    assert!(matches!(
        auto_plan,
        DispatchPlan::TerminalForSha {
            state: LedgerTerminalState::Uncertain,
            ..
        }
    ));
    let auto_sub =
        begin_submit(&s_unc, &submit_req(1, sha("a1"), "alice", false), &gr, &c0).unwrap();
    assert_eq!(auto_sub.next_state, None);
    assert_eq!(
        auto_sub.outcome,
        BeginSubmitOutcome::TerminalForSha {
            state: LedgerTerminalState::Uncertain
        }
    );
    let orphan = adopt_orphaned_marker(
        &s_unc,
        &OrphanedMarker {
            repository_id: REPO_ID,
            pr_number: pr(1),
            sha: sha("a1"),
            provider: Some(gr.name.clone()),
            attempt: 2,
            comment_id: 99,
            created_at: t0,
            pr_author: "alice".to_owned(),
        },
        Some(&gr),
        &c0,
    )
    .unwrap();
    assert_eq!(
        orphan.outcome,
        AdoptMarkerOutcome::Ignored {
            reason: "already_terminal"
        }
    );
    // Manual retry IS permitted after Uncertain and clears terminal_state so state stays valid.
    let manual_sub =
        begin_submit(&s_unc, &submit_req(1, sha("a1"), "alice", true), &gr, &c0).unwrap();
    let s_retry = manual_sub.next_state.unwrap();
    assert_eq!(
        s_retry
            .ledger_entry(pr(1), &sha("a1"))
            .unwrap()
            .terminal_state,
        None
    );
    assert!(PrState::from_json_bytes(&s_retry.to_json_bytes().unwrap()).is_ok());

    // 2. NoOp (terminal for SHA) blocks BOTH automatic and manual dispatch.
    let (s_sub2, r2) = submit_and_commit(&s0, 2, sha("b2"), "alice", &cr, &c0);
    let s_noop = apply_trigger_result(
        &s_sub2,
        pr(2),
        r2.target(),
        &TriggerResult::Rejected(AttemptDisposition::NoOp {
            reason: "NO_REVIEWABLE_FILES".to_owned(),
        }),
        &cr,
        &c0,
    )
    .unwrap()
    .next_state
    .unwrap();
    assert_eq!(
        s_noop
            .ledger_entry(pr(2), &sha("b2"))
            .unwrap()
            .terminal_state,
        Some(LedgerTerminalState::NoOp)
    );
    for manual in [false, true] {
        let sub = begin_submit(
            &s_noop,
            &submit_req(2, sha("b2"), "alice", manual),
            &gr,
            &c0,
        )
        .unwrap();
        assert_eq!(sub.next_state, None);
        assert_eq!(
            sub.outcome,
            BeginSubmitOutcome::TerminalForSha {
                state: LedgerTerminalState::NoOp
            }
        );
    }

    // 3. Row 12 (Submitting timeout) and Row 21 (incomplete defer ceiling) also persist Uncertain.
    let s_r12 = reconcile_pending(
        &s_sub,
        pr(1),
        r1.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Waiting,
            incomplete_evidence_reason: None,
        },
        Some(&cr),
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(300), false),
    )
    .unwrap()
    .next_state
    .unwrap();
    assert_eq!(
        s_r12
            .ledger_entry(pr(1), &sha("a1"))
            .unwrap()
            .terminal_state,
        Some(LedgerTerminalState::Uncertain)
    );
    let s_pend = apply_trigger_result(
        &s_sub,
        pr(1),
        r1.target(),
        &TriggerResult::Accepted {
            trigger_comment_id: Some(1),
            dispatched_at_override: None,
            remote_review_id: None,
        },
        &cr,
        &c0,
    )
    .unwrap()
    .next_state
    .unwrap();
    let s_r21 = reconcile_pending(
        &s_pend,
        pr(1),
        r1.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Waiting,
            incomplete_evidence_reason: Some("issue_comments_truncated".to_owned()),
        },
        Some(&cr),
        &ctx(&cfg, &routing, &comp, t0 + TimeDelta::seconds(1200), false),
    )
    .unwrap()
    .next_state
    .unwrap();
    assert_eq!(
        s_r21
            .ledger_entry(pr(1), &sha("a1"))
            .unwrap()
            .terminal_state,
        Some(LedgerTerminalState::Uncertain)
    );
}

#[test]
fn stale_reconcile_cannot_evict_or_settle_newer_attempt_and_policy_name_checked() {
    let t0 = utc(2026, 12, 17, 12, 0, 0);
    let cr1 = coderabbit_policy();
    let mut cr2 = coderabbit_policy();
    cr2.name = pname("coderabbit-alt");
    let gr = greptile_policy(Some(10), 2);
    let cfg = configured(&[cr1.clone(), cr2.clone(), gr.clone()]);
    let routing = RoutingPolicy::default();
    let comp = CompactionConfig::default();
    let c0 = ctx(&cfg, &routing, &comp, t0, false);

    let s0 = PrState::empty(t0);
    let (s1, r_cr1) = submit_and_commit(&s0, 7, sha("07"), "alice", &cr1, &c0);
    let s2 = apply_trigger_result(
        &s1,
        pr(7),
        r_cr1.target(),
        &TriggerResult::Rejected(AttemptDisposition::TransientFailure {
            reason: "connect_error".to_owned(),
        }),
        &cr1,
        &c0,
    )
    .unwrap()
    .next_state
    .unwrap();

    // Case A: Fallback is different kind (Greptile). Replay stale CodeRabbit QuotaDenied.
    let (s_gr, r_gr) = submit_and_commit(&s2, 7, sha("07"), "alice", &gr, &c0);
    let stale_qd = ReconcileEvent::Probed {
        verdict: ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
            retry_after: Some(Duration::from_secs(600)),
            scope: LimitScope::RollingWindow,
            reason: "rate_limited".to_owned(),
        }),
        incomplete_evidence_reason: None,
    };
    for pol in [Some(&cr1), Some(&gr), None] {
        let upd = reconcile_pending(&s_gr, pr(7), r_cr1.target(), &stale_qd, pol, &c0).unwrap();
        assert_eq!(upd.next_state, None);
        assert_eq!(upd.outcome.settlement, ReconcileSettlement::NoPending);
        assert!(upd.outcome.stale_receipt);
    }
    // Stale Evict also ignored.
    let stale_ev = reconcile_pending(
        &s_gr,
        pr(7),
        r_cr1.target(),
        &ReconcileEvent::Evict {
            reason: EvictionReason::PrClosed,
        },
        Some(&cr1),
        &c0,
    )
    .unwrap();
    assert_eq!(stale_ev.next_state, None);
    assert!(stale_ev.outcome.stale_receipt);

    // Case B: Fallback is same kind (coderabbit-alt). Replay stale cr1 QuotaDenied.
    let (s_cr2, r_cr2) = submit_and_commit(&s2, 7, sha("07"), "alice", &cr2, &c0);
    let upd_same_kind =
        reconcile_pending(&s_cr2, pr(7), r_cr1.target(), &stale_qd, Some(&cr2), &c0).unwrap();
    assert_eq!(upd_same_kind.next_state, None);
    assert!(upd_same_kind.outcome.stale_receipt);
    assert_eq!(s_cr2.pending_dispatches[&pr(7)], r_cr2);
    assert!(
        s_cr2.providers[&pname("coderabbit-alt")]
            .author_cooldowns
            .is_empty()
    );

    // Case C: Mismatched policy.name for a live matching target returns Err without evicting.
    let bad_pol = reconcile_pending(
        &s_gr,
        pr(7),
        r_gr.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Waiting,
            incomplete_evidence_reason: None,
        },
        Some(&cr1),
        &c0,
    )
    .unwrap_err();
    assert!(matches!(bad_pol, StateError::Serialize { .. }));
    let bad_trig = apply_trigger_result(
        &s_gr,
        pr(7),
        r_gr.target(),
        &TriggerResult::Ambiguous {
            reason: "transient_failure".to_owned(),
        },
        &cr1,
        &c0,
    )
    .unwrap_err();
    assert!(matches!(bad_trig, StateError::Serialize { .. }));
}

#[test]
fn compaction_step2_capped_timestamps_preserve_consumed_quota_across_pending_refund() {
    let now = utc(2026, 12, 17, 12, 0, 0);
    let mut pol = coderabbit_policy();
    pol.limits.rolling_7d_cap = Some(nz(2));
    let cfg = configured(std::slice::from_ref(&pol));
    let routing = RoutingPolicy::default();

    let t_6h = now - TimeDelta::hours(6); // redundant completed (3rd oldest consumed)
    let t_5h = now - TimeDelta::hours(5); // completed (must survive!)
    let t_3h = now - TimeDelta::hours(3); // completed (must survive!)
    let t_2h = now - TimeDelta::hours(2); // pending (refundable!)

    let mut state = PrState::empty_for_repo(REPO_ID, now);
    state.revision = 1;
    let p_sha = sha("aa");
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(1),
        sha: p_sha.clone(),
        last_attempt: 1,
        attempted_providers: vec![pol.name.clone()],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t_2h,
    });
    let receipt = PendingReceipt {
        attempt_id: format_attempt_id(pr(1), &p_sha, 1),
        pr_number: pr(1),
        sha: p_sha,
        provider: pol.name.clone(),
        provider_kind: pol.kind,
        trigger_mode: pol.trigger_mode,
        attempt: 1,
        status: AttemptStatus::Pending,
        pr_author: "alice".to_owned(),
        dispatched_at: t_2h,
        first_in_progress_at: None,
        trigger_comment_id: Some(1),
        baseline_check_run_id: None,
        baseline_status_id: None,
        baseline_review_id: None,
        remote_review_id: None,
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    };
    state.pending_dispatches.insert(pr(1), receipt.clone());
    state.providers.insert(
        pol.name.clone(),
        PrProviderState {
            dispatch_timestamps: vec![t_6h, t_5h, t_3h, t_2h],
            ..PrProviderState::default()
        },
    );

    let full_len = state.to_json_bytes().unwrap().len();
    // Ask to drop 23 bytes (1 timestamp): only t_6h may be trimmed; t_5h, t_3h, t_2h must stay.
    let one_less = CompactionConfig {
        max_bytes: full_len - 23,
        reserve_headroom_bytes: 0,
        ..CompactionConfig::default()
    };
    compact_pr_state(&mut state, &cfg, &one_less, CompactionMode::Standard, now).unwrap();
    assert_eq!(
        state.providers[&pol.name].dispatch_timestamps,
        vec![t_5h, t_3h, t_2h]
    );

    // Asking to drop another timestamp must fail with BudgetExceeded rather than dropping t_5h.
    let too_tight = CompactionConfig {
        max_bytes: state.to_json_bytes().unwrap().len() - 10,
        reserve_headroom_bytes: 0,
        ..CompactionConfig::default()
    };
    assert!(matches!(
        compact_pr_state(&mut state, &cfg, &too_tight, CompactionMode::Standard, now),
        Err(StateError::BudgetExceeded { .. })
    ));

    // Now refund the pending t_2h review: t_5h and t_3h remain, so cap=2 is still exhausted!
    let default_comp = CompactionConfig::default();
    let c = ctx(&cfg, &routing, &default_comp, now, false);
    let after_refund = reconcile_pending(
        &state,
        pr(1),
        receipt.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
                reason: "transient_failure".to_owned(),
            }),
            incomplete_evidence_reason: None,
        },
        Some(&pol),
        &c,
    )
    .unwrap()
    .next_state
    .unwrap();
    assert_eq!(
        after_refund.providers[&pol.name].dispatch_timestamps,
        vec![t_5h, t_3h]
    );
    assert!(matches!(
        check_provider_readiness(&after_refund, &pol, "alice", now),
        Err(PrSkipReason::Rolling7dCapExceeded { count: 2, .. })
    ));
}

#[test]
fn compaction_step2_drops_newly_idle_orphan_provider_in_single_pass() {
    let now = utc(2026, 12, 17, 12, 0, 0);
    let cfg = BTreeMap::new();
    let mut state = PrState::empty_for_repo(REPO_ID, now);
    state.providers.insert(
        pname("orphan"),
        PrProviderState {
            dispatch_timestamps: vec![now - TimeDelta::hours(5)],
            ..PrProviderState::default()
        },
    );
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(1),
        sha: sha("11"),
        last_attempt: 1,
        attempted_providers: vec![pname("orphan")],
        completed_provider: Some(pname("orphan")),
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::minutes(10),
    });

    // Budget is 100 bytes smaller than current size: trimming the single timestamp (22 B)
    // alone is insufficient, but immediately dropping the now-idle orphan provider (~290 B)
    // fits within budget WITHOUT dropping the ledger entry!
    let full_len = state.to_json_bytes().unwrap().len();
    let config = CompactionConfig {
        max_bytes: full_len - 100,
        reserve_headroom_bytes: 0,
        ..CompactionConfig::default()
    };
    let report =
        compact_pr_state(&mut state, &cfg, &config, CompactionMode::Standard, now).unwrap();
    assert_eq!(report.trimmed_timestamps_over_1h, 1);
    assert_eq!(report.dropped_orphan_providers, 1);
    assert!(!state.providers.contains_key("orphan"));
    assert_eq!(state.attempt_ledger.len(), 1);

    // Strictly idempotent on second run.
    let bytes_once = state.to_json_bytes().unwrap();
    let report2 =
        compact_pr_state(&mut state, &cfg, &config, CompactionMode::Standard, now).unwrap();
    assert_eq!(report2.dropped_orphan_providers, 0);
    assert_eq!(state.to_json_bytes().unwrap(), bytes_once);
}

#[test]
fn crash_replay_covers_remaining_boundaries_and_orphan_cascade_marker() {
    let t0 = utc(2026, 12, 17, 12, 0, 0);
    let cr = coderabbit_policy();
    let gr = greptile_policy(Some(10), 1);
    let policies = vec![cr.clone(), gr.clone()];
    let cfg = configured(&policies);
    let routing = RoutingPolicy::default();
    let comp = CompactionConfig::default();
    let c0 = ctx(&cfg, &routing, &comp, t0, false);

    // Boundary A: Crash after save(Submitting) before vendor call -> timeout -> Uncertain ->
    // subsequent automatic dispatch blocked -> explicit manual retry succeeds at attempt 2.
    let s0 = PrState::empty(t0);
    let (s_sub, r1) = submit_and_commit(&s0, 1, sha("11"), "alice", &cr, &c0);
    let t_to = t0 + TimeDelta::seconds(300);
    let s_unc = reconcile_pending(
        &s_sub,
        pr(1),
        r1.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Waiting,
            incomplete_evidence_reason: None,
        },
        Some(&cr),
        &ctx(&cfg, &routing, &comp, t_to, false),
    )
    .unwrap()
    .next_state
    .unwrap();
    assert!(matches!(
        select_dispatch_candidate(
            &s_unc,
            &DispatchRequest {
                repository_id: REPO_ID,
                pr_number: pr(1),
                head_sha: sha("11"),
                pr_author: "alice".to_owned(),
                manual: false,
            },
            &policies,
            &routing,
            t_to + TimeDelta::seconds(1),
        )
        .unwrap(),
        DispatchPlan::TerminalForSha {
            state: LedgerTerminalState::Uncertain,
            ..
        }
    ));
    let manual = begin_submit(
        &s_unc,
        &submit_req(1, sha("11"), "alice", true),
        &gr,
        &ctx(&cfg, &routing, &comp, t_to + TimeDelta::seconds(2), false),
    )
    .unwrap();
    assert!(matches!(
        manual.outcome,
        BeginSubmitOutcome::Submitting { ref receipt, .. } if receipt.attempt == 2
    ));

    // Boundary B: Crash after committed rejection/timeout BEFORE reserving fallback ->
    // next select_dispatch_candidate picks fallback (greptile) at attempt 2.
    let (s_sub_b, rb1) = submit_and_commit(&s0, 2, sha("22"), "alice", &cr, &c0);
    let s_pend_b = apply_trigger_result(
        &s_sub_b,
        pr(2),
        rb1.target(),
        &TriggerResult::Accepted {
            trigger_comment_id: Some(10),
            dispatched_at_override: None,
            remote_review_id: None,
        },
        &cr,
        &c0,
    )
    .unwrap()
    .next_state
    .unwrap();
    let s_after_to = reconcile_pending(
        &s_pend_b,
        pr(2),
        rb1.target(),
        &ReconcileEvent::Probed {
            verdict: ProbeVerdict::Waiting,
            incomplete_evidence_reason: None,
        },
        Some(&cr),
        &ctx(&cfg, &routing, &comp, t_to, false),
    )
    .unwrap()
    .next_state
    .unwrap();
    // Runner crashes here before reserving greptile.
    let next_plan = select_dispatch_candidate(
        &s_after_to,
        &DispatchRequest {
            repository_id: REPO_ID,
            pr_number: pr(2),
            head_sha: sha("22"),
            pr_author: "alice".to_owned(),
            manual: false,
        },
        &policies,
        &routing,
        t_to + TimeDelta::seconds(5),
    )
    .unwrap();
    assert!(matches!(
        next_plan,
        DispatchPlan::Selected { ref provider, attempt: 2, .. } if provider == &gr.name
    ));

    // Boundary C: Recovery from orphaned cascade marker when ledger already exists
    // (attempted_providers = ["coderabbit"], last_attempt = 1) and pending_dispatches is empty.
    let adopted_cascade = adopt_orphaned_marker(
        &s_after_to,
        &OrphanedMarker {
            repository_id: REPO_ID,
            pr_number: pr(2),
            sha: sha("22"),
            provider: Some(gr.name.clone()),
            attempt: 2,
            comment_id: 20,
            created_at: t_to + TimeDelta::seconds(2),
            pr_author: "alice".to_owned(),
        },
        Some(&gr),
        &ctx(&cfg, &routing, &comp, t_to + TimeDelta::seconds(6), false),
    )
    .unwrap();
    assert!(matches!(
        adopted_cascade.outcome,
        AdoptMarkerOutcome::Adopted { ref receipt }
            if receipt.provider == gr.name && receipt.attempt == 2 && receipt.reservation_settled
    ));
    let s_recovered = adopted_cascade.next_state.unwrap();
    let entry = s_recovered.ledger_entry(pr(2), &sha("22")).unwrap();
    assert_eq!(entry.last_attempt, 2);
    assert_eq!(entry.attempted_providers, vec![cr.name, gr.name]);
}

#[test]
fn reset_clear_pending_preserves_new_watermarks_under_tight_ledger_limits_and_fails_on_budget() {
    let now = utc(2026, 12, 17, 12, 0, 0);
    let cr = coderabbit_policy();
    let gr = greptile_policy(Some(10), 1);
    let policies = vec![cr.clone(), gr.clone()];
    let cfg = configured(&policies);
    let routing = RoutingPolicy::default();
    let normal_comp = CompactionConfig::default();
    let c0 = ctx(&cfg, &routing, &normal_comp, now, false);

    let s0 = PrState::empty(now);
    let (s1, _r1) = submit_and_commit(&s0, 10, sha("aa"), "alice", &cr, &c0);
    let (s2, _r2) = submit_and_commit(&s1, 11, sha("bb"), "bob", &gr, &c0);

    // Constrained `max_ledger_entries = 1`: clearing both pending receipts must
    // preserve BOTH newly established `cleared_before_attempt` watermarks.
    let tight_comp = CompactionConfig {
        max_ledger_entries: 1,
        ..CompactionConfig::default()
    };
    let tight_ctx = ctx(
        &cfg,
        &routing,
        &tight_comp,
        now + TimeDelta::seconds(5),
        false,
    );
    let update = reset_providers(
        &s2,
        &PrResetOptions {
            provider: None,
            clear_pending: true,
        },
        &tight_ctx,
    )
    .unwrap();
    assert_eq!(update.outcome.cleared_pending.len(), 2);
    let next = update.next_state.unwrap();
    assert!(next.pending_dispatches.is_empty());
    assert_eq!(
        next.providers[&cr.name]
            .cleared_before_attempt
            .get(&format!("10:{}", sha("aa").as_str()))
            .copied(),
        Some(1)
    );
    assert_eq!(
        next.providers[&gr.name]
            .cleared_before_attempt
            .get(&format!("11:{}", sha("bb").as_str()))
            .copied(),
        Some(1)
    );
    assert!(next.ledger_entry(pr(10), &sha("aa")).is_some());
    assert!(next.ledger_entry(pr(11), &sha("bb")).is_some());

    // Subsequent ordinary state transition with `max_ledger_entries = 1` (and
    // empty protected_keys) must STILL preserve both non-expired watermarks.
    let mut after_second = next.clone();
    compact_pr_state(
        &mut after_second,
        &cfg,
        &tight_comp,
        CompactionMode::Standard,
        now + TimeDelta::seconds(10),
    )
    .unwrap();
    assert_eq!(
        after_second.providers[&cr.name]
            .cleared_before_attempt
            .get(&format!("10:{}", sha("aa").as_str()))
            .copied(),
        Some(1)
    );
    assert_eq!(
        after_second.providers[&gr.name]
            .cleared_before_attempt
            .get(&format!("11:{}", sha("bb").as_str()))
            .copied(),
        Some(1)
    );

    // Same-save orphan retention: unconfigured provider with >7d old pending
    // receipt, no monthly debit, and no active breaker must retain its entry
    // and newly created watermark during reset --clear-pending.
    let legacy_name = pname("legacy-removed");
    let old_ts = now - TimeDelta::days(10);
    let mut orphan_state = PrState::empty_for_repo(REPO_ID, old_ts);
    orphan_state.pending_dispatches.insert(
        pr(77),
        PendingReceipt {
            attempt_id: format_attempt_id(pr(77), &sha("cc"), 1),
            pr_number: pr(77),
            sha: sha("cc"),
            provider: legacy_name.clone(),
            provider_kind: ProviderKind::CodeRabbit,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "alice".to_owned(),
            dispatched_at: old_ts,
            first_in_progress_at: None,
            trigger_comment_id: Some(770),
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        },
    );
    orphan_state
        .providers
        .insert(legacy_name.clone(), PrProviderState::default());
    let orphan_reset = reset_providers(
        &orphan_state,
        &PrResetOptions {
            provider: Some(legacy_name.clone()),
            clear_pending: true,
        },
        &tight_ctx,
    )
    .unwrap();
    let orphan_next = orphan_reset.next_state.unwrap();
    assert_eq!(
        orphan_next.providers[&legacy_name]
            .cleared_before_attempt
            .get(&format!("77:{}", sha("cc").as_str()))
            .copied(),
        Some(1)
    );
    assert!(orphan_next.ledger_entry(pr(77), &sha("cc")).is_some());

    // Once TTL expires the final watermark of that unconfigured provider, a single
    // compaction pass drops the orphan provider immediately (idempotent on rerun).
    let mut after_ttl = orphan_next.clone();
    let ttl_report = compact_pr_state(
        &mut after_ttl,
        &cfg,
        &tight_comp,
        CompactionMode::Standard,
        now + TimeDelta::days(35),
    )
    .unwrap();
    assert_eq!(ttl_report.dropped_ledger_ttl, 1);
    assert_eq!(ttl_report.pruned_cleared_watermarks, 1);
    assert_eq!(ttl_report.dropped_orphan_providers, 1);
    assert!(!after_ttl.providers.contains_key(&legacy_name));
    let bytes_once = after_ttl.to_json_bytes().unwrap();
    let ttl_rerun = compact_pr_state(
        &mut after_ttl,
        &cfg,
        &tight_comp,
        CompactionMode::Standard,
        now + TimeDelta::days(35),
    )
    .unwrap();
    assert_eq!(ttl_rerun.dropped_orphan_providers, 0);
    assert_eq!(after_ttl.to_json_bytes().unwrap(), bytes_once);

    // Budget too small to hold the protected recovery entries must fail BEFORE saving.
    let tiny_comp = CompactionConfig {
        max_bytes: 200,
        reserve_headroom_bytes: 0,
        max_ledger_entries: 1,
        ..CompactionConfig::default()
    };
    let tiny_ctx = ctx(
        &cfg,
        &routing,
        &tiny_comp,
        now + TimeDelta::seconds(5),
        false,
    );
    let err = reset_providers(
        &s2,
        &PrResetOptions {
            provider: None,
            clear_pending: true,
        },
        &tiny_ctx,
    )
    .unwrap_err();
    assert!(
        matches!(err, StateError::BudgetExceeded { .. }),
        "got {err:?}"
    );
}
