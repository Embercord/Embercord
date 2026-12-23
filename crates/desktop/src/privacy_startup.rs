//! Shared suspended-startup privacy trial preparation, attachment and failure latch.
//! Both client profiles use the same policy/dependency/diagnostic paths. No trial is enabled here.
use crate::reference_scan::ReferenceScan;
use phoenix_hook::image::Image;
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;

const SCIENCE_BATCH_TRIAL: u8 = 1;
const CRASH_CLIENT_TRIAL: u8 = 2;
const METRICS_TRIAL: u8 = 4;
const SCIENCE_PRODUCER_TRIAL: u8 = 8;
static PRIVACY_TRIAL_FAILURES: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static TRIAL_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static REQUESTED_STAGES: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Development builds run explicit trials; normal builds follow the saved NoTrack choices.
pub(crate) fn development() -> bool {
    cfg!(feature = "native-development-hooks")
}
/// A development trial also needs its explicit variable; a normal build needs none.
pub(crate) fn trial_gate(variable: &str) -> bool {
    !development() || std::env::var_os(variable).as_deref() == Some(std::ffi::OsStr::new("1"))
}
/// NoTrack is on by default and users may switch the whole plugin off; then no block attaches.
/// An unreadable profile fails closed: the plugin counts as on.
pub(crate) fn plugin_enabled() -> bool {
    crate::config::policy_snapshot().is_err()
        || crate::config::effective_enable_snapshot().enabled("NoTrack")
}
/// Saved analytics choice. An unreadable or invalid profile fails closed: blocking stays on.
pub(crate) fn analytics_choice() -> bool {
    plugin_enabled()
        && crate::config::policy_snapshot()
            .ok()
            .is_none_or(|profile| crate::privacy_science::options_or_blocking(&profile).disable_analytics)
}
/// A normal build never stops Discord because a block no longer matches a new Discord version:
/// that block stays off and the Privacy card says so. Development trials keep the latch.
fn failure_phase() -> &'static str {
    if development() {
        "startup_stopped"
    } else {
        "unavailable"
    }
}

/// A running client can report that it requested development filtering. Startup
/// success alone cannot establish that any outbound submissions were prevented.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Coverage {
    /// Every saved block is off.
    Off,
    /// Every requested block attached.
    Active,
    /// Some requested blocks attached; the others no longer match this Discord version.
    Partial,
    Unavailable,
    TrialUnverified,
}

pub(crate) fn coverage() -> Coverage {
    if development() {
        return if TRIAL_REQUESTED.load(Ordering::Acquire) {
            Coverage::TrialUnverified
        } else {
            Coverage::Unavailable
        };
    }
    let requested = REQUESTED_STAGES.load(Ordering::Acquire);
    let failed = PRIVACY_TRIAL_FAILURES.load(Ordering::Acquire);
    if requested == 0 {
        Coverage::Off
    } else if failed == 0 {
        Coverage::Active
    } else if failed == requested {
        Coverage::Unavailable
    } else {
        Coverage::Partial
    }
}

/// Only a development trial stops startup; see `failure_phase`.
pub(crate) fn failed() -> bool {
    development() && PRIVACY_TRIAL_FAILURES.load(Ordering::Acquire) != 0
}
pub(crate) fn begin() {
    // Bits remain set through errors/panic; clear each only after its complete trial attaches.
    let required_trials = if crate::privacy_science_batch::requested() {
        SCIENCE_BATCH_TRIAL
    } else {
        0
    } | if crate::privacy_crash::requested() {
        CRASH_CLIENT_TRIAL
    } else {
        0
    } | if crate::privacy_metrics::requested() {
        METRICS_TRIAL
    } else {
        0
    } | if crate::privacy_science::requested() {
        SCIENCE_PRODUCER_TRIAL
    } else {
        0
    };
    TRIAL_REQUESTED.store(required_trials != 0, Ordering::Release);
    REQUESTED_STAGES.store(required_trials, Ordering::Release);
    PRIVACY_TRIAL_FAILURES.store(required_trials, Ordering::Release);
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    metrics: Result<Option<crate::privacy_metrics::Prepared>, String>,
    science: Result<Option<crate::privacy_science::Prepared>, String>,
    science_batch: Result<Option<crate::privacy_science_batch::Prepared>, String>,
    crash: Result<Option<crate::privacy_crash::Prepared>, String>,
    sentry: Result<Option<crate::privacy_sentry::Prepared>, String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct RequiredStages {
    metrics: bool,
    analytics: bool,
    batch: bool,
    crash: bool,
}

impl RequiredStages {
    fn current() -> Self {
        Self {
            metrics: crate::privacy_metrics::requested(),
            analytics: crate::privacy_science::requested(),
            batch: crate::privacy_science_batch::requested(),
            crash: crate::privacy_crash::requested(),
        }
    }

    fn validate(self, present: [bool; 5]) -> Result<(), String> {
        if self.batch && !self.analytics {
            return Err("privacy: batch preparation requires analytics".into());
        }
        if present
            != [
                self.metrics,
                self.analytics,
                self.batch,
                self.crash,
                self.crash,
            ]
        {
            return Err("privacy: cached stages differ from the requested policy".into());
        }
        Ok(())
    }
}

fn validate_policy(
    expected: embercord_features::no_track::Options,
    producer: embercord_features::no_track::Options,
    batch: Option<embercord_features::no_track::Options>,
) -> Result<(), String> {
    if producer != expected || batch.is_some_and(|options| options != expected) {
        return Err("privacy: cached choices differ from the saved policy".into());
    }
    Ok(())
}

impl Prepared {
    /// A successful empty stage only satisfies an unrequested capability.
    /// Fresh, bundled and locally cached plans all use this contract.
    pub(crate) fn validate_requested(&self) -> Result<(), String> {
        if !development() {
            return self.validate_saved_choices();
        }
        let errors = [
            self.metrics.as_ref().err(),
            self.science.as_ref().err(),
            self.science_batch.as_ref().err(),
            self.crash.as_ref().err(),
            self.sentry.as_ref().err(),
        ];
        if errors.iter().any(Option::is_some) {
            return Err(errors
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(" | "));
        }
        let analytics = self.science.as_ref().ok().and_then(Option::as_ref);
        let batch = self.science_batch.as_ref().ok().and_then(Option::as_ref);
        RequiredStages::current().validate([
            matches!(&self.metrics, Ok(Some(_))),
            analytics.is_some(),
            batch.is_some()
                || (crate::privacy_science_batch::requested()
                    && analytics.is_some_and(|p| p.covers_batch())),
            matches!(&self.crash, Ok(Some(_))),
            matches!(&self.sentry, Ok(Some(_))),
        ])?;
        if let Some(producer) = analytics {
            validate_policy(
                crate::privacy_science::startup_options()?,
                producer.options(),
                batch.map(|plan| plan.saved_policy()),
            )?;
        }
        Ok(())
    }
}

impl Prepared {
    /// Normal builds: a stage that no longer matches this Discord version is recorded and skipped,
    /// never a startup error. The plan must still have tried exactly the saved choices, so a
    /// cached plan is rebuilt after a choice changes, and a prepared policy must match it.
    fn validate_saved_choices(&self) -> Result<(), String> {
        let analytics = self.science.as_ref().ok().and_then(Option::as_ref);
        let covered = crate::privacy_science_batch::requested()
            && analytics.is_some_and(|p| p.covers_batch());
        let tried = [
            !matches!(self.metrics, Ok(None)),
            !matches!(self.science, Ok(None)),
            !matches!(self.science_batch, Ok(None)) || covered,
            !matches!(self.crash, Ok(None)),
            !matches!(self.sentry, Ok(None)),
        ];
        let r = RequiredStages::current();
        if tried != [r.metrics, r.analytics, r.batch, r.crash, r.crash] {
            return Err("privacy: cached stages differ from the saved choices".into());
        }
        if let Some(producer) = analytics {
            let batch = self.science_batch.as_ref().ok().and_then(Option::as_ref);
            validate_policy(
                crate::privacy_science::startup_options()?,
                producer.options(),
                batch.map(|plan| plan.saved_policy()),
            )?;
        }
        Ok(())
    }
}

pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Prepared {
    let metrics = if crate::privacy_metrics::requested() {
        crate::privacy_metrics::prepare_scanned(scan).map(Some)
    } else {
        Ok(None)
    };
    let science = if crate::privacy_science::requested() {
        crate::privacy_science::prepare_scanned(scan).map(Some)
    } else {
        Ok(None)
    };
    let science_batch = if crate::privacy_science_batch::requested() {
        (|| {
            let producer = science
                .as_ref()
                .map_err(|_| "science batch: blocked by producer preparation failure".to_owned())?
                .as_ref()
                .ok_or_else(|| "science batch: producer preparation is absent".to_owned())?;
            // The 101989 producer hook decides every event, with its properties, before a record
            // can reach the queue or a sink; no separate batch filter exists or is needed.
            let Some((found, options, layout)) = producer.batch_inputs() else {
                return Ok(None);
            };
            crate::privacy_science_batch::prepare_scanned(scan, found, options, layout).map(Some)
        })()
    } else {
        Ok(None)
    };
    let crash = if crate::privacy_crash::requested() {
        crate::privacy_crash::prepare_scanned(scan).map(Some)
    } else {
        Ok(None)
    };
    let sentry = if crate::privacy_sentry::requested() {
        crate::privacy_sentry::prepare_scanned(scan).map(Some)
    } else {
        Ok(None)
    };
    Prepared {
        metrics,
        science,
        science_batch,
        crash,
        sentry,
    }
}

/// Call only after all image reference indexes are released in suspended pre-entry startup.
pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) {
    let Prepared {
        metrics,
        science,
        science_batch,
        crash,
        sentry,
    } = prepared;
    if crate::privacy_metrics::requested() {
        let result: Result<(), String> = metrics.and_then(|prepared| match prepared {
            None => Err("Metrics discard preparation is absent".into()),
            Some(prepared) => {
                #[cfg(target_arch = "x86_64")]
                {
                    // SAFETY: same suspended pre-host-entry phase as the existing hooks;
                    // all immutable reference indexes have been released above.
                    unsafe { crate::privacy_metrics::attach_prepared(image, prepared) }
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    let _ = prepared;
                    Err("Metrics discard requires a native development build".into())
                }
            }
        });
        if let Err(error) = &result {
            log::warn!("privacy metrics discard failed or is indeterminate: {error}");
        } else {
            PRIVACY_TRIAL_FAILURES.fetch_and(!METRICS_TRIAL, Ordering::Release);
        }
        if let Ok(dir) = embercord_core::data_directory()
            && let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::json!({
                "schema":1,
                "phase":if result.is_ok(){"applied"}else{failure_phase()},
                "error":result.err(),
                "scope":"one native metrics batch discard route",
                "analytics_suppression_verified":false,
                "crash_suppression_verified":false,
                "complete_privacy_verified":false,
            }))
        {
            let _ = std::fs::write(dir.join("metrics-discard-status.json"), bytes);
        }
    }
    let mut science_filter_applied = false;
    let producer_covers_batch = science
        .as_ref()
        .ok()
        .and_then(Option::as_ref)
        .is_some_and(|p| p.covers_batch());
    if crate::privacy_science::requested() {
        let result: Result<(), String> = science.and_then(|prepared| match prepared {
            None => Err("Science filter preparation is absent".into()),
            Some(prepared) => {
                #[cfg(target_arch = "x86_64")]
                {
                    // SAFETY: pre-host-entry, with all immutable scan indexes released above.
                    unsafe { crate::privacy_science::attach_prepared(image, prepared) }
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    let _ = prepared;
                    Err("Science filter requires a native development build".into())
                }
            }
        });
        science_filter_applied = result.is_ok();
        if let Err(error) = &result {
            log::warn!("privacy science filter failed or is indeterminate: {error}");
        } else {
            PRIVACY_TRIAL_FAILURES.fetch_and(!SCIENCE_PRODUCER_TRIAL, Ordering::Release);
        }
        if let Ok(dir) = embercord_core::data_directory()
            && let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::json!({
                "schema":1,
                "phase":if result.is_ok(){"applied"}else{failure_phase()},
                "error":result.err(),
                "scope":"one native science producer rejection route",
                "policy_requires_restart":true,
                "analytics_suppression_verified":false,
                "crash_suppression_verified":false,
                "complete_privacy_verified":false,
            }))
        {
            let _ = std::fs::write(dir.join("science-filter-status.json"), bytes);
        }
    }
    if crate::privacy_science_batch::requested() {
        let result: Result<(), String> = science_batch.and_then(|prepared| match prepared {
            _ if !science_filter_applied => Err("Science producer filter did not attach".into()),
            None if producer_covers_batch => Ok(()),
            None => Err("Science batch preparation is absent".into()),
            Some(prepared) => {
                #[cfg(target_arch = "x86_64")]
                {
                    // SAFETY: pre-host-entry, after shared indexes are released. Every executor
                    // remains excluded; a failed two-call trial stops this fresh process below.
                    unsafe { crate::privacy_science_batch::attach_prepared(image, prepared) }
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    let _ = prepared;
                    Err("Science batch requires a native development build".into())
                }
            }
        });
        if let Err(error) = &result {
            log::warn!("privacy science batch trial could not attach: {error}");
        } else {
            PRIVACY_TRIAL_FAILURES.fetch_and(!SCIENCE_BATCH_TRIAL, Ordering::Release);
        }
        if let Ok(dir) = embercord_core::data_directory()
            && let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::json!({
                "schema":1,
                "phase":if result.is_ok(){"applied"}else{failure_phase()},
                "error":result.err(),
                "scope":if producer_covers_batch {"covered: the producer decides each event before it is queued"} else {"two locked native science batch builder calls"},
                "policy_requires_restart":true,
                "analytics_suppression_verified":false,
                "durable_deletion_verified":false,
                "crash_suppression_verified":false,
                "complete_privacy_verified":false,
            }))
        {
            let _ = std::fs::write(dir.join("science-batch-filter-status.json"), bytes);
        }
    }
    if crate::privacy_crash::requested() {
        let crash_result: Result<(), String> = crash
            .and_then(|prepared| match prepared {
                None => Err("Crash client preparation is absent".into()),
                Some(prepared) => {
                    #[cfg(target_arch = "x86_64")]
                    {
                        // SAFETY: suspended pre-host-entry phase; scan indexes released and all
                        // executors excluded. Any partial attachment stops this fresh process.
                        unsafe { crate::privacy_crash::attach_prepared(image, prepared) }
                    }
                    #[cfg(not(target_arch = "x86_64"))]
                    {
                        let _ = prepared;
                        Err("Crash client block requires a native development build".into())
                    }
                }
            });
        // Independent in normal builds: a crash locator that no longer matches must not leave a
        // prepared Sentry block unattached. Development trials keep the original short-circuit.
        let sentry_result: Result<(), String> = if crash_result.is_err() && development() {
            Err("Sentry transport waits for the crash client trial".into())
        } else {
                sentry.and_then(|prepared| match prepared {
                    None => Err("Sentry transport preparation is absent".into()),
                    Some(prepared) => {
                        #[cfg(target_arch = "x86_64")]
                        {
                            // SAFETY: same suspended pre-entry installation as the legacy stage.
                            // The startup trial bit remains set until both stages finish.
                            unsafe { crate::privacy_sentry::attach_prepared(image, prepared) }
                        }
                        #[cfg(not(target_arch = "x86_64"))]
                        {
                            let _ = prepared;
                            Err("Sentry transport block requires a native development build".into())
                        }
                    }
                })
        };
        let result: Result<(), String> = match (crash_result, sentry_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(a), Ok(())) => Err(a),
            (Ok(()), Err(b)) => Err(b),
            (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        };
        if let Err(error) = &result {
            log::warn!("privacy crash client block could not attach: {error}");
        } else {
            PRIVACY_TRIAL_FAILURES.fetch_and(!CRASH_CLIENT_TRIAL, Ordering::Release);
        }
        if let Ok(dir) = embercord_core::data_directory()
            && let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::json!({
                "schema":1, "phase":if result.is_ok(){"applied"}else{failure_phase()},
                "error":result.err(), "scope":"validated crash client absence and Sentry default/current explicit factory absence; native exercise and complete suppression remain unverified",
                "crash_suppression_verified":false, "complete_privacy_verified":false,
            }))
        {
            let _ = std::fs::write(dir.join("crash-client-block-status.json"), bytes);
        }
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    use embercord_features::no_track::Options;

    #[test]
    fn queue_only_request_is_rejected_before_startup() {
        // Use a fresh process for the actual environment gates and failure latch.
        const PROBE: &str = "EMBERCORD_TEST_QUEUE_ONLY";
        if std::env::var_os(PROBE).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "privacy_startup::policy_tests::queue_only_request_is_rejected_before_startup",
                    "--test-threads=1",
                ])
                .env(PROBE, "1")
                .env("EMBERCORD_SCIENCE_BATCH_FILTER", "1")
                .env_remove("EMBERCORD_SCIENCE_FILTER")
                .env_remove("EMBERCORD_METRICS_DISCARD")
                .env_remove("EMBERCORD_CRASH_CLIENT_BLOCK")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        let requested = RequiredStages::current();
        if development() {
            // A batch-only development trial is incomplete and must stop preparation.
            assert!(!requested.analytics && requested.batch);
            begin();
            assert!(failed());
            assert_eq!(coverage(), Coverage::TrialUnverified);
            assert!(requested.validate([false; 5]).is_err());
        } else {
            // Normal builds ignore trial variables: the saved (default) choices request every
            // stage, and nothing has attached yet, so nothing is active and nothing stops startup.
            assert!(requested.analytics && requested.batch && requested.metrics && requested.crash);
            begin();
            assert!(!failed());
            assert_eq!(coverage(), Coverage::Unavailable);
        }
    }

    #[test]
    fn only_a_complete_matching_stage_set_is_accepted() {
        for flags in 0..16 {
            let req = RequiredStages {
                metrics: flags & 1 != 0,
                analytics: flags & 2 != 0,
                batch: flags & 4 != 0,
                crash: flags & 8 != 0,
            };
            for bits in 0..32 {
                let present = std::array::from_fn(|i| bits & (1 << i) != 0);
                let mut expected = flags;
                if req.crash {
                    expected |= 16;
                }
                assert_eq!(
                    req.validate(present).is_ok(),
                    bits == expected && (!req.batch || req.analytics)
                );
            }
        }
    }

    #[test]
    fn a_stale_badge_exception_cannot_return_through_either_cache() {
        let defaults = Options::default();
        let private = Options {
            allow_badge_tracking: false,
            ..defaults
        };
        assert!(validate_policy(private, private, None).is_ok());
        assert!(validate_policy(private, private, Some(private)).is_ok());
        assert!(validate_policy(private, defaults, Some(private)).is_err());
        assert!(validate_policy(private, private, Some(defaults)).is_err());
        assert!(
            validate_policy(
                private,
                Options {
                    disable_analytics: false,
                    ..private
                },
                None
            )
            .is_err()
        );
    }

    #[test]
    fn a_failed_stage_cannot_hide_a_second_failure() {
        let plan = Prepared {
            metrics: Err("metrics failed".into()),
            science: Ok(None),
            science_batch: Ok(None),
            crash: Err("crash failed".into()),
            sentry: Ok(None),
        };
        if development() {
            let report = plan.validate_requested().unwrap_err();
            assert!(report.contains("metrics failed") && report.contains("crash failed"));
        }
    }

    #[test]
    fn normal_builds_skip_a_failed_stage_but_require_the_saved_stage_set() {
        if development() {
            return;
        }
        // Default saved choices request every stage. A failed stage is still "tried".
        let tried = Prepared {
            metrics: Err("metrics no longer matches".into()),
            science: Err("analytics no longer matches".into()),
            science_batch: Err("science batch: blocked by producer preparation failure".into()),
            crash: Err("crash no longer matches".into()),
            sentry: Err("sentry no longer matches".into()),
        };
        assert!(tried.validate_requested().is_ok());
        // A plan cached before a choice was turned on is rebuilt.
        let stale = Prepared {
            metrics: Ok(None),
            ..tried
        };
        assert!(stale.validate_requested().is_err());
    }
}

/// Saved metrics and crash-report choices. Missing and null keep the blocking default; any other
/// non-Boolean value is an error rather than a silent default.
pub(crate) fn saved_reporting(
    profile: &embercord_core::Profile,
) -> Result<embercord_features::no_track::Reporting, String> {
    let preference = profile.plugins.get("NoTrack");
    let defaults = embercord_features::no_track::Reporting::default();
    let boolean =
        |name: &str, default: bool| match preference.and_then(|value| value.settings.get(name)) {
            None | Some(serde_json::Value::Null) => Ok(default),
            Some(serde_json::Value::Bool(value)) => Ok(*value),
            Some(_) => Err("privacy: invalid reporting setting".to_owned()),
        };
    Ok(embercord_features::no_track::Reporting {
        disable_metrics: boolean("disableMetrics", defaults.disable_metrics)?,
        disable_crash_reports: boolean("disableCrashReporting", defaults.disable_crash_reports)?,
    })
}

/// A stage stays requested unless the saved profile explicitly turns it off. An unreadable or
/// invalid profile fails closed: suppression stays requested.
pub(crate) fn reporting_choice(pick: fn(embercord_features::no_track::Reporting) -> bool) -> bool {
    plugin_enabled()
        && crate::config::policy_snapshot()
        .ok()
        .and_then(|profile| saved_reporting(&profile).ok())
        .is_none_or(pick)
}
