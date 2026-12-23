//! Vencord NoTrack's analytics policy (2022 Vendicated and contributors, GPL-3.0-or-later).
//! Native adapters own event completion, queue cleanup and settings. This module performs no IO.

pub mod analytics_json;
pub mod delivery;

use serde::{Deserialize, Serialize};
use embercord_plugin_api::privacy::OptionalReport as ReportKind;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub disable_analytics: bool,
    pub allow_badge_tracking: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            disable_analytics: true,
            allow_badge_tracking: true,
        }
    }
}

/// Native report suppression outside analytics. Both are independent of the analytics and badge
/// choices and default to blocking. Sentry crash reports follow the crash-report choice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reporting {
    pub disable_metrics: bool,
    pub disable_crash_reports: bool,
}

impl Default for Reporting {
    fn default() -> Self {
        Self {
            disable_metrics: true,
            disable_crash_reports: true,
        }
    }
}

/// Only actual string values are supplied. Missing, null and all other JSON variants are None.
/// That distinction preserves the source's strict string comparisons without allocating JSON.
/// A failed native read is an error outside this type; never convert it to None/defaults.
#[derive(Clone, Copy, Debug, Default)]
pub struct BadgeProperties<'a> {
    pub context: Option<&'a [u8]>,
    pub participant_type: Option<&'a [u8]>,
}

/// Exact source isBadgeEvent predicate; names/values are case-sensitive, untrimmed bytes.
/// Properties are read lazily only for one of the three conditional stream events.
pub fn is_badge_event<'a>(name: &[u8], properties: impl FnOnce() -> BadgeProperties<'a>) -> bool {
    analytics_kind(name, properties) != ReportKind::Analytics
}

fn analytics_kind<'a>(name: &[u8], properties: impl FnOnce() -> BadgeProperties<'a>) -> ReportKind {
    let outgoing = match name {
        b"launch_game" => return ReportKind::GameLaunch,
        b"running_game_heartbeat" => return ReportKind::GameHeartbeat,
        b"media_session_joined" => ReportKind::OutgoingStreamJoin,
        b"video_stream_started" => ReportKind::OutgoingStreamStart,
        b"video_stream_ended" => ReportKind::OutgoingStreamEnd,
        _ => return ReportKind::Analytics,
    };
    let fields = properties();
    if fields.context == Some(b"stream") && fields.participant_type != Some(b"receiver") {
        outgoing
    } else {
        ReportKind::Analytics
    }
}

impl Options {
    /// The saved choice for a sender that can distinguish individual events.
    pub fn blocks_all_analytics(self) -> bool {
        self.disable_analytics && !self.allow_badge_tracking
    }

    /// Analytics only: metrics and crash-report suppression are independent of both options.
    /// A rejected event still needs its native completion/ownership path; never just skip a poll.
    pub fn allows_analytics<'a>(
        self,
        name: &[u8],
        properties: impl FnOnce() -> BadgeProperties<'a>,
    ) -> bool {
        !self.disable_analytics || (self.allow_badge_tracking && is_badge_event(name, properties))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_badge_filter_and_option_choices_preserve_source_behavior() {
        let defaults = Options::default();
        assert!(defaults.disable_analytics && defaults.allow_badge_tracking);
        for name in [b"launch_game".as_slice(), b"running_game_heartbeat"] {
            assert!(defaults.allows_analytics(name, || panic!("game needs no properties")));
        }
        for name in [
            b"media_session_joined".as_slice(),
            b"video_stream_started",
            b"video_stream_ended",
        ] {
            for (context, participant_type, allowed) in [
                (Some(b"stream".as_slice()), None, true),
                (Some(b"stream"), Some(b"sender".as_slice()), true),
                (Some(b"stream"), Some(b"receiver"), false),
                (None, None, false),
                (Some(b"call"), None, false),
                (Some(b"Stream"), None, false),
            ] {
                assert_eq!(
                    defaults.allows_analytics(name, || BadgeProperties {
                        context,
                        participant_type,
                    }),
                    allowed
                );
            }
        }
        for name in [b"unrelated".as_slice(), b" launch_game", b"Launch_game"] {
            assert!(
                !defaults.allows_analytics(name, || panic!("unknown name needs no properties"))
            );
        }
        assert!(
            !Options {
                allow_badge_tracking: false,
                ..defaults
            }
            .allows_analytics(b"launch_game", || panic!("opt-out needs no properties"))
        );
        for allow_badge_tracking in [false, true] {
            assert!(
                Options {
                    disable_analytics: false,
                    allow_badge_tracking
                }
                .allows_analytics(b"unrelated", || panic!(
                    "disabled filter needs no properties"
                ))
            );
        }
    }
}
