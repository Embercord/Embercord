//! Local trial route. It has no reference to a voice callback. Every
//! outcome returns false to the enclosing stock click wrapper.
use super::{
    ChannelKind, Decision,
    dispatch::{Click, Dispatch, Target},
};
use serde::Serialize;
use std::time::Duration;

#[cfg(feature = "native-development-hooks")]
pub(super) fn requested() -> bool {
    std::env::var("EMBERCORD_OFFICIAL_VOICE_DOUBLE_CLICK_RECORDER").as_deref() == Ok("1")
}

#[derive(Default, Serialize)]
struct Outcomes {
    blocked: u32,
    allowed: u32,
    disabled_allowed: u32,
    selected_allowed: u32,
    repeated_detail: u32,
}

#[derive(Default, Serialize)]
struct Counts {
    ready: bool,
    rejected: u32,
    last_unresolved: Option<&'static str>,
    voice_surface: bool,
    mapped: bool,
    mapped_in_release: bool,
    selected_reader: bool,
    mana_row: bool,
    retained_row: bool,
    alternate_rendered: bool,
    body_received: bool,
    ambiguous_navigation: u32,
    #[cfg(feature = "native-development-hooks")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unresolved_ui_calls: Vec<u32>,
    ambiguous_detail: [u32; 3],
    mention_detail: [u32; 3],
    comparison_voice: [u32; 2],
    comparison_stage: [u32; 2],
    text_as_voice: Outcomes,
    text_as_stage: Outcomes,
    voice_row: Outcomes,
    stage_row: Outcomes,
    other_row: Outcomes,
    voice_mention: Outcomes,
    stage_mention: Outcomes,
    other_mention: Outcomes,
}

#[derive(Default)]
struct Recorder {
    enabled: Dispatch,
    disabled: Dispatch,
    selected: Dispatch,
    comparison: Dispatch,
    projected_rows: [Dispatch; 2],
    counts: Counts,
}

fn detail_bin(detail: i32) -> usize {
    detail.clamp(0, 2) as usize
}

impl Recorder {
    fn record(&mut self, input: Option<Click>, time: Duration) -> bool {
        let Some(click) = input.filter(|_| self.counts.ready) else {
            self.enabled.reset();
            self.disabled.reset();
            self.selected.reset();
            for projected in &self.projected_rows {
                projected.reset();
            }
            self.counts.rejected = self.counts.rejected.saturating_add(1);
            return false;
        };
        let count = match click.target {
            Target::Row {
                kind: ChannelKind::Voice,
                ..
            } => &mut self.counts.voice_row,
            Target::Row {
                kind: ChannelKind::Stage,
                ..
            } => &mut self.counts.stage_row,
            Target::Row { .. } => &mut self.counts.other_row,
            Target::Mention {
                kind: Some(ChannelKind::Voice),
                ..
            } => &mut self.counts.voice_mention,
            Target::Mention {
                kind: Some(ChannelKind::Stage),
                ..
            } => &mut self.counts.stage_mention,
            Target::Mention { .. } => &mut self.counts.other_mention,
        };
        let increment = |n: &mut u32| *n = n.saturating_add(1);
        match self.enabled.decide(click, true, time) {
            Decision::Continue => increment(&mut count.allowed),
            Decision::Suppress => increment(&mut count.blocked),
        }
        // The two comparison decisions are deliberately disconnected too.
        // Neither the saved switch nor the selected channel is changed.
        if self.disabled.decide(click, false, time) == Decision::Continue {
            increment(&mut count.disabled_allowed);
        }
        match click.target {
            Target::Row { kind, .. } => {
                // Only an ordinary row is eligible as a test surface.
                // Keep both clocks separate. The native continuation is
                // unavailable here, including when a pair completes.
                if kind == ChannelKind::Other {
                    for ((projected, counts), clock) in [
                        (ChannelKind::Voice, &mut self.counts.text_as_voice),
                        (ChannelKind::Stage, &mut self.counts.text_as_stage),
                    ]
                    .into_iter()
                    .zip(&self.projected_rows)
                    {
                        let row = Click {
                            target: Target::Row {
                                kind: projected,
                                selected: None,
                            },
                            ..click
                        };
                        match clock.decide(row, true, time) {
                            Decision::Continue => increment(&mut counts.allowed),
                            Decision::Suppress => increment(&mut counts.blocked),
                        }
                        if self.disabled.decide(row, false, time) == Decision::Continue {
                            increment(&mut counts.disabled_allowed);
                        }
                        let active = Click {
                            target: Target::Row {
                                kind: projected,
                                selected: Some(row.channel),
                            },
                            ..row
                        };
                        if self.selected.decide(active, true, time) == Decision::Continue {
                            increment(&mut counts.selected_allowed);
                        }
                    }
                }
                let selected = Click {
                    target: Target::Row {
                        kind,
                        selected: Some(click.channel),
                    },
                    ..click
                };
                if self.selected.decide(selected, true, time) == Decision::Continue {
                    increment(&mut count.selected_allowed);
                }
            }
            Target::Mention { detail, .. } => {
                if detail >= 2 {
                    increment(&mut count.repeated_detail);
                }
                increment(&mut self.counts.mention_detail[detail_bin(detail)]);
                // Compare both policies against exactly this UI event. Only
                // the observed destination above contributes to real counts.
                for (kind, counters) in [
                    (ChannelKind::Voice, &mut self.counts.comparison_voice),
                    (ChannelKind::Stage, &mut self.counts.comparison_stage),
                ] {
                    let comparison = Click {
                        target: Target::Mention {
                            kind: Some(kind),
                            detail,
                        },
                        ..click
                    };
                    let allowed =
                        self.comparison.decide(comparison, true, time) == Decision::Continue;
                    increment(&mut counters[usize::from(allowed)]);
                }
            }
        }
        false
    }
}

#[cfg(feature = "native-development-hooks")]
impl Counts {
    fn persist(&self) -> Result<(), String> {
        let output = embercord_core::data_directory()
            .map_err(|_| "Voice trial directory unavailable")?
            .join("voice-double-click-counts.json");
        let bytes = serde_json::to_vec(self).map_err(|_| "Voice trial summary unavailable")?;
        std::fs::write(output, bytes).map_err(|_| "Voice trial summary not writable".into())
    }
}

#[cfg(feature = "native-development-hooks")]
static COUNTS: std::sync::OnceLock<std::sync::Mutex<Recorder>> = std::sync::OnceLock::new();

#[cfg(feature = "native-development-hooks")]
fn mark_once(flag: fn(&mut Counts) -> &mut bool) {
    if let Some(lock) = COUNTS.get()
        && let Ok(mut recorder) = lock.lock()
    {
        let field = flag(&mut recorder.counts);
        if !*field {
            *field = true;
            let _ = recorder.counts.persist();
        }
    }
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn unresolved(stage: &'static str) {
    if let Some(lock) = COUNTS.get()
        && let Ok(mut recorder) = lock.lock()
    {
        recorder.counts.last_unresolved = Some(stage);
    }
}
#[cfg(feature = "native-development-hooks")]
pub(super) fn mapped(scoped: bool) {
    mark_once(|c| &mut c.mapped);
    if scoped {
        mark_once(|c| &mut c.mapped_in_release);
    }
}
#[cfg(feature = "native-development-hooks")]
pub(super) fn voice_surface() {
    mark_once(|c| &mut c.voice_surface);
}
#[cfg(feature = "native-development-hooks")]
pub(super) fn observed_row(index: usize) {
    match index {
        0 => mark_once(|c| &mut c.mana_row),
        1 => mark_once(|c| &mut c.retained_row),
        _ => {}
    }
}
#[cfg(feature = "native-development-hooks")]
pub(super) fn selected_reader() {
    mark_once(|c| &mut c.selected_reader);
}
#[cfg(feature = "native-development-hooks")]
pub(super) fn observed_body() {
    mark_once(|c| &mut c.body_received);
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn alternate_rendered() {
    mark_once(|c| &mut c.alternate_rendered);
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn ambiguous(detail: Option<i32>) {
    if let Some(lock) = COUNTS.get()
        && let Ok(mut recorder) = lock.lock()
    {
        let c = &mut recorder.counts;
        if c.ambiguous_navigation == 0 {
            c.unresolved_ui_calls = ui_calls();
        }
        c.ambiguous_navigation = c.ambiguous_navigation.saturating_add(1);
        let bin = &mut c.ambiguous_detail[detail_bin(detail.unwrap_or(0))];
        *bin = bin.saturating_add(1);
        let _ = c.persist();
    }
}

#[cfg(feature = "native-development-hooks")]
struct Code {
    base: usize,
    ranges: Vec<std::ops::Range<usize>>,
}
#[cfg(feature = "native-development-hooks")]
static HOST: std::sync::OnceLock<Code> = std::sync::OnceLock::new();

// As in message_row_selection, keep only module-relative return offsets
// in the signed host's executable sections for the first unresolved UI
// handoff. No argument, stack contents, native pointer or unrelated module.
#[cfg(feature = "native-development-hooks")]
fn ui_calls() -> Vec<u32> {
    use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;
    let Some(image) = HOST.get() else {
        return vec![];
    };
    let base = image.base;
    let mut frames = [std::ptr::null_mut::<std::ffi::c_void>(); 32];
    // SAFETY: local storage has room for all requested return addresses.
    let n = unsafe {
        RtlCaptureStackBackTrace(
            0,
            frames.len() as u32,
            frames.as_mut_ptr(),
            std::ptr::null_mut(),
        )
    } as usize;
    frames
        .into_iter()
        .take(n)
        .map(|p| p as usize)
        .filter(|&p| image.ranges.iter().any(|r| r.contains(&p)))
        .filter_map(|p| u32::try_from(p.checked_sub(base)?).ok())
        .take(20)
        .collect()
}
#[cfg(feature = "native-development-hooks")]
pub(super) fn ready(image: &phoenix_hook::image::Image<'static>) -> Result<(), String> {
    if let Some((base, _, _)) = image.pdata {
        let ranges = image
            .segments
            .iter()
            .filter(|s| s.executable)
            .map(|s| s.addr..s.addr + s.bytes.len())
            .collect();
        HOST.set(Code { base, ranges })
            .map_err(|_| "Voice UI receipt already started")?;
    }
    let mut recorder = Recorder::default();
    recorder.counts.ready = true;
    recorder.counts.persist()?;
    COUNTS
        .set(std::sync::Mutex::new(recorder))
        .map_err(|_| "Voice trial was already installed".into())
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn record(input: Option<Click>, time: Duration) -> bool {
    if let Some(lock) = COUNTS.get()
        && let Ok(mut recorder) = lock.lock()
    {
        let _ = recorder.record(input, time);
        let _ = recorder.counts.persist();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::voice_chat_double_click::{ChannelId, dispatch::Owner};
    use std::num::NonZeroU64;
    fn input(target: Target) -> Click {
        Click {
            owner: Owner {
                account: NonZeroU64::MIN,
                window: 1,
                workspace: [2, 3],
            },
            channel: ChannelId(3456789012),
            target,
        }
    }
    #[test]
    fn ordinary_row_comparisons_have_independent_clocks_and_no_voice_target() {
        let mut r = Recorder::default();
        r.counts.ready = true;
        let text = input(Target::Row {
            kind: ChannelKind::Other,
            selected: None,
        });
        for ms in [0, 500, 1100, 1150] {
            assert!(!r.record(Some(text), Duration::from_millis(ms)));
        }
        for projected in [&r.counts.text_as_voice, &r.counts.text_as_stage] {
            assert_eq!(
                (
                    projected.blocked,
                    projected.allowed,
                    projected.disabled_allowed,
                    projected.selected_allowed
                ),
                (3, 1, 4, 4)
            );
        }
        assert_eq!(r.counts.other_row.allowed, 4);
        for actual in [&r.counts.voice_row, &r.counts.stage_row] {
            assert_eq!(
                (
                    actual.blocked,
                    actual.allowed,
                    actual.disabled_allowed,
                    actual.selected_allowed
                ),
                (0, 0, 0, 0)
            );
        }
        assert!(!r.record(None, Duration::from_millis(1160)));
        assert!(!r.record(Some(text), Duration::from_millis(1170)));
        assert_eq!(r.counts.text_as_voice.blocked, 4);
    }
    #[test]
    fn recorder_denies_every_original_even_on_disabled_or_already_selected_continuation() {
        let mut r = Recorder::default();
        let voice = input(Target::Row {
            kind: ChannelKind::Voice,
            selected: None,
        });
        assert!(!r.record(Some(voice), Duration::ZERO));
        assert_eq!(r.counts.rejected, 1);
        r.counts.ready = true;
        for ms in [0, 499, 1000, 1500] {
            assert!(!r.record(Some(voice), Duration::from_millis(ms)));
        }
        let v = &r.counts.voice_row;
        assert_eq!(
            (v.blocked, v.allowed, v.disabled_allowed, v.selected_allowed),
            (3, 1, 4, 4)
        );
        for kind in [ChannelKind::Voice, ChannelKind::Stage, ChannelKind::Other] {
            for detail in 1..=3 {
                assert!(!r.record(
                    Some(input(Target::Mention {
                        kind: Some(kind),
                        detail
                    })),
                    Duration::from_secs(2)
                ));
            }
        }
        for m in [&r.counts.voice_mention, &r.counts.stage_mention] {
            assert_eq!(
                (m.allowed, m.blocked, m.disabled_allowed, m.repeated_detail),
                (2, 1, 3, 2)
            );
        }
        assert_eq!(r.counts.other_mention.allowed, 3);
        assert_eq!(r.counts.mention_detail, [0, 3, 6]);
        assert_eq!(r.counts.comparison_voice, [3, 6]);
        assert_eq!(r.counts.comparison_stage, [3, 6]);
        assert!(!r.record(
            Some(input(Target::Mention {
                kind: Some(ChannelKind::Other),
                detail: 0
            })),
            Duration::from_secs(3)
        ));
        assert_eq!(r.counts.mention_detail, [1, 3, 6]);
        assert_eq!(r.counts.voice_mention.allowed, 2);
        assert_eq!(r.counts.stage_mention.blocked, 1);
        assert!(
            !serde_json::to_string(&r.counts)
                .unwrap()
                .contains("3456789012")
        );
        assert!(!r.record(None, Duration::from_secs(2)));
        assert_eq!(r.counts.rejected, 2);
    }
}
