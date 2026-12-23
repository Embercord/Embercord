//! SendTimestamps Settings examples and the native composer picker.

#[cfg(any(feature = "native-development-hooks", target_arch = "x86_64"))]
use crate::composer_service::{DispatchTicket, InsertDestination, ReceiverScope};
use crate::message_events::parsed::{ContentListeners, Listener};
#[cfg(any(feature = "native-development-hooks", target_arch = "x86_64"))]
use embercord_features::send_timestamps::{Format, Picker, PickerAction, Preview};
#[cfg(any(feature = "native-development-hooks", target_arch = "x86_64"))]
use local_time::PickerDate;

mod local_time;
#[cfg(any(feature = "native-development-hooks", target_arch = "x86_64"))]
pub(crate) mod panel;
mod preview;
mod shortcut;

pub(crate) use preview::about_examples;

/// Independent of the button's visibility. A disabled replacement option
/// leaves the listener registered and is re-read on the next invocation.
pub(crate) fn set_pre_send_active(listeners: &mut ContentListeners, active: bool) {
    static REPLACE: Listener = Listener(shortcut::replacement);
    if active {
        listeners.add(&REPLACE);
    } else {
        listeners.remove(&REPLACE);
    }
}

/// Owned inputs for the existing composer queue. No raw Entity, Window or App escapes a callback.
#[cfg(any(feature = "native-development-hooks", target_arch = "x86_64"))]
pub(crate) struct Insertion {
    text: String,
    scope: ReceiverScope,
}

#[cfg(any(feature = "native-development-hooks", target_arch = "x86_64"))]
impl Insertion {
    fn queue(
        self,
        opening_window: u64,
        active_generation: fn() -> Option<u64>,
        enqueue: impl FnOnce(String, InsertDestination) -> Result<(), String>,
    ) -> Result<(), String> {
        enqueue(
            self.text,
            InsertDestination::Receiver {
                scope: self.scope,
                opening_window,
                active_generation,
            },
        )
    }
}

#[cfg(any(feature = "native-development-hooks", target_arch = "x86_64"))]
pub(crate) struct PickerPanel {
    panel: u64,
    picker: Picker,
    scope: ReceiverScope,
    date: PickerDate,
    displayed: Option<Preview>,
}

#[cfg(any(feature = "native-development-hooks", target_arch = "x86_64"))]
impl PickerPanel {
    /// Only open for the verified ordinary receiver and current chatbar registration.
    pub(crate) fn new(panel: u64, opening: DispatchTicket, generation: u64) -> Option<Self> {
        (panel != 0
            && generation != 0
            && opening.workspace[0] != 0
            && opening.channel != 0
            && opening.receiver[0] != 0)
            .then(|| Self {
                panel,
                picker: Picker::default(),
                scope: ReceiverScope {
                    opening,
                    generation,
                },
                date: PickerDate::default(),
                displayed: None,
            })
    }

    fn set_date(&mut self, date: PickerDate) {
        self.date = date;
        self.displayed = None;
    }

    fn confirm_displayed_date(&mut self, date: PickerDate) -> bool {
        if self.date != date {
            self.set_date(date);
        }
        self.displayed.is_some()
    }

    fn select_format(&mut self, format: Format) {
        self.picker.select_format(format);
        self.displayed = None;
    }

    fn format(&self) -> Format {
        self.picker.format()
    }

    fn render_preview(&mut self, now: impl FnOnce() -> i64) -> Option<Preview> {
        self.displayed = None;
        let millis = match self.date {
            PickerDate::Fallback => None,
            PickerDate::Exact(millis) => Some(millis),
            PickerDate::Unsupported => return None,
        };
        Some(self.picker.render(millis, now))
    }

    /// The current modal callback consumes the picker. Use the shared close/focus path, and
    /// return an insertion only if closing leaves the composer reachable.
    pub(crate) fn finish(
        self,
        action: PickerAction,
        active_panel: Option<u64>,
        generation: Option<u64>,
        close_picker: impl FnOnce() -> bool,
    ) -> Option<Insertion> {
        if active_panel != Some(self.panel)
            || (action == PickerAction::Insert && self.displayed.is_none())
        {
            return None;
        }
        let text = self.picker.finish(action, |text| text);
        if !close_picker() || generation != Some(self.scope.generation) {
            return None;
        }
        text.map(|text| Insertion {
            text,
            scope: self.scope,
        })
    }
}

#[cfg(all(
    test,
    any(feature = "native-development-hooks", target_arch = "x86_64")
))]
#[path = "send_timestamps/tests.rs"]
mod tests;

#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn picker_insertion_queues_only_the_opening_receiver() {
    let opening = DispatchTicket {
        frame: 1,
        workspace: [2, 3],
        receiver: [4, 5],
        channel: 6,
    };
    let mut panel = PickerPanel::new(7, opening, 8).unwrap();
    panel.set_date(PickerDate::Exact(10_000));
    panel.select_format(Format::SHORT_TIME);
    panel.displayed = panel.render_preview(|| panic!("fixed date"));
    let insertion = panel
        .finish(PickerAction::Insert, Some(7), Some(8), || true)
        .unwrap();

    insertion
        .queue(
            9,
            || Some(8),
            |text, destination| {
                assert_eq!(text, "<t:10:t> ");
                let InsertDestination::Receiver {
                    scope,
                    opening_window,
                    active_generation,
                } = destination
                else {
                    panic!("picker insertion must stay scoped to the opening receiver");
                };
                assert_eq!(opening_window, 9);
                assert!(scope.permits(opening, active_generation()));
                assert!(!scope.permits(
                    DispatchTicket {
                        receiver: [4, 0],
                        ..opening
                    },
                    active_generation()
                ));
                Ok(())
            },
        )
        .unwrap();
}
