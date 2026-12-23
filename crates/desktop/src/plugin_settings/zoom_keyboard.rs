use super::*;
use std::cell::RefCell;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Key {
    Tab { reverse: bool },
    Escape,
    Activate,
    Adjust { increasing: bool },
}

#[derive(Default)]
struct Traversal {
    controls: Vec<usize>,
    selected: Option<usize>,
    initial_tab: Option<bool>,
}

impl Traversal {
    fn tab(&mut self, reverse: bool) {
        if self.controls.is_empty() {
            self.selected = None;
            self.initial_tab = Some(reverse);
            return;
        }
        let position = self
            .selected
            .and_then(|current| self.controls.iter().position(|&index| index == current));
        let next = match (position, reverse) {
            (Some(0) | None, true) => self.controls.last().copied(),
            (Some(index), true) => self.controls.get(index - 1).copied(),
            (Some(index), false) => self
                .controls
                .get(index + 1)
                .or(self.controls.first())
                .copied(),
            (None, false) => self.controls.first().copied(),
        };
        self.selected = next;
    }
}

struct Panel {
    id: u64,
    window: u64,
    root: isize,
    traversal: Traversal,
    pending: Vec<(usize, Key)>,
    close_requested: bool,
    dirty: bool,
}

impl Panel {
    fn owns(&self, active: Option<u64>, foreground: isize) -> bool {
        active == Some(self.id) && self.root == foreground
    }

    fn owns_window(&self, active: Option<u64>, window: Option<u64>) -> bool {
        active == Some(self.id) && window == Some(self.window)
    }

    fn key(&mut self, key: Key) {
        if self.close_requested {
            return;
        }
        match key {
            Key::Tab { reverse } => {
                self.traversal.tab(reverse);
                self.dirty = true;
            }
            Key::Escape => self.close_requested = true,
            Key::Activate | Key::Adjust { .. } => {
                if let Some(selected) = self.traversal.selected {
                    self.pending.push((selected, key));
                }
            }
        }
    }
}

thread_local! {
    static PANEL: RefCell<Option<Panel>> = const { RefCell::new(None) };
}

/// Open from a native button callback while the Settings Window and App are live.
pub(crate) fn open(window: *mut c_void, app: *mut c_void) {
    if modal::has_open_panel() {
        return;
    }
    let (Some(key), Some(root)) = (
        crate::message_click_runtime::official_window_key(window),
        crate::input::foreground_host(),
    ) else {
        super::open("ImageZoom");
        return;
    };
    if !modal::focus_image_zoom_gear(window, app) {
        super::open("ImageZoom");
        return;
    }
    super::open("ImageZoom");
    if let Some(id) = modal::active_id() {
        PANEL.set(Some(Panel {
            id,
            window: key,
            root,
            traversal: Traversal::default(),
            pending: Vec::new(),
            close_requested: false,
            dirty: false,
        }));
        let _ = crate::input::attach_current_thread();
        let _ = modal::notify_image_zoom_settings(window, app);
    }
}

pub(crate) fn closed() {
    PANEL.set(None);
}

pub(crate) fn owns_window(window: *mut c_void) -> bool {
    PANEL.with_borrow(|panel| {
        panel.as_ref().is_some_and(|panel| {
            panel.owns_window(
                modal::active_id(),
                crate::message_click_runtime::official_window_key(window),
            )
        })
    })
}

pub(crate) fn expired(window: *mut c_void) -> bool {
    PANEL.with_borrow(|panel| {
        panel.as_ref().is_some_and(|panel| {
            panel.owns_window(
                modal::active_id(),
                crate::message_click_runtime::official_window_key(window),
            ) && !modal::image_zoom_gear_live(panel.window)
        })
    })
}

pub(crate) fn is_open() -> bool {
    PANEL.with_borrow(Option::is_some)
}

pub(crate) fn key(root: isize, key: Key) -> bool {
    PANEL.with_borrow_mut(|panel| {
        let Some(panel) = panel.as_mut().filter(|panel| {
            panel.owns(modal::active_id(), root) && modal::image_zoom_gear_live(panel.window)
        }) else {
            return false;
        };
        panel.key(key);
        true
    })
}

/// Apply queued actions outside the native key dispatch and all field leases.
pub(crate) fn drain(window: *mut c_void, app: *mut c_void) {
    let Some(key) = crate::message_click_runtime::official_window_key(window) else {
        return;
    };
    let actions = PANEL.with_borrow_mut(|panel| {
        let panel = panel.as_mut()?;
        panel.owns_window(modal::active_id(), Some(key)).then(|| {
            (
                std::mem::take(&mut panel.pending),
                panel.close_requested,
                std::mem::take(&mut panel.dirty),
            )
        })
    });
    let Some((actions, close, dirty)) = actions else {
        return;
    };
    for (index, key) in actions {
        apply(index, key);
    }
    if close {
        modal::close_from_settings_keys(window, app);
    } else if dirty {
        let _ = modal::notify_image_zoom_settings(window, app);
    }
}

fn apply(index: usize, key: Key) {
    let selected = STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .filter(|state| state.plugin.id == "ImageZoom")
        .map(|state| (state.generation, Arc::clone(&state.plugin)));
    let Some((generation, plugin)) = selected else {
        return;
    };
    let Some(option) = plugin.options.get(index) else {
        return;
    };
    let preference = gpui::plugin_preference(&plugin.id);
    let value = displayed_value(&plugin.id, option, &preference);
    let token = token(generation, index);
    match (option.kind.as_str(), key) {
        ("boolean", Key::Activate) => change(token, |_| {
            let checked = value.as_ref().and_then(Value::as_bool).unwrap_or(false);
            Ok(Some(Value::Bool(!checked)))
        }),
        ("slider", Key::Adjust { increasing }) => {
            if let Some(current) = value.as_ref().and_then(Value::as_f64) {
                let range = option.markers.first().zip(option.markers.last());
                if let Some((min, max)) = range {
                    let step = (max - min) / 100.0;
                    let delta = if increasing { step } else { -step };
                    slider_changed(token, (current + delta).clamp(*min, *max) as f32);
                }
            }
        }
        _ => {}
    }
}

pub(super) fn selected() -> Option<usize> {
    PANEL.with_borrow(|panel| panel.as_ref()?.traversal.selected)
}

pub(super) fn controls(controls: Vec<usize>) {
    PANEL.with_borrow_mut(|panel| {
        if let Some(panel) = panel.as_mut() {
            if panel
                .traversal
                .selected
                .is_some_and(|index| !controls.contains(&index))
            {
                panel.traversal.selected = None;
            }
            panel.traversal.controls = controls;
            if let Some(reverse) = panel.traversal.initial_tab.take() {
                panel.traversal.tab(reverse);
                panel.dirty = true;
            }
        }
    });
}

pub(crate) fn highlight(row: &mut RawDiv) {
    gpui::style_div(row, |style| {
        style.solid_background([0.63, 0.28, 0.45, 0.32]);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_zoom_keys_cycle_controls_and_only_return_to_gear_in_the_original_settings_window() {
        let mut panel = Panel {
            id: 8,
            window: 12,
            root: 19,
            traversal: Traversal {
                controls: vec![0, 2, 4],
                selected: None,
                initial_tab: None,
            },
            pending: Vec::new(),
            close_requested: false,
            dirty: false,
        };
        assert!(panel.owns(Some(8), 19));
        assert!(!panel.owns(Some(7), 19));
        assert!(!panel.owns(Some(8), 20));
        assert!(panel.owns_window(Some(8), Some(12)));
        assert!(!panel.owns_window(Some(9), Some(12)));
        assert!(!panel.owns_window(Some(8), Some(13)));
        assert!(!panel.owns_window(None, Some(12)));
        for (reverse, selected) in [(true, 4), (false, 0), (false, 2), (true, 0), (true, 4)] {
            panel.key(Key::Tab { reverse });
            assert_eq!(panel.traversal.selected, Some(selected));
        }
        panel.key(Key::Adjust { increasing: true });
        panel.key(Key::Escape);
        panel.key(Key::Activate);
        assert!(panel.close_requested);
        assert_eq!(panel.pending, [(4, Key::Adjust { increasing: true })]);
        panel.traversal.controls.clear();
        panel.traversal.tab(false);
        assert_eq!(panel.traversal.selected, None);
    }
}
