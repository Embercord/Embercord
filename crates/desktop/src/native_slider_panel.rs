//! Short-lived sliders with one native state owner per open panel channel.
//! A widget surviving a closed panel keeps its own entity, never the next opening's.
use super::{Callback, ORIGINAL_UPDATE, Reset, SYMBOLS, WATCHES, Watch};
use crate::{gpui, native_entities::OwnedStrong};
use std::{
    cell::RefCell,
    collections::{BTreeMap, btree_map::Entry},
    ffi::c_void,
    rc::Rc,
};

pub(super) fn ownership_matches(
    constructor: &[usize],
    widget: &[usize],
    clone: usize,
    drop: usize,
    strong: usize,
    (slot, map): (usize, usize),
) -> bool {
    clone != 0
        && strong != 0
        && slot != 0
        && map != 0
        && slot != map
        && constructor == [clone]
        && strong == drop
        && widget.windows(2).filter(|p| *p == [slot, map]).count() == 1
}

pub(super) struct Binding {
    pub(super) entity: OwnedStrong,
    watch: Option<(usize, u64)>,
}

impl Drop for Binding {
    fn drop(&mut self) {
        // Remove the matching notification before the last owner can release
        // the state address. A widget clone may outlive this entire panel.
        if let Some((address, token)) = self.watch.take() {
            let _ = WATCHES.try_with(|watches| {
                let mut watches = watches.borrow_mut();
                if watches
                    .get(&address)
                    .is_some_and(|watch| watch.token == token)
                {
                    watches.remove(&address);
                }
            });
        }
    }
}

/// One native entity per menu row. Projecting the popup again (for example
/// after hover) must not reset a drag to the last debounced disk value.
#[derive(Default)]
pub(crate) struct MenuSlider(RefCell<Option<Rc<Binding>>>);

impl MenuSlider {
    /// The caller borrows the live App on the owning UI thread. A token
    /// identifies a single opening, slider, callback and immutable range.
    pub(super) unsafe fn bind(
        &self,
        app: *mut c_void,
        current: f32,
        [min, max]: [f32; 2],
        token: u64,
        callback: fn(u64, f32),
    ) -> Option<(Rc<Binding>, f32)> {
        ORIGINAL_UPDATE.get()?;
        let symbols = SYMBOLS.get()?;
        let mut slot = self.0.try_borrow_mut().ok()?;
        if let Some(binding) = slot.as_ref() {
            let state = unsafe { symbols.state(app, binding.entity.as_raw()) };
            let address = state as usize;
            if state.is_null()
                || binding.watch != Some((address, token))
                || !WATCHES
                    .with_borrow(|w| w.get(&address).is_some_and(|watch| watch.token == token))
            {
                return None;
            }
            let value = unsafe { symbols.value(state)? };
            return (min..=max)
                .contains(&value)
                .then(|| (binding.clone(), value));
        }
        let entity = unsafe { symbols.owned_entity(app, current)? };
        let raw = entity.as_raw();
        let state = unsafe { symbols.state(app, raw) };
        let address = state as usize;
        if state.is_null() || WATCHES.with_borrow(|w| w.contains_key(&address)) {
            return None;
        }
        // Initialize the native range before registering a user edit.
        unsafe {
            symbols.reset_entity(
                app,
                raw,
                Reset {
                    min,
                    max,
                    value: current,
                    whole_step: false,
                },
            );
        }
        let updated = unsafe { symbols.state(app, raw) };
        if updated != state || unsafe { symbols.value(updated)? } != current {
            return None;
        }
        WATCHES.with_borrow_mut(|watches| {
            let Entry::Vacant(slot) = watches.entry(address) else {
                return None;
            };
            slot.insert(Watch {
                token,
                callback: Callback::Setting(callback),
                last: current,
            });
            Some(())
        })?;
        let binding = Rc::new(Binding {
            entity,
            watch: Some((address, token)),
        });
        *slot = Some(binding.clone());
        Some((binding, current))
    }
}

struct PanelSlider {
    token: u64,
    callback: Callback,
    binding: Option<Binding>,
}

// Entity drops must run on the UI thread, outside any plugin settings lock.
thread_local! {
    static SETTINGS: RefCell<BTreeMap<usize, PanelSlider>> = const { RefCell::new(BTreeMap::new()) };
}

pub(crate) fn close_settings(generation: u32) {
    let retired = SETTINGS.with_borrow_mut(|slots| {
        slots
            .extract_if(.., |_, slider| (slider.token >> 32) as u32 == generation)
            .collect::<Vec<_>>()
    });
    drop(retired);
}

/// # Safety
/// The caller checks the marker range and passes the live UI App outside
/// state leases. A generation and slot refer to one immutable option schema.
pub(super) unsafe fn setting(
    slot: usize,
    id: &str,
    markers: &[f64],
    stick: bool,
    current: f32,
    token: u64,
    callback: fn(u64, f32),
    app: *mut c_void,
) -> Option<gpui::RawAnyElement> {
    let prior = SETTINGS.with_borrow_mut(|slots| slots.remove(&slot));
    let mut slider = prior
        .filter(|old| old.token == token)
        .unwrap_or(PanelSlider {
            token,
            callback: Callback::Setting(callback),
            binding: None,
        });
    let markers = markers
        .iter()
        .map(|value| *value as f32)
        .collect::<Vec<_>>();
    // SAFETY: the owner and any widget surviving a previous opening have
    // distinct entities. Do not retain the map borrow while constructing.
    let widget = unsafe {
        slider.render(
            [markers[0], *markers.last()?],
            current,
            false,
            app,
            |native, raw| native.widget(gpui::intern_str(id), raw, &markers, stick),
        )?
    };
    SETTINGS.with_borrow_mut(|slots| match slots.entry(slot) {
        Entry::Vacant(entry) => {
            entry.insert(slider);
            Some(widget)
        }
        Entry::Occupied(_) => None,
    })
}

pub(crate) struct PanelByteSlider(PanelSlider);

impl PanelByteSlider {
    pub(crate) fn new(token: u64, callback: fn(u64, u8)) -> Option<Self> {
        SYMBOLS.get()?.panel_drop?;
        ORIGINAL_UPDATE.get()?;
        Some(Self(PanelSlider {
            token,
            callback: Callback::Byte(callback),
            binding: None,
        }))
    }

    /// # Safety
    /// Called only on the owning UI thread with the live App during panel
    /// construction, outside any SliderState lease or borrowed panel.
    pub(crate) unsafe fn render(
        &mut self,
        id: &'static str,
        value: u8,
        app: *mut c_void,
    ) -> Option<gpui::RawAnyElement> {
        unsafe {
            self.0
                .render([0., 255.], f32::from(value), true, app, |native, raw| {
                    native.byte_widget(gpui::intern_str(id), raw)
                })
        }
    }
}

impl PanelSlider {
    unsafe fn render(
        &mut self,
        [min, max]: [f32; 2],
        current: f32,
        whole_step: bool,
        app: *mut c_void,
        build: impl FnOnce(&super::official::Runtime, &super::Entity) -> Option<gpui::RawAnyElement>,
    ) -> Option<gpui::RawAnyElement> {
        // Any partial construction or failed redraw retires its own watcher.
        let prior = self.binding.take();
        let symbols = SYMBOLS.get()?;
        let native = symbols.official.as_ref()?;
        if app.is_null() {
            return None;
        }
        let mut binding = match prior {
            Some(binding) => binding,
            None => Binding {
                entity: unsafe { symbols.owned_entity(app, current)? },
                watch: None,
            },
        };
        let raw = binding.entity.as_raw();
        // SAFETY: resolve only the entity held by this panel. The address is
        // used as a watcher key. No state borrow survives an App update.
        let lookup = || unsafe { symbols.state(app, raw) };
        let state = lookup();
        if state.is_null() {
            return None;
        }
        let address = state as usize;
        let fresh = binding.watch.is_none();
        let valid = WATCHES.with_borrow(|watches| match binding.watch {
            None => !watches.contains_key(&address),
            Some(key) => {
                key == (address, self.token)
                    && watches
                        .get(&address)
                        .is_some_and(|watch| watch.token == self.token)
            }
        });
        if !valid {
            return None;
        }
        // The native factory initially uses 0..1. Rebase the first render even
        // when the selected value already matches its initial value.
        if fresh || unsafe { symbols.value(state)? } != current {
            // A programmatic reset after a rejected write is not a user edit.
            if !fresh {
                WATCHES.with_borrow_mut(|watches| watches.remove(&address));
            }
            let reset = Reset {
                min,
                max,
                value: current,
                whole_step,
            };
            // SAFETY: the verified updater leases this exact typed entity and
            // consumes our borrowed reset synchronously on the current thread.
            unsafe {
                symbols.reset_entity(app, raw, reset);
            }
            let updated = lookup();
            if updated != state || unsafe { symbols.value(updated)? } != current {
                return None;
            }
        }
        WATCHES.with_borrow_mut(|watches| match watches.entry(address) {
            Entry::Vacant(slot) => {
                slot.insert(Watch {
                    token: self.token,
                    callback: self.callback,
                    last: current,
                });
                Some(())
            }
            Entry::Occupied(mut slot) if !fresh && slot.get().token == self.token => {
                slot.get_mut().last = current;
                Some(())
            }
            _ => None,
        })?;
        binding.watch = Some((address, self.token));
        // SAFETY: the verified widget takes its own clone and rolls back that
        // clone if allocation fails. Our strong owner remains with this panel.
        let widget = build(native, raw)?;
        self.binding = Some(binding);
        Some(widget)
    }
}

#[test]
fn scoped_slider_requires_unique_paired_widget_drops_and_matching_generic_ownership() {
    let accepts = |ctor: &[usize], widget: &[usize], strong| {
        ownership_matches(ctor, widget, 1, 2, strong, (3, 4))
    };
    assert!(accepts(&[1], &[6, 3, 4, 7], 2));
    assert!(!accepts(&[9], &[3, 4], 2));
    assert!(!accepts(&[1], &[3, 4], 9));
    assert!(!accepts(&[1], &[4, 3], 2));
    assert!(!accepts(&[1], &[3, 4, 3, 4], 2));
    assert!(!accepts(&[1], &[3], 2));
}
