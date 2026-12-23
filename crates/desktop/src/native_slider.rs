//! Native legacy/Leyline Slider with bounded owned state and one shared observer per profile.
//! Kept separate from select installation until its offline and live checks are complete.
use serde::{Deserialize, Serialize};
use crate::gpui::{self, RawAnyElement, RcFnVtbl, Scratch, SharedString};
use crate::native_entities::{OwnedStrong, RawEntity as Entity};
use phoenix_hook::image::Image;
use phoenix_sigs::desktop;
use std::{
    cell::RefCell, collections::BTreeMap, ffi::c_void, mem::MaybeUninit, ptr, sync::OnceLock,
};
#[path = "native_slider_locators.rs"]
pub(super) mod locators;
#[path = "native_slider_official.rs"]
pub(super) mod official;
#[path = "native_slider_panel.rs"]
pub(crate) mod panel;
use locators::Profile;
pub(crate) use official::{MenuSliderFormat, OwnedMenuSlider};
pub(crate) use panel::close_settings;
type Widget = Scratch<0x800>;
type State = Scratch<64>;
type NewEntity =
    unsafe extern "C" fn(*mut Entity, *mut c_void, *const f32, *const f32) -> *mut Entity;
type NewWidget = unsafe extern "C" fn(*mut Widget, *const u8, usize, *const Entity) -> *mut Widget;
type NewState = unsafe extern "C" fn(*mut State, f32, f32, f32) -> *mut State;
type SetState = unsafe extern "C" fn(*mut c_void, f32, *mut c_void, *mut c_void);
type Get = unsafe extern "C" fn(*mut c_void, u32, u32) -> *mut c_void;
type Update = unsafe extern "C" fn(
    *mut c_void,
    *const Entity,
    *const u8,
    usize,
    *mut c_void,
    *const RcFnVtbl,
);
type Into = unsafe extern "C" fn(*mut RawAnyElement, *mut Widget) -> *mut RawAnyElement;
struct LegacySymbols {
    new_entity: NewEntity,
    new_widget: NewWidget,
    new_state: NewState,
    into: Into,
    layout: locators::Slider,
}
struct Symbols {
    legacy: Option<LegacySymbols>,
    official: Option<official::Runtime>,
    panel_drop: Option<crate::native_entities::StrongDrop>,
    get: Get,
    update: Update,
    entities: usize,
}
impl Symbols {
    unsafe fn owned_entity(&self, app: *mut c_void, value: f32) -> Option<OwnedStrong> {
        let native = self.official.as_ref()?;
        let release = self.panel_drop?;
        // SAFETY: preflight paired the owning factory with the independent
        // strong release and the widget's separate clone and release pair.
        unsafe { OwnedStrong::from_raw(native.new_entity(app, value), release) }
    }

    unsafe fn state(&self, app: *mut c_void, entity: &Entity) -> *mut c_void {
        unsafe {
            (self.get)(
                app.cast::<u8>().add(self.entities).cast(),
                entity.lo,
                entity.hi,
            )
        }
    }

    unsafe fn reset_entity(&self, app: *mut c_void, entity: &Entity, mut next: Reset) {
        // SAFETY: the updater leases this typed SliderState synchronously.
        unsafe {
            (self.update)(
                app,
                entity,
                b"SliderState".as_ptr(),
                11,
                (&raw mut next).cast(),
                &RESET,
            );
        }
    }

    unsafe fn value(&self, state: *const c_void) -> Option<f32> {
        if let Some(native) = &self.official {
            unsafe { native.value_leased(state) }
        } else {
            let legacy = self.legacy.as_ref()?;
            let value = unsafe {
                state
                    .cast::<u8>()
                    .add(legacy.layout.value_offset)
                    .cast::<f32>()
                    .read_unaligned()
            };
            value.is_finite().then_some(value)
        }
    }
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
static ORIGINAL_SET: OnceLock<SetState> = OnceLock::new();
static ORIGINAL_UPDATE: OnceLock<official::UpdateMut> = OnceLock::new();
#[derive(Clone, Copy)]
struct Slot {
    entity: Entity,
    token: u64,
    range: [f32; 2],
}
#[derive(Clone, Copy)]
struct Watch {
    token: u64,
    callback: Callback,
    last: f32,
}
#[derive(Clone, Copy)]
enum Callback {
    Setting(fn(u64, f32)),
    Byte(fn(u64, u8)),
}
thread_local! {
    static SLOTS:RefCell<BTreeMap<usize,Slot>>=const{RefCell::new(BTreeMap::new())};
    static WATCHES:RefCell<BTreeMap<usize,Watch>>=const{RefCell::new(BTreeMap::new())};
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    layout: Profile,
    fields: desktop::TextFields,
    panel_drop: Option<usize>,
}
impl Prepared {
    #[cfg(test)]
    pub(super) fn panel_verified(&self) -> bool {
        self.panel_drop.is_some()
    }

    pub(super) fn verify_panel_entity(
        &mut self,
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
        (clone, drop): (usize, usize),
        strong: usize,
        pair: (usize, usize),
    ) {
        use crate::native_control_locators::{calls, lines};
        self.panel_drop = None;
        let Profile::Leyline(layout) = self.layout else {
            return;
        };
        let (Some(constructor), Some(widget)) =
            (lines(scan, layout.new), lines(scan, layout.widget_drop))
        else {
            return;
        };
        // The slider locator already pairs the factory clone with the widget clone.
        // A shorter-lived owner also needs the independently proven generic releases.
        if panel::ownership_matches(
            &calls(&constructor),
            &calls(&widget),
            clone,
            drop,
            strong,
            pair,
        ) {
            self.panel_drop = Some(strong);
        }
    }
}
pub(super) fn preflight(
    image: &crate::reference_scan::ReferenceScan<'_, '_>,
) -> Result<Prepared, String> {
    let slider = locators::locate_profile(image)?;
    let fields = desktop::text_fields(image)?;
    match slider {
        Profile::Legacy(layout)
            if layout.size <= size_of::<Widget>()
                && layout.state_size == size_of::<State>()
                && layout.value_offset + 4 <= layout.state_size
                && layout.state_step_offset + 4 <= layout.state_size => {}
        Profile::Leyline(layout)
            if layout.size <= size_of::<Widget>()
                && layout.state_size == 24
                && layout.marker_size == 32
                && layout.marker_value == 24 => {}
        _ => return Err("native slider scratch/layout mismatch".into()),
    }
    Ok(Prepared {
        layout: slider,
        fields,
        panel_drop: None,
    })
}
pub(super) fn install_preflighted(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<(), String> {
    if SYMBOLS.get().is_some() {
        return Err("native Slider attachment was already attempted".into());
    }
    let Prepared {
        layout: slider,
        fields,
        panel_drop,
    } = prepared;
    let get = unsafe { std::mem::transmute::<usize, Get>(fields.entity_map_get) };
    let update = unsafe { std::mem::transmute::<usize, Update>(fields.update_entity_dyn) };
    let symbols = match slider {
        Profile::Legacy(layout) => Symbols {
            legacy: Some(unsafe {
                LegacySymbols {
                    new_entity: std::mem::transmute::<usize, NewEntity>(layout.new_entity),
                    new_widget: std::mem::transmute::<usize, NewWidget>(layout.new),
                    new_state: std::mem::transmute::<usize, NewState>(layout.state_new),
                    into: std::mem::transmute::<usize, Into>(layout.into_any),
                    layout,
                }
            }),
            official: None,
            panel_drop: None,
            get,
            update,
            entities: fields.layout.app_entities,
        },
        Profile::Leyline(layout) => Symbols {
            legacy: None,
            official: Some(unsafe { official::Runtime::from_validated(layout) }),
            // SAFETY: verify_panel_entity paired this with both the factory and widget.
            panel_drop: panel_drop.map(|drop| unsafe {
                std::mem::transmute::<usize, crate::native_entities::StrongDrop>(drop)
            }),
            get,
            update,
            entities: fields.layout.app_entities,
        },
    };
    SYMBOLS
        .set(symbols)
        .map_err(|_| "native Slider symbols already published")?;
    match slider {
        Profile::Legacy(layout) => {
            let original = unsafe {
                image.hook_entry(
                    layout.state_set,
                    locators::SET_HEAD,
                    locators::SET_HEAD_BYTES,
                    changed as *const () as usize,
                )
            }
            .map_err(|error| error.to_string())?;
            let _ = ORIGINAL_SET.set(unsafe { std::mem::transmute::<usize, SetState>(original) });
        }
        Profile::Leyline(layout) => {
            let original = unsafe {
                image.hook_entry(
                    layout.update_mut,
                    locators::OFFICIAL_UPDATE_HEAD,
                    locators::OFFICIAL_UPDATE_HEAD_BYTES,
                    changed_official as *const () as usize,
                )
            }
            .map_err(|error| error.to_string())?;
            let _ = ORIGINAL_UPDATE
                .set(unsafe { std::mem::transmute::<usize, official::UpdateMut>(original) });
        }
    }
    Ok(())
}
// All4 pointers retain native provenance; the callback's App lease outlives this
// wrapper. The consumed capture is never reread after native FnMut returns.
unsafe fn forward_update(
    original: official::UpdateMut,
    env: *mut c_void,
    state: *mut c_void,
    ty: *mut c_void,
    app: *mut c_void,
    observe: impl FnOnce(*mut c_void),
) {
    unsafe { original(env, state, ty, app) };
    observe(state);
}
unsafe extern "C" fn changed_official(
    env: *mut c_void,
    state: *mut c_void,
    ty: *mut c_void,
    app: *mut c_void,
) {
    let Some(original) = ORIGINAL_UPDATE.get() else {
        return;
    };
    unsafe { forward_update(*original, env, state, ty, app, |state| observe_state(state)) };
}
unsafe extern "C" fn changed(state: *mut c_void, value: f32, window: *mut c_void, cx: *mut c_void) {
    let Some(original) = ORIGINAL_SET.get() else {
        return;
    };
    // SAFETY: preserve the native set/normalize/notify operation before observing our own states.
    unsafe { original(state, value, window, cx) };
    observe_state(state);
}
fn observe_state(state: *mut c_void) {
    if state.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let Some(symbols) = SYMBOLS.get() else {
            return;
        };
        let Some(value) = (unsafe { symbols.value(state) }) else {
            return;
        };
        let watch = WATCHES.with(|watches| {
            let mut watches = watches.borrow_mut();
            let watch = watches.get_mut(&(state as usize))?;
            let value = match watch.callback {
                Callback::Byte(_) if !(0.0..=255.0).contains(&value) => return None,
                Callback::Byte(_) => value.round(),
                Callback::Setting(_) => value,
            };
            if watch.last == value {
                return None;
            }
            watch.last = value;
            Some(*watch)
        });
        if let Some(watch) = watch {
            match watch.callback {
                Callback::Setting(callback) => callback(watch.token, watch.last),
                Callback::Byte(callback) => callback(watch.token, watch.last as u8),
            }
        }
    });
}
#[repr(C)]
struct Reset {
    min: f32,
    max: f32,
    value: f32,
    whole_step: bool,
}
static RESET: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Reset>(),
    align: align_of::<Reset>(),
    call_once: reset as *const c_void,
    call_mut: reset as *const c_void,
    call: reset as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn reset(
    data: *const Reset,
    state: *mut c_void,
    _: *const c_void,
    _: *mut c_void,
) {
    let Some(symbols) = SYMBOLS.get() else {
        return;
    };
    if data.is_null() || state.is_null() {
        return;
    }
    // SAFETY: synchronous App::update_entity_dyn passes our capture and this leased SliderState.
    unsafe {
        let data = &*data;
        if let Some(native) = &symbols.official {
            native.reset_leased(state, data.min, data.max, data.value, data.whole_step);
        } else if let Some(legacy) = &symbols.legacy {
            let mut next = State::zeroed();
            (legacy.new_state)(&raw mut next, data.min, data.max, data.value);
            ptr::copy_nonoverlapping(next.as_mut_ptr(), state.cast(), legacy.layout.state_size);
        }
    }
}
static FORMAT: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: 0,
    align: 1,
    call_once: format_value as *const c_void,
    call_mut: format_value as *const c_void,
    call: format_value as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn format_value(
    out: *mut SharedString,
    _: *const u8,
    value: f32,
) -> *mut SharedString {
    if out.is_null() {
        return out;
    }
    let text = format!("{value:.2}");
    // SAFETY: native formatter expects an owned Some(SharedString) through 24-byte sret.
    unsafe { out.write(SharedString::from_str(&text)) };
    out
}

/// # Safety
/// Call on the owning UI thread with its live App outside native entity leases.
/// The callback must scope the token to its menu opening and immutable option.
pub(crate) unsafe fn image_zoom_menu_slider(
    slider: &panel::MenuSlider,
    id: &'static str,
    markers: &[f64],
    current: f64,
    format: MenuSliderFormat,
    token: u64,
    callback: fn(u64, f32),
    app: *mut c_void,
) -> Option<OwnedMenuSlider> {
    let symbols = SYMBOLS.get()?;
    let native = symbols.official.as_ref()?;
    if !native.supports_menu() || app.is_null() || !current.is_finite() {
        return None;
    }
    if !(2..=10_000).contains(&markers.len()) {
        return None;
    }
    let markers = markers
        .iter()
        .map(|value| *value as f32)
        .collect::<Vec<_>>();
    if markers.iter().any(|value| !value.is_finite())
        || markers.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return None;
    }
    let [min, max] = [*markers.first()?, *markers.last()?];
    let current = (current as f32).clamp(min, max);
    // The projected widget and its factory both keep the binding alive.
    let (binding, value) = unsafe { slider.bind(app, current, [min, max], token, callback)? };
    unsafe { native.menu_widget(id, binding, &markers, value, format, token, callback) }
}

/// # Safety
/// Call only on GPUI's main thread with its live App, outside any SliderState lease.
pub unsafe fn slider(
    slot: usize,
    id: &str,
    markers: &[f64],
    stick: bool,
    current: f64,
    token: u64,
    callback: fn(u64, f32),
    app: *mut c_void,
) -> Option<RawAnyElement> {
    let symbols = SYMBOLS.get()?;
    if symbols.official.is_some() {
        ORIGINAL_UPDATE.get()?;
    } else {
        ORIGINAL_SET.get()?;
    }
    if app.is_null()
        || slot >= 64
        || markers.len() < 2
        || markers.len() > 10000
        || !current.is_finite()
        || markers
            .iter()
            .any(|value| !value.is_finite() || !(*value as f32).is_finite())
        || markers
            .windows(2)
            .any(|pair| pair[0] as f32 >= pair[1] as f32)
    {
        return None;
    }
    let min = *markers.first()? as f32;
    let max = *markers.last()? as f32;
    let current = (current as f32).clamp(min, max);
    if min >= max {
        return None;
    }
    if symbols.official.is_some() {
        return unsafe { panel::setting(slot, id, markers, stick, current, token, callback, app) };
    }
    let legacy = symbols.legacy.as_ref()?;
    let binding = SLOTS.with(|slots| {
        let mut slots = slots.borrow_mut();
        if let Some(slot) = slots.get(&slot) {
            return Some(*slot);
        }
        if slots.len() >= 64 {
            return None;
        }
        let entity = {
            let mut entity = MaybeUninit::<Entity>::uninit();
            unsafe {
                (legacy.new_entity)(entity.as_mut_ptr(), app, &min, &max);
                entity.assume_init()
            }
        };
        let binding = Slot {
            entity,
            token: 0,
            range: [min, max],
        };
        slots.insert(slot, binding);
        Some(binding)
    })?;
    // SAFETY: live App and retained entity are accessed synchronously outside a native state lease.
    let state = unsafe {
        (symbols.get)(
            app.cast::<u8>().add(symbols.entities).cast(),
            binding.entity.lo,
            binding.entity.hi,
        )
    };
    if state.is_null() {
        return None;
    }
    let previous = unsafe { symbols.value(state) }?;
    if binding.token != token || binding.range != [min, max] || (previous - current).abs() > 1e-5 {
        let mut reset = Reset {
            min,
            max,
            value: current,
            whole_step: false,
        };
        // SAFETY: native App updater leases only this typed entity and calls reset synchronously.
        unsafe {
            (symbols.update)(
                app,
                &binding.entity,
                b"SliderState".as_ptr(),
                11,
                (&raw mut reset).cast(),
                &RESET,
            )
        };
        SLOTS.with(|slots| {
            slots.borrow_mut().insert(
                slot,
                Slot {
                    entity: binding.entity,
                    token,
                    range: [min, max],
                },
            );
        });
    }
    WATCHES.with(|watches| {
        watches.borrow_mut().insert(
            state as usize,
            Watch {
                token,
                callback: Callback::Setting(callback),
                last: current,
            },
        );
    });
    let id = gpui::intern_str(id);
    let symbols = legacy;
    let mut widget = Widget::zeroed();
    let mut out = MaybeUninit::<RawAnyElement>::uninit();
    let marker_memory =
        gpui::alloc_bytes(align_of::<f32>(), markers.len() * size_of::<f32>())?.cast::<f32>();
    let format_capture =
        gpui::alloc_bytes(align_of::<usize>(), 2 * size_of::<usize>())?.cast::<usize>();
    // SAFETY: host allocations match native Vec<f32>/Rc drop layouts. The native widget owns both.
    unsafe {
        for (index, value) in markers.iter().enumerate() {
            marker_memory.add(index).write(*value as f32);
        }
        format_capture.write(1);
        format_capture.add(1).write(1);
        (symbols.new_widget)(&raw mut widget, id.as_ptr(), id.len(), &binding.entity);
        widget.put(0, markers.len());
        widget.put(8, marker_memory);
        widget.put(16, markers.len());
        widget.put(symbols.layout.stick_offset, u8::from(stick));
        widget.put(symbols.layout.step_offset, 1u32);
        widget.put(symbols.layout.step_offset + 4, 0.0f32);
        widget.put(symbols.layout.formatter_offset, format_capture);
        widget.put(
            symbols.layout.formatter_offset + 8,
            &FORMAT as *const RcFnVtbl,
        );
        (symbols.into)(out.as_mut_ptr(), &raw mut widget);
        Some(out.assume_init())
    }
}

#[cfg(test)]
mod official_tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.101989 file"]
    fn signed_menu_slider_proves_the_raw_callback_owner() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = crate::reference_scan::ReferenceScan::new(file.image());
        let layout = locators::locate_official(&scan).expect("signed native Slider");
        let menu = layout.menu.expect("owned native menu Slider callback");
        assert_eq!(layout.size, 0x398);
        assert_eq!((menu.value_label, menu.change), (0x350, 0x380));
    }

    #[test]
    fn original_update_is_forwarded_once_before_active_enum_observation() {
        unsafe extern "C" fn native(
            env: *mut c_void,
            state: *mut c_void,
            ty: *mut c_void,
            app: *mut c_void,
        ) {
            unsafe {
                let seen = &mut *env.cast::<[usize; 4]>();
                seen[0] += 1;
                seen[1] = state as usize;
                seen[2] = ty as usize;
                seen[3] = app as usize;
                state.cast::<u32>().write(1);
                state.cast::<u8>().add(8).cast::<f32>().write(7.5);
            }
        }
        let mut storage = [MaybeUninit::<u8>::uninit(); 24];
        let state = storage.as_mut_ptr().cast::<c_void>();
        let mut seen = [0usize; 4];
        let ty = ptr::dangling_mut::<u8>().cast::<c_void>();
        let app = ptr::dangling_mut::<u16>().cast::<c_void>();
        unsafe {
            forward_update(native, (&raw mut seen).cast(), state, ty, app, |leased| {
                assert_eq!(seen, [1, state as usize, ty as usize, app as usize]);
                assert_eq!(official::read_value(leased), Some(7.5));
                leased.cast::<u32>().write(0);
                leased.cast::<u8>().add(4).cast::<f32>().write(1.25);
                assert_eq!(official::read_value(leased), Some(1.25));
                leased.cast::<u32>().write(2);
                assert_eq!(official::read_value(leased), None);
            });
        }
        assert_eq!(seen[0], 1);
    }
}

// Synthetic fixture only: never present in a production build or startup path.
#[cfg(test)]
pub(super) unsafe fn fixture_observe(state: *mut c_void) {
    observe_state(state);
}
#[cfg(test)]
pub(super) unsafe fn fixture_install_official(
    layout: locators::Official,
    get: usize,
    update: usize,
    drop: crate::native_entities::StrongDrop,
) {
    unsafe extern "C" fn unused_original(
        _: *mut c_void,
        _: *mut c_void,
        _: *mut c_void,
        _: *mut c_void,
    ) {
    }
    assert!(
        SYMBOLS
            .set(Symbols {
                legacy: None,
                official: Some(unsafe { official::Runtime::from_validated(layout) }),
                panel_drop: Some(drop),
                get: unsafe { std::mem::transmute::<usize, Get>(get) },
                update: unsafe { std::mem::transmute::<usize, Update>(update) },
                entities: 0x28
            })
            .is_ok()
    );
    assert!(ORIGINAL_UPDATE.set(unused_original).is_ok());
}
