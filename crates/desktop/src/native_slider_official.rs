//! Official native Slider ownership and POD state, selected only after complete discovery.
//! Integration must select Legacy versus Official without changing legacy casts.
use super::locators::Official;
use crate::gpui::{self, RawAnyElement, RcFnVtbl, Scratch, SharedString};
use crate::native_entities::RawEntity as Entity;
use std::{
    cell::Cell,
    ffi::c_void,
    marker::PhantomData,
    mem::{ManuallyDrop, MaybeUninit},
    ptr,
    rc::Rc,
};
type Widget = Scratch<0x800>;
type State = Scratch<24>;
type NewEntityValue = unsafe extern "C" fn(*mut Entity, *mut c_void, *const f32) -> *mut Entity;
type NewWidget = unsafe extern "C" fn(*mut Widget, *const u8, usize, *const Entity) -> *mut Widget;
type NewState = unsafe extern "C" fn(*mut State, f32, f32, f32) -> *mut State;
type Into = unsafe extern "C" fn(*mut RawAnyElement, *mut Widget) -> *mut RawAnyElement;
type DropWidget = unsafe extern "C" fn(*mut Widget);

/// A constructed Slider on the owning GPUI thread.
pub(crate) struct OwnedMenuSlider {
    widget: Widget,
    drop_widget: DropWidget,
    _ui_thread: PhantomData<Rc<()>>,
}

impl Drop for OwnedMenuSlider {
    fn drop(&mut self) {
        // SAFETY: this guard receives an initialized Slider and is consumed on transfer.
        unsafe { (self.drop_widget)(&raw mut self.widget) };
    }
}

impl OwnedMenuSlider {
    /// # Safety
    /// `convert` must consume the Slider exactly once in a verified native conversion.
    /// Prepare all fallible inputs first. The pointer expires when the conversion returns.
    pub(crate) unsafe fn transfer<R>(self, convert: impl FnOnce(*mut c_void) -> R) -> R {
        let mut moved = ManuallyDrop::new(self);
        convert(moved.widget.as_mut_ptr().cast())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum MenuSliderFormat {
    Number,
    Multiplier,
}

struct MenuChange {
    _binding: Option<Rc<super::panel::Binding>>,
    token: u64,
    callback: fn(u64, f32),
    limits: [f32; 2],
    last: Cell<f32>,
}

unsafe extern "C" fn drop_menu_change(data: *mut MenuChange) {
    // The native Box releases the allocation. Drop only the captured owner.
    unsafe { ptr::drop_in_place(data) };
}

static MENU_CHANGE: RcFnVtbl = RcFnVtbl {
    drop_in_place: drop_menu_change as *const c_void,
    size: size_of::<MenuChange>(),
    align: align_of::<MenuChange>(),
    call_once: menu_changed as *const c_void,
    call_mut: menu_changed as *const c_void,
    call: menu_changed as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn menu_changed(
    data: *const MenuChange,
    _phase: u32,
    value: f32,
    _window: *mut c_void,
    _app: *mut c_void,
) {
    let Some(change) = (unsafe { data.as_ref() }) else {
        return;
    };
    if !(change.limits[0]..=change.limits[1]).contains(&value)
        || change.last.replace(value) == value
    {
        return;
    }
    let (callback, token) = (change.callback, change.token);
    let _ = std::panic::catch_unwind(|| callback(token, value));
}

// This replaces only the official observer signature. Never cast this as legacy SetState.
pub type UpdateMut = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void);
pub struct Runtime {
    layout: Official,
    new_entity: NewEntityValue,
    new_widget: NewWidget,
    new_state: NewState,
    into: Into,
    drop_widget: DropWidget,
}
impl Runtime {
    /// Call only after all official metadata, native entity map/update, and ownership
    /// fixture checks pass. No native calls are made here.
    pub unsafe fn from_validated(layout: Official) -> Self {
        unsafe {
            Self {
                layout,
                new_entity: std::mem::transmute(layout.new_entity_value),
                new_widget: std::mem::transmute(layout.new),
                new_state: std::mem::transmute(layout.state_new),
                into: std::mem::transmute(layout.into_any),
                drop_widget: std::mem::transmute(layout.widget_drop),
            }
        }
    }
    /// Native constructor accepts VALUE only and returns an owned Entity32.
    /// The opening owns it until close and invokes reset through the
    /// already validated synchronous App::update_entity_dyn lease.
    pub unsafe fn new_entity(&self, app: *mut c_void, value: f32) -> Entity {
        let mut out = MaybeUninit::uninit();
        unsafe {
            (self.new_entity)(out.as_mut_ptr(), app, &value);
            out.assume_init()
        }
    }
    /// Caller owns the current native state lease. The native type's destructor
    /// is null and its allocation is24 align4; scratch starts initialized so the
    /// enum's inactive value word at+8 is initialized without reading native pad.
    pub unsafe fn reset_leased(
        &self,
        state: *mut c_void,
        min: f32,
        max: f32,
        value: f32,
        whole_step: bool,
    ) {
        let mut next = State::zeroed();
        unsafe {
            (self.new_state)(&raw mut next, min, max, value);
            // The state constructor uses one unit. Ordinary settings keep their
            // existing fractional keyboard step. Byte channels use whole units.
            if !whole_step {
                next.put(0x14, 0.1f32);
            }
            ptr::copy_nonoverlapping(next.as_mut_ptr(), state.cast(), 24);
        }
    }
    /// Read only active enum value bytes. Never form a reference to native State.
    pub unsafe fn value_leased(&self, state: *const c_void) -> Option<f32> {
        unsafe { read_value(state) }
    }

    /// Existing caller validates 2..10000 finite sorted f32 markers and current
    /// range. Native ctor initializes every active property/owner; native widget
    /// rollback drops its Entity, Marker32 Vec and Box formatter exactly once.
    pub unsafe fn widget(
        &self,
        id: &'static str,
        entity: &Entity,
        markers: &[f32],
        snap: bool,
    ) -> Option<RawAnyElement> {
        let formatter = match id {
            "embercord-notification-timeout" => &TIMEOUT,
            "embercord-notification-log-limit" => &LOG_LIMIT,
            _ if crowded_whole_ticks(markers) => &COMPACT,
            _ => &FORMAT,
        };
        unsafe { self.widget_with_formatter(id, entity, markers, snap, formatter) }
    }

    /// Channel values are bytes. Keep integer tick captions even on a sparse scale.
    pub(super) unsafe fn byte_widget(
        &self,
        id: &'static str,
        entity: &Entity,
    ) -> Option<RawAnyElement> {
        unsafe { self.widget_with_formatter(id, entity, &[0., 255.], false, &COMPACT) }
    }

    unsafe fn widget_with_formatter(
        &self,
        id: &'static str,
        entity: &Entity,
        markers: &[f32],
        snap: bool,
        formatter: &'static RcFnVtbl,
    ) -> Option<RawAnyElement> {
        let widget = unsafe { self.raw_widget(id, entity, markers, snap, formatter)? };
        Some(unsafe {
            widget.transfer(|raw| {
                let mut out = MaybeUninit::uninit();
                (self.into)(out.as_mut_ptr(), raw.cast());
                out.assume_init()
            })
        })
    }

    pub(super) fn supports_menu(&self) -> bool {
        self.layout.menu.is_some()
    }

    pub(super) unsafe fn menu_widget(
        &self,
        id: &'static str,
        binding: Rc<super::panel::Binding>,
        markers: &[f32],
        current: f32,
        format: MenuSliderFormat,
        token: u64,
        callback: fn(u64, f32),
    ) -> Option<OwnedMenuSlider> {
        let slots = self.layout.menu?;
        let limits = [*markers.first()?, *markers.last()?];
        let ticks = if crowded_whole_ticks(markers) {
            &COMPACT
        } else {
            &FORMAT
        };
        let mut widget =
            unsafe { self.raw_widget(id, binding.entity.as_raw(), markers, false, ticks)? };
        let change = gpui::alloc_bytes(align_of::<MenuChange>(), size_of::<MenuChange>())?
            .cast::<MenuChange>();
        // SAFETY: native Box drop and allocator layouts match the owned capture.
        // The native renderer moves the Box into its event closure.
        unsafe {
            change.write(MenuChange {
                _binding: Some(binding),
                token,
                callback,
                limits,
                last: Cell::new(current),
            });
            widget.widget.put(slots.change, change);
            widget
                .widget
                .put(slots.change + 8, &MENU_CHANGE as *const RcFnVtbl);
            if matches!(format, MenuSliderFormat::Multiplier) {
                set_formatter(&mut widget.widget, slots.value_label, &MULTIPLIER);
            }
        }
        Some(widget)
    }

    unsafe fn raw_widget(
        &self,
        id: &'static str,
        entity: &Entity,
        markers: &[f32],
        snap: bool,
        formatter: &'static RcFnVtbl,
    ) -> Option<OwnedMenuSlider> {
        if markers.len() < 2
            || markers.len() > 10000
            || markers.iter().any(|v| !v.is_finite())
            || markers.windows(2).any(|p| p[0] >= p[1])
        {
            return None;
        }
        let mut widget = OwnedMenuSlider {
            widget: Widget::zeroed(),
            drop_widget: self.drop_widget,
            _ui_thread: PhantomData,
        };
        unsafe {
            (self.new_widget)(&raw mut widget.widget, id.as_ptr(), id.len(), entity);
        }
        let memory = gpui::alloc_bytes(8, markers.len() * 32)?;
        unsafe {
            // Phoenix formats the tick values through the widget's formatter.
            // Leave the optional marker strings empty.
            ptr::write_bytes(memory, 0, markers.len() * 32);
            for (index, value) in markers.iter().enumerate() {
                let record = memory.add(index * 32);
                record.write(0xff);
                record.add(24).cast::<f32>().write_unaligned(*value);
            }
            widget.widget.put(self.layout.markers_offset, markers.len());
            widget.widget.put(self.layout.markers_offset + 8, memory);
            widget
                .widget
                .put(self.layout.markers_offset + 16, markers.len());
            widget.widget.put(self.layout.snap_offset, u8::from(snap));
            widget.widget.put(self.layout.step_offset, 0.0f32);
            set_formatter(&mut widget.widget, self.layout.formatter_offset, formatter);
        }
        Some(widget)
    }
}

fn set_formatter(widget: &mut Widget, offset: usize, formatter: &'static RcFnVtbl) {
    // The host treats this Box as zero-sized and skips deallocation.
    widget.put(offset, ptr::dangling::<u8>());
    widget.put(offset + 8, formatter as *const RcFnVtbl);
}
// At the settings panel's 600-unit track width, adjacent decimal captions
// need roughly 46 units. Never round a fractional setting to make it fit.
fn crowded_whole_ticks(markers: &[f32]) -> bool {
    let [first, .., last] = markers else {
        return false;
    };
    let gap = (last - first) * (46. / 600.);
    markers.iter().all(|value| value.fract() == 0.)
        && markers.windows(2).any(|pair| pair[1] - pair[0] < gap)
}

#[test]
fn compact_only_crowded_integer_scales() {
    assert!(crowded_whole_ticks(&[50., 100., 250., 500., 750., 1000.]));
    assert!(!crowded_whole_ticks(&[1., 5., 10., 25., 50.]));
    assert!(!crowded_whole_ticks(&[0.1, 0.5, 1., 2., 3., 4., 5., 10.]));
    assert!(!crowded_whole_ticks(&[1., 1.5, 2.]));
}

const DECIMAL: u8 = 0;
const INTEGER: u8 = 1;
const SECONDS: u8 = 2;
const RECORDS: u8 = 3;
const TIMES: u8 = 4;
static FORMAT: RcFnVtbl = formatter::<DECIMAL>();
static COMPACT: RcFnVtbl = formatter::<INTEGER>();
static TIMEOUT: RcFnVtbl = formatter::<SECONDS>();
static LOG_LIMIT: RcFnVtbl = formatter::<RECORDS>();
static MULTIPLIER: RcFnVtbl = formatter::<TIMES>();
const fn formatter<const KIND: u8>() -> RcFnVtbl {
    RcFnVtbl {
        drop_in_place: ptr::null(),
        size: 0,
        align: 1,
        call_once: format_value::<KIND> as *const c_void,
        call_mut: format_value::<KIND> as *const c_void,
        call: format_value::<KIND> as *const c_void,
        extra: ptr::null(),
    }
}

fn tick_caption(kind: u8, value: f32) -> String {
    match kind {
        SECONDS => format!("{value}s"),
        RECORDS if value == 200. => "∞".into(),
        INTEGER | RECORDS if value.fract() == 0. => value.to_string(),
        TIMES => format!("{value:.3}x"),
        _ => format!("{value:.2}"),
    }
}

#[test]
fn notification_ticks_use_short_source_units_only_on_their_own_scales() {
    assert_eq!(
        [0., 1., 2.5, 5., 10., 20.].map(|v| tick_caption(SECONDS, v)),
        ["0s", "1s", "2.5s", "5s", "10s", "20s"],
    );
    assert_eq!(
        [0., 25., 50., 75., 100., 200.].map(|v| tick_caption(RECORDS, v)),
        ["0", "25", "50", "75", "100", "∞"],
    );
    assert_eq!(tick_caption(INTEGER, 200.), "200");
    assert_eq!(tick_caption(DECIMAL, 1.), "1.00");
    assert_eq!(tick_caption(INTEGER, 2.5), "2.50");
}

#[test]
fn menu_change_uses_domain_values_and_filters_repeats() {
    thread_local! {
        static VALUES: std::cell::RefCell<Vec<(u64, f32)>> = const {
            std::cell::RefCell::new(Vec::new())
        };
    }

    fn receive(token: u64, value: f32) {
        VALUES.with_borrow_mut(|values| values.push((token, value)));
    }

    let change = MenuChange {
        _binding: None,
        token: 42,
        callback: receive,
        limits: [50.0, 1000.0],
        last: Cell::new(100.0),
    };
    for (phase, value) in [
        (0, 100.0),
        (0, 125.75),
        (1, 125.75),
        (0, 1001.0),
        (0, f32::NAN),
        (1, 899.5),
    ] {
        unsafe {
            menu_changed(&change, phase, value, ptr::null_mut(), ptr::null_mut());
        }
    }
    assert_eq!(VALUES.take(), vec![(42, 125.75), (42, 899.5)]);
    assert_eq!(tick_caption(TIMES, 1.25), "1.250x");
}

#[test]
fn menu_widget_drop_and_transfer_release_exactly_one_owner() {
    thread_local! { static DROPS: Cell<usize> = const { Cell::new(0) }; }

    unsafe extern "C" fn release(_: *mut Widget) {
        DROPS.set(DROPS.get() + 1);
    }

    let widget = || OwnedMenuSlider {
        widget: Widget::zeroed(),
        drop_widget: release,
        _ui_thread: PhantomData,
    };
    drop(widget());
    assert_eq!(DROPS.get(), 1);
    // The converter consumes the widget. The original guard must leave the
    // native owner responsible for destruction from this point.
    unsafe { widget().transfer(|raw| release(raw.cast())) };
    assert_eq!(DROPS.get(), 2);
}

unsafe extern "C" fn format_value<const KIND: u8>(
    out: *mut SharedString,
    _capture: *const u8,
    value: f32,
) -> *mut SharedString {
    if !out.is_null() {
        let text = tick_caption(KIND, value);
        unsafe {
            out.write(SharedString::from_str(&text));
        }
    }
    out
}
// Official changed wrapper integration:
// 1. preserve all4 pointers and call retained UpdateMut original exactly once;
// 2. native update lease still owns RDX State24 when original returns;
// 3. value_leased(RDX) then existing WATCHES keyed by state pointer;
// 4. deduplicate watch.last and notify its token/callback outside RefCell borrow.
// Neither the consumed native env nor native Type/Context is inspected/retained.
// Existing Legacy ORIGINAL_SET and SET_HEAD must remain separate.

pub unsafe fn read_value(state: *const c_void) -> Option<f32> {
    if state.is_null() {
        return None;
    }
    unsafe {
        let tag = state.cast::<u32>().read_unaligned();
        if tag > 1 {
            return None;
        }
        let value = state
            .cast::<u8>()
            .add(4 + 4 * (tag as usize))
            .cast::<f32>()
            .read_unaligned();
        value.is_finite().then_some(value)
    }
}
