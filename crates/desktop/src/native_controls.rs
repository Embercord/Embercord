//! Phoenix native control constructors; enabled only after the complete select ABI validates.
use serde::{Deserialize, Serialize};
use crate::{
    gpui::{self, RawAnyElement, RcFnVtbl, Scratch, SharedString},
    native_control_locators,
};
use phoenix_hook::image::Image;
use std::{ffi::c_void, mem::MaybeUninit, ptr, sync::OnceLock};
#[path = "native_slider.rs"]
mod slider;
pub(crate) use slider::close_settings as close_settings_sliders;
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) use slider::panel::MenuSlider;
pub(crate) use slider::panel::PanelByteSlider;
pub use slider::slider;
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) use slider::{MenuSliderFormat, image_zoom_menu_slider};
#[path = "searchable_select.rs"]
mod searchable;
pub use searchable::searchable_select;
#[path = "text_layout_locators.rs"]
mod text_layout_locators;
static TEXT_LAYOUT: OnceLock<text_layout_locators::TextLayout> = OnceLock::new();

/// A separate optional field. Refuse a missing or mismatched width
/// formatter without affecting draft scrolling or ordinary wrapping.
#[cfg(target_arch = "x86_64")]
pub(crate) fn max_width(style: &gpui::Style, pixels: f32) -> bool {
    let Some((width, limit)) = TEXT_LAYOUT.get().and_then(|layout| layout.width_limit) else {
        return false;
    };
    if width != style.at.size[0]
        || limit.checked_add(8).is_none_or(|end| end > style.at.bytes)
        || style
            .at
            .size
            .iter()
            .chain(style.at.min_size.iter())
            .any(|field| limit.abs_diff(*field) < 8)
        || !pixels.is_finite()
        || pixels <= 0.0
    {
        return false;
    }
    style.length(limit, gpui::gpui_px(pixels));
    true
}
/// Native wrapping/clipping uses enum values decoded from this binary's Debug variant tables.
pub fn wrap_text(style: &gpui::Style, clip: bool) -> bool {
    let Some(layout) = TEXT_LAYOUT.get() else {
        return false;
    };
    if layout.white_space != style.at.white_space
        || layout.overflow[0] != style.at.overflow_x
        || layout
            .overflow
            .iter()
            .any(|offset| *offset >= style.at.bytes)
    {
        return false;
    }
    style.set(layout.white_space, layout.normal);
    if clip {
        for offset in layout.overflow {
            style.set(offset, layout.hidden);
        }
    }
    true
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn clip_vertical(style: &gpui::Style) -> bool {
    let Some(layout) = TEXT_LAYOUT.get() else {
        return false;
    };
    if layout.overflow[0] != style.at.overflow_x || layout.overflow[1] >= style.at.bytes {
        return false;
    }
    style.set(layout.overflow[1], layout.hidden);
    true
}
/// Preserve whitespace and wrap native text inside a vertically scrollable maximum-height box.
/// The caller must give the Div a stable ID so GPUI can retain its scroll position.
pub fn preformatted_scroll(style: &gpui::Style, max_height: f32) -> bool {
    let Some(layout) = TEXT_LAYOUT.get() else {
        return false;
    };
    let Some(preview) = layout.preview else {
        return false;
    };
    if !max_height.is_finite()
        || max_height <= 0.0
        || layout.white_space != style.at.white_space
        || layout.overflow[0] != style.at.overflow_x
        || layout
            .overflow
            .iter()
            .any(|offset| *offset >= style.at.bytes)
        || preview
            .max_height
            .checked_add(8)
            .is_none_or(|end| end > style.at.bytes)
    {
        return false;
    }
    style.set(layout.white_space, preview.break_spaces);
    style.set(layout.overflow[0], layout.hidden);
    style.set(layout.overflow[1], preview.scroll);
    style.length(preview.max_height, gpui::gpui_px(max_height));
    true
}
/// Allow source-style action rows to wrap; the enum value comes from native metadata.
pub fn wrap_row(style: &gpui::Style) -> bool {
    let Some((offset, value)) = TEXT_LAYOUT.get().and_then(|layout| layout.wrap_row) else {
        return false;
    };
    if offset != style.at.flex_wrap || offset >= style.at.bytes {
        return false;
    }
    style.set(offset, value);
    true
}
pub fn draft_text_available() -> bool {
    TEXT_LAYOUT
        .get()
        .is_some_and(|layout| layout.preview.is_some() && layout.wrap_row.is_some())
        && crate::input::clicks_ready()
}
type Widget = Scratch<0x800>;
type New = unsafe extern "C" fn(*mut Widget, *const u8, usize) -> *mut Widget;
type MoveOptions = unsafe extern "C" fn(
    *mut Widget,
    *mut Widget,
    *const SourceChoice,
    *const SourceChoice,
) -> *mut Widget;
type ExtendChoices = unsafe extern "C" fn(*mut u8, *const SourceChoice, *const SourceChoice);

enum Options {
    Move(MoveOptions),
    Extend {
        offset: usize,
        extend: ExtendChoices,
    },
}

impl Options {
    /// # Safety
    /// The input is an initialized Select and the other slot is free. The
    /// options builder consumes only the input widget in the moving form.
    /// Both forms copy the borrowed strings during this synchronous call.
    unsafe fn apply<'a>(
        &self,
        widget: &'a mut Widget,
        scratch: &'a mut Widget,
        choices: &[SourceChoice],
    ) -> (&'a mut Widget, &'a mut Widget) {
        let span = choices.as_ptr_range();
        match self {
            Self::Move(build) => {
                unsafe { build(scratch, widget, span.start, span.end) };
                (scratch, widget)
            }
            Self::Extend { offset, extend } => {
                // The caller validated the complete three-word Vec field.
                unsafe { extend(widget.as_mut_ptr().add(*offset), span.start, span.end) };
                (widget, scratch)
            }
        }
    }
}

type Value = unsafe extern "C" fn(*mut Widget, *mut Widget, *const u8, usize) -> *mut Widget;
type Into = unsafe extern "C" fn(*mut RawAnyElement, *mut Widget) -> *mut RawAnyElement;
type DropString = unsafe extern "C" fn(*mut SharedString);
struct Symbols {
    owned_labels: bool,
    new: New,
    options: Options,
    value: Value,
    into: Into,
    string_drop: DropString,
    callback_offset: usize,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
pub(crate) fn owned_select_available() -> bool {
    SYMBOLS.get().is_some_and(|symbols| symbols.owned_labels)
}

fn validate_select_storage(
    select: native_control_locators::Select,
) -> Result<native_control_locators::Select, String> {
    // A scratch buffer can be larger than the native widget. The two
    // callback words must fit inside the bytes moved by the host.
    if select.size > size_of::<Widget>()
        || !select.callback_offset.is_multiple_of(align_of::<usize>())
        || select
            .callback_offset
            .checked_add(2 * size_of::<usize>())
            .is_none_or(|end| end > select.size)
    {
        return Err("native select callback is outside the verified widget".into());
    }
    if let Some(offset) = select.options_offset
        && (offset != 0x200
            || select.size != 0x478
            || select.callback_offset != 0x3a0
            || select.choice_string.is_none_or(|address| address == 0)
            || size_of::<SourceChoice>() != 0x28)
    {
        return Err("unsupported native Select choices field or item layout".into());
    }
    Ok(select)
}

fn install_select(
    select: native_control_locators::Select,
    owned_labels: bool,
) -> Result<(), String> {
    // SAFETY: the locator verifies each native argument shape, ownership path and callback field.
    let symbols = unsafe {
        Symbols {
            owned_labels,
            new: std::mem::transmute::<usize, New>(select.new),
            options: match select.options_offset {
                None => Options::Move(std::mem::transmute::<usize, MoveOptions>(select.options)),
                Some(offset) => Options::Extend {
                    offset,
                    extend: std::mem::transmute::<usize, ExtendChoices>(select.options),
                },
            },
            value: std::mem::transmute::<usize, Value>(select.value),
            into: std::mem::transmute::<usize, Into>(select.into_any),
            string_drop: std::mem::transmute::<usize, DropString>(select.string_drop),
            callback_offset: select.callback_offset,
        }
    };
    let _ = SYMBOLS.set(symbols);
    Ok(())
}
/// Owned locator results only; never retains the image scan or publishes native callbacks.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    owned_labels: bool,
    selected: Result<native_control_locators::Select, String>,
    slider: Result<slider::Prepared, String>,
    searchable: Result<searchable::Prepared, String>,
    text: Result<text_layout_locators::TextLayout, String>,
}

#[cfg(target_arch = "x86_64")]
impl Prepared {
    /// The official menu validator proves both the inline copy and the
    /// allocated string lifetime. The select validator independently checks
    /// both label arguments and the paired destruction of every choice.
    pub(crate) fn verify_label_copy(&mut self, constructor: usize) -> bool {
        self.owned_labels = self
            .selected
            .as_ref()
            .is_ok_and(|s| label_copy_matches(s.choice_string, constructor));
        self.owned_labels
    }
}

#[cfg(target_arch = "x86_64")]
fn label_copy_matches(choice_string: Option<usize>, validated: usize) -> bool {
    validated != 0 && choice_string == Some(validated)
}

#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn native_select_requires_both_callback_words_inside_the_moved_widget() {
    // Synthetic addresses are never used as functions.
    let mut select = native_control_locators::Select {
        choice_string: Some(5),
        new: 1,
        into_any: 2,
        options: 3,
        options_offset: None,
        value: 4,
        callback_offset: 0x468,
        string_drop: 6,
        size: 0x478,
    };
    assert!(validate_select_storage(select).is_ok());
    let mut current = native_control_locators::Select {
        options_offset: Some(0x200),
        callback_offset: 0x3a0,
        ..select
    };
    assert!(validate_select_storage(current).is_ok());
    for offset in [0x208, 0x468, usize::MAX] {
        current.options_offset = Some(offset);
        assert!(validate_select_storage(current).is_err());
    }
    for (size, callback) in [
        (0x478, 0x470),
        (0x478, 0x461),
        (0x478, usize::MAX - 7),
        (size_of::<Widget>() + 8, 0x468),
        (0, 0),
    ] {
        select.size = size;
        select.callback_offset = callback;
        assert!(validate_select_storage(select).is_err());
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn transient_date_labels_require_the_verified_choice_copy_path() {
    assert!(label_copy_matches(Some(7), 7));
    assert!(!label_copy_matches(None, 7));
    assert!(!label_copy_matches(Some(0), 0));
    assert!(!label_copy_matches(Some(8), 7));
}

impl Prepared {
    pub(crate) fn verify_panel_slider(
        &mut self,
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
        owner: &crate::workspace_route::PreparedOwner,
        strong: usize,
    ) {
        if let (Ok(slider), Some(pair)) = (
            self.slider.as_mut(),
            crate::modal_layers_locators::drop_pair(scan, strong),
        ) {
            slider.verify_panel_entity(scan, owner.entity_operations(), strong, pair);
        }
    }
}

#[cfg(test)]
impl Prepared {
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn require_owned_select(&self) -> Result<(), &str> {
        self.selected.as_ref().map_err(String::as_str)?;
        self.owned_labels
            .then_some(())
            .ok_or("Select and menu label copies differ")
    }

    pub(crate) fn require_draft_text(&self) -> Result<(), &str> {
        let layout = self.text.as_ref().map_err(String::as_str)?;
        layout.preview.ok_or("preview absent")?;
        layout.wrap_row.ok_or("row wrapping absent")?;
        Ok(())
    }

    pub(crate) fn require_slider(&self) -> Result<(), &str> {
        let _slider = self.slider.as_ref().map_err(String::as_str)?;
        #[cfg(feature = "native-development-hooks")]
        if !_slider.panel_verified() {
            return Err("official panel slider Entity ownership");
        }
        Ok(())
    }
}

/// Read-only discovery using the caller's shared, still-unmodified host image.
/// Independent optional failures are retained so one unavailable control cannot disable the others.
pub fn prepare(scan: &crate::reference_scan::ReferenceScan<'_, '_>) -> Prepared {
    let selected = native_control_locators::select_scanned(scan).and_then(validate_select_storage);
    let slider = slider::preflight(scan);
    let searchable = searchable::preflight(scan, selected.as_ref().ok().copied());
    let text = text_layout_locators::locate_scanned(scan);
    Prepared {
        owned_labels: false,
        selected,
        slider,
        searchable,
        text,
    }
}

/// Publish prepared controls and attach the existing slider hook without rescanning.
/// The startup caller must first drop its scan and keep this same host mapped before entry.
pub fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let Prepared {
        owned_labels,
        selected,
        slider,
        searchable,
        text,
    } = prepared;
    let selected = selected.and_then(|s| install_select(s, owned_labels));
    let slider = slider.and_then(|prepared| slider::install_preflighted(image, prepared));
    let searchable = searchable.and_then(searchable::install_preflighted);
    let text = text.map(|layout| {
        debug_assert!(layout.validation_sites.iter().all(|address| *address != 0));
        let _ = TEXT_LAYOUT.set(layout);
    });
    if let Ok(directory) = embercord_core::data_directory() {
        let _ = std::fs::create_dir_all(&directory);
        let status = slider.map_or_else(
            |error| format!("native slider controls unavailable: {error}"),
            |()| "native slider controls installed; live verification pending".into(),
        );
        let _ = std::fs::write(directory.join("native-slider-status.txt"), status);
        let status = searchable.map_or_else(
            |error| format!("native searchable select unavailable: {error}"),
            |()| "native searchable select installed; live verification pending".into(),
        );
        let _ = std::fs::write(
            directory.join("native-searchable-select-status.txt"),
            status,
        );
        let status = text.map_or_else(
            |error| format!("native text wrapping unavailable: {error}"),
            |()| "native text wrapping installed; live verification pending".into(),
        );
        let _ = std::fs::write(directory.join("native-text-layout-status.txt"), status);
    }
    selected
}

pub fn install(image: &Image<'static>) -> Result<(), String> {
    let prepared = {
        let scan = crate::reference_scan::ReferenceScan::new(image);
        prepare(&scan)
    }; // Drop the entire scan/index before publishing controls or installing the slider hook.
    attach(image, prepared)
}
#[repr(C)]
struct SourceChoice {
    value: *const u8,
    value_len: usize,
    label: *const u8,
    label_len: usize,
    unused: usize,
}
#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn select_options_preserve_the_live_owner_for_both_builder_shapes() {
    // Capture only counts and first bytes, using the same two borrowed spans
    // as the native constructor. No allocation, interning or global symbols.
    unsafe extern "C" fn extend(
        field: *mut u8,
        begin: *const SourceChoice,
        end: *const SourceChoice,
    ) {
        let count = unsafe { end.offset_from(begin) } as usize;
        if count == 2 {
            let second = unsafe { &*begin.add(1) };
            unsafe {
                field.add(16).cast::<usize>().write_unaligned(count);
                field.add(8).write(*second.label);
                field.add(9).write(*second.value);
            }
        }
    }
    unsafe extern "C" fn moving(
        out: *mut Widget,
        input: *mut Widget,
        begin: *const SourceChoice,
        end: *const SourceChoice,
    ) -> *mut Widget {
        unsafe {
            std::ptr::copy_nonoverlapping(input, out, 1);
            extend((*out).as_mut_ptr().add(0x200), begin, end);
        }
        out
    }
    let choice = |value: &'static str, label: &str| SourceChoice {
        value: value.as_ptr(),
        value_len: value.len(),
        label: label.as_ptr(),
        label_len: label.len(),
        unused: 0,
    };
    for (options, moves) in [
        (Options::Move(moving), true),
        (
            Options::Extend {
                offset: 0x200,
                extend,
            },
            false,
        ),
    ] {
        let mut a = Widget::zeroed();
        let mut b = Widget::zeroed();
        a.put(0x1ff, 0xaau8);
        a.put(0x218, 0xbbu8);
        let expected = if moves {
            b.as_mut_ptr()
        } else {
            a.as_mut_ptr()
        };
        let label = String::from("Tomorrow");
        let choices = [choice("one", "Today"), choice("second", &label)];
        let (source, spare) = unsafe { options.apply(&mut a, &mut b, &choices) };
        drop(label);
        let p = source.as_mut_ptr();
        assert_eq!(p, expected);
        assert_ne!(p, spare.as_mut_ptr());
        unsafe {
            assert_eq!(p.add(0x1ff).read(), 0xaa);
            assert_eq!(p.add(0x208).read(), b'T');
            assert_eq!(p.add(0x209).read(), b's');
            assert_eq!(p.add(0x210).cast::<usize>().read_unaligned(), 2);
            assert_eq!(p.add(0x218).read(), 0xbb);
        }
    }
}

#[repr(C)]
struct Callback {
    token: u64,
    callback: fn(u64, &str),
}
#[repr(C)]
struct CallbackRc {
    strong: usize,
    weak: usize,
    data: Callback,
}
static CHANGE: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Callback>(),
    align: align_of::<Callback>(),
    call_once: changed as *const c_void,
    call_mut: changed as *const c_void,
    call: changed as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn changed(
    data: *const Callback,
    value: *mut SharedString,
    window: *mut c_void,
    app: *mut c_void,
) {
    let Some(symbols) = SYMBOLS.get() else {
        return;
    };
    if value.is_null() {
        return;
    }
    let text = std::panic::catch_unwind(|| {
        // SAFETY: the located Fn transfers a native SharedString; only active bytes are read.
        unsafe { crate::native_shared_string::read(value.cast()) }.map(|view| view.copy_text())
    })
    .ok()
    .flatten();
    // SAFETY: ownership of the native value is transferred to this Fn; release it exactly once.
    unsafe { (symbols.string_drop)(value) };
    if data.is_null() {
        return;
    }
    if let Some(text) = text {
        let _ = std::panic::catch_unwind(|| {
            // SAFETY: our host-allocated Rc owns this initialized capture.
            let data = unsafe { &*data };
            (data.callback)(data.token, &text);
        });
        // The owner view is cached: notify it so the new choice shows without another input.
        let _ = std::panic::catch_unwind(|| crate::modal::notify_input(window, app));
    }
}
pub fn select(
    id: &str,
    choices: &[(String, String)],
    current: &str,
    token: u64,
    callback: fn(u64, &str),
) -> Option<RawAnyElement> {
    build_select(id, choices, current, token, callback, false)
}

/// Render transient, localized label text only on hosts that copy the UTF-8 bytes.
/// The control ID and the fixed option keys retain their existing lifetimes.
pub(crate) fn select_owned_labels(
    id: &str,
    choices: &[(String, String)],
    current: &str,
    token: u64,
    callback: fn(u64, &str),
) -> Option<RawAnyElement> {
    build_select(id, choices, current, token, callback, true)
}

fn build_select(
    id: &str,
    choices: &[(String, String)],
    current: &str,
    token: u64,
    callback: fn(u64, &str),
    dynamic_labels: bool,
) -> Option<RawAnyElement> {
    let symbols = SYMBOLS.get()?;
    if choices.is_empty() || (dynamic_labels && !symbols.owned_labels) {
        return None;
    }
    let id = gpui::intern_str(id);
    let choices: Vec<_> = choices
        .iter()
        .map(|(value, label)| {
            let value = gpui::intern_str(value);
            let label = if dynamic_labels {
                label.as_str()
            } else {
                gpui::intern_str(label)
            };
            SourceChoice {
                value: value.as_ptr(),
                value_len: value.len(),
                label: label.as_ptr(),
                label_len: label.len(),
                unused: 0,
            }
        })
        .collect();
    let current = gpui::intern_str(current);
    let mut widget = Widget::zeroed();
    let mut next = Widget::zeroed();
    let mut result = MaybeUninit::<RawAnyElement>::uninit();
    let capture =
        gpui::alloc_bytes(align_of::<CallbackRc>(), size_of::<CallbackRc>())?.cast::<CallbackRc>();
    // SAFETY: every constructor and moved widget's layout was validated against this binary.
    // The caller's borrowed strings live through the synchronous options
    // builder. Only the verified copy path sees a non-static label.
    unsafe {
        capture.write(CallbackRc {
            strong: 1,
            weak: 1,
            data: Callback { token, callback },
        });
        (symbols.new)(&raw mut widget, id.as_ptr(), id.len());
        let (source, output) = symbols.options.apply(&mut widget, &mut next, &choices);
        (symbols.value)(output, source, current.as_ptr(), current.len());
        output.put(symbols.callback_offset, capture);
        output.put(symbols.callback_offset + 8, &CHANGE as *const RcFnVtbl);
        (symbols.into)(result.as_mut_ptr(), output);
        Some(result.assume_init())
    }
}
