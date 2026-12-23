//! A native settings section inserted after the host has built valid sidebar items.
//! Custom tabs reuse the existing extension-page navigation callback; no new host enum values.
use crate::{
    gpui::{self, SharedString},
    sidebar_locators,
};
use phoenix_hook::{image::Image, x86::Abi};
use phoenix_sigs::desktop::Prologues;
use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    mem::{align_of, size_of},
    ptr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Tab {
    Main,
    Plugins,
    Themes,
    Updater,
    Cloud,
    BackupRestore,
}
impl Tab {
    pub const ALL: [Self; 6] = [
        Self::Main,
        Self::Plugins,
        Self::Themes,
        Self::Updater,
        Self::Cloud,
        Self::BackupRestore,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            Self::Main => "Embercord",
            Self::Plugins => "Plugins",
            Self::Themes => "Themes & Custom CSS (WIP)",
            Self::Updater => "Updater",
            Self::Cloud => "Cloud (WIP)",
            Self::BackupRestore => "Backup & Restore (WIP)",
        }
    }
    /// Keep the six native route IDs stable while deferring these pages.
    pub(crate) const fn work_in_progress(self) -> Option<&'static str> {
        match self {
            Self::Themes => Some("Theme selection and custom CSS editing are in development."),
            Self::Cloud => Some("Cloud sign-in and settings sync are in development."),
            Self::BackupRestore => Some("Settings backup and restore are in development."),
            Self::Main | Self::Plugins | Self::Updater => None,
        }
    }
    pub(crate) const fn id(self) -> &'static str {
        match self {
            Self::Main => "embercord-main",
            Self::Plugins => "embercord-plugins",
            Self::Themes => "embercord-themes",
            Self::Updater => "embercord-updater",
            Self::Cloud => "embercord-cloud",
            Self::BackupRestore => "embercord-backup",
        }
    }
}
static TAB: AtomicU8 = AtomicU8::new(0);
pub fn selected_tab() -> Tab {
    Tab::ALL
        .get(usize::from(TAB.load(Ordering::Acquire)))
        .copied()
        .unwrap_or(Tab::Main)
}
pub fn select_tab(tab: Tab) {
    TAB.store(tab as u8, Ordering::Release);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Position {
    Top,
    AboveNitro,
    BelowNitro,
    AboveActivity,
    BelowActivity,
    Bottom,
}
impl Position {
    /// Settings uses Above Nitro for an absent preference. Its layout
    /// builder falls back to the user section for an unrecognized key.
    /// Do not rewrite an imported setting that a later client may know.
    pub(crate) fn from_profile(profile: &embercord_core::Profile) -> Self {
        let Some(value) = profile
            .plugins
            .get("Settings")
            .and_then(|plugin| plugin.settings.get("settingsLocation"))
        else {
            return Self::AboveNitro;
        };
        match value.as_str() {
            Some("aboveNitro") => Self::AboveNitro,
            Some("belowNitro") => Self::BelowNitro,
            Some("aboveActivity") => Self::AboveActivity,
            Some("belowActivity") => Self::BelowActivity,
            Some("bottom") => Self::Bottom,
            _ => Self::Top,
        }
    }
}
static POSITION: AtomicU8 = AtomicU8::new(Position::AboveNitro as u8);
pub fn set_position(position: Position) {
    POSITION.store(position as u8, Ordering::Release);
}
pub fn position() -> Position {
    match POSITION.load(Ordering::Acquire) {
        0 => Position::Top,
        2 => Position::BelowNitro,
        3 => Position::AboveActivity,
        4 => Position::BelowActivity,
        5 => Position::Bottom,
        _ => Position::AboveNitro,
    }
}

const ITEM_SIZE: usize = 0xa8;
#[repr(C, align(8))]
struct Item {
    bytes: [u8; ITEM_SIZE],
}
impl Item {
    fn tag(&self) -> u32 {
        u32::from_le_bytes(self.bytes[..4].try_into().unwrap_or([255; 4]))
    }
    fn word(&self, offset: usize) -> usize {
        usize::from_le_bytes(self.bytes[offset..offset + 8].try_into().unwrap_or([0; 8]))
    }
    fn set_word(&mut self, offset: usize, value: usize) {
        self.bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn string(&mut self, offset: usize, text: &'static str) {
        // SAFETY: Item's verified string fields are aligned 24-byte SharedString storage.
        unsafe {
            self.bytes
                .as_mut_ptr()
                .add(offset)
                .cast::<SharedString>()
                .write(SharedString::from_static(text));
        }
    }
    fn divider() -> Self {
        let mut item = Self {
            bytes: [0; ITEM_SIZE],
        };
        item.bytes[..4].copy_from_slice(&7u32.to_le_bytes());
        item
    }
    fn header() -> Self {
        let mut item = Self {
            bytes: [0; ITEM_SIZE],
        };
        item.bytes[..4].copy_from_slice(&2u32.to_le_bytes());
        item.string(8, "Embercord Settings");
        item
    }
}
#[repr(C)]
struct RawVec {
    cap: usize,
    ptr: *mut Item,
    len: usize,
}
unsafe fn native_row<'a>(
    mut item: &'a Item,
    symbols: &sidebar_locators::Sidebar,
) -> Option<&'a Item> {
    for _ in 0..4 {
        match item.tag() {
            0 | 1 => return Some(item),
            5 => {
                let child = item.word(symbols.compound_child_offset);
                if child == 0 || child % align_of::<Item>() != 0 {
                    return None;
                }
                // SAFETY: validated tag-5 dispatch owns a live boxed A8-byte Item at this field.
                item = unsafe { &*(child as *const Item) };
            }
            _ => return None,
        }
    }
    None
}
unsafe fn native_page(item: &Item, symbols: &sidebar_locators::Sidebar) -> Option<u8> {
    let item = unsafe { native_row(item, symbols) }?;
    let data = item.word(0x50);
    if !matches!(item.tag(), 0 | 1)
        || item.word(0x58) != symbols.callback_vtable
        || data == 0
        || data % 8 != 0
    {
        return None;
    }
    // SAFETY: only the validated native row vtable owns this live 0x58-byte capture. Its page
    // offset was derived from the host group-page store and independently checked in the callee.
    Some(unsafe { *((data as *const u8).add(symbols.callback_page_offset)) })
}
type Render = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *const c_void,
    *mut c_void,
    *mut c_void,
) -> *mut c_void;
type Construct = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut RawVec,
    *mut c_void,
    *mut c_void,
) -> *mut c_void;
type Push = unsafe extern "C" fn(*mut RawVec, *mut Item);
type ItemDrop = unsafe extern "C" fn(*mut Item);
type Header = unsafe extern "C" fn(*mut Item, *const u8) -> *mut Item;
type Row = unsafe extern "C" fn(
    *mut Item,
    *mut c_void,
    *mut c_void,
    u16,
    u8,
    u8,
    *mut c_void,
) -> *mut Item;
type Frame = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    usize,
    usize,
    *mut c_void,
    f32,
    *mut u8,
    *mut c_void,
    *mut c_void,
) -> *mut c_void;
type Click = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
static ORIGINAL_RENDER: OnceLock<Render> = OnceLock::new();
static ORIGINAL_CONSTRUCT: OnceLock<Construct> = OnceLock::new();
static ORIGINAL_HEADER: OnceLock<Header> = OnceLock::new();
static ORIGINAL_ROW: OnceLock<Row> = OnceLock::new();
static ORIGINAL_FRAME: OnceLock<Frame> = OnceLock::new();
static SCROLL: OnceLock<sidebar_locators::Scroll> = OnceLock::new();
static SYMBOLS: OnceLock<sidebar_locators::Sidebar> = OnceLock::new();
static ICONS: OnceLock<[u16; 6]> = OnceLock::new();
static PAGE_OFFSET: AtomicUsize = AtomicUsize::new(0);
static REPORTED_FAILURES: AtomicUsize = AtomicUsize::new(0);
thread_local! {static ACTIVE_PAGE:Cell<Option<u8>>=const{Cell::new(None)};}
thread_local! {static HEADERS:Cell<[Option<[u8;24]>;6]>=const{Cell::new([None;6])};}
thread_local! {static BUILD:RefCell<Build>=RefCell::new(Build::default());}

#[derive(Default)]
struct Build {
    pending: Option<u8>,
    navigation: Option<Arc<OriginalItem>>,
    navigation_icon: [u8; 2],
    observed: Option<Observed>,
    invalid: bool,
    rebase: Option<Rebase>,
}
#[derive(Clone, Copy, Debug)]
struct Rebase {
    removed: usize,
    inserted_at: usize,
    old_len: usize,
}
impl Rebase {
    fn index(self, old: usize, page: u8, tab: Tab) -> Option<usize> {
        if old >= self.old_len || (page == 24) != (old == self.removed) {
            return None;
        }
        if old == self.removed {
            return Some(self.inserted_at + 1 + tab as usize);
        }
        let shifted = old - usize::from(old > self.removed);
        Some(shifted + if shifted >= self.inserted_at { 8 } else { 0 })
    }
}
#[derive(Clone, Copy)]
struct Observed {
    index: usize,
    tag: u32,
    identity: [usize; 3],
    icon: [u8; 2],
}
#[derive(Clone)]
struct Observation {
    row: Observed,
    navigation: Arc<OriginalItem>,
}
impl Build {
    fn observe_push(&mut self, index: usize, item: &Item) {
        if self.pending.take() != Some(24) {
            return;
        }
        let Some(identity) = identity(item) else {
            self.invalid = true;
            return;
        };
        let observed = Observed {
            index,
            tag: item.tag(),
            identity,
            icon: self.navigation_icon,
        };
        if self.observed.replace(observed).is_some() {
            self.invalid = true;
        }
    }
    fn observation(&self) -> Option<Observation> {
        if self.invalid {
            return None;
        }
        Some(Observation {
            row: self.observed?,
            navigation: Arc::clone(self.navigation.as_ref()?),
        })
    }
}
fn identity(item: &Item) -> Option<[usize; 3]> {
    match item.tag() {
        0 | 1 => Some([item.word(0x50), item.word(0x58), 0]),
        4 => Some([item.word(8), item.word(0x10), item.word(0x18)]),
        5 => Some([item.word(0x50), 0, 0]),
        _ => None,
    }
}

struct OriginalItem {
    item: Item,
    drop_item: ItemDrop,
    callback: Click,
    callback_data: usize,
}
impl Drop for OriginalItem {
    fn drop(&mut self) {
        // SAFETY: the moved original item remains uniquely owned; the installed destructor owns it once.
        unsafe {
            (self.drop_item)(&raw mut self.item);
        }
    }
}
#[repr(C)]
struct Capture {
    original: Arc<OriginalItem>,
    tab: Tab,
}
// Native callbacks use three arguments: boxed capture, Window, App. There is no event argument.
unsafe extern "C" fn click(capture: *mut c_void, window: *mut c_void, app: *mut c_void) {
    if capture.is_null() {
        return;
    }
    // SAFETY: our static vtable is attached only to initialized host-allocated Capture values.
    let capture = unsafe { &*capture.cast::<Capture>() };
    select_tab(capture.tab);
    let original = &capture.original;
    // SAFETY: original callback data stays alive for the entire forwarded native invocation.
    unsafe {
        (original.callback)(original.callback_data as *mut c_void, window, app);
    }
}
unsafe extern "C" fn drop_capture(capture: *mut c_void) {
    // SAFETY: native Box drop invokes this exactly once, then frees the host allocation itself.
    unsafe {
        ptr::drop_in_place(capture.cast::<Capture>());
    }
}
unsafe extern "C" fn click_once(capture: *mut c_void, window: *mut c_void, app: *mut c_void) {
    // SAFETY: FnOnce owns the capture; invoke then drop fields. Native shim frees its storage.
    unsafe {
        click(capture, window, app);
        drop_capture(capture);
    }
}
#[repr(C)]
struct Vtable {
    drop: unsafe extern "C" fn(*mut c_void),
    size: usize,
    align: usize,
    once: Click,
    mut_call: Click,
    call: Click,
}
static CLICK_VTABLE: Vtable = Vtable {
    drop: drop_capture,
    size: size_of::<Capture>(),
    align: align_of::<Capture>(),
    once: click_once,
    mut_call: click,
    call: click,
};

pub(crate) struct Prepared {
    symbols: sidebar_locators::Sidebar,
    scroll: Option<sidebar_locators::Scroll>,
    icons: Option<[u16; 6]>,
    page_offset: usize,
    position: Position,
}

/// Discover and snapshot placement without publishing state or modifying native code.
pub(crate) fn prepare(image: &Image<'_>, page_offset: usize) -> Result<Prepared, String> {
    prepare_scanned(
        &crate::reference_scan::ReferenceScan::legacy(image),
        page_offset,
    )
}

pub(crate) fn prepare_scanned(
    scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    page_offset: usize,
) -> Result<Prepared, String> {
    let symbols = sidebar_locators::locate_scanned(scan)?;
    let scroll = sidebar_locators::scroll(scan, &symbols, page_offset).ok();
    let icons = sidebar_locators::icons_scanned(scan).ok();
    let position = Position::from_profile(&crate::config::snapshot());
    Ok(Prepared {
        symbols,
        scroll,
        icons,
        page_offset,
        position,
    })
}

/// Install only after all host sidebar ownership and callback layouts have validated.
pub fn install(image: &Image<'static>, page_offset: usize) -> Result<(), String> {
    attach_prepared(image, prepare(image, page_offset)?)
}

/// Attach during suspended pre-entry startup, after shared discovery is dropped.
pub(crate) fn attach_prepared(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let Prepared {
        symbols,
        scroll,
        icons,
        page_offset,
        position,
    } = prepared;
    if let Some(scroll) = scroll {
        let _ = SCROLL.set(scroll);
    }
    if let Some(icons) = icons {
        let _ = ICONS.set(icons);
    }
    set_position(position);
    PAGE_OFFSET.store(page_offset, Ordering::Release);
    SYMBOLS
        .set(symbols)
        .map_err(|_| "sidebar already installed")?;
    // SAFETY: validated two-argument constructor, used only at this host group-table call.
    let header = unsafe { image.hook_call(symbols.header_call, &[], header as *const () as usize) }
        .map_err(|e| e.to_string())?;
    let _ = ORIGINAL_HEADER.set(unsafe { std::mem::transmute::<usize, Header>(header) });
    // Observe native route identity before selected rows become opaque AnyElements.
    let row = unsafe { image.hook_call(symbols.row_call, &[], row as *const () as usize) }
        .map_err(|e| e.to_string())?;
    let _ = ORIGINAL_ROW.set(unsafe { std::mem::transmute::<usize, Row>(row) });
    for site in symbols.row_push_calls {
        unsafe { image.hook_call(site, &[], push_row as *const () as usize) }
            .map_err(|e| e.to_string())?;
    }
    if let Some(scroll) = SCROLL.get() {
        let frame = unsafe { image.hook_call(scroll.call, &[], frame as *const () as usize) }
            .map_err(|e| e.to_string())?;
        let _ = ORIGINAL_FRAME.set(unsafe { std::mem::transmute::<usize, Frame>(frame) });
    }
    // SAFETY: the locator proves this exact six-argument call consumes a complete native item Vec.
    let constructor =
        unsafe { image.hook_call(symbols.construct_call, &[], construct as *const () as usize) }
            .map_err(|e| e.to_string())?;
    // SAFETY: original native constructor's ABI was validated by its reads and stack arguments.
    let _ = ORIGINAL_CONSTRUCT.set(unsafe { std::mem::transmute::<usize, Construct>(constructor) });
    let prologue = Prologues::of(Abi::Win64).row;
    // SAFETY: displaces only the validated whole-instruction host-render prologue.
    let render = unsafe {
        image.hook_entry(
            symbols.render,
            prologue.pattern,
            prologue.len,
            render as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    // SAFETY: host Render has the same six-argument ABI as its native Section renderer.
    let _ = ORIGINAL_RENDER.set(unsafe { std::mem::transmute::<usize, Render>(render) });
    Ok(())
}
unsafe extern "C" fn render(
    out: *mut c_void,
    state: *mut c_void,
    data: *mut c_void,
    vtable: *const c_void,
    window: *mut c_void,
    cx: *mut c_void,
) -> *mut c_void {
    let Some(original) = ORIGINAL_RENDER.get() else {
        return out;
    };
    let page = if state.is_null() {
        None
    } else {
        // SAFETY: current host state, using the independently validated active-page offset.
        Some(unsafe { *state.cast::<u8>().add(PAGE_OFFSET.load(Ordering::Acquire)) })
    };
    ACTIVE_PAGE.with(|slot| {
        let previous = slot.replace(page);
        let previous_headers = HEADERS.with(|headers| headers.replace([None; 6]));
        let previous_build = BUILD.with(|build| build.replace(Build::default()));
        // SAFETY: pass through the live native render arguments unchanged.
        let result = unsafe { original(out, state, data, vtable, window, cx) };
        slot.set(previous);
        HEADERS.with(|headers| headers.set(previous_headers));
        BUILD.with(|build| {
            build.replace(previous_build);
        });
        result
    })
}
/// Move only the validated original navigation Box into a native-compatible owned item.
/// The host keeps all its original label, style, and rendered-element ownership.
unsafe fn retain_navigation(
    item: &mut Item,
    symbols: &sidebar_locators::Sidebar,
    allocate: impl FnOnce() -> Option<*mut u8>,
) -> Option<Arc<OriginalItem>> {
    if unsafe { native_page(item, symbols) } != Some(24) {
        return None;
    }
    let storage = allocate()?.cast::<Capture>();
    let mut owned = Item {
        bytes: [0; ITEM_SIZE],
    };
    owned.string(8, "");
    owned.string(0x20, "");
    owned.bytes[0x38] = 0xff;
    owned.set_word(0x50, item.word(0x50));
    owned.set_word(0x58, item.word(0x58));
    let navigation = Arc::new(OriginalItem {
        callback_data: item.word(0x50),
        item: owned,
        drop_item: unsafe { std::mem::transmute::<usize, ItemDrop>(symbols.item_drop) },
        callback: unsafe { std::mem::transmute::<usize, Click>(symbols.callback) },
    });
    unsafe {
        storage.write(Capture {
            original: Arc::clone(&navigation),
            tab: Tab::Main,
        });
    }
    item.set_word(0x50, storage as usize);
    item.set_word(0x58, &raw const CLICK_VTABLE as usize);
    Some(navigation)
}
unsafe extern "C" fn row(
    out: *mut Item,
    id: *mut c_void,
    label: *mut c_void,
    icon: u16,
    selected: u8,
    disabled: u8,
    environment: *mut c_void,
) -> *mut Item {
    let Some(original) = ORIGINAL_ROW.get() else {
        return out;
    };
    let result = unsafe { original(out, id, label, icon, selected, disabled, environment) };
    if out.is_null() || ACTIVE_PAGE.with(Cell::get).is_none() {
        return result;
    }
    let Some(symbols) = SYMBOLS.get() else {
        return result;
    };
    BUILD.with(|build| {
        let mut build = build.borrow_mut();
        let route = unsafe { native_page(&*out, symbols) };
        build.pending = route;
        if route == Some(24) {
            if build.navigation.is_some() {
                build.invalid = true;
                return;
            }
            build.navigation_icon =
                unsafe { (&(*out).bytes)[0xa0..0xa2].try_into().unwrap_or([0; 2]) };
            build.navigation = unsafe {
                retain_navigation(&mut *out, symbols, || {
                    gpui::alloc_bytes(align_of::<Capture>(), size_of::<Capture>())
                })
            };
            if build.navigation.is_none() {
                build.invalid = true;
            }
        }
    });
    result
}
unsafe extern "C" fn push_row(items: *mut RawVec, item: *mut Item) {
    let Some(symbols) = SYMBOLS.get() else {
        return;
    };
    if !items.is_null() && !item.is_null() && ACTIVE_PAGE.with(Cell::get).is_some() {
        BUILD.with(|build| {
            let mut build = build.borrow_mut();
            build.observe_push(unsafe { (*items).len }, unsafe { &*item });
        });
    }
    let push = unsafe { std::mem::transmute::<usize, Push>(symbols.push) };
    unsafe {
        push(items, item);
    }
}
unsafe extern "C" fn header(out: *mut Item, descriptor: *const u8) -> *mut Item {
    let Some(original) = ORIGINAL_HEADER.get() else {
        return out;
    };
    // SAFETY: unchanged constructor arguments from the dynamically located native group loop.
    let result = unsafe { original(out, descriptor) };
    if !out.is_null() && ACTIVE_PAGE.with(|page| page.get().is_some()) {
        if let Some(symbols) = SYMBOLS.get() {
            if let Some(relative) = (descriptor as usize).checked_sub(symbols.group_table) {
                if relative < 6 * 0x40 && relative % 0x40 == 0 {
                    // Non-owning byte identity, never dereferenced after native movement.
                    let stamp = unsafe { (&(*out).bytes)[8..32].try_into().ok() };
                    HEADERS.with(|headers| {
                        let mut stamps = headers.get();
                        stamps[relative / 0x40] = stamp;
                        headers.set(stamps);
                    });
                }
            }
        }
    }
    result
}
unsafe extern "C" fn construct(
    out: *mut c_void,
    field: *mut c_void,
    other: *mut c_void,
    items: *mut RawVec,
    window: *mut c_void,
    app: *mut c_void,
) -> *mut c_void {
    if !items.is_null() {
        ACTIVE_PAGE.with(|page| {
            if let Some(page) = page.get() {
                // SAFETY: only the located host call passes this fully initialized owned Vec.
                if std::panic::catch_unwind(|| unsafe { adapt(&mut *items, page) }).is_err() {
                    report_failure(6, page, serde_json::json!({"reason":"adapter panic"}));
                }
            } else {
                report_failure(
                    5,
                    255,
                    serde_json::json!({"reason":"constructor outside guarded host render"}),
                );
            }
        });
    }
    if let Some(original) = ORIGINAL_CONSTRUCT.get() {
        // SAFETY: native constructor consumes the original or successfully adapted Vec once.
        unsafe { original(out, field, other, items, window, app) }
    } else {
        out
    }
}

unsafe extern "C" fn frame(
    out: *mut c_void,
    data: *mut c_void,
    vtable: *mut c_void,
    view: usize,
    view_extra: usize,
    content: *mut c_void,
    height: f32,
    selection: *mut u8,
    window: *mut c_void,
    app: *mut c_void,
) -> *mut c_void {
    if !selection.is_null() && selection as usize % 8 == 0 {
        if let (Some(symbols), Some(page), Some(rebase)) = (
            SCROLL.get(),
            ACTIVE_PAGE.with(Cell::get),
            BUILD.with(|build| build.borrow().rebase),
        ) {
            // SAFETY: the validated final call borrows native stack metadata: Option index at0,
            // usize child index and native page at independently proven offsets.
            let present = unsafe { selection.cast::<usize>().read() };
            let selected_page = unsafe { *selection.add(symbols.page_offset) };
            if present == 1 && selected_page == page {
                let index = unsafe { selection.add(symbols.index_offset).cast::<usize>() };
                if let Some(updated) = rebase.index(unsafe { index.read() }, page, selected_tab()) {
                    unsafe {
                        index.write(updated);
                    }
                }
            }
        }
    }
    if let Some(original) = ORIGINAL_FRAME.get() {
        unsafe {
            original(
                out, data, vtable, view, view_extra, content, height, selection, window, app,
            )
        }
    } else {
        out
    }
}

/// Inspect static test-fixture strings. Production row identity never reads translated labels.
#[cfg(test)]
unsafe fn text(item: &Item, offset: usize) -> Option<&str> {
    let tag = *item.bytes.get(offset)?;
    let (pointer, len) = match tag {
        0..=0x17 => (
            unsafe { item.bytes.as_ptr().add(offset + 1) },
            usize::from(tag),
        ),
        0x18 => (item.word(offset + 8) as *const u8, item.word(offset + 16)),
        0x19 => (
            (item.word(offset + 8) as *const u8).wrapping_add(16),
            item.word(offset + 16),
        ),
        _ => return None,
    };
    if len > 128 || pointer.is_null() {
        return None;
    }
    // SAFETY: valid native items own live SharedString storage for the duration of this call.
    std::str::from_utf8(unsafe { std::slice::from_raw_parts(pointer, len) }).ok()
}
fn insertion(headers: &[(usize, usize)], position: Position, len: usize) -> Option<usize> {
    crate::settings_navigation::insertion_at(headers, position, len)
}

unsafe fn adapt(items: &mut RawVec, page: u8) -> bool {
    let Some(symbols) = SYMBOLS.get() else {
        return false;
    };
    let observed = BUILD.with(|build| build.borrow().observation());
    let rebase = unsafe {
        adapt_with(
            items,
            page,
            symbols,
            HEADERS.with(Cell::get),
            position(),
            observed.as_ref(),
            || gpui::alloc_bytes(align_of::<Capture>(), size_of::<Capture>()),
        )
    };
    BUILD.with(|build| build.borrow_mut().rebase = rebase);
    rebase.is_some()
}
unsafe fn adapt_with(
    items: &mut RawVec,
    page: u8,
    symbols: &sidebar_locators::Sidebar,
    stamps: [Option<[u8; 24]>; 6],
    position: Position,
    observed: Option<&Observation>,
    mut allocate: impl FnMut() -> Option<*mut u8>,
) -> Option<Rebase> {
    if items.ptr.is_null()
        || items.ptr as usize % 8 != 0
        || items.len > 256
        || items.len > items.cap
        || items.cap > 4096
    {
        report_failure(0, page, serde_json::json!({"reason":"Vec bounds changed"}));
        return None;
    }
    // SAFETY: validated native Vec bounds and stride, while its owning constructor is suspended.
    let rows = unsafe { std::slice::from_raw_parts(items.ptr, items.len) };
    let mut original_index = observed.map(|observation| observation.row.index);
    if let Some(observation) = observed {
        if !rows.get(observation.row.index).is_some_and(|item| {
            item.tag() == observation.row.tag && identity(item) == Some(observation.row.identity)
        }) {
            report_failure(
                7,
                page,
                serde_json::json!({"reason":"observed native row moved unexpectedly"}),
            );
            return None;
        }
    }
    let mut headers = Vec::new();
    for (index, item) in rows.iter().enumerate() {
        match item.tag() {
            0 | 1 | 5 => {
                // Identity is the native navigation route, independent of translated or
                // selected labels and their native SharedString representation.
                if unsafe { native_page(item, symbols) } == Some(24) {
                    if original_index.replace(index).is_some() {
                        report_failure(
                            1,
                            page,
                            serde_json::json!({"reason":"duplicate extension rows"}),
                        );
                        return None;
                    }
                }
            }
            2 | 3 => {
                if let Some(group) = stamps.iter().position(|stamp| {
                    stamp
                        .as_ref()
                        .is_some_and(|stamp| item.bytes[8..32] == *stamp)
                }) {
                    headers.push((index, group));
                }
            }
            4 | 6 | 7 => {}
            _ => {
                report_failure(
                    2,
                    page,
                    serde_json::json!({"reason":"unknown native item tag","tag":item.tag(),"row":index}),
                );
                return None;
            }
        }
    }
    let Some(original_index) = original_index else {
        let metadata=rows.iter().enumerate().map(|(index,item)|{
            let row=unsafe{native_row(item,symbols)};
            serde_json::json!({"row":index,"tag":item.tag(),"native_route":unsafe{native_page(item,symbols)},"nested_tag":row.map(Item::tag),"callback_matches":row.is_some_and(|row|row.word(0x58)==symbols.callback_vtable),"callback_present":row.is_some_and(|row|row.word(0x50)!=0)})
        }).collect::<Vec<_>>();
        report_failure(
            3,
            page,
            serde_json::json!({"reason":"extension row not identified","rows":metadata}),
        );
        return None;
    };
    let Some(mut at) = insertion(&headers, position, items.len) else {
        report_failure(
            4,
            page,
            serde_json::json!({"reason":"position anchor missing","position":format!("{position:?}"),"matched_header_groups":headers,"recorded_header_groups":stamps.iter().enumerate().filter_map(|(group,stamp)|stamp.as_ref().map(|_|group)).collect::<Vec<_>>()}),
        );
        return None;
    };
    let row = unsafe { native_row(&rows[original_index], symbols) };
    let callback_data = row.map_or(0, |row| row.word(0x50));
    let icon = observed
        .map(|observation| observation.row.icon)
        .or_else(|| row.map(|row| row.bytes[0xa0..0xa2].try_into().unwrap_or([0; 2])))
        .unwrap_or([0; 2]);
    // Allocate all six capture blocks before moving any host ownership.
    let mut storage = [ptr::null_mut(); 6];
    for pointer in &mut storage {
        // Host allocator aborts on allocation failure; None means widgets were not initialized.
        let Some(block) = allocate() else {
            return None;
        };
        *pointer = block.cast::<Capture>();
    }
    // SAFETY: verified native item ownership destructor and three-argument callback.
    let drop_item = unsafe { std::mem::transmute::<usize, ItemDrop>(symbols.item_drop) };
    let callback = unsafe { std::mem::transmute::<usize, Click>(symbols.callback) };
    // Reserve enough slots through the host Vec implementation before changing row ownership.
    let push = unsafe { std::mem::transmute::<usize, Push>(symbols.push) };
    let old_len = items.len;
    for _ in 0..8 {
        let mut divider = Item::divider();
        unsafe {
            push(items, &raw mut divider);
        }
    }
    items.len = old_len;
    // Move, never clone, the native item and its boxed closure into one shared owner.
    let removed = unsafe { items.ptr.add(original_index).read() };
    let original = if let Some(observation) = observed {
        let original = Arc::clone(&observation.navigation);
        let mut removed = removed;
        unsafe {
            drop_item(&raw mut removed);
        }
        original
    } else {
        Arc::new(OriginalItem {
            item: removed,
            drop_item,
            callback,
            callback_data,
        })
    };
    unsafe {
        ptr::copy(
            items.ptr.add(original_index + 1),
            items.ptr.add(original_index),
            old_len - original_index - 1,
        );
    }
    items.len -= 1;
    if original_index < at {
        at -= 1;
    }
    // Shift all remaining native rows as owned bytes; overwritten source bytes are no longer live.
    unsafe {
        ptr::copy(items.ptr.add(at), items.ptr.add(at + 8), items.len - at);
        items.ptr.add(at).write(Item::header());
    }
    for (index, tab) in Tab::ALL.into_iter().enumerate() {
        let mut row = Item {
            bytes: [0; ITEM_SIZE],
        };
        row.string(8, tab.id());
        row.string(0x20, tab.label());
        row.bytes[0x38] = 0xff;
        row.bytes[0xa0..0xa2]
            .copy_from_slice(&ICONS.get().map_or(icon, |icons| icons[index].to_le_bytes()));
        row.bytes[0xa2] = u8::from(page == 24 && selected_tab() == tab);
        unsafe {
            storage[index].write(Capture {
                original: Arc::clone(&original),
                tab,
            });
        }
        row.set_word(0x50, storage[index] as usize);
        row.set_word(0x58, &raw const CLICK_VTABLE as usize);
        unsafe {
            items.ptr.add(at + 1 + index).write(row);
        }
    }
    unsafe {
        items.ptr.add(at + 7).write(Item::divider());
    }
    items.len += 8;
    Some(Rebase {
        removed: original_index,
        inserted_at: at,
        old_len,
    })
}

fn report_failure(reason: usize, page: u8, details: serde_json::Value) {
    if REPORTED_FAILURES.fetch_or(1 << reason, Ordering::Relaxed) & (1 << reason) != 0 {
        return;
    }
    let Ok(dir) = embercord_core::data_directory() else {
        return;
    };
    let _ = std::fs::create_dir_all(&dir);
    let report =
        serde_json::json!({"surface":"settings-sidebar","native_page":page,"details":details});
    if let Ok(bytes) = serde_json::to_vec_pretty(&report) {
        let _ = std::fs::write(dir.join(format!("sidebar-diagnostic-{reason}.json")), bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn experimental_defers_only_the_three_wip_pages() {
        let deferred = Tab::ALL
            .into_iter()
            .filter(|tab| {
                let deferred = tab.work_in_progress().is_some();
                assert_eq!(tab.label().ends_with("(WIP)"), deferred);
                deferred
            })
            .map(Tab::id)
            .collect::<Vec<_>>();
        assert_eq!(
            deferred,
            ["embercord-themes", "embercord-cloud", "embercord-backup"]
        );
        assert!(Tab::Themes.label().contains("Custom CSS"));
    }

    static ROUTING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[test]
    fn observed_opaque_rows_retain_navigation_and_drop_once() {
        let _routing = ROUTING.lock().unwrap();
        use std::alloc::{Layout, alloc, dealloc};
        static BOX_DROPS: AtomicUsize = AtomicUsize::new(0);
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn native_drop(item: *mut Item) {
            let item = unsafe { &mut *item };
            match item.tag() {
                4 | 5 => {
                    let child = item.word(if item.tag() == 4 { 0x10 } else { 0x50 }) as *mut Item;
                    unsafe {
                        native_drop(child);
                        drop(Box::from_raw(child));
                    }
                }
                0 | 1 if item.word(0x58) == &raw const CLICK_VTABLE as usize => {
                    let capture = item.word(0x50) as *mut c_void;
                    unsafe {
                        drop_capture(capture);
                        dealloc(capture.cast(), Layout::new::<Capture>());
                    }
                }
                0 | 1 => {
                    assert_eq!(item.word(0x58), 0x5678);
                    BOX_DROPS.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        }
        unsafe extern "C" fn native_click(
            data: *mut c_void,
            window: *mut c_void,
            app: *mut c_void,
        ) {
            assert_eq!(unsafe { *data.cast::<u8>().add(0x50) }, 24);
            assert_eq!(window as usize, 0x22);
            assert_eq!(app as usize, 0x33);
            CALLS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe extern "C" fn push(vec: *mut RawVec, item: *mut Item) {
            let vec = unsafe { &mut *vec };
            assert!(vec.len < vec.cap);
            unsafe {
                vec.ptr.add(vec.len).write(item.read());
            }
            vec.len += 1;
        }
        #[repr(align(8))]
        struct NativeCapture([u8; 0x58]);
        for (round, tag) in [0u32, 1, 4, 5].into_iter().enumerate() {
            let mut environment = NativeCapture([0; 0x58]);
            environment.0[0x50] = 24;
            let symbols = sidebar_locators::Sidebar {
                render: 0,
                group_table: 0,
                header_call: 0,
                construct_call: 0,
                construct: 0,
                push: push as *const () as usize,
                item_drop: native_drop as *const () as usize,
                callback_vtable: 0x5678,
                callback: native_click as *const () as usize,
                callback_page_offset: 0x50,
                compound_child_offset: 0x50,
                row_call: 0,
                row_push_calls: [0; 3],
            };
            let mut native = Item {
                bytes: [0; ITEM_SIZE],
            };
            native.string(8, "phoenix");
            native.string(0x20, "Any translated label");
            native.bytes[0x38] = 0xff;
            native.bytes[0xa0] = 42;
            native.set_word(0x50, environment.0.as_mut_ptr() as usize);
            native.set_word(0x58, 0x5678);
            let layout = Layout::new::<Capture>();
            let navigation =
                unsafe { retain_navigation(&mut native, &symbols, || Some(alloc(layout))) }
                    .unwrap();
            assert_eq!(unsafe { native_page(&native, &symbols) }, None);
            let native = if tag >= 4 {
                let mut opaque = Item::divider();
                opaque.bytes[..4].copy_from_slice(&tag.to_le_bytes());
                opaque.set_word(
                    if tag == 4 { 0x10 } else { 0x50 },
                    Box::into_raw(Box::new(native)) as usize,
                );
                opaque
            } else {
                native.bytes[..4].copy_from_slice(&tag.to_le_bytes());
                native
            };
            let mut source = Vec::with_capacity(32);
            source.push(native);
            let mut build = Build {
                pending: Some(24),
                navigation: Some(navigation),
                navigation_icon: [42, 0],
                ..Build::default()
            };
            build.observe_push(0, &source[0]);
            // A later unrelated push cannot replace the observed route24 item.
            build.observe_push(1, &Item::divider());
            let observation = build.observation().unwrap();
            let mut vec = RawVec {
                cap: source.capacity(),
                ptr: source.as_mut_ptr(),
                len: source.len(),
            };
            assert!(unsafe {
                adapt_with(
                    &mut vec,
                    24,
                    &symbols,
                    [None; 6],
                    Position::Top,
                    Some(&observation),
                    || Some(alloc(layout)),
                )
                .is_some()
            });
            unsafe {
                source.set_len(vec.len);
            }
            assert_eq!(source.len(), 8);
            assert_eq!(BOX_DROPS.load(Ordering::SeqCst), round);
            drop(observation);
            drop(build);
            for (index, tab) in Tab::ALL.into_iter().enumerate() {
                let item = &mut source[index + 1];
                assert_eq!(item.bytes[0xa0], 42);
                unsafe {
                    click(
                        item.word(0x50) as *mut c_void,
                        0x22 as *mut c_void,
                        0x33 as *mut c_void,
                    );
                    native_drop(item);
                }
                assert_eq!(selected_tab(), tab);
            }
            assert_eq!(BOX_DROPS.load(Ordering::SeqCst), round + 1);
            assert_eq!(CALLS.load(Ordering::SeqCst), (round + 1) * 6);
        }
        select_tab(Tab::Main);
    }
    #[test]
    fn native_vec_insertion_keeps_ownership_and_routes_six_tabs() {
        let _routing = ROUTING.lock().unwrap();
        use std::alloc::{Layout, alloc, dealloc};
        static ORIGINAL_DROPS: AtomicUsize = AtomicUsize::new(0);
        static INVOCATIONS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn original_drop(item: *mut Item) {
            let nested = unsafe { (&*item).tag() == 5 };
            let row = if nested {
                unsafe { (&*item).word(0x50) as *mut Item }
            } else {
                item
            };
            assert_eq!(
                unsafe { *(((&*row).word(0x50) as *const u8).add(0x50)) },
                24
            );
            if nested {
                unsafe {
                    drop(Box::from_raw(row));
                }
            }
            ORIGINAL_DROPS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe extern "C" fn original_click(
            data: *mut c_void,
            window: *mut c_void,
            app: *mut c_void,
        ) {
            assert_eq!(unsafe { *data.cast::<u8>().add(0x50) }, 24);
            assert_eq!(window as usize, 0x22);
            assert_eq!(app as usize, 0x33);
            INVOCATIONS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe extern "C" fn push(vec: *mut RawVec, item: *mut Item) {
            let vec = unsafe { &mut *vec };
            assert!(vec.len < vec.cap);
            unsafe {
                vec.ptr.add(vec.len).write(item.read());
            }
            vec.len += 1;
        }
        for (round, (position, page, expected_at)) in [
            (Position::Top, 0, 0),
            (Position::AboveNitro, 0, 3),
            (Position::BelowNitro, 0, 5),
            (Position::AboveActivity, 0, 7),
            (Position::BelowActivity, 0, 10),
            (Position::Bottom, 0, 10),
            (Position::Top, 24, 0),
            (Position::AboveNitro, 24, 3),
            (Position::BelowNitro, 24, 5),
            (Position::AboveActivity, 24, 7),
            (Position::BelowActivity, 24, 10),
            (Position::Bottom, 24, 10),
        ]
        .into_iter()
        .enumerate()
        {
            let mut source = Vec::with_capacity(64);
            let mut account = Item {
                bytes: [0; ITEM_SIZE],
            };
            #[repr(align(8))]
            struct NativeCapture([u8; 0x58]);
            let mut account_capture = NativeCapture([0; 0x58]);
            account.string(8, "account");
            account.string(0x20, "Account");
            account.set_word(0x50, account_capture.0.as_mut_ptr() as usize);
            account.set_word(0x58, 0x5678);
            let mut billing = Item::header();
            billing.string(8, "Abrechnung");
            let mut general = Item::header();
            general.bytes[..4].copy_from_slice(&3u32.to_le_bytes());
            general.string(8, "Allgemein");
            let mut experience = Item::header();
            experience.string(8, "Erlebnis");
            let mut games = Item::header();
            games.string(8, "Spiele und Apps");
            let mut utility = Item::header();
            utility.bytes[..4].copy_from_slice(&3u32.to_le_bytes());
            utility.string(8, "Sonstiges");
            let mut footer = Item {
                bytes: [0; ITEM_SIZE],
            };
            footer.string(8, "logout");
            footer.string(0x20, "Log Out");
            let mut original = Item {
                bytes: [0; ITEM_SIZE],
            };
            original.string(8, "phoenix");
            original.string(
                0x20,
                if page == 24 {
                    "Changed selected label"
                } else {
                    "Localized extension"
                },
            );
            let mut native_capture = NativeCapture([0; 0x58]);
            native_capture.0[0x50] = 24;
            original.set_word(0x50, native_capture.0.as_mut_ptr() as usize);
            original.set_word(0x58, 0x5678);
            original.bytes[0xa0] = 42;
            original.bytes[0xa2] = u8::from(page == 24);
            original.bytes[..4].copy_from_slice(&u32::from(page == 24).to_le_bytes());
            let original = if page == 24 {
                let mut wrapper = Item::divider();
                wrapper.bytes[..4].copy_from_slice(&5u32.to_le_bytes());
                wrapper.set_word(0x50, Box::into_raw(Box::new(original)) as usize);
                wrapper
            } else {
                original
            };
            source.extend([
                general,
                account,
                Item::divider(),
                billing,
                Item::divider(),
                experience,
                Item::divider(),
                games,
                Item::divider(),
                original,
                Item::divider(),
                utility,
                footer,
            ]);
            let mut stamps = [None; 6];
            for (group, index) in [(0, 0), (1, 3), (2, 5), (3, 7), (5, 11)] {
                stamps[group] = Some(source[index].bytes[8..32].try_into().unwrap());
            }
            let mut vec = RawVec {
                cap: source.capacity(),
                ptr: source.as_mut_ptr(),
                len: source.len(),
            };
            let symbols = sidebar_locators::Sidebar {
                render: 0,
                group_table: 0,
                header_call: 0,
                construct_call: 0,
                construct: 0,
                push: push as *const () as usize,
                item_drop: original_drop as *const () as usize,
                callback_vtable: 0x5678,
                callback: original_click as *const () as usize,
                callback_page_offset: 0x50,
                compound_child_offset: 0x50,
                row_call: 0,
                row_push_calls: [0; 3],
            };
            let layout = Layout::new::<Capture>();
            assert!(unsafe {
                adapt_with(&mut vec, page, &symbols, stamps, position, None, || {
                    Some(alloc(layout))
                })
                .is_some()
            });
            unsafe {
                source.set_len(vec.len);
            }
            assert_eq!(source.len(), 20);
            assert_eq!(
                unsafe { text(&source[if position == Position::Top { 9 } else { 1 }], 0x20) },
                Some("Account")
            );
            assert_eq!(
                unsafe { text(&source[expected_at], 8) },
                Some("Embercord Settings")
            );
            assert_eq!(
                unsafe { text(source.last().unwrap(), 0x20) },
                Some("Log Out")
            );
            assert_eq!(ORIGINAL_DROPS.load(Ordering::SeqCst), round);
            for (index, tab) in Tab::ALL.into_iter().enumerate() {
                let row = &source[index + expected_at + 1];
                assert_eq!(unsafe { text(row, 0x20) }, Some(tab.label()));
                assert_eq!(row.bytes[0xa0], 42);
                assert_eq!(row.bytes[0xa2], u8::from(page == 24 && tab == Tab::Main));
                let capture = row.word(0x50) as *mut c_void;
                unsafe {
                    click(capture, 0x22 as *mut c_void, 0x33 as *mut c_void);
                }
                assert_eq!(selected_tab(), tab);
                unsafe {
                    drop_capture(capture);
                    dealloc(capture.cast(), layout);
                }
                assert_eq!(
                    ORIGINAL_DROPS.load(Ordering::SeqCst),
                    round + usize::from(index == 5)
                );
            }
            assert_eq!(INVOCATIONS.load(Ordering::SeqCst), (round + 1) * 6);
            assert_eq!(ORIGINAL_DROPS.load(Ordering::SeqCst), round + 1);
            select_tab(Tab::Main);
        }
    }
    #[test]
    fn selected_indices_follow_insertions_and_native_pages() {
        for inserted_at in [0, 3, 5, 7, 10] {
            let map = Rebase {
                removed: 9,
                inserted_at,
                old_len: 13,
            };
            for tab in Tab::ALL {
                assert_eq!(map.index(9, 24, tab), Some(inserted_at + 1 + tab as usize));
            }
            for old in (0..13).filter(|index| *index != 9) {
                let shifted = old - usize::from(old > 9);
                let expected = shifted + if shifted >= inserted_at { 8 } else { 0 };
                assert_eq!(map.index(old, 2, Tab::Main), Some(expected));
            }
            assert_eq!(map.index(13, 2, Tab::Main), None);
            assert_eq!(map.index(9, 2, Tab::Main), None);
            assert_eq!(map.index(8, 24, Tab::Main), None);
        }
    }
    #[test]
    fn scroll_frame_forwards_all_ten_arguments() {
        let _routing = ROUTING.lock().unwrap();
        unsafe extern "C" fn native_frame(
            out: *mut c_void,
            data: *mut c_void,
            vtable: *mut c_void,
            view: usize,
            extra: usize,
            content: *mut c_void,
            height: f32,
            selection: *mut u8,
            window: *mut c_void,
            app: *mut c_void,
        ) -> *mut c_void {
            assert_eq!(
                (
                    out as usize,
                    data as usize,
                    vtable as usize,
                    view,
                    extra,
                    content as usize,
                    window as usize,
                    app as usize
                ),
                (0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x88, 0x99)
            );
            assert_eq!(height, 12.5);
            let metadata = unsafe { std::slice::from_raw_parts(selection.cast::<usize>(), 3) };
            assert_eq!(metadata, [1, 6, 24]);
            out
        }
        ORIGINAL_FRAME.set(native_frame).unwrap();
        SCROLL
            .set(sidebar_locators::Scroll {
                call: 0,
                index_offset: 8,
                page_offset: 16,
                rectangle_lookup: 0,
            })
            .unwrap();
        select_tab(Tab::Themes);
        ACTIVE_PAGE.with(|page| page.set(Some(24)));
        BUILD.with(|build| {
            build.borrow_mut().rebase = Some(Rebase {
                removed: 9,
                inserted_at: 3,
                old_len: 13,
            })
        });
        let mut metadata = [1usize, 9, 24];
        let result = unsafe {
            frame(
                0x11 as *mut c_void,
                0x22 as *mut c_void,
                0x33 as *mut c_void,
                0x44,
                0x55,
                0x66 as *mut c_void,
                12.5,
                metadata.as_mut_ptr().cast(),
                0x88 as *mut c_void,
                0x99 as *mut c_void,
            )
        };
        assert_eq!(result as usize, 0x11);
        BUILD.with(|build| {
            build.replace(Build::default());
        });
        ACTIVE_PAGE.with(|page| page.set(None));
        select_tab(Tab::Main);
    }
    #[test]
    fn positions_preserve_group_order() {
        let headers = [(4, 1), (11, 2), (20, 3), (28, 4), (31, 5)];
        for (position, expected) in [
            (Position::Top, 0),
            (Position::AboveNitro, 4),
            (Position::BelowNitro, 11),
            (Position::AboveActivity, 20),
            (Position::BelowActivity, 28),
            (Position::Bottom, 31),
        ] {
            assert_eq!(insertion(&headers, position, 35), Some(expected));
        }
        assert_eq!(insertion(&[(0, 9)], Position::AboveNitro, 1), None);
        assert_eq!(insertion(&[(0, 9)], Position::Bottom, 1), None);
        assert_eq!(
            insertion(&[(0, 1), (3, 3), (8, 5)], Position::BelowActivity, 12),
            Some(8)
        );
    }
    #[test]
    fn rows_match_native_layout() {
        assert_eq!(size_of::<Item>(), 0xa8);
        assert_eq!(align_of::<Item>(), 8);
        assert_eq!(size_of::<RawVec>(), 24);
        let header = Item::header();
        assert_eq!(header.tag(), 2);
        assert_eq!(unsafe { text(&header, 8) }, Some("Embercord Settings"));
        assert_eq!(Item::divider().tag(), 7);
    }
    #[test]
    fn shared_original_drops_once() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn drop_test(_: *mut Item) {
            DROPS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe extern "C" fn callback_test(_: *mut c_void, _: *mut c_void, _: *mut c_void) {}
        let original = Arc::new(OriginalItem {
            item: Item::divider(),
            drop_item: drop_test,
            callback: callback_test,
            callback_data: 0,
        });
        let captures: Vec<_> = Tab::ALL
            .into_iter()
            .map(|tab| Capture {
                original: Arc::clone(&original),
                tab,
            })
            .collect();
        drop(original);
        assert_eq!(DROPS.load(Ordering::SeqCst), 0);
        drop(captures);
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
    }
}
