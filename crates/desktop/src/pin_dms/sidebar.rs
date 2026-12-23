//! The private list has separate update, measurement and deferred draw phases.
//! Keep its own shortcut prefix, native ID keys, scroller and terminal spacer.
//! The selector and the Workspace never receive reordered or fabricated IDs.
use serde::{Deserialize, Serialize};
use super::{
    header_actions,
    index::{self, SlotKind, StockRow},
    menu, navigation, order, rows, trial,
};
use crate::{config, native_layout_read::word, reference_scan::ReferenceScan};
use embercord_core::Profile;
use phoenix_hook::image::Image;
use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    num::NonZeroU64,
    panic::catch_unwind,
    rc::Rc,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

mod locate;
mod projection;
use projection::{Projection, Stamp};

type Compare = unsafe extern "C" fn(usize, usize, usize, usize) -> usize;
type Update = unsafe extern "C" fn(usize, usize, u8, usize, usize);
type Append = unsafe extern "C" fn(*mut NativeVec, *const u64, *const u64);
type Measure = unsafe extern "C" fn(*mut NativeVec, usize) -> *mut NativeVec;
type Height = unsafe extern "C" fn(usize, usize, usize) -> f32;

#[repr(C)]
struct NativeVec {
    capacity: usize,
    data: *mut u8,
    len: usize,
}

struct Binding {
    refresh: crate::app_refresh::Refresh,
    compare: Compare,
    update: Update,
    append: Append,
    measure: Measure,
    height: Height,
    selection: order::Prepared,
}

static BINDING: OnceLock<Binding> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);

pub(crate) fn attached() -> bool {
    READY.load(Ordering::Acquire)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    refresh: crate::app_refresh::Refresh,
    sites: locate::Sites,
    selection: order::Prepared,
    rows: rows::Prepared,
    scroll: navigation::Scroll,
    keyboard: navigation::Keyboard,
}

pub(crate) fn prepare(s: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    let sites = locate::find(s).ok_or("PinDMs list update and measurement unavailable")?;
    let selection = order::Prepared::prepare(s).ok_or("PinDMs private selection unavailable")?;
    if sites.update.target != selection.update_owner() {
        return Err("PinDMs selection and layout have different owners".into());
    }
    Ok(Prepared {
        refresh: crate::app_refresh::Refresh::prepare(s).ok_or("PinDMs refresh unavailable")?,
        sites,
        selection,
        rows: rows::prepare(s).ok_or("PinDMs lazy row builder unavailable")?,
        keyboard: navigation::Keyboard::prepare(s)
            .ok_or("PinDMs private keyboard order unavailable")?,
        scroll: navigation::Scroll::prepare(s).ok_or("PinDMs scroll owner unavailable")?,
    })
}

impl Prepared {
    pub(crate) fn attach(self, image: &Image<'static>) -> Result<(), String> {
        let sites = self.sites;
        // SAFETY: all sites were resolved together against the current immutable
        // image. Each original is published before its corresponding redirect.
        let binding = unsafe {
            Binding {
                refresh: self.refresh,
                compare: std::mem::transmute::<usize, Compare>(sites.compare.target),
                update: std::mem::transmute::<usize, Update>(sites.update.target),
                append: std::mem::transmute::<usize, Append>(sites.append.target),
                measure: std::mem::transmute::<usize, Measure>(sites.measure.target),
                height: std::mem::transmute::<usize, Height>(sites.height),
                selection: self.selection,
            }
        };
        BINDING
            .set(binding)
            .map_err(|_| "Private list already registered")?;
        self.rows.attach(image, draw)?;
        unsafe {
            self.scroll.attach(image, scroll)?;
            self.keyboard.attach(image, keyboard)?;
        }
        sites.measure.attach(image, measure as *const () as usize)?;
        sites.append.attach(image, append as *const () as usize)?;
        sites.update.attach(image, update as *const () as usize)?;
        sites.compare.attach(image, compare as *const () as usize)?;
        READY.store(true, Ordering::Release);
        Ok(())
    }
}

fn binding() -> &'static Binding {
    BINDING.get().expect("private list binding published")
}

/// # Safety
/// Called once per successful settings edit after all Store leases are dropped.
pub(super) unsafe fn after_edit(app: *mut c_void) {
    if attached() && !app.is_null() {
        // A Workspace redraw alone can reuse the list until its next scroll.
        unsafe { binding().refresh.enqueue(app) };
    }
}

#[derive(Clone, Copy)]
struct Pass {
    workspace: usize,
    view: usize,
    window: usize,
    context: usize,
}

thread_local! {
    static PASS: Cell<Option<Pass>> = const { Cell::new(None) };
    static LAST: RefCell<Option<Stamp>> = const { RefCell::new(None) };
    static MOUNT: RefCell<Option<Rc<Projection>>> = const { RefCell::new(None) };
    static SERIAL: Cell<u64> = const { Cell::new(0) };
}

fn current() -> Option<Rc<Projection>> {
    MOUNT.with_borrow(Clone::clone)
}

fn dirty(view: usize, window: usize) -> bool {
    let next = Stamp::read(view, window);
    LAST.with_borrow(|old| !Stamp::same(old.as_ref(), next.as_ref()))
}

unsafe extern "C" fn compare(out: usize, view: usize, window: usize, app: usize) -> usize {
    let result = unsafe { (binding().compare)(out, view, window, app) };
    if result == out && out != 0 && catch_unwind(|| dirty(view, window)).unwrap_or(false) {
        // Only the ephemeral comparison tuple at the first call is changed.
        // Its first field is a copy of the f64 scroll offset. Unordered makes
        // the pinned comparison take its normal dirty branch. The second call
        // produces the actual tuple it retains. Never change live scroll state.
        unsafe { (out as *mut f64).write_unaligned(f64::NAN) };
    }
    result
}

unsafe extern "C" fn update(
    workspace: usize,
    view: usize,
    full: u8,
    window: usize,
    context: usize,
) {
    let changed = catch_unwind(|| dirty(view, window)).unwrap_or(false);
    let pass = Pass {
        workspace,
        view,
        window,
        context,
    };
    let prior = PASS.replace(Some(pass));
    // A changed category list needs the same measured diff as a change in
    // stock membership. Ordinary scrolling retains Phoenix's incremental path.
    unsafe { (binding().update)(workspace, view, full | u8::from(changed), window, context) };
    PASS.set(prior);
}

unsafe extern "C" fn append(keys: *mut NativeVec, first: *const u64, end: *const u64) {
    let original = binding().append;
    let candidate = catch_unwind(|| {
        let pass = PASS.get()?;
        let stamp = Stamp::read(pass.view, pass.window);
        let same = LAST.with_borrow(|old| Stamp::same(old.as_ref(), stamp.as_ref()));
        LAST.replace(stamp.clone());
        let stamp = stamp?;
        let count = end.addr().checked_sub(first.addr())?;
        if first.is_null() || !first.is_aligned() || count % 8 != 0 || count / 8 > 100_000 {
            return None;
        }
        // SAFETY: the unique append site holds a borrowed DM order slice and
        // an exclusive native Vec of the shortcut keys. Copy before any read.
        let ids = unsafe { std::slice::from_raw_parts(first, count / 8) };
        let prefix = unsafe { keys.as_ref()? }.len;
        if same
            && let Some(live) = current()
            && live.matches(&pass, &stamp, prefix, ids)
        {
            return Some(live);
        }
        let stock = ids
            .iter()
            .copied()
            .map(NonZeroU64::new)
            .collect::<Option<Vec<_>>>()?;
        unsafe { Projection::new(pass, stamp, prefix, stock) }.map(Rc::new)
    })
    .ok()
    .flatten();
    MOUNT.replace(candidate.clone());
    if let Some(layout) = candidate {
        let slice = &layout.key_inputs;
        // This helper only hashes these scalars into the native key vector.
        // Per-category keys are local to the list. Only actual channel IDs
        // ever flow to the selector, activation, recent cache and row builder.
        unsafe { original(keys, slice.as_ptr(), slice.as_ptr_range().end) };
    } else {
        unsafe { original(keys, first, end) };
    }
}

unsafe extern "C" fn measure(out: *mut NativeVec, iter: usize) -> *mut NativeVec {
    let result = unsafe { (binding().measure)(out, iter) };
    if result == out && !out.is_null() && PASS.get().is_some() {
        let _ = catch_unwind(|| {
            let frame = current()?;
            // SAFETY: the pinned collector and diff agree on the 24-byte
            // element and its u32 logical height at +16 in quarter pixels.
            // Keys, flags and any uninitialized padding are left alone.
            let table = unsafe { &*out };
            let first = frame.top_count - 1;
            if table.data.is_null()
                || table.len > table.capacity
                || table.len != first + frame.index.slots.len() + 1 + usize::from(frame.empty)
            {
                return None;
            }
            for (i, slot) in frame.index.slots.iter().enumerate() {
                let height = (slot.height * 4.0).round() as u32;
                unsafe {
                    table
                        .data
                        .add((first + i) * 24 + 16)
                        .cast::<u32>()
                        .write_unaligned(height)
                };
            }
            Some(())
        });
    }
    result
}

fn keyboard(
    request: navigation::NavigationRequest,
    stock: &[NonZeroU64],
) -> Option<Vec<NonZeroU64>> {
    let live = current()?;
    if request.app == 0
        || request.workspace != live.workspace
        || live.stock != stock
        || menu::workspace_route() != Some(live.stamp.route)
        || !live
            .stamp
            .profile
            .ptr_eq(&Arc::downgrade(&config::active_profile(super::ID)?))
    {
        return None;
    }
    Some(live.index.navigation.clone())
}

fn scroll(request: navigation::ScrollRequest) -> Option<navigation::ScrollRow> {
    let live = current()?;
    if live.stamp.view != request.view
        || live.top_count != request.top_count
        || live.scroller != request.scroller
    {
        return None;
    }
    live.index.slots.iter().find_map(|s| match s.kind {
        SlotKind::Channel {
            channel,
            stock_ordinal,
        } if channel == request.channel => Some(navigation::ScrollRow {
            stock_ordinal: stock_ordinal.checked_sub(live.top_count)?,
            top: s.top,
            height: s.height,
        }),
        _ => None,
    })
}

unsafe fn draw(row: rows::RowContext) -> Option<rows::Row> {
    let live = current()?;
    if live.workspace != row.workspace
        || live.stamp.view != row.view
        || live.top_count != row.stock_private_start
        || live.stamp.route != menu::workspace_route_for_window(row.window as *mut c_void)?
        || row.app == 0
        || row.ordinal < row.stock_header
    {
        return None;
    }
    unsafe { live.draw(row) }
}

fn toggle_section(key: u64, window: *mut c_void, app: *mut c_void) {
    if app.is_null() || crate::modal::has_open_panel() {
        return;
    }
    let Some(live) = current().filter(|l| {
        l.serial == key && Some(l.stamp.route) == menu::workspace_route_for_window(window)
    }) else {
        return;
    };
    let Some(profile) = live.stamp.profile.upgrade() else {
        return;
    };
    if let Some(collapsed) = live.index.slots.iter().find_map(|s| match s.kind {
        SlotKind::Ordinary {
            collapse_enabled: true,
            collapsed,
        } => Some(collapsed),
        _ => None,
    }) && crate::gpui::save_pin_section(&profile, !collapsed)
    {
        crate::modal::notify_owner(window, app, live.stamp.route.owner.workspace);
        crate::refresh::redraw();
    }
}

