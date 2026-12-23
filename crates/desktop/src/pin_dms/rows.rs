//! The stock indexed private-channel callback behind the deferred DM list.
use serde::{Deserialize, Serialize};
use crate::{
    gpui::{self, RawAnyElement, RawDiv},
    native_layout_read::{read, word},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{ffi::c_void, panic::catch_unwind, sync::OnceLock};

mod locate;
mod ordinary;

/// These borrows are valid on the UI thread for the projection callback only.
#[derive(Clone, Copy)]
pub(crate) struct RowContext {
    pub(crate) workspace: usize,
    pub(crate) view: usize,
    pub(crate) window: usize,
    pub(crate) app: usize,
    pub(crate) ordinal: usize,
    pub(crate) stock_header: usize,
    pub(crate) stock_private_start: usize,
}

pub(crate) enum Row {
    /// A verified original index, including the stock header and trailing row.
    Stock(usize),
    /// One complete and unconsumed native Div for the AnyElement return slot.
    Header(RawDiv),
    /// Preserve the stock localized title and its actions.
    Ordinary {
        key: u64,
        height: f32,
        collapsed: bool,
        activate: super::header::Activate,
    },
}

/// The callback verifies the current projection and its list identity before
/// supplying a stock index, native Div, or ordinary header action.
pub(crate) type Project = unsafe fn(RowContext) -> Option<Row>;

type RenderRow = unsafe extern "C" fn(
    *mut RawAnyElement,
    *mut c_void,
    *mut c_void,
    usize,
    *const u8,
    *mut c_void,
    *mut c_void,
) -> *mut RawAnyElement;

struct Binding {
    original: RenderRow,
    project: Project,
}

static BINDING: OnceLock<Binding> = OnceLock::new();

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    site: usize,
    original: usize,
    call: [u8; 5],
}

pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    if size_of::<RawAnyElement>() != 0x20 || align_of::<RawAnyElement>() != 8 {
        return None;
    }
    locate::find(scan)
}

impl Prepared {
    pub(crate) fn attach(self, image: &Image<'static>, project: Project) -> Result<(), String> {
        if image.read(self.site, self.call.len()) != Some(self.call.as_slice())
            || x86::call_target(image, &self.call, self.site) != Some((5, self.original))
        {
            return Err("native DM list row call changed before attachment".into());
        }
        // SAFETY: prepare joined the typed workspace and list update to this
        // AnyElement return slot and all seven arguments. Publish before patching.
        let original = unsafe { std::mem::transmute::<usize, RenderRow>(self.original) };
        BINDING
            .set(Binding { original, project })
            .map_err(|_| "native DM list row call already prepared")?;
        // SAFETY: startup keeps the client suspended during hook attachment.
        let previous = unsafe { image.hook_call(self.site, &[], render_row as *const () as usize) }
            .map_err(|error| error.to_string())?;
        if previous != self.original {
            return Err("native DM list row call changed during attachment".into());
        }
        Ok(())
    }
}

/// Snapshot layout from the verified stock caller. The leading Vec's entries
/// and the one conditional shortcut precede the final stock section header.
fn stock_header(snapshot: usize) -> Option<usize> {
    let fields = read::<9>(snapshot, 0x10)?;
    let custom_shortcuts = usize::from_le_bytes(fields[..8].try_into().ok()?);
    let shortcut_visible = *fields.last()?;
    (shortcut_visible <= 1).then_some(())?;
    custom_shortcuts.checked_add(usize::from(shortcut_visible))
}

unsafe extern "C" fn render_row(
    output: *mut RawAnyElement,
    workspace: *mut c_void,
    view: *mut c_void,
    ordinal: usize,
    snapshot: *const u8,
    window: *mut c_void,
    context: *mut c_void,
) -> *mut RawAnyElement {
    let binding = BINDING
        .get()
        .expect("native DM row binding published before attachment");
    let stock = |ordinal| {
        // SAFETY: these are the original borrows. The stock renderer checks
        // the DmListOrder bounds and initializes the original return slot.
        unsafe { (binding.original)(output, workspace, view, ordinal, snapshot, window, context) }
    };
    if output.is_null()
        || !output.is_aligned()
        || workspace.is_null()
        || view.is_null()
        || window.is_null()
        || context.is_null()
        || gpui::div_into_any_addr().is_none()
    {
        return stock(ordinal);
    }
    let Some(stock_header) = stock_header(snapshot as usize).filter(|&header| ordinal >= header)
    else {
        return stock(ordinal);
    };
    // Both the container and the deferred builder use the current typed Context's
    // first word as App. The list still owns the original Window/Workspace borrow.
    let Some(app) = word(context as usize, 0).filter(|&app| app != 0) else {
        return stock(ordinal);
    };
    let Some(stock_private_start) = stock_header.checked_add(1) else {
        return stock(ordinal);
    };
    let projected = catch_unwind(|| {
        // SAFETY: only the verified deferred DM callback reaches this site. The
        // borrowed identity and native arguments remain live through projection.
        unsafe {
            (binding.project)(RowContext {
                workspace: workspace as usize,
                view: view as usize,
                window: window as usize,
                app: app as usize,
                ordinal,
                stock_header,
                stock_private_start,
            })
        }
    });
    match projected {
        Ok(Some(Row::Stock(index))) if index >= stock_header => stock(index),
        Ok(Some(Row::Header(div))) => {
            gpui::write_any(div, output);
            output
        }
        Ok(Some(Row::Ordinary {
            key,
            height,
            collapsed,
            activate,
        })) => {
            let original = stock(stock_header);
            if original == output {
                // SAFETY: stock rendered the native header into this AnyElement
                // and the verified result belongs to this UI thread.
                unsafe { ordinary::wrap(output, key, height, collapsed, activate) };
            }
            original
        }
        _ => stock(ordinal),
    }
}

