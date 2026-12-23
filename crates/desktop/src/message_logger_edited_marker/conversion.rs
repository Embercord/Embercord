//! One verified finalizer for native reply contexts, captions and development revision rows.
use serde::{Deserialize, Serialize};
use super::named;
#[cfg(feature = "native-development-hooks")]
use crate::message_logger_rows::text_column;
use crate::{
    native_layout_read::{call_at, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use std::sync::OnceLock;

#[path = "conversion/current.rs"]
mod current;

pub(crate) const DIV_BYTES: usize = 0x88;
type Move = unsafe extern "C" fn(*mut u8, *mut u8) -> *mut u8;
type WriteDiv = unsafe extern "C" fn(*mut u8, *mut u8);

enum Finish {
    Returning(Move),
    Writing(WriteDiv),
}
static FINISH: OnceLock<Finish> = OnceLock::new();
static INSTALLED: OnceLock<Prepared> = OnceLock::new();

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum FinishAbi {
    ReturnPointer,
    OutSlot,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    convert: usize,
    finish: usize,
    abi: FinishAbi,
}

pub(crate) fn prepare(s: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    legacy(s).or_else(|| current::prepare(s))
}

fn legacy(s: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let hits = s.find_bytes(b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\xb8\xd8\x1a\x00\x00\xe8\x5a\x14\xd4\x07\x48\x29\xc4");
    let [convert] = hits.as_slice() else {
        return None;
    };
    pinned(
        s,
        *convert,
        0x118e1,
        "9ad632d2fff3248b0af638cf2d3e8b3a9721a984dd7e1d9cfc5533a72d7fb867",
    )?;
    let finish = pinned_call(
        s,
        *convert,
        0xe9ab,
        0x5d1d,
        "dd575792111775988262240d6461affff50dfbd1a3726c20b28061e65b29d410",
    )?;
    Some(Prepared {
        convert: *convert + 0xe9ab,
        finish,
        abi: FinishAbi::ReturnPointer,
    })
}

impl Prepared {
    pub(crate) fn matches(self, image: &Image<'_>) -> bool {
        INSTALLED.get().map_or_else(
            || call_at(image, self.convert) == Some(self.finish),
            |installed| installed == &self,
        )
    }
    pub(crate) fn attach(self, image: &Image<'static>) -> Result<(), String> {
        let error = "Shared message conversion refused";
        if INSTALLED.get() == Some(&self) {
            return Ok(());
        }
        if !self.matches(image) {
            return Err(error.into());
        }
        let Self {
            convert,
            finish,
            abi,
        } = self;
        // SAFETY: the signed materializer takes a Div out-slot and its owned argument
        // bundle. Publish the original while suspended, before the conversion runs.
        let (original, adapter) = match abi {
            FinishAbi::ReturnPointer => (
                Finish::Returning(unsafe { std::mem::transmute::<usize, Move>(finish) }),
                materialize as *const () as usize,
            ),
            FinishAbi::OutSlot => (
                Finish::Writing(unsafe { std::mem::transmute::<usize, WriteDiv>(finish) }),
                materialize_current as *const () as usize,
            ),
        };
        FINISH.set(original).map_err(|_| error)?;
        if unsafe { image.hook_call(convert, &[], adapter) }.map_err(|e| e.to_string())? != finish {
            return Err(error.into());
        }
        INSTALLED.set(self).map_err(|_| error.to_string())
    }
}

/// # Safety
/// Called only at the pinned finalizer. Its argument +30h points to the
/// currently borrowed builder payload, with an optional style Rc at +a8h.
pub(crate) unsafe fn style_name(args: *const u8) -> Option<*const u8> {
    let payload = unsafe { args.add(0x30).cast::<*const u8>().read_unaligned() };
    let style = unsafe { payload.add(0xa8).cast::<*const u8>().read_unaligned() };
    if style.is_null() {
        return None;
    }
    // The converter reads the same optional name at style allocation +198h.
    // Inspect only its discriminant unless all 23 inline bytes are initialized.
    Some(unsafe { style.add(0x198) })
}

struct Names {
    caption: Option<named::Pending>,
    #[cfg(feature = "native-development-hooks")]
    revision: Option<u64>,
}

unsafe fn names(args: *const u8, read_name: unsafe fn(*const u8) -> Option<*const u8>) -> Names {
    #[cfg(feature = "native-development-hooks")]
    let revisions = text_column::receipt() & 16 != 0;
    #[cfg(not(feature = "native-development-hooks"))]
    let revisions = false;
    let caption = named::pending();
    let name = (revisions || caption)
        .then(|| unsafe { read_name(args) })
        .flatten();
    Names {
        caption: name
            .filter(|_| caption)
            .and_then(|name| unsafe { named::matches(name) }),
        #[cfg(feature = "native-development-hooks")]
        revision: name
            .filter(|_| revisions)
            .and_then(|name| unsafe { text_column::column_name(name) }),
    }
}

unsafe fn finished(out: *mut u8, names: Names) {
    if let Some(row) = names.caption {
        // SAFETY: the native finalizer initialized exactly this complete Div.
        unsafe { named::converted(row, out, DIV_BYTES) };
    }
    #[cfg(feature = "native-development-hooks")]
    if let Some(token) = names.revision {
        // SAFETY: the verified finalizer just initialized the complete Div.
        unsafe { text_column::render_history(token, out) };
    }
}

unsafe extern "C" fn materialize(out: *mut u8, args: *mut u8) -> *mut u8 {
    let Some(Finish::Returning(finish)) = FINISH.get() else {
        unreachable!("legacy conversion installed with an invalid ABI");
    };
    let names = unsafe { names(args, style_name) };
    let result = unsafe { finish(out, args) };
    if result == out {
        unsafe { finished(out, names) };
    }
    result
}

unsafe extern "C" fn materialize_current(out: *mut u8, args: *mut u8) {
    let Some(Finish::Writing(finish)) = FINISH.get() else {
        unreachable!("current conversion installed with an invalid ABI");
    };
    let names = unsafe { names(args, current::style_name) };
    // Only the signed current argument bundle lends the original Mana context.
    let reply = unsafe { crate::valid_reply::native::pending(args) };
    unsafe { finish(out, args) };
    // The pinned current caller takes its complete Div from the original out slot.
    unsafe { crate::valid_reply::native::converted(reply, out) };
    unsafe { finished(out, names) };
}
