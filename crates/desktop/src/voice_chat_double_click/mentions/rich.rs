//! The ordinary message row resolves a rich-text hit to a typed action.

use serde::{Deserialize, Serialize};
use super::{INLINE_ACTION, INLINE_CHANNEL, data_address};
use crate::{
    input,
    native_layout_read::{pinned, pinned_call, word},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, pattern::Pattern};
use std::{ffi::c_void, sync::OnceLock};

const ROW_BODY: &[u8] = br"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-message-row/src\chat\row_body.rs";
const ROW_HANDLER: usize = 0x3f59;
const INLINE_HANDLER: usize = 0x123;
/// (row handler, inline handler) bodies. Phoenix 2.0.102170 keeps both
/// lengths and every offset; only relocated data operands differ.
const PROFILES: [(&str, &str); 2] = [
    // 2.0.101989
    (
        "c92bc00589130ee722917c3c2212eeb5ae67f4ec164adead36b68aaea4f7ce99",
        "1ede58950cd14ca7cc64b370b9f772b55e63cef7d072353fbd35bed7ba301273",
    ),
    // 2.0.102170
    (
        "aabd42b9683948fb1c8b3b2109fb71ad046e99ef5f857bbb8e68f583e36f25a0",
        "eaadddc093414b3e0bd2b09ae6eded72c3963b8dcf097711903912bbb6818eaa",
    ),
];
const ENTRY: Pattern = Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC E8 08 00 00");
const ENTRY_BYTES: usize = 19;
const CHAT_MSG: u64 = 0xab;
const NAVIGATION: u64 = 0x8000_0000_0000_0024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::voice_chat_double_click) struct RichPrepared {
    row_handler: usize,
}

pub(in crate::voice_chat_double_click) fn prepare_rich(
    scan: &ReferenceScan<'_, '_>,
) -> Result<RichPrepared, String> {
    let mut candidates = scan
        .source_code_refs(ROW_BODY, 0xd96, 0x31)
        .into_iter()
        .filter_map(|reference| {
            (reference.line.addr.checked_sub(reference.function) == Some(0x622))
                .then_some(reference.function)
        })
        .filter_map(|handler| validate(scan, handler));
    let prepared = candidates
        .next()
        .ok_or("ordinary row inline action did not validate")?;
    if candidates.next().is_some() {
        return Err("multiple validated ordinary row inline actions".into());
    }
    scan.validate_entry_unwind_plan(prepared.row_handler, ENTRY, ENTRY_BYTES)
        .map_err(|error| error.to_string())?;
    Ok(prepared)
}

fn validate(scan: &ReferenceScan<'_, '_>, row_handler: usize) -> Option<RichPrepared> {
    let (_, inline_handler) = PROFILES
        .iter()
        .find(|(row, _)| pinned(scan, row_handler, ROW_HANDLER, row).is_some())?;
    // The pinned row handler normalizes ChatMsg by removing its high bit
    // and subtracting one. Tag 0x10 exclusively supplies the InlineAction.
    let table = data_address(scan, row_handler.checked_add(0x196)?)?;
    for (tag, branch) in [(0x10, 0x176d), (0x24, 0x1e7b)] {
        let displacement = scan.read_u32(table.checked_add((tag - 1) * 4)?)? as i32;
        if table.checked_add_signed(displacement as isize)? != row_handler.checked_add(branch)? {
            return None;
        }
    }
    pinned_call(
        scan,
        row_handler,
        0x184b,
        INLINE_HANDLER,
        inline_handler,
    )?;
    Some(RichPrepared { row_handler })
}

impl RichPrepared {
    pub(in crate::voice_chat_double_click) fn verify(
        &self,
        image: &Image<'static>,
    ) -> Result<(), String> {
        if validate(&ReferenceScan::legacy(image), self.row_handler) != Some(*self) {
            return Err("ordinary row inline action changed after preparation".into());
        }
        image
            .validate_entry_unwind_plan(self.row_handler, ENTRY, ENTRY_BYTES)
            .map_err(|error| error.to_string())
    }

    /// Startup excludes native execution until the trampoline is published.
    pub(in crate::voice_chat_double_click) fn attach(
        &self,
        image: &Image<'static>,
    ) -> Result<(), String> {
        self.verify(image)?;
        if ORIGINAL.get().is_some() {
            return Err("ordinary row inline action already attached".into());
        }
        // SAFETY: the four-argument borrowed Fn path does not use incoming R11.
        // Startup excludes host execution until the checked trampoline is published.
        let trampoline = unsafe {
            image.hook_entry_unwind_checked(
                self.row_handler,
                ENTRY,
                ENTRY_BYTES,
                row_click as *const () as usize,
            )
        }
        .map_err(|error| error.to_string())?;
        // SAFETY: the validated native callback and its continuation lend the same four arguments.
        let original = unsafe { std::mem::transmute::<usize, RowClick>(trampoline) };
        ORIGINAL
            .set(original)
            .map_err(|_| "ordinary row inline action publication raced".into())
    }
}

type RowClick = unsafe extern "system" fn(
    handler: *const c_void,
    message: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
);
static ORIGINAL: OnceLock<RowClick> = OnceLock::new();

unsafe extern "system" fn row_click(
    handler: *const c_void,
    message: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    let allow = std::panic::catch_unwind(|| allows(message, window, app)).unwrap_or(false);
    if allow {
        // SAFETY: the original receives each unchanged argument. Its borrowed
        // scope and the FnOnce wrapper's ownership both remain with the stock caller.
        unsafe {
            ORIGINAL.get().expect("row click installed after original")(
                handler, message, window, app,
            )
        };
    } else {
        // SAFETY: native row dispatch supplied the live App for this click.
        unsafe { input::stop_propagation(app) };
    }
}

fn allows(message: *const c_void, window: *mut c_void, app: *mut c_void) -> bool {
    use super::super::native;
    let read = |offset| word(message as usize, offset);
    let Some(outer) = read(0) else {
        return allow_unverified();
    };
    if outer != CHAT_MSG {
        return true;
    }
    #[cfg(feature = "native-development-hooks")]
    if native::recording() {
        super::super::recorder::observed_body();
    }
    let Some(tag) = read(8) else {
        return allow_unverified();
    };
    if tag == NAVIGATION {
        // The mapper recorded the original renderer identity against this
        // exact message allocation during the enclosing native click.
        if read(0x10) == Some(0)
            && read(0x20) == Some(0)
            && let Some(channel) = read(0x30).filter(|channel| *channel != 0)
        {
            if native::take_mapped_mention(message as usize, channel) {
                // SAFETY: the borrowed row callback lends Window and App until return.
                return unsafe { native::body_mention(channel, window, app) };
            }
            #[cfg(feature = "native-development-hooks")]
            if native::recording() {
                // These initialized fields are also used by a standalone channel link.
                // Record the shape, then suppress before stock can navigate.
                // SAFETY: the borrowed row callback lends Window and App until return.
                unsafe { native::observe_fallback(channel, window, app) };
                return false;
            }
        }
        #[cfg(feature = "native-development-hooks")]
        if native::recording() {
            native::reject_ambiguous();
            return false;
        }
        return true;
    }
    if tag != INLINE_ACTION {
        return true;
    }
    let Some(inline) = read(0x10) else {
        return allow_unverified();
    };
    if inline != INLINE_CHANNEL {
        return true;
    }
    let Some(channel) = read(0x18).filter(|channel| *channel != 0) else {
        allow_unverified();
        return false;
    };
    if super::span::take_inline_relay(channel, window, app) {
        return true;
    }
    // SAFETY: this exact pre-dispatch callback synchronously lends Window and App.
    unsafe { native::body_mention(channel, window, app) }
}

fn allow_unverified() -> bool {
    #[cfg(feature = "native-development-hooks")]
    if super::super::native::recording() {
        super::super::native::reject_ambiguous();
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.101989 file"]
    fn signed_ordinary_row_inline_click_reaches_its_stock_continuation() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::legacy(binary.image());
        let prepared = prepare_rich(&scan).unwrap();
        assert!(validate(&scan, prepared.row_handler + 1).is_none());
    }
}
