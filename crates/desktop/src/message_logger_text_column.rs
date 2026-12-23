//! A private, named Mana child just before the stock message text. Only its
//! opaque number crosses the deferred conversion from Mana to a GPUI Div.
use serde::{Deserialize, Serialize};
use super::{
    Row, gpui, history, live,
    oldest_body::{AppendDiv, call_at},
};
use crate::{
    message_events,
    message_logger_attachment_media::{pinned, pinned_call},
    message_logger_edited_marker::{body_and_name_helper, conversion, owner},
    native_paint::word,
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use std::{
    mem::MaybeUninit,
    ptr,
    sync::{
        OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};

const FLAG: &str = "EMBERCORD_OFFICIAL_MESSAGE_LOGGER_TEXT_COLUMN";
const PREFIX: &[u8; 7] = b"ec-rev-";
const NAME_LEN: usize = PREFIX.len() + 16;
use conversion::DIV_BYTES;

type New = unsafe extern "C" fn() -> *mut u8;
type Move = unsafe extern "C" fn(*mut u8, *mut u8) -> *mut u8;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    outer: owner::Prepared,
    body_returns: [usize; 2],
    layout_return: usize,
    thunk_return: usize,
    insert: usize,
    append: usize,
    new: usize,
    name: usize,
    conversion: conversion::Prepared,
    append_div: usize,
}

struct Native {
    sites: Prepared,
    new: New,
    name: Move,
    append: Move,
    append_div: AppendDiv,
}

static NATIVE: OnceLock<Native> = OnceLock::new();
static STAGES: AtomicU8 = AtomicU8::new(0);
pub(super) fn renewed() {
    mark(128);
}

pub(crate) fn receipt() -> u8 {
    STAGES.load(Ordering::Acquire)
}

fn mark(stage: u8) {
    if STAGES.fetch_or(stage, Ordering::AcqRel) & stage == 0 {
        history::receipt_changed();
    }
}

pub(super) fn active() -> bool {
    NATIVE.get().is_some()
}

pub(super) fn prepare(
    s: &ReferenceScan<'_, '_>,
    row: usize,
    append_div: usize,
) -> Result<Option<Prepared>, String> {
    if !std::env::var_os(FLAG).is_some_and(|v| v == "1") {
        return Ok(None);
    }
    if !crate::settings_official::no_send_trial_requested()
        || !history::fixture_cache_requested()
        || !crate::message_logger_fixture::enabled()
    {
        return Err("The text column trial requires guarded MessageLogger history".into());
    }
    locate(s, row, append_div)
        .map(Some)
        .ok_or_else(|| "MessageLogger text column changed".into())
}

fn jump(s: &ReferenceScan<'_, '_>, at: usize, opcode: u8) -> Option<usize> {
    let bytes = s.read(at, 5)?.strip_prefix(&[opcode])?;
    let target = (at + 5).checked_add_signed(i32::from_le_bytes(bytes.try_into().ok()?) as isize)?;
    s.is_code(target).then_some(target)
}

fn locate(s: &ReferenceScan<'_, '_>, row: usize, append_div: usize) -> Option<Prepared> {
    let outer = owner::for_row(s, row)?;
    let (body, helper) = body_and_name_helper(s)?;
    let layout = pinned_call(
        s,
        body,
        0x237d,
        0x101a,
        "920cd5c772f267bc297dd582f202d394627cf8ece711f3c60b7a0c4f3d71e570",
    )?;
    if call_at(s, body + 0x242f)? != layout {
        return None;
    }
    let thunk = pinned_call(
        s,
        layout,
        0x1b8,
        0x41,
        "f839dfa0270a3667c124794e65ff2f36fe48c23695025c5b422331111798667a",
    )?;
    let text = pinned_call(
        s,
        thunk,
        0x36,
        0x535,
        "a377f8f1910a6371cc37c76419aad80b01a021032775548088f0be85650c78b7",
    )?;
    let wrapper = pinned_call(
        s,
        text,
        0x49c,
        0x1e7,
        "587b0dbd1e982c065be1d8196012765cd160793fd9a87f75979c929904097278",
    )?;
    let append = pinned_call(
        s,
        text,
        0x4b6,
        0x25,
        "c26494509a54a7d77d83fb396541ed804f12cb82867ecdd82f10261221ff804c",
    )?;
    if call_at(s, wrapper + 0x1d4)? != append {
        return None;
    }
    // The text wrapper uses two direct jump thunks to the same pooled Div constructor.
    let stub = jump(s, wrapper + 0x2a, 0xe8)?;
    let new = jump(s, jump(s, stub, 0xe9)?, 0xe9)?;
    pinned(
        s,
        new,
        0xf7,
        "123d8edd3f1bf255eaa3da154d903fb5cb9cef4e39c226bb15ec8a43c2e47ec7",
    )?;
    let name = pinned_call(
        s,
        helper,
        0xb7,
        0x106,
        "4aa0a1fbb5d350040a11256a77466b0094652fc6e4249eee816fe5e2f9ce2316",
    )?;
    let from_string = pinned_call(
        s,
        name,
        0x20,
        0x51,
        "3044f533c6e2927a65e6c078bc100035f127db2829c9a029068861a5ec430c08",
    )?;
    let shared = pinned_call(
        s,
        from_string,
        0x29,
        0x71,
        "77d15998227c4d5e01419e8375e71ebbb4bb5b2427618fdf53860b6caa3fec69",
    )?;
    pinned_call(
        s,
        shared,
        0x1c,
        0x129,
        "0d3455ebec98bc54a1540c2eb47055438ea6ffcfd8f3ec1e3f53a02067f820cd",
    )?;

    let conversion = conversion::prepare(s)?;
    Some(Prepared {
        outer,
        body_returns: [body + 0x2382, body + 0x2434],
        layout_return: layout + 0x1bd,
        thunk_return: thunk + 0x3b,
        insert: text + 0x4b6,
        append,
        new,
        name,
        conversion,
        append_div,
    })
}

impl Prepared {
    pub(super) fn attach(self, image: &Image<'static>) -> Result<(), String> {
        let error = "MessageLogger text column attachment refused";
        if !self.conversion.matches(image) || call_at(image, self.insert) != Some(self.append) {
            return Err(error.into());
        }
        let (conversion, insert, append) = (self.conversion, self.insert, self.append);
        // SAFETY: the two builder moves take a parent Rc and a consumed argument.
        // The signed materializer takes a Div out-slot and its owned argument bundle.
        let native = unsafe {
            Native {
                new: std::mem::transmute::<usize, New>(self.new),
                name: std::mem::transmute::<usize, Move>(self.name),
                append: std::mem::transmute::<usize, Move>(append),
                append_div: std::mem::transmute::<usize, AppendDiv>(self.append_div),
                sites: self,
            }
        };
        NATIVE.set(native).map_err(|_| error)?;
        // SAFETY: installed while suspended. Publish the consumer first. Only the original
        // two-argument append has spare R8/R9 for the signed text frame and typed row.
        conversion.attach(image)?;
        if unsafe {
            image.hook_call(
                insert,
                &[0x49, 0x89, 0xe8, 0x4d, 0x89, 0xf9],
                before_text as *const () as usize,
            )
        }
        .map_err(|e| e.to_string())?
            != append
        {
            return Err(error.into());
        }
        mark(1);
        Ok(())
    }

    unsafe fn identify(&self, frame: usize, row: usize) -> Option<u64> {
        // Text RBP is 80h above its outgoing stack. Match each enclosing call before
        // inspecting the next signed frame. Both ordinary layout arms use this thunk.
        if word(frame, 0x128)? != self.thunk_return as u64
            || word(frame, 0x1a8)? != self.layout_return as u64
            || !self.body_returns.contains(&(word(frame, 0x11f8)? as usize))
        {
            return None;
        }
        let outer = self.outer.row_frame(frame.checked_add(0x11f8)?)?;
        mark(4);
        // SAFETY: this is the same normalized frame as the ordinary caption owner.
        let (key, pane) = unsafe { message_events::row_identity_in_frame(outer as *const u8) }?;
        if word(row, 0x1f8)? != key.message().get() {
            return None;
        }
        mark(8);
        live::column_token(Row { key, pane })
    }
}

fn name_for(token: u64) -> [u8; NAME_LEN] {
    let mut name = [0; NAME_LEN];
    name[..PREFIX.len()].copy_from_slice(PREFIX);
    for (i, ch) in name[PREFIX.len()..].iter_mut().enumerate() {
        *ch = b"0123456789abcdef"[((token >> (60 - 4 * i)) & 15) as usize];
    }
    name
}

fn parse_name(name: &[u8]) -> Option<u64> {
    let suffix = name.strip_prefix(PREFIX)?;
    if suffix.len() != 16 {
        return None;
    }
    let mut token = 0;
    for &ch in suffix {
        token = (token << 4)
            | u64::from(match ch {
                b'0'..=b'9' => ch - b'0',
                b'a'..=b'f' => ch - b'a' + 10,
                _ => return None,
            });
    }
    (token != 0).then_some(token)
}

unsafe extern "C" fn before_text(
    parent: *mut u8,
    text: *mut u8,
    frame: usize,
    row: usize,
) -> *mut u8 {
    let native = NATIVE
        .get()
        .expect("text column published before attachment");
    let insertion = std::panic::catch_unwind(|| {
        if !live::inline_enabled() || !crate::command_runtime::no_send_guard_status().0 {
            return None;
        }
        mark(2);
        let token = unsafe { native.sites.identify(frame, row) }?;
        let name = name_for(token);
        Some((name, gpui::alloc_bytes(1, name.len())?))
    })
    .ok()
    .flatten();
    let parent = if let Some((name, bytes)) = insertion {
        // SAFETY: the signed name setter takes ownership of native String(cap,ptr,len).
        // Exactly 23 ASCII bytes use the inline SharedString representation. Each
        // native append consumes both builders and returns the resulting parent.
        let mut string = [name.len(), bytes as usize, name.len()];
        unsafe {
            ptr::copy_nonoverlapping(name.as_ptr(), bytes, name.len());
            let child = (native.name)((native.new)(), string.as_mut_ptr().cast());
            mark(16);
            (native.append)(parent, child)
        }
    } else {
        parent
    };
    unsafe { (native.append)(parent, text) }
}

#[cfg(test)]
use crate::message_logger_edited_marker::conversion::style_name;

/// # Safety
/// Same live style as in `style_name`. Read only our fixed inline variant.
pub(crate) unsafe fn column_name(name: *const u8) -> Option<u64> {
    if unsafe { name.read() } != NAME_LEN as u8 {
        return None;
    }
    parse_name(unsafe { std::slice::from_raw_parts(name.add(1), NAME_LEN) })
}

/// # Safety
/// Called only for a complete Div returned to the original output slot.
pub(crate) unsafe fn render_history(token: u64, out: *mut u8) {
    let Some(native) = NATIVE.get() else { return };
    mark(32);
    let history = std::panic::catch_unwind(|| live::render_column(token))
        .ok()
        .flatten();
    if let Some(history) = history {
        let mut child = history.into_raw();
        let mut temporary = MaybeUninit::<gpui::RawDiv>::uninit();
        let slot = temporary.as_mut_ptr().cast::<u8>();
        // SAFETY: the finalizer just initialized its complete 88h-byte Div.
        // Move it once via the verified native Div+Div operation. The host
        // out-slot is smaller than our scratch capacity, so move exactly 88h.
        unsafe {
            (native.append_div)(slot, out, child.as_mut_ptr());
            ptr::copy_nonoverlapping(slot.cast::<MaybeUninit<u8>>(), out.cast(), DIV_BYTES);
        }
        mark(64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_names_are_inline_and_only_accept_canonical_nonzero_tokens() {
        for token in [1, 0xabcdef, 1 << 63, u64::MAX] {
            let name = name_for(token);
            assert_eq!(name.len(), 23);
            assert_eq!(parse_name(&name), Some(token));
            assert_eq!(parse_name(&name[1..]), None);
        }
        assert_eq!(parse_name(&name_for(0)), None);
        assert_eq!(parse_name(b"ec-rev-00000000000000+1"), None);
        assert_eq!(parse_name(b"ec-rev-000000000000000F"), None);
        assert_eq!(parse_name(b"edited-0000000000000001"), None);
    }

    #[test]
    fn materializer_ignores_absent_or_non_inline_style_names() {
        fn read(style: Option<&[u8; 0x198 + 24]>) -> Option<u64> {
            let mut params = [0usize; 7];
            let mut payload = [0usize; 22];
            payload[21] = style.map_or(0, |bytes| bytes.as_ptr() as usize);
            params[6] = payload.as_ptr() as usize;
            unsafe { column_name(style_name(params.as_ptr().cast())?) }
        }
        assert_eq!(read(None), None);
        let mut style = [0u8; 0x198 + 24];
        style[0x199..].copy_from_slice(&name_for(123));
        for tag in [0, 22, 24, 25, 0xfe, 0xff] {
            style[0x198] = tag;
            assert_eq!(read(Some(&style)), None);
        }
        style[0x198] = 23;
        assert_eq!(read(Some(&style)), Some(123));
    }
}
