//! Signed Phoenix message-markup channel mention discovery and click binding.
//!
//! The renderer copies the channel from the currently rendered markup node into a
//! native action. The Leyline backend lends that action to the original GPUI
//! completed-click dispatcher, together with the native MouseDown click count.

use serde::{Deserialize, Serialize};
use crate::{
    native_layout_read::{pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86;

mod click;
mod mapping;
mod rich;
mod span;
pub(super) use click::{Prepared, prepare};
pub(super) use mapping::{MappingPrepared, prepare_mapping};
pub(super) use rich::{RichPrepared, prepare_rich};
pub(super) use span::{SpanPrepared, prepare_span};

const PILL: &[u8] = b"mention-pill\nsoundmoji-";
const CHAT_MSG_TYPE: [u8; 16] = [
    0x71, 0x44, 0xe2, 0x53, 0xa5, 0x88, 0x4e, 0x90, 0x09, 0xd6, 0x65, 0xcc, 0xd5, 0x2d, 0x1b, 0x62,
];
const INLINE_ACTION: u64 = 0x8000_0000_0000_0010;
const INLINE_CHANNEL: u64 = 8;
/// Phoenix 2.0.102170 keeps every length and offset checked here; only bodies
/// with relocated data operands differ. One profile covers the whole chain.
struct Profile {
    render: &'static str,
    wrap_action: &'static str,
    install_action: &'static str,
}

const RENDER: usize = 0x8d85;
const WRAP_ACTION: usize = 0x326;
const INSTALL_ACTION: usize = 0x24c;
const PROFILES: [Profile; 2] = [
    // 2.0.101989
    Profile {
        render: "768d98612bf0faebbeb57a3dc296ba71695d398b57ed037df6446be1025c6de6",
        wrap_action: "b8db75b39180d251e70ac1254b783b71a7e96c25c288dc5a278f1f6dc31a8725",
        install_action: "fe59cbb291033f81736244560dae9c6f8c28e11f82af5b30b2cb6464386bcdf8",
    },
    // 2.0.102170
    Profile {
        render: "a8bdd0e1cdb4da234a593e536d187ac6439e27bfb2e039b5597c2be4d867c549",
        wrap_action: "9c59daa2a50503c63e8c5473daed2b389767a2870e5566b55673c38abcc99999",
        install_action: "e7ab34a4b40f34731f0e47d6320b75cbc5eb96c9d8a9f733c437fc389ac23aba",
    },
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MarkupAction {
    pub renderer: usize,
    pub channel_case: usize,
    pub wrap_action: usize,
    pub install_action: usize,
    pub action_vtable: usize,
}

/// Project the channel from an action borrowed from the verified dispatch lane.
/// The word reader starts at the ChatMsg payload, after the native Rc header.
/// Invoke it only for the lifetime of that borrow.
pub(super) fn inline_channel(
    type_id: [u8; 16],
    mut read_word: impl FnMut(usize) -> Option<u64>,
) -> Option<u64> {
    if type_id != CHAT_MSG_TYPE || read_word(0)? != INLINE_ACTION || read_word(8)? != INLINE_CHANNEL
    {
        return None;
    }
    read_word(16).filter(|&channel| channel != 0)
}

pub(super) fn locate(scan: &ReferenceScan<'_, '_>) -> Result<MarkupAction, String> {
    if scan.pointer_width != 8 || scan.pdata.is_none() {
        return Err("message-markup channel mention requires a PE64 host image".into());
    }

    let mut found = None;
    for anchor in scan
        .find_bytes(PILL)
        .into_iter()
        .filter(|&p| !scan.is_code(p))
    {
        for r in scan.code_refs(anchor..anchor + 1) {
            if r.line.addr.checked_sub(r.function) != Some(0x3f87) || r.line.target != Some(anchor)
            {
                continue;
            }
            if let Some(candidate) = validate(scan, r.function) {
                if found.replace(candidate).is_some() {
                    return Err(
                        "multiple validated message-markup channel mention renderers".into(),
                    );
                }
            }
        }
    }
    found.ok_or_else(|| "message-markup channel mention action did not validate".into())
}

fn validate(scan: &ReferenceScan<'_, '_>, renderer: usize) -> Option<MarkupAction> {
    let p = PROFILES
        .iter()
        .find(|p| pinned(scan, renderer, RENDER, p.render).is_some())?;
    // The pinned renderer normalizes the inline action discriminant by subtracting
    // two. The channel branch is tag 8. Its payload is loaded from the node's +0x18.
    let switch = data_address(scan, renderer.checked_add(0x4de9)?)?;
    let channel_case =
        switch.checked_add_signed(scan.read_u32(switch.checked_add(6 * 4)?)? as i32 as isize)?;
    if channel_case != renderer.checked_add(0x5588)? {
        return None;
    }
    // The channel branch takes the stock interactive path through the action wrapper.
    let wrap_action = pinned_call(scan, renderer, 0x5666, WRAP_ACTION, p.wrap_action)?;
    let install_action =
        pinned_call(scan, wrap_action, 0x1b8, INSTALL_ACTION, p.install_action)?;
    // This is the single native Rc action in the markup element's interaction payload.
    // It is distinct from the separate context-menu and hover callbacks.
    let action_vtable = data_address(scan, install_action.checked_add(0x83)?)?;
    let type_getter = scan.read_usize(action_vtable.checked_add(0x18)?)?;
    if scan.read_usize(action_vtable + 8) != Some(0x68)
        || scan.read_usize(action_vtable + 0x10) != Some(8)
        || !scan
            .read_usize(action_vtable)
            .is_some_and(|target| scan.is_code(target))
        || !type_getter_matches(scan, type_getter)
    {
        return None;
    }

    Some(MarkupAction {
        renderer,
        channel_case,
        wrap_action,
        install_action,
        action_vtable,
    })
}

fn type_getter_matches(scan: &ReferenceScan<'_, '_>, getter: usize) -> bool {
    // ChatMsg's Any::type_id returns 16 bytes through RCX. Check the full leaf
    // shape before interpreting its RIP-relative load as the type fingerprint.
    let Some(bytes) = scan.read(getter, 14).filter(|_| scan.is_code(getter)) else {
        return false;
    };
    if bytes[..6] != [0x48, 0x89, 0xc8, 0x0f, 0x10, 0x05] || bytes[10..] != [0x0f, 0x11, 0x01, 0xc3]
    {
        return false;
    }
    let displacement = i32::from_le_bytes(bytes[6..10].try_into().unwrap());
    getter
        .checked_add(10)
        .and_then(|next| next.checked_add_signed(displacement as isize))
        .filter(|&type_id| !scan.is_code(type_id))
        .and_then(|type_id| scan.read(type_id, CHAT_MSG_TYPE.len()))
        == Some(CHAT_MSG_TYPE.as_slice())
}

fn data_address(scan: &ReferenceScan<'_, '_>, at: usize) -> Option<usize> {
    let line = x86::disasm(scan.read(at, 7)?, at, 1).pop()?;
    if line.len != 7 || !line.text.starts_with("lea ") {
        return None;
    }
    line.target.filter(|&target| !scan.is_code(target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_typed_inline_channel_variant_reads_the_channel() {
        let project = |type_id, words: &[u64]| {
            let mut reads = Vec::new();
            let channel = inline_channel(type_id, |offset| {
                reads.push(offset);
                words.get(offset / 8).copied()
            });
            (channel, reads)
        };
        assert_eq!(project([0; 16], &[]), (None, vec![]));
        assert_eq!(project(CHAT_MSG_TYPE, &[0]), (None, vec![0]));
        assert_eq!(
            project(CHAT_MSG_TYPE, &[INLINE_ACTION, 6]),
            (None, vec![0, 8])
        );
        assert_eq!(
            project(CHAT_MSG_TYPE, &[INLINE_ACTION, INLINE_CHANNEL, 0]),
            (None, vec![0, 8, 16])
        );
        assert_eq!(
            project(CHAT_MSG_TYPE, &[INLINE_ACTION, INLINE_CHANNEL, 42]),
            (Some(42), vec![0, 8, 16])
        );
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.101989 file"]
    fn signed_message_markup_reaches_the_owned_channel_action() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::legacy(binary.image());
        let action = locate(&scan).unwrap();

        assert!(validate(&scan, action.renderer + 1).is_none());
        assert!(validate(&scan, action.install_action).is_none());
        assert!(!scan.is_code(action.action_vtable));
    }
}
