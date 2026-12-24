//! Stock Phoenix 2.0.101989 checkbox presentation on an owned Action2 item.

use serde::{Deserialize, Serialize};
use crate::{
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;
use phoenix_hook::x86;

const WORKSPACE_MENU: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-workspace/src\\menu.rs";
const ITEM_BYTES: usize = 0x220;
const ACTION_TAG: u64 = 2;
const CHECKBOX: u8 = 1;
const KIND_AND_CHECKED: usize = 0x20 + 0x1e0;
const CLOSE_AFTER_ACTION: usize = 0x20 + 0x1e6;
const SUPPRESS_DISMISSAL: usize = 0x20 + 0x1ec;

/// Digests that differ between signed builds. 2.0.102170 keeps every size,
/// call offset and jump table of 2.0.101989; only relocated bodies differ.
struct Profile {
    builder: &'static str,
    action: &'static str,
    opener: &'static str,
    convert: &'static str,
    project: &'static str,
    build: &'static str,
    render: &'static str,
    checkbox: &'static str,
}

const PHOENIX_101989: Profile = Profile {
    builder: "6b15e76feb5dbdaeb79206a8a2958f43ca8b6200ef67b44644dee11543ab1d79",
    action: "bc01a25561d67b054a5b2585c1e6761341136895f1562e5a586e334bd502ade3",
    opener: "42e5f22c0a2eb4ba160f94c8b530b1c692726cd0cb694827297a5434848f15c4",
    convert: "6b969dab65f130a4f0da526c527d8c3329e379a50bd7e634f1c7ad9d667dbcc3",
    project: "cd7718ad6c705960eb5dbae54908a3bfb74c47492f87570a5e51626ed4a790d3",
    build: "50422a38eb3ffaa44992a121dc5937965dd498d5c35edfd2c8e3cb7d2f63ad16",
    render: "27828e6a8ff8ce6d58a716cb635193b5203d6116761442ae255d05fd0b86400e",
    checkbox: "e6b0b6bad46c4a32ef67180394f714f6af732c00420acdc11f1e6ca7a9687801",
};

const PHOENIX_102170: Profile = Profile {
    builder: "1cbe0a620ba01458520eb2c2b7ded6cfce6379fe6cb8dabd0ec7e02c68c47985",
    action: "c0dd9abe395a0d7483628888e73373f5f3d039b4250645d046f457a5e86df7e3",
    opener: "938fda8df530581aeb9ab6efa9f4913ed37f85b8d91677705ddf442861e751ca",
    convert: "77d8479c9dffd282636abf4ebfd2c1fb30f4f7ab126bcae55454aee27053c05e",
    project: "f0d4061c025ece1113073375fcef27bc5e8178dd0f57a34118a9924e4e82ca84",
    build: "25c8cc049f0e9118abd13aae494027e592e8f7bcd47b677192224d0170817929",
    render: "0b83252490843ffb89579d71bb66ad919e8809e40adf86d59dfcfd301fb4f456",
    checkbox: "9f9a091cbf0de90c8ab62402503683efa43e5ac8796e989194d28579e231a1d3",
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared(());

pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    if scan.pointer_width != 8 || x86::Abi::of(scan) != x86::Abi::Win64 {
        return None;
    }
    [&PHOENIX_101989, &PHOENIX_102170].into_iter().find_map(|p| {
        verify_constructor(scan, p)?;
        verify_conversion(scan, p)?;
        verify_checkbox(scan, p)?;
        Some(Prepared(()))
    })
}

impl Prepared {
    /// Apply the stock checkbox presentation before transferring item ownership.
    ///
    /// # Safety
    /// `item` is the uniquely owned, initialized native contribution from the
    /// validated Action2 builder. Its storage is live for at least `bytes`.
    pub(crate) unsafe fn apply(&self, item: *mut u8, bytes: usize, checked: bool) -> bool {
        if bytes != ITEM_BYTES
            || item.is_null()
            || unsafe { item.cast::<u64>().read_unaligned() } != ACTION_TAG
        {
            return false;
        }
        let flags = unsafe { item.add(KIND_AND_CHECKED).cast::<u16>() };
        // The pinned constructor also initializes both dismissal flags to zero.
        let close = unsafe { item.add(CLOSE_AFTER_ACTION) };
        if unsafe {
            flags.read_unaligned() != 0
                || close.read() != 0
                || item.add(SUPPRESS_DISMISSAL).read() != 0
        } {
            return false;
        }
        // A direct menu owns a snapshot. Let Phoenix dismiss it like an
        // ordinary Action2 so the next open always projects the current value.
        // Keep its ownership tag, label, ID and Rc handler intact.
        unsafe {
            flags.write_unaligned(u16::from_le_bytes([CHECKBOX, u8::from(checked)]));
            close.write(1);
        }
        true
    }
}

fn verify_constructor(scan: &ReferenceScan<'_, '_>, p: &Profile) -> Option<()> {
    let copy = literal_site(
        scan,
        b"CopyCOPYcopySearch with Google",
        0x265,
        0x3027,
        p.builder,
    )?;
    let wrapper = pinned_call(
        scan,
        copy,
        0x2ff,
        0xd9,
        "72b7712d4dbf30d778f158239928782b48347c0a635e575eb3c38239251914ac",
    )?;
    let action = pinned_call(
        scan,
        wrapper,
        0xc2,
        0x80,
        p.action,
    )?;
    // The constructor stamps tag 2 and moves 0x1f0 bytes to Item + 0x20.
    // Its leaf writes two scalar parameters to props + 0x1e0 and + 0x1e1.
    let props = call(scan, action, 0x2b)?;
    (sha256(scan.read(props, 0xe2)?)
        == "9f5c28bc3dbf1b1da4670c05ed006a867b69d09eed8067932f9e5258d6790537")
        .then_some(())
}

fn verify_conversion(scan: &ReferenceScan<'_, '_>, p: &Profile) -> Option<()> {
    let mut openers = scan
        .source_code_refs(WORKSPACE_MENU, 931, 30)
        .into_iter()
        .filter_map(|reference| {
            let function = reference.function;
            (function.checked_add(0x2a0)? == reference.line.addr).then_some(function)
        })
        .filter(|&function| {
            pinned(
                scan,
                function,
                0x2ae,
                p.opener,
            )
            .is_some()
        });
    let open = openers.next()?;
    if openers.next().is_some() {
        return None;
    }
    let convert = pinned_call(
        scan,
        open,
        0x6c,
        0xd29,
        p.convert,
    )?;
    // The converter carries both stock dismissal predicates to the Window
    // action. Each includes the close-after-action override for a checkbox.
    for (offset, len, digest) in [
        (
            0x491,
            0x1d,
            "a51822a7a12f80975d083b00077e33fb75f382d3eab619489815edd7dc6c73ab",
        ),
        (
            0x4a6,
            0x29,
            "11c141bc9a806692e9b286a4285d3f5fb95e077474ecdb361bee9cba91f9ea4d",
        ),
    ] {
        let predicate = call(scan, convert, offset)?;
        if sha256(scan.read(predicate, len)?) != digest {
            return None;
        }
    }
    let variants = lea(scan, convert.checked_add(0x374)?)?;
    if branch(scan, variants, 0)? != convert.checked_add(0x384)? {
        return None;
    }
    // Action2 registers the original handler, then projects the same props.
    let project = pinned_call(
        scan,
        convert,
        0x5cf,
        0x4d8,
        p.project,
    )?;
    let kinds = lea(scan, project.checked_add(0x18c)?)?;
    if branch(scan, kinds, CHECKBOX)? != project.checked_add(0x19c)? {
        return None;
    }
    // The projection carries kind and checked into the native menu data.
    // Its builder keeps them as the final item fields +0x49c and +0x49d.
    let build = pinned_call(
        scan,
        project,
        0x368,
        0x1e76,
        p.build,
    )?;
    let kinds = lea(scan, build.checked_add(0x386)?)?;
    (branch(scan, kinds, CHECKBOX)? == build.checked_add(0x598)?).then_some(())
}

fn verify_checkbox(scan: &ReferenceScan<'_, '_>, p: &Profile) -> Option<()> {
    let render = literal_site(
        scan,
        b"menu-check",
        0x3ffd,
        0x7548,
        p.render,
    )?;
    // Kind 1 selects the menu-check branch. It reads the final checked byte
    // and passes it unchanged as the checkbox renderer's second argument.
    let kinds = lea(scan, render.checked_add(0x3be1)?)?;
    if branch(scan, kinds, CHECKBOX)? != render.checked_add(0x3e80)? {
        return None;
    }
    let checkbox = pinned_call(
        scan,
        render,
        0x4044,
        0x1e6,
        p.checkbox,
    )?;
    (scan.read(lea(scan, checkbox.checked_add(0x148)?)?, 8)? == b"checkbox").then_some(())
}

fn literal_site(
    scan: &ReferenceScan<'_, '_>,
    literal: &[u8],
    offset: usize,
    bytes: usize,
    digest: &str,
) -> Option<usize> {
    let mut sites = scan.find_bytes(literal).into_iter().flat_map(|at| {
        scan.code_refs(at..at + 1)
            .into_iter()
            .filter_map(move |reference| {
                let function = reference.function;
                (function.checked_add(offset)? == reference.line.addr
                    && reference.line.target == Some(at)
                    && pinned(scan, function, bytes, digest).is_some())
                .then_some(function)
            })
    });
    let function = sites.next()?;
    sites.next().is_none().then_some(function)
}

fn lea(scan: &ReferenceScan<'_, '_>, address: usize) -> Option<usize> {
    let line = x86::disasm(scan.read(address, 7)?, address, 1).pop()?;
    (line.len == 7 && line.text.starts_with("lea ")).then_some(line.target?)
}

fn branch(scan: &ReferenceScan<'_, '_>, table: usize, index: u8) -> Option<usize> {
    let entry = table.checked_add(usize::from(index) * 4)?;
    let displacement = i32::from_le_bytes(scan.read(entry, 4)?.try_into().ok()?);
    let target = table.checked_add_signed(displacement as isize)?;
    scan.is_code(target).then_some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_fresh_action_gets_a_checkbox_and_no_other_fields_change() {
        let layout = Prepared(());
        for checked in [true, false] {
            let mut item = [0x55; ITEM_BYTES];
            item[..8].copy_from_slice(&ACTION_TAG.to_le_bytes());
            item[KIND_AND_CHECKED..KIND_AND_CHECKED + 2].fill(0);
            item[CLOSE_AFTER_ACTION] = 0;
            item[SUPPRESS_DISMISSAL] = 0;
            for index in [CLOSE_AFTER_ACTION, SUPPRESS_DISMISSAL] {
                let mut stale = item;
                stale[index] = 1;
                let original = stale;
                assert!(!unsafe { layout.apply(stale.as_mut_ptr(), ITEM_BYTES, checked) });
                assert_eq!(stale, original);
            }
            let mut expected = item;
            expected[CLOSE_AFTER_ACTION] = 1;
            expected[KIND_AND_CHECKED..KIND_AND_CHECKED + 2]
                .copy_from_slice(&[CHECKBOX, u8::from(checked)]);
            // SAFETY: this test uses an initialized, exclusively owned mock item.
            unsafe {
                assert!(!layout.apply(item.as_mut_ptr(), ITEM_BYTES - 1, checked));
                assert!(layout.apply(item.as_mut_ptr(), ITEM_BYTES, checked));
                assert!(!layout.apply(item.as_mut_ptr(), ITEM_BYTES, !checked));
            }
            assert_eq!(item, expected);
        }
        let mut separator = [0; ITEM_BYTES];
        separator[..8].copy_from_slice(&4u64.to_le_bytes());
        let original = separator;
        assert!(!unsafe { layout.apply(separator.as_mut_ptr(), ITEM_BYTES, true) });
        assert_eq!(separator, original);
    }
}
