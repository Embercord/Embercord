use super::{ITEM_BYTES, Prepared, VecDrop};
use crate::{
    context_menu_official_locators::{ContributionMetadata, Insertion, Metadata},
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{self, Abi};
use std::collections::BTreeSet;

const DM_MUTE: &[u8] = b"mute-dmMark As ReadMARK_AS_READ";
const DM_ITEMS: &str = "4d9779c5d19892a0366a9bba301daadf9f1c8d021cca3932a8e5f059ab5b95a5";
const WORKSPACE: &[u8] = b"discord_desktop_workspace::workspace::Workspace";

/// 2.0.102170 bodies of the same functions, keyed by the 2.0.101989 digest
/// they replace. Every size, offset and data check below is unchanged.
const PHOENIX_102170: &[(&str, &str)] = &[
    (
        "4d9779c5d19892a0366a9bba301daadf9f1c8d021cca3932a8e5f059ab5b95a5",
        "1b6cafbde6c896491aa4b8fe7ec66663089bec387b06757f6e7f75ae5b624d16",
    ), // DM items
    (
        "ba01108b3e8074727f46247d2d095a6a71332edd00d45562c1794dba5efcfc49",
        "7e7fb779441b0add0ad9e18dabba2bc08e809b06e1ad8ad67b55ef6a052cc41a",
    ), // mute submenu
    (
        "b38a28dce9616493af53437a9d26f8882354c4549d1c32781d70e5fc7d0a4d50",
        "e9e9c2bff70e2d4eff17d88540f18bc142f5c17be7a273357f582a690aac3075",
    ), // submenu parent
    (
        "0bfb8b8fe7799fe30feb5e5a07305183683180c023f7db379874432f68e29d67",
        "8a01a02cfe1ddf3896d82a39c284998d65a58e81f6c85e81f560d393eb23da12",
    ), // children read
    (
        "f43339c807c2998ff90cffb569932a58b640916248050301cba4ba895563975c",
        "38a5902d30e43fefb2536c0db72c040b443813c579a09fca7c96fe3fe3ee16c3",
    ), // children once
    (
        "f826aaaaed997c59d171c18e28722da4bbadefe5597e37266437b5fc41592703",
        "d6258198d58b8738d07d5007f818bfa9a93ec4cc95d49533fb50fc4613e00062",
    ), // Item ID core
    (
        "5a98092f7454be6bd9593e20d033d42879b5f2bcb19dfdc43bda328ab0f4c6a8",
        "74427bb0819a49148b0da28cc5e1fa8fe9b3fc1cc08ccb17345aab6c8b38e6b1",
    ), // child open
    (
        "5904e50974134b6c2360d4f3a92173ceb5517009feaaab9eba0c9254835750b5",
        "c95a030a7254c1f54026aae955d85f7e45088c0ef76df17b564ede046d8a7d3e",
    ), // child dispatch
    (
        "32207bc9c7ba1b0bcc0a9ac9cff19ba11ce2aced03a643a5d5afca9ff875475b",
        "a410152701857ea1e74ba3b17c4ded8ecdc6107d1ba1d9b699893140990a5ca9",
    ), // typed Workspace update
    (
        "7ef506f440dd6d7d09e730591d43518ba5a23830255aeaef6169b3af91bc110c",
        "981d08bb2c239e97350c43307c9c2f87b4643925ff893f98deff8343aa565865",
    ), // typed invoke
];

type Digests = &'static [(&'static str, &'static str)];

fn pick(profile: Digests, digest: &'static str) -> &'static str {
    profile
        .iter()
        .find_map(|&(old, new)| (old == digest).then_some(new))
        .unwrap_or(digest)
}

fn operand(
    scan: &ReferenceScan<'_, '_>,
    start: usize,
    offset: usize,
    len: usize,
    prefix: &str,
) -> Option<usize> {
    let at = start.checked_add(offset)?;
    let line = x86::disasm(scan.read(at, len)?, at, 1).pop()?;
    line.target
        .filter(|_| line.len == len && line.text.starts_with(prefix))
}

fn unique<T>(items: impl IntoIterator<Item = T>) -> Option<T> {
    let mut items = items.into_iter();
    let first = items.next()?;
    items.next().is_none().then_some(first)
}

fn branch(scan: &ReferenceScan<'_, '_>, table: usize, index: usize) -> Option<usize> {
    table.checked_add_signed(scan.read_u32(table.checked_add(index * 4)?)?.cast_signed() as isize)
}

fn native_parent(
    scan: &ReferenceScan<'_, '_>,
    meta: &ContributionMetadata,
) -> Option<Digests> {
    // The anchored DM item builder names the build.
    let (dm, p) = unique(
        scan.find_bytes_iter(DM_MUTE)
            .flat_map(|at| scan.code_refs(at..at + 1))
            .filter_map(|reference| {
                let owner = reference.function;
                (reference.line.addr == owner + 0x16bc
                    && reference.line.text.starts_with("lea r8,"))
                .then_some(())?;
                [&[][..], PHOENIX_102170].into_iter().find_map(|p| {
                    pinned(scan, owner, 0x25f2, pick(p, DM_ITEMS))
                        .is_some()
                        .then_some((owner, p))
                })
            }),
    )?;
    let mute = pinned_call(
        scan,
        dm,
        0x16aa,
        0x498,
        pick(p, "ba01108b3e8074727f46247d2d095a6a71332edd00d45562c1794dba5efcfc49"),
    )?;
    let child = pinned_call(
        scan,
        mute,
        0x11d,
        0x4f,
        "557fb1726300c1e65ae1ad9e477987d8322b1f5071d4796e19eb7952d8560b9d",
    )?;
    let parent = pinned_call(
        scan,
        child,
        0x3d,
        0xea,
        pick(p, "b38a28dce9616493af53437a9d26f8882354c4549d1c32781d70e5fc7d0a4d50"),
    )?;
    if call(scan, parent, 0x52)? != meta.action.props_new {
        return None;
    }
    let table = operand(scan, parent, 0x73, 7, "lea ")?;
    let read = scan.read_usize(table + 0x28)?;
    if scan.read_usize(table + 8)? != 8
        || scan.read_usize(table + 16)? != 8
        || scan.read_usize(table + 0x20)? != read
    {
        return None;
    }
    pinned(
        scan,
        read,
        58,
        pick(p, "0bfb8b8fe7799fe30feb5e5a07305183683180c023f7db379874432f68e29d67"),
    )?;
    let once = scan.read_usize(table + 0x18)?;
    pinned(
        scan,
        once,
        98,
        pick(p, "f43339c807c2998ff90cffb569932a58b640916248050301cba4ba895563975c"),
    )?;
    if call(scan, once, 0x40)? != call(scan, read, 0x2c)? {
        return None;
    }
    // Shared Item::with_id supports the stock submenu props at +0x30.
    pinned_call(
        scan,
        meta.action.with_id,
        0x84,
        0xc5,
        pick(p, "f826aaaaed997c59d171c18e28722da4bbadefe5597e37266437b5fc41592703"),
    )?;
    Some(p)
}

fn child_open(
    scan: &ReferenceScan<'_, '_>,
    p: Digests,
    meta: &ContributionMetadata,
) -> Option<usize> {
    let convert = meta.ui.convert_items;
    let table = operand(scan, convert, 0x374, 7, "lea ")?;
    // Tag 0 is the submenu parent and tag 4 is the separator leaf.
    if branch(scan, table, 1)? != convert + 0x6c8
        || branch(scan, table, 2)? != convert + 0x626
        || call(scan, convert, 0xb5e)? != meta.ui.handler_clone
    {
        return None;
    }
    let owners = scan
        .code_refs(convert..convert + 1)
        .into_iter()
        .map(|r| r.function)
        .collect::<BTreeSet<_>>();
    let child = unique(owners.into_iter().filter(|&owner| {
        pinned(
            scan,
            owner,
            0x542,
            pick(p, "5a98092f7454be6bd9593e20d033d42879b5f2bcb19dfdc43bda328ab0f4c6a8"),
        )
        .is_some()
            && call(scan, owner, 0x23d) == Some(convert)
    }))?;
    if call(scan, child, 0x17b)? != meta.ui.handler_clone
        || call(scan, child, 0x434)? != meta.ui.publish_callbacks
        || call(scan, child, 0x4f7)? != meta.action.vec_drop
    {
        return None;
    }
    let dispatch = pinned_call(
        scan,
        child,
        0x1ca,
        0x4f,
        pick(p, "5904e50974134b6c2360d4f3a92173ceb5517009feaaab9eba0c9254835750b5"),
    )?;
    let typed = pinned_call(
        scan,
        dispatch,
        0x41,
        0x109,
        pick(p, "32207bc9c7ba1b0bcc0a9ac9cff19ba11ce2aced03a643a5d5afca9ff875475b"),
    )?;
    let name = operand(scan, typed, 0x95, 7, "lea ")?;
    let table = operand(scan, typed, 0x84, 7, "lea ")?;
    if scan.read(name, WORKSPACE.len())? != WORKSPACE
        || scan.read_usize(table + 8)? != 0x18
        || scan.read_usize(table + 16)? != 8
        || call(scan, typed, 0xa5)? != meta.ui.update_entity
    {
        return None;
    }
    let invoke = scan.read_usize(table + 0x20)?;
    pinned(
        scan,
        invoke,
        0x104,
        pick(p, "7ef506f440dd6d7d09e730591d43518ba5a23830255aeaef6169b3af91bc110c"),
    )?;
    (call(scan, invoke, 0xb5)? == meta.action.vec_drop).then_some(child)
}

fn teardown(scan: &ReferenceScan<'_, '_>, meta: &ContributionMetadata, child: usize) -> Option<()> {
    let action = &meta.action;
    let drop = action.item_drop;
    let table = operand(scan, drop, 0x2b, 7, "lea ")?;
    if branch(scan, table, 1)? != drop + 0x53
        || branch(scan, table, 2)? != drop + 0xad
        || call(scan, drop, 0x5b)? != action.props_drop
    {
        return None;
    }
    let child_drop = call(scan, drop, 0x65)?;
    if !scan.is_code(child_drop)
        || embercord_core::install::sha256(scan.read(child_drop, 0x26)?)
            != "37fa4ae57bc572f8d4d5cf84d7c3839a1583a68db6476b3260ce4805b1053c4a"
        || call(scan, child, 0x501)? != child_drop
        || operand(scan, child_drop, 0x21, 5, "jmp ")? != action.rc_drop_last
    {
        return None;
    }
    Some(())
}

impl Prepared {
    pub(crate) fn prepare(
        scan: &ReferenceScan<'_, '_>,
        (menu, meta): (&Metadata, &ContributionMetadata),
    ) -> Option<Self> {
        if Abi::of(scan) != Abi::Win64
            || menu.item_bytes != ITEM_BYTES
            || !matches!(menu.insertion, Insertion::Grow(_))
            || meta.action.props_bytes != 0x1f0
            || meta.ui.context_app_offset != 0
            || meta.ui.fn_slot != 0x28
        {
            return None;
        }
        let p = native_parent(scan, meta)?;
        let child = child_open(scan, p, meta)?;
        teardown(scan, meta, child)?;
        Some(Self {
            // SAFETY: both native child open and its typed callback release
            // this same owned Vec<Item> through the verified C ABI.
            vec_drop: unsafe { std::mem::transmute::<usize, VecDrop>(meta.action.vec_drop) },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn native_private_menu_mounts_and_drops_submenus() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let actions =
            crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                .unwrap();
        assert!(Prepared::prepare(&scan, (&menu, &actions)).is_some());
    }
}
