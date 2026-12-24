//! Current Win64 Mana finalizer, borrowing the native style's optional name.
use super::{DIV_BYTES, FinishAbi, Prepared};
use crate::{
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{pattern::Pattern, x86};

const CALL: usize = 0xe9a2;

/// Body digests of the current conversion. 2.0.102170 moved this code without
/// changing any length, call offset or extent; only bodies holding relocated
/// references differ. One build's set is used for the whole proof.
struct Digests {
    convert: &'static str,
    finish: &'static str,
    copy: &'static str,
    setter: &'static str,
    owner: &'static str,
    borrow: &'static str,
}

const BUILDS: [Digests; 2] = [
    // Official Phoenix 2.0.101989.
    Digests {
        convert: "eaf3f242ac1cb56b3e3e735b61c2897f20a0f1f5499b6f86abc3ed1f469f41b6",
        finish: "de0ffa65bb4c041277150254a171b3a2c2eacebffa4c2db8b422bb25d8e22e5e",
        copy: "1185fe2f8ead72daa0b829b953aabf9c26f84aca75ecd04fc025e48620738b5e",
        setter: "eaaa1936880ec8f6e2b27d7b342268bedad1c50fda0d890b5a98d334f48451b8",
        owner: "996b9ee33bbaab8ad5f2846a96aff68c4903b73fe82418646c1e0cba36df1a56",
        borrow: "79b7684aafe5820ec62749e3afe5d2cb7c855ee1155e2d137fee6177fe20ff54",
    },
    // Official Phoenix 2.0.102170.
    Digests {
        convert: "0d57a8bad36eb6805baa6c7f3a08576bfe626bf0dacc9f814aa3084a42a9f741",
        finish: "e716320de3d026a9254ba4273bfb1894211e7bcfdae8e45f1e91bf33f9c324fc",
        copy: "011b487dc8025a83a33919cb16bff22c28473509b28c46f754e5f33dbf6f47f4",
        setter: "0f97de40d5a6b76b062a7aab7e7f10687492f804219bc935b98cd3f73fb7b8f1",
        owner: "996b9ee33bbaab8ad5f2846a96aff68c4903b73fe82418646c1e0cba36df1a56",
        borrow: "4f46d0c430e538173c8b52828797944fe625b0a08b29f2c3bc33393286683858",
    },
];

fn unique(s: &ReferenceScan<'_, '_>, pattern: Pattern, size: usize, digest: &str) -> Option<usize> {
    let mut matched = s
        .scan(pattern)
        .into_iter()
        .filter(|&f| pinned(s, f, size, digest).is_some());
    let first = matched.next()?;
    matched.next().is_none().then_some(first)
}

fn name_writer(s: &ReferenceScan<'_, '_>, convert: usize, d: &Digests) -> Option<usize> {
    let setter = unique(
        s,
        Pattern::new(
            "55 48 81 EC 90 00 00 00 48 8D AC 24 80 00 00 00 48 C7 45 08 FE FF FF FF 48 89 D0",
        ),
        0x12f,
        d.setter,
    )?;
    let owner = pinned_call(
        s,
        setter,
        0xdf,
        0x38,
        d.owner,
    )?;
    let borrow = x86::jump_target(s, s.read(owner + 0x1e, 5)?, owner + 0x1e)?;
    if x86::jump_target(s, s.read(owner + 0x33, 5)?, owner + 0x33) != Some(borrow)
        || call(s, convert, 0xa7a) != Some(borrow)
    {
        return None;
    }
    // Both branches take the optional style at payload+0xa8. Native mutation lends
    // the allocation after its 16-byte Rc header, and the setter writes SharedString
    // at +0x188 from that payload. The converter reads the same option at Rc+0x198.
    pinned(
        s,
        borrow,
        0x10e,
        d.borrow,
    )?;
    Some(setter)
}

pub(super) fn prepare(s: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let mut found = BUILDS.iter().filter_map(|d| prepare_build(s, d));
    let prepared = found.next()?;
    found.next().is_none().then_some(prepared)
}

fn prepare_build(s: &ReferenceScan<'_, '_>, d: &Digests) -> Option<Prepared> {
    let convert = unique(
        s,
        Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 B8 28 20 00 00 E8 ?? ?? ?? ?? 48 29 C4"),
        0x1210b,
        d.convert,
    )?;
    let finish = pinned_call(s, convert, CALL, 0x5fa4, d.finish)?;
    name_writer(s, convert, d)?;

    // Out RCX is saved in one slot. Both normal branches write the complete Div
    // into it before the cleanup epilogue, which can overwrite the volatile RAX.
    let copy = pinned_call(s, finish, 0x35ba, 0x66d, d.copy)?;
    if s.read(finish + 0x30, 7)? != b"\x48\x89\x8d\xc8\x05\x00\x00"
        || call(s, finish, 0x585d) != Some(copy)
        || call(s, convert, 0xe9ee) != Some(copy)
    {
        return None;
    }
    let extent = u32::try_from(DIV_BYTES).ok()?.to_le_bytes();
    if [(finish, 0x35ad), (finish, 0x5850), (convert, 0xe9e8)]
        .iter()
        .any(|&(body, site)| {
            s.read(body + site, 2) != Some(b"\x41\xb8")
                || s.read(body + site + 2, 4) != Some(extent.as_slice())
        })
    {
        return None;
    }
    // The pinned caller gives RDX its argument bundle. The original builder
    // payload is saved at +0x70 in the bundle and out RCX is the destination
    // that the caller uses for its 0x88-byte move after the native call.
    if s.read(convert + 0xe75e, 14)? != b"\x48\x8b\xbd\x58\x1f\x00\x00\x48\x89\xbd\x30\x14\x00\x00"
    {
        return None;
    }
    Some(Prepared {
        convert: convert + CALL,
        finish,
        abi: FinishAbi::OutSlot,
    })
}

/// The pinned caller lends the original payload and its optional style through the
/// complete native call. Only the pre-finish phase may borrow this field.
pub(super) unsafe fn style_name(args: *const u8) -> Option<*const u8> {
    let payload = unsafe { args.add(0x70).cast::<*const u8>().read_unaligned() };
    if payload.is_null() {
        return None;
    }
    let style = unsafe { payload.add(0xa8).cast::<*const u8>().read_unaligned() };
    if style.is_null() {
        return None;
    }
    Some(unsafe { style.add(0x198) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, mem::MaybeUninit};

    #[test]
    fn current_optional_name_lends_only_the_active_storage() {
        let mut args = [MaybeUninit::<usize>::uninit(); 15];
        args[14].write(0);
        assert_eq!(unsafe { style_name(args.as_ptr().cast()) }, None);

        let mut payload = [MaybeUninit::<usize>::uninit(); 22];
        payload[21].write(0);
        args[14].write(payload.as_ptr() as usize);
        assert_eq!(unsafe { style_name(args.as_ptr().cast()) }, None);

        let mut style = [MaybeUninit::<u8>::uninit(); 0x198 + 24];
        let name = &mut style[0x198..];
        name[0].write(0xff);
        payload[21].write(style.as_ptr() as usize);
        args[14].write(payload.as_ptr() as usize);
        let name = unsafe { style_name(args.as_ptr().cast()) }.unwrap();
        assert_eq!(name as usize, style.as_ptr() as usize + 0x198);
        assert_eq!(unsafe { name.read() }, 0xff);
    }

    fn all_returns_write_the_original_out(s: &ReferenceScan<'_, '_>, f: usize) {
        let (start, end) = s.function_bounds(f).unwrap();
        let body = x86::disasm(s.read(start, end - start).unwrap(), start, usize::MAX);
        let mut visited = BTreeSet::new();
        let mut forward = vec![(0, false, false)];
        let mut returns = 0;
        while let Some((index, written, changed_slot)) = forward.pop() {
            if !visited.insert((index, written, changed_slot)) {
                continue;
            }
            let line = &body[index];
            let offset = line.addr - start;
            let written = written || matches!(offset, 0x35ba | 0x585d);
            let changed_slot = changed_slot || offset == 0x5edd;
            match line.text.as_str() {
                "ret" => {
                    assert!(written && !changed_slot, "uninitialized native return");
                    returns += 1;
                    continue;
                }
                "ud2" | "int3" => continue,
                _ => {}
            }
            if line.text.starts_with('j') {
                let next = body
                    .binary_search_by_key(&line.target.unwrap(), |l| l.addr)
                    .unwrap();
                forward.push((next, written, changed_slot));
                if line.text.starts_with("jmp ") {
                    continue;
                }
            }
            forward.push((index + 1, written, changed_slot));
        }
        assert_eq!(returns, 1);
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
    fn signed_current_div_conversion_refuses_changes_to_ownership_and_extent() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit immutable image");
        let bytes = std::fs::read(&path).unwrap();
        let mut file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let phoenix_sigs::file::BinaryFile::Pe(pe) = &mut file else {
            panic!("expected PE");
        };
        let witnesses = {
            let scan = ReferenceScan::new(&pe.image);
            let conversion = super::super::prepare(&scan).expect("current conversion");
            assert!(matches!(conversion.abi, FinishAbi::OutSlot));
            assert!(conversion.matches(&pe.image));
            all_returns_write_the_original_out(&scan, conversion.finish);
            let caller = conversion.convert - CALL;
            [
                (caller + 0xe765, "original payload argument"),
                (conversion.finish + 0x35af, "first Div output extent"),
                (conversion.finish + 0x5852, "second Div output extent"),
                (
                    BUILDS
                        .iter()
                        .find_map(|d| name_writer(&scan, caller, d))
                        .unwrap()
                        + 0xe7,
                    "name writer slot",
                ),
            ]
        };
        for (address, label) in witnesses {
            let segment = pe
                .image
                .segments
                .iter_mut()
                .find(|segment| segment.contains(address))
                .unwrap();
            let offset = address - segment.addr;
            segment.bytes.to_mut()[offset] ^= 1;
            assert!(
                super::super::prepare(&ReferenceScan::new(&pe.image)).is_none(),
                "{label}"
            );
            let segment = pe
                .image
                .segments
                .iter_mut()
                .find(|segment| segment.contains(address))
                .unwrap();
            segment.bytes.to_mut()[offset] ^= 1;
        }
    }
}
