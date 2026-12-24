//! Native compact tooltip trigger, result and arena ownership.
use super::{Gpui, GpuiLayout, Line, ReferenceScan, TooltipDiv, anchored, body, callers, x86};

fn only<T>(mut candidates: impl Iterator<Item = T>) -> Option<T> {
    let first = candidates.next()?;
    candidates.next().is_none().then_some(first)
}

fn checked(
    scan: &ReferenceScan<'_, '_>,
    entry: usize,
    bytes: usize,
    digest: &str,
) -> Option<Vec<Line>> {
    if scan.function_bounds(entry)? != (entry, entry.checked_add(bytes)?)
        || embercord_core::install::sha256(scan.read(entry, bytes)?) != digest
    {
        return None;
    }
    body(scan, entry, bytes)
}

fn line(code: &[Line], offset: usize) -> Option<&Line> {
    let address = code.first()?.addr.checked_add(offset)?;
    let index = code.binary_search_by_key(&address, |line| line.addr).ok()?;
    code.get(index)
}

fn call(code: &[Line], offset: usize) -> Option<usize> {
    let line = line(code, offset)?;
    line.target
        .filter(|_| line.len == 5 && line.text.starts_with("call "))
}

fn at(code: &[Line], offset: usize, expected: &str) -> Option<()> {
    (line(code, offset)?.text == expected).then_some(())
}

fn jump(scan: &ReferenceScan<'_, '_>, address: usize) -> Option<usize> {
    let code = x86::disasm(scan.read(address, 5)?, address, 1);
    let instruction = code.first()?;
    instruction
        .target
        .filter(|_| instruction.len == 5 && instruction.text.starts_with("jmp "))
}

/// Body digests of the compact tooltip route. 2.0.102170 moved this code
/// without changing any length or offset; only bodies holding relocated
/// references differ. The hover body selects one build's set for the route.
struct Digests {
    hover: &'static str,
    identify: &'static str,
    owner: &'static str,
    caption: &'static str,
    avatar: &'static str,
    drop_metadata: &'static str,
    push: &'static str,
    identified: &'static str,
    plain: &'static str,
}

const BUILDS: [Digests; 2] = [
    // Official Phoenix 2.0.101989.
    Digests {
        hover: "2464008e82a7a72c5e478db36e13c4c40b3feffa5d95bb136f8fe9c3c9d7e52f",
        identify: "91b9c0004eca2d4af8fbb252e3e2ef2a2b9fc9240da478f815daf38823bca553",
        owner: "f52ac892f6bae1258283b7feed8a41e5364cf628770f9efc47467cabe96b78b2",
        caption: "a9b9ed24701a3b70f5766c46f7d95bfc9c125644b16bfe062af68276266001aa",
        avatar: "ee4ab85fba0d97d06311388848a229b9f0bf9141fe94b2e317eab6b4d9ef259a",
        drop_metadata: "1556b2dbb74ab6571fcbbf9399105ff8c672622a7da07d3a3be857968d6c1b25",
        push: "1979ca6ee1e0ed8d4637b55e4972dd7f8b59750b8879ab28b698a1d49d2d0f46",
        identified: "2e20eb82193e60dd0e899ed156b1b08bce795738d16f2fee56aa9367f25769f0",
        plain: "b607d169357e1e893c0a27ad3d51573805d494e6065e5e16017aefdffd2a7951",
    },
    // Official Phoenix 2.0.102170.
    Digests {
        hover: "ee7637e8820ad5b22c52e29a30059ccc89fbdde38e21d2601475af74b0efeb53",
        identify: "235add5719f382a4010e0cccdf0aeef24ae782703b76529e5f1ac27f3f28e91d",
        owner: "f9d0e6b48daa98ee29510aa704961697f4eec0b4ab421e10d6f350b87def55a9",
        caption: "97996c92aa76e10939c9b95ce7bffd21f17d95ea7469b2cf8cfdbd57b6272810",
        avatar: "ee734caa0e5b91adcaa1ca27963d478d55ba58469700f1312a84f6245d0556e2",
        drop_metadata: "1556b2dbb74ab6571fcbbf9399105ff8c672622a7da07d3a3be857968d6c1b25",
        push: "5e8457f505f263d13115e663a38c41c0d51003ae5233e1f59607cf4054e091c0",
        identified: "b3a9b03a05d354287762b19cd8c7d5e3cfc960c6358eb61b777c85073cf17c2d",
        plain: "b8caad51fa0007c91413ba6b85ebca012a5c516b29f19ac1bd00926d0f58649f",
    },
];

pub(super) fn locate(
    scan: &ReferenceScan<'_, '_>,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Option<TooltipDiv> {
    if layout.div.size != 0x88 || layout.div.children != 0x40 || scan.pointer_width != 8 {
        return None;
    }
    let (hover, d) = only(
        anchored(scan, b"mana-tooltip-hover", "lea r8,[")
            .into_iter()
            .filter_map(|entry| {
                BUILDS
                    .iter()
                    .find_map(|d| Some((checked(scan, entry, 0x12a3, d.hover)?, d)))
            }),
    )?;
    let hover_entry = hover.first()?.addr;
    if jump(scan, call(&hover, 0x8d)?)? != gpui.div_style_mut
        || call(&hover, 0xd1a)? != gpui.div_new
        || scan.read(line(&hover, 0xd2e)?.target?, 18)? != b"mana-tooltip-hover"
    {
        return None;
    }
    at(&hover, 0xd43, "mov r9d,12h")?;
    let identify = call(&hover, 0xd49)?;
    let identify_code = checked(
        scan,
        identify,
        0x8e,
        d.identify,
    )?;
    at(&identify_code, 0x3a, "add rax,3C8h")?;
    at(&identify_code, 0x44, "cmp byte ptr [rcx+3C8h],0FFh")?;
    at(&identify_code, 0x72, "mov r8d,88h")?;
    let owner = only(callers(scan, hover_entry).into_iter().filter_map(|entry| {
        let owner = checked(
            scan,
            entry,
            0x469,
            d.owner,
        )?;
        (call(&owner, 0x38d)? == hover_entry).then_some(owner)
    }))?;
    at(&owner, 0x3cc, "add rcx,48h")?;
    at(&owner, 0x3d7, "mov r8d,88h")?;
    let owner_entry = owner.first()?.addr;
    let caption = only(callers(scan, owner_entry).into_iter().filter_map(|entry| {
        let caption = checked(
            scan,
            entry,
            0x123,
            d.caption,
        )?;
        (call(&caption, 0x108)? == owner_entry).then_some(caption)
    }))?;
    at(&caption, 0x12, "movaps xmm6,xmm3")?;
    at(&caption, 0x40, "movups [rsp+80h],xmm0")?;
    at(&caption, 0x8b, "movss [rsp+138h],xmm6")?;
    let with_caption = caption.first()?.addr;
    // The compact avatar status branch moves the identified child, drops only the
    // metadata prefix and pushes the moved child through the identified arena converter.
    let avatar = only(callers(scan, with_caption).into_iter().filter_map(|entry| {
        let avatar = checked(
            scan,
            entry,
            0x44d,
            d.avatar,
        )?;
        (call(&avatar, 0x323)? == with_caption).then_some(avatar)
    }))?;
    at(&avatar, 0x30e, "lea rcx,[rbp+0C0h]")?;
    at(&avatar, 0x329, "lea rdx,[rbp+108h]")?;
    at(&avatar, 0x330, "lea rcx,[rbp+1B8h]")?;
    at(&avatar, 0x349, "lea rcx,[rbp+0C0h]")?;
    at(&avatar, 0x3f2, "lea r8,[rbp+1B8h]")?;
    let drop_metadata = call(&avatar, 0x350)?;
    checked(
        scan,
        drop_metadata,
        0x62,
        d.drop_metadata,
    )?;
    let push = checked(
        scan,
        call(&avatar, 0x3f9)?,
        0x61,
        d.push,
    )?;
    let append = call(&push, 0x3f)?;
    if scan.read(append, 4)? != [0x48, 0x83, 0xc1, 0x40]
        || jump(scan, append + 4)? != gpui.div_push_any?
    {
        return None;
    }
    let into_any = call(&push, 0x21)?;
    if call(&hover, 0x1021)? != into_any {
        return None;
    }
    let identified = checked(
        scan,
        jump(scan, into_any)?,
        0x197,
        d.identified,
    )?;
    let plain = checked(
        scan,
        call(&avatar, 0x410)?,
        0x197,
        d.plain,
    )?;
    let typed_table = line(&identified, 0xf8)?.target?;
    let plain_table = line(&plain, 0xf8)?.target?;
    if typed_table == plain_table
        || scan.read(typed_table, 24)? != scan.read(plain_table, 24)?
        || scan.read_usize(typed_table + 8)? != 0x110
        || scan.read_usize(typed_table + 16)? != 8
        || scan.read_usize(typed_table + 24)? == scan.read_usize(plain_table + 24)?
    {
        return None;
    }
    Some(TooltipDiv {
        identify,
        with_caption,
        drop_metadata,
        into_any,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
    fn signed_compact_tooltip_owner_and_arena() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let gpui = phoenix_sigs::desktop::gpui(file.image()).unwrap();
        let layout = phoenix_sigs::desktop::gpui_layouts(file.image(), &gpui).unwrap();
        let scan = ReferenceScan::new(file.image());
        locate(&scan, &gpui, &layout).expect("compact tooltip route changed");
    }
}
