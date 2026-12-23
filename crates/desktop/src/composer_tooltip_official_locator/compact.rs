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

pub(super) fn locate(
    scan: &ReferenceScan<'_, '_>,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Option<TooltipDiv> {
    if layout.div.size != 0x88 || layout.div.children != 0x40 || scan.pointer_width != 8 {
        return None;
    }
    let hover = only(
        anchored(scan, b"mana-tooltip-hover", "lea r8,[")
            .into_iter()
            .filter_map(|entry| {
                checked(
                    scan,
                    entry,
                    0x12a3,
                    "2464008e82a7a72c5e478db36e13c4c40b3feffa5d95bb136f8fe9c3c9d7e52f",
                )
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
        "91b9c0004eca2d4af8fbb252e3e2ef2a2b9fc9240da478f815daf38823bca553",
    )?;
    at(&identify_code, 0x3a, "add rax,3C8h")?;
    at(&identify_code, 0x44, "cmp byte ptr [rcx+3C8h],0FFh")?;
    at(&identify_code, 0x72, "mov r8d,88h")?;
    let owner = only(callers(scan, hover_entry).into_iter().filter_map(|entry| {
        let owner = checked(
            scan,
            entry,
            0x469,
            "f52ac892f6bae1258283b7feed8a41e5364cf628770f9efc47467cabe96b78b2",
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
            "a9b9ed24701a3b70f5766c46f7d95bfc9c125644b16bfe062af68276266001aa",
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
            "ee4ab85fba0d97d06311388848a229b9f0bf9141fe94b2e317eab6b4d9ef259a",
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
        "1556b2dbb74ab6571fcbbf9399105ff8c672622a7da07d3a3be857968d6c1b25",
    )?;
    let push = checked(
        scan,
        call(&avatar, 0x3f9)?,
        0x61,
        "1979ca6ee1e0ed8d4637b55e4972dd7f8b59750b8879ab28b698a1d49d2d0f46",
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
        "2e20eb82193e60dd0e899ed156b1b08bce795738d16f2fee56aa9367f25769f0",
    )?;
    let plain = checked(
        scan,
        call(&avatar, 0x410)?,
        0x197,
        "b607d169357e1e893c0a27ad3d51573805d494e6065e5e16017aefdffd2a7951",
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
