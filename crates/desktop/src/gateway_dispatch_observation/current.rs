//! Current Win64 gateway observer witnesses. The native dispatcher still owns delivery.
use super::{ReferenceScan, pinned_body, x86};

pub(super) struct CacheLookup {
    hash_channel: usize,
    channel_equals: usize,
    ring_bounds: usize,
}

fn line(code: &[x86::Line], offset: usize) -> Option<&x86::Line> {
    let address = code.first()?.addr.checked_add(offset)?;
    let index = code.binary_search_by_key(&address, |line| line.addr).ok()?;
    code.get(index)
}

fn at(code: &[x86::Line], offset: usize, expected: &str) -> Option<()> {
    (line(code, offset)?.text == expected).then_some(())
}

fn call(code: &[x86::Line], offset: usize) -> Option<usize> {
    let line = line(code, offset)?;
    line.target
        .filter(|_| line.len == 5 && line.text.starts_with("call "))
}

pub(super) fn update_body(scan: &ReferenceScan<'_, '_>, entry: usize) -> Option<Vec<x86::Line>> {
    let update = pinned_body(
        scan,
        entry,
        0x3921,
        "33f56491c0707a0895ba1a9a2c65d886f1f2e923b619999f95ab73122af22b10",
    )?;
    for (offset, text) in [
        (0x45, "mov r14,r9"),
        (0x48, "mov rsi,r8"),
        (0x4b, "mov [rbp+1328h],rdx"),
        (0x52, "mov rbx,rcx"),
        (0x5c, "mov rdx,r8"),
        (0x4a3, "mov [rbp+10D8h],rbx"),
        (0x3432, "mov rbx,[rbp+10D8h]"),
        (0x3439, "mov qword ptr [rbx],0FFFFFFFFFFFFFFFEh"),
        (0x344c, "mov rax,rbx"),
        (0x3478, "ret"),
    ] {
        at(&update, offset, text)?;
    }
    // The parser consumes the borrowed event's JSON slice at +0x10/+0x18.
    // The parse error forwards its own output to the common RAX return.
    let parse = pinned_body(
        scan,
        call(&update, 0x5f)?,
        0xafd,
        "ba9566f08e7c628e2ccddf97a246104db88f3ad317c1cc0dd64c215f847e2254",
    )?;
    at(&parse, 0x3a, "mov rbx,[rdx+10h]")?;
    at(&parse, 0x3e, "mov r14,[rdx+18h]")?;
    if line(&update, 0x108)?.target? != line(&update, 0x344c)?.addr {
        return None;
    }
    Some(update)
}

pub(super) fn snapshot(scan: &ReferenceScan<'_, '_>, update: &[x86::Line]) -> Option<CacheLookup> {
    // Both paths lend the same RDX State saved at entry, and the same two parsed keys.
    at(update, 0x4b, "mov [rbp+1328h],rdx")?;
    if update
        .iter()
        .filter(|l| l.text.contains("[rbp+1328h],"))
        .count()
        != 1
    {
        return None;
    }
    for (state, message, channel) in [(0x2ac8, 0x2adf, 0x2ae6), (0x2ed0, 0x2ec2, 0x2ec9)] {
        at(update, state, "mov r8,[rbp+1328h]")?;
        at(update, message, "lea rcx,[rbp+1250h]")?;
        at(update, channel, "lea rdx,[rbp+1258h]")?;
    }
    let entry = call(update, 0x2aed)?;
    if call(update, 0x2ed7)? != entry {
        return None;
    }
    let lookup = pinned_body(
        scan,
        entry,
        0x21d,
        "9f19b8f523ad1743afbca2541a56025f63d680b7a03d1a730590284d4c3c45bd",
    )?;
    for (offset, text) in [
        (0x23, "cmp qword ptr [r8+0BEA0h],0"),
        (0x37, "mov rcx,[r8+0BEA8h]"),
        (0x3e, "mov r14,r8"),
        (0x4d, "mov rbx,[r14+0BE88h]"),
        (0x54, "mov r14,[r14+0BE90h]"),
        (0xa3, "imul rbp,rcx,2E8h"),
        (0x145, "cmp [r9+1F8h],rsi"),
        (0x173, "cmp [r9+1F8h],rsi"),
        (0x1d0, "lock inc qword ptr [r9]"),
        (0x1d9, "mov rax,rcx"),
    ] {
        at(&lookup, offset, text)?;
    }
    Some(CacheLookup {
        hash_channel: call(&lookup, 0x41)?,
        channel_equals: call(&lookup, 0xb8)?,
        ring_bounds: call(&lookup, 0x116)?,
    })
}

pub(super) fn delete(scan: &ReferenceScan<'_, '_>, entry: usize, cache: CacheLookup) -> Option<()> {
    let delete = pinned_body(
        scan,
        entry,
        0x2aba,
        "9ad7d4778bb5dea15088ddfec2c765502018ce643d09d904538ce1a96746b864",
    )?;
    for (offset, text) in [
        (0x3f, "mov rdi,r9"),
        (0x42, "mov r14,r8"),
        (0x45, "mov [rbp+8C8h],rdx"),
        (0x4c, "mov rsi,rcx"),
        (0x4f, "mov rax,[r8+10h]"),
        (0x53, "mov rcx,[r8+18h]"),
        (0xfb, "mov [rbp+7F0h],rsi"),
        (0x1b1, "cmp qword ptr [r14+8],13h"),
        (0x1bc, "mov rax,[r14]"),
        (0x2c2, "mov rdx,[rbp+8C8h]"),
        (0x24dd, "mov rax,[rbp+8C8h]"),
        (0x24e4, "cmp qword ptr [rax+0BEA0h],0"),
        (0x2500, "mov rcx,[rax+0BEA8h]"),
        (0x251b, "mov rcx,[rbp+8C8h]"),
        (0x2522, "mov rdi,[rcx+0BE88h]"),
        (0x2529, "mov rsi,[rcx+0BE90h]"),
        (0x256e, "imul r12,rax,2E8h"),
        (0x29f6, "mov rsi,[rbp+7F0h]"),
        (0x29fd, "mov qword ptr [rsi],0FFFFFFFFFFFFFFFEh"),
        (0x2a04, "mov rax,rsi"),
        (0x2a30, "ret"),
    ] {
        at(&delete, offset, text)?;
    }
    if delete
        .iter()
        .filter(|l| l.text.contains("[rbp+8C8h],"))
        .count()
        != 1
        || scan.read(line(&delete, 0x1c8)?.target?, 16)? != b"SAGE_DELETE_BULK"
        || scan.read(line(&delete, 0x1d0)?.target?, 16)? != b"MESSAGE_DELETE_B"
        || call(&delete, 0x250e)? != cache.hash_channel
        || call(&delete, 0x2587)? != cache.channel_equals
        || call(&delete, 0x25da)? != cache.ring_bounds
    {
        return None;
    }
    Some(())
}
