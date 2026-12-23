//! Byte writer and allocator ownership in official Phoenix 2.0.101989.
use super::{ReferenceScan, branch, x86};
use crate::native_layout_read::{call, pinned, pinned_call};

fn reference(s: &ReferenceScan<'_, '_>, at: usize, len: usize) -> Option<usize> {
    x86::disasm(s.read(at, len)?, at, 1).first()?.target
}

pub(super) fn writer_contract(
    s: &ReferenceScan<'_, '_>,
    vector: usize,
    element: usize,
    writer: usize,
    error_drop: usize,
    free: usize,
) -> Option<()> {
    if x86::Abi::of(s) != x86::Abi::Win64 || s.pointer_width != 8 {
        return None;
    }
    // Both serializers use the same one-pointer byte writer. The current thunk turns a
    // source pointer and length into a range, with a single tail call into byte append.
    pinned(
        s,
        vector,
        0x131,
        "7a95a7744379bf1381e213fc7267253c79173cca0ae1e8e889c43949e9d7d2d3",
    )?;
    pinned(
        s,
        element,
        0x54f,
        "f4e0e2911b7fefa581c340bd6d78efe4698ea125ad650f36525b718d214b0dd8",
    )?;
    if call(s, element, 0x45) != Some(writer)
        || call(s, element, 0x543) != Some(writer)
        || s.read(writer, 4)? != b"\x49\x01\xD0\xE9"
    {
        return None;
    }
    let append = branch(s, writer.checked_add(3)?, 0xe9)?;
    // Append reads capacity/data/length at 0/8/16. It grows in units of one byte with
    // alignment 1, reloads the Vec after growth and publishes the appended byte length.
    pinned(
        s,
        append,
        0x6f,
        "4518fd38577a3b8eaa1f1116189d93862d8509d5f391970f4937ee2286b10ba0",
    )?;
    let reserve = pinned_call(
        s,
        append,
        0x64,
        0x28,
        "9c0036152b261a437d14275c2fbdcec32b2754236b8612a589865e577e5fcea6",
    )?;
    let grow = pinned_call(
        s,
        reserve,
        0xe,
        0x95,
        "5c4f42276306eac20b8fa19fe0b7a7517745bd3c911f702ae65541db2da8a41d",
    )?;
    let layout = pinned_call(
        s,
        grow,
        0x6a,
        0xed,
        "77b9c8ce1569675e0af675ad0936b1f857f965aedcfae2e7992a326175f71b6d",
    )?;
    let allocate = pinned_call(
        s,
        layout,
        0xb3,
        0x5d,
        "96dcfd2f9a7206b705eecc507e169138cfdb1451911bed497a27e775ab352fe2",
    )?;
    let reallocate = pinned_call(
        s,
        layout,
        0x92,
        0x105,
        "c4cfb1d59cd90aad1f640b52591183a3bd7a9e22a890478c98414610865dfdbb",
    )?;
    pinned(
        s,
        error_drop,
        0x8c,
        "43cd142b814595837283917738baed2fc6d436c7043c46002c68a70eb90c462c",
    )?;
    pinned(
        s,
        free,
        0x34,
        "620bb6c8f541832442eb3cdc954c26efb43b20a0354aec38797d3a1fbd2d1f7e",
    )?;
    // The Rust error destructor and the byte Vec free use the allocator which actually grew
    // this Vec. Both allocation families share the same heap context and accounting counter.
    let heap_context = reference(s, free.checked_add(0xb)?, 7)?;
    let accounting = reference(s, free.checked_add(0x1a)?, 7)?;
    if call(s, error_drop, 0x37) != Some(free)
        || call(s, error_drop, 0x7f) != Some(free)
        || reference(s, allocate.checked_add(0x2b)?, 7) != Some(heap_context)
        || reference(s, allocate.checked_add(0xc)?, 7) != Some(accounting)
        || reference(s, reallocate.checked_add(0x62)?, 7) != Some(heap_context)
        || reference(s, reallocate.checked_add(0x19)?, 7) != Some(accounting)
    {
        return None;
    }

    let allocate = pinned_call(
        s,
        allocate,
        0x38,
        0x2f,
        "bb43e7a26f08b5678c49fe14e14ff03e3a2076a1d8527d038b53391004dde98e",
    )?;
    let reallocate_impl = pinned_call(
        s,
        reallocate,
        0x72,
        0x4b,
        "7605684bb81a1aa6be65c54511fd5ff13d3b736cb794040b83addb061c4e13b1",
    )?;
    if call(s, reallocate, 0xa5) != Some(reallocate_impl)
        || call(s, reallocate, 0xc6) != Some(reallocate_impl)
    {
        return None;
    }
    let free = pinned_call(
        s,
        free,
        0x15,
        0x39,
        "6756fd0e1a8600bba8190000aababa1cdf8a797fc42bbd5d50d71fdf77f13e68",
    )?;
    let counter = call(s, free, 0x29)?;
    if call(s, allocate, 0x1c) != Some(counter) || call(s, reallocate_impl, 0x26) != Some(counter) {
        return None;
    }

    // For byte alignment, the allocator, reallocator and deallocator all use the same
    // process heap. Verify the common heap getter even across the import thunk.
    let allocate = pinned_call(
        s,
        allocate,
        0xf,
        0x55,
        "9f8040a308d19651e409035c6e0d4e415b6d62fb51b338adb1315e6080d0f0ac",
    )?;
    let reallocate = pinned_call(
        s,
        reallocate_impl,
        0x19,
        0x4b,
        "bbe1f88041e1a201b80912190f983f53143e753aeb36ffce009c12db5e5faab3",
    )?;
    let heap_allocate = branch(s, allocate.checked_add(0x1e)?, 0xe9)?;
    pinned(
        s,
        heap_allocate,
        0x3c,
        "d01d173dac49df2dbc51294286e3ef491820bb0789b161300aad8c22c1de9a21",
    )?;
    let heap_getter = call(s, free, 0x16)?;
    if call(s, reallocate, 0x17) != Some(heap_getter)
        || s.read(heap_getter, 3)? != b"\x48\xFF\x25"
        || reference(s, heap_getter, 7)? != reference(s, heap_allocate.checked_add(0x11)?, 6)?
    {
        return None;
    }
    Some(())
}
