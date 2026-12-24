//! ProfileView on the Win64 layout that builds via a stack subobject and
//! returns the complete view through memcpy. Only read the mapped image.
//! Phoenix 2.0.102170 keeps every code RVA, size and instruction checked
//! here; its read-only data moved, so the bodies and type metadata differ.
use super::*;
use crate::native_layout_read::{call, pinned, pinned_call};

struct Profile {
    label: &'static str,
    toggle: &'static str,
    type_vtable: usize,
    getter: [u8; 14],
    render: &'static str,
    caller: &'static str,
    constructor: &'static str,
    initialize: &'static str,
}

const PROFILES: [Profile; 2] = [
    // 2.0.101989
    Profile {
        label: "0bdfbe16d8516c1477d8902c820a432634e8f7587587636f8b6e86874fd32bae",
        toggle: "fa2a0fce29724f787a6abce62e33c2c861755b147ea391e82f7d48d79641aed6",
        type_vtable: 0x14219040,
        getter: *b"\x48\x89\xc8\x0f\x10\x05\xbe\xc9\x29\x13\x0f\x11\x01\xc3",
        render: "b1dee02be4fbe73e604502aabca21c0af1daac6d3dfc022b668d000423e00bbb",
        caller: "b85bf0984c24f5321611ddc3015653bbd90b1462d63009bbfb9ebf426fedb257",
        constructor: "c064486efbbf04df060bcdf49cd90f44c36974c9b6c8a5100b98abcf1e1ef02e",
        initialize: "d85cdf2aacaba5ebba14646a8cf0cc9f0d14f26020db02481134df6868f392b2",
    },
    // 2.0.102170
    Profile {
        label: "a1f8a9c011140e712586959bd6e232219b21b57ea051db6a8deab6d83f033edf",
        toggle: "702104a70cf190b3ab9349f2f7ebce89251fb98d8b4af7e8c948b076b113f039",
        type_vtable: 0x1421e050,
        getter: *b"\x48\x89\xc8\x0f\x10\x05\xce\x19\x2a\x13\x0f\x11\x01\xc3",
        render: "870661d9498e25b4cee38c67b1a5c1212d8e2e7a8ecbfe7f68700e889416b312",
        caller: "5f3cbe1d597a393cb94d63075ef13314c2fd051e660d3ffa53d7daeb8c5fa9a6",
        constructor: "6fa84c0db8f3b9bacf41b100267cd6b01bf0bdfe2bf8f1932881edb581e858aa",
        initialize: "edf2ff9362f8fffbcf733e9669a8f5e7837642be6d1b50617ca09306319fe5de",
    },
];

fn instruction<'a>(lines: &'a [x86::Line], base: usize, rva: usize) -> Option<&'a x86::Line> {
    let addr = base.checked_add(rva)?;
    lines
        .binary_search_by_key(&addr, |line| line.addr)
        .ok()
        .map(|i| &lines[i])
}

pub(super) fn locate(scan: &ReferenceScan<'_, '_>) -> Option<Roles> {
    PROFILES.iter().find_map(|profile| locate_profile(scan, profile))
}

fn locate_profile(scan: &ReferenceScan<'_, '_>, profile: &Profile) -> Option<Roles> {
    let base = scan.pdata?.0;
    base.checked_add(0x1422f7aa)?;
    let label = base + 0x10e60b0;
    pinned(scan, label, 2790, profile.label)?;
    let labels = body(scan, label, 0x1000).ok()?;
    let target = |rva| instruction(&labels, base, rva)?.target;
    let expanded = 0x2c65;
    if scan.read(target(0x10e62c9)?, 14)? != b"COLLAPSE_ROLES"
        || scan.read(target(0x10e62d0)?, 12)? != b"EXPAND_ROLES"
        || instruction(&labels, base, 0x10e62b8)?.text != "movzx esi,byte ptr [r14+2C65h]"
        || !contains_sequence(&labels, &["test esi,esi", "cmovne r14,rax"])
    {
        return None;
    }
    // Both callback slots refer to the same manual toggle. Its TypeId,
    // the label receiver and the independently owned view must agree.
    let callback = target(0x10e65ba)?;
    let toggle = scan.read_usize(callback + 24)?;
    if scan.read_usize(callback)? != 0
        || scan.read_usize(callback + 8)? != 24
        || scan.read_usize(callback + 16)? != 8
        || scan.read_usize(callback + 32)? != toggle
        || toggle != base + 0x10bffb0
    {
        return None;
    }
    pinned(scan, toggle, 179, profile.toggle)?;
    let manual = body(scan, toggle, 0x1000).ok()?;
    let id = target(0x10e629e)?;
    if instruction(&manual, base, 0x10bfff3)?.target != Some(id)
        || instruction(&manual, base, 0x10c001a)?.text != "xor byte ptr [rbx+2C65h],1"
    {
        return None;
    }
    let type_vtable = base + profile.type_vtable;
    let view_size = scan.read_usize(type_vtable + 8)?;
    let getter = scan.read_usize(type_vtable + 24)?;
    if view_size != 0x2c80
        || scan.read_usize(type_vtable + 16)? != 8
        || scan.read_usize(type_vtable)? != base + 0xfe6020
        || !scan.is_code(base + 0xfe6020)
        || getter != base + 0xf78f20
        || !scan.is_code(getter)
    {
        return None;
    }
    let leaf = scan.read(getter, 14)?;
    if leaf != profile.getter
        || scan.read(x86::disasm(leaf, getter, 4).get(1)?.target?, 16)? != scan.read(id, 16)?
    {
        return None;
    }

    // The full count, measured count and height are passed unchanged.
    let render = base + 0x116bc43;
    pinned(scan, render, 33909, profile.render)?;
    let lines = body(scan, render, 0x9000).ok()?;
    if instruction(&lines, base, 0x116bc8a)?.text != "mov r14,rdx"
        || instruction(&lines, base, 0x116bf43)?.text != "mov [rbp+2808h],r14"
        || instruction(&lines, base, 0x116c426)?.text != "movzx edx,byte ptr [r14+2C65h]"
        || !contains_sequence(
            &lines,
            &[
                "mov r14,[rbp+2808h]",
                "mov cl,[r14+2C65h]",
                "mov byte ptr [rbp+27A5h],1",
                "mov [rsp+28h],cl",
                "movss [rsp+20h],xmm0",
                "lea rcx,[rbp+0BA0h]",
                "mov rdx,rsi",
                "mov r8,rdi",
                "mov r9,rax",
            ],
        )
        || !current_count_helper(scan, call(scan, render, 0x116c3d8 - 0x116bc43)?)
    {
        return None;
    }

    let caller = base + 0x11811de;
    pinned(scan, caller, 635, profile.caller)?;
    let constructor = pinned_call(
        scan,
        caller,
        0x11812a8 - 0x11811de,
        14631,
        profile.constructor,
    )?;
    if constructor != base + 0x118289e
        || call(scan, caller, 0x118142f - 0x11811de)?
            != call(scan, constructor, 0x1185d39 - 0x118289e)?
    {
        return None;
    }
    let source = body(scan, caller, 0x1000).ok()?;
    let ctor = body(scan, constructor, 0x4000).ok()?;
    // The zero is written at frame+1398h+188Dh. The returned view starts
    // at frame-40h, so the initialized byte is exactly ProfileView+2C65h.
    let default_write = base + 0x11857ce;
    if 0x1398 + 0x188d + 0x40 != expanded
        || !contains_sequence(
            &source,
            &["lea rdx,[rbp+0C0h]", "mov r8d,2C80h", "mov rcx,rbx"],
        )
        || instruction(&ctor, base, 0x1184ded)?.text != "xor r12d,r12d"
        || instruction(&ctor, base, 0x118578e)?.text != "lea rsi,[rbp+1398h]"
        || instruction(&ctor, base, 0x11857ce)?.text != "mov [rsi+188Dh],r12b"
        || ctor.iter().any(|l| {
            l.addr > base + 0x1184ded
                && l.addr < default_write
                && ["r12", "r12d", "r12w", "r12b"]
                    .iter()
                    .any(|r| destination(l, r))
        })
        || !contains_sequence(
            &ctor,
            &[
                "mov r14,[rbp+5C78h]",
                "mov r15,[rbp+6040h]",
                "mov r12,[rbp+6038h]",
            ],
        )
        || !contains_sequence(&ctor, &["lea rcx,[rbp-40h]", "mov r8,r12", "mov r9,r15"])
        || !contains_sequence(
            &ctor,
            &["lea rdx,[rbp-40h]", "mov r8d,2C80h", "mov rcx,r14"],
        )
    {
        return None;
    }
    let initialize_call = base + 0x1185d26;
    let initialize = pinned_call(
        scan,
        constructor,
        initialize_call - constructor,
        4875,
        profile.initialize,
    )?;
    let helper = body(scan, initialize, 0x2000).ok()?;
    if !contains_sequence(
        &helper,
        &[
            "mov r15,r9",
            "mov [rbp+40E0h],r8",
            "mov [rbp+4078h],rdx",
            "mov rbx,rcx",
        ],
    ) || !has(&helper, "mov eax,4198h")
        || !has(&helper, "lea rbp,[rsp+80h]")
        || helper
            .iter()
            .take(8)
            .filter(|l| l.text.starts_with("push "))
            .count()
            != 8
        || helper.iter().any(|line| {
            line.text.contains("+2C65h]")
                || [("[rbp+", 0x4180), ("[rsp+", 0x4200)]
                    .into_iter()
                    .any(|(prefix, limit)| {
                        line.text
                            .split_once(prefix)
                            .and_then(|(_, tail)| tail.split(']').next())
                            .and_then(hex)
                            .is_some_and(|x| x >= limit)
                    })
        })
    {
        return None;
    }
    Some(Roles {
        render,
        expanded,
        toggle,
        constructor,
        initialize_call,
        initialize,
        view_size,
        default_write,
        type_vtable,
    })
}
