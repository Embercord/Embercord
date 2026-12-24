//! Phoenix 2.0.101989 puts the unit worker's caller directly in the thread vtable.
//! Keep the inlined folder lookup, capture transfer and packet release together.
//! Phoenix 2.0.102170 keeps every offset, size and shared helper; only the
//! worker, writer, folder lookup, factory, spawn and thread entry bodies moved.
use super::*;
use crate::native_layout_read::{call_at, pinned, pinned_call};

type Witness = (usize, &'static str);

pub(super) struct Profile {
    worker: Witness,
    writer: Witness,
    lookup: Witness,
    factory: Witness,
    spawn: Witness,
    entry: Witness,
}

pub(super) const PROFILES: [Profile; 2] = [
    // 2.0.101989
    Profile {
        worker: (
            0x696,
            "0bf4139e995bfd4755e9be2c4335df18c1b7d0e1de32cf6ec01211e5f48c61ad",
        ),
        writer: (
            0x3bd,
            "ca54827c5ca1f5fc096055a38404640f8a8ba1889b9a0ae9c658668bf397416f",
        ),
        lookup: (
            0xa9,
            "aecedb30efc4489b47c2727138fe2f00e6ec640a7cc7850f6814e39ba6ef5adb",
        ),
        factory: (
            0x45d,
            "e027b7c3ace96f0e47c53c74f44123fd91385f96d87153c647616d52bdc45d92",
        ),
        spawn: (
            0xb1,
            "0e8590cb29feb0a3d0ac92430975ef989d3fe5a8876348d910b9111c98c03ec6",
        ),
        entry: (
            0x28f,
            "c9c9f46715fa8d67c72c77d0546781a18651986446db3012f09a9fe5326584bb",
        ),
    },
    // 2.0.102170
    Profile {
        worker: (
            0x696,
            "ebf624c310ea2e94df936e6aec403b6213937305d565bf90fc1e93a74f9692c8",
        ),
        writer: (
            0x3bd,
            "2a6809a75e9bc9c0371cdda198c222bbd560da647b939d32781fb03776e2ad00",
        ),
        lookup: (
            0xa9,
            "f2e622b139bd142a3b6b34d1deb01fee5757ea64181e456df04538804cf9075c",
        ),
        factory: (
            0x45d,
            "d3e17f3e541cceae81d2b992624f828dfe882a7874d9344b5f02808c844eaffb",
        ),
        spawn: (
            0xb1,
            "124f2255fc7776d9455f3cb566e66687348189871673d76fc346af1067a7c1e8",
        ),
        entry: (
            0x28f,
            "cb5266c75a5bc07c73b786910ea6a1537a0e07da0bd1082a479231816557aa18",
        ),
    },
];

fn direct_folder(lines: &[Line], folders: &[usize], api: usize) -> bool {
    lines.windows(6).any(|w| {
        w[0].text == "mov qword ptr [r9],0"
            && w[1].text.starts_with("lea rcx,[")
            && w[1].target.is_some_and(|t| folders.contains(&t))
            && w[2].text == "xor edx,edx"
            && w[3].text == "xor r8d,r8d"
            && w[4].text.starts_with("call qword ptr [")
            && w[4].target == Some(api)
            && w[5].text == "test eax,eax"
    })
}

/// The pinned profile whose worker body this is, as an index into [`PROFILES`].
pub(super) fn worker(
    s: &ReferenceScan<'_, '_>,
    start: usize,
    lines: &[Line],
    folders: &[usize],
    api: usize,
) -> Option<usize> {
    // The client-switch worker has a separate second argument and no fallback.
    if !has(lines, "mov [rbp+38h],rcx")
        || !has(lines, "mov rax,[rbp+38h]")
        || !direct_folder(lines, folders, api)
    {
        return None;
    }
    PROFILES
        .iter()
        .position(|p| pinned(s, start, p.worker.0, p.worker.1).is_some())
}

pub(super) fn writer_lookup(
    s: &ReferenceScan<'_, '_>,
    profile: usize,
    writer: usize,
    folders: &[usize],
    api: usize,
) -> bool {
    let p = &PROFILES[profile];
    pinned(s, writer, p.writer.0, p.writer.1).is_some()
        && pinned_call(s, writer, 0x51, p.lookup.0, p.lookup.1)
            .and_then(|lookup| body(s, lookup))
            .is_some_and(|lines| direct_folder(&lines, folders, api))
}

fn factory(
    s: &ReferenceScan<'_, '_>,
    p: &Profile,
    start: usize,
    packet_drop: usize,
    thread_api: usize,
) -> Option<usize> {
    // The factory allocates 10 words (align 8), then pairs that capture with
    // this vtable in the three-word thread argument. Its failure path releases
    // the same result packet as the invoked callback and uninvoked destructor.
    pinned(s, start, p.factory.0, p.factory.1)?;
    if call_at(s, start + 0x30d)? != packet_drop {
        return None;
    }
    let spawn = pinned_call(s, start, 0x2e2, p.spawn.0, p.spawn.1)?;
    let lines = body(s, spawn)?;
    let entry = lines
        .iter()
        .find(|line| line.addr == spawn + 0x2c && line.text.starts_with("lea r8,["))?
        .target?;
    pinned(s, entry, p.entry.0, p.entry.1)?;
    (has(&body(s, entry)?, "call qword ptr [rdi+18h]")
        && has(&lines, "mov r9,rbx")
        && calls(&lines).any(|target| target == thread_api))
    .then_some(start)
}

pub(super) fn site(
    s: &ReferenceScan<'_, '_>,
    profile: usize,
    wrapper: usize,
    call: usize,
    worker: usize,
    writer: usize,
    thread_api: usize,
) -> Option<SendTo> {
    // From [rbp+C0], move 16+16+8 bytes to [rbp-10], clear the [rbp+CF] ownership
    // flag, and pass that local by RCX. After the call, overwrite RAX before
    // use, store unit in the packet at capture+48, then release its strong ref.
    pinned(
        s,
        wrapper,
        0x171,
        "e4c08eaaac70ee8b93f3666a1e4d37d609e8b0470b44f8330d0d3ec59c054ae0",
    )?;
    if call != wrapper + 0xc9 || call_at(s, call)? != worker || call_at(s, worker + 0x9c)? != writer
    {
        return None;
    }
    let packet_drop = pinned_call(
        s,
        wrapper,
        0x15d,
        0x4f,
        "aa857b8536a1cbbb5e0555541539814c621b6b79722893566f6a1e051f240e1a",
    )?;
    let payload_drop = pinned_call(
        s,
        worker,
        0x536,
        0x2a,
        "2b5f0f8f2e059718fdf0d0865ea5a34a4ac5f66ceb37be76464eb9e76856c0e9",
    )?;
    let slots = s.pointers_to(wrapper);
    let [slot] = slots.as_slice() else {
        return None;
    };
    let table = slot.checked_sub(24)?;
    if s.read_usize(table + 8)? != 0x50
        || s.read_usize(table + 16)? != 8
        || s.read_usize(table + 24)? != wrapper
    {
        return None;
    }
    let drop = s.read_usize(table)?;
    pinned(
        s,
        drop,
        0x50,
        "9b19018294aad942c03593911dc0cc31a8d8a74181a2a8d3ffea9f9ad10a39d7",
    )?;
    if call_at(s, drop + 0x16)? != payload_drop
        || x86::jump_target(s, s.read(drop + 0x45, 5)?, drop + 0x45)? != packet_drop
    {
        return None;
    }
    let mut factories = Vec::new();
    for r in s.code_refs(table..table + 1) {
        if r.function.checked_add(0x29e) == Some(r.line.addr)
            && r.line.target == Some(table)
            && r.line.text.starts_with("lea rax,[")
            && let Some(f) = factory(s, &PROFILES[profile], r.function, packet_drop, thread_api)
        {
            factories.push(f);
        }
    }
    let thread_factory = unique(factories, "direct unit worker factory").ok()?;
    Some(SendTo {
        call,
        worker,
        writer,
        thread_factory,
    })
}
