//! Canonical current Message membership and the source-proved Sent predicate.
//! Discovery only. Other native status bytes are deliberately kept opaque.
use serde::{Deserialize, Serialize};
use super::Metadata as Store;
use crate::{
    context_menu_official_locators::Metadata as Menu,
    gateway_dispatch_locators,
    message_actions::official_locators::{Metadata as Reply, SnapshotAbi},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{self, Line};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub lookup: usize,
    pub status: usize,
    pub clone: usize,
    pub drop: usize,
    pub bytes: usize,
    pub alignment: usize,
    pub message_id: usize,
    pub channel_id: usize,
    pub sent: u8,
    pub create: usize,
    pub flags: usize,
    pub server_wrapper: usize,
    pub server_writer: usize,
    pub status_scan: usize,
    pub sent_writes: [usize; 2],
}

const DISPATCHER: &str = "7b7b97ae2a0fd4e22b7754d5d87a73142ba229ecd89fdd47f498e2c3aceba338";

fn fail(s: &str) -> String {
    format!("official canonical Message: {s}")
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, cap: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(at)?;
    (a == at && b > a && b - a <= cap)
        .then(|| x86::disasm(s.read(a, b - a).unwrap(), a, usize::MAX))
}
fn leaf(s: &ReferenceScan<'_, '_>, at: usize, cap: usize) -> Option<Vec<Line>> {
    if !s.is_code(at) {
        return None;
    }
    let mut b = x86::disasm(s.read(at, cap)?, at, usize::MAX);
    let end = b.iter().position(|l| l.text == "ret")?;
    b.truncate(end + 1);
    Some(b)
}
fn calls(b: &[Line]) -> Vec<usize> {
    b.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn seq(b: &[Line], xs: &[&str]) -> Option<usize> {
    let mut found = b
        .windows(xs.len())
        .enumerate()
        .filter(|(_, w)| {
            w.iter().zip(xs).all(|(l, x)| match *x {
                "$call" => l.text.starts_with("call ") && l.target.is_some(),
                "$je" => l.text.starts_with("je ") && l.target.is_some(),
                "$jne" => l.text.starts_with("jne ") && l.target.is_some(),
                "$jmp" => l.text.starts_with("jmp ") && l.target.is_some(),
                "$lea" => l.text.starts_with("lea ") && l.target.is_some(),
                _ => l.text == *x,
            })
        })
        .map(|(i, _)| i);
    let i = found.next()?;
    found.next().is_none().then_some(i)
}
fn has(b: &[Line], x: &str) -> bool {
    b.iter().any(|l| l.text == x)
}
fn immutable(b: &[Line]) -> bool {
    !b.iter().any(|l| {
        let Some((op, args)) = l.text.split_once(' ') else {
            return false;
        };
        let dst = args.split(',').next().unwrap_or_default();
        ((op.starts_with("mov")
            || op.starts_with("set")
            || matches!(
                op,
                "inc" | "dec" | "add" | "sub" | "and" | "or" | "xor" | "xchg" | "cmpxchg"
            ))
            && dst.contains('[')
            && !dst.contains("[rsp"))
            || op == "lock"
            || matches!(op, "syscall" | "sysenter" | "int")
    })
}
fn getter(s: &ReferenceScan<'_, '_>, b: &[Line]) -> Option<()> {
    if !immutable(b) || calls(b).len() != 3 {
        return None;
    }
    seq(
        b,
        &[
            "mov [rsp+28h],rdx",
            "cmp qword ptr [rcx+0AB00h],0",
            "$je",
            "mov rsi,r8",
            "lea rax,[rcx+0AB08h]",
            "lea rdi,[rsp+28h]",
            "mov r14,rcx",
            "mov rcx,rax",
            "mov rdx,rdi",
            "$call",
        ],
    )?;
    seq(b, &["mov rbx,[r14+0AAE8h]", "mov r14,[r14+0AAF0h]"])?;
    seq(
        b,
        &[
            "neg rcx",
            "imul rbp,rcx,2A8h",
            "lea rdx,[rbx+rbp]",
            "add rdx,0FFFFFFFFFFFFFD58h",
            "mov rcx,rdi",
            "$call",
        ],
    )?;
    for (load, step) in [
        ("mov rcx,[rdx+r9-10h]", "add r9,0FFFFFFFFFFFFFFF0h"),
        ("mov rcx,[rdx+r8-10h]", "add r8,0FFFFFFFFFFFFFFF0h"),
    ] {
        seq(b, &[load, "cmp [rcx+1F8h],rsi", "$je", step])?;
    }
    seq(b, &["add rcx,10h", "mov rax,rcx"])?;
    seq(b, &["xor ecx,ecx", "$jmp"])?;
    seq(
        b,
        &[
            "add rax,[rbx-118h]",
            "mov r8,[rbx-128h]",
            "xor ecx,ecx",
            "cmp rax,r8",
        ],
    )?;
    let c = calls(b);
    let h = leaf(s, c[0], 32)?;
    if h.len() != 6
        || h[0].text != "mov rax,[rdx]"
        || h[1].text != "xor rax,[rcx]"
        || !h[2].text.starts_with("mov rcx,[")
        || h[2].target.is_none()
        || h[3].text != "mul qword ptr [rcx]"
        || h[4].text != "xor rax,rdx"
    {
        return None;
    }
    if leaf(s, c[1], 16)?.iter().map(|l| l.text.as_str()).ne([
        "mov rax,[rcx]",
        "cmp rax,[rdx]",
        "sete al",
        "ret",
    ]) {
        return None;
    }
    if leaf(s, c[2], 16)?
        .iter()
        .map(|l| l.text.as_str())
        .ne(["xor eax,eax", "mov rdx,rcx", "ret"])
    {
        return None;
    }
    Some(())
}
fn status(s: &ReferenceScan<'_, '_>, b: &[Line], get: &[Line]) -> Option<usize> {
    if !immutable(b) || calls(b).len() != 4 {
        return None;
    }
    seq(
        b,
        &[
            "cmp qword ptr [rcx+0AB00h],0",
            "$je",
            "mov rsi,rdx",
            "mov rdi,rcx",
            "lea rbx,[rdx+1F0h]",
            "add rcx,0AB08h",
            "mov rdx,rbx",
            "$call",
        ],
    )?;
    seq(b, &["mov r12,[rdi+0AAE8h]", "mov rbp,[rdi+0AAF0h]"])?;
    seq(
        b,
        &[
            "neg rax",
            "imul r13,rax,2A8h",
            "lea rdx,[rcx+r13]",
            "add rdx,0FFFFFFFFFFFFFD58h",
            "mov rcx,rbx",
            "$call",
        ],
    )?;
    let pair = seq(
        b,
        &[
            "lea rdx,[r12+r13]",
            "add rdx,0FFFFFFFFFFFFFED8h",
            "lea rdi,[rsp+30h]",
            "mov rcx,rdi",
            "$call",
            "mov rcx,rdi",
            "mov rdx,rsi",
            "$call",
            "test rax,rax",
            "$je",
            "mov al,[rax+8]",
            "$jmp",
            "xor eax,eax",
        ],
    )?;
    let c = calls(b);
    let g = calls(get);
    if c[..2] != g[..2] {
        return None;
    }
    let view = body(s, c[2], 256)?;
    seq(
        &view,
        &[
            "mov rdi,rdx",
            "mov rsi,rcx",
            "mov rcx,[rdx+18h]",
            "$lea",
            "$call",
            "sub rdx,rax",
        ],
    )?;
    if calls(&view).as_slice() != [g[2]] {
        return None;
    }
    seq(
        &view,
        &[
            "mov rdx,[rdi+8]",
            "shl rax,4",
            "add rax,rdx",
            "shl rcx,4",
            "add rcx,rdx",
            "shl r8,4",
            "add r8,rdx",
            "mov [rsi],rax",
            "mov [rsi+8],rcx",
            "mov [rsi+10h],rdx",
            "mov [rsi+18h],r8",
        ],
    )?;
    let find = body(s, c[3], 128)?;
    let f = seq(
        &find,
        &[
            "add rcx,10h",
            "mov rdx,rax",
            "$call",
            "test rax,rax",
            "$jne",
            "lea rdx,[rsp+28h]",
            "mov rcx,rsi",
            "$call",
        ],
    )?;
    let scan = find[f + 2].target?;
    if find[f + 7].target != Some(scan) {
        return None;
    }
    let scan_body = leaf(s, scan, 128)?;
    if scan_body.iter().map(|l| l.text.as_str()).take(3).ne([
        "mov r9,[rcx]",
        "mov r8,[rcx+8]",
        "mov rdx,[rdx]",
    ]) {
        return None;
    }
    seq(
        &scan_body,
        &[
            "mov [rcx+8],r8",
            "mov r10,[r8]",
            "mov r10,[r10+1F8h]",
            "add r8,0FFFFFFFFFFFFFFF0h",
            "cmp r10,[rdx+1E8h]",
            "$jne",
            "add r8,10h",
            "mov rax,r8",
            "ret",
        ],
    )?;
    if b[pair + 9].target != Some(b[pair + 12].addr) {
        return None;
    }
    Some(scan)
}
/// Inputs must be the independently located current menu, Reply and clean Store profiles.
/// Metadata never publishes a service and cannot substitute for the enclosing UI/Store lease.
pub fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    menu: &Menu,
    reply: &Reply,
    store: &Store,
) -> Result<Metadata, String> {
    if x86::Abi::of(s) != x86::Abi::Win64
        || s.pointer_width != 8
        || reply.snapshot.bytes != 0x2b0
        || reply.snapshot.align != 16
        || reply.snapshot.none_tag != 2
        || reply.facts.message_id != 0x1e8
        || reply.facts.channel_id != 0x1f0
    {
        return Err(fail("current Message owner/layout required"));
    }
    if reply.snapshot.abi == SnapshotAbi::ViewApp {
        return locate_current_membership(s, menu, reply, store);
    }
    let owner = body(s, reply.dispatcher, 0x1000).ok_or_else(|| fail("owned Message caller"))?;
    let snapshot = owner
        .iter()
        .position(|l| l.text.starts_with("call ") && l.target == Some(reply.snapshot.getter))
        .ok_or_else(|| fail("same snapshot caller"))?;
    let post = &owner[snapshot + 1..owner.len().min(snapshot + 21)];
    if calls(post).first().copied() != Some(reply.snapshot.drop)
        || !has(post, "mov ecx,2B0h")
        || !has(post, "rep movsb [rdi],[rsi]")
        || calls(&body(s, reply.snapshot.entry, 256).ok_or_else(|| fail("same snapshot entry"))?)
            .last()
            .copied()
            != Some(reply.snapshot.clone)
    {
        return Err(fail("canonical and snapshot Message owner disagree"));
    }
    let create = gateway_dispatch_locators::locate_gateway_create(s)?.handler;
    let source = body(s, create, 0x6000).ok_or_else(|| fail("source MESSAGE_CREATE body"))?;
    let choices = calls(&source)
        .into_iter()
        .filter(|&f| body(s, f, 1024).is_some_and(|b| getter(s, &b).is_some()))
        .collect::<std::collections::BTreeSet<_>>();
    let choices = choices.into_iter().collect::<Vec<_>>();
    let [lookup] = choices.as_slice() else {
        return Err(fail("canonical membership getter ambiguous"));
    };
    let lookup = *lookup;
    let get = body(s, lookup, 1024).unwrap();
    // The genuine gateway handler supplies incoming channel and message IDs to this getter.
    let membership = source
        .windows(6)
        .enumerate()
        .find(|(_, w)| {
            w[0].text == "mov rcx,rbx"
                && w[1].text == "mov rdx,r14"
                && w[2].target == Some(lookup)
                && w[2].text.starts_with("call ")
                && w[3].text == "nop"
                && w[4].text == "test rax,rax"
                && w[5].text.starts_with("jne ")
        })
        .map(|(i, _)| i)
        .ok_or_else(|| fail("gateway membership call"))?;
    if !has(&source[..membership], "mov r8,[rbp+0A78h]")
        || !has(&source[..membership], "mov r14,[rbp+0A80h]")
    {
        return Err(fail("source Message ID/channel forwarding"));
    }
    body(s, menu.build, 0x4000).ok_or_else(|| fail("same native menu source"))?;
    let mut statuses = Vec::new();
    // The semantic Channel getter is independently rooted in the clean Store
    // profile. Its native Message-policy caller supplies the same State and
    // Message channel field. Require that caller's own typed read wrapper too.
    let candidates = s
        .code_refs(store.channel_lookup..store.channel_lookup + 1)
        .into_iter()
        .map(|r| r.function)
        .collect::<std::collections::BTreeSet<_>>();
    for flags in candidates {
        let Some(b) = body(s, flags, 2048) else {
            continue;
        };
        if !has(&b, "mov rdi,r8")
            || !has(&b, "mov r12,rdx")
            || !calls(&b).contains(&store.channel_lookup)
            || !has(&b, "lea rdx,[rdi+1F0h]")
        {
            continue;
        }
        if !s.code_refs(flags..flags + 1).into_iter().any(|r| {
            body(s, r.function, 256).is_some_and(|w| {
                calls(&w).contains(&store.read_wrapper)
                    && has(&w, "mov r8,[rsi+70h]")
                    && has(&w, "add rdx,10h")
            })
        }) {
            continue;
        }
        for f in calls(&b) {
            let Some(st) = body(s, f, 512) else { continue };
            if let Some(scan) = status(s, &st, &get) {
                statuses.push((flags, f, scan));
            }
        }
    }
    statuses.sort_unstable();
    statuses.dedup();
    let [(flags, status, status_scan)] = statuses.as_slice() else {
        return Err(fail("source native status consumer ambiguous"));
    };
    let mut writers = Vec::new();
    for wrapper in calls(&source) {
        let Some(w) = body(s, wrapper, 512) else {
            continue;
        };
        if !calls(&w).contains(&reply.snapshot.clone) {
            continue;
        }
        let Some(i) = seq(
            &w,
            &[
                "mov rcx,rsi",
                "mov rdx,rdi",
                "mov r8,rbx",
                "mov r9b,1",
                "$call",
            ],
        ) else {
            continue;
        };
        let core = w[i + 4].target.unwrap();
        let Some(b) = body(s, core, 0x2000) else {
            continue;
        };
        if !has(&b, "mov r15,[r8+1E8h]")
            || !has(&b, "mov rcx,[rdx+190h]")
            || !has(&b, "cmp [r10+1F8h],r15")
            || !has(&b, "cmp [rdx+1F8h],r15")
        {
            continue;
        }
        let replacements = b
            .windows(4)
            .filter(|w| {
                w[0].text == "mov rcx,[rbp+518h]"
                    && w[1].text == "mov [rcx],rax"
                    && w[2].text == "mov byte ptr [rcx+8],0"
            })
            .map(|w| w[2].addr)
            .collect::<Vec<_>>();
        if replacements.len() == 2 && has(&b, "mov rcx,[rdi+180h]") && has(&b, "shl rax,4") {
            writers.push((wrapper, core, [replacements[0], replacements[1]]));
        }
    }
    writers.sort_unstable();
    writers.dedup();
    let [(server_wrapper, server_writer, sent_writes)] = writers.as_slice() else {
        return Err(fail("server Message Sent writer ambiguous"));
    };
    Ok(Metadata {
        lookup,
        status: *status,
        clone: reply.snapshot.clone,
        drop: reply.snapshot.drop,
        bytes: reply.snapshot.bytes,
        alignment: reply.snapshot.align,
        message_id: reply.facts.message_id,
        channel_id: reply.facts.channel_id,
        sent: 0,
        create,
        flags: *flags,
        server_wrapper: *server_wrapper,
        server_writer: *server_writer,
        status_scan: *status_scan,
        sent_writes: *sent_writes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::{Image, Segment};
    use std::borrow::Cow;
    fn changed<'a>(image: &'a Image<'a>, at: usize) -> Image<'a> {
        Image {
            path: image.path.clone(),
            build_id: None,
            segments: image
                .segments
                .iter()
                .map(|s| Segment {
                    addr: s.addr,
                    bytes: if s.contains(at) {
                        let mut b = s.bytes.to_vec();
                        b[at - s.addr] ^= 1;
                        Cow::Owned(b)
                    } else {
                        Cow::Borrowed(s.bytes.as_ref())
                    },
                    executable: s.executable,
                    writable: s.writable,
                })
                .collect(),
            eh_frame_hdr: image.eh_frame_hdr,
            arm_exidx: image.arm_exidx,
            pdata: image.pdata,
            pointer_width: image.pointer_width,
        }
    }
    #[test]
    #[ignore = "requires explicit EMBERCORD_OFFLINE_PHOENIX current public executable"]
    fn canonical_membership_sent_writer_and_snapshot_owner_are_required() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit immutable fixture");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let scan = ReferenceScan::new(image);
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let contribution =
            crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                .unwrap();
        let reply =
            crate::message_actions::official_locators::locate_scanned(&scan, &menu, &contribution)
                .unwrap();
        let store = super::super::locate_scanned(&scan, &reply).unwrap();
        let m = locate_scanned(&scan, &menu, &reply, &store).unwrap();
        assert_eq!(
            (m.clone, m.drop, m.bytes, m.alignment),
            (reply.snapshot.clone, reply.snapshot.drop, 0x2b0, 16)
        );
        let mut legacy = reply;
        legacy.snapshot.bytes = 0x2a0;
        assert!(locate_scanned(&scan, &menu, &legacy, &store).is_err());
        let mut wrong_owner = reply;
        wrong_owner.snapshot.drop ^= 1;
        assert!(locate_scanned(&scan, &menu, &wrong_owner, &store).is_err());
        let get = body(&scan, m.lookup, 1024).unwrap();
        let member = get.iter().find(|l| l.text == "cmp [rcx+1F8h],rsi").unwrap();
        let sent = x86::disasm(
            image.read(m.sent_writes[0], 8).unwrap(),
            m.sent_writes[0],
            1,
        )
        .remove(0);
        let (tuple, identity_instruction) = if reply.snapshot.abi == SnapshotAbi::ViewApp {
            (
                body(&scan, m.status_scan, 512).unwrap(),
                "cmp [r10+1F8h],rdx",
            )
        } else {
            (
                leaf(&scan, m.status_scan, 128).unwrap(),
                "cmp r10,[rdx+1E8h]",
            )
        };
        let identity = tuple
            .iter()
            .find(|l| l.text == identity_instruction)
            .unwrap();
        let mut edits = Vec::new();
        for (line, immediate, label) in [
            (member, false, "canonical Arc identity"),
            (&sent, true, "server Sent writer"),
            (identity, false, "status and membership identity"),
        ] {
            let mut decoder = iced_x86::Decoder::with_ip(
                64,
                image.read(line.addr, line.len).unwrap(),
                line.addr as u64,
                iced_x86::DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            let offsets = decoder.get_constant_offsets(&instruction);
            let field = if immediate {
                offsets.immediate_offset()
            } else {
                offsets.displacement_offset()
            };
            assert_ne!(field, 0, "{label}");
            edits.push((line.addr + field, label));
        }
        if reply.snapshot.abi == SnapshotAbi::ViewApp {
            edits.extend([
                (m.create, "typed MESSAGE_CREATE source"),
                (calls(&get)[0], "borrowed Message channel helper"),
                (reply.dispatcher, "ViewApp snapshot move and disposal"),
                (m.sent_writes[1], "second server Sent writer"),
            ]);
        }
        println!("actual canonical Message ownership {m:#x?}");
        drop(scan);
        for (at, label) in edits {
            let altered = changed(image, at);
            let result = locate_scanned(&ReferenceScan::new(&altered), &menu, &reply, &store);
            assert!(result.is_err(), "{label}");
            println!("{label}: {}", result.unwrap_err());
        }
    }
}

fn checked_body(s: &ReferenceScan<'_, '_>, entry: usize, digest: &str) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(entry)?;
    if a != entry
        || b <= a
        || b - a > 0x6000
        || embercord_core::install::sha256(s.read(a, b - a)?) != digest
    {
        return None;
    }
    body(s, entry, 0x6000)
}

fn checked_call(
    s: &ReferenceScan<'_, '_>,
    from: &[Line],
    digest: &str,
    why: &str,
) -> Result<(usize, Vec<Line>), String> {
    let mut candidates = calls(from)
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter_map(|f| Some((f, checked_body(s, f, digest)?)));
    let found = candidates.next().ok_or_else(|| fail(why))?;
    if candidates.next().is_some() {
        return Err(fail(why));
    }
    Ok(found)
}

/// 2.0.102170 bodies of the same functions, keyed by the 2.0.101989 digest
/// they replace. Every size, offset and instruction check is unchanged.
const PHOENIX_102170: &[(&str, &str)] = &[
    (
        "7b7b97ae2a0fd4e22b7754d5d87a73142ba229ecd89fdd47f498e2c3aceba338",
        "863cab4b13c86f182068d253bfd0da985ffdde2a7cb53b0833b26a701099586e",
    ), // ordinary dispatcher
    (
        "1185fe2f8ead72daa0b829b953aabf9c26f84aca75ecd04fc025e48620738b5e",
        "011b487dc8025a83a33919cb16bff22c28473509b28c46f754e5f33dbf6f47f4",
    ), // complete Message copy
    (
        "c6737c8282ff084a32f0aafc276565b05cba3941470a6f831a77b3cd4471ecbd",
        "b34126b94b4845caa66f93fe85f8194c7dec9e054ef3b32d09a8194340aea428",
    ), // snapshot entry
    (
        "aec5a4b98ce52184a938d7ed72870effa04f6902d706bd2b900cecf5eeb9b692",
        "f01a74ca29a14998e400c7667b951e05b606d968de25b87227b18ac529702716",
    ), // MESSAGE_CREATE State follow-up
    (
        "1dd22371e496d6f5198bd94c699d58bf0a3b3ad1b37ee3141763a1cc175a49e6",
        "9e0f930e3ccf339fb3aa61df33aeb6c7aec46cb6ef4691ce96527d684a224588",
    ), // immutable membership lookup
    (
        "a5b3efdfc20afed74086b98ff73239418889b1eb5b5fbf2732c1bd17c379c676",
        "4a101a99d1da208283f78b634616c31e3d0a0fc219edc63d4ffc514c7bed3317",
    ), // typed Message status consumer
    (
        "42d4835a391691c62b1eef3c19788c7c25bc06fb7cb10287e3d6b1293eee81b3",
        "1f6fa1f9a5c4dfe3ef173f9dcc2208d484298fe713548446d3ea70c02733725e",
    ), // clean Store read
    (
        "8fbc5e3fcf73bdd098f7773ce83670aebb1d444f055070ea5976b0f24dca70f3",
        "06b03f3cddc5416516d2cd0ed3bf43f6bcf7da570c0504d2c562fbe8c734673d",
    ), // Store guard release
    (
        "205c3499f756a6e629c36fbfa75531a2cffbc6690e6e750ee826f21c7a05821e",
        "b3f8a7723ccf628650edf2a2f2f1edb18b5f20496b3a3f700ec224ae07f6b588",
    ), // immutable Message status
    (
        "225e3ba4c8088966e453ba6219c43e887b5aafc0b91390af00ad72eb6b428640",
        "fe5992d06ec3c07bb259ca46a5b6ebb016d1ddbac325fa68199cd10ae4a7e0ba",
    ), // Message ring view
    (
        "8c5610811b4813cd100430418eb64fda952ed6b2198233506d8512becf78ccef",
        "a1ce08c946623551c91431cac32e430c157e0b8c280b3d7dfb403935012b231f",
    ), // server Message Sent writer
];

fn pick(profile: &[(&str, &'static str)], digest: &'static str) -> &'static str {
    profile
        .iter()
        .find_map(|&(old, new)| (old == digest).then_some(new))
        .unwrap_or(digest)
}

fn locate_current_membership(
    s: &ReferenceScan<'_, '_>,
    menu: &Menu,
    reply: &Reply,
    store: &Store,
) -> Result<Metadata, String> {
    // The pinned ordinary dispatcher names the build.
    let newer = checked_body(s, reply.dispatcher, pick(PHOENIX_102170, DISPATCHER)).is_some();
    let p: &[(&str, &str)] = if newer { PHOENIX_102170 } else { &[] };
    let owner = checked_body(
        s,
        reply.dispatcher,
        pick(p, DISPATCHER),
    )
    .ok_or_else(|| fail("current ViewApp snapshot caller"))?;
    let snapshot = seq(
        &owner,
        &[
            "lea rcx,[rbp-50h]",
            "mov rdx,r15",
            "mov r8,rdi",
            "$call",
            "nop",
            "cmp dword ptr [rbp-50h],2",
            "$je",
            "lea rbx,[rbp+260h]",
            "lea rdx,[rbp-50h]",
            "mov r8d,2B0h",
            "mov rcx,rbx",
            "$call",
        ],
    )
    .ok_or_else(|| fail("current ViewApp snapshot move"))?;
    let drop = seq(
        &owner[snapshot + 12..],
        &[
            "mov rax,[rbx+1D0h]",
            "mov r15,[rax+38h]",
            "mov rcx,rbx",
            "$call",
        ],
    )
    .and_then(|i| owner[snapshot + 15 + i].target);
    let copy = owner[snapshot + 11]
        .target
        .filter(|&f| {
            checked_body(
                s,
                f,
                pick(p, "1185fe2f8ead72daa0b829b953aabf9c26f84aca75ecd04fc025e48620738b5e"),
            )
            .is_some()
        })
        .ok_or_else(|| fail("current complete Message copy"))?;
    if owner[snapshot + 3].target != Some(reply.snapshot.getter)
        || drop != Some(reply.snapshot.drop)
        || reply.snapshot.entry != reply.snapshot.getter
        || body(s, menu.build, 0x4000).is_none()
    {
        return Err(fail("current ViewApp snapshot owner or menu disagrees"));
    }
    let entry = checked_body(
        s,
        reply.snapshot.entry,
        pick(p, "c6737c8282ff084a32f0aafc276565b05cba3941470a6f831a77b3cd4471ecbd"),
    )
    .ok_or_else(|| fail("current ViewApp snapshot entry"))?;
    let snapshot_clone = seq(
        &entry,
        &["mov rdx,[r8+7F0h]", "add rdx,10h", "mov rcx,rsi", "$call"],
    )
    .and_then(|i| entry[i + 3].target);
    if snapshot_clone != Some(reply.snapshot.clone) {
        return Err(fail("current ViewApp snapshot clone disagrees"));
    }

    let create = gateway_dispatch_locators::locate_current_membership_source(s)?;
    let source = body(s, create, 0x6000).ok_or_else(|| fail("current MESSAGE_CREATE body"))?;
    let (followup, owned_call) = checked_call(
        s,
        &source,
        pick(p, "aec5a4b98ce52184a938d7ed72870effa04f6902d706bd2b900cecf5eeb9b692"),
        "current MESSAGE_CREATE typed lookup caller",
    )?;
    let (lookup, get) = checked_call(
        s,
        &owned_call,
        pick(p, "1dd22371e496d6f5198bd94c699d58bf0a3b3ad1b37ee3141763a1cc175a49e6"),
        "current immutable Message membership lookup",
    )?;
    let typed_lookup = seq(
        &owned_call,
        &[
            "mov r8,[rdi+1E8h]",
            "mov rcx,r13",
            "mov rdx,r14",
            "$call",
            "test rax,rax",
            "$je",
        ],
    )
    .and_then(|i| owned_call[i + 3].target);
    let channel_flow = seq(
        &owned_call,
        &["mov r14,[rdi+1F0h]", "mov rcx,r13", "mov rdx,r14", "$call"],
    );
    let state_flow = seq(
        &source,
        &[
            "lea rdx,[rbp+0D10h]",
            "mov rcx,rbx",
            "mov r8,r13",
            "$call",
            "nop",
        ],
    )
    .and_then(|i| source[i + 3].target);
    if typed_lookup != Some(lookup)
        || channel_flow.is_none()
        || state_flow != Some(followup)
        || !immutable(&get)
    {
        return Err(fail(
            "current Message State, channel or Message ID lookup forwarding",
        ));
    }

    let flags = s
        .code_refs(store.channel_lookup..store.channel_lookup + 1)
        .into_iter()
        .map(|r| r.function)
        .collect::<std::collections::BTreeSet<_>>();
    let flags = flags
        .into_iter()
        .filter_map(|f| {
            Some((
                f,
                checked_body(
                    s,
                    f,
                    pick(p, "a5b3efdfc20afed74086b98ff73239418889b1eb5b5fbf2732c1bd17c379c676"),
                )?,
            ))
        })
        .collect::<Vec<_>>();
    let [(flags, flags_body)] = flags.as_slice() else {
        return Err(fail("current typed Message status consumer"));
    };
    let clean_read = s.code_refs(*flags..*flags + 1).into_iter().any(|r| {
        checked_body(
            s,
            r.function,
            pick(p, "42d4835a391691c62b1eef3c19788c7c25bc06fb7cb10287e3d6b1293eee81b3"),
        )
        .is_some_and(|b| matches!(calls(&b).as_slice(), [reader, flags_call, release]
                if *reader == store.read_wrapper && *flags_call == *flags
                  && checked_body(s, *release, pick(p, "8fbc5e3fcf73bdd098f7773ce83670aebb1d444f055070ea5976b0f24dca70f3")).is_some()))
    });
    let (status, status_body) = checked_call(
        s,
        flags_body,
        pick(p, "205c3499f756a6e629c36fbfa75531a2cffbc6690e6e750ee826f21c7a05821e"),
        "current immutable Message status",
    )?;
    let (view, view_body) = checked_call(
        s,
        &status_body,
        pick(p, "225e3ba4c8088966e453ba6219c43e887b5aafc0b91390af00ad72eb6b428640"),
        "current Message ring view",
    )?;
    let hash_and_key = calls(&get);
    let [hash, key, ring] = hash_and_key.as_slice() else {
        return Err(fail("current Message map lookup helpers"));
    };
    let hash = leaf(s, *hash, 32).ok_or_else(|| fail("current Message channel hash input"))?;
    let key = leaf(s, *key, 16).ok_or_else(|| fail("current Message channel equality"))?;
    let ring = leaf(s, *ring, 16).ok_or_else(|| fail("current Message ring bounds input"))?;
    if hash.len() != 6
        || hash[0].text != "mov rax,rcx"
        || hash[1].text != "xor rax,[rdx]"
        || !hash[2].text.starts_with("mov rcx,[")
        || hash[2].target.is_none()
        || hash[3].text != "mul qword ptr [rcx]"
        || hash[4].text != "xor rax,rdx"
        || key.iter().map(|l| l.text.as_str()).ne([
            "mov rax,[rcx]",
            "cmp rax,[rdx]",
            "sete al",
            "ret",
        ])
        || ring
            .iter()
            .map(|l| l.text.as_str())
            .ne(["xor eax,eax", "mov rdx,rcx", "ret"])
    {
        return Err(fail("current Message map and ring helpers changed"));
    }
    let status_calls = calls(&status_body);
    if !clean_read
        || store.channels != 0x3af0
        || store.state_offset != 0x10
        || !immutable(&status_body)
        || hash_and_key.len() != 3
        || status_calls.len() != 3
        || status_calls[..2] != hash_and_key[..2]
        || status_calls[2] != view
        || calls(&view_body) != [hash_and_key[2]]
        || !has(&status_body, "mov al,[rax-8]")
    {
        return Err(fail(
            "current clean Store lease or Message ring status disagrees",
        ));
    }

    // The full writer consumes a cloned complete Message in both native
    // replacements. The 16-byte ring slot contains the Arc then the Sent byte.
    let (writer, writes) = checked_call(
        s,
        &source,
        pick(p, "8c5610811b4813cd100430418eb64fda952ed6b2198233506d8512becf78ccef"),
        "current server Message Sent writer",
    )?;
    let sent_writes = writes
        .windows(3)
        .filter(|w| {
            w[0].text == "mov rcx,[rbp+518h]"
                && w[1].text == "mov [rcx],rax"
                && w[2].text == "mov byte ptr [rcx+8],0"
        })
        .map(|w| w[2].addr)
        .collect::<Vec<_>>();
    let [sent_a, sent_b] = sent_writes.as_slice() else {
        return Err(fail("current native Sent status writes changed"));
    };
    let forwards_complete_message = |value| {
        let extent = "mov r8d,2B0h";
        seq(&source, &["lea rdx,[rbp+9B8h]", extent, value, "$call"])
            .is_some_and(|i| source[i + 3].target == Some(copy))
    };
    let first = seq(
        &source,
        &[
            "lea rcx,[rbp+708h]",
            "mov rdx,r14",
            "mov r8,r15",
            "mov r9b,1",
            "$call",
        ],
    )
    .and_then(|i| source[i + 4].target);
    let second = seq(
        &source,
        &[
            "lea rcx,[rbp+708h]",
            "mov rdx,rsi",
            "mov r8,r12",
            "movzx r9d,byte ptr [rbp+1360h]",
            "$call",
        ],
    )
    .and_then(|i| source[i + 4].target);
    if first != Some(writer)
        || second != Some(writer)
        || !forwards_complete_message("mov rcx,r15")
        || !forwards_complete_message("mov rcx,r12")
        || !calls(&source).contains(&reply.snapshot.clone)
        || !has(&writes, "mov r12,[r8+1E8h]")
    {
        return Err(fail(
            "current server Message clone and status ownership disagree",
        ));
    }

    Ok(Metadata {
        lookup,
        status,
        clone: reply.snapshot.clone,
        drop: reply.snapshot.drop,
        bytes: reply.snapshot.bytes,
        alignment: reply.snapshot.align,
        message_id: reply.facts.message_id,
        channel_id: reply.facts.channel_id,
        sent: 0,
        create,
        flags: *flags,
        server_wrapper: create,
        server_writer: writer,
        status_scan: status,
        sent_writes: [*sent_a, *sent_b],
    })
}

