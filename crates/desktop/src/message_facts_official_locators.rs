//! Read-only current Message identity/reply-policy projection. Serializers are
//! source evidence only: no native function or legacy Value ABI is invoked.
use serde::{Deserialize, Serialize};
use crate::{
    context_menu_official_locators::SelectedMessage,
    message_actions::official_locators::{
        FactsLayout, Metadata as Reply, ReplyAbi, Snapshot, paired_drop,
    },
    native_layout_read::pinned,
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{self, Line};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub snapshot: Snapshot,
    pub identity: FactsLayout,
    pub kind_offset: usize,
    pub flags_offset: usize,
    pub debug_fields: usize,
    pub serialized_fields: usize,
    pub kind_serializer: usize,
    pub flags_serializer: usize,
    pub kind_writer: usize,
    pub flags_writer: usize,
    pub kind_number: usize,
    pub flags_number: usize,
    pub decimal_pairs: usize,
    pub kind_witness: usize,
    pub flags_witness: usize,
}
fn fail(s: &str) -> String {
    format!("official Message reply facts: {s}")
}
fn one(mut xs: Vec<usize>, why: &str) -> Result<usize, String> {
    xs.sort_unstable();
    xs.dedup();
    match xs.as_slice() {
        [x] => Ok(*x),
        _ => Err(fail(why)),
    }
}
fn body(s: &ReferenceScan<'_, '_>, f: usize, cap: usize) -> Result<Vec<Line>, String> {
    let (a, b) = s
        .function_bounds(f)
        .ok_or_else(|| fail("unwind owner absent"))?;
    if a != f || b <= a || b - a > cap || !s.is_code(f) {
        return Err(fail("function ownership/size"));
    }
    Ok(x86::disasm(
        s.read(a, b - a).ok_or_else(|| fail("body absent"))?,
        a,
        usize::MAX,
    ))
}
fn need(b: &[Line], xs: &[&str], why: &str) -> Result<(), String> {
    if xs.iter().all(|x| b.iter().any(|l| l.text == *x)) {
        Ok(())
    } else {
        Err(fail(why))
    }
}
fn sequence(b: &[Line], xs: &[&str], why: &str) -> Result<usize, String> {
    one(
        b.windows(xs.len())
            .filter(|w| w.iter().zip(xs).all(|(l, x)| l.text == *x))
            .map(|w| w[0].addr)
            .collect(),
        why,
    )
}
fn after(b: &[Line], setup: &str) -> Result<usize, String> {
    one(
        b.windows(2)
            .filter_map(|w| {
                (w[0].text == setup && w[1].text.starts_with("call "))
                    .then_some(w[1].target)
                    .flatten()
            })
            .collect(),
        setup,
    )
}
fn field<'a>(
    s: &ReferenceScan<'_, '_>,
    b: &'a [Line],
    key: &[u8],
    len: &str,
) -> Result<&'a [Line], String> {
    let i = one(
        b.iter()
            .enumerate()
            .filter_map(|(i, l)| {
                (l.text.starts_with("lea rdx,[")
                    && l.target.is_some_and(|p| s.read(p, key.len()) == Some(key))
                    && b[i..b.len().min(i + 6)]
                        .iter()
                        .any(|l| l.text == format!("mov r8d,{len}")))
                .then_some(i)
            })
            .collect(),
        "semantic field missing/ambiguous",
    )?;
    Ok(&b[i.saturating_sub(3)..b.len().min(i + 6)])
}
fn debug_field(
    s: &ReferenceScan<'_, '_>,
    b: &[Line],
    key: &[u8],
    len: &str,
    offset: usize,
    bytes: usize,
) -> Result<(), String> {
    let f = field(s, b, key, len)?;
    need(
        f,
        &[&format!("lea r9,[rdi+{offset:X}h]")],
        "debug field offset",
    )?;
    let table = one(
        f.windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with("lea rax,[") && w[1].text == "mov [rsp+20h],rax")
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        "debug field vtable",
    )?;
    if s.read_usize(table) != Some(0)
        || s.read_usize(table + 8) != Some(bytes)
        || s.read_usize(table + 16) != Some(bytes)
    {
        return Err(fail("debug initialized scalar layout"));
    }
    Ok(())
}
fn serialized_field(
    s: &ReferenceScan<'_, '_>,
    b: &[Line],
    key: &[u8],
    len: &str,
    offset: usize,
) -> Result<(usize, usize), String> {
    let f = field(s, b, key, len)?;
    let witness = sequence(
        f,
        &["mov rax,[rsp+20h]", &format!("lea r9,[rax+{offset:X}h]")],
        "serialized field direct Message argument",
    )?;
    Ok((after(f, &format!("mov r8d,{len}"))?, witness))
}
fn writer(
    s: &ReferenceScan<'_, '_>,
    f: usize,
    byte: bool,
    reply_abi: ReplyAbi,
) -> Result<(usize, usize, usize), String> {
    let b = body(s, f, 0x200)?;
    // The field's R9 address must survive as RDI into the generic JSON writer.
    sequence(
        &b,
        &["mov rsi,rcx", "mov rdi,rdx", "mov rbx,r8"],
        "kind serializer arguments",
    )
    .or_else(|_| {
        sequence(
            &b,
            &["mov rcx,rsi", "mov rbx,rdx", "mov r8,rdi"],
            "flags serializer arguments",
        )
    })?;
    let generic = if byte {
        after(&b, "mov rbx,r8")?
    } else {
        after(&b, "mov r8,rdi")?
    };
    let g = body(s, generic, 0x200)?;
    sequence(
        &g,
        &[
            "mov rdi,r9",
            "mov rbx,r8",
            "mov r14,rdx",
            "mov r15,rcx",
            "mov rsi,[rcx+8]",
        ],
        "generic writer field pointer forwarding",
    )?;
    let load = if byte {
        "movzx ebx,byte ptr [rdi]"
    } else {
        "mov rdi,[rdi]"
    };
    need(&g, &[load], "initialized unsigned field load")?;
    let arg = if byte { "mov edx,ebx" } else { "mov rdx,rdi" };
    let from = one(
        g.iter()
            .enumerate()
            .filter(|(_, l)| l.text == load)
            .map(|(i, _)| i)
            .collect(),
        "unsigned field load ambiguity",
    )?;
    let to = one(
        g.iter()
            .enumerate()
            .filter(|(_, l)| l.text == arg)
            .map(|(i, _)| i)
            .collect(),
        "unsigned value argument ambiguity",
    )?;
    if to != from + 7
        || g[from + 1].text != "mov rcx,[rsi]"
        || !g[from + 2].text.starts_with("lea rdx,[")
        || g[from + 3].text != "mov r8d,1"
        || !g[from + 4].text.starts_with("call ")
        || g[from + 5].text != "mov rsi,[rsi]"
        || g[from + 6].text != "lea rcx,[rsp+28h]"
    {
        return Err(fail("field-to-number value preservation"));
    }
    let separator = g[from + 2]
        .target
        .ok_or_else(|| fail("number separator missing"))?;
    if s.read(separator, 1) != Some(&b":"[..]) {
        return Err(fail("JSON numeric value separator"));
    }
    let number = after(&g, arg)?;
    let n = body(s, number, 0x60)?;
    sequence(
        &n,
        &[
            if byte { "mov ecx,edx" } else { "mov rcx,rdx" },
            "mov rdx,rsi",
        ],
        "number preserves unsigned value",
    )?;
    let decimal = after(&n, "mov rdx,rsi")?;
    let d = if byte {
        if !s.is_code(decimal) {
            return Err(fail("byte decimal leaf not code"));
        }
        x86::disasm(
            s.read(decimal, 0x50)
                .ok_or_else(|| fail("byte decimal absent"))?,
            decimal,
            usize::MAX,
        )
    } else {
        body(s, decimal, 0x200)?
    };
    let table_load = match (byte, reply_abi) {
        (true, _) => {
            need(
                &d,
                &[
                    "cmp cl,0Ah",
                    "movzx eax,cl",
                    "imul r8d,eax,147Bh",
                    "shr r8d,13h",
                    "or r8b,30h",
                    "mov [rdx+rax-1],r8b",
                ],
                "unsigned byte decimal representation",
            )?;
            "lea rax,["
        }
        (false, ReplyAbi::Explicit) => {
            need(
                &d,
                &[
                    "mov rbx,rcx",
                    "mov r14,rcx",
                    "div rcx",
                    "cmp r14,9",
                    "or r14b,30h",
                    "mov [rdi+rsi-1],r14b",
                ],
                "unsigned decimal representation",
            )?;
            "lea rbp,["
        }
        (false, ReplyAbi::Tuple) => {
            // The unsigned 64-bit formatter uses a multiply and shift for
            // quotient-by-10,000 and the same two-digit lookup table as the byte formatter.
            // 2.0.102170 relocates the same body; both are complete pins.
            [
                "e1af6a1c936fc4f1db2e7a06932bada338b15f6e874e9e4e7a3e952de8fe2f5d",
                "48fab84e420db84ea68451b376903cae9b4244ea7ddd15f5e521f63c8b1443a7",
            ]
            .into_iter()
            .find_map(|digest| pinned(s, decimal, 0xba, digest))
            .ok_or_else(|| fail("current unsigned decimal representation"))?;
            "lea r10,["
        }
    };
    let pairs = one(
        d.iter()
            .filter(|l| l.text.starts_with(table_load))
            .filter_map(|l| l.target)
            .collect(),
        "decimal digit pairs",
    )?;
    let expected = (0..100).map(|i| format!("{i:02}")).collect::<String>();
    if s.read(pairs, expected.len()) != Some(expected.as_bytes()) {
        return Err(fail("decimal pair table changed"));
    }
    Ok((generic, number, pairs))
}
/// Both inputs must be the independently proved shared menu/Reply profiles.
/// This profile proves only identity and reply policy, never delete policy.
pub fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    selected: &SelectedMessage,
    reply: &Reply,
) -> Result<Metadata, String> {
    let snap = reply.snapshot;
    let id = reply.facts;
    if s.pointer_width != 8
        || selected.message_bytes != 0x2b0
        || snap.bytes != selected.message_bytes
        || snap.align != 16
        || snap.none_tag != 2
        || snap.clone != selected.message_clone
        || id.message_id != selected.message_id_offset
        || id.channel_id != selected.channel_id_offset
        || id.message_id != 0x1e8
        || id.channel_id != 0x1f0
        || id.author_owner != 0x1d0
        || id.author_id != 0x38
    {
        return Err(fail(
            "independent owned Message/author identity disagreement",
        ));
    }
    // The independently proved ordinary snapshot and selected menu can use
    // distinct monomorphized drop wrappers. Preserve their genuine entries;
    // require the existing full source-owned destructor equivalence proof.
    paired_drop(s, snap.drop, selected.message_drop)?;
    let debug = body(s, selected.debug_fields, 0x1000)?;
    need(&debug, &["mov rdi,[rdi]"], "debug Message indirection")?;
    debug_field(s, &debug, b"kind", "4", 0x2ab, 1)?;
    debug_field(s, &debug, b"flags", "5", 0x210, 8)?;
    let json = body(s, selected.serialized_fields, 0x1000)?;
    need(
        &json,
        &["mov rsi,rcx", "mov [rsp+20h],rsi"],
        "serialized direct Message payload",
    )?;
    let (kind_serializer, kind_witness) = serialized_field(s, &json, b"type", "4", 0x2ab)?;
    let (flags_serializer, flags_witness) = serialized_field(s, &json, b"flags", "5", 0x210)?;
    let (kind_writer, kind_number, decimal_pairs) = writer(s, kind_serializer, true, reply.abi)?;
    let (flags_writer, flags_number, flags_pairs) = writer(s, flags_serializer, false, reply.abi)?;
    if decimal_pairs != flags_pairs {
        return Err(fail("independent unsigned decimal writers disagree"));
    }
    let clone = body(s, snap.clone, 0x3000)?;
    let (source, kind, flags): (&[&str], &str, &str) = match reply.abi {
        ReplyAbi::Explicit => {
            need(&clone, &["mov [rbp+74Eh],cl"], "clone kind retained scalar")?;
            (
                &[
                    "movzx ecx,byte ptr [rdi+2ABh]",
                    "mov rdx,[rdi+210h]",
                    "mov [rbp+4B8h],rdx",
                ],
                "movzx eax,byte ptr [rbp+74Eh]",
                "mov rax,[rbp+4B8h]",
            )
        }
        ReplyAbi::Tuple => (
            &[
                "movzx eax,byte ptr [rdi+2ABh]",
                "mov [rbp+65Fh],al",
                "mov rax,[rdi+210h]",
                "mov [rbp+198h],rax",
            ],
            "movzx eax,byte ptr [rbp+65Fh]",
            "mov rax,[rbp+198h]",
        ),
    };
    sequence(&clone, source, "clone initialized kind/flags source")?;
    sequence(
        &clone,
        &[kind, "mov [rsi+2ABh],al", flags, "mov [rsi+210h],rax"],
        "clone exact kind/flags destination",
    )?;
    Ok(Metadata {
        snapshot: snap,
        identity: id,
        kind_offset: 0x2ab,
        flags_offset: 0x210,
        debug_fields: selected.debug_fields,
        serialized_fields: selected.serialized_fields,
        kind_serializer,
        flags_serializer,
        kind_writer,
        flags_writer,
        kind_number,
        flags_number,
        decimal_pairs,
        kind_witness,
        flags_witness,
    })
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn locate_author_bot(
    s: &ReferenceScan<'_, '_>,
    identity: FactsLayout,
) -> Result<usize, String> {
    let debug = body(s, identity.debug_user, 0x400)?;
    let debug_field = field(s, &debug, b"bot", "3")?;
    let table = one(
        debug_field
            .windows(2)
            .filter_map(|pair| {
                (pair[0].text.starts_with("lea rbx,[") && pair[1].text == "mov [rsp+20h],rbx")
                    .then_some(pair[0].target)
                    .flatten()
            })
            .collect(),
        "User bot debug field vtable",
    )?;
    if s.read_usize(table) != Some(0)
        || s.read_usize(table + 8) != Some(1)
        || s.read_usize(table + 16) != Some(1)
    {
        return Err(fail("User bot debug scalar layout"));
    }
    let fmt = s
        .read_usize(table + 24)
        .filter(|&address| s.is_code(address))
        .ok_or_else(|| fail("User bot formatter"))?;
    let trampoline = x86::disasm(
        s.read(fmt, 5).ok_or_else(|| fail("bot debug trampoline"))?,
        fmt,
        1,
    );
    let fmt = trampoline
        .first()
        .filter(|line| line.text.starts_with("jmp "))
        .and_then(|line| line.target)
        .filter(|&address| s.is_code(address))
        .ok_or_else(|| fail("User bot debug tail"))?;
    let fmt = x86::disasm(
        s.read(fmt, 0x32)
            .ok_or_else(|| fail("User bot debug body"))?,
        fmt,
        11,
    );
    if fmt.len() != 11
        || fmt[0].text != "mov rax,rdx"
        || fmt[1].text != "cmp byte ptr [rcx],0"
        || !fmt[2].text.starts_with("je ")
        || fmt[2].target != Some(fmt[7].addr)
        || fmt[5].text != "mov rcx,rax"
        || !fmt[6].text.starts_with("jmp ")
        || !boolean_literal(s, &fmt[3..5], b"true", "4")
        || !boolean_literal(s, &fmt[7..9], b"false", "5")
        || fmt[9].text != "mov rcx,rax"
        || !fmt[10].text.starts_with("jmp ")
        || fmt[10].target != fmt[6].target
    {
        return Err(fail("User bot debug literal witness"));
    }
    let json = body(s, identity.serialized_user, 0x400)?;
    let json_field = field(s, &json, b"bot", "3")?;
    need(debug_field, &["lea r9,[rdi+82h]"], "debug User bot field")?;
    need(json_field, &["lea r9,[rsi+82h]"], "JSON User bot field")?;
    let writer = body(s, after(json_field, "mov r8d,3")?, 0x280)?;
    need(
        &writer,
        &["mov rdi,r9", "movzx ebx,byte ptr [rdi]"],
        "JSON User bot byte",
    )?;
    let branch = one(
        writer
            .windows(9)
            .enumerate()
            .filter_map(|(i, lines)| {
                (lines[0].text == "test bl,1"
                    && lines[1].text.starts_with("je ")
                    && lines[1].target == Some(lines[5].addr)
                    && boolean_literal(s, &lines[2..4], b"true", "4")
                    && lines[4].text.starts_with("jmp ")
                    && lines[4].target == Some(lines[7].addr)
                    && boolean_literal(s, &lines[5..7], b"false", "5")
                    && lines[7].text.starts_with("call "))
                .then_some(i)
            })
            .collect(),
        "JSON User bot literal branches",
    )?;
    let assignment = writer
        .iter()
        .position(|line| line.text == "mov rdi,r9")
        .ok_or_else(|| fail("JSON User bot field owner"))?;
    let load = writer
        .iter()
        .position(|line| line.text == "movzx ebx,byte ptr [rdi]")
        .ok_or_else(|| fail("JSON User bot byte load"))?;
    if assignment >= load
        || load >= branch
        || writer[assignment + 1..load]
            .iter()
            .any(|line| line.text.starts_with("mov rdi,"))
        || writer[load + 1..branch]
            .iter()
            .any(|line| line.text.starts_with("mov ebx,"))
    {
        return Err(fail("JSON User bot byte forwarding"));
    }
    // Both independent User projections start after the proved 16-byte author Arc header.
    Ok(0x10 + 0x82)
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) const INTERACTION_METADATA: usize = 0x240;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) const AUTHORIZING_INTEGRATION_OWNERS: usize = 0x168;

#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UserInstallLookup {
    /// Two borrowed C ABI inputs, returning a borrowed pointer to the map value or null.
    Map(usize),
    /// Borrowed Message in RCX. Tag in RAX, and only Some initializes its ID in RDX.
    Message(usize),
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn locate_user_install_lookup(
    s: &ReferenceScan<'_, '_>,
    message: Metadata,
) -> Result<UserInstallLookup, String> {
    let interaction_key = b"interaction_metadata";
    let json = body(s, message.serialized_fields, 0x1000)?;
    let debug = body(s, message.debug_fields, 0x1000)?;
    let (writer, _) = serialized_field(s, &json, interaction_key, "14h", INTERACTION_METADATA)?;
    need(
        field(s, &debug, interaction_key, "14h")?,
        &["lea r9,[rdi+240h]"],
        "Message interaction metadata debug offset",
    )?;

    let error = || fail("canonical user-install ownership lookup changed");
    let call = |at| {
        x86::call_target(s, s.read(at, 5)?, at)
            .filter(|&(len, _)| len == 5)
            .map(|(_, target)| target)
    };
    let literal = |at, bytes: &[u8]| {
        let line = s.read(at, 7).and_then(|code| {
            x86::disasm(code, at, 1)
                .into_iter()
                .next()
                .filter(|line| line.len == 7 && line.text.starts_with("lea rdx,["))
        });
        line.and_then(|line| line.target)
            .and_then(|target| s.read(target, bytes.len()))
            == Some(bytes)
    };
    let option_writer = call(writer + 0x53).ok_or_else(error)?;
    let metadata_writer = call(option_writer + 0x7e).ok_or_else(error)?;
    let map_writer = call(metadata_writer + 0x267).ok_or_else(error)?;
    let nullable = b"\x48\x85\xFF\x74\x12\x48\x89\xF9\x48\x89\xF2";
    let map_field = b"\x48\x8D\x96\x68\x01\x00\x00\x48\x8D\x4C\x24\x28";
    if s.function_bounds(writer) != Some((writer, writer + 0xe2))
        || s.function_bounds(option_writer) != Some((option_writer, option_writer + 0xce))
        || s.function_bounds(metadata_writer) != Some((metadata_writer, metadata_writer + 0x2f8))
        || s.read(option_writer + 0x73, nullable.len()) != Some(nullable)
        || s.read(metadata_writer + 0x25b, map_field.len()) != Some(map_field)
        || !literal(map_writer + 0xc, b"authorizing_integration_owners")
        || s.read(map_writer + 0x13, 6) != Some(b"\x41\xB8\x1E\x00\x00\x00")
    {
        return Err(error());
    }

    if message.snapshot.abi == crate::message_actions::official_locators::SnapshotAbi::ViewApp {
        return current_user_install(s).map(UserInstallLookup::Message);
    }

    // Both one-byte keys share the same immutable map lookup. Their native caller
    // independently proves the nullable Message field, nested table and scalar result.
    let load = b"\x4D\x8B\xA0\x40\x02\x00\x00\x4D\x85\xE4\x74\x4A";
    let table = b"\x49\x8D\xB4\x24\x68\x01\x00\x00";
    let mut lookups = s.find_bytes_iter(load).filter_map(|hit| {
        let owner = hit.checked_sub(0x29)?;
        let lookup = call(owner + 0x99)?;
        (s.function_bounds(owner) == Some((owner, owner + 0x2a0))
            && s.read(owner + 0x3f, table.len()) == Some(table)
            && literal(owner + 0x47, b"0")
            && literal(owner + 0x8f, b"1")
            && s.read(owner + 0x4e, 3) == Some(b"\x48\x89\xF1")
            && s.read(owner + 0x96, 3) == Some(b"\x48\x89\xF1")
            && s.read(owner + 0x9e, 8) == Some(b"\x48\x85\xC0\x74\x40\x48\x8B\x00")
            && call(owner + 0x51) == Some(lookup))
        .then_some(lookup)
    });
    let lookup = lookups.next().ok_or_else(error)?;
    if lookups.next().is_some() || s.function_bounds(lookup) != Some((lookup, lookup + 0x11e)) {
        return Err(error());
    }
    let instructions = s.read(lookup, 0x11e).ok_or_else(error)?;
    if embercord_core::install::sha256(instructions)
        != "0bd17cf49782a2f45963909cd4ed599deebe33234f44009f0b8788caebe9c038"
    {
        return Err(error());
    }
    Ok(UserInstallLookup::Map(lookup))
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn current_user_install(s: &ReferenceScan<'_, '_>) -> Result<usize, String> {
    use crate::native_layout_read::call;

    let error = || fail("current user-install ownership lookup changed");
    // The independently owned native consumer reads the nullable Message field,
    // checks integration key `0` in the same map, then passes that complete
    // Message to the key `1` helper. A set AL tag guards its read of RDX.
    let nullable = b"\x49\x8b\x98\x40\x02\x00\x00\x48\x85\xdb\x0f\x84";
    // The caller names the build. 2.0.102170 relocates both bodies only.
    let profiles = [
        (
            "7e43f79401287dfd1132abf2b97be90fb20a284f356900d9cff420c0b10eb50a",
            "fc5b28732f7e67dacb1ce31f26d4a5ee37c2b7d32588f2d9f3f2198f013f6177",
        ),
        (
            "2bb87932949b05655138e1118c1f6929ad9268b6f9298ad56a7ebc5110493a2a",
            "066b4c31c07e23ccc7e3964e1fcfba1b04b3ec97c9c3b2f156e8702e8858cb3b",
        ),
    ];
    let candidates: Vec<_> = s
        .find_bytes_iter(nullable)
        .filter_map(|hit| {
            let f = hit.checked_sub(0x42)?;
            profiles.into_iter().find_map(|(caller, helper)| {
                pinned(s, f, 0x453, caller).map(|()| (f, helper))
            })
        })
        .collect();
    let [(caller, helper_digest)] = candidates[..] else {
        return Err(fail(&format!(
            "current user-install Message caller: {} candidates",
            candidates.len()
        )));
    };
    let helper = call(s, caller, 0x1a7).ok_or_else(error)?;
    // The complete helper reads the Option, map length and key before copying
    // the ID from the matching entry. None leaves the payload register inactive.
    pinned(s, helper, 0x12b, helper_digest).ok_or_else(error)?;
    let key = |at, operation: &str, digit| {
        x86::disasm(s.read(at, 7).unwrap_or_default(), at, 1)
            .first()
            .filter(|line| line.len == 7 && line.text.starts_with(operation))
            .and_then(|line| line.target)
            .is_some_and(|target| s.read(target, 1) == Some(&[digit]))
    };
    let map_hash = call(s, caller, 0x81).ok_or_else(error)?;
    let map_compare = call(s, caller, 0x10b).ok_or_else(error)?;
    if !key(caller + 0x71, "lea r15,[", b'0')
        || !key(helper + 0x48, "lea rsi,[", b'1')
        || call(s, helper, 0x58) != Some(map_hash)
        || call(s, helper, 0xc9) != Some(map_compare)
    {
        return Err(error());
    }
    Ok(helper)
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn boolean_literal(s: &ReferenceScan<'_, '_>, lines: &[Line], text: &[u8], length: &str) -> bool {
    lines.len() >= 2
        && lines[0].text.starts_with("lea rdx,[")
        && lines[0]
            .target
            .is_some_and(|at| s.read(at, text.len()) == Some(text))
        && lines[1].text == format!("mov r8d,{length}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::{Image, Segment};
    use std::borrow::Cow;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current PE"]
    fn current_message_facts_prove_owned_kind_flags_and_author() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("immutable current PE path");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let contribution =
            crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                .unwrap();
        let reply =
            crate::message_actions::official_locators::locate_scanned(&scan, &menu, &contribution)
                .unwrap();
        assert_eq!(reply.abi, ReplyAbi::Tuple);
        let facts = locate_scanned(&scan, &contribution.selected, &reply).unwrap();
        assert_eq!(facts.snapshot.drop, contribution.selected.message_drop);
        assert_eq!(facts.kind_offset, 0x2ab);
        assert_eq!(facts.flags_offset, 0x210);
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            assert_eq!(locate_author_bot(&scan, facts.identity).unwrap(), 0x92);
            let base = scan.pdata.unwrap().0;
            // The reviewed helper of 2.0.101989 or 2.0.102170.
            let lookup = locate_user_install_lookup(&scan, facts).unwrap();
            assert!(
                [0xeb06271, 0xeb26ec1]
                    .into_iter()
                    .any(|rva| lookup == UserInstallLookup::Message(base + rva))
            );
        }
    }

    #[test]
    #[ignore = "requires the earlier official PE with distinct selected and Reply drop bodies"]
    fn independently_located_selected_and_reply_destructors_join_and_changes_refuse() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("immutable current PE path");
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
        let selected = contribution.selected;
        // This is the actual independently derived pair which the former equality
        // incorrectly refused; no synthetic Reply or selected profile is supplied.
        assert_ne!(reply.snapshot.drop, selected.message_drop);
        let found = locate_scanned(&scan, &selected, &reply).unwrap();
        let content = crate::message::official_locators::locate_scanned(&scan, &selected).unwrap();
        paired_drop(&scan, reply.snapshot.drop, content.message_drop).unwrap();
        println!(
            "actual selected drop={:#x}; Reply drop={:#x}; facts/content full-source join passed",
            selected.message_drop, reply.snapshot.drop
        );
        for at in [
            found.kind_witness + 8,
            found.flags_witness + 8,
            reply.snapshot.drop,
        ] {
            let changed = Image {
                path: image.path.clone(),
                build_id: None,
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pdata: image.pdata,
                pointer_width: image.pointer_width,
                segments: image
                    .segments
                    .iter()
                    .map(|segment| Segment {
                        addr: segment.addr,
                        bytes: if segment.contains(at) {
                            let mut bytes = segment.bytes.to_vec();
                            bytes[at - segment.addr] ^= 1;
                            Cow::Owned(bytes)
                        } else {
                            Cow::Borrowed(segment.bytes.as_ref())
                        },
                        executable: segment.executable,
                        writable: segment.writable,
                    })
                    .collect(),
            };
            assert!(
                locate_scanned(&ReferenceScan::legacy(&changed), &selected, &reply).is_err(),
                "changed complete backing at {at:#x} accepted"
            );
        }
        let mut wrong = reply;
        wrong.snapshot.drop += 1;
        assert!(locate_scanned(&scan, &selected, &wrong).is_err());
        // A genuine function entry is insufficient proof for a nested Box drop.
        // Redirect each formerly permitted field-specific callee to the unrelated
        // source-derived numeric formatter, keeping all outer fields/ABI intact.
        assert!(scan.is_function(found.kind_number));
        for destructor in [reply.snapshot.drop, selected.message_drop] {
            let drop = body(&scan, destructor, 0x300).unwrap();
            for field in [
                "lea rcx,[rax+220h]",
                "lea rcx,[rax+280h]",
                "lea rcx,[rsi+290h]",
            ] {
                let i = drop.iter().position(|line| line.text == field).unwrap();
                let call = &drop[i + 1];
                assert!(call.text.starts_with("call "));
                assert_eq!(call.len, 5);
                assert_ne!(call.target, Some(found.kind_number));
                let displacement = i32::try_from(found.kind_number as i64 - (call.addr + 5) as i64)
                    .unwrap()
                    .to_le_bytes();
                let changed = Image {
                    path: image.path.clone(),
                    build_id: None,
                    eh_frame_hdr: image.eh_frame_hdr,
                    arm_exidx: image.arm_exidx,
                    pdata: image.pdata,
                    pointer_width: image.pointer_width,
                    segments: image
                        .segments
                        .iter()
                        .map(|segment| Segment {
                            addr: segment.addr,
                            bytes: if segment.contains(call.addr) {
                                let mut bytes = segment.bytes.to_vec();
                                let at = call.addr - segment.addr + 1;
                                bytes[at..at + 4].copy_from_slice(&displacement);
                                Cow::Owned(bytes)
                            } else {
                                Cow::Borrowed(segment.bytes.as_ref())
                            },
                            executable: segment.executable,
                            writable: segment.writable,
                        })
                        .collect(),
                };
                let changed_scan = ReferenceScan::legacy(&changed);
                assert!(
                    paired_drop(&changed_scan, reply.snapshot.drop, selected.message_drop).is_err(),
                    "unrelated real function accepted for {destructor:#x} {field}"
                );
                assert!(locate_scanned(&changed_scan, &selected, &reply).is_err());
            }
        }
    }
}
