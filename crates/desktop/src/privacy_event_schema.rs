//! Read-only Phoenix 2.0.101989 event format. This establishes which data the
//! badge policy can decode. It does not grant permission to invoke native code.

use super::{
    PropertyLayout, at, body, constant, json_property_layout, named_event_uses, one, readonly,
    require, seq, shape, target, verify_event_table,
};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::x86;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EventSchema {
    pub properties: PropertyLayout,
    pub registrations: [usize; 5],
    pub queue: super::EventFields,
    /// The verified common emitter. Discovery evidence only; never a fixed address.
    pub emitter: usize,
}

/// Every caller of the 2.0.101989 event producer is redirected to a scoped callback. A refused
/// event takes exactly the producer's own reject path: output word -1 and the moved properties
/// map dropped once by its native destructor. Everything else the producer receives is borrowed.
pub(crate) const MAX_PRODUCER_SITES: usize = 16;
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InlineProducer {
    pub producer: usize,
    pub producer_end: usize,
    pub native_reject: usize,
    pub map_drop: usize,
    pub site_count: usize,
    pub sites: [usize; MAX_PRODUCER_SITES],
    pub site_bytes: [[u8; 5]; MAX_PRODUCER_SITES],
    /// Analytics bodies built without the producer: periodic `client_telemetry`, stored
    /// network-stats batches, and the append that would otherwise keep growing that store.
    pub telemetry: SideCall,
    pub net_stats: SideCall,
    pub net_stats_push: SideCall,
    /// Native destructor the push's caller uses for the moved 0x48-byte JSON value.
    pub value_drop: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SideCall {
    pub site: usize,
    pub bytes: [u8; 5],
    pub target: usize,
}

fn block(lines: &[x86::Line], start: usize, expected: &[&str]) -> bool {
    lines
        .get(start..start + expected.len())
        .is_some_and(|part| {
            part.iter().zip(expected).all(|(line, expected)| {
                if *expected == "@trait" {
                    line.text.starts_with("call qword ptr [") && line.target.is_some()
                } else {
                    shape(line, expected)
                }
            })
        })
}

fn validate_events(scan: &ReferenceScan<'_, '_>) -> Result<([usize; 5], usize), String> {
    let uses = named_event_uses(scan)?;
    let counts = std::array::from_fn(|i| uses[i].len());
    require(
        counts == [1, 1, 1, 1, 2],
        "101989 exact game and stream event registrations",
    )?;
    let getters = uses
        .iter()
        .flatten()
        .map(|pair| pair.0)
        .collect::<std::collections::BTreeSet<_>>();
    require(
        getters.len() == counts.iter().sum::<usize>(),
        "101989 distinct event names and implementations",
    )?;
    let emitters = uses
        .iter()
        .flatten()
        .map(|pair| pair.1)
        .collect::<std::collections::BTreeSet<_>>();
    let emitter = one(
        emitters.into_iter().collect(),
        "101989 common event formatter",
    )?;
    let c = body(scan, emitter)?;
    // The event name is borrowed twice. The second result supplies the same
    // name and length alongside the freshly serialized map.
    require(
        c.len() == 66
            && block(
                &c,
                7,
                &[
                    "mov rdi,r8",
                    "mov rbx,rdx",
                    "mov rsi,rcx",
                    "mov r14,[r8+20h]",
                    "mov rcx,rdx",
                    "mov rax,r14",
                    "@trait",
                    "mov [rsp+80h],rax",
                    "mov [rsp+88h],rdx",
                ],
            )
            && block(
                &c,
                21,
                &[
                    "@lea-rdx",
                    "lea rcx,[rsp+80h]",
                    "mov r8d,5",
                    "@call",
                    "test al,al",
                    "@jne",
                    "mov rcx,rbx",
                    "mov rax,r14",
                    "@trait",
                    "mov r14,rax",
                    "mov r15,rdx",
                    "lea r12,[rsp+80h]",
                    "mov rcx,r12",
                    "mov rdx,rbx",
                    "mov r8,rdi",
                    "@call",
                    "lea rax,[rsp+0C8h]",
                    "mov dword ptr [rax+20h],0FFFFFFFEh",
                    "xor ecx,ecx",
                    "mov [rsp+58h],rcx",
                    "mov [rsp+48h],rcx",
                    "mov [rsp+40h],rax",
                    "mov [rsp+28h],r12",
                    "mov [rsp+20h],r15",
                    "mov byte ptr [rsp+38h],1",
                    "mov byte ptr [rsp+30h],0",
                    "lea rdi,[rsp+68h]",
                    "mov rcx,rdi",
                    "mov rdx,rsi",
                    "xor r8d,r8d",
                    "mov r9,r14",
                    "@call",
                ],
            )
            && c[13].target == c[29].target,
        "101989 type name and serialized properties belong to one event",
    )?;
    verify_event_table(scan, target(&c[21])?)?;
    let alias = target(&c[36])?;
    let jump = x86::disasm(
        scan.read(alias, 5)
            .ok_or("101989 event converter missing")?,
        alias,
        1,
    );
    require(
        jump.len() == 1
            && shape(&jump[0], "@jmp")
            && jump[0].len == 5
            && alias.checked_add(5) == jump[0].target,
        "101989 event conversion alias",
    )?;
    let map = body(scan, target(&jump[0])?)?;
    require(
        map.len() == 35
            && block(&map, 8, &["mov rsi,r8", "mov rdi,rdx", "mov rbx,rcx"])
            && block(
                &map,
                13,
                &[
                    "mov r8,rdx",
                    "lea r14,[rbp-50h]",
                    "mov rcx,r14",
                    "mov rdx,rax",
                    "@call",
                    "mov rax,[rsi+18h]",
                    "mov rcx,rdi",
                    "mov rdx,r14",
                    "@trait",
                    "nop",
                    "lea rsi,[rbp-50h]",
                    "mov ecx,9",
                    "mov rdi,rbx",
                    "rep movsq [rdi],[rsi]",
                    "mov rax,rbx",
                ],
            )
            && map[21].target == c[13].target,
        "101989 nine-word serialized properties",
    )?;
    Ok((counts, emitter))
}

// Match the serializer's actual JSON tags before using a string as a badge fact.
fn validate_json(scan: &ReferenceScan<'_, '_>, c: &[x86::Line]) -> Result<(), String> {
    require(
        c.len() == 112
            && block(
                c,
                5,
                &[
                    "mov rdi,rcx",
                    "mov rax,[rcx]",
                    "mov rcx,rax",
                    "btc rcx,3Fh",
                    "test rax,rax",
                    "mov eax,5",
                    "cmovs rax,rcx",
                    "mov rsi,rdx",
                    "@lea-rcx",
                    "movsxd rax,[rcx+rax*4]",
                    "add rax,rcx",
                    "jmp rax",
                ],
            ),
        "101989 six JSON variants",
    )?;
    let table = target(&c[13])?;
    require(
        readonly(scan, table, 24),
        "101989 immutable JSON variant table",
    )?;
    for (tag, start) in [17, 48, 30, 39, 21, 57].into_iter().enumerate() {
        let address = scan
            .read_u32(table + 4 * tag)
            .and_then(|offset| table.checked_add_signed(offset as i32 as isize))
            .ok_or("101989 missing JSON tag")?;
        require(at(c, address)? == start, "101989 JSON variant identity")?;
    }
    require(
        block(c, 17, &["mov rcx,[rsi]", "@lea-rdx", "mov r8d,4", "@jmp"])
            && constant(scan, target(&c[18])?, b"null")
            && block(
                c,
                48,
                &[
                    "movzx eax,byte ptr [rdi+8]",
                    "mov r8,rax",
                    "xor r8,5",
                    "@lea-rcx",
                    "@lea-rdx",
                    "test rax,rax",
                    "cmovne rdx,rcx",
                    "mov rcx,[rsi]",
                    "@jmp",
                ],
            )
            && constant(scan, target(&c[51])?, b"true")
            && constant(scan, target(&c[52])?, b"false")
            && target(&c[20])? == c[97].addr
            && target(&c[56])? == c[97].addr,
        "101989 null and Boolean encodings",
    )?;
    require(
        block(
            c,
            39,
            &["mov r8,[rdi+10h]", "mov r9,[rdi+18h]", "mov rcx,rsi"],
        ) && block(c, 21, &["add rdi,8", "mov rcx,rsi", "mov rdx,rdi"])
            && block(c, 30, &["add rdi,8", "mov rcx,rdi", "mov rdx,rsi"]),
        "101989 string slice and independent number and array representations",
    )?;
    let mut formats = std::collections::BTreeSet::new();
    for i in [24, 33, 42] {
        require(
            block(
                c,
                i,
                &[
                    "add rsp,38h",
                    "pop rbx",
                    "pop rdi",
                    "pop rsi",
                    "pop r14",
                    "@jmp",
                ],
            ) && formats.insert(target(&c[i + 5])?),
            "101989 distinct typed JSON writers",
        )?;
    }
    require(
        block(
            c,
            74,
            &[
                "mov rcx,[rdi+10h]",
                "test rcx,rcx",
                "@je",
                "mov rsi,[rdi+8]",
                "imul rbx,rcx,68h",
                "add rbx,rsi",
                "lea rdi,[rsp+28h]",
                "lea r8,[rsi+18h]",
                "mov rcx,rdi",
                "mov rdx,rsi",
                "@call",
                "add rsi,68h",
                "cmp rsi,rbx",
                "@jne",
            ],
        ) && target(&c[87])? == c[81].addr
            && target(&c[76])? == c[92].addr,
        "101989 ordered map entries and inline JSON value",
    )?;
    Ok(())
}

pub(crate) fn phoenix_101989(scan: &ReferenceScan<'_, '_>) -> Result<EventSchema, String> {
    require(scan.pointer_width == 8, "101989 Win64 event format")?;
    let (registrations, emitter) = validate_events(scan)?;
    let prop = b",\"properties\":{";
    let anchor = one(scan.find_bytes(prop), "101989 properties literal")?;
    let reference = one(scan.code_refs(anchor..anchor + 1), "101989 event writer")?;
    let wire = body(scan, reference.function)?;
    require(
        wire.len() == 159
            && block(
                &wire,
                11,
                &[
                    "mov rbx,r9",
                    "mov r14,r8",
                    "mov r15,rdx",
                    "mov rsi,rcx",
                    "@lea-rdx",
                    "mov r8d,8",
                    "@call",
                    "lea rcx,[rsp+38h]",
                    "mov [rcx],rsi",
                    "mov r8,r15",
                    "mov r9,r14",
                    "@call",
                    "@lea-rdx",
                    "mov r8d,0Fh",
                    "mov rcx,rsi",
                    "@call",
                    "mov rcx,rbx",
                    "@call",
                    "lea rcx,[rsp+28h]",
                    "mov [rcx],rax",
                    "mov [rcx+8],rdx",
                    "@call",
                ],
            )
            && constant(scan, target(&wire[15])?, b"{\"type\":")
            && wire[23].addr == reference.line.addr
            && constant(scan, target(&wire[23])?, prop)
            && wire[17].target == wire[26].target,
        "101989 event name and property writer",
    )?;
    require(
        block(
            &wire,
            71,
            &["cmp qword ptr [r12+10h],15h", "@jne", "mov rax,[r12+8]"],
        ) && block(
            &wire,
            82,
            &[
                "mov [rsp+38h],rsi",
                "mov rcx,r15",
                "mov rdx,rbx",
                "@call",
                "lea rcx,[rsp+28h]",
                "@call",
                "mov r12,rax",
                "mov r15,rdx",
            ],
        ) && wire[32].target == wire[87].target,
        "101989 key slice and value serialization",
    )?;
    let json = body(scan, target(&wire[85])?)?;
    validate_json(scan, &json)?;
    require(
        wire[22].target == json[47].target,
        "101989 event names and strings share a writer",
    )?;
    let readers = scan.code_refs(reference.function..reference.function + 1);
    let mut queued = 0;
    for reader in readers {
        let c = body(scan, reader.function)?;
        let i = at(&c, reader.line.addr)?;
        if i >= 8
            && block(
                &c,
                i - 8,
                &[
                    "mov rdx,[r13+30h]",
                    "mov r8,[r13+38h]",
                    "add r13,40h",
                    "mov byte ptr [rbp+12Fh],1",
                    "mov rax,[rbp-20h]",
                    "mov [rsp+20h],rax",
                    "lea rcx,[rbp+88h]",
                    "mov r9,r13",
                    "@call",
                ],
            )
        {
            queued += 1;
        }
    }
    require(queued == 1, "101989 queued name and properties")?;
    Ok(EventSchema {
        properties: json_property_layout(),
        registrations,
        queue: super::EventFields::INLINE,
        emitter,
    })
}

fn direct_call(scan: &ReferenceScan<'_, '_>, site: usize, callee: usize) -> Result<SideCall, String> {
    let bytes: [u8; 5] = scan
        .read(site, 5)
        .and_then(|b| b.try_into().ok())
        .ok_or("science filter: 101989 side call bytes")?;
    require(
        bytes[0] == 0xe8 && x86::call_target(scan, &bytes, site).map(|(_, t)| t) == Some(callee),
        "101989 side call is an ordinary CALL rel32",
    )?;
    Ok(SideCall {
        site,
        bytes,
        target: callee,
    })
}

fn only_caller(scan: &ReferenceScan<'_, '_>, callee: usize, label: &str) -> Result<(usize, usize), String> {
    let refs = scan.code_refs(callee..callee + 1);
    require(
        refs.len() == 1 && shape(&refs[0].line, "@call") && refs[0].line.target == Some(callee),
        label,
    )?;
    Ok((refs[0].function, refs[0].line.addr))
}

/// (wire writer, queue builder) proven by `phoenix_101989`'s queued-reader shape.
fn queue_reader_wire(scan: &ReferenceScan<'_, '_>) -> Result<(usize, usize), String> {
    let anchor = one(scan.find_bytes(b",\"properties\":{"), "101989 properties literal")?;
    let wire = one(scan.code_refs(anchor..anchor + 1), "101989 event writer")?.function;
    let queue = one(
        scan.code_refs(wire..wire + 1)
            .into_iter()
            .filter(|r| {
                body(scan, r.function).is_ok_and(|c| {
                    c.iter().any(|l| l.text == "mov byte ptr [rbp+12Fh],1")
                        && c.iter().any(|l| l.text == "add r13,40h")
                })
            })
            .map(|r| r.function)
            .collect(),
        "101989 queued reader",
    )?;
    Ok((wire, queue))
}

/// The wire writer's two other callers each have one owner whose native early exit writes
/// the absent output word and returns without touching any argument.
fn side_bodies(
    scan: &ReferenceScan<'_, '_>,
    &(wire, queue): &(usize, usize),
) -> Result<(SideCall, SideCall), String> {
    let refs = scan.code_refs(wire..wire + 1);
    // A tail jump or stored pointer to the writer would be an unseen send path: fail closed.
    require(
        refs.iter().all(|r| shape(&r.line, "@call")) && scan.pointers_to(wire).is_empty(),
        "101989 event writer is only called directly",
    )?;
    let others: Vec<usize> = refs
        .into_iter()
        .filter(|r| r.function != queue)
        .map(|r| r.function)
        .collect();
    require(others.len() == 2, "101989 two direct analytics body builders")?;
    let label = b"client_telemetry";
    let telemetry_type = one(
        scan.find_bytes(label)
            .into_iter()
            .filter(|&a| constant(scan, a, label))
            .collect(),
        "101989 client telemetry event type",
    )?;
    let mut telemetry = None;
    let mut net_stats = None;
    for builder in others {
        let (owner, _) = only_caller(scan, builder, "101989 body builder has one owner")?;
        let o = body(scan, owner)?;
        let (caller, site) = only_caller(scan, owner, "101989 body owner has one caller")?;
        let _ = caller;
        if o.iter().any(|l| l.text.starts_with("lea r8,[") && l.target == Some(telemetry_type)) {
            let exit = seq(
                &o,
                &["mov rbx,rcx", "cmp byte ptr [rdx+6E5h],0", "@je"],
                "101989 telemetry native analytics switch",
            )?;
            let e = at(&o, target(&o[exit + 2])?)?;
            require(
                o[e].text == "mov qword ptr [rbx],0FFFFFFFFFFFFFFFFh" && shape(&o[e + 1], "@jmp"),
                "101989 telemetry native exit writes only the absent output",
            )?;
            telemetry = Some(direct_call(scan, site, owner)?);
        } else {
            let exit = seq(
                &o,
                &["mov rsi,rcx", "lea r14,[rbp-10h]", "mov rcx,r14", "@call", "mov rax,[r14+10h]", "cmp rax,0FFFFFFFFFFFFFFFFh", "@je"],
                "101989 stored-events native empty exit",
            )?;
            let e = at(&o, target(&o[exit + 6])?)?;
            require(
                o[e].text == "mov qword ptr [rsi],0FFFFFFFFFFFFFFFFh" && shape(&o[e + 1], "@jmp"),
                "101989 stored-events native exit writes only the absent output",
            )?;
            net_stats = Some(direct_call(scan, site, owner)?);
        }
    }
    match (telemetry, net_stats) {
        (Some(t), Some(n)) => Ok((t, n)),
        _ => Err("science filter: 101989 telemetry and stored-events builders".into()),
    }
}

/// The immediate network-stats sender moves a fresh event into the persisted pending store
/// after clearing its own drop flag; its own guarded drop names the value destructor.
fn net_stats_push(scan: &ReferenceScan<'_, '_>) -> Result<(SideCall, usize), String> {
    let key = b"previousNetStatsEvents";
    let users: Vec<usize> = scan
        .find_bytes(key)
        .into_iter()
        .flat_map(|a| scan.code_refs(a..a + 1).into_iter().map(|r| r.function))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    require(!users.is_empty() && users.len() <= 4, "101989 stored network stats key users")?;
    let mut found = Vec::new();
    for &save in &users {
        for r in scan.code_refs(save..save + 1) {
            let Ok(c) = body(scan, r.function) else { continue };
            let Ok(i) = seq(
                &c,
                &[
                    "lea rdx,[rbp-60h]",
                    "mov rcx,rax",
                    "@call",
                    "nop",
                    "mov rax,[rbp-10h]",
                    "lea rsi,[rax+48h]",
                    "mov rcx,rsi",
                    "@call",
                ],
                "101989 network stats append then save",
            ) else {
                continue;
            };
            if c[i + 7].target != Some(save) {
                continue;
            }
            let clear = c.iter().position(|l| l.text == "mov byte ptr [rdx+0A9h],0");
            let guard = c
                .windows(3)
                .position(|w| w[0].text == "cmp byte ptr [rcx+0A9h],1" && shape(&w[2], "@call"));
            if let (Some(clear), Some(guard)) = (clear, guard)
                && clear < i
            {
                found.push((c[i + 2].addr, target(&c[i + 2])?, target(&c[guard + 2])?));
            }
        }
    }
    let (site, push, drop) = one(found, "101989 one network stats append")?;
    require(
        scan.code_refs(push..push + 1).len() == 1 && scan.pointers_to(push).is_empty(),
        "101989 network stats append has one direct caller",
    )?;
    let p = body(scan, push)?;
    require(
        p.iter().any(|l| l.text == "lock cmpxchg [rsi+16D0h],cl")
            && p.iter().any(|l| l.text == "lea rdi,[rsi+1708h]")
            && p.iter().take(16).any(|l| l.text == "mov [rbp+40h],rdx"),
        "101989 append moves the value into the locked pending store",
    )?;
    let d = body(scan, drop)?;
    require(
        block(&d, 4, &["mov rdx,rcx", "mov rax,[rcx]", "mov rcx,8000000000000000h", "xor rcx,rax"]),
        "101989 JSON value native destructor",
    )?;
    Ok((direct_call(scan, site, push)?, drop))
}

pub(crate) fn inline_producer(
    scan: &ReferenceScan<'_, '_>,
    schema: &EventSchema,
) -> Result<InlineProducer, String> {
    let c = body(scan, schema.emitter)?;
    require(
        c.len() == 66
            && block(
                &c,
                48,
                &[
                    "mov rcx,rdi",
                    "mov rdx,rsi",
                    "xor r8d,r8d",
                    "mov r9,r14",
                    "@call",
                    "cmp qword ptr [rdi],0FFFFFFFFFFFFFFFFh",
                    "@je",
                ],
            ),
        "101989 emitter hands the event to its producer",
    )?;
    let producer = target(&c[52])?;
    let (start, producer_end) = scan
        .function_bounds(producer)
        .ok_or("science filter: 101989 producer bounds")?;
    require(start == producer, "101989 producer entry")?;
    let p = body(scan, producer)?;
    // Eight saved registers and a 268h frame with RBP=RSP+80h put the caller's fifth and sixth
    // arguments ([RSP+20h]/[RSP+28h]) at [RBP+250h]/[RBP+258h]: name length and moved map.
    require(
        block(
            &p,
            0,
            &[
                "push rbp",
                "push r15",
                "push r14",
                "push r13",
                "push r12",
                "push rsi",
                "push rdi",
                "push rbx",
                "sub rsp,268h",
                "lea rbp,[rsp+80h]",
                "mov qword ptr [rbp+1E0h],0FFFFFFFFFFFFFFFEh",
                "mov r15,rcx",
                "mov rdi,[rbp+250h]",
            ],
        ),
        "101989 producer frame and argument slots",
    )?;
    let gate = seq(
        &p,
        &["cmp byte ptr [rdx+6E5h],0", "@je"],
        "101989 producer native analytics switch",
    )?;
    let reject = at(&p, target(&p[gate + 1])?)?;
    require(
        p[reject].text == "mov qword ptr [r15],0FFFFFFFFFFFFFFFFh" && shape(&p[reject + 1], "@jmp"),
        "101989 producer native reject writes the absent output",
    )?;
    let tail = at(&p, target(&p[reject + 1])?)?;
    require(
        block(
            &p,
            tail,
            &["mov rcx,[rbp+258h]", "@call", "mov rax,r15", "add rsp,268h"],
        ),
        "101989 producer native reject drops only the moved map",
    )?;
    let map_drop = target(&p[tail + 1])?;
    let d = body(scan, map_drop)?;
    require(
        d.len() == 16
            && block(
                &d,
                0,
                &[
                    "push rbp",
                    "sub rsp,30h",
                    "lea rbp,[rsp+30h]",
                    "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
                    "mov rax,rcx",
                    "add rcx,18h",
                    "mov [rbp-10h],rax",
                    "lea rdx,[rax+38h]",
                    "mov r8d,8",
                    "mov r9d,10h",
                    "@call",
                    "nop",
                    "mov rcx,[rbp-10h]",
                    "add rsp,30h",
                    "pop rbp",
                    "@jmp",
                ],
            ),
        "101989 properties map native destructor",
    )?;
    let refs = scan.code_refs(producer..producer + 1);
    require(
        refs.iter()
            .all(|r| shape(&r.line, "@call") && r.line.target == Some(producer))
            && scan.pointers_to(producer).is_empty(),
        "101989 producer is only called directly",
    )?;
    let mut sites: Vec<usize> = refs.iter().map(|r| r.line.addr).collect();
    sites.sort_unstable();
    sites.dedup();
    require(
        !sites.is_empty()
            && sites.len() <= MAX_PRODUCER_SITES
            && sites.contains(&c[52].addr),
        "101989 bounded producer call sites",
    )?;
    let (telemetry, net_stats) = side_bodies(scan, &queue_reader_wire(scan)?)?;
    let (net_stats_push, value_drop) = net_stats_push(scan)?;
    let mut out = InlineProducer {
        telemetry,
        net_stats,
        net_stats_push,
        value_drop,
        producer,
        producer_end,
        native_reject: p[reject].addr,
        map_drop,
        site_count: sites.len(),
        sites: [0; MAX_PRODUCER_SITES],
        site_bytes: [[0; 5]; MAX_PRODUCER_SITES],
    };
    for (i, site) in sites.into_iter().enumerate() {
        let bytes: [u8; 5] = scan
            .read(site, 5)
            .and_then(|b| b.try_into().ok())
            .ok_or("science filter: 101989 producer call bytes")?;
        require(
            bytes[0] == 0xe8
                && x86::call_target(scan, &bytes, site).map(|(_, t)| t) == Some(producer),
            "101989 producer call is an ordinary CALL rel32",
        )?;
        out.sites[i] = site;
        out.site_bytes[i] = bytes;
    }
    Ok(out)
}
