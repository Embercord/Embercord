//! Immutable-image preflight only. No hook, image write, or runtime activation.
//! All addresses are rediscovered; instruction shapes deliberately fail closed on compiler drift.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};

/// Copyable evidence for the existing post-unlock empty-batch branch, never an install command.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsDiscard {
    pub branch_site: usize,
    pub expected_bytes: [u8; 6],
    pub native_cleanup_target: usize,
}

fn require(value: bool, label: &str) -> Result<(), String> {
    value
        .then_some(())
        .ok_or_else(|| format!("metrics discard: {label}"))
}
fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    require(
        values.len() == 1,
        &format!("{label}: expected one, found {}", values.len()),
    )?;
    Ok(values.remove(0))
}
fn body(image: &Image<'_>, address: usize) -> Result<Vec<x86::Line>, String> {
    let (start, end) = image
        .function_bounds(address)
        .ok_or_else(|| format!("metrics discard: missing unwind bounds for {address:#x}"))?;
    require(
        start == address && end > start && end - start < 0x5000 && image.is_code(start),
        "function bounds",
    )?;
    Ok(x86::disasm(
        image
            .read(start, end - start)
            .ok_or("metrics discard: unmapped code")?,
        start,
        usize::MAX,
    ))
}
fn matches(line: &x86::Line, shape: &str) -> bool {
    match shape {
        "@call" => line.len == 5 && line.text.starts_with("call ") && line.target.is_some(),
        "@je" => line.text.starts_with("je ") && line.target.is_some(),
        "@jne" => line.text.starts_with("jne ") && line.target.is_some(),
        "@jmp" => line.text.starts_with("jmp ") && line.target.is_some(),
        "@lea-r9" => line.text.starts_with("lea r9,[") && line.target.is_some(),
        "@lea-rax" => line.text.starts_with("lea rax,[") && line.target.is_some(),
        "@lea-rcx" => line.text.starts_with("lea rcx,[") && line.target.is_some(),
        "@lea-r8" => line.text.starts_with("lea r8,[") && line.target.is_some(),
        _ => line.text == shape,
    }
}
fn seq(lines: &[x86::Line], shapes: &[&str], label: &str) -> Result<usize, String> {
    one(
        lines
            .windows(shapes.len())
            .enumerate()
            .filter_map(|(i, w)| {
                w.iter()
                    .zip(shapes)
                    .all(|(l, s)| matches(l, s))
                    .then_some(i)
            })
            .collect(),
        label,
    )
}
fn target(line: &x86::Line) -> Result<usize, String> {
    line.target
        .ok_or_else(|| "metrics discard: missing decoded target".into())
}
fn at(lines: &[x86::Line], address: usize) -> Result<usize, String> {
    one(
        lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| (l.addr == address).then_some(i))
            .collect(),
        "instruction boundary",
    )
}
fn call_to(lines: &[x86::Line], callee: usize) -> bool {
    lines
        .iter()
        .any(|l| matches(l, "@call") && l.target == Some(callee))
}
fn readonly(image: &Image<'_>, address: usize, len: usize) -> bool {
    image.segments.iter().any(|s| {
        !s.executable
            && !s.writable
            && s.contains(address)
            && address.checked_add(len).is_some_and(|end| {
                s.addr
                    .checked_add(s.bytes.len())
                    .is_some_and(|segment_end| end <= segment_end)
            })
    })
}

/// Requires one endpoint, one owned future table, one submitting flusher and precisely the three
/// observed direct caller shapes. Missing/duplicate/inconsistent evidence returns no metadata.
// Two explicit compiler/layout profiles share the same ownership proof. Each
// changed field is independently checked; no address or uniform-offset fallback.
fn locate_profile(scan: &ReferenceScan<'_, '_>, current: bool) -> Result<MetricsDiscard, String> {
    let shape =
        |legacy: &'static str, official: &'static str| if current { official } else { legacy };
    require(scan.pointer_width == 8, "requires 64-bit image")?;
    let endpoint = one(scan.find_bytes(b"/metrics/v2"), "endpoint constant")?;
    require(readonly(scan, endpoint, 11), "endpoint storage")?;
    let reference = one(
        scan.code_refs(endpoint..endpoint + 1),
        "endpoint instruction reference",
    )?;
    let poll_address = reference.function;
    let poll = body(scan, poll_address)?;
    let p = seq(
        &poll,
        &[
            "@lea-r9",
            shape("mov [rcx+288h],r9", "mov [rcx+310h],r9"),
            shape(
                "mov qword ptr [rcx+290h],0Bh",
                "mov qword ptr [rcx+318h],0Bh",
            ),
            shape("mov [rcx+298h],r10", "mov [rcx+320h],rdx"),
            shape("mov [rcx+2A0h],rax", "mov [rcx+328h],rax"),
            shape("lea r11,[rcx+300h]", "lea r11,[rcx+388h]"),
            shape("mov byte ptr [rcx+300h],0", "mov byte ptr [rcx+388h],0"),
            shape("movq xmm0,rdx", "movq xmm0,r10"),
            "movq xmm1,r9",
            "punpcklqdq xmm0,xmm1",
            shape("mov edx,0Bh", "mov r10d,0Bh"),
            "@jmp",
        ],
        "endpoint pointer/length state",
    )?;
    require(
        poll[p].addr == reference.line.addr && target(&poll[p])? == endpoint,
        "endpoint identity",
    )?;
    require(
        poll.iter().any(|l| {
            l.text
                == shape(
                    "movzx eax,byte ptr [rcx+308h]",
                    "movzx eax,byte ptr [rcx+390h]",
                )
        }),
        "poll state byte",
    )?;
    let pending = seq(
        &poll,
        &[
            shape("lea rdx,[rcx+2A8h]", "lea rdx,[rcx+330h]"),
            "lea rcx,[rbp+18h]",
            "mov [rbp+0A0h],rdx",
            "@call",
            "nop",
            "mov r14,[rbp+18h]",
            "cmp r14,0FFFFFFFFFFFFFFFEh",
            "@jne",
            "mov rax,[rbp+0B0h]",
            "mov byte ptr [rax],3",
            "mov bl,3",
            "@jmp",
        ],
        "nested request/pending state",
    )?;
    require(
        scan.is_code(target(&poll[pending + 3])?),
        "nested poll target",
    )?;
    let state = seq(
        &poll,
        &[
            "cmp r14d,0FFFFFFFEh",
            "sete al",
            "mov rcx,[rbp+0B8h]",
            shape("mov [rcx+308h],bl", "mov [rcx+390h],bl"),
            "add rsp,150h",
        ],
        "poll result/state commit",
    )?;
    require(
        target(&poll[pending + 11])? == poll[state].addr,
        "pending state commit edge",
    )?;
    seq(
        &poll,
        &[
            "mov bl,1",
            "mov rcx,[rbp+0B8h]",
            shape("cmp byte ptr [rcx+309h],1", "cmp byte ptr [rcx+391h],1"),
            "@jne",
        ],
        "completed state",
    )?;

    let tables = scan
        .find_bytes(&(poll_address as u64).to_le_bytes())
        .into_iter()
        .filter_map(|slot| {
            let table = slot.checked_sub(24)?;
            (readonly(scan, table, 32)
                && scan.read_usize(table + 8) == Some(if current { 0x398 } else { 0x310 })
                && scan.read_usize(table + 16) == Some(8)
                && scan
                    .read_usize(table)
                    .is_some_and(|drop| scan.is_code(drop)))
            .then_some(table)
        })
        .collect();
    let table = one(tables, "drop/size/alignment/poll table")?;
    if current {
        require(
            scan.code_refs(poll_address..poll_address + 1).is_empty()
                && scan.pointers_to(poll_address) == vec![table + 24],
            "current metrics poll is owned only by the validated future table",
        )?;
    }
    let drop_address = scan
        .read_usize(table)
        .ok_or("metrics discard: drop pointer")?;
    let drop = body(scan, drop_address)?;
    let table_use = one(
        scan.code_refs(table..table + 1),
        "future table executable use",
    )?;
    require(
        matches(&table_use.line, "@lea-r9"),
        "future table passed as R9",
    )?;
    let flusher = table_use.function;
    let flush = body(scan, flusher)?;

    let q = seq(
        &flush,
        &[
            "mov rsi,rcx",
            "mov r12,[rcx]",
            shape("lea rdi,[r12+9668h]", "lea rdi,[r12+0A538h]"),
            "mov cl,1",
            "xor eax,eax",
            shape(
                "lock cmpxchg [r12+9668h],cl",
                "lock cmpxchg [r12+0A538h],cl",
            ),
            "@jne",
            shape("mov rax,[r12+9680h]", "mov rax,[r12+0A560h]"),
            shape("mov [rbp+3F0h],rax", "mov [rbp+4D0h],rax"),
            shape("movups xmm0,[r12+9670h]", "movups xmm0,[r12+0A550h]"),
            shape("movaps [rbp+3E0h],xmm0", "movaps [rbp+4C0h],xmm0"),
            shape(
                "mov qword ptr [r12+9670h],0",
                "mov qword ptr [r12+0A550h],0",
            ),
            shape(
                "mov qword ptr [r12+9678h],8",
                "mov qword ptr [r12+0A558h],8",
            ),
            shape(
                "mov qword ptr [r12+9680h],0",
                "mov qword ptr [r12+0A560h],0",
            ),
            "xor ecx,ecx",
            "mov al,1",
            shape(
                "lock cmpxchg [r12+9668h],cl",
                "lock cmpxchg [r12+0A538h],cl",
            ),
            "@jne",
            shape("cmp qword ptr [rbp+3F0h],0", "cmp qword ptr [rbp+4D0h],0"),
            "@je",
            shape("cmp byte ptr [r12+654h],0", "cmp byte ptr [r12+7A5h],0"),
            "@je",
        ],
        "detach/empty replacement/unlock/two no-send conditions",
    )?;
    let cleanup_address = target(&flush[q + 19])?;
    require(
        target(&flush[q + 21])? == cleanup_address,
        "both no-send edges converge",
    )?;
    let c = at(&flush, cleanup_address)?;
    let cleanup = &[
        shape("lea rcx,[rbp+3E0h]", "lea rcx,[rbp+4C0h]"),
        "@call",
        "nop",
        shape("lea rcx,[rbp+3E0h]", "lea rcx,[rbp+4C0h]"),
        "@call",
        "nop",
        shape("add rsp,4E0h", "add rsp,570h"),
        "pop rbx",
        "pop rdi",
        "pop rsi",
        "pop r12",
        "pop r14",
        "pop r15",
        "pop rbp",
        "ret",
    ];
    require(
        seq(&flush, cleanup, "native cleanup and normal epilogue")? == c,
        "cleanup entry",
    )?;
    let element_loop = target(&flush[c + 1])?;
    let free_vector = target(&flush[c + 4])?;
    let acquire = at(&flush, target(&flush[q + 6])?)?;
    require(
        seq(
            &flush,
            &["mov rcx,rdi", "mov r8d,0FFFFFFFFh", "@call", "@jmp"],
            "contended acquisition",
        )? == acquire
            && target(&flush[acquire + 3])? == flush[q + 7].addr,
        "acquire resumes before detach",
    )?;
    let release = at(&flush, target(&flush[q + 17])?)?;
    require(
        seq(
            &flush,
            &[
                shape("mov byte ptr [rbp+457h],1", "mov byte ptr [rbp+4E7h],1"),
                "mov rcx,rdi",
                "xor edx,edx",
                "@call",
                "nop",
                "@jmp",
            ],
            "contended release",
        )? == release
            && target(&flush[release + 5])? == flush[q + 18].addr,
        "unlock slow path resumes at conditions",
    )?;
    require(
        target(&flush[acquire + 2])? != target(&flush[release + 3])?,
        "distinct acquire/release helpers",
    )?;

    let table_slot = if current { 14 } else { 13 };
    let task_slot = if current { 18 } else { 17 };
    let handoff = if current {
        vec![
            shape("mov ecx,310h", "mov ecx,398h"),
            "mov edx,8",
            "@call",
            "test rax,rax",
            "@je",
            "mov rdi,rax",
            "lea rdx,[rbp-50h]",
            shape("mov r8d,310h", "mov r8d,398h"),
            "mov rcx,rax",
            "@call",
            shape("mov byte ptr [rbp+457h],0", "mov byte ptr [rbp+4E7h],0"),
            "@lea-rax",
            "mov [rsp+28h],rax",
            "mov qword ptr [rsp+20h],0",
            "@lea-r9",
            "mov rcx,rsi",
            "mov dl,1",
            "mov r8,rdi",
            "@call",
        ]
    } else {
        vec![
            shape("mov ecx,310h", "mov ecx,398h"),
            "mov edx,8",
            "@call",
            "test rax,rax",
            "@je",
            "mov rdi,rax",
            "lea rdx,[rbp-50h]",
            shape("mov r8d,310h", "mov r8d,398h"),
            "mov rcx,rax",
            "@call",
            shape("mov byte ptr [rbp+457h],0", "mov byte ptr [rbp+4E7h],0"),
            "@lea-rax",
            "mov [rsp+20h],rax",
            "@lea-r9",
            "mov rcx,rsi",
            "mov dl,1",
            "mov r8,rdi",
            "@call",
        ]
    };
    let a = seq(&flush, &handoff, "owned allocation/copy/table/task handoff")?;
    require(
        flush[a + table_slot].addr == table_use.line.addr
            && target(&flush[a + table_slot])? == table
            && q + 21 < a
            && a + task_slot < c,
        "submission follows no-send conditions",
    )?;
    seq(
        &flush,
        &[
            shape("movaps xmm0,[rbp+3E0h]", "movaps xmm0,[rbp+4C0h]"),
            "movaps [rbp-50h],xmm0",
            shape("mov rax,[rbp+3F0h]", "mov rax,[rbp+4D0h]"),
            "mov [rbp-40h],rax",
            shape("mov byte ptr [rbp+2B8h],0", "mov byte ptr [rbp+340h],0"),
            "@call",
        ],
        "detached vector moved into unpolled future",
    )?;
    let task = body(scan, target(&flush[a + task_slot])?)?;
    seq(
        &task,
        if current {
            &[
                "mov r14,r9",
                "mov r15,r8",
                "mov rax,[rbp+140h]",
                "mov [rbp+0D0h],rax",
                "mov [rbp+10h],r8",
                "mov [rbp+18h],r9",
            ]
        } else {
            &[
                "mov r14,r9",
                "mov r15,r8",
                "mov [rbp+18h],r8",
                "mov [rbp+20h],r9",
            ]
        },
        "task owns future pair",
    )?;
    seq(
        &task,
        &[
            "mov [rbp+80h],r15",
            "mov [rbp+88h],r14",
            "mov byte ptr [rbp+0B0h],0",
        ],
        "task retained pair/state",
    )?;
    seq(
        &task,
        &[
            "movups xmm0,[rbp+70h]",
            "movups xmm1,[rbp+80h]",
            "movups xmm2,[rbp+90h]",
            "movups xmm3,[rbp+0A0h]",
            "movups [rbp-38h],xmm0",
            "movups [rbp-28h],xmm1",
            "movups [rbp-18h],xmm2",
            "movups [rbp-8],xmm3",
            "mov rax,[rbp+0B0h]",
            "mov [rbp+8],rax",
            "@call",
            "mov ecx,70h",
            "mov edx,8",
            "@call",
        ],
        "task pair copied into wrapper source",
    )?;
    let alloc = seq(
        &task,
        &["mov ecx,70h", "mov edx,8", "@call", "test rax,rax", "@je"],
        "task wrapper allocation",
    )?;
    require(
        target(&task[alloc + 2])? == target(&flush[a + 2])?,
        "shared native allocator",
    )?;
    require(
        seq(
            &task,
            &[
                "movaps xmm0,[rbp]",
                "movups [rax+60h],xmm0",
                "movaps xmm0,[rbp-10h]",
                "movups [rax+50h],xmm0",
                "movaps xmm0,[rbp-20h]",
                "movups [rax+40h],xmm0",
                "movaps xmm0,[rbp-60h]",
                "movaps xmm1,[rbp-50h]",
                "movaps xmm2,[rbp-40h]",
                "movaps xmm3,[rbp-30h]",
                "movups [rax+30h],xmm3",
                "movups [rax+20h],xmm2",
                "movups [rax+10h],xmm1",
                shape("mov [rbp+0C0h],rax", "mov [rbp+0C8h],rax"),
                "movups [rax],xmm0",
            ],
            "task wrapper heap copy",
        )? == alloc + 5,
        "copy immediately after successful wrapper allocation",
    )?;

    // Drop's state-zero and state-three paths share the same element destructor/free pair.
    let d = seq(
        &drop,
        &[
            shape(
                "movzx eax,byte ptr [rcx+308h]",
                "movzx eax,byte ptr [rcx+390h]",
            ),
            "test eax,eax",
            "@je",
            "cmp eax,3",
            "@jne",
            shape("cmp byte ptr [rcx+300h],3", "cmp byte ptr [rcx+388h],3"),
            "mov [rbp-8],rcx",
            "@jne",
        ],
        "owned drop state dispatch",
    )?;
    let completed = at(&drop, target(&drop[d + 4])?)?;
    require(
        drop[completed..].iter().map(|l| l.text.as_str()).eq([
            "add rsp,38h",
            "pop rsi",
            "pop rbp",
            "ret",
        ]),
        "completed drop returns",
    )?;
    let zero = at(&drop, target(&drop[d + 2])?)?;
    require(
        drop[zero].text == "mov rax,[rcx+60h]"
            && drop
                .get(zero + 1)
                .is_some_and(|l| l.text == "lock dec qword ptr [rax]"),
        "unpolled drop context ownership",
    )?;
    require(
        drop.iter()
            .filter(|l| matches(l, "@call") && l.target == Some(element_loop))
            .count()
            == 2
            && drop.last().is_some_and(|l| l.text == "ret"),
        "both owned drop paths destroy vector",
    )?;
    require(
        drop.iter()
            .any(|l| matches(l, "@jmp") && l.target == Some(free_vector)),
        "owned drop frees vector",
    )?;
    let nested_drop = seq(
        &drop,
        &[
            shape("lea rcx,[rax+2A8h]", "lea rcx,[rax+330h]"),
            "@call",
            "nop",
        ],
        "pending nested request drop",
    )?;
    let request_drop = seq(
        &drop,
        &["lea rcx,[rax+68h]", "@call", "nop"],
        "pending request storage drop",
    )?;
    require(
        call_to(&poll, target(&drop[nested_drop + 1])?)
            && call_to(&poll, target(&drop[request_drop + 1])?),
        "poll/drop share nested ownership cleanup",
    )?;

    let elements = body(scan, element_loop)?;
    let element_drop = if current {
        current_elements(&elements)?
    } else {
        let e = seq(
            &elements,
            &[
                "mov rax,rcx",
                "mov rcx,[rcx+8]",
                "mov rax,[rax+10h]",
                "mov [rbp-10h],rax",
            ],
            "vector pointer/length",
        )?;
        require(e > 0, "element loop prologue")?;
        let loop_at = seq(
            &elements,
            &[
                "mov rax,[rbp-10h]",
                "test rax,rax",
                "@je",
                "lea rsi,[rcx+48h]",
                "dec rax",
                "mov [rbp-10h],rax",
                "mov [rbp-18h],rsi",
                "@call",
                "nop",
                "mov rcx,rsi",
                "@jmp",
            ],
            "native stride-48 element drop loop",
        )?;
        require(
            target(&elements[loop_at + 10])? == elements[loop_at].addr,
            "element loop back edge",
        )?;
        let loop_end = at(&elements, target(&elements[loop_at + 2])?)?;
        require(
            elements[loop_end..].iter().map(|l| l.text.as_str()).eq([
                "add rsp,40h",
                "pop rdi",
                "pop rsi",
                "pop rbp",
                "ret",
            ]),
            "empty vector skips destruction",
        )?;
        target(&elements[loop_at + 7])?
    };
    let element = body(scan, element_drop)?;
    require(
        call_to(&element, element_drop),
        "recursive native element ownership drop",
    )?;
    // This stackless leaf legitimately has no unwind record. Decode exactly its complete
    // 32-byte leaf, never the probe's former synthetic +0x500 function fallback.
    require(
        scan.is_code(free_vector),
        "native vector-free executable leaf",
    )?;
    let free = x86::disasm(
        scan.read(free_vector, 32)
            .ok_or("metrics discard: unmapped free leaf")?,
        free_vector,
        usize::MAX,
    );
    require(
        free.len() == 9
            && free
                .last()
                .is_some_and(|l| l.addr + l.len == free_vector + 32)
            && scan
                .function_bounds(free_vector)
                .is_none_or(|(start, end)| start == free_vector && end >= free_vector + 32),
        "native free leaf extent",
    )?;
    require(
        seq(
            &free,
            &[
                "mov rax,[rcx]",
                "test rax,rax",
                "@je",
                "mov rcx,[rcx+8]",
                "shl rax,3",
                "lea rdx,[rax+rax*8]",
                "mov r8d,8",
                "@jmp",
                "ret",
            ],
            "capacity times 0x48/alignment-8 free leaf",
        )? == 0
            && target(&free[2])? == free[8].addr,
        "zero capacity skips native free",
    )?;
    let deallocate = target(&free[7])?;
    if current {
        current_task_ownership(scan, &task, deallocate)?;
    }
    require(
        call_to(&element, deallocate),
        "element and backing allocation use native deallocator",
    )?;
    let allocator = body(scan, target(&flush[a + 2])?)?;
    let deallocator = body(scan, deallocate)?;
    require(
        allocator.iter().filter_map(|l| l.target).any(|t| {
            deallocator
                .iter()
                .any(|l| l.target == Some(t) && l.text.starts_with("lea rcx,["))
        }),
        "allocator/deallocator share native arena",
    )?;

    validate_callers(
        scan,
        flusher,
        target(&flush[acquire + 2])?,
        target(&flush[release + 3])?,
        if current {
            QueueProfile::Current
        } else {
            QueueProfile::Legacy
        },
    )?;
    let branch_site = flush[q + 19].addr;
    let bytes = scan
        .read(branch_site, 6)
        .ok_or("metrics discard: branch bytes")?;
    require(
        flush[q + 19].len == 6 && bytes[..2] == [0x0f, 0x84],
        "near JE expected bytes",
    )?;
    Ok(MetricsDiscard {
        branch_site,
        expected_bytes: bytes
            .try_into()
            .map_err(|_| "metrics discard: branch width")?,
        native_cleanup_target: cleanup_address,
    })
}

/// Queue field offsets differ per proven profile; the caller roles and shapes are the same.
#[derive(Clone, Copy, PartialEq, Eq)]
enum QueueProfile {
    Legacy,
    Current,
    Phoenix101989,
}

fn validate_callers(
    scan: &ReferenceScan<'_, '_>,
    flusher: usize,
    acquire: usize,
    release: usize,
    profile: QueueProfile,
) -> Result<(), String> {
    let current = profile != QueueProfile::Legacy;
    let shape = |legacy: &'static str, official: &'static str| match profile {
        QueueProfile::Legacy => legacy,
        QueueProfile::Current => official,
        QueueProfile::Phoenix101989 => match official {
            "mov [rdi+0A560h],r14" => "mov [rdi+0B298h],r14",
            "movzx r15d,byte ptr [rdi+0A568h]" => "movzx r15d,byte ptr [rdi+0B2A0h]",
            "mov byte ptr [rdi+0A568h],1" => "mov byte ptr [rdi+0B2A0h],1",
            "lock cmpxchg [rdi+0A538h],cl" => "lock cmpxchg [rdi+0B270h],cl",
            "mov rax,[rdi+0A558h]" => "mov rax,[rdi+0B290h]",
            other => other,
        },
    };
    if current {
        require(
            scan.pointers_to(flusher).is_empty() && scan.code_refs(flusher..flusher + 1).len() == 3,
            "current flusher has only three direct callers and no address-taken uses",
        )?;
    }
    let callers = scan
        .code_refs(flusher..flusher + 1)
        .into_iter()
        .filter(|r| matches(&r.line, "@call"))
        .collect::<Vec<_>>();
    require(
        callers.len() == 3,
        "expected exactly three decoded direct callers",
    )?;
    let mut timer_a = 0;
    let mut timer_b = 0;
    let mut enqueuer = 0;
    for caller in callers {
        let code = body(scan, caller.function)?;
        let call = at(&code, caller.line.addr)?;
        let timer_tail = ["mov eax,1", "mov edx,1D4C0h", "add rsp,28h", "ret"];
        if code[call + 1..]
            .iter()
            .map(|l| l.text.as_str())
            .eq(timer_tail)
        {
            require(
                call > 0 && code[call - 1].text == "mov rcx,rdx",
                "timer supplies owner",
            )?;
            if seq(
                &code,
                &[
                    "sub rsp,28h",
                    "mov al,1",
                    "xchg [rcx],al",
                    "test al,al",
                    "@je",
                    "mov rcx,rdx",
                    "@call",
                ],
                "first timer shape",
            )
            .is_ok()
            {
                require(
                    target(&code[4])? == code[call + 1].addr,
                    "first timer completion edge",
                )?;
                timer_a += 1;
            } else {
                require(
                    seq(
                        &code,
                        &[
                            "sub rsp,28h",
                            "movzx eax,byte ptr [rcx]",
                            "mov [rsp+27h],al",
                            "mov al,1",
                            "xchg [rsp+27h],al",
                            "test al,al",
                            "@je",
                            "mov rcx,rdx",
                            "@call",
                        ],
                        "second timer shape",
                    )? == 0
                        && target(&code[6])? == code[call + 1].addr,
                    "second timer completion edge",
                )?;
                timer_b += 1;
            }
        } else {
            let e = seq(
                &code,
                &[
                    "inc r14",
                    shape("mov [rdi+9680h],r14", "mov [rdi+0A560h],r14"),
                    "cmp r14,64h",
                    "setae r14b",
                    shape(
                        "movzx r15d,byte ptr [rdi+9688h]",
                        "movzx r15d,byte ptr [rdi+0A568h]",
                    ),
                    shape("mov byte ptr [rdi+9688h],1", "mov byte ptr [rdi+0A568h],1"),
                    "xor ecx,ecx",
                    "mov al,1",
                    shape(
                        "lock cmpxchg [rdi+9668h],cl",
                        "lock cmpxchg [rdi+0A538h],cl",
                    ),
                    "@jne",
                ],
                "enqueuer same queue/threshold/unlock",
            )?;
            let t = seq(
                &code,
                &[
                    "or bl,r14b",
                    "@je",
                    "mov byte ptr [rbp+0Fh],0",
                    "mov rcx,rsi",
                    "@call",
                    "nop",
                    "add rsp,98h",
                    "pop rbx",
                    "pop rdi",
                    "pop rsi",
                    "pop r14",
                    "pop r15",
                    "pop rbp",
                    "ret",
                ],
                "enqueuer immediate/threshold call and ignored return",
            )?;
            require(
                call == t + 4 && e < t && target(&code[t + 1])? == code[t + 6].addr,
                "enqueuer completion edge",
            )?;
            seq(&code, &["mov rsi,rcx", "mov rdi,[rcx]"], "enqueuer owner")?;
            seq(
                &code,
                &[
                    "mov cl,1",
                    "xor eax,eax",
                    shape(
                        "lock cmpxchg [rdi+9668h],cl",
                        "lock cmpxchg [rdi+0A538h],cl",
                    ),
                    "@jne",
                ],
                "enqueuer acquires same lock",
            )?;
            seq(
                &code,
                &[
                    shape("mov rax,[rdi+9678h]", "mov rax,[rdi+0A558h]"),
                    "lea rcx,[r14+r14*8]",
                    "mov r8,[rbp]",
                    "mov rdx,[r8+40h]",
                    "mov [rax+rcx*8+40h],rdx",
                    "movups xmm0,[r8]",
                    "movups xmm1,[r8+10h]",
                    "movups xmm2,[r8+20h]",
                    "movups xmm3,[r8+30h]",
                    "movups [rax+rcx*8+30h],xmm3",
                    "movups [rax+rcx*8+20h],xmm2",
                    "movups [rax+rcx*8+10h],xmm1",
                    "movups [rax+rcx*8],xmm0",
                ],
                "enqueuer owned stride-48 record",
            )?;
            require(
                call_to(&code, acquire) && call_to(&code, release),
                "enqueuer shares lock helpers",
            )?;
            enqueuer += 1;
        }
    }
    require(
        (timer_a, timer_b, enqueuer) == (1, 1, 1),
        "unique caller roles",
    )
}

fn current_elements(code: &[x86::Line]) -> Result<usize, String> {
    let expected = [
        "push rbp",
        "push rsi",
        "sub rsp,38h",
        "lea rbp,[rsp+30h]",
        "mov qword ptr [rbp],0FFFFFFFFFFFFFFFEh",
        "mov rax,[rcx+10h]",
        "test rax,rax",
        "@je",
        "mov rcx,[rcx+8]",
        "mov edx,1",
        "sub rdx,rax",
        "nop [rax+rax]",
        "mov [rbp-10h],rcx",
        "mov [rbp-8],rdx",
        "@call",
        "nop",
        "mov rcx,[rbp-10h]",
        "add rcx,48h",
        "mov rdx,[rbp-8]",
        "inc rdx",
        "cmp rdx,1",
        "@jne",
        "add rsp,38h",
        "pop rsi",
        "pop rbp",
        "ret",
    ];
    require(
        code.len() == expected.len()
            && seq(code, &expected, "current complete stride-48 element loop")? == 0,
        "current element loop extent",
    )?;
    require(
        target(&code[7])? == code[22].addr && target(&code[21])? == code[12].addr,
        "current zero length skips drop; negative counter drops exactly length records",
    )?;
    target(&code[14])
}

// The current task constructor still owns a 0x70-byte wrapper. Follow its
// original/pending pair moves, native dispatch and both destruction paths.
fn current_task_ownership(
    scan: &ReferenceScan<'_, '_>,
    task: &[x86::Line],
    deallocate: usize,
) -> Result<(), String> {
    task_ownership(
        scan,
        task,
        deallocate,
        &[
            "mov rcx,[rbp+0C8h]",
            "mov [rbp+58h],rcx",
            "@lea-rcx",
            "mov [rbp+60h],rcx",
            "mov [rbp+68h],rax",
        ],
    )
}

fn task_ownership(
    scan: &ReferenceScan<'_, '_>,
    task: &[x86::Line],
    deallocate: usize,
    capture_shape: &[&str; 5],
) -> Result<(), String> {
    let capture = seq(
        task,
        capture_shape,
        "current task owns allocated wrapper and its exact table",
    )?;
    let table = target(&task[capture + 2])?;
    require(
        readonly(scan, table, 32)
            && scan.read_usize(table + 8) == Some(0x70)
            && scan.read_usize(table + 16) == Some(8),
        "current task wrapper owned extent",
    )?;
    let wrapper_poll = body(
        scan,
        scan.read_usize(table + 24)
            .ok_or("metrics discard: wrapper poll")?,
    )?;
    let wrapper_drop = body(
        scan,
        scan.read_usize(table)
            .ok_or("metrics discard: wrapper drop")?,
    )?;
    let initial = seq(
        &wrapper_poll,
        &[
            "movups xmm0,[rdi+28h]",
            "movups xmm1,[rdi+38h]",
            "movups [rdi+48h],xmm0",
            "movups [rdi+58h],xmm1",
            "lea rcx,[rdi+58h]",
            "@call",
            "nop",
            "mov ebx,eax",
            "mov sil,3",
            "test al,al",
            "@jne",
        ],
        "current wrapper moves captured future pair and preserves native AL result",
    )?;
    let dispatch = seq(
        &wrapper_poll,
        &[
            "movzx eax,byte ptr [rdi+68h]",
            "@lea-rcx",
            "movsxd rax,[rcx+rax*4]",
            "add rax,rcx",
            "mov [rbp-8],rdi",
            "jmp rax",
        ],
        "current wrapper native state dispatch",
    )?;
    let states = target(&wrapper_poll[dispatch + 1])?;
    let state_target = |index: usize| {
        scan.read_u32(states + index * 4)
            .and_then(|offset| states.checked_add_signed(offset as i32 as isize))
    };
    require(
        readonly(scan, states, 16)
            && state_target(0) == Some(wrapper_poll[initial].addr)
            && state_target(3) == Some(wrapper_poll[initial + 4].addr),
        "current wrapper initial/resumed native states",
    )?;
    let invoke = target(&wrapper_poll[initial + 5])?;
    let invoke_code = x86::disasm(
        scan.read(invoke, 21)
            .ok_or("metrics discard: current native poll dispatch extent")?,
        invoke,
        usize::MAX,
    );
    require(
        invoke_code.len() == 5
            && invoke_code[4].addr + invoke_code[4].len == invoke + 21
            && invoke_code[..4].iter().map(|line| line.text.as_str()).eq([
                "mov r8,[rcx]",
                "mov rax,[rcx+8]",
                "mov rax,[rax+18h]",
                "mov rcx,r8",
            ])
            && invoke_code[4].text.starts_with("jmp qword ptr ["),
        "current complete slot-18 native poll tail dispatch; RDX unchanged",
    )?;
    let cfg = target(&invoke_code[4])?;
    let commit = seq(
        &wrapper_poll,
        &["mov rcx,[rbp-8]", "mov [rcx+68h],sil"],
        "current wrapper pending/completed state commit",
    )?;
    require(
        target(&wrapper_poll[initial + 10])? == wrapper_poll[commit].addr,
        "current pending AL path retains the owned pair without destruction",
    )?;
    let complete = seq(
        &wrapper_poll,
        &[
            "mov rax,[rbp-8]",
            "mov rcx,[rax+58h]",
            "mov [rbp-10h],rcx",
            "mov rax,[rax+60h]",
            "mov [rbp-18h],rax",
            "mov rax,[rax]",
            "test rax,rax",
            "@je",
            "mov rcx,[rbp-10h]",
        ],
        "current completed native future drop slot",
    )?;
    let drop_call = wrapper_poll
        .get(complete + 9)
        .ok_or("metrics discard: current completion drop call extent")?;
    require(
        drop_call.text.starts_with("call qword ptr [")
            && drop_call.target == Some(cfg)
            && Some(target(&wrapper_poll[complete + 7])?)
                == wrapper_poll.get(complete + 11).map(|line| line.addr),
        "current native drop dispatcher and absent-drop edge",
    )?;
    let complete_free = seq(
        &wrapper_poll,
        &[
            "mov rcx,[rbp-10h]",
            "mov rax,[rbp-18h]",
            "mov rdx,[rax+8]",
            "test rdx,rdx",
            "@je",
            "mov r8,[rax+10h]",
            "@call",
        ],
        "current completed future frees metadata size/alignment",
    )?;
    require(
        target(&wrapper_poll[complete_free + 6])? == deallocate,
        "current completed future uses native arena deallocator",
    )?;
    let context = seq(
        &wrapper_poll,
        &[
            "lea rcx,[rax+48h]",
            "mov [rbp-10h],rcx",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "mov rax,[rcx]",
            "lock dec qword ptr [rax]",
            "mov sil,1",
            "@jne",
        ],
        "current completion drops retained context and selects completed state",
    )?;
    require(
        complete < complete_free
            && complete_free < context
            && context < commit
            && target(&wrapper_poll[context + 8])? == wrapper_poll[commit].addr,
        "current completion destruction precedes state-one commit",
    )?;
    seq(
        &wrapper_poll,
        &[
            "mov eax,ebx",
            "add rsp,48h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop rbp",
            "ret",
        ],
        "current wrapper forwards native poll result without reinterpretation",
    )?;
    let delegate = seq(
        &wrapper_drop,
        &["mov [rbp-8],rcx", "@call", "nop", "mov rcx,[rbp-8]"],
        "current wrapper drop delegates owned future state",
    )?;
    let state_drop = body(scan, target(&wrapper_drop[delegate + 1])?)?;
    let dispatch = seq(
        &state_drop,
        &[
            "movzx eax,byte ptr [rsi+68h]",
            "cmp eax,3",
            "mov [rbp-10h],rsi",
            "@je",
            "test eax,eax",
            "@jne",
        ],
        "current wrapper drop distinguishes unpolled pending and completed states",
    )?;
    let pending = seq(
        &state_drop,
        &[
            "mov rax,[rsi+58h]",
            "mov [rbp-8],rax",
            "mov rax,[rsi+60h]",
            "mov [rbp-18h],rax",
        ],
        "current pending drop uses moved pair",
    )?;
    let zero = seq(
        &state_drop,
        &[
            "mov rax,[rbp-10h]",
            "mov rcx,[rax+38h]",
            "mov [rbp-8],rcx",
            "mov rax,[rax+40h]",
            "mov [rbp-18h],rax",
        ],
        "current initial drop uses original captured pair",
    )?;
    require(
        target(&state_drop[dispatch + 3])? == state_drop[pending].addr
            && dispatch < zero
            && zero < pending,
        "current initial and resumed ownership never overlap",
    )?;
    for pair_drop in [zero + 5, pending + 4] {
        let code = state_drop
            .get(pair_drop..pair_drop + 7)
            .ok_or("metrics discard: current native pair drop extent")?;
        require(
            code[0].text == "mov rax,[rax]"
                && code[1].text == "test rax,rax"
                && matches(&code[2], "@je")
                && code[3].text == "mov rcx,[rbp-8]"
                && code[4].text.starts_with("call qword ptr [")
                && code[4].target == Some(cfg)
                && code[5].text == "nop"
                && target(&code[2])? == code[6].addr,
            "current initial/pending branches load vtable drop slot zero before freeing",
        )?;
    }
    let done = at(&state_drop, target(&state_drop[dispatch + 5])?)?;
    require(
        done > pending,
        "current completed state skips both pair destruction paths",
    )?;
    require(
        state_drop
            .iter()
            .filter(|line| line.text.starts_with("call qword ptr [") && line.target == Some(cfg))
            .count()
            == 2,
        "current initial/pending branches each dispatch native future drop",
    )?;
    let frees = state_drop
        .windows(7)
        .filter(|w| {
            w.iter()
                .zip([
                    "mov rcx,[rbp-8]",
                    "mov rax,[rbp-18h]",
                    "mov rdx,[rax+8]",
                    "test rdx,rdx",
                    "@je",
                    "mov r8,[rax+10h]",
                    "@call",
                ])
                .all(|(line, shape)| matches(line, shape))
        })
        .collect::<Vec<_>>();
    require(
        frees.len() == 2 && frees.iter().all(|w| w[6].target == Some(deallocate)),
        "current initial/pending future frees use native size alignment and arena",
    )?;
    let drop_context = seq(
        &state_drop,
        &["lea rcx,[rax+48h]", "mov [rbp-8],rcx", "@call", "nop"],
        "current pending owned context destruction",
    )?;
    require(
        state_drop[drop_context + 2].target == wrapper_poll[context + 2].target,
        "current pending and completion share native context ownership cleanup",
    )?;
    Ok(())
}

pub fn locate_scanned(scan: &ReferenceScan<'_, '_>) -> Result<MetricsDiscard, String> {
    locate_profile(scan, false)
        .or_else(|legacy| {
            locate_profile(scan, true)
                .map_err(|current| format!("{legacy}; current {current}"))
        })
        .or_else(|prior| {
            locate_101989(scan).map_err(|new| format!("{prior}; 101989 {new}"))
        })
}

/// Phoenix 2.0.101989 re-derived discard proof. The poll builds its endpoint through a helper
/// instead of inline packing, the metrics state moved to a 0x340-byte table, and the flusher's
/// lock/vector/flag offsets all changed. The element loop and free leaf are extent-identical to
/// the current profile and are rechecked by the same functions.
fn locate_101989(scan: &ReferenceScan<'_, '_>) -> Result<MetricsDiscard, String> {
    require(scan.pointer_width == 8, "requires 64-bit image")?;
    let endpoint = one(scan.find_bytes(b"/metrics/v2"), "endpoint constant")?;
    require(readonly(scan, endpoint, 11), "endpoint storage")?;
    let reference = one(
        scan.code_refs(endpoint..endpoint + 1),
        "endpoint instruction reference",
    )?;
    let poll_address = reference.function;
    let poll = body(scan, poll_address)?;
    let p = seq(
        &poll,
        &[
            "@lea-r8",
            "lea rcx,[rbp+28h]",
            "mov r9d,0Bh",
            "@call",
            "nop",
            "mov rax,[rbp+38h]",
            "mov [rbp+0B0h],rax",
            "movups xmm0,[rbp+28h]",
            "movaps [rbp+0A0h],xmm0",
            "mov r10,[rbp+0D0h]",
            "mov [r10+330h],rax",
            "movups [r10+320h],xmm0",
        ],
        "endpoint pointer/length state",
    )?;
    require(
        poll[p].addr == reference.line.addr && target(&poll[p])? == endpoint,
        "endpoint identity",
    )?;
    require(
        poll
            .iter()
            .any(|l| l.text == "movzx eax,byte ptr [rcx+338h]"),
        "poll state byte",
    )?;
    let pending = seq(
        &poll,
        &[
            "lea rdx,[r10+320h]",
            "lea rcx,[rbp+28h]",
            "mov r8,rsi",
            "@call",
            "nop",
            "mov r14,[rbp+28h]",
            "cmp r14,0FFFFFFFFFFFFFFFEh",
            "@jne",
            "mov bl,3",
            "@jmp",
        ],
        "nested request/pending state",
    )?;
    require(
        scan.is_code(target(&poll[pending + 3])?),
        "nested poll target",
    )?;
    let state = seq(
        &poll,
        &[
            "cmp r14d,0FFFFFFFEh",
            "sete al",
            "mov rcx,[rbp+0D0h]",
            "mov [rcx+338h],bl",
            "add rsp,160h",
        ],
        "poll result/state commit",
    )?;
    require(
        target(&poll[pending + 9])? == poll[state].addr,
        "pending state commit edge",
    )?;
    seq(
        &poll,
        &[
            "mov bl,1",
            "mov rcx,[rbp+0D0h]",
            "cmp byte ptr [rcx+339h],1",
            "@jne",
        ],
        "completed state",
    )?;

    let tables = scan
        .find_bytes(&(poll_address as u64).to_le_bytes())
        .into_iter()
        .filter_map(|slot| {
            let table = slot.checked_sub(24)?;
            (readonly(scan, table, 32)
                && scan.read_usize(table + 8) == Some(0x340)
                && scan.read_usize(table + 16) == Some(8)
                && scan
                    .read_usize(table)
                    .is_some_and(|drop| scan.is_code(drop)))
                .then_some(table)
        })
        .collect();
    let table = one(tables, "drop/size/alignment/poll table")?;
    require(
        scan.code_refs(poll_address..poll_address + 1).is_empty()
            && scan.pointers_to(poll_address) == vec![table + 24],
        "current metrics poll is owned only by the validated future table",
    )?;
    let drop_address = scan
        .read_usize(table)
        .ok_or("metrics discard: drop pointer")?;
    let drop = body(scan, drop_address)?;
    let table_use = one(
        scan.code_refs(table..table + 1),
        "future table executable use",
    )?;
    require(
        matches(&table_use.line, "@lea-r9"),
        "future table passed as R9",
    )?;
    let flusher = table_use.function;
    let flush = body(scan, flusher)?;

    let q = seq(
        &flush,
        &[
            "mov rsi,rcx",
            "mov r12,[rcx]",
            "lea rdi,[r12+0B270h]",
            "mov cl,1",
            "xor eax,eax",
            "lock cmpxchg [r12+0B270h],cl",
            "@jne",
            "mov rax,[r12+0B298h]",
            "mov [rbp+470h],rax",
            "movups xmm0,[r12+0B288h]",
            "movaps [rbp+460h],xmm0",
            "mov qword ptr [r12+0B288h],0",
            "mov qword ptr [r12+0B290h],8",
            "mov qword ptr [r12+0B298h],0",
            "xor ecx,ecx",
            "mov al,1",
            "lock cmpxchg [r12+0B270h],cl",
            "@jne",
            "cmp qword ptr [rbp+470h],0",
            "@je",
            "cmp byte ptr [r12+7DDh],0",
            "@je",
        ],
        "detach/empty replacement/unlock/two no-send conditions",
    )?;
    let cleanup_address = target(&flush[q + 19])?;
    require(
        target(&flush[q + 21])? == cleanup_address,
        "both no-send edges converge",
    )?;
    let c = at(&flush, cleanup_address)?;
    let cleanup = &[
        "lea rcx,[rbp+460h]",
        "@call",
        "nop",
        "lea rcx,[rbp+460h]",
        "@call",
        "nop",
        "add rsp,510h",
        "pop rbx",
        "pop rdi",
        "pop rsi",
        "pop r12",
        "pop r14",
        "pop r15",
        "pop rbp",
        "ret",
    ];
    require(
        seq(&flush, cleanup, "native cleanup and normal epilogue")? == c,
        "cleanup entry",
    )?;
    let element_loop = target(&flush[c + 1])?;
    let free_vector = target(&flush[c + 4])?;
    let acquire = at(&flush, target(&flush[q + 6])?)?;
    require(
        seq(
            &flush,
            &["mov rcx,rdi", "mov r8d,0FFFFFFFFh", "@call", "@jmp"],
            "contended acquisition",
        )? == acquire
            && target(&flush[acquire + 3])? == flush[q + 7].addr,
        "acquire resumes before detach",
    )?;
    let release = at(&flush, target(&flush[q + 17])?)?;
    require(
        seq(
            &flush,
            &[
                "mov byte ptr [rbp+487h],1",
                "mov rcx,rdi",
                "xor edx,edx",
                "@call",
                "nop",
                "@jmp",
            ],
            "contended release",
        )? == release
            && target(&flush[release + 5])? == flush[q + 18].addr,
        "unlock slow path resumes at conditions",
    )?;
    require(
        target(&flush[acquire + 2])? != target(&flush[release + 3])?,
        "distinct acquire/release helpers",
    )?;

    let handoff = [
        "mov ecx,340h",
        "mov edx,8",
        "@call",
        "test rax,rax",
        "@je",
        "mov rdi,rax",
        "lea rdx,[rbp-50h]",
        "mov r8d,340h",
        "mov rcx,rax",
        "@call",
        "mov byte ptr [rbp+487h],0",
        "@lea-rax",
        "mov [rsp+28h],rax",
        "mov qword ptr [rsp+20h],0",
        "@lea-r9",
        "mov rcx,rsi",
        "mov dl,1",
        "mov r8,rdi",
        "@call",
    ];
    let a = seq(&flush, &handoff, "owned allocation/copy/table/task handoff")?;
    require(
        flush[a + 14].addr == table_use.line.addr
            && target(&flush[a + 14])? == table
            && q + 21 < a
            && a + 18 < c,
        "submission follows no-send conditions",
    )?;
    seq(
        &flush,
        &[
            "movaps xmm0,[rbp+460h]",
            "movaps [rbp-50h],xmm0",
            "mov rax,[rbp+470h]",
            "mov [rbp-40h],rax",
            "mov byte ptr [rbp+2E8h],0",
            "@call",
        ],
        "detached vector moved into unpolled future",
    )?;
    let task = body(scan, target(&flush[a + 18])?)?;
    seq(
        &task,
        &[
            "mov r14,r9",
            "mov r15,r8",
            "mov rax,[rbp+110h]",
            "mov [rbp+0A0h],rax",
            "mov [rbp+18h],r8",
            "mov [rbp+20h],r9",
        ],
        "task owns future pair",
    )?;
    seq(
        &task,
        &[
            "mov [rbp+58h],r15",
            "mov [rbp+60h],r14",
            "mov byte ptr [rbp+88h],0",
        ],
        "task retained pair/state",
    )?;
    seq(
        &task,
        &[
            "movups xmm0,[rbp+48h]",
            "movups xmm1,[rbp+58h]",
            "movups xmm2,[rbp+68h]",
            "movups xmm3,[rbp+78h]",
            "movups [rbp-38h],xmm0",
            "movups [rbp-28h],xmm1",
            "movups [rbp-18h],xmm2",
            "movups [rbp-8],xmm3",
            "mov rax,[rbp+88h]",
            "mov [rbp+8],rax",
            "@call",
            "mov ecx,70h",
            "mov edx,8",
            "@call",
        ],
        "task pair copied into wrapper source",
    )?;
    let alloc = seq(
        &task,
        &["mov ecx,70h", "mov edx,8", "@call", "test rax,rax", "@je"],
        "task wrapper allocation",
    )?;
    require(
        target(&task[alloc + 2])? == target(&flush[a + 2])?,
        "shared native allocator",
    )?;
    require(
        seq(
            &task,
            &[
                "movaps xmm0,[rbp]",
                "movups [rax+60h],xmm0",
                "movaps xmm0,[rbp-10h]",
                "movups [rax+50h],xmm0",
                "movaps xmm0,[rbp-20h]",
                "movups [rax+40h],xmm0",
                "movaps xmm0,[rbp-60h]",
                "movaps xmm1,[rbp-50h]",
                "movaps xmm2,[rbp-40h]",
                "movaps xmm3,[rbp-30h]",
                "movups [rax+30h],xmm3",
                "movups [rax+20h],xmm2",
                "movups [rax+10h],xmm1",
                "mov [rbp+98h],rax",
                "movups [rax],xmm0",
            ],
            "task wrapper heap copy",
        )? == alloc + 5,
        "copy immediately after successful wrapper allocation",
    )?;

    let d = seq(
        &drop,
        &[
            "movzx eax,byte ptr [rcx+338h]",
            "test eax,eax",
            "@je",
            "cmp eax,3",
            "@jne",
        ],
        "owned drop state dispatch",
    )?;
    let completed = at(&drop, target(&drop[d + 4])?)?;
    require(
        drop[completed..]
            .iter()
            .map(|l| l.text.as_str())
            .eq(["add rsp,48h", "pop rsi", "pop rbp", "ret"]),
        "completed drop returns",
    )?;
    let zero = at(&drop, target(&drop[d + 2])?)?;
    require(
        drop[zero].text == "mov rax,[rcx+60h]"
            && drop
                .get(zero + 1)
                .is_some_and(|l| l.text == "lock dec qword ptr [rax]"),
        "unpolled drop context ownership",
    )?;
    require(
        drop.iter()
            .filter(|l| matches(l, "@call") && l.target == Some(element_loop))
            .count()
            == 2
            && drop.last().is_some_and(|l| l.text == "ret"),
        "both owned drop paths destroy vector",
    )?;
    require(
        drop.iter()
            .any(|l| matches(l, "@jmp") && l.target == Some(free_vector)),
        "owned drop frees vector",
    )?;
    let request_drop = seq(
        &drop,
        &["lea rcx,[rax+68h]", "@call", "nop"],
        "pending request storage drop",
    )?;
    let nested = drop
        .windows(3)
        .filter(|w| {
            w[0].text == "lea rcx,[rax+18h]"
                && matches(&w[1], "@call")
                && w[2].text == "nop"
        })
        .collect::<Vec<_>>();
    require(
        nested.len() == 2
            && call_to(&poll, target(&drop[request_drop + 1])?)
            && nested.iter().all(|w| {
                call_to(&poll, w[1].target.unwrap_or(usize::MAX))
            }),
        "poll/drop share nested ownership cleanup",
    )?;

    let elements = body(scan, element_loop)?;
    let element_drop = current_elements(&elements)?;
    let element = body(scan, element_drop)?;
    require(
        call_to(&element, element_drop),
        "recursive native element ownership drop",
    )?;
    require(
        scan.is_code(free_vector),
        "native vector-free executable leaf",
    )?;
    let free = x86::disasm(
        scan.read(free_vector, 32)
            .ok_or("metrics discard: unmapped free leaf")?,
        free_vector,
        usize::MAX,
    );
    require(
        free.len() == 9
            && free
                .last()
                .is_some_and(|l| l.addr + l.len == free_vector + 32)
            && scan
                .function_bounds(free_vector)
                .is_none_or(|(start, end)| start == free_vector && end >= free_vector + 32),
        "native free leaf extent",
    )?;
    require(
        seq(
            &free,
            &[
                "mov rax,[rcx]",
                "test rax,rax",
                "@je",
                "mov rcx,[rcx+8]",
                "shl rax,3",
                "lea rdx,[rax+rax*8]",
                "mov r8d,8",
                "@jmp",
                "ret",
            ],
            "capacity times 0x48/alignment-8 free leaf",
        )? == 0
            && target(&free[2])? == free[8].addr,
        "zero capacity skips native free",
    )?;
    let deallocate = target(&free[7])?;
    require(
        call_to(&element, deallocate),
        "element and backing allocation use native deallocator",
    )?;
    let allocator = body(scan, target(&flush[a + 2])?)?;
    let deallocator = body(scan, deallocate)?;
    require(
        allocator.iter().filter_map(|l| l.target).any(|t| {
            deallocator
                .iter()
                .any(|l| l.target == Some(t) && l.text.starts_with("lea rcx,["))
        }),
        "allocator/deallocator share native arena",
    )?;

    // The 101989 task capture moved frame slots; the wrapper, its states, dispatch and both
    // destruction paths are otherwise the current profile's proven sequences.
    task_ownership(
        scan,
        &task,
        deallocate,
        &[
            "mov rcx,[rbp+98h]",
            "mov [rbp+80h],rcx",
            "@lea-rcx",
            "mov [rbp+88h],rcx",
            "mov [rbp+90h],rax",
        ],
    )?;
    validate_callers(
        scan,
        flusher,
        target(&flush[acquire + 2])?,
        target(&flush[release + 3])?,
        QueueProfile::Phoenix101989,
    )?;
    let branch_site = flush[q + 19].addr;
    let bytes = scan
        .read(branch_site, 6)
        .ok_or("metrics discard: branch bytes")?;
    require(
        flush[q + 19].len == 6 && bytes[..2] == [0x0f, 0x84],
        "near JE expected bytes",
    )?;
    Ok(MetricsDiscard {
        branch_site,
        expected_bytes: bytes
            .try_into()
            .map_err(|_| "metrics discard: branch width")?,
        native_cleanup_target: cleanup_address,
    })
}
