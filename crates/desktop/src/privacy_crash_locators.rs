//! Immutable native crash HTTP-client absence evidence. No hook, invocation or live state read.
//! Covers two identified crash-report construction paths, not every Sentry/native/media transport.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClientConstruction {
    pub function: usize,
    pub call: usize,
    pub expected: [u8; 5],
}

/// Evidence for a future scoped Result->Option wrapper, not permission to invoke these addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrashClientAbsence {
    pub adapter: usize,
    /// Queue constructor first, direct crash-report constructor second.
    pub sites: [ClientConstruction; 2],
    pub client_drop: usize,
    pub output_bytes: usize,
    pub absent_offset: usize,
    pub absent_discriminant: u32,
    pub queue_worker: usize,
    pub queue_dispatch_calls: [usize; 2],
    pub queue_sender: usize,
    pub queue_client_offset: usize,
    pub queue_absent_branch: usize,
    pub queue_absent_completion: usize,
    pub direct_absent_branch: usize,
    pub direct_absent_completion: usize,
    pub body_drop: usize,
}

fn require(value: bool, label: &str) -> Result<(), String> {
    value
        .then_some(())
        .ok_or_else(|| format!("crash client: {label}"))
}
fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    require(values.len() == 1, label)?;
    Ok(values.remove(0))
}
fn body(image: &Image<'_>, address: usize) -> Result<Vec<x86::Line>, String> {
    let (start, end) = image
        .function_bounds(address)
        .ok_or("crash client: unwind bounds")?;
    require(
        start == address && end > start && end - start < 0x5000 && image.is_code(start),
        "function extent",
    )?;
    Ok(x86::disasm(
        image
            .read(start, end - start)
            .ok_or("crash client: code mapping")?,
        start,
        usize::MAX,
    ))
}
fn shape(line: &x86::Line, expected: &str) -> bool {
    match expected {
        "@call" => line.len == 5 && line.text.starts_with("call ") && line.target.is_some(),
        "@jmp" | "@je" | "@jne" | "@jl" | "@jle" | "@jg" => {
            line.text.starts_with(&format!("{} ", &expected[1..])) && line.target.is_some()
        }
        _ => line.text == expected,
    }
}
fn seq(code: &[x86::Line], expected: &[&str], label: &str) -> Result<usize, String> {
    one(
        code.windows(expected.len())
            .enumerate()
            .filter_map(|(i, lines)| {
                lines
                    .iter()
                    .zip(expected)
                    .all(|(line, expected)| shape(line, expected))
                    .then_some(i)
            })
            .collect(),
        label,
    )
}
fn target(line: &x86::Line) -> Result<usize, String> {
    line.target
        .ok_or_else(|| "crash client: decoded target".into())
}
fn at(code: &[x86::Line], address: usize) -> Result<usize, String> {
    one(
        code.iter()
            .enumerate()
            .filter_map(|(i, line)| (line.addr == address).then_some(i))
            .collect(),
        "instruction boundary",
    )
}
fn readonly(image: &Image<'_>, address: usize, bytes: &[u8]) -> bool {
    image.segments.iter().any(|s| {
        !s.writable
            && !s.executable
            && s.contains(address)
            && address
                .checked_add(bytes.len())
                .zip(s.addr.checked_add(s.bytes.len()))
                .is_some_and(|(end, limit)| end <= limit)
    }) && image.read(address, bytes.len()) == Some(bytes)
}
fn callers(scan: &ReferenceScan<'_, '_>, address: usize) -> Vec<(usize, usize)> {
    scan.code_refs(address..address + 1)
        .into_iter()
        .filter(|r| shape(&r.line, "@call") && r.line.target == Some(address))
        .map(|r| (r.function, r.line.addr))
        .collect()
}
fn witnesses(scan: &ReferenceScan<'_, '_>, text: &[u8]) -> Vec<usize> {
    scan.find_bytes(text)
        .into_iter()
        .filter(|&at| readonly(scan, at, text))
        .flat_map(|at| scan.code_refs(at..at + 1).into_iter().map(|r| r.function))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}
fn site(
    image: &Image<'_>,
    function: usize,
    call: usize,
    adapter: usize,
) -> Result<ClientConstruction, String> {
    let expected: [u8; 5] = image
        .read(call, 5)
        .ok_or("crash client: call mapping")?
        .try_into()
        .map_err(|_| "crash client: call width")?;
    require(
        x86::call_target(image, &expected, call).map(|(_, target)| target) == Some(adapter),
        "adapter call target",
    )?;
    Ok(ClientConstruction {
        function,
        call,
        expected,
    })
}

/// Only immutable public diagnostics/header names are discovery witnesses. No DSN/auth values.
pub fn locate_scanned(scan: &ReferenceScan<'_, '_>) -> Result<CrashClientAbsence, String> {
    require(scan.pointer_width == 8, "requires 64-bit image")?;
    let queue = one(
        witnesses(scan, b"crash reports: no HTTP client for the queue"),
        "unique crash queue client constructor",
    )?;
    let queue_code = body(scan, queue)?;
    let convert = seq(
        &queue_code,
        &[
            "mov rax,[rbp+7C8h]",
            "lea rdx,[rbp+3A0h]",
            "mov [rdx+10h],rax",
            "movups xmm0,[rbp+7B8h]",
            "movaps [rdx],xmm0",
            "lea rcx,[rbp-58h]",
            "@call",
            "nop",
        ],
        "queue consumes client result into optional client",
    )?;
    let adapter = target(&queue_code[convert + 6])?;
    validate_adapter(scan, adapter)?;
    seq(
        &queue_code,
        &[
            "movups xmm0,[rbp-58h]",
            "movups [rbx+30h],xmm0",
            "mov rax,[rbp-48h]",
            "mov [rbx+40h],rax",
            "mov rax,rbx",
            "add rsp,870h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop rbp",
            "ret",
        ],
        "optional client transferred to queue state at 30h",
    )?;
    let uses = callers(scan, adapter);
    require(
        uses.len() == 2 && uses.iter().filter(|(f, _)| *f == queue).count() == 1,
        "exactly two scoped optional-client construction calls",
    )?;
    let (direct, direct_call) = one(
        uses.into_iter().filter(|(f, _)| *f != queue).collect(),
        "one direct crash-report client constructor",
    )?;
    require(
        witnesses(scan, b"crash reports: no HTTP client").contains(&direct),
        "direct constructor is positively named crash reports",
    )?;
    let direct_code = body(scan, direct)?;
    let direct_input = seq(
        &direct_code,
        &[
            "mov rax,[rbp+7A8h]",
            "lea rdx,[rbp+3A0h]",
            "mov [rdx+10h],rax",
            "movups xmm0,[rbp+798h]",
            "movaps [rdx],xmm0",
            "mov byte ptr [rbp+8AFh],1",
            "lea rcx,[rbp+880h]",
            "@call",
        ],
        "direct distinct owned input and output frames",
    )?;
    require(
        direct_code[direct_input + 7].addr == direct_call,
        "direct adapter receives distinct 24-byte storage",
    )?;
    let d = seq(
        &direct_code,
        &[
            "lea rcx,[rbp+880h]",
            "@call",
            "nop",
            "mov eax,[rbp+890h]",
            "cmp eax,0FFFFFFFEh",
            "@jne",
            "mov rcx,[rbp+920h]",
            "@call",
            "@jmp",
        ],
        "direct native no-client body disposal",
    )?;
    require(
        direct_code[d + 1].addr == direct_call && direct_code[d + 1].target == Some(adapter),
        "direct call shares consuming optional-client ABI",
    )?;
    let direct_completion = at(&direct_code, target(&direct_code[d + 8])?)?;
    require(
        seq(
            &direct_code[direct_completion..],
            &[
                "xor eax,eax",
                "mov edx,ebx",
                "add rsp,938h",
                "pop rbx",
                "pop rdi",
                "pop rsi",
                "pop r12",
                "pop r13",
                "pop r14",
                "pop r15",
                "pop rbp",
                "ret",
            ],
            "direct no-response native epilogue",
        )? == 0,
        "no-client direct completion is normal",
    )?;
    let direct_present = at(&direct_code, target(&direct_code[d + 5])?)?;
    require(
        direct_present == d + 9,
        "direct absence bypasses request construction",
    )?;
    let client_drop = one(
        direct_code
            .windows(3)
            .filter_map(|lines| {
                (lines[0].text == "lea rcx,[rbp+860h]"
                    && shape(&lines[1], "@call")
                    && lines[2].text == "nop")
                    .then_some(lines[1].target)
                    .flatten()
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect(),
        "direct client has one shared native destructor",
    )?;
    validate_client_drop(scan, client_drop)?;
    let sender = locate_queue_sender(scan)?;
    let sender_code = body(scan, sender)?;
    let q = seq(
        &sender_code,
        &[
            "mov rbx,rcx",
            "cmp dword ptr [rdx+40h],0FFFFFFFEh",
            "@jne",
            "mov qword ptr [rbx],0FFFFFFFFFFFFFFFEh",
            "mov rcx,r8",
            "@call",
            "@jmp",
        ],
        "queue no-client owned-body rejection",
    )?;
    require(
        target(&sender_code[q + 2])? == sender_code[q + 7].addr
            && target(&sender_code[q + 5])? == target(&direct_code[d + 7])?,
        "both paths dispose the same owned body type",
    )?;
    let queue_completion = at(&sender_code, target(&sender_code[q + 6])?)?;
    require(
        seq(
            &sender_code[queue_completion..],
            &[
                "mov rax,rbx",
                "add rsp,3F0h",
                "pop rbx",
                "pop rdi",
                "pop rsi",
                "pop r14",
                "pop rbp",
                "ret",
            ],
            "queue no-client complete epilogue",
        )? == 0,
        "queue absence returns native absent result",
    )?;
    let (worker, queue_drop) = validate_worker(scan, queue, sender)?;
    validate_queue_drop(scan, queue_drop, client_drop)?;
    let processor = one(callers(scan, sender), "one envelope sender owner")?.0;
    let dispatch = callers(scan, processor);
    require(
        dispatch.len() == 2 && dispatch.iter().all(|(f, _)| *f == worker),
        "queued retry and fresh dequeue share the same absent-client sender",
    )?;
    Ok(CrashClientAbsence {
        adapter,
        sites: [
            site(scan, queue, queue_code[convert + 6].addr, adapter)?,
            site(scan, direct, direct_call, adapter)?,
        ],
        client_drop,
        output_bytes: 0x18,
        absent_offset: 0x10,
        absent_discriminant: 0xffff_fffe,
        queue_worker: worker,
        queue_dispatch_calls: [dispatch[0].1, dispatch[1].1],
        queue_sender: sender,
        queue_client_offset: 0x30,
        queue_absent_branch: sender_code[q + 2].addr,
        queue_absent_completion: sender_code[queue_completion].addr,
        direct_absent_branch: direct_code[d + 5].addr,
        direct_absent_completion: direct_code[direct_completion].addr,
        body_drop: target(&sender_code[q + 5])?,
    })
}

fn validate_adapter(scan: &ReferenceScan<'_, '_>, address: usize) -> Result<(), String> {
    let code = body(scan, address)?;
    let expected = [
        "push rsi",
        "sub rsp,20h",
        "mov rsi,rcx",
        "cmp dword ptr [rdx+10h],0FFFFFFFEh",
        "@jne",
        "mov dword ptr [rsi+10h],0FFFFFFFEh",
        "mov rcx,rdx",
        "@call",
        "@jmp",
        "mov rax,[rdx+10h]",
        "mov [rsi+10h],rax",
        "movups xmm0,[rdx]",
        "movups [rsi],xmm0",
        "mov rax,rsi",
        "add rsp,20h",
        "pop rsi",
        "ret",
    ];
    require(
        code.len() == expected.len()
            && seq(&code, &expected, "complete consuming client-result adapter")? == 0
            && target(&code[4])? == code[9].addr
            && target(&code[8])? == code[13].addr
            && scan.is_code(target(&code[7])?),
        "native absent construction and owned result cleanup",
    )
}

fn validate_client_drop(scan: &ReferenceScan<'_, '_>, address: usize) -> Result<(), String> {
    let code = x86::disasm(
        scan.read(address, 16).ok_or("crash client: drop mapping")?,
        address,
        5,
    );
    require(
        code.len() == 5
            && seq(
                &code,
                &[
                    "mov rax,[rcx]",
                    "lock dec qword ptr [rax]",
                    "@jne",
                    "@jmp",
                    "ret",
                ],
                "native HTTP client owned-reference drop",
            )? == 0
            && target(&code[2])? == code[4].addr
            && scan.is_code(target(&code[3])?),
        "client destruction preserves final native reference cleanup",
    )
}

fn locate_queue_sender(scan: &ReferenceScan<'_, '_>) -> Result<usize, String> {
    let mut candidates = Vec::new();
    for address in witnesses(scan, b"X-Sentry-Auth") {
        // Other envelope implementations are coverage gaps, not this construction route.
        let Ok(code) = body(scan, address) else {
            continue;
        };
        if seq(
            &code,
            &[
                "mov rbx,rcx",
                "cmp dword ptr [rdx+40h],0FFFFFFFEh",
                "@jne",
                "mov qword ptr [rbx],0FFFFFFFFFFFFFFFEh",
                "mov rcx,r8",
                "@call",
                "@jmp",
            ],
            "Sentry sender absence shape",
        )
        .is_ok()
        {
            require(
                witnesses(scan, b"application/x-sentry-envelope").contains(&address),
                "queue sender supplies native envelope content type",
            )?;
            candidates.push(address);
        }
    }
    one(
        candidates,
        "one Sentry queue sender with native no-client cleanup",
    )
}

fn validate_worker(
    scan: &ReferenceScan<'_, '_>,
    queue: usize,
    sender: usize,
) -> Result<(usize, usize), String> {
    let (constructor, call) = one(callers(scan, queue), "one queue-owner initializer")?;
    let code = body(scan, constructor)?;
    let c = at(&code, call)?;
    require(
        seq(
            &code[c..],
            &[
                "@call",
                "nop",
                "add rbx,10h",
                "mov byte ptr [rbp+19Dh],0",
                "lea rdx,[rbp-58h]",
                "lea r8,[rbp+38h]",
                "mov rcx,rbx",
                "@call",
                "nop",
            ],
            "queue owner forwards initialized client into worker",
        )? == 0,
        "worker owns same queue client",
    )?;
    let worker = target(&code[c + 7])?;
    let worker_code = body(scan, worker)?;
    let end = seq(
        &worker_code,
        &[
            "mov rcx,[rbp+90h]",
            "@call",
            "nop",
            "mov rcx,[rbp+0F0h]",
            "@call",
            "nop",
            "add rsp,188h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r12",
            "pop r13",
            "pop r14",
            "pop r15",
            "pop rbp",
            "ret",
        ],
        "worker native client and queue completion cleanup",
    )?;
    let processor = one(callers(scan, sender), "one Sentry request processor")?.0;
    let uses = callers(scan, processor);
    require(
        uses.len() == 2 && uses.iter().all(|(f, _)| *f == worker),
        "same worker handles both observed event sources",
    )?;
    Ok((worker, target(&worker_code[end + 1])?))
}

fn validate_queue_drop(
    scan: &ReferenceScan<'_, '_>,
    address: usize,
    client_drop: usize,
) -> Result<(), String> {
    let code = body(scan, address)?;
    let expected = [
        "push rbp",
        "sub rsp,30h",
        "lea rbp,[rsp+30h]",
        "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
        "mov [rbp-10h],rcx",
        "cmp dword ptr [rcx+40h],0FFFFFFFEh",
        "@je",
        "mov rax,[rbp-10h]",
        "lea rcx,[rax+30h]",
        "@call",
        "nop",
        "mov rcx,[rbp-10h]",
        "@call",
        "nop",
        "mov rcx,[rbp-10h]",
        "add rcx,18h",
        "add rsp,30h",
        "pop rbp",
        "@jmp",
    ];
    require(
        code.len() == expected.len()
            && seq(
                &code,
                &expected,
                "complete optional-client queue destruction",
            )? == 0
            && target(&code[6])? == code[11].addr
            && target(&code[9])? == client_drop,
        "absent queue client is never destroyed twice",
    )
}

/// Immutable native code or readonly dispatch-table region for suspended-startup rechecking.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeRegion {
    pub address: usize,
    pub length: usize,
    pub executable: bool,
}

/// Current profile uses existing native absence paths, without constructing/changing a Result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfficialGates {
    pub direct: usize,
    pub direct_call: usize,
    pub direct_expected: [u8; 5],
    pub direct_native_none: usize,
    pub direct_body_argument: usize,
    pub direct_owner: usize,
    pub queue_worker: usize,
    pub queue_initializer: usize,
    pub queue_expected: Vec<u8>,
    pub queue_lazy_tag: u32,
    pub queue_absent_tag: u32,
    pub queue_sender: usize,
    pub queue_processor: usize,
    pub queue_dispatch_calls: [usize; 2],
    pub queue_native_none: usize,
    pub queue_cache_drop: usize,
    pub queue_reset: usize,
    pub queue_drop: usize,
    pub body_drop: usize,
    pub regions: Vec<CodeRegion>,
}

fn full_official(code: &[x86::Line], expected: &[&str], label: &str) -> Result<(), String> {
    require(
        code.len() == expected.len() && seq(code, expected, label)? == 0,
        label,
    )
}
fn region(image: &Image<'_>, address: usize) -> Result<CodeRegion, String> {
    let (start, end) = image
        .function_bounds(address)
        .ok_or("crash client: official witness bounds")?;
    require(
        start == address && end > start && end - start < 0x5000,
        "official bounded witness",
    )?;
    Ok(CodeRegion {
        address,
        length: end - start,
        executable: true,
    })
}

// Removing the constructor boundary must make a use unreachable from the native entry.
// Calls retain the already-initialized memory object; this is a memory-lifetime CFG proof,
// distinct from the caller-saved register proof used by adapter ABIs.
fn official_dominates(
    code: &[x86::Line],
    indirect: &std::collections::BTreeMap<usize, Vec<usize>>,
    definition: usize,
    use_site: usize,
) -> Result<bool, String> {
    let indexes = code
        .iter()
        .enumerate()
        .map(|(i, l)| (l.addr, i))
        .collect::<std::collections::BTreeMap<_, _>>();
    let reachable = |omit: Option<usize>| -> Result<bool, String> {
        let mut pending = vec![0usize];
        let mut seen = std::collections::BTreeSet::new();
        while let Some(i) = pending.pop() {
            if !seen.insert(i) || Some(code[i].addr) == omit {
                continue;
            }
            let line = &code[i];
            if line.addr == use_site {
                return Ok(true);
            }
            if line.text == "ret" || line.text == "ud2" {
                continue;
            }
            if line.text.starts_with('j') {
                if let Some(target) = line.target {
                    if let Some(next) = indexes.get(&target) {
                        pending.push(*next);
                    }
                } else {
                    let targets = indirect
                        .get(&line.addr)
                        .ok_or("crash client: official unsupported indirect lifetime edge")?;
                    for target in targets {
                        pending.push(
                            *indexes
                                .get(target)
                                .ok_or("crash client: official lifetime edge leaves worker")?,
                        );
                    }
                }
                if line.text.starts_with("jmp ") {
                    continue;
                }
            }
            if i + 1 < code.len() {
                pending.push(i + 1);
            }
        }
        Ok(false)
    };
    Ok(reachable(None)? && !reachable(Some(definition))?)
}

fn official_worker_tables(
    image: &Image<'_>,
    code: &[x86::Line],
) -> Result<
    (
        std::collections::BTreeMap<usize, Vec<usize>>,
        Vec<CodeRegion>,
    ),
    String,
> {
    let mut edges = std::collections::BTreeMap::new();
    let mut regions = Vec::new();
    for (i, line) in code.iter().enumerate().filter(|(_, l)| l.text == "jmp rax") {
        require(i >= 10, "official bounded native result dispatch")?;
        let c = &code[i - 10..=i];
        require(
            matches!(
                c[0].text.as_str(),
                "mov rax,[rbp+0E00h]" | "mov rax,[rbp+0BA8h]"
            ) && c[1..7]
                .iter()
                .zip([
                    "mov rcx,8000000000000000h",
                    "xor rax,rcx",
                    "cmp rax,4",
                    "push 2",
                    "pop rcx",
                    "cmovae rax,rcx",
                ])
                .all(|(l, s)| shape(l, s))
                && c[7].text.starts_with("lea rcx,[")
                && c[7].target.is_some()
                && c[8].text == "movsxd rax,[rcx+rax*4]"
                && c[9].text == "add rax,rcx",
            "official result kind is clamped to four native table entries",
        )?;
        let table = target(&c[7])?;
        require(
            image.segments.iter().any(|segment| {
                !segment.executable
                    && !segment.writable
                    && segment.contains(table)
                    && table
                        .checked_add(16)
                        .zip(segment.addr.checked_add(segment.bytes.len()))
                        .is_some_and(|(a, b)| a <= b)
            }),
            "official result dispatch table readonly extent",
        )?;
        let mut targets = Vec::new();
        for n in 0..4 {
            let displacement = i32::from_le_bytes(
                image
                    .read(table + n * 4, 4)
                    .ok_or("crash client: official dispatch entry")?
                    .try_into()
                    .map_err(|_| "crash client: official dispatch width")?,
            );
            let target = table
                .checked_add_signed(displacement as isize)
                .ok_or("crash client: official dispatch target overflow")?;
            require(
                code.iter().any(|line| line.addr == target),
                "official dispatch destinations stay within native worker",
            )?;
            targets.push(target);
        }
        edges.insert(line.addr, targets);
        regions.push(CodeRegion {
            address: table,
            length: 16,
            executable: false,
        });
    }
    require(
        edges.len() == 2,
        "official exactly two four-way native result dispatches",
    )?;
    Ok((edges, regions))
}

pub fn locate_official_scanned(scan: &ReferenceScan<'_, '_>) -> Result<OfficialGates, String> {
    require(scan.pointer_width == 8, "official requires 64-bit image")?;
    let sender = one(
        witnesses(scan, b"crash reports: no HTTP client for the queue"),
        "official named queue sender",
    )?;
    let direct = one(
        witnesses(scan, b"crash reports: no HTTP client")
            .into_iter()
            .filter(|f| *f != sender)
            .collect(),
        "official named direct reporter",
    )?;
    let d = body(scan, direct)?;
    // Entire entry-to-gate prefix: no branch, owned result, client or response temporary exists.
    // Six pushes + 1a8 bytes establish RBP=entryRSP-158; stack argument five is RBP+180.
    let prefix = [
        "push rbp",
        "push r15",
        "push r14",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,1A8h",
        "lea rbp,[rsp+80h]",
        "mov qword ptr [rbp+120h],0FFFFFFFFFFFFFFFEh",
        "mov rbx,r9",
        "mov r14,r8",
        "mov rsi,rdx",
        "mov rdi,rcx",
        "mov byte ptr [rbp+11Fh],1",
        "@call",
        "nop",
        "mov byte ptr [rbp+11Fh],1",
        "lea r15,[rbp+0F8h]",
        "push 3Ch",
        "pop rdx",
        "mov rcx,r15",
        "xor r8d,r8d",
        "@call",
    ];
    require(
        d.get(..prefix.len())
            .is_some_and(|c| c.iter().zip(prefix).all(|(l, s)| shape(l, s))),
        "official direct complete pre-client live-in provenance",
    )?;
    let direct_call = d[22].addr;
    require(
        direct_call - direct == 0x52 && d[22].len == 5,
        "official direct gate is after fixed native prologue",
    )?;
    let factory = target(&d[22])?;
    let n = seq(
        &d,
        &[
            "mov rcx,[rbp+180h]",
            "@call",
            "xor eax,eax",
            "mov edx,esi",
            "add rsp,1A8h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop r15",
            "pop rbp",
            "ret",
        ],
        "official direct native no-client cleanup and AX/EDX return",
    )?;
    let direct_none = d[n].addr;
    require(
        d[n + 11].addr + d[n + 11].len == direct_none + 32,
        "official direct complete no-client block",
    )?;
    let body_drop = target(&d[n + 1])?;
    let outer = seq(
        &d,
        &[
            "movups xmm0,[rbp+0F8h]",
            "movups xmm1,[rbp+108h]",
            "movaps [rbp+0E0h],xmm1",
            "movaps [rbp+0D0h],xmm0",
            "cmp qword ptr [rbp+0D0h],0FFFFFFFFFFFFFFFFh",
            "@je",
            "mov byte ptr [rbp+11Fh],1",
            "lea rcx,[rbp+0D0h]",
            "@call",
            "nop",
            "@jmp",
        ],
        "official direct outer-result disposal before native absence",
    )?;
    require(
        target(&d[outer + 10])? == direct_none && target(&d[outer + 5])? == d[outer + 11].addr,
        "official factory error releases its only temporary then enters native none",
    )?;
    let projection = seq(
        &d,
        &[
            "movups xmm0,[rbp+0D8h]",
            "movaps [rbp+0A0h],xmm0",
            "mov eax,[rbp+0E8h]",
            "cmp eax,0FFFFFFFEh",
            "@jne",
        ],
        "official direct own optional no-client branch",
    )?;
    require(
        projection == outer + 11
            && d.get(n + 12)
                .is_some_and(|next| d[projection + 4].target == Some(next.addr))
            && projection + 5 == n,
        "official native direct None falls directly into body disposal",
    )?;
    // The existing error route has the same flag=1 and body ownership as the pre-factory gate.
    // Scratch F8/D0/B0 and response20 are unconstructed on the new edge and are never read there.
    let outer_drop = target(&d[outer + 8])?;
    let o = x86::disasm(
        scan.read(outer_drop, 19)
            .ok_or("crash client: official outer drop")?,
        outer_drop,
        usize::MAX,
    );
    full_official(
        &o,
        &[
            "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh",
            "@jne",
            "add rcx,8",
            "@jmp",
        ],
        "official complete outer32 ownership dispatch",
    )?;
    require(
        o[3].addr + o[3].len == outer_drop + 19 && target(&o[1])? == body_drop,
        "official outer error ownership is already released on original none edge",
    )?;
    let client_drop = target(&o[3])?;
    validate_client_drop(scan, client_drop)?;
    let factory_calls = callers(scan, factory);
    require(
        factory_calls.len() == 2
            && factory_calls
                .iter()
                .any(|(f, s)| *f == direct && *s == direct_call)
            && factory_calls.iter().any(|(f, _)| *f == sender),
        "official two identified native client factory users only",
    )?;
    let (direct_owner, direct_owner_call) = one(
        callers(scan, direct),
        "official one direct owned-body caller",
    )?;
    let owner = body(scan, direct_owner)?;
    let oc = at(&owner, direct_owner_call)?;
    let before = [
        "lea rbx,[rbp+1E0h]",
        "mov rcx,rbx",
        "@call",
        "nop",
        "mov [rsp+20h],rbx",
        "mov rcx,rsi",
        "mov rdx,r14",
        "mov r8,r12",
        "mov r9,r13",
    ];
    require(
        oc >= before.len()
            && owner[oc - before.len()..oc]
                .iter()
                .zip(before)
                .all(|(l, s)| shape(l, s)),
        "official owned body is constructed and passed as stack argument five before direct entry",
    )?;
    require(
        owner.get(oc..oc + 4).is_some_and(|c| {
            c[0].target == Some(direct)
                && c[1].text == "nop"
                && c[2].text == "mov r13w,ax"
                && c[3].text == "mov r12d,edx"
        }),
        "official native caller preserves exact AX/EDX pair",
    )?;
    seq(
        &owner[oc + 4..],
        &["cmp r13w,1", "@jne"],
        "official HTTP status is interpreted only after native response variant",
    )?;

    let q = body(scan, sender)?;
    let qprefix = [
        "push rbp",
        "push r14",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,1C0h",
        "lea rbp,[rsp+80h]",
        "mov qword ptr [rbp+138h],0FFFFFFFFFFFFFFFEh",
        "mov r10,r8",
        "mov rdi,rdx",
        "mov rbx,rcx",
        "lea rsi,[rdx+30h]",
        "mov eax,[rdx+40h]",
        "cmp eax,3B9ACA00h",
        "mov [rbp+110h],r8",
        "@jne",
    ];
    require(
        q.get(..qprefix.len())
            .is_some_and(|c| c.iter().zip(qprefix).all(|(l, s)| shape(l, s))),
        "official queue native lazy-client/body/output provenance",
    )?;
    let test = seq(
        &q,
        &[
            "cmp eax,3B9ACA00h",
            "@jl",
            "mov qword ptr [rbx],0FFFFFFFFFFFFFFFEh",
            "mov rcx,r10",
            "@call",
            "@jmp",
        ],
        "official signed present range and native absent body disposal",
    )?;
    require(
        target(&q[15])? == q[test].addr
            && q.get(test + 6)
                .is_some_and(|next| q[test + 1].target == Some(next.addr))
            && target(&q[test + 4])? == body_drop,
        "official positive queue no-client bypasses construction and request",
    )?;
    let qend = at(&q, target(&q[test + 5])?)?;
    full_official(
        &q[qend..],
        &[
            "mov rax,rbx",
            "add rsp,1C0h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop rbp",
            "ret",
        ],
        "official queue native sret normal completion",
    )?;
    let make = seq(
        &q,
        &[
            "lea rcx,[rbp+0F0h]",
            "push 3Ch",
            "pop rdx",
            "xor r8d,r8d",
            "@call",
            "nop",
            "cmp qword ptr [rbp+0F0h],0FFFFFFFFFFFFFFFFh",
            "mov [rbp+118h],rdi",
            "@je",
        ],
        "official queue constructs only in lazy state",
    )?;
    require(
        make > 15 && target(&q[make + 4])? == factory,
        "official queue factory matches direct scoped construction",
    )?;
    let absent = seq(
        &q,
        &["mov dword ptr [rbp+130h],3B9ACA02h", "@jmp"],
        "official independently native-generated positive no-client tag",
    )?;
    let publish = seq(
        &q,
        &[
            "mov rcx,rsi",
            "mov [rbp+120h],rsi",
            "@call",
            "nop",
            "movaps xmm0,[rbp+70h]",
            "mov rsi,[rbp+120h]",
            "movups [rsi],xmm0",
            "mov rdi,[rbp+118h]",
            "mov eax,[rbp+130h]",
            "mov [rdi+40h],eax",
            "mov ecx,[rbp+12Ch]",
            "mov [rdi+44h],ecx",
            "mov r10,[rbp+110h]",
        ],
        "official native no-client tag publication retains opaque inactive payload",
    )?;
    require(
        target(&q[absent + 1])? == q[publish].addr && publish + 13 == test,
        "official native-generated absent state reaches identical signed range rejection",
    )?;
    let cache_drop = target(&q[publish + 2])?;
    let cache = x86::disasm(
        scan.read(cache_drop, 14)
            .ok_or("crash client: official cache drop")?,
        cache_drop,
        usize::MAX,
    );
    full_official(
        &cache,
        &["cmp dword ptr [rcx+10h],3B9AC9FFh", "@jle", "ret"],
        "official positive no-client skips uninitialized client ownership",
    )?;
    require(
        target(&cache[1])? == client_drop && cache[2].addr + cache[2].len == cache_drop + 14,
        "official client cache shares only present native strong-reference drop",
    )?;

    let (processor, processor_call) = one(callers(scan, sender), "official one queue processor")?;
    let p = body(scan, processor)?;
    require(
        p.get(11).is_some_and(|l| l.text == "mov r14,r9"),
        "official processor retains only incoming queue owner",
    )?;
    let pc = at(&p, processor_call)?;
    require(
        pc >= 2
            && p[pc - 2].text == "lea rcx,[rbp-58h]"
            && p[pc - 1].text == "mov rdx,r14"
            && p[..pc]
                .iter()
                .filter(|l| {
                    l.text
                        .split_once(',')
                        .is_some_and(|(dst, _)| dst.ends_with(" r14"))
                })
                .count()
                == 1,
        "official retained queue identity forwarded without replacement",
    )?;
    require(
        p[..pc]
            .iter()
            .filter(|l| {
                l.text
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|w| matches!(w, "r14" | "r14d" | "r14w" | "r14b"))
            })
            .all(|l| matches!(l.text.as_str(), "push r14" | "mov r14,r9" | "mov rdx,r14")),
        "official queue identity has no hidden pre-sender alias or mutation",
    )?;
    // After the one sender borrow, R14 is reused only after a local non-queue definition.
    // Native calls preserve this callee-saved register; the explicit queue entry assignment
    // resets the proof and the one validated sender argument is its only allowed queue read.
    let mut scratch = body(scan, processor)?;
    for (index, line) in scratch.iter_mut().enumerate() {
        if line.text.starts_with("call ") || line.text == "push r14" || line.text == "pop r14" {
            line.text = "nop".into();
        }
        if index == 11 {
            line.text = "call queue_identity_definition".into();
        }
        if index == pc - 1 {
            line.text = "nop".into();
        }
    }
    require(
        crate::register_flow::proves_local_definitions(
            &scratch,
            |text| {
                Some(match text {
                    "mov r14,[rbp+68h]" | "lea r14,[rbp]" | "mov r14,[rbp+0A8h]"
                    | "mov r14,rax" => (0, 7),
                    "add r14,54h" => (7, 7),
                    "mov rcx,r14"
                    | "and qword ptr [r14-10h],0"
                    | "mov [r14-8],r12"
                    | "mov word ptr [r14+30h],1"
                    | "mov rdx,r14"
                    | "mov [rbp+0A8h],r14"
                    | "mov [rbp-20h],r14" => (7, 0),
                    other if !other.contains("r14") => (0, 0),
                    _ => return None,
                })
            },
            None,
        ),
        "official processor cannot reuse original queue identity for provider updates",
    )?;
    let dispatch = callers(scan, processor);
    require(
        dispatch.len() == 2 && dispatch[0].0 == dispatch[1].0,
        "official fresh and retained retry share one queue worker",
    )?;
    let worker = dispatch[0].0;
    let w = body(scan, worker)?;
    let initialize = seq(
        &w,
        &[
            "lea rcx,[rbp-50h]",
            "mov [rcx+28h],rax",
            "movups xmm0,[rdx-18h]",
            "movups [rcx+18h],xmm0",
            "mov dword ptr [rcx+40h],3B9ACA00h",
            "movups xmm0,[rdx-30h]",
            "movaps [rcx],xmm0",
            "mov rax,[rdx-20h]",
            "mov [rcx+10h],rax",
        ],
        "official source-owned queue initialization before either native dispatch",
    )?;
    let (worker_edges, worker_tables) = official_worker_tables(scan, &w)?;
    for (_, site) in &dispatch {
        let c = at(&w, *site)?;
        require(
            c > initialize + 9 && w[c - 1].text == "lea r9,[rbp-50h]",
            "official both event sources use the initialized queue owner",
        )?;
        require(
            official_dominates(&w, &worker_edges, w[initialize + 8].addr, *site)?,
            "official complete queue initialization dominates both event sources",
        )?;
    }
    let reset = seq(
        &w,
        &[
            "lea rcx,[rbp-50h]",
            "@call",
            "nop",
            "mov byte ptr [rbp+122Eh],0",
        ],
        "official worker queue client reset",
    )?;
    let reset_fn = target(&w[reset + 1])?;
    let r = body(scan, reset_fn)?;
    full_official(
        &r,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "cmp dword ptr [rcx+40h],3B9AC9FFh",
            "@jg",
            "mov [rbp-10h],rcx",
            "add rcx,30h",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "mov dword ptr [rax+40h],3B9ACA00h",
            "add rsp,30h",
            "pop rbp",
            "ret",
        ],
        "official reset skips positive no-client and never retries its construction",
    )?;
    require(
        target(&r[5])? == r[12].addr && target(&r[8])? == cache_drop,
        "official no-client state persists across native reset",
    )?;
    let finish = seq(
        &w,
        &[
            "lea rcx,[rbp-50h]",
            "@call",
            "nop",
            "mov byte ptr [rbp+122Fh],0",
        ],
        "official final queue owner destruction",
    )?;
    let mut queue_borrows = vec![w[initialize].addr, w[reset].addr, w[finish].addr];
    for (_, site) in &dispatch {
        let position = at(&w, *site)?;
        queue_borrows.push(w[position - 1].addr);
    }
    require(
        w[initialize..finish + 2]
            .iter()
            .filter(|l| l.text.contains("[rbp-"))
            .all(|l| queue_borrows.contains(&l.addr)),
        "official live queue frame has only initialization, two dispatch, reset and drop borrows",
    )?;
    let queue_drop = target(&w[finish + 1])?;
    let drop = body(scan, queue_drop)?;
    full_official(
        &drop,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "add rcx,30h",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rcx,18h",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "official full queue drop preserves both owned strings after inactive client",
    )?;
    require(
        target(&drop[6])? == cache_drop
            && target(&drop[9])? == body_drop
            && target(&drop[15])? == body_drop,
        "official inactive queue retains original native field destruction",
    )?;
    // All uses of the queue pointer in this processor precede its later scratch-register reuse.
    // Direct and queue body drops have the same complete native Vec/byte ownership wrapper.
    let b = body(scan, body_drop)?;
    full_official(
        &b,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "official native owned body disposal wrapper",
    )?;
    let direct_expected: [u8; 5] = scan
        .read(direct_call, 5)
        .and_then(|b| b.try_into().ok())
        .ok_or("crash client: official call bytes")?;
    let queue_initializer = w[initialize + 4].addr;
    let queue_expected = scan
        .read(queue_initializer, 7)
        .ok_or("crash client: official queue initialization bytes")?
        .to_vec();
    require(
        w[initialize + 4].len == 7
            && x86::call_target(scan, &direct_expected, direct_call).map(|(_, target)| target)
                == Some(factory),
        "official exact ordinary instruction-gate spans",
    )?;
    let mut regions = [
        direct,
        direct_owner,
        sender,
        processor,
        worker,
        reset_fn,
        queue_drop,
        body_drop,
    ]
    .into_iter()
    .map(|p| region(scan, p))
    .collect::<Result<Vec<_>, _>>()?;
    regions.push(CodeRegion {
        address: cache_drop,
        length: 14,
        executable: true,
    });
    regions.push(CodeRegion {
        address: outer_drop,
        length: 19,
        executable: true,
    });
    regions.extend(worker_tables);
    regions.sort_by_key(|r| r.address);
    regions.dedup();
    Ok(OfficialGates {
        direct,
        direct_call,
        direct_expected,
        direct_native_none: direct_none,
        direct_body_argument: 0x28,
        direct_owner,
        queue_worker: worker,
        queue_initializer,
        queue_expected,
        queue_lazy_tag: 0x3b9aca00,
        queue_absent_tag: 0x3b9aca02,
        queue_sender: sender,
        queue_processor: processor,
        queue_dispatch_calls: [dispatch[0].1, dispatch[1].1],
        queue_native_none: q[test + 2].addr,
        queue_cache_drop: cache_drop,
        queue_reset: reset_fn,
        queue_drop,
        body_drop,
        regions,
    })
}

/// Re-derived Phoenix 2.0.101989 official gates. The direct prologue, no-client cleanup,
/// body-disposal wrapper and queue signed-range test are extent-identical; the queue owner's
/// first lazy-tag store is hoisted into the worker's single caller (`[R8+40h]`, passed to the
/// worker in R8), while the reset helper only restores it after a live client. The processor
/// retains its queue owner in RSI, and the worker keeps two result dispatch tables whose guard
/// uses one MOV instead of PUSH/POP.
pub fn locate_101989_official(scan: &ReferenceScan<'_, '_>) -> Result<OfficialGates, String> {
    require(scan.pointer_width == 8, "official requires 64-bit image")?;
    let sender = one(
        witnesses(scan, b"crash reports: no HTTP client for the queue"),
        "official named queue sender",
    )?;
    let direct = one(
        witnesses(scan, b"crash reports: no HTTP client")
            .into_iter()
            .filter(|f| *f != sender)
            .collect(),
        "official named direct reporter",
    )?;
    let d = body(scan, direct)?;
    let prefix = [
        "push rbp",
        "push r15",
        "push r14",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,1A8h",
        "lea rbp,[rsp+80h]",
        "mov qword ptr [rbp+120h],0FFFFFFFFFFFFFFFEh",
        "mov rbx,r9",
        "mov r14,r8",
        "mov rsi,rdx",
        "mov rdi,rcx",
        "mov byte ptr [rbp+11Fh],1",
        "@call",
        "nop",
        "mov byte ptr [rbp+11Fh],1",
        "lea r15,[rbp+0E0h]",
        "mov edx,3Ch",
        "mov rcx,r15",
        "xor r8d,r8d",
        "@call",
    ];
    require(
        d.get(..prefix.len())
            .is_some_and(|c| c.iter().zip(prefix).all(|(l, s)| shape(l, s))),
        "official direct complete pre-client live-in provenance",
    )?;
    let direct_call = d[21].addr;
    require(
        direct_call - direct == 0x54 && d[21].len == 5,
        "official direct gate is after fixed native prologue",
    )?;
    let factory = target(&d[21])?;
    let n = seq(
        &d,
        &[
            "mov rcx,[rbp+180h]",
            "@call",
            "xor eax,eax",
            "mov edx,esi",
            "add rsp,1A8h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop r15",
            "pop rbp",
            "ret",
        ],
        "official direct native no-client cleanup and AX/EDX return",
    )?;
    let direct_none = d[n].addr;
    require(
        d[n + 11].addr + d[n + 11].len == direct_none + 32,
        "official direct complete no-client block",
    )?;
    let body_drop = target(&d[n + 1])?;
    let outer = seq(
        &d,
        &[
            "movups xmm0,[rbp+0E0h]",
            "movups xmm1,[rbp+0F0h]",
            "movaps [rbp+0C0h],xmm1",
            "movaps [rbp+0B0h],xmm0",
            "cmp qword ptr [rbp+0B0h],0FFFFFFFFFFFFFFFFh",
            "@je",
            "mov byte ptr [rbp+11Fh],1",
            "lea rcx,[rbp+0B0h]",
            "@call",
            "nop",
            "@jmp",
        ],
        "official direct outer-result disposal before native absence",
    )?;
    require(
        target(&d[outer + 10])? == direct_none && target(&d[outer + 5])? == d[outer + 11].addr,
        "official factory error releases its only temporary then enters native none",
    )?;
    let projection = seq(
        &d,
        &[
            "movups xmm0,[rbp+0B8h]",
            "movaps [rbp+0A0h],xmm0",
            "mov eax,[rbp+0C8h]",
            "cmp eax,0FFFFFFFEh",
            "@jne",
        ],
        "official direct own optional no-client branch",
    )?;
    require(
        projection == outer + 11
            && d.get(n + 12)
                .is_some_and(|next| d[projection + 4].target == Some(next.addr))
            && projection + 5 == n,
        "official native direct None falls directly into body disposal",
    )?;
    let outer_drop = target(&d[outer + 8])?;
    let o = x86::disasm(
        scan.read(outer_drop, 30)
            .ok_or("crash client: official outer drop")?,
        outer_drop,
        usize::MAX,
    );
    full_official(
        &o,
        &[
            "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh",
            "@jne",
            "mov rax,[rcx+8]",
            "lock dec qword ptr [rax]",
            "@jne",
            "add rcx,8",
            "@jmp",
            "ret",
        ],
        "official complete outer32 ownership dispatch",
    )?;
    require(
        target(&o[1])? == body_drop && target(&o[4])? == o[7].addr,
        "official outer error ownership is already released on original none edge",
    )?;
    let client_drop = target(&o[6])?;
    validate_client_drop_101989(scan, client_drop)?;
    let factory_calls = callers(scan, factory);
    require(
        factory_calls.len() == 2
            && factory_calls
                .iter()
                .any(|(f, s)| *f == direct && *s == direct_call)
            && factory_calls.iter().any(|(f, _)| *f == sender),
        "official two identified native client factory users only",
    )?;
    let (direct_owner, direct_owner_call) = one(
        callers(scan, direct),
        "official one direct owned-body caller",
    )?;
    let owner = body(scan, direct_owner)?;
    let oc = at(&owner, direct_owner_call)?;
    let before = [
        "lea rdi,[rbp+230h]",
        "mov rcx,rdi",
        "@call",
        "nop",
        "mov [rsp+20h],rdi",
        "mov rcx,rsi",
        "mov rdx,rbx",
        "mov r8,r14",
        "mov r9,r15",
    ];
    require(
        oc >= before.len()
            && owner[oc - before.len()..oc]
                .iter()
                .zip(before)
                .all(|(l, s)| shape(l, s)),
        "official owned body is constructed and passed as stack argument five before direct entry",
    )?;
    require(
        owner.get(oc..oc + 4).is_some_and(|c| {
            c[0].target == Some(direct)
                && c[1].text == "nop"
                && c[2].text == "mov r15w,ax"
                && c[3].text == "mov r14d,edx"
        }),
        "official native caller preserves exact AX/EDX pair",
    )?;
    seq(
        &owner[oc + 4..],
        &["cmp r15w,1", "@jne"],
        "official HTTP status is interpreted only after native response variant",
    )?;
    let b = body(scan, body_drop)?;
    full_official(
        &b,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "official native owned body disposal wrapper",
    )?;

    let q = body(scan, sender)?;
    let qprefix = [
        "push rbp",
        "push r15",
        "push r14",
        "push r12",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,1C0h",
        "lea rbp,[rsp+80h]",
        "mov qword ptr [rbp+138h],0FFFFFFFFFFFFFFFEh",
        "mov r10,r8",
        "mov rdi,rdx",
        "mov rbx,rcx",
        "lea rsi,[rdx+30h]",
        "mov eax,[rdx+40h]",
        "cmp eax,3B9ACA00h",
        "mov [rbp+128h],r8",
        "@jne",
    ];
    require(
        q.get(..qprefix.len())
            .is_some_and(|c| c.iter().zip(qprefix).all(|(l, s)| shape(l, s))),
        "official queue native lazy-client/body/output provenance",
    )?;
    let test = seq(
        &q,
        &[
            "cmp eax,3B9ACA00h",
            "@jl",
            "mov qword ptr [rbx],0FFFFFFFFFFFFFFFEh",
            "mov rcx,r10",
            "@call",
            "@jmp",
        ],
        "official signed present range and native absent body disposal",
    )?;
    require(
        target(&q[17])? == q[test].addr
            && q.get(test + 6)
                .is_some_and(|next| q[test + 1].target == Some(next.addr))
            && target(&q[test + 4])? == body_drop,
        "official positive queue no-client bypasses construction and request",
    )?;
    let qend = at(&q, target(&q[test + 5])?)?;
    // Ten epilogue lines, then 101989's cold unwinding and panic tails.
    full_official(
        q.get(qend..qend + 10)
            .ok_or("crash client: official queue native sret normal completion")?,
        &[
            "mov rax,rbx",
            "add rsp,1C0h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r12",
            "pop r14",
            "pop r15",
            "pop rbp",
            "ret",
        ],
        "official queue native sret normal completion",
    )?;
    let make = seq(
        &q,
        &[
            "lea rcx,[rbp+108h]",
            "mov edx,3Ch",
            "xor r8d,r8d",
            "@call",
            "nop",
            "cmp qword ptr [rbp+108h],0FFFFFFFFFFFFFFFFh",
            "@je",
        ],
        "official queue constructs only in lazy state",
    )?;
    require(
        make > 17 && target(&q[make + 3])? == factory,
        "official queue factory matches direct scoped construction",
    )?;
    let absent = seq(
        &q,
        &["mov eax,3B9ACA02h", "@jmp"],
        "official independently native-generated positive no-client tag",
    )?;
    let publish = seq(
        &q,
        &[
            "movups xmm0,[rbp+110h]",
            "movaps [rbp+90h],xmm0",
            "mov eax,[rbp+120h]",
            "mov ecx,[rbp+124h]",
            "mov r10,[rbp+128h]",
            "movaps xmm0,[rbp+90h]",
            "movups [rsi],xmm0",
            "mov [rdi+40h],eax",
            "mov [rdi+44h],ecx",
        ],
        "official native no-client tag publication retains opaque inactive payload",
    )?;
    require(
        target(&q[absent + 1])? == q[publish + 4].addr && publish + 9 == test,
        "official native-generated absent state reaches identical signed range rejection",
    )?;

    let (processor, processor_call) = one(callers(scan, sender), "official one queue processor")?;
    let p = body(scan, processor)?;
    require(
        p.get(11).is_some_and(|l| l.text == "mov rsi,r9"),
        "official processor retains only incoming queue owner",
    )?;
    let pc = at(&p, processor_call)?;
    require(
        pc >= 2
            && p[pc - 2].text == "lea rcx,[rbp-58h]"
            && p[pc - 1].text == "mov rdx,rsi",
        "official retained queue identity forwarded without replacement",
    )?;
    let dispatch = callers(scan, processor);
    require(
        dispatch.len() == 2 && dispatch[0].0 == dispatch[1].0,
        "official fresh and retained retry share one queue worker",
    )?;
    let worker = dispatch[0].0;
    let w = body(scan, worker)?;
    let (worker_edges, worker_tables) = official_worker_tables_101989(scan, &w)?;
    // The caller passes the queue owner in R8; the worker stores it once and only reads it.
    let owner_store = one(
        w.iter()
            .filter(|l| l.text.starts_with("mov [rbp+88h],"))
            .collect(),
        "official worker stores the incoming queue owner once",
    )?;
    require(
        owner_store.text == "mov [rbp+88h],r8",
        "official worker retains the caller's queue owner",
    )?;
    let owner_store = owner_store.addr;
    for (_, site) in &dispatch {
        let c = at(&w, *site)?;
        require(
            c >= 1 && w[c - 1].text == "mov r9,[rbp+88h]",
            "official both event sources use the initialized queue owner",
        )?;
        require(
            official_dominates(&w, &worker_edges, owner_store, *site)?,
            "official complete queue initialization dominates both event sources",
        )?;
    }
    let reset_call = seq(
        &w,
        &[
            "mov rcx,[rbp+88h]",
            "@call",
            "nop",
            "mov byte ptr [rbp+12Eh],0",
        ],
        "official worker queue client reset",
    )?;
    let reset_fn = target(&w[reset_call + 1])?;
    let r = body(scan, reset_fn)?;
    full_official(
        &r,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "cmp dword ptr [rcx+40h],3B9AC9FFh",
            "@jg",
            "mov [rbp-10h],rcx",
            "mov rax,[rcx+30h]",
            "lock dec qword ptr [rax]",
            "@jne",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+30h]",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "mov dword ptr [rax+40h],3B9ACA00h",
            "add rsp,30h",
            "pop rbp",
            "ret",
        ],
        "official reset skips positive no-client and never retries its construction",
    )?;
    require(
        target(&r[5])? == r[16].addr
            && target(&r[9])? == r[14].addr
            && target(&r[12])? == client_drop,
        "official no-client state persists across native reset",
    )?;
    // 2.0.101989 hoists the queue owner's initialization into the worker's single caller; the
    // reset only restores the lazy tag after a live client. Gate that first original store so
    // the owner starts in its native positive no-client state and the reset's JG keeps it there.
    let (initializer_fn, initializer_call) =
        one(callers(scan, worker), "official one queue owner initializer")?;
    let i = body(scan, initializer_fn)?;
    let init = seq(
        &i,
        &[
            "lea r8,[rbp+30h]",
            "mov [r8+28h],rax",
            "movups xmm0,[rsi+0A8h]",
            "movups [r8+18h],xmm0",
            "mov dword ptr [r8+40h],3B9ACA00h",
            "movups xmm0,[rsi+90h]",
            "movaps [r8],xmm0",
            "mov rax,[rsi+0A0h]",
            "mov [r8+10h],rax",
            "mov r9,[rsi+0C8h]",
            "mov byte ptr [rbp+15Eh],0",
            "mov rcx,rdi",
            "mov rdx,rbx",
            "@call",
        ],
        "official complete queue owner initialization passed to the worker",
    )?;
    require(
        i[init + 13].addr == initializer_call && target(&i[init + 13])? == worker,
        "official initialized queue owner is the worker's R8",
    )?;
    let queue_initializer = i[init + 4].addr;
    let queue_expected = scan
        .read(queue_initializer, 8)
        .ok_or("crash client: official queue initialization bytes")?
        .to_vec();
    require(
        i[init + 4].len == 8
            && queue_expected[..4] == [0x41, 0xc7, 0x40, 0x40]
            && x86::call_target(scan, &queue_expected, queue_initializer).is_none(),
        "official exact ordinary instruction-gate spans",
    )?;
    // Final owner destruction is the worker's other call through the retained owner pointer.
    let reset_site = w[reset_call + 1].addr;
    let drop_call = one(
        w.windows(2)
            .filter(|p| p[0].text == "mov rcx,[rbp+88h]" && shape(&p[1], "@call"))
            .map(|p| p[1].addr)
            .filter(|&a| a != reset_site)
            .collect(),
        "official final queue owner destruction",
    )?;
    let queue_drop = target(&w[at(&w, drop_call)?])?;
    let d = body(scan, queue_drop)?;
    require(
        d.iter().any(|l| l.text == "cmp dword ptr [rcx+40h],3B9AC9FFh")
            && d.iter().any(|l| l.target == Some(client_drop)),
        "official queue owner drop releases only a present client",
    )?;
    let direct_expected: [u8; 5] = scan
        .read(direct_call, 5)
        .and_then(|b| b.try_into().ok())
        .ok_or("crash client: official call bytes")?;
    let mut regions = [
        direct,
        direct_owner,
        sender,
        processor,
        worker,
        initializer_fn,
        reset_fn,
        queue_drop,
        body_drop,
    ]
    .into_iter()
    .map(|p| region(scan, p))
    .collect::<Result<Vec<_>, _>>()?;
    regions.push(region(scan, client_drop)?);
    regions.push(CodeRegion {
        address: outer_drop,
        length: 30,
        executable: true,
    });
    regions.extend(worker_tables);
    regions.sort_by_key(|r| r.address);
    regions.dedup();
    Ok(OfficialGates {
        direct,
        direct_call,
        direct_expected,
        direct_native_none: direct_none,
        direct_body_argument: 0x28,
        direct_owner,
        queue_worker: initializer_fn,
        queue_initializer,
        queue_expected,
        queue_lazy_tag: 0x3b9aca00,
        queue_absent_tag: 0x3b9aca02,
        queue_sender: sender,
        queue_processor: processor,
        queue_dispatch_calls: [dispatch[0].1, dispatch[1].1],
        queue_native_none: q[test + 2].addr,
        queue_cache_drop: client_drop,
        queue_reset: reset_fn,
        queue_drop,
        body_drop,
        regions,
    })
}

/// The 101989 client drop keeps the proved owned-reference release and the shared native
/// deallocator; only its inlined null check and field extent changed.
fn validate_client_drop_101989(scan: &ReferenceScan<'_, '_>, address: usize) -> Result<(), String> {
    let code = body(scan, address)?;
    full_official(
        &code,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov rax,[rcx]",
            "mov [rbp-10h],rax",
            "lea rcx,[rax+10h]",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "cmp rcx,0FFFFFFFFFFFFFFFFh",
            "@je",
            "lock dec qword ptr [rcx+8]",
            "@jne",
            "mov edx,30h",
            "mov r8d,8",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
            "add rsp,30h",
            "pop rbp",
            "ret",
        ],
        "complete 101989 HTTP client owned-reference drop",
    )?;
    require(
        target(&code[11])? == code[19].addr && target(&code[13])? == code[19].addr,
        "client destruction preserves final native reference cleanup",
    )?;
    Ok(())
}

/// The 101989 worker keeps two four-way result dispatches; its guard clamps with one MOV
/// instead of the older PUSH/POP pair, and reads the result slot from a new frame offset.
fn official_worker_tables_101989(
    image: &Image<'_>,
    code: &[x86::Line],
) -> Result<
    (
        std::collections::BTreeMap<usize, Vec<usize>>,
        Vec<CodeRegion>,
    ),
    String,
> {
    let mut edges = std::collections::BTreeMap::new();
    let mut regions = Vec::new();
    // First dispatch reads the fresh result slot, the retained retry reads its own.
    let slots = ["mov rax,[rbp+0D0h]", "mov rax,[rbp+20h]"];
    for (k, (i, line)) in code
        .iter()
        .enumerate()
        .filter(|(_, l)| l.text == "jmp rax")
        .enumerate()
    {
        require(i >= 9 && k < 2, "official bounded native result dispatch")?;
        let c = &code[i - 9..=i];
        require(
            c[0].text == slots[k]
                && c[1..6]
                    .iter()
                    .zip([
                        "mov rcx,8000000000000000h",
                        "xor rax,rcx",
                        "cmp rax,4",
                        "mov ecx,2",
                        "cmovae rax,rcx",
                    ])
                    .all(|(l, s)| shape(l, s))
                && c[6].text.starts_with("lea rcx,[")
                && c[6].target.is_some()
                && c[7].text == "movsxd rax,[rcx+rax*4]"
                && c[8].text == "add rax,rcx",
            "official result kind is clamped to four native table entries",
        )?;
        let table = target(&c[6])?;
        require(
            image.segments.iter().any(|segment| {
                !segment.executable
                    && !segment.writable
                    && segment.contains(table)
                    && table
                        .checked_add(16)
                        .zip(segment.addr.checked_add(segment.bytes.len()))
                        .is_some_and(|(a, b)| a <= b)
            }),
            "official result dispatch table readonly extent",
        )?;
        let mut targets = Vec::new();
        for n in 0..4 {
            let displacement = i32::from_le_bytes(
                image
                    .read(table + n * 4, 4)
                    .ok_or("crash client: official dispatch entry")?
                    .try_into()
                    .map_err(|_| "crash client: official dispatch width")?,
            );
            let target = table
                .checked_add_signed(displacement as isize)
                .ok_or("crash client: official dispatch target overflow")?;
            require(
                code.iter().any(|line| line.addr == target),
                "official dispatch destinations stay within native worker",
            )?;
            targets.push(target);
        }
        edges.insert(line.addr, targets);
        regions.push(CodeRegion {
            address: table,
            length: 16,
            executable: false,
        });
    }
    require(
        edges.len() == 2,
        "official exactly two four-way native result dispatches",
    )?;
    Ok((edges, regions))
}
