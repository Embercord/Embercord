//! Immutable Sentry transport absence evidence; no native invocation or live state reads.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Factory {
    pub function: usize,
    pub getter_call: usize,
    pub absent_branch: usize,
    pub absent_entry: usize,
    pub noop_table: usize,
    pub real_constructor: usize,
}
/// Which complete absence proof matched. Set only by that locator, never inferred from bytes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum FactoryProfile {
    #[default]
    Legacy,
    Current,
    /// 2.0.101989: explicit-options coverage is mandatory for this profile.
    Phoenix101989,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentryAbsence {
    pub getter: usize,
    pub call: usize,
    pub expected: [u8; 5],
    pub nullable_copy: usize,
    pub native_none: usize,
    pub output_bytes: usize,
    pub absent_word: usize,
    /// The proved copy helper has no null-source branch (2.0.101989), so the scoped copy must
    /// not call it; it writes the proved absence word itself and the getter takes its native
    /// absent exit. Older proved helpers initialize None from a null source instead.
    #[serde(default)]
    pub synthesize_absence: bool,
    #[serde(default)]
    pub profile: FactoryProfile,
    /// Async factory first; blocking factory second.
    pub factories: [Factory; 2],
    pub noop_send: usize,
    pub envelope_drop: usize,
    pub noop_complete: usize,
}

fn require(ok: bool, label: &str) -> Result<(), String> {
    ok.then_some(())
        .ok_or_else(|| format!("sentry absence: {label}"))
}
fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    require(values.len() == 1, label)?;
    Ok(values.remove(0))
}
fn body(image: &Image<'_>, start: usize) -> Result<Vec<x86::Line>, String> {
    let (begin, end) = image
        .function_bounds(start)
        .ok_or("sentry absence: unwind bounds")?;
    require(
        begin == start && end > start && end - start < 0x5000 && image.is_code(start),
        "function extent",
    )?;
    Ok(x86::disasm(
        image
            .read(start, end - start)
            .ok_or("sentry absence: code mapping")?,
        start,
        usize::MAX,
    ))
}
fn shape(line: &x86::Line, expected: &str) -> bool {
    match expected {
        "@call" => line.len == 5 && line.text.starts_with("call ") && line.target.is_some(),
        "@je" | "@jmp" => {
            line.text.starts_with(&format!("{} ", &expected[1..])) && line.target.is_some()
        }
        "@lea-rdx" => line.text.starts_with("lea rdx,[") && line.target.is_some(),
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
                    .all(|(l, e)| shape(l, e))
                    .then_some(i)
            })
            .collect(),
        label,
    )
}
fn full(code: &[x86::Line], expected: &[&str], label: &str) -> Result<(), String> {
    require(
        code.len() == expected.len() && seq(code, expected, label)? == 0,
        label,
    )
}
fn target(line: &x86::Line) -> Result<usize, String> {
    line.target
        .ok_or_else(|| "sentry absence: decoded target".into())
}
fn callers(scan: &ReferenceScan<'_, '_>, address: usize) -> Vec<(usize, usize)> {
    scan.code_refs(address..address + 1)
        .into_iter()
        .filter(|r| shape(&r.line, "@call") && r.line.target == Some(address))
        .map(|r| (r.function, r.line.addr))
        .collect()
}
fn readonly(image: &Image<'_>, address: usize, length: usize) -> bool {
    image.segments.iter().any(|s| {
        !s.writable
            && !s.executable
            && s.contains(address)
            && address
                .checked_add(length)
                .zip(s.addr.checked_add(s.bytes.len()))
                .is_some_and(|(a, b)| a <= b)
    })
}

fn locate_profile(scan: &ReferenceScan<'_, '_>, current: bool) -> Result<SentryAbsence, String> {
    require(scan.pointer_width == 8, "requires 64-bit image")?;
    let pick = |legacy, official| if current { official } else { legacy };
    let shift = usize::from(current);
    // Public component name only. The capture/layout and factory relationships disambiguate it.
    let mut constructors = std::collections::BTreeSet::new();
    for name in scan.find_bytes(b"sentry-transport") {
        if !readonly(scan, name, 16) {
            continue;
        }
        for reference in scan.code_refs(name..name + 1) {
            let Ok(code) = body(scan, reference.function) else {
                continue;
            };
            if seq(
                &code,
                &[
                    pick("lea r8,[rbp+20h]", "lea r8,[rbp+10h]"),
                    "mov [r8],r13",
                    "mov [r8+8],r15",
                    "mov [r8+50h],rdi",
                    "mov [r8+58h],r14",
                    "movups xmm0,[rbx]",
                    "movups xmm1,[rbx+10h]",
                    "movups xmm2,[rbx+20h]",
                    "movups xmm3,[rbx+30h]",
                    "movups [r8+10h],xmm0",
                    "movups [r8+20h],xmm1",
                    "movups [r8+30h],xmm2",
                    "movups [r8+40h],xmm3",
                    pick("mov byte ptr [rbp+0EFh],0", "mov byte ptr [rbp+0DFh],0"),
                    pick("lea rcx,[rbp+0A8h]", "lea rcx,[rbp+78h]"),
                    pick("lea rdx,[rbp-10h]", "lea rdx,[rbp-60h]"),
                    "@call",
                    "nop",
                ],
                "typed worker capture",
            )
            .is_ok()
            {
                constructors.insert(reference.function);
            }
        }
    }
    let worker_constructor = one(
        constructors.into_iter().collect(),
        "unique Sentry worker constructor",
    )?;
    let real_constructor = one(
        callers(scan, worker_constructor),
        "one owning async transport constructor",
    )?
    .0;
    let async_factory = one(
        callers(scan, real_constructor),
        "one async transport factory",
    )?
    .0;
    let async_code = body(scan, async_factory)?;
    let mut async_shapes = vec![
        "push rsi",
        "sub rsp,100h",
        "lea rsi,[rsp+20h]",
        "mov rcx,rsi",
        "@call",
        "cmp qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
        "@je",
        "lea rdx,[rsp+20h]",
        "@call",
        "@lea-rdx",
        "@jmp",
        "mov ecx,10h",
        "@call",
        "mov ecx,1",
        "mov [rax],rcx",
        "mov [rax+8],rcx",
        "@lea-rdx",
        "add rsp,100h",
        "pop rsi",
        "ret",
    ];
    if current {
        async_shapes[11] = "mov ecx,8";
        async_shapes.insert(12, "mov edx,10h");
    }
    full(&async_code, &async_shapes, "complete async factory")?;
    require(
        target(&async_code[8])? == real_constructor
            && target(&async_code[6])? == async_code[11].addr
            && target(&async_code[10])? == async_code[17 + shift].addr,
        "async native absence edges",
    )?;
    let getter = target(&async_code[4])?;
    let uses = callers(scan, getter);
    require(
        uses.len() == 2 && uses.iter().filter(|(f, _)| *f == async_factory).count() == 1,
        "exactly two options factories",
    )?;
    let (blocking_factory, blocking_call) = one(
        uses.into_iter()
            .filter(|(f, _)| *f != async_factory)
            .collect(),
        "one blocking factory",
    )?;
    let blocking = body(scan, blocking_factory)?;
    full(
        &blocking,
        &[
            "push rsi",
            "push rdi",
            "push rbx",
            "sub rsp,1E0h",
            "mov rbx,rcx",
            "lea rsi,[rsp+20h]",
            "mov rcx,rsi",
            "@call",
            "cmp qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
            "@je",
            "lea rdx,[rsp+100h]",
            "lea rsi,[rsp+20h]",
            "mov ecx,0E0h",
            "mov rdi,rdx",
            "rep movsb [rdi],[rsi]",
            "mov rcx,rbx",
            "@call",
            "@lea-rdx",
            "@jmp",
            "mov ecx,8",
            "mov edx,10h",
            "@call",
            "mov ecx,1",
            "mov [rax],rcx",
            "mov [rax+8],rcx",
            "@lea-rdx",
            "add rsp,1E0h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "ret",
        ],
        "complete blocking factory",
    )?;
    require(
        blocking[7].addr == blocking_call
            && target(&blocking[7])? == getter
            && target(&blocking[9])? == blocking[19].addr
            && target(&blocking[18])? == blocking[26].addr,
        "blocking native absence edges",
    )?;
    let tables = [target(&async_code[16 + shift])?, target(&blocking[25])?];
    let methods = noop(scan, tables[0], current)?;
    require(
        noop(scan, tables[1], current)? == methods,
        "identical native no-op methods",
    )?;
    // Distinct real tables must also be ordinary read-only typed objects.
    for (real, absent) in [
        (target(&async_code[9])?, tables[0]),
        (target(&blocking[17])?, tables[1]),
    ] {
        require(
            real != absent && readonly(scan, real, 48),
            "separate real transport table",
        )?;
    }
    let code = body(scan, getter)?;
    let g = seq(
        &code,
        &[
            "mov r14,rdx",
            "mov rbx,rcx",
            "lea rax,[rdx+68h]",
            "xor edx,edx",
            "cmp qword ptr [r14+68h],0FFFFFFFFFFFFFFFFh",
            "cmovne rdx,rax",
            pick("lea rsi,[rbp+70h]", "lea rsi,[rbp+0F0h]"),
            "mov rcx,rsi",
            "@call",
            "cmp qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
            "@je",
        ],
        "borrowed optional source and immediate absence check",
    )?;
    let native_return = seq(
        &code,
        &[
            "or qword ptr [rbx],0FFFFFFFFFFFFFFFFh",
            "mov rax,rbx",
            "add rsp,240h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop rbp",
            "ret",
        ],
        "getter absent epilogue",
    )?;
    require(
        target(&code[g + 10])? == code[native_return].addr,
        "absence skips other owned clones",
    )?;
    if current {
        seq(
            &code,
            &[
                "lea rdx,[r14+0E8h]",
                "lea rdi,[rbp+70h]",
                "mov ecx,80h",
                "rep movsb [rdi],[rsi]",
            ],
            "current borrowed options clone remains80 bytes",
        )?;
    }
    let nullable_copy = target(&code[g + 8])?;
    let copy = body(scan, nullable_copy)?;
    full(
        &copy,
        &[
            "push rsi",
            "sub rsp,20h",
            "mov rsi,rcx",
            "test rdx,rdx",
            "@je",
            "mov rcx,rsi",
            "@call",
            "@jmp",
            "or qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
            "mov rax,rsi",
            "add rsp,20h",
            "pop rsi",
            "ret",
        ],
        "complete nullable borrowed copy",
    )?;
    require(
        target(&copy[4])? == copy[8].addr
            && target(&copy[7])? == copy[9].addr
            && scan.is_code(target(&copy[6])?),
        "native null input initializes only absence",
    )?;
    let call = code[g + 8].addr;
    let expected: [u8; 5] = scan
        .read(call, 5)
        .ok_or("sentry absence: call mapping")?
        .try_into()
        .map_err(|_| "sentry absence: call width")?;
    require(
        x86::call_target(scan, &expected, call).map(|(_, t)| t) == Some(nullable_copy),
        "scoped copy target",
    )?;
    Ok(SentryAbsence {
        getter,
        call,
        expected,
        nullable_copy,
        native_none: copy[8].addr,
        output_bytes: 0x80,
        absent_word: usize::MAX,
        synthesize_absence: false,
        profile: if current {
            FactoryProfile::Current
        } else {
            FactoryProfile::Legacy
        },
        factories: [
            Factory {
                function: async_factory,
                getter_call: async_code[4].addr,
                absent_branch: async_code[6].addr,
                absent_entry: async_code[11].addr,
                noop_table: tables[0],
                real_constructor,
            },
            Factory {
                function: blocking_factory,
                getter_call: blocking_call,
                absent_branch: blocking[9].addr,
                absent_entry: blocking[19].addr,
                noop_table: tables[1],
                real_constructor: target(&blocking[16])?,
            },
        ],
        noop_send: methods.0,
        envelope_drop: methods.1,
        noop_complete: methods.2,
    })
}

fn noop(image: &Image<'_>, table: usize, current: bool) -> Result<(usize, usize, usize), String> {
    require(
        readonly(image, table, 48),
        "read-only no-op transport table",
    )?;
    let words = (0..6)
        .map(|i| {
            image
                .read_usize(table + i * 8)
                .ok_or("sentry absence: no-op table word")
        })
        .collect::<Result<Vec<_>, _>>()?;
    require(
        words[..3] == [0, 0, 1]
            && words[4] == words[5]
            && image.is_code(words[3])
            && image.is_code(words[4])
            && image.read(words[4], 3) == Some(&[0xb0, 1, 0xc3]),
        "native no-op completion",
    )?;
    let send = x86::disasm(
        image
            .read(words[3], 8)
            .ok_or("sentry absence: send mapping")?,
        words[3],
        2,
    );
    full(
        &send,
        &["mov rcx,rdx", "@jmp"],
        "native no-op consumes envelope",
    )?;
    let drop = target(&send[1])?;
    let code = body(image, drop)?;
    if current {
        current_envelope_drop(image, &code)?;
    } else {
        full(
            &code,
            &[
                "push rbp",
                "sub rsp,40h",
                "lea rbp,[rsp+40h]",
                "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
                "lea rax,[rcx+20h]",
                "mov [rbp-18h],rax",
                "mov [rbp-10h],rcx",
                "cmp qword ptr [rcx+0C0h],0FFFFFFFFFFFFFFFFh",
                "@je",
                "mov rax,[rbp-10h]",
                "lea rcx,[rax+0C0h]",
                "@call",
                "nop",
                "mov rax,[rbp-10h]",
                "lea rcx,[rax+140h]",
                "@call",
                "nop",
                "mov rcx,[rbp-18h]",
                "@call",
                "nop",
                "mov rcx,[rbp-10h]",
                "add rsp,40h",
                "pop rbp",
                "@jmp",
            ],
            "complete owned envelope cleanup",
        )?;
        require(
            target(&code[8])? == code[13].addr
                && [11, 15, 18, 23]
                    .into_iter()
                    .all(|i| code[i].target.is_some_and(|t| image.is_code(t))),
            "native envelope field destruction",
        )?;
    }
    Ok((words[3], drop, words[4]))
}

pub fn locate_scanned(scan: &ReferenceScan<'_, '_>) -> Result<SentryAbsence, String> {
    locate_profile(scan, false)
        .or_else(|legacy| {
            locate_profile(scan, true)
                .map_err(|current| format!("{legacy}; current {current}"))
        })
        .or_else(|prior| {
            locate_101989(scan).map_err(|new| format!("{prior}; 101989 {new}"))
        })
}

/// Phoenix 2.0.101989 re-derived absence proof. The worker capture, both factories and the
/// borrowed copy changed register allocation and gained allocation-failure tails; the getter
/// now has three options factories. Every shape below is exact for that image only.
fn locate_101989(scan: &ReferenceScan<'_, '_>) -> Result<SentryAbsence, String> {
    require(scan.pointer_width == 8, "requires 64-bit image")?;
    let mut constructors = std::collections::BTreeSet::new();
    for name in scan.find_bytes(b"sentry-transport") {
        if !readonly(scan, name, 16) {
            continue;
        }
        for reference in scan.code_refs(name..name + 1) {
            let Ok(code) = body(scan, reference.function) else {
                continue;
            };
            if seq(
                &code,
                &[
                    "lea r8,[rbp+40h]",
                    "mov [r8],r12",
                    "mov [r8+8],r13",
                    "mov rax,[rbp+0F0h]",
                    "mov [r8+50h],rax",
                    "mov [r8+58h],rbx",
                    "movups xmm0,[rdi]",
                    "movups xmm1,[rdi+10h]",
                    "movups xmm2,[rdi+20h]",
                    "movups xmm3,[rdi+30h]",
                    "movups [r8+10h],xmm0",
                    "movups [r8+20h],xmm1",
                    "movups [r8+30h],xmm2",
                    "movups [r8+40h],xmm3",
                    "mov byte ptr [rbp+0FFh],0",
                    "lea rcx,[rbp-8]",
                    "lea rdx,[rbp+10h]",
                    "@call",
                    "nop",
                ],
                "typed worker capture",
            )
            .is_ok()
            {
                constructors.insert(reference.function);
            }
        }
    }
    let worker_constructor = one(
        constructors.into_iter().collect(),
        "unique Sentry worker constructor",
    )?;
    let real_constructor = one(
        callers(scan, worker_constructor),
        "one owning async transport constructor",
    )?
    .0;
    let async_factory = one(
        callers(scan, real_constructor),
        "one async transport factory",
    )?
    .0;
    let async_code = body(scan, async_factory)?;
    full(
        &async_code,
        &[
            "push rsi",
            "sub rsp,100h",
            "lea rsi,[rsp+20h]",
            "mov rcx,rsi",
            "@call",
            "cmp qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
            "@je",
            "lea rdx,[rsp+20h]",
            "@call",
            "@lea-rdx",
            "@jmp",
            "@call",
            "mov ecx,10h",
            "mov edx,8",
            "@call",
            "test rax,rax",
            "@je",
            "mov ecx,1",
            "mov [rax],rcx",
            "mov [rax+8],rcx",
            "@lea-rdx",
            "add rsp,100h",
            "pop rsi",
            "ret",
            "mov ecx,8",
            "mov edx,10h",
            "@call",
            "ud2",
        ],
        "complete async factory",
    )?;
    require(
        target(&async_code[6])? == async_code[11].addr
            && target(&async_code[10])? == async_code[21].addr
            && target(&async_code[16])? == async_code[24].addr,
        "async native absence edges",
    )?;
    let getter = target(&async_code[4])?;
    let getter_code = body(scan, getter)?;
    let uses = callers(scan, getter);
    require(
        uses.len() == 3
            && uses
                .iter()
                .filter(|(f, _)| *f == async_factory)
                .count()
                == 1,
        "three options factories",
    )?;
    let mut blocking_factory = None;
    let mut additional_factory = None;
    for (factory, call) in uses
        .iter()
        .filter(|(f, _)| *f != async_factory)
        .map(|(f, call)| (*f, *call))
    {
        let code = body(scan, factory)?;
        if full(
            &code,
            &[
                "push rsi",
                "push rdi",
                "sub rsp,1E8h",
                "mov rsi,rcx",
                "lea rdi,[rsp+28h]",
                "mov rcx,rdi",
                "@call",
                "cmp qword ptr [rdi],0FFFFFFFFFFFFFFFFh",
                "@je",
                "lea rdi,[rsp+108h]",
                "lea rdx,[rsp+28h]",
                "mov r8d,0E0h",
                "mov rcx,rdi",
                "@call",
                "mov rcx,rsi",
                "mov rdx,rdi",
                "@call",
                "@lea-rdx",
                "@jmp",
                "@call",
                "mov ecx,10h",
                "mov edx,8",
                "@call",
                "test rax,rax",
                "@je",
                "mov ecx,1",
                "mov [rax],rcx",
                "mov [rax+8],rcx",
                "@lea-rdx",
                "add rsp,1E8h",
                "pop rdi",
                "pop rsi",
                "ret",
                "mov ecx,8",
                "mov edx,10h",
                "@call",
                "ud2",
            ],
            "complete blocking factory",
        )
        .is_ok()
        {
            require(blocking_factory.is_none(), "one blocking factory")?;
            blocking_factory = Some((factory, call));
        } else {
            require(additional_factory.is_none(), "one additional options factory")?;
            additional_factory = Some(factory);
        }
    }
    let (blocking_factory, blocking_call) = blocking_factory
        .ok_or("sentry absence: one blocking factory")?;
    let additional_factory =
        additional_factory.ok_or("sentry absence: one additional options factory")?;
    require(
        additional_factory != blocking_factory && additional_factory != async_factory,
        "distinct additional options factory",
    )?;
    let blocking = body(scan, blocking_factory)?;
    require(
        blocking[6].addr == blocking_call
            && target(&blocking[6])? == getter
            && target(&blocking[8])? == blocking[19].addr
            && target(&blocking[18])? == blocking[29].addr
            && target(&blocking[24])? == blocking[33].addr,
        "blocking native absence edges",
    )?;
    let tables = [target(&async_code[20])?, target(&blocking[28])?];
    let methods = noop_101989(scan, tables[0])?;
    require(
        noop_101989(scan, tables[1])? == methods,
        "identical native no-op methods",
    )?;
    for (real, absent) in [
        (target(&async_code[9])?, tables[0]),
        (target(&blocking[17])?, tables[1]),
    ] {
        require(
            real != absent && readonly(scan, real, 48),
            "separate real transport table",
        )?;
    }
    let g = seq(
        &getter_code,
        &[
            "push rbp",
            "push r15",
            "push r14",
            "push rsi",
            "push rdi",
            "push rbx",
            "sub rsp,238h",
            "lea rbp,[rsp+80h]",
            "mov qword ptr [rbp+1B0h],0FFFFFFFFFFFFFFFEh",
            "mov rbx,rcx",
            "cmp qword ptr [rdx+68h],0FFFFFFFFFFFFFFFFh",
            "@je",
            "mov r14,rdx",
            "add rdx,68h",
            "lea rsi,[rbp+0E8h]",
            "mov rcx,rsi",
            "@call",
            "cmp qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
            "@je",
        ],
        "borrowed optional source and immediate absence check",
    )?;
    let absence = seq(
        &getter_code,
        &[
            "mov qword ptr [rbx],0FFFFFFFFFFFFFFFFh",
            "@jmp",
        ],
        "getter absent epilogue entry",
    )?;
    let native_return = seq(
        &getter_code,
        &[
            "mov rax,rbx",
            "add rsp,238h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop r15",
            "pop rbp",
            "ret",
        ],
        "getter absent epilogue",
    )?;
    require(
        target(&getter_code[g + 11])? == getter_code[absence].addr
            && target(&getter_code[g + 18])? == getter_code[absence].addr
            && target(&getter_code[absence + 1])? == getter_code[native_return].addr,
        "absence skips other owned clones",
    )?;
    seq(
        &getter_code,
        &[
            "lea rdx,[r14+0E8h]",
            "lea rdi,[rbp+68h]",
            "mov ecx,10h",
            "rep movsq [rdi],[rsi]",
        ],
        "current borrowed options clone remains 80 bytes",
    )?;
    let nullable_copy = target(&getter_code[g + 16])?;
    let copy = body(scan, nullable_copy)?;
    full(
        &copy,
        &[
            "push rbp",
            "push r15",
            "push r14",
            "push rsi",
            "push rdi",
            "push rbx",
            "sub rsp,0A8h",
            "lea rbp,[rsp+80h]",
            "mov qword ptr [rbp+20h],0FFFFFFFFFFFFFFFEh",
            "mov rdi,rdx",
            "mov rsi,rcx",
            "mov bl,[rdx+7Ch]",
            "lea rcx,[rbp-10h]",
            "@call",
            "cmp qword ptr [rdi+60h],0FFFFFFFFFFFFFFFFh",
            "@je",
            "lea rdx,[rdi+60h]",
            "lea rcx,[rbp+8]",
            "@call",
            "nop",
            "@jmp",
            "mov qword ptr [rbp+8],0FFFFFFFFFFFFFFFFh",
            "lea rdx,[rdi+18h]",
            "lea rcx,[rbp-28h]",
            "@call",
            "nop",
            "mov r14w,[rdi+78h]",
            "mov r15w,[rdi+7Ah]",
            "lea rdx,[rdi+30h]",
            "lea rcx,[rbp-40h]",
            "@call",
            "nop",
            "add rdi,48h",
            "lea rcx,[rbp-58h]",
            "mov rdx,rdi",
            "@call",
            "nop",
            "mov [rsi+7Ch],bl",
            "mov rax,[rbp]",
            "mov [rsi+10h],rax",
            "movups xmm0,[rbp-10h]",
            "movups [rsi],xmm0",
            "movups xmm0,[rbp+8]",
            "movups [rsi+60h],xmm0",
            "mov rax,[rbp+18h]",
            "mov [rsi+70h],rax",
            "movups xmm0,[rbp-28h]",
            "movups [rsi+18h],xmm0",
            "mov rax,[rbp-18h]",
            "mov [rsi+28h],rax",
            "mov [rsi+78h],r14w",
            "mov [rsi+7Ah],r15w",
            "movups xmm0,[rbp-40h]",
            "movups [rsi+30h],xmm0",
            "mov rax,[rbp-30h]",
            "mov [rsi+40h],rax",
            "movups xmm0,[rbp-58h]",
            "movups [rsi+48h],xmm0",
            "mov rax,[rbp-48h]",
            "mov [rsi+58h],rax",
            "mov rax,rsi",
            "add rsp,0A8h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop r15",
            "pop rbp",
            "ret",
        ],
        "complete nullable borrowed copy",
    )?;
    require(
        target(&copy[15])? == copy[21].addr
            && target(&copy[20])? == copy[22].addr
            && [13, 18, 24, 35]
                .into_iter()
                .all(|i| copy[i].target.is_some_and(|t| scan.is_code(t))),
        "native null input initializes only absence",
    )?;
    let call = getter_code[g + 16].addr;
    let expected: [u8; 5] = scan
        .read(call, 5)
        .ok_or("sentry absence: call mapping")?
        .try_into()
        .map_err(|_| "sentry absence: call width")?;
    require(
        x86::call_target(scan, &expected, call).map(|(_, t)| t) == Some(nullable_copy),
        "scoped copy target",
    )?;
    Ok(SentryAbsence {
        getter,
        call,
        expected,
        nullable_copy,
        native_none: copy[21].addr,
        output_bytes: 0x80,
        absent_word: usize::MAX,
        synthesize_absence: true,
        profile: FactoryProfile::Phoenix101989,
        factories: [
            Factory {
                function: async_factory,
                getter_call: async_code[4].addr,
                absent_branch: async_code[6].addr,
                // The proved absent-branch target (the native allocation-hook call).
                absent_entry: async_code[11].addr,
                noop_table: tables[0],
                real_constructor,
            },
            Factory {
                function: blocking_factory,
                getter_call: blocking_call,
                absent_branch: blocking[8].addr,
                absent_entry: blocking[19].addr,
                noop_table: tables[1],
                real_constructor: target(&blocking[16])?,
            },
        ],
        noop_send: methods.0,
        envelope_drop: methods.1,
        noop_complete: methods.2,
    })
}

/// The 101989 no-op envelope shares the proved cleanup, field and header extents; only the
/// outlined field function gained an inline optional check.
fn noop_101989(image: &Image<'_>, table: usize) -> Result<(usize, usize, usize), String> {
    require(
        readonly(image, table, 48),
        "read-only no-op transport table",
    )?;
    let words = (0..6)
        .map(|i| {
            image
                .read_usize(table + i * 8)
                .ok_or("sentry absence: no-op table word")
        })
        .collect::<Result<Vec<_>, _>>()?;
    require(
        words[..3] == [0, 0, 1]
            && words[4] == words[5]
            && image.is_code(words[3])
            && image.is_code(words[4])
            && image.read(words[4], 3) == Some(&[0xb0, 1, 0xc3]),
        "native no-op completion",
    )?;
    let send = x86::disasm(
        image
            .read(words[3], 8)
            .ok_or("sentry absence: send mapping")?,
        words[3],
        2,
    );
    full(
        &send,
        &["mov rcx,rdx", "@jmp"],
        "native no-op consumes envelope",
    )?;
    let drop = target(&send[1])?;
    let code = body(image, drop)?;
    full(
        &code,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "add rcx,20h",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "complete owned envelope cleanup",
    )?;
    let fields = body(image, target(&code[6])?)?;
    full(
        &fields,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "add rcx,0A0h",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "cmp qword ptr [rax+120h],0FFFFFFFFFFFFFFFFh",
            "@je",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+120h]",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "complete outlined envelope owned fields",
    )?;
    let header = body(image, target(&code[11])?)?;
    full(
        &header,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "lea rax,[rcx+8]",
            "cmp byte ptr [rcx],0",
            "@je",
            "mov rcx,rax",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
            "mov [rbp-10h],rax",
            "mov rcx,rax",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "complete native envelope header variants",
    )?;
    require(
        target(&code[6])? == fields[0].addr
            && target(&code[11])? == header[0].addr
            && target(&header[6])? == header[11].addr
            && [10, 13, 18]
                .into_iter()
                .all(|i| header[i].target.is_some_and(|p| image.is_code(p)))
            && [6, 13]
                .into_iter()
                .all(|i| fields[i].target.is_some_and(|p| image.is_code(p))),
        "native envelope field destruction",
    )?;
    Ok((words[3], drop, words[4]))
}

fn current_envelope_drop(image: &Image<'_>, code: &[x86::Line]) -> Result<(), String> {
    full(
        code,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "add rcx,20h",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "complete current owned envelope cleanup",
    )?;
    let fields = body(image, target(&code[6])?)?;
    full(
        &fields,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "add rcx,0A0h",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+120h]",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "current outlined envelope C0/140/20 owned fields",
    )?;
    let optional = body(image, target(&fields[6])?)?;
    full(
        &optional,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh",
            "@je",
            "mov rcx,[rbp-10h]",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+60h]",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+18h]",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+30h]",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rcx,48h",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
            "add rsp,30h",
            "pop rbp",
            "ret",
        ],
        "current native optional owned fields and absent epilogue",
    )?;
    require(
        target(&optional[6])? == optional[27].addr
            && [8, 12, 16, 20, 26]
                .into_iter()
                .all(|i| optional[i].target.is_some_and(|p| image.is_code(p)))
            && [8, 16, 20, 26]
                .into_iter()
                .all(|i| optional[i].target == optional[8].target),
        "current native optional fields share owned string disposal",
    )?;
    let header = body(image, target(&code[11])?)?;
    full(
        &header,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "lea rax,[rcx+8]",
            "cmp byte ptr [rcx],0",
            "@je",
            "mov rcx,rax",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
            "mov [rbp-10h],rax",
            "mov rcx,rax",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "current native envelope header variants",
    )?;
    require(
        target(&header[6])? == header[11].addr
            && target(&header[10])? == target(&optional[8])?
            && [13, 18]
                .into_iter()
                .all(|i| header[i].target.is_some_and(|p| image.is_code(p)))
            && [10, 15]
                .into_iter()
                .all(|i| fields[i].target.is_some_and(|p| image.is_code(p))),
        "current envelope header and remaining fields preserve native destruction",
    )
}
