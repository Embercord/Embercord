//! Current-image explicit Sentry factory ownership proof. Immutable file/mapped-code reads only.
//! No native call, mutation, synthetic vtable, RVA fallback or inferred legacy profile.
use serde::{Deserialize, Serialize};
use crate::{
    privacy_sentry_locators::{self, FactoryProfile, SentryAbsence},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Factory {
    pub factory_table: usize,
    /// Address of the native factory table's explicit-options method pointer, not a code entry.
    pub method_slot: usize,
    pub expected_method: usize,
    /// Native allocator, with the argument order and null contract of `Prepared::allocator_abi`.
    pub allocator: usize,
    pub noop_table: usize,
}
/// Native allocator calling convention proved for the factories' no-op Arc allocation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum AllocatorAbi {
    /// (alignment,size); never returns null (it calls the native OOM handler itself).
    #[default]
    AlignSizeNonNull,
    /// 2.0.101989: (size,alignment); may return null, after which native code calls the
    /// proved (alignment,size) allocation-error handler, which never returns normally.
    SizeAlignNullable { oom: usize },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    /// Async first, blocking second. The receiver stays borrowed; RDX transfers owned E0 options.
    pub factories: [Factory; 2],
    pub options_drop: usize,
    pub options_bytes: usize,
    pub native_deallocate: usize,
    pub allocator_arena: usize,
    #[serde(default)]
    pub allocator_abi: AllocatorAbi,
}
fn need(ok: bool, why: &str) -> Result<(), String> {
    ok.then_some(())
        .ok_or_else(|| format!("explicit Sentry: {why}"))
}
fn one<T>(mut values: Vec<T>, why: &str) -> Result<T, String> {
    need(values.len() == 1, why)?;
    Ok(values.remove(0))
}
fn target(line: &x86::Line) -> Result<usize, String> {
    line.target
        .ok_or_else(|| "explicit Sentry: decoded target".into())
}
fn shape(line: &x86::Line, expected: &str) -> bool {
    match expected {
        "@call" => line.len == 5 && line.text.starts_with("call ") && line.target.is_some(),
        "@jmp" | "@je" | "@jne" | "@ja" | "@jle" => {
            line.text.starts_with(&format!("{} ", &expected[1..])) && line.target.is_some()
        }
        "@cfg" => line.text.starts_with("call qword ptr [") && line.target.is_some(),
        "@lea-rax" => line.text.starts_with("lea rax,[") && line.target.is_some(),
        "@lea-rdx" => line.text.starts_with("lea rdx,[") && line.target.is_some(),
        "@lea-rcx" => line.text.starts_with("lea rcx,[") && line.target.is_some(),
        "@mov-global-rax" => line.text.starts_with("mov rax,[") && line.target.is_some(),
        "@mov-global-rdx" => line.text.starts_with("mov rdx,[") && line.target.is_some(),
        "@jmp-mem" => line.text.starts_with("jmp qword ptr [") && line.target.is_some(),
        "@lea-r8" => line.text.starts_with("lea r8,[") && line.target.is_some(),
        "@lock-sub-global" => {
            line.text.starts_with("lock sub [")
                && line.text.ends_with(",rsi")
                && line.target.is_some()
        }
        _ => line.text == expected,
    }
}
fn seq(code: &[x86::Line], expected: &[&str], why: &str) -> Result<usize, String> {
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
        why,
    )
}
fn full(code: &[x86::Line], expected: &[&str], why: &str) -> Result<(), String> {
    need(
        code.len() == expected.len() && seq(code, expected, why)? == 0,
        why,
    )
}
fn body(image: &Image<'_>, at: usize) -> Result<Vec<x86::Line>, String> {
    let (a, b) = image
        .function_bounds(at)
        .ok_or("explicit Sentry: unwind bounds")?;
    need(
        a == at && b > a && b - a <= 0x5000 && image.is_code(at),
        "current function extent",
    )?;
    Ok(x86::disasm(
        image
            .read(a, b - a)
            .ok_or("explicit Sentry: function mapping")?,
        a,
        usize::MAX,
    ))
}
// Some compiler-deduplicated native leaf thunks have no distinct pdata record. Their complete
// initialized-path instruction sequence is checked through its terminal tail jump/return.
fn leaf(
    image: &Image<'_>,
    at: usize,
    expected: &[&str],
    why: &str,
) -> Result<Vec<x86::Line>, String> {
    need(image.is_code(at), why)?;
    let code = x86::disasm(
        image
            .read(at, 0x100)
            .ok_or("explicit Sentry: leaf mapping")?,
        at,
        expected.len(),
    );
    full(&code, expected, why)?;
    Ok(code)
}
fn readonly(image: &Image<'_>, at: usize, bytes: usize) -> bool {
    image.segments.iter().any(|s| {
        !s.executable
            && !s.writable
            && s.contains(at)
            && at
                .checked_add(bytes)
                .zip(s.addr.checked_add(s.bytes.len()))
                .is_some_and(|(a, b)| a <= b)
    })
}
fn callers(scan: &ReferenceScan<'_, '_>, at: usize) -> Vec<(usize, usize)> {
    scan.code_refs(at..at + 1)
        .into_iter()
        .filter(|r| shape(&r.line, "@call") && r.line.target == Some(at))
        .map(|r| (r.function, r.line.addr))
        .collect()
}
fn functions_with(image: &Image<'_>, bytes: &[u8]) -> BTreeSet<usize> {
    image
        .find_bytes(bytes)
        .into_iter()
        .filter_map(|at| image.function_bounds(at).map(|p| p.0))
        .collect()
}

/// Reauthenticate the supplied absence evidence against this same image, then derive the new
/// contract from actual data/code relationships. No legacy fallback is attempted.
pub fn locate_scanned(
    scan: &ReferenceScan<'_, '_>,
    absence: &SentryAbsence,
) -> Result<Prepared, String> {
    need(
        scan.pointer_width == 8 && privacy_sentry_locators::locate_scanned(scan)? == *absence,
        "same-image authenticated Sentry evidence",
    )?;
    let mut factories = Vec::new();
    for (index, found) in absence.factories.iter().enumerate() {
        let code = body(scan, found.function)?;
        let n = seq(
            &code,
            &[
                "mov ecx,8",
                "mov edx,10h",
                "@call",
                "mov ecx,1",
                "mov [rax],rcx",
                "mov [rax+8],rcx",
                "@lea-rdx",
            ],
            "current native no-op allocation and header",
        )?;
        need(
            target(&code[n + 6])? == found.noop_table,
            "exact native no-op table",
        )?;
        let table = one(
            scan.find_bytes(&found.function.to_le_bytes())
                .into_iter()
                .filter_map(|slot| {
                    let table = slot.checked_sub(0x20)?;
                    (readonly(scan, table, 0x28)
                        && scan.read_usize(table + 0x18) == Some(found.real_constructor)
                        && scan.read_usize(table + 8) == Some(if index == 0 { 0 } else { 0x28 })
                        && scan.read_usize(table + 0x10) == Some(if index == 0 { 1 } else { 8 })
                        && (scan.read_usize(table) == Some(0)
                            || scan.read_usize(table).is_some_and(|f| scan.is_code(f))))
                    .then_some(table)
                })
                .collect(),
            "one source-owned explicit/default factory table",
        )?;
        factories.push(Factory {
            factory_table: table,
            method_slot: table + 0x18,
            expected_method: found.real_constructor,
            allocator: target(&code[n + 2])?,
            noop_table: found.noop_table,
        });
    }
    let factories: [Factory; 2] = factories
        .try_into()
        .map_err(|_| "explicit Sentry: factory count")?;
    need(
        factories[0].factory_table != factories[1].factory_table,
        "distinct native factory owners",
    )?;
    let (dispatch, wrapper) = dispatch(scan)?;
    let (client_constructor, options_constructor) =
        validate_options_owner(scan, &factories, dispatch[0].addr)?;
    validate_wrapper(scan, wrapper)?;
    let cfg = one(
        dispatch
            .iter()
            .filter(|line| shape(line, "@cfg"))
            .map(target)
            .collect::<Result<Vec<_>, _>>()?,
        "one source CFG explicit dispatch",
    )?;
    let (options_drop, weak_free) = options_drop(scan, &factories)?;
    let wrapper_drop = client_wrapper_drop(scan, client_constructor, options_constructor)?;
    let native_deallocate = final_arc_drop(scan, cfg, wrapper_drop)?;
    let allocator_arena = allocators(scan, &factories, native_deallocate)?;
    need(
        weak_free == native_deallocate,
        "options weak-client deallocator matches transport allocator",
    )?;
    string_drop(scan, options_drop, native_deallocate)?;
    Ok(Prepared {
        factories,
        options_drop,
        options_bytes: 0xe0,
        native_deallocate,
        allocator_arena,
        allocator_abi: AllocatorAbi::AlignSizeNonNull,
    })
}

fn validate_options_owner(
    scan: &ReferenceScan<'_, '_>,
    factories: &[Factory; 2],
    dispatch: usize,
) -> Result<(usize, usize), String> {
    let mut owners = Vec::new();
    for f in factories {
        owners.push(one(
            scan.code_refs(f.factory_table..f.factory_table + 1)
                .into_iter()
                .filter(|r| shape(&r.line, "@lea-rax") && r.line.target == Some(f.factory_table))
                .map(|r| r.function)
                .collect(),
            "one native factory-table owner",
        )?);
    }
    need(
        owners[0] == owners[1],
        "both factories belong to the same ClientOptions constructor",
    )?;
    let owner = body(scan, owners[0])?;
    let selected = factories
        .iter()
        .map(|factory| {
            one(
                owner
                    .iter()
                    .enumerate()
                    .filter_map(|(i, line)| {
                        (shape(line, "@lea-rax") && line.target == Some(factory.factory_table))
                            .then_some(i)
                    })
                    .collect(),
                "one selected factory table branch",
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let async_index = selected[0];
    let blocking_index = selected[1];
    need(
        owner
            .get(async_index + 1)
            .is_some_and(|line| line.text == "mov [rbp+5F0h],rax")
            && owner.get(blocking_index + 1).is_some_and(|line| {
                shape(line, "@jmp") && line.target == Some(owner[async_index + 1].addr)
            }),
        "both selected factory tables reach the exact shared ClientOptions table slot",
    )?;
    need(
        async_index >= 2
            && blocking_index >= 2
            && owner[async_index - 2].text == "mov [rbp+600h],rax"
            && owner[async_index - 1].text == "mov [rax+8],r14"
            && owner[blocking_index - 2].text == "mov [rbp+600h],rax"
            && owner[blocking_index - 1].text == "movups [rax],xmm0",
        "each selected factory table pairs with its actual owning Arc data",
    )?;
    seq(
        &owner,
        &[
            "lea rsi,[rbp+3C8h]",
            "mov rax,[rbp+600h]",
            "mov [rsi+1D8h],rax",
            "mov rax,[rbp+5F0h]",
            "mov [rsi+1E0h],rax",
            "lea rdi,[rbp+1B8h]",
            "mov ecx,210h",
            "rep movsb [rdi],[rsi]",
        ],
        "source factory pair moves into owned ClientOptions",
    )?;
    let caller = one(
        callers(scan, dispatch),
        "one owning Client constructor dispatch",
    )?
    .0;
    let c = body(scan, caller)?;
    let n = seq(
        &c,
        &[
            "lea rax,[rcx+68h]",
            "lea rdx,[rcx+1D8h]",
            "lea r8,[rcx+1E8h]",
            "lea r9,[rcx+20Bh]",
            "lea r10,[rcx+160h]",
            "lea r11,[rcx+148h]",
            "lea rsi,[rcx+0E8h]",
            "lea rcx,[rbp-50h]",
            "mov [rcx],rax",
            "mov [rcx+8],rsi",
            "mov [rcx+10h],r11",
            "mov [rcx+18h],r10",
            "mov [rcx+20h],r9",
            "mov [rcx+28h],r8",
            "mov [rcx+30h],rdx",
            "@call",
            "nop",
            "mov rsi,rax",
        ],
        "actual ClientOptions fields supply explicit factory dispatch",
    )?;
    need(
        target(&c[n + 15])? == dispatch,
        "exact owning factory dispatch target",
    )?;
    seq(
        &c,
        &["mov [rbp+40h],rsi", "mov [rbp+48h],rdx"],
        "both native transport context words retained",
    )?;
    seq(
        &c,
        &[
            "movups xmm0,[rbp+40h]",
            "movups xmm1,[rbp+28h]",
            "movups [rbx+210h],xmm1",
            "mov rax,[rbp+38h]",
            "mov [rbx+220h],rax",
            "lea rdi,[rbx+228h]",
            "push 60h",
            "pop rcx",
            "lea rsi,[rbp-50h]",
            "rep movsb [rdi],[rsi]",
            "movups [rbx+288h],xmm0",
        ],
        "transport wrapper becomes actual Client capture field",
    )?;
    Ok((caller, owners[0]))
}

// Follow the same constructed Client Arc through native hub publication. The drop of the old
// value in that exact slot supplies the typed Client destructor; a merely similar Arc drop
// elsewhere cannot certify that this Client releases its actual +288 transport wrapper.
fn client_wrapper_drop(
    scan: &ReferenceScan<'_, '_>,
    client: usize,
    options: usize,
) -> Result<usize, String> {
    let mut candidates = Vec::new();
    let owners = callers(scan, client)
        .into_iter()
        .map(|p| p.0)
        .collect::<BTreeSet<_>>();
    for owner in owners {
        let c = body(scan, owner)?;
        if !c
            .iter()
            .any(|line| shape(line, "@call") && line.target == Some(options))
        {
            continue;
        }
        let Ok(n) = seq(
            &c,
            &[
                "lea rcx,[rbp+1050h]",
                "@call",
                "nop",
                "mov byte ptr [rbp+166Dh],1",
                "lea rcx,[rbp+1050h]",
                "@call",
                "nop",
                "add r14,10h",
                "mov byte ptr [rbp+166Dh],1",
                "mov rcx,r14",
                "mov rdx,rax",
                "@call",
            ],
            "same constructed Client Arc is published",
        ) else {
            continue;
        };
        if target(&c[n + 1])? != client {
            continue;
        }
        let arc = body(scan, target(&c[n + 5])?)?;
        full(
            &arc,
            &[
                "push rbp",
                "push rsi",
                "push rdi",
                "sub rsp,2D0h",
                "lea rbp,[rsp+80h]",
                "mov qword ptr [rbp+248h],0FFFFFFFFFFFFFFFEh",
                "mov rsi,rcx",
                "push 1",
                "pop rax",
                "lea rdi,[rbp-50h]",
                "mov [rdi-10h],rax",
                "mov [rdi-8],rax",
                "mov ecx,298h",
                "rep movsb [rdi],[rsi]",
                "push 8",
                "pop rcx",
                "mov edx,2A8h",
                "@call",
                "nop",
                "lea rsi,[rbp-60h]",
                "mov ecx,2A8h",
                "mov rdi,rax",
                "rep movsb [rdi],[rsi]",
                "add rsp,2D0h",
                "pop rdi",
                "pop rsi",
                "pop rbp",
                "ret",
            ],
            "actual constructed Client moves into owning Arc",
        )?;
        let publish = leaf(
            scan,
            target(&c[n + 11])?,
            &["@jmp"],
            "native Client publication thunk",
        )?;
        let p = body(scan, target(&publish[0])?)?;
        full(
            &p,
            &[
                "push rbp",
                "sub rsp,70h",
                "lea rbp,[rsp+70h]",
                "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
                "mov [rbp-20h],rdx",
                "mov [rbp-28h],rdx",
                "mov rdx,[rcx]",
                "add rdx,10h",
                "mov byte ptr [rbp-9],1",
                "lea rcx,[rbp-50h]",
                "@call",
                "nop",
                "mov al,[rbp-40h]",
                "mov rcx,[rbp-48h]",
                "mov [rbp-38h],rcx",
                "mov [rbp-30h],al",
                "add rcx,30h",
                "mov [rbp-18h],rcx",
                "@call",
                "nop",
                "mov rax,[rbp-20h]",
                "mov rcx,[rbp-18h]",
                "mov [rcx],rax",
                "mov byte ptr [rbp-9],0",
                "lea rcx,[rbp-38h]",
                "@call",
                "nop",
                "add rsp,70h",
                "pop rbp",
                "ret",
            ],
            "Client publication drops the exact replaced native Arc slot",
        )?;
        let optional = leaf(
            scan,
            target(&p[18])?,
            &["cmp qword ptr [rcx],0", "@jne", "ret"],
            "native optional Client Arc drop",
        )?;
        let strong = leaf(
            scan,
            target(&optional[1])?,
            &[
                "mov rax,[rcx]",
                "lock dec qword ptr [rax]",
                "@jne",
                "@jmp",
                "ret",
            ],
            "same Client strong drop",
        )?;
        need(
            target(&strong[2])? == strong[4].addr,
            "Client nonlast strong remains owned",
        )?;
        let drop = body(scan, target(&strong[3])?)?;
        full(
            &drop,
            &[
                "push rbp",
                "sub rsp,40h",
                "lea rbp,[rsp+40h]",
                "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
                "mov rax,[rcx]",
                "add rcx,8",
                "mov [rbp-20h],rax",
                "mov [rbp-18h],rcx",
                "mov [rbp-10h],rax",
                "lea rcx,[rax+10h]",
                "@call",
                "nop",
                "mov rax,[rbp-10h]",
                "lea rcx,[rax+298h]",
                "@call",
                "nop",
                "mov rax,[rbp-10h]",
                "lea rcx,[rax+220h]",
                "@call",
                "nop",
                "mov rcx,[rbp-10h]",
                "add rcx,238h",
                "@call",
                "nop",
                "lea rcx,[rbp-20h]",
                "@call",
                "nop",
                "add rsp,40h",
                "pop rbp",
                "ret",
            ],
            "actual Client releases payload288 wrapper through allocation298",
        )?;
        let pair = body(scan, target(&drop[14])?)?;
        full(
            &pair,
            &[
                "push rbp",
                "sub rsp,30h",
                "lea rbp,[rsp+30h]",
                "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
                "mov [rbp-10h],rcx",
                "@call",
                "nop",
                "mov rcx,[rbp-10h]",
                "add rcx,8",
                "add rsp,30h",
                "pop rbp",
                "@jmp",
            ],
            "actual Client wrapper/context pair drop",
        )?;
        let strong = leaf(
            scan,
            target(&pair[5])?,
            &[
                "mov rax,[rcx]",
                "lock dec qword ptr [rax]",
                "@jne",
                "@jmp",
                "ret",
            ],
            "actual wrapper strong drop",
        )?;
        need(
            target(&strong[2])? == strong[4].addr,
            "wrapper nonlast strong remains owned",
        )?;
        candidates.push(target(&strong[3])?);
    }
    one(
        candidates,
        "one typed Client transport wrapper destruction graph",
    )
}

fn dispatch(scan: &ReferenceScan<'_, '_>) -> Result<(Vec<x86::Line>, usize), String> {
    let mut found = Vec::new();
    for at in functions_with(scan, &[0x49, 0x8b, 0x43, 0x18]) {
        let Ok(code) = body(scan, at) else { continue };
        let Ok(n) = seq(
            &code,
            &[
                "mov rcx,[r14+30h]",
                "mov rdx,[rcx]",
                "mov r11,[rcx+8]",
                "mov rcx,[r11+10h]",
                "dec rcx",
                "and rcx,0FFFFFFFFFFFFFFF0h",
                "lea r8,[rdx+rcx]",
                "add r8,10h",
                "lea rdx,[rbp+70h]",
                "mov ecx,0C8h",
                "mov rdi,rdx",
                "mov rsi,rax",
                "rep movsb [rdi],[rsi]",
                "mov [rdx+0C8h],rbx",
                "mov [rdx+0D0h],r10",
                "mov [rdx+0D8h],r9b",
                "mov rax,[r11+18h]",
                "mov byte ptr [rbp+1D7h],0",
                "mov rcx,r8",
                "@cfg",
                "nop",
                "mov rcx,rax",
                "@call",
            ],
            "owned E0 explicit dispatch",
        ) else {
            continue;
        };
        // Fields after C8 are scalar; no entire E0 Rust value is ever initialized or read here.
        let wrapper = target(&code[n + 22])?;
        found.push((code, wrapper));
    }
    one(found, "one current explicit-options dispatch")
}
fn validate_wrapper(scan: &ReferenceScan<'_, '_>, at: usize) -> Result<(), String> {
    let code = body(scan, at)?;
    full(
        &code,
        &[
            "push rbp",
            "sub rsp,60h",
            "lea rbp,[rsp+60h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "push 1",
            "pop rax",
            "lea r8,[rbp-18h]",
            "mov [r8-20h],rax",
            "mov [r8-18h],rax",
            "and qword ptr [r8-10h],0",
            "mov byte ptr [r8-8],0",
            "mov [r8],rcx",
            "mov [r8+8],rdx",
            "push 8",
            "pop rcx",
            "push 30h",
            "pop rdx",
            "@call",
            "nop",
            "movups xmm0,[rbp-38h]",
            "movups xmm1,[rbp-28h]",
            "movups xmm2,[rbp-18h]",
            "movups [rax+20h],xmm2",
            "movups [rax+10h],xmm1",
            "movups [rax],xmm0",
            "add rsp,60h",
            "pop rbp",
            "ret",
        ],
        "native pair wrapper retains returned RAX/RDX exactly once",
    )?;
    Ok(())
}

fn options_drop(scan: &ReferenceScan<'_, '_>, f: &[Factory; 2]) -> Result<(usize, usize), String> {
    let block = body(scan, f[1].expected_method)?;
    let n = seq(
        &block,
        &[
            "mov rcx,[rbp+1A0h]",
            "@call",
            "@lea-rdx",
            "mov rax,rsi",
            "add rsp,240h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop rbp",
            "ret",
        ],
        "blocking normal owned-options drop",
    )?;
    let drop = target(&block[n + 1])?;
    need(
        seq(
            &block,
            &[
                "mov rsi,rcx",
                "lea rcx,[rbp-50h]",
                "mov [rbp+1A0h],rdx",
                "@call",
            ],
            "blocking borrows self and retains original owned-options pointer",
        )
        .is_ok(),
        "blocking options input",
    )?;
    let unwind = one(
        callers(scan, drop)
            .into_iter()
            .filter_map(|(at, _)| {
                let code = body(scan, at).ok()?;
                full(
                    &code,
                    &[
                        "mov [rsp+10h],rdx",
                        "push rbp",
                        "push r14",
                        "push rsi",
                        "push rdi",
                        "push rbx",
                        "sub rsp,20h",
                        "lea rbp,[rdx+80h]",
                        "mov rcx,[rbp+1A0h]",
                        "@call",
                        "nop",
                        "add rsp,20h",
                        "pop rbx",
                        "pop rdi",
                        "pop rsi",
                        "pop r14",
                        "pop rbp",
                        "ret",
                    ],
                    "blocking native unwind cleanup",
                )
                .ok()?;
                (target(&code[9]).ok() == Some(drop)).then_some(at)
            })
            .collect(),
        "one native unwind drops the same transferred options",
    )?;
    need(
        unwind != f[1].expected_method,
        "distinct native unwind funclet",
    )?;
    let code = body(scan, drop)?;
    full(
        &code,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+80h]",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+98h]",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+0B0h]",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rcx,0C8h",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "complete owned E0 field destruction",
    )?;
    let prefix = body(scan, target(&code[5])?)?;
    full(
        &prefix,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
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
        ],
        "owned 80-byte prefix",
    )?;
    let string = target(&prefix[5])?;
    need(
        [13, 17, 23]
            .into_iter()
            .all(|i| target(&prefix[i]).ok() == Some(string)),
        "same four native string drops",
    )?;
    let optional = leaf(
        scan,
        target(&code[9])?,
        &["cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh", "@jne", "ret"],
        "minus-one inactive optional",
    )?;
    let other = leaf(
        scan,
        target(&code[13])?,
        &["cmp qword ptr [rcx],0FFFFFFFFFFFFFFFEh", "@jne", "ret"],
        "minus-two inactive optional",
    )?;
    need(
        target(&optional[1])? == string
            && target(&other[1])? == target(&code[9])?
            && target(&code[17])? == target(&code[13])?
            && target(&prefix[9])? == target(&code[9])?,
        "native optional active payload cleanup",
    )?;
    let weak = leaf(
        scan,
        target(&code[23])?,
        &[
            "mov rcx,[rcx]",
            "cmp rcx,0FFFFFFFFFFFFFFFFh",
            "@je",
            "lock dec qword ptr [rcx+8]",
            "@jne",
            "mov edx,2E8h",
            "mov r8d,8",
            "@jmp",
            "ret",
        ],
        "native weak client ownership",
    )?;
    need(
        target(&weak[2])? == weak[8].addr && target(&weak[4])? == weak[8].addr,
        "weak inactive/nonlast branches",
    )?;
    let asynchronous = body(scan, f[0].expected_method)?;
    seq(
        &asynchronous,
        &[
            "mov rax,[rdx+0C8h]",
            "mov rbx,[rdx+0D0h]",
            "mov r14b,[rdx+0D8h]",
            "lea rdi,[rbp+780h]",
            "mov ecx,80h",
            "mov rsi,rdx",
            "rep movsb [rdi],[rsi]",
        ],
        "async owned E0 input",
    )?;
    let a = seq(
        &asynchronous,
        &[
            "lea rcx,[rbp+0E30h]",
            "@call",
            "nop",
            "lea rcx,[rbp+0E50h]",
            "@call",
            "nop",
            "lea rcx,[rbp+0E10h]",
            "@call",
            "nop",
            "lea rcx,[rbp+780h]",
            "@call",
        ],
        "async equivalent owned field cleanup",
    )?;
    need(
        target(&asynchronous[a + 1])? == target(&code[13])?
            && target(&asynchronous[a + 4])? == target(&code[13])?
            && target(&asynchronous[a + 7])? == target(&code[9])?
            && target(&asynchronous[a + 10])? == target(&code[5])?,
        "async and complete native destructor agree",
    )?;
    Ok((drop, target(&weak[7])?))
}

fn allocators(
    scan: &ReferenceScan<'_, '_>,
    f: &[Factory; 2],
    free: usize,
) -> Result<usize, String> {
    let a = body(scan, f[0].allocator)?;
    full(
        &a,
        &[
            "push rsi",
            "push rdi",
            "sub rsp,28h",
            "mov rsi,rdx",
            "mov rdi,rcx",
            "@call",
            "mov rcx,rsi",
            "mov rdx,rdi",
            "@call",
            "test rax,rax",
            "@je",
            "add rsp,28h",
            "pop rdi",
            "pop rsi",
            "ret",
            "mov rcx,rdi",
            "mov rdx,rsi",
            "@call",
            "ud2",
        ],
        "native async align/size allocator or OOM",
    )?;
    need(
        target(&a[10])? == a[15].addr,
        "allocation refusal cannot return null",
    )?;
    let b = body(scan, f[1].allocator)?;
    full(
        &b,
        &[
            "push rsi",
            "push rdi",
            "sub rsp,28h",
            "mov rsi,rdx",
            "mov rdi,rcx",
            "@call",
            "test rax,rax",
            "@je",
            "add rsp,28h",
            "pop rdi",
            "pop rsi",
            "ret",
            "mov rcx,rdi",
            "mov rdx,rsi",
            "@call",
            "ud2",
        ],
        "native blocking allocator or OOM",
    )?;
    need(
        target(&b[7])? == b[12].addr && target(&b[14])? == target(&a[17])?,
        "identical native OOM edges",
    )?;
    let forward = body(scan, target(&b[5])?)?;
    full(
        &forward,
        &[
            "push rsi",
            "push rdi",
            "sub rsp,28h",
            "mov rsi,rcx",
            "test rdx,rdx",
            "@je",
            "mov rdi,rdx",
            "@call",
            "mov rcx,rdi",
            "mov rdx,rsi",
            "add rsp,28h",
            "pop rdi",
            "pop rsi",
            "@jmp",
            "mov rax,rsi",
            "add rsp,28h",
            "pop rdi",
            "pop rsi",
            "ret",
        ],
        "blocking allocation exact size/align forwarding",
    )?;
    need(
        target(&forward[13])? == target(&a[8])?
            && target(&forward[7])? == target(&a[5])?
            && target(&forward[5])? == forward[14].addr,
        "both native allocation wrappers agree",
    )?;
    let raw = body(scan, target(&a[8])?)?;
    full(
        &raw,
        &[
            "push rsi",
            "push rdi",
            "sub rsp,28h",
            "mov rdi,rdx",
            "mov rsi,rcx",
            "@call",
            "test al,al",
            "@je",
            "@lea-rcx",
            "mov rdx,rdi",
            "mov r8,rsi",
            "@call",
            "test rax,rax",
            "@jne",
            "@lea-rcx",
            "mov rdx,rsi",
            "@call",
            "xor eax,eax",
            "add rsp,28h",
            "pop rdi",
            "pop rsi",
            "ret",
        ],
        "native allocator arena",
    )?;
    need(
        target(&raw[7])? == raw[17].addr && target(&raw[13])? == raw[18].addr,
        "native raw allocation result",
    )?;
    let arena = target(&raw[8])?;
    let oom = target(&a[17])?;
    validate_oom(scan, oom)?;
    // The true final Arc drop independently identifies this native deallocator.
    let free_code = body(scan, free)?;
    full(
        &free_code,
        &[
            "push rsi",
            "sub rsp,20h",
            "mov rsi,rdx",
            "mov rdx,rcx",
            "@lea-rcx",
            "mov r9,rsi",
            "@call",
            "@mov-global-rax",
            "test rax,rax",
            "@je",
            "@lock-sub-global",
            "add rsp,20h",
            "pop rsi",
            "ret",
        ],
        "native arena deallocator",
    )?;
    need(
        target(&free_code[4])? == arena && target(&free_code[9])? == free_code[11].addr,
        "matching native allocation/deallocation arena",
    )?;
    need(
        target(&raw[14])? == target(&free_code[7])?
            && target(&free_code[10])? == target(&free_code[7])? + 8,
        "allocation and deallocation use matching native accounting state",
    )?;
    Ok(arena)
}
fn validate_oom(scan: &ReferenceScan<'_, '_>, mut at: usize) -> Result<(), String> {
    for _ in 0..2 {
        let c = body(scan, at)?;
        full(
            &c,
            &[
                "push rbp",
                "sub rsp,20h",
                "lea rbp,[rsp+20h]",
                "mov rax,rcx",
                "mov rcx,rdx",
                "mov rdx,rax",
                "@call",
                "ud2",
            ],
            "native allocation-error forwarding",
        )?;
        at = target(&c[6])?;
    }
    let c = body(scan, at)?;
    full(
        &c,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov [rbp-10h],rcx",
            "mov [rbp-8],rdx",
            "lea rcx,[rbp-10h]",
            "@call",
            "ud2",
        ],
        "native allocation-error layout",
    )?;
    let c = body(scan, target(&c[6])?)?;
    full(
        &c,
        &[
            "push rbp",
            "sub rsp,20h",
            "lea rbp,[rsp+20h]",
            "@call",
            "ud2",
        ],
        "native allocation-error entry",
    )?;
    let c = body(scan, target(&c[3])?)?;
    full(
        &c,
        &[
            "push rbp",
            "sub rsp,20h",
            "lea rbp,[rsp+20h]",
            "@mov-global-rax",
            "test rax,rax",
            "@lea-r8",
            "cmovne r8,rax",
            "mov rax,[rcx]",
            "mov rdx,[rcx+8]",
            "mov rcx,rax",
            "call r8",
            "mov ecx,7",
            "int 29h",
            "ud2",
        ],
        "native OOM handler then fail-fast; handler may unwind",
    )?;
    Ok(())
}

fn string_drop(scan: &ReferenceScan<'_, '_>, options: usize, free: usize) -> Result<(), String> {
    let d = body(scan, options)?;
    let p = body(scan, target(&d[5])?)?;
    let c = body(scan, target(&p[5])?)?;
    full(
        &c,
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
        "native string destructor",
    )?;
    let c = leaf(
        scan,
        target(&c[10])?,
        &["mov edx,1", "mov r8d,1", "@jmp"],
        "owned byte-string layout",
    )?;
    let c = body(scan, target(&c[2])?)?;
    full(
        &c,
        &[
            "sub rsp,10h",
            "mov rax,rsp",
            "test r8,r8",
            "@je",
            "mov r9,[rcx]",
            "test r9,r9",
            "@je",
            "imul r9,r8",
            "mov rcx,[rcx+8]",
            "mov [rsp],rdx",
            "lea rax,[rsp+8]",
            "@jmp",
            "xor r9d,r9d",
            "mov [rax],r9",
            "mov rdx,[rsp]",
            "test rdx,rdx",
            "@je",
            "mov r8,[rsp+8]",
            "add rsp,10h",
            "@jmp",
            "add rsp,10h",
            "ret",
        ],
        "native owned string allocation cleanup",
    )?;
    need(
        target(&c[3])? == c[12].addr
            && target(&c[6])? == c[12].addr
            && target(&c[11])? == c[13].addr
            && target(&c[16])? == c[20].addr
            && layout_free(scan, target(&c[19])?)? == free,
        "owned strings use native matching deallocator",
    )
}
fn layout_free(scan: &ReferenceScan<'_, '_>, at: usize) -> Result<usize, String> {
    let c = leaf(
        scan,
        at,
        &[
            "test r8,r8",
            "@je",
            "mov rax,rdx",
            "mov rdx,r8",
            "mov r8,rax",
            "@jmp",
            "ret",
        ],
        "native layout-to-raw deallocation",
    )?;
    need(
        target(&c[1])? == c[6].addr,
        "zero-size native deallocation skips free",
    )?;
    Ok(target(&c[5])?)
}
fn final_arc_drop(
    scan: &ReferenceScan<'_, '_>,
    cfg: usize,
    actual_wrapper_drop: usize,
) -> Result<usize, String> {
    let mut found = Vec::new();
    for at in functions_with(scan, &[0x48, 0x8b, 0x11, 0x4c, 0x8b, 0x41, 0x08]) {
        let Ok(c) = body(scan, at) else { continue };
        if full(
            &c,
            &[
                "push rbp",
                "sub rsp,40h",
                "lea rbp,[rsp+40h]",
                "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
                "mov rdx,[rcx]",
                "mov r8,[rcx+8]",
                "add rcx,10h",
                "mov [rbp-20h],rdx",
                "mov [rbp-18h],r8",
                "mov [rbp-10h],rcx",
                "mov rax,[r8]",
                "test rax,rax",
                "@je",
                "mov rcx,[r8+10h]",
                "dec rcx",
                "and rcx,0FFFFFFFFFFFFFFF0h",
                "add rcx,rdx",
                "add rcx,10h",
                "@cfg",
                "nop",
                "lea rcx,[rbp-20h]",
                "@call",
                "nop",
                "add rsp,40h",
                "pop rbp",
                "ret",
            ],
            "native dynamic final strong drop",
        )
        .is_err()
        {
            continue;
        }
        need(
            target(&c[12])? == c[20].addr,
            "null payload drop skips only payload",
        )?;
        if target(&c[18])? != cfg {
            continue;
        }
        let Ok(weak) = leaf(
            scan,
            target(&c[21])?,
            &[
                "mov rax,rcx",
                "mov rcx,[rcx]",
                "cmp rcx,0FFFFFFFFFFFFFFFFh",
                "@je",
                "lock dec qword ptr [rcx+8]",
                "@jne",
                "mov rax,[rax+8]",
                "mov r8,[rax+10h]",
                "cmp r8,9",
                "mov edx,8",
                "cmovae rdx,r8",
                "mov rax,[rax+8]",
                "add rax,rdx",
                "add rax,0Fh",
                "mov r8,rdx",
                "neg r8",
                "and r8,rax",
                "@jmp",
                "ret",
            ],
            "native final weak derives Arc header allocation layout",
        ) else {
            continue;
        };
        need(
            target(&weak[3])? == weak[18].addr && target(&weak[5])? == weak[18].addr,
            "native weak none/nonlast leaves header",
        )?;
        let free = layout_free(scan, target(&weak[17])?)?;
        let wrappers = callers(scan, at)
            .into_iter()
            .filter_map(|(owner, _)| {
                let c = body(scan, owner).ok()?;
                full(
                    &c,
                    &[
                        "push rbp",
                        "sub rsp,40h",
                        "lea rbp,[rsp+40h]",
                        "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
                        "mov rax,rcx",
                        "mov rcx,[rcx]",
                        "add rax,8",
                        "mov [rbp-18h],rcx",
                        "mov [rbp-10h],rax",
                        "mov rax,[rcx+20h]",
                        "test rax,rax",
                        "@je",
                        "lock dec qword ptr [rax]",
                        "@jne",
                        "add rcx,20h",
                        "@call",
                        "nop",
                        "lea rcx,[rbp-18h]",
                        "@call",
                        "nop",
                        "add rsp,40h",
                        "pop rbp",
                        "ret",
                    ],
                    "wrapper owns transport pair at20",
                )
                .ok()?;
                (target(&c[15]).ok() == Some(at)
                    && target(&c[11]).ok() == Some(c[17].addr)
                    && target(&c[13]).ok() == Some(c[17].addr))
                .then_some(owner)
            })
            .collect::<Vec<_>>();
        if wrappers == [actual_wrapper_drop] {
            found.push(free);
        }
    }
    one(
        found,
        "one native stored transport pair and final Arc release",
    )
}

// ---------------------------------------------------------------------------------------------
// Phoenix 2.0.101989. Every shape below is exact for that image; nothing falls back to the
// older proofs above or to fixed addresses.
//
// The live ClientOptions transport is no longer an inner async/blocking factory: the options
// constructor boxes the selected inner factory (and a shared name Arc) into a wrapper factory.
// The Client dispatch calls the wrapper's explicit method, which moves the owned E0 options into
// the selected inner factory table's explicit slot and wraps the returned pair. Replacing the
// two inner explicit slots therefore covers the wrapper route and every direct one.
// ---------------------------------------------------------------------------------------------

struct Natives101989 {
    hook: usize,
    allocator: usize,
    oom: usize,
}

/// Reauthenticate the 2.0.101989 absence evidence against this same image, then derive the
/// explicit-options contract. Any mismatch is an error; this profile has no "not needed" result.
pub fn locate_101989(
    scan: &ReferenceScan<'_, '_>,
    absence: &SentryAbsence,
) -> Result<Prepared, String> {
    need(
        scan.pointer_width == 8
            && absence.profile == FactoryProfile::Phoenix101989
            && privacy_sentry_locators::locate_scanned(scan)? == *absence,
        "same-image authenticated 101989 Sentry evidence",
    )?;
    let mut factories = Vec::new();
    let mut natives = Vec::new();
    for (index, found) in absence.factories.iter().enumerate() {
        let code = body(scan, found.function)?;
        let n = seq(
            &code,
            &[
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
            ],
            "101989 native no-op (size,align) allocation and header",
        )?;
        let o = seq(
            &code,
            &["mov ecx,8", "mov edx,10h", "@call", "ud2"],
            "101989 native no-op (align,size) allocation failure",
        )?;
        need(
            code[n].addr == found.absent_entry
                && target(&code[n + 5])? == code[o].addr
                && target(&code[n + 9])? == found.noop_table,
            "exact native absent allocation edges",
        )?;
        let table = factory_table_101989(scan, found, index)?;
        factories.push(Factory {
            factory_table: table,
            method_slot: table + 0x18,
            expected_method: found.real_constructor,
            allocator: target(&code[n + 3])?,
            noop_table: found.noop_table,
        });
        natives.push((target(&code[n])?, target(&code[n + 3])?, target(&code[o + 2])?));
    }
    let factories: [Factory; 2] = factories
        .try_into()
        .map_err(|_| "explicit Sentry: factory count")?;
    need(
        factories[0].factory_table != factories[1].factory_table && natives[0] == natives[1],
        "distinct factory owners share one native allocation hook, allocator and OOM",
    )?;
    let (hook, allocator, oom) = natives[0];
    // The allocation hook preceding every native allocation is a lone return; the explicit
    // replacement may therefore omit it without changing native behavior.
    need(
        scan.is_code(hook) && scan.read(hook, 1) == Some(&[0xc3][..]),
        "native allocation hook is a lone return",
    )?;
    validate_oom(scan, oom)?;
    let natives = Natives101989 {
        hook,
        allocator,
        oom,
    };
    let (wrapper, released_by_options) = options_owner_101989(scan, &factories, &natives)?;
    let route = factory_wrapper_101989(scan, wrapper, absence, &natives)?;
    let (cfg, copy) = dispatch_101989(scan, &natives)?;
    need(
        route.cfg == cfg && route.copy == copy,
        "wrapper forwards through the same CFG dispatch and native move",
    )?;
    let native_deallocate =
        transport_release_101989(scan, &route, released_by_options, cfg, copy)?;
    let (options_drop, string, weak_free) = options_drop_101989(scan, &factories)?;
    need(
        weak_free == native_deallocate,
        "options weak-client deallocator matches transport release",
    )?;
    let allocator_arena = allocator_101989(scan, allocator, native_deallocate)?;
    string_drop_101989(scan, string, hook, native_deallocate)?;
    Ok(Prepared {
        factories,
        options_drop,
        options_bytes: 0xe0,
        native_deallocate,
        allocator_arena,
        allocator_abi: AllocatorAbi::SizeAlignNullable { oom },
    })
}

fn factory_table_101989(
    scan: &ReferenceScan<'_, '_>,
    found: &privacy_sentry_locators::Factory,
    index: usize,
) -> Result<usize, String> {
    one(
        scan.find_bytes(&found.function.to_le_bytes())
            .into_iter()
            .filter_map(|slot| {
                let table = slot.checked_sub(0x20)?;
                (readonly(scan, table, 0x28)
                    && scan.read_usize(table + 0x18) == Some(found.real_constructor)
                    && scan.read_usize(table + 8) == Some(if index == 0 { 0 } else { 0x28 })
                    && scan.read_usize(table + 0x10) == Some(if index == 0 { 1 } else { 8 })
                    && (scan.read_usize(table) == Some(0)
                        || scan.read_usize(table).is_some_and(|f| scan.is_code(f))))
                .then_some(table)
            })
            .collect(),
        "one source-owned explicit/default factory table",
    )
}

/// The only references to both inner tables select them in one ClientOptions constructor,
/// whose shared continuation boxes the pair into the wrapper Arc stored at options +1D8/+1E0.
/// Returns the wrapper factory table and the dynamic Arc release used for the replaced value.
fn options_owner_101989(
    scan: &ReferenceScan<'_, '_>,
    factories: &[Factory; 2],
    natives: &Natives101989,
) -> Result<(usize, usize), String> {
    let mut owners = Vec::new();
    for f in factories {
        let refs = scan.code_refs(f.factory_table..f.factory_table + 1);
        need(
            refs.len() == 1
                && shape(&refs[0].line, "@lea-rcx")
                && refs[0].line.target == Some(f.factory_table),
            "one inner factory-table selection",
        )?;
        owners.push(refs[0].function);
    }
    need(
        owners[0] == owners[1],
        "both inner factories belong to one ClientOptions constructor",
    )?;
    let owner = body(scan, owners[0])?;
    let select = |table| {
        one(
            owner
                .iter()
                .enumerate()
                .filter_map(|(i, l)| (shape(l, "@lea-rcx") && l.target == Some(table)).then_some(i))
                .collect(),
            "one selected inner factory table",
        )
    };
    let a = select(factories[0].factory_table)?;
    let b = select(factories[1].factory_table)?;
    let join = seq(
        &owner,
        &[
            "mov [rbp+1C8h],rax",
            "mov [rbp+1D0h],rcx",
            "mov rcx,[r14+8]",
            "mov rdx,[r14+10h]",
            "mov r8,r15",
            "mov r9,r12",
            "@call",
            "nop",
            "movups xmm0,[rbp+1C8h]",
            "mov ecx,1",
            "mov [rbp+1C8h],rcx",
            "mov [rbp+1D0h],rcx",
            "movups [rbp+1D8h],xmm0",
            "mov [rbp+1E8h],rax",
            "@call",
            "mov ecx,28h",
            "mov edx,8",
            "@call",
            "test rax,rax",
            "@je",
            "mov rcx,[rbp+1E8h]",
            "mov [rax+20h],rcx",
            "movups xmm0,[rbp+1C8h]",
            "movups xmm1,[rbp+1D8h]",
            "movups [rax+10h],xmm1",
            "mov [rbp+678h],rax",
            "movups [rax],xmm0",
            "mov rax,[rbp+5F8h]",
            "test rax,rax",
            "@je",
            "lock dec qword ptr [rax]",
            "@jne",
            "lea rcx,[rbp+5F8h]",
            "@call",
            "nop",
            "lea rdx,[rbp+420h]",
            "mov rax,[rbp+678h]",
            "mov [rdx+1D8h],rax",
            "@lea-rax",
            "mov [rdx+1E0h],rax",
        ],
        "selected inner factory and its Arc move into the wrapper stored in ClientOptions",
    )?;
    need(
        a + 1 == join
            && owner
                .get(b + 1)
                .is_some_and(|l| shape(l, "@jmp") && l.target == Some(owner[join].addr))
            && target(&owner[join + 14])? == natives.hook
            && target(&owner[join + 17])? == natives.allocator
            && target(&owner[join + 29])? == owner[join + 35].addr
            && target(&owner[join + 31])? == owner[join + 35].addr,
        "both selections reach the one wrapper continuation",
    )?;
    need(
        a >= 9
            && full(
                &owner[a - 9..a],
                &[
                    "@call",
                    "mov ecx,10h",
                    "mov edx,8",
                    "@call",
                    "test rax,rax",
                    "@je",
                    "mov ecx,1",
                    "mov [rax],rcx",
                    "mov [rax+8],rcx",
                ],
                "async selection owns its native Arc",
            )
            .is_ok()
            && target(&owner[a - 9])? == natives.hook
            && target(&owner[a - 6])? == natives.allocator
            && b >= 1
            && owner[b - 1].text == "movups [rax],xmm0",
        "each selected inner table pairs with its own native Arc",
    )?;
    Ok((target(&owner[join + 38])?, target(&owner[join + 33])?))
}

struct Route101989 {
    explicit: usize,
    transport: usize,
    wrapper_drop: usize,
    cfg: usize,
    copy: usize,
}

/// Wrapper factory: its explicit method moves the owned E0 options to the inner table's
/// explicit slot and wraps the returned pair; its default method is the getter's third caller
/// and forwards Some(options) to that same explicit method (else a native no-op).
fn factory_wrapper_101989(
    scan: &ReferenceScan<'_, '_>,
    wrapper: usize,
    absence: &SentryAbsence,
    natives: &Natives101989,
) -> Result<Route101989, String> {
    let words = (0..5)
        .map(|i| scan.read_usize(wrapper + i * 8))
        .collect::<Option<Vec<_>>>()
        .ok_or("explicit Sentry: wrapper factory table")?;
    need(
        readonly(scan, wrapper, 0x28)
            && words[1] == 0x18
            && words[2] == 8
            && [words[0], words[3], words[4]]
                .into_iter()
                .all(|at| scan.is_code(at)),
        "wrapper factory table layout",
    )?;
    let explicit = body(scan, words[3])?;
    full(
        &explicit,
        &[
            "push rbp",
            "push r14",
            "push rsi",
            "push rdi",
            "push rbx",
            "sub rsp,110h",
            "lea rbp,[rsp+80h]",
            "mov qword ptr [rbp+88h],0FFFFFFFFFFFFFFFEh",
            "mov rsi,rcx",
            "mov rax,[rcx]",
            "mov r14,[rcx+8]",
            "mov rcx,[r14+10h]",
            "dec rcx",
            "and rcx,0FFFFFFFFFFFFFFF0h",
            "lea rdi,[rax+rcx]",
            "add rdi,10h",
            "lea rbx,[rbp-58h]",
            "mov r8d,0E0h",
            "mov rcx,rbx",
            "@call",
            "mov rax,[r14+18h]",
            "mov rcx,rdi",
            "mov rdx,rbx",
            "@cfg",
            "mov rcx,[rsi+10h]",
            "lock inc qword ptr [rcx]",
            "@jle",
            "mov r8d,1",
            "mov [rbp-58h],r8",
            "mov [rbp-50h],r8",
            "mov [rbp-48h],rax",
            "mov [rbp-40h],rdx",
            "mov [rbp-38h],rcx",
            "@call",
            "mov ecx,28h",
            "mov edx,8",
            "@call",
            "test rax,rax",
            "@je",
            "mov rcx,[rbp-38h]",
            "mov [rax+20h],rcx",
            "movups xmm0,[rbp-58h]",
            "movups xmm1,[rbp-48h]",
            "movups [rax+10h],xmm1",
            "movups [rax],xmm0",
            "@lea-rdx",
            "add rsp,110h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop rbp",
            "ret",
            "mov ecx,8",
            "mov edx,28h",
            "@call",
            "nop",
            "ud2",
        ],
        "wrapper explicit moves owned E0 options into the inner explicit slot",
    )?;
    let transport = target(&explicit[45])?;
    need(
        target(&explicit[26])? == explicit[57].addr
            && target(&explicit[38])? == explicit[53].addr
            && target(&explicit[33])? == natives.hook
            && target(&explicit[36])? == natives.allocator
            && target(&explicit[55])? == natives.oom
            && scan.is_code(target(&explicit[19])?),
        "wrapper explicit native edges",
    )?;
    let default = body(scan, words[4])?;
    full(
        &default,
        &[
            "push rsi",
            "push rdi",
            "sub rsp,108h",
            "mov rsi,rcx",
            "lea rdi,[rsp+28h]",
            "mov rcx,rdi",
            "@call",
            "cmp qword ptr [rdi],0FFFFFFFFFFFFFFFFh",
            "@je",
            "lea rdx,[rsp+28h]",
            "mov rcx,rsi",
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
            "add rsp,108h",
            "pop rdi",
            "pop rsi",
            "ret",
            "mov ecx,8",
            "mov edx,10h",
            "@call",
            "ud2",
        ],
        "wrapper default forwards Some(options) to its explicit method",
    )?;
    let noop = target(&default[23])?;
    need(
        target(&default[6])? == absence.getter
            && target(&default[8])? == default[14].addr
            && target(&default[11])? == words[3]
            && target(&default[12])? == transport
            && target(&default[13])? == default[24].addr
            && target(&default[14])? == natives.hook
            && target(&default[17])? == natives.allocator
            && target(&default[19])? == default[28].addr
            && target(&default[30])? == natives.oom
            && readonly(scan, noop, 48)
            && [
                0,
                0,
                1,
                absence.noop_send,
                absence.noop_complete,
                absence.noop_complete,
            ]
            .into_iter()
            .enumerate()
            .all(|(i, word)| scan.read_usize(noop + i * 8) == Some(word)),
        "wrapper default native edges and no-op",
    )?;
    Ok(Route101989 {
        explicit: words[3],
        transport,
        wrapper_drop: words[0],
        cfg: target(&explicit[23])?,
        copy: target(&explicit[19])?,
    })
}

/// The Client constructor's only explicit dispatch reads the factory pair at options +1D8 and
/// calls its +18 slot with the moved E0 options, then keeps the returned pair.
fn dispatch_101989(
    scan: &ReferenceScan<'_, '_>,
    natives: &Natives101989,
) -> Result<(usize, usize), String> {
    let mut found = Vec::new();
    for at in functions_with(scan, &[0x49, 0x8b, 0x46, 0x18]) {
        let Ok(code) = body(scan, at) else { continue };
        let Ok(n) = seq(
            &code,
            &[
                "mov rax,[r14+30h]",
                "mov rcx,[rax]",
                "mov r14,[rax+8]",
                "mov rax,[r14+10h]",
                "dec rax",
                "and rax,0FFFFFFFFFFFFFFF0h",
                "lea rsi,[rcx+rax]",
                "add rsi,10h",
                "lea rdi,[rbp+70h]",
                "mov r8d,0C8h",
                "mov rcx,rdi",
                "@call",
                "mov rax,[rbp+1C8h]",
                "mov [rdi+0C8h],rax",
                "mov [rdi+0D0h],r12",
                "mov [rdi+0D8h],r15b",
                "mov rax,[r14+18h]",
                "mov byte ptr [rbp+1D7h],1",
                "mov rcx,rsi",
                "mov rdx,rdi",
                "@cfg",
                "nop",
                "mov [rbp+1C0h],rbx",
                "mov rcx,rax",
                "@call",
            ],
            "owned E0 explicit dispatch",
        ) else {
            continue;
        };
        found.push((at, target(&code[n + 20])?, target(&code[n + 11])?, target(&code[n + 24])?));
    }
    let (dispatch, cfg, copy, pair) = one(found, "one 101989 explicit-options dispatch")?;
    let caller = one(callers(scan, dispatch), "one owning Client constructor dispatch")?.0;
    let c = body(scan, caller)?;
    let n = seq(
        &c,
        &[
            "mov rcx,[rbp+98h]",
            "cmp qword ptr [rcx+68h],0FFFFFFFFFFFFFFFFh",
            "@je",
            "cmp qword ptr [rcx+1D8h],0",
            "@je",
            "lea rax,[rcx+68h]",
            "lea rdx,[rcx+1D8h]",
            "lea r8,[rcx+1E8h]",
            "lea r9,[rcx+20Bh]",
            "lea r10,[rcx+160h]",
            "lea r11,[rcx+148h]",
            "lea rsi,[rcx+0E8h]",
            "lea rcx,[rbp-10h]",
            "mov [rcx],rax",
            "mov [rcx+8],rsi",
            "mov [rcx+10h],r11",
            "mov [rcx+18h],r10",
            "mov [rcx+20h],r9",
            "mov [rcx+28h],r8",
            "mov [rcx+30h],rdx",
            "@call",
            "nop",
            "mov rsi,rax",
            "mov rbx,rdx",
        ],
        "present DSN and ClientOptions factory pair supply the explicit dispatch",
    )?;
    need(
        target(&c[n + 20])? == dispatch && target(&c[n + 2])? == target(&c[n + 4])?,
        "exact owning factory dispatch target",
    )?;
    let p = body(scan, pair)?;
    full(
        &p,
        &[
            "push rbp",
            "push rsi",
            "sub rsp,68h",
            "lea rbp,[rsp+60h]",
            "mov qword ptr [rbp],0FFFFFFFFFFFFFFFEh",
            "mov rsi,rcx",
            "mov eax,1",
            "mov [rbp-38h],rax",
            "mov [rbp-30h],rax",
            "mov qword ptr [rbp-28h],0",
            "mov byte ptr [rbp-20h],0",
            "mov [rbp-18h],rcx",
            "mov [rbp-10h],rdx",
            "@call",
            "mov ecx,30h",
            "mov edx,8",
            "@call",
            "test rax,rax",
            "@je",
            "movups xmm0,[rbp-38h]",
            "movups xmm1,[rbp-28h]",
            "movups xmm2,[rbp-18h]",
            "movups [rax+20h],xmm2",
            "movups [rax+10h],xmm1",
            "movups [rax],xmm0",
            "add rsp,68h",
            "pop rsi",
            "pop rbp",
            "ret",
            "mov [rbp-8],rsi",
            "mov ecx,8",
            "mov edx,30h",
            "@call",
            "nop",
            "ud2",
        ],
        "native pair wrapper retains returned RAX/RDX exactly once",
    )?;
    need(
        target(&p[13])? == natives.hook
            && target(&p[16])? == natives.allocator
            && target(&p[18])? == p[29].addr
            && target(&p[32])? == natives.oom,
        "pair wrapper native allocation edges",
    )?;
    Ok((cfg, copy))
}

/// The returned transport wrapper only forwards to, or releases, the inner pair; its release
/// and the replaced options value both reach the dynamic final Arc drop and its deallocator.
fn transport_release_101989(
    scan: &ReferenceScan<'_, '_>,
    route: &Route101989,
    released_by_options: usize,
    cfg: usize,
    copy: usize,
) -> Result<usize, String> {
    let t = route.transport;
    let words = (0..6)
        .map(|i| scan.read_usize(t + i * 8))
        .collect::<Option<Vec<_>>>()
        .ok_or("explicit Sentry: transport wrapper table")?;
    need(
        readonly(scan, t, 48)
            && words[0] == route.wrapper_drop
            && words[1] == 0x18
            && words[2] == 8
            && words[3..].iter().all(|&at| scan.is_code(at))
            && route.explicit != words[3],
        "transport wrapper table layout",
    )?;
    let send = body(scan, words[3])?;
    full(
        &send,
        &[
            "push rbp",
            "push rsi",
            "push rdi",
            "push rbx",
            "sub rsp,1F8h",
            "lea rbp,[rsp+80h]",
            "mov qword ptr [rbp+170h],0FFFFFFFFFFFFFFFEh",
            "mov rsi,rcx",
            "mov byte ptr [rbp+16Fh],1",
            "mov [rbp+160h],rdx",
            "mov rcx,rdx",
            "@call",
            "nop",
            "test rax,rax",
            "@je",
            "mov rcx,[rsi+10h]",
            "add rcx,10h",
            "mov byte ptr [rbp+16Fh],1",
            "mov rdx,rax",
            "@call",
            "nop",
            "test al,al",
            "@je",
            "mov rax,[rsi]",
            "mov rbx,[rsi+8]",
            "mov rcx,[rbx+10h]",
            "dec rcx",
            "and rcx,0FFFFFFFFFFFFFFF0h",
            "lea rsi,[rax+rcx]",
            "add rsi,10h",
            "lea rdi,[rbp-60h]",
            "mov r8d,1C0h",
            "mov rcx,rdi",
            "mov rdx,[rbp+160h]",
            "@call",
            "mov rax,[rbx+18h]",
            "mov byte ptr [rbp+16Fh],0",
            "mov rcx,rsi",
            "mov rdx,rdi",
            "@cfg",
            "nop",
            "add rsp,1F8h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop rbp",
            "ret",
            "mov rcx,[rbp+160h]",
            "add rsp,1F8h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop rbp",
            "@jmp",
        ],
        "transport wrapper send forwards the envelope to the inner send or drops it",
    )?;
    need(
        target(&send[14])? == send[23].addr
            && target(&send[22])? == send[47].addr
            && target(&send[34])? == copy
            && target(&send[39])? == cfg
            && scan.is_code(target(&send[53])?),
        "transport wrapper send edges",
    )?;
    for (slot, offset) in [(4, "mov rax,[rax+20h]"), (5, "mov rax,[rax+28h]")] {
        let forward = leaf(
            scan,
            words[slot],
            &[
                "mov r9,[rcx]",
                "mov rax,[rcx+8]",
                "mov rcx,[rax+10h]",
                offset,
                "dec rcx",
                "and rcx,0FFFFFFFFFFFFFFF0h",
                "add rcx,r9",
                "add rcx,10h",
                "@jmp-mem",
            ],
            "transport wrapper completion forwards to the inner pair",
        )?;
        need(target(&forward[8])? == cfg, "inner completion CFG dispatch")?;
    }
    let drop = body(scan, route.wrapper_drop)?;
    full(
        &drop,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "mov rax,[rcx]",
            "lock dec qword ptr [rax]",
            "@jne",
            "mov rcx,[rbp-10h]",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "mov rax,[rax+10h]",
            "lock dec qword ptr [rax]",
            "@jne",
            "mov rcx,[rbp-10h]",
            "add rcx,10h",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
            "add rsp,30h",
            "pop rbp",
            "ret",
        ],
        "wrapper releases its inner pair and shared name",
    )?;
    let release = target(&drop[9])?;
    need(
        target(&drop[7])? == drop[11].addr
            && target(&drop[14])? == drop[20].addr
            && release == released_by_options,
        "wrapper and replaced options value share the dynamic Arc release",
    )?;
    let c = body(scan, release)?;
    full(
        &c,
        &[
            "push rbp",
            "sub rsp,40h",
            "lea rbp,[rsp+40h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov rdx,[rcx]",
            "mov r8,[rcx+8]",
            "add rcx,10h",
            "mov [rbp-20h],rdx",
            "mov [rbp-18h],r8",
            "mov [rbp-10h],rcx",
            "mov rax,[r8]",
            "test rax,rax",
            "@je",
            "mov rcx,[r8+10h]",
            "dec rcx",
            "and rcx,0FFFFFFFFFFFFFFF0h",
            "add rcx,rdx",
            "add rcx,10h",
            "@cfg",
            "nop",
            "lea rcx,[rbp-20h]",
            "@call",
            "nop",
            "add rsp,40h",
            "pop rbp",
            "ret",
        ],
        "native dynamic final strong drop",
    )?;
    need(
        target(&c[12])? == c[20].addr && target(&c[18])? == cfg,
        "null payload drop skips only payload",
    )?;
    let weak = leaf(
        scan,
        target(&c[21])?,
        &[
            "mov rax,rcx",
            "mov rcx,[rcx]",
            "cmp rcx,0FFFFFFFFFFFFFFFFh",
            "@je",
            "lock dec qword ptr [rcx+8]",
            "@jne",
            "mov rax,[rax+8]",
            "mov rdx,[rax+8]",
            "mov rax,[rax+10h]",
            "cmp rax,9",
            "mov r8d,8",
            "cmovae r8,rax",
            "lea rax,[rdx+r8]",
            "add rax,0Fh",
            "mov rdx,r8",
            "neg rdx",
            "and rdx,rax",
            "@jne",
            "ret",
        ],
        "native final weak derives Arc header (ptr,size,align) layout",
    )?;
    need(
        target(&weak[3])? == weak[18].addr && target(&weak[5])? == weak[18].addr,
        "native weak none/nonlast leaves header",
    )?;
    target(&weak[17])
}

/// Returns (complete E0 options destructor, owned string destructor, weak-client deallocator).
fn options_drop_101989(
    scan: &ReferenceScan<'_, '_>,
    f: &[Factory; 2],
) -> Result<(usize, usize, usize), String> {
    let block = body(scan, f[1].expected_method)?;
    seq(
        &block,
        &[
            "mov rsi,rcx",
            "lea rcx,[rbp-48h]",
            "mov [rbp+1A8h],rdx",
            "@call",
        ],
        "blocking borrows self and retains original owned-options pointer",
    )?;
    let n = seq(
        &block,
        &[
            "mov rcx,[rbp+1A8h]",
            "@call",
            "@lea-rdx",
            "mov rax,rsi",
            "add rsp,248h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop rbp",
            "ret",
        ],
        "blocking normal owned-options drop",
    )?;
    let drop = target(&block[n + 1])?;
    let unwind = one(
        callers(scan, drop)
            .into_iter()
            .filter_map(|(at, _)| {
                let code = body(scan, at).ok()?;
                full(
                    &code,
                    &[
                        "mov [rsp+10h],rdx",
                        "push rbp",
                        "push rsi",
                        "push rdi",
                        "push rbx",
                        "sub rsp,28h",
                        "lea rbp,[rdx+80h]",
                        "mov rcx,[rbp+1A8h]",
                        "@call",
                        "nop",
                        "add rsp,28h",
                        "pop rbx",
                        "pop rdi",
                        "pop rsi",
                        "pop rbp",
                        "ret",
                    ],
                    "blocking native unwind cleanup",
                )
                .ok()?;
                (target(&code[8]).ok() == Some(drop)).then_some(at)
            })
            .collect(),
        "one native unwind drops the same transferred options",
    )?;
    need(
        unwind != f[1].expected_method,
        "distinct native unwind funclet",
    )?;
    let code = body(scan, drop)?;
    full(
        &code,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "cmp qword ptr [rax+80h],0FFFFFFFFFFFFFFFFh",
            "@je",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+80h]",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "cmp qword ptr [rax+98h],0FFFFFFFFFFFFFFFDh",
            "@ja",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+98h]",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "cmp qword ptr [rax+0B0h],0FFFFFFFFFFFFFFFDh",
            "@ja",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+0B0h]",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rcx,0C8h",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "complete owned E0 field destruction",
    )?;
    need(
        target(&code[9])? == code[14].addr
            && target(&code[16])? == code[21].addr
            && target(&code[23])? == code[28].addr,
        "inactive optional fields skip only their payload",
    )?;
    let prefix = body(scan, target(&code[5])?)?;
    full(
        &prefix,
        &[
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
            "@call",
            "nop",
            "mov rax,[rbp-10h]",
            "cmp qword ptr [rax+60h],0FFFFFFFFFFFFFFFFh",
            "@je",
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
        ],
        "owned 80-byte prefix",
    )?;
    let string = target(&prefix[5])?;
    need(
        target(&prefix[9])? == prefix[14].addr
            && [12, 16, 20, 26]
                .into_iter()
                .all(|i| target(&prefix[i]).ok() == Some(string))
            && [12, 19, 26]
                .into_iter()
                .all(|i| target(&code[i]).ok() == Some(string)),
        "same native string drops",
    )?;
    let weak = leaf(
        scan,
        target(&code[32])?,
        &[
            "mov rcx,[rcx]",
            "cmp rcx,0FFFFFFFFFFFFFFFFh",
            "@je",
            "lock dec qword ptr [rcx+8]",
            "@jne",
            "mov edx,2E8h",
            "mov r8d,8",
            "@jmp",
            "ret",
        ],
        "native weak client ownership",
    )?;
    need(
        target(&weak[2])? == weak[8].addr && target(&weak[4])? == weak[8].addr,
        "weak inactive/nonlast branches",
    )?;
    let asynchronous = body(scan, f[0].expected_method)?;
    seq(
        &asynchronous,
        &[
            "mov rax,[rdx+0C8h]",
            "mov rbx,[rdx+0D0h]",
            "mov r14b,[rdx+0D8h]",
            "lea rdi,[rbp+0B70h]",
            "mov ecx,10h",
            "mov rsi,rdx",
            "rep movsq [rdi],[rsi]",
        ],
        "async owned E0 input",
    )?;
    let a = seq(
        &asynchronous,
        &[
            "cmp qword ptr [rbp+0D50h],0FFFFFFFFFFFFFFFDh",
            "@ja",
            "lea rcx,[rbp+0D50h]",
            "@call",
            "nop",
            "cmp qword ptr [rbp+0D70h],0FFFFFFFFFFFFFFFDh",
            "@ja",
            "lea rcx,[rbp+0D70h]",
            "@call",
            "nop",
            "cmp qword ptr [rbp+0D30h],0FFFFFFFFFFFFFFFFh",
            "@je",
            "lea rcx,[rbp+0D30h]",
            "@call",
            "nop",
            "lea rcx,[rbp+0B70h]",
            "@call",
        ],
        "async equivalent owned field cleanup",
    )?;
    need(
        target(&asynchronous[a + 1])? == asynchronous[a + 5].addr
            && target(&asynchronous[a + 6])? == asynchronous[a + 10].addr
            && target(&asynchronous[a + 11])? == asynchronous[a + 15].addr
            && [3, 8, 13]
                .into_iter()
                .all(|i| target(&asynchronous[a + i]).ok() == Some(string))
            && target(&asynchronous[a + 16])? == target(&code[5])?,
        "async and complete native destructor agree",
    )?;
    Ok((drop, string, target(&weak[7])?))
}

/// The (size,align) allocator and (ptr,size,align) deallocator share one arena and one
/// accounting state; the allocator returns null after an accounting or arena refusal.
fn allocator_101989(
    scan: &ReferenceScan<'_, '_>,
    allocator: usize,
    free: usize,
) -> Result<usize, String> {
    let a = body(scan, allocator)?;
    full(
        &a,
        &[
            "push rsi",
            "push rdi",
            "sub rsp,28h",
            "mov rdi,rdx",
            "mov rsi,rcx",
            "@mov-global-rdx",
            "test rdx,rdx",
            "@je",
            "@lea-rcx",
            "mov r8,rsi",
            "@call",
            "test al,al",
            "@je",
            "@lea-rcx",
            "mov rdx,rdi",
            "mov r8,rsi",
            "@call",
            "test rax,rax",
            "@jne",
            "@lea-rcx",
            "mov rdx,rsi",
            "mov r8,rsi",
            "@call",
            "xor eax,eax",
            "add rsp,28h",
            "pop rdi",
            "pop rsi",
            "ret",
        ],
        "native nullable (size,align) allocator",
    )?;
    let accounting = target(&a[5])?;
    need(
        target(&a[7])? == a[13].addr
            && target(&a[12])? == a[23].addr
            && target(&a[18])? == a[24].addr
            && target(&a[8])? == accounting
            && target(&a[19])? == accounting
            && [10, 16, 22]
                .into_iter()
                .all(|i| a[i].target.is_some_and(|t| scan.is_code(t))),
        "native allocation refusal returns null",
    )?;
    let arena = target(&a[13])?;
    let d = body(scan, free)?;
    full(
        &d,
        &[
            "push rsi",
            "sub rsp,20h",
            "mov rsi,rdx",
            "mov rdx,rcx",
            "@lea-rcx",
            "mov r9,rsi",
            "@call",
            "@mov-global-rax",
            "test rax,rax",
            "@je",
            "@lock-sub-global",
            "add rsp,20h",
            "pop rsi",
            "ret",
        ],
        "native arena deallocator",
    )?;
    need(
        target(&d[4])? == arena
            && target(&d[9])? == d[11].addr
            && target(&d[7])? == accounting
            && target(&d[10])? == accounting + 8
            && arena != accounting,
        "allocation and deallocation use one native arena and accounting state",
    )?;
    Ok(arena)
}

fn string_drop_101989(
    scan: &ReferenceScan<'_, '_>,
    string: usize,
    hook: usize,
    free: usize,
) -> Result<(), String> {
    let c = body(scan, string)?;
    full(
        &c,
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
        "native string destructor",
    )?;
    need(target(&c[5])? == hook, "string destructor hook is the lone return")?;
    let c = leaf(
        scan,
        target(&c[10])?,
        &["mov edx,1", "mov r8d,1", "@jmp"],
        "owned byte-string layout",
    )?;
    let c = body(scan, target(&c[2])?)?;
    full(
        &c,
        &[
            "sub rsp,10h",
            "mov rax,rsp",
            "test r8,r8",
            "@je",
            "mov r9,[rcx]",
            "test r9,r9",
            "@je",
            "imul r9,r8",
            "mov rcx,[rcx+8]",
            "mov [rsp],rdx",
            "lea rax,[rsp+8]",
            "@jmp",
            "xor r9d,r9d",
            "mov [rax],r9",
            "mov r8,[rsp]",
            "test r8,r8",
            "@je",
            "mov rdx,[rsp+8]",
            "test rdx,rdx",
            "@je",
            "add rsp,10h",
            "@jmp",
            "add rsp,10h",
            "ret",
        ],
        "native owned string allocation cleanup",
    )?;
    need(
        target(&c[3])? == c[12].addr
            && target(&c[6])? == c[12].addr
            && target(&c[11])? == c[13].addr
            && target(&c[16])? == c[22].addr
            && target(&c[19])? == c[22].addr
            && target(&c[21])? == free,
        "owned strings use the native matching deallocator",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the official 2.0.101989 file"]
    fn offline_101989_explicit_route_is_proved_and_fails_closed() {
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let absence = privacy_sentry_locators::locate_scanned(&scan).unwrap();
        assert_eq!(absence.profile, FactoryProfile::Phoenix101989);
        let prepared = locate_101989(&scan, &absence).unwrap();
        eprintln!("{prepared:#x?}");
        let AllocatorAbi::SizeAlignNullable { oom } = prepared.allocator_abi else {
            panic!("101989 must prove the nullable (size,align) allocator");
        };
        assert!(scan.is_code(oom));
        for (factory, found) in prepared.factories.iter().zip(&absence.factories) {
            assert_eq!(factory.method_slot, factory.factory_table + 0x18);
            assert_eq!(scan.read_usize(factory.method_slot), Some(found.real_constructor));
            assert_eq!(factory.expected_method, found.real_constructor);
            assert_eq!(factory.noop_table, found.noop_table);
        }
        assert_eq!(prepared.factories[0].allocator, prepared.factories[1].allocator);
        // The older explicit proof does not accept this image, and the 101989 proof refuses
        // evidence that is not the authenticated 101989 profile.
        assert!(locate_scanned(&scan, &absence).is_err());
        let mut other = absence;
        other.profile = FactoryProfile::Current;
        assert!(locate_101989(&scan, &other).is_err());
        let mut other = absence;
        other.factories[0].absent_entry += 5;
        assert!(locate_101989(&scan, &other).is_err());
    }
}
