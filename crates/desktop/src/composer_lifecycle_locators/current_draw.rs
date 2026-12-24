//! Window draw and root tree ownership in official Phoenix 2.0.101989.
use super::{DrawFrame, ReferenceScan, number, x86};
use super::current::{Build, Digest};

const EXIT: &[u8] = b"ElementArenaScope::exit called with a different arena than was entered";
const PREFIX: &[u8] = &[
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53, 0x48, 0x81, 0xec, 0x48,
    0x05, 0x00, 0x00,
];

// The compact draw and tree have multiple control-flow joins. Pin the complete native bodies
// after following the diagnostic, direct calls, and unwind ranges to their actual entries.
// Offsets below refer to instructions within those bodies and are never image addresses.
fn pinned(
    scan: &ReferenceScan<'_, '_>,
    build: Build,
    entry: usize,
    size: usize,
    digest: Digest,
) -> Option<Vec<x86::Line>> {
    if scan.function_bounds(entry)? != (entry, entry.checked_add(size)?) {
        return None;
    }
    let bytes = scan.read(entry, size)?;
    (embercord_core::install::sha256(bytes) == digest[build as usize])
        .then(|| x86::disasm(bytes, entry, usize::MAX))
}

fn instruction(code: &[x86::Line], offset: usize) -> Option<&x86::Line> {
    let at = code.first()?.addr.checked_add(offset)?;
    code.binary_search_by_key(&at, |line| line.addr)
        .ok()
        .map(|index| &code[index])
}

fn has(code: &[x86::Line], witnesses: &[(usize, &str)]) -> bool {
    witnesses
        .iter()
        .all(|&(offset, text)| instruction(code, offset).is_some_and(|line| line.text == text))
}

fn direct_call(code: &[x86::Line], offset: usize) -> Option<usize> {
    let line = instruction(code, offset)?;
    (line.len == 5 && line.text.starts_with("call "))
        .then_some(line.target)
        .flatten()
}

fn prove_draw(
    scan: &ReferenceScan<'_, '_>,
    build: Build,
    draw: usize,
    diagnostic: usize,
) -> Option<usize> {
    if scan.read(draw, PREFIX.len())? != PREFIX || !x86::relocatable(PREFIX, draw) {
        return None;
    }
    let code = pinned(
        scan,
        build,
        draw,
        0x515d,
        [
            "ff57c2f2135258d796866c4b5c9f572ac53208a9d8e0adbe6a5705146da15a2f",
            "78634f72d85fde07769fa15132bfbfc6a56c6efdfe214e0cb4b39df45eb3ad58",
        ],
    )?;
    // Eight nonvolatile pushes, a 0x548-byte local allocation and RBP at RSP + 0x80.
    // Window and App are the only incoming arguments. The wrapper can preserve the RAX result.
    if code.iter().any(|line| {
        [("[rbp+", 0x530), ("[rsp+", 0x5b0)]
            .iter()
            .any(|(base, first_stack_input)| {
                line.text
                    .split_once(base)
                    .and_then(|(_, tail)| tail.split_once(']'))
                    .and_then(|(delta, _)| number(delta))
                    .is_some_and(|delta| delta >= *first_stack_input)
            })
    }) || !has(
        &code,
        &[
            (0x13, "lea rbp,[rsp+80h]"),
            (0x4f, "mov rax,[rcx+3980h]"),
            (0x61, "mov rdi,rdx"),
            (0x64, "mov rsi,rcx"),
            (0x95, "mov rax,[rdi+4B8h]"),
            (0x9c, "cmp qword ptr [rax+10h],0"),
            (0xbc, "mov [rbp+420h],rdi"),
            (0xc3, "inc qword ptr [rax+80h]"),
            (0xca, "add rax,10h"),
            (0xd4, "mov rdx,gs:[58h]"),
            (0xdd, "mov rcx,[rdx+rcx*8]"),
            (0xe1, "movdqu xmm0,[rcx+2CD8h]"),
            (0xe9, "mov qword ptr [rcx+2CD8h],1"),
            (0xf4, "mov [rcx+2CE0h],rax"),
            (0xfb, "mov [rbp+78h],rax"),
            (0xff, "movdqu [rbp+68h],xmm0"),
            (0x104, "mov byte ptr [rbp+80h],0"),
            (0x112, "mov [rbp+458h],rsi"),
            (0x1bf, "mov r8,[rbp+420h]"),
            (0x10b7, "mov r9d,edi"),
            (0x42d6, "mov r15,[rbp+420h]"),
            (0x4855, "mov r15,[rbp+420h]"),
            (0x4cd1, "movupd xmm0,[rbp+68h]"),
            (0x4cd6, "movdqu xmm1,[rbp+78h]"),
            (0x4cdb, "movdqa [rbp+350h],xmm1"),
            (0x4ce3, "movapd [rbp+340h],xmm0"),
            (0x4ceb, "mov rsi,[r15+4B8h]"),
            (0x4cf2, "add rsi,10h"),
            (0x4cf6, "cmp [rbp+350h],rsi"),
            (0x4d03, "mov byte ptr [rbp+358h],1"),
            (0x4d1e, "lea rcx,[rbp+340h]"),
            (0x4dce, "mov rax,rsi"),
            (0x4df7, "add rsp,548h"),
            (0x4e0a, "ret"),
        ],
    ) || diagnostic != draw.checked_add(0x504d)?
        || instruction(&code, 0x4cfd)?.target != draw.checked_add(0x5040)
    {
        return None;
    }
    let cleanup = pinned(
        scan,
        build,
        direct_call(&code, 0x4d25)?,
        0x117,
        [
            "0af436b956e02bf71ac8e8e2f19376b713e87950384d0fe23e285c536358e345",
            "a7aa8dba16d62ebdeb3b476ceb815fa946044d6aa97c293e6b7f5f13940faa87",
        ],
    )?;
    let tls_index = instruction(&code, 0xce)?.target?;
    if instruction(&cleanup, 0x15)?.target != Some(tls_index)
        || !has(
            &cleanup,
            &[
                (0x12, "movups xmm0,[rcx]"),
                (0x1b, "mov rdx,gs:[58h]"),
                (0x24, "mov rax,[rdx+rax*8]"),
                (0x28, "movups [rax+2CD8h],xmm0"),
                (0x2f, "mov rdx,[rcx+10h]"),
                (0x51, "dec rax"),
                (0x54, "mov [rdx+70h],rax"),
                (0x58, "mov qword ptr [rdx],0"),
                (0x5f, "cmp byte ptr [rcx+18h],0"),
            ],
        )
    {
        return None;
    }

    // Both branches forward the saved Window and App to the root tree. The long branch
    // temporarily saves them in the nonvolatile RBX/R14 pair across a native reset call.
    if !has(
        &code,
        &[
            (0x9cc, "mov rcx,[rbp+458h]"),
            (0xa5c, "mov rcx,[rbp+458h]"),
            (0xa63, "mov rdx,[rbp+420h]"),
            (0xa8e, "mov rbx,rcx"),
            (0xa9c, "mov r14,rdx"),
            (0xaa6, "mov rdx,r14"),
            (0xabb, "mov rcx,rbx"),
            (0xb4a, "mov rdx,[rbp+420h]"),
        ],
    ) {
        return None;
    }
    let tree_pass = direct_call(&code, 0xb6e)?;
    let tree = pinned(
        scan,
        build,
        tree_pass,
        0x6bb2,
        [
            "3fddf7a3ea042f8172e27ce7d899ae892bf69c461e824b3e2ac75ae6214a1bf8",
            "3a6ecf1286cdd1832e13076ec59a19066aa9ba375955464231e2e6e94b5dd365",
        ],
    )?;
    has(
        &tree,
        &[
            (0x81, "mov rax,[rcx+3980h]"),
            (0x88, "cmp qword ptr [rax+10h],0"),
            (0x93, "mov r15,rdx"),
            (0x96, "mov r14,rcx"),
            (0x99, "mov byte ptr [rax+70h],1"),
            (0x9d, "mov qword ptr [rcx+1D00h],0"),
            (0x555, "mov [rbp+1550h],r15"),
            (0x55c, "mov [rbp+1598h],r14"),
            (0xf9d, "mov r13,[rbp+1598h]"),
            (0xfa4, "mov r14,[rbp+1550h]"),
            (0xfbf, "mov rax,[rax+20h]"),
            (0xfc3, "mov rdx,r13"),
            (0xfc6, "mov r8,r14"),
            (0xfd0, "mov rsi,rax"),
        ],
    )
    .then_some(tree_pass)
}

fn return_witness(scan: &ReferenceScan<'_, '_>, build: Build, draw: usize) -> Option<()> {
    // The stock caller enters with the same Window/App pair, then verifies RAX is the
    // original App arena after its Rc header before taking the exclusive clear lease.
    let mut witnesses = scan
        .code_refs(draw..draw.checked_add(1)?)
        .into_iter()
        .filter_map(|reference| {
            let caller = pinned(
                scan,
                build,
                reference.function,
                0xbe,
                [
                    "c7cfa214b88eeee705aa734975c63cb00e6fc35d0fb7ac58d96b7259fd54b3cf",
                    "8bc5146a11cf18e7cc1cd71f877676d358d00c4732f292eb04086e01f597951b",
                ],
            )?;
            if reference.line.addr != reference.function.checked_add(0x3a)?
                || direct_call(&caller, 0x3a) != Some(draw)
                || !has(
                    &caller,
                    &[
                        (0x14, "mov rsi,rcx"),
                        (0x17, "mov rax,[rcx+3980h]"),
                        (0x34, "mov rdi,rdx"),
                        (0x37, "mov rcx,rsi"),
                        (0x3f, "mov rcx,[rdi+4B8h]"),
                        (0x46, "lea rdx,[rcx+10h]"),
                        (0x4a, "cmp rax,rdx"),
                        (0x4f, "cmp qword ptr [rdx],0"),
                        (0x59, "mov qword ptr [rcx+10h],0FFFFFFFFFFFFFFFFh"),
                    ],
                )
            {
                return None;
            }
            Some(())
        });
    witnesses.next()?;
    witnesses.next().is_none().then_some(())
}

pub(super) fn locate(scan: &ReferenceScan<'_, '_>) -> Option<DrawFrame> {
    if x86::Abi::of(scan) != x86::Abi::Win64 {
        return None;
    }
    // Each signed build is proved on its own; one result never mixes their digests.
    Build::ALL
        .into_iter()
        .find_map(|build| locate_build(scan, build))
}

fn locate_build(scan: &ReferenceScan<'_, '_>, build: Build) -> Option<DrawFrame> {
    let mut candidates = scan.find_bytes(EXIT).into_iter().flat_map(|text| {
        scan.code_refs(text..text + 1)
            .into_iter()
            .filter_map(|reference| {
                let draw = reference.function;
                let tree_pass = prove_draw(scan, build, draw, reference.line.addr)?;
                return_witness(scan, build, draw)?;
                Some(DrawFrame { draw, tree_pass })
            })
    });
    let result = candidates.next()?;
    candidates.next().is_none().then_some(result)
}
