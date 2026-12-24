//! Retained dispatch ownership through the signed Phoenix 2.0.101989 and 2.0.102170 Window.
use super::{DrawFrame, ReferenceScan, displacement, hex, x86};
use crate::command_runtime::official_locators::{Build, Digest};

fn pinned(
    scan: &ReferenceScan<'_, '_>,
    build: Build,
    entry: usize,
    size: usize,
    sha256: Digest,
) -> Option<Vec<x86::Line>> {
    if scan.function_bounds(entry)? != (entry, entry.checked_add(size)?) {
        return None;
    }
    let bytes = scan.read(entry, size)?;
    (embercord_core::install::sha256(bytes) == sha256[build as usize])
        .then(|| x86::disasm(bytes, entry, usize::MAX))
}

fn at(code: &[x86::Line], offset: usize) -> Option<&x86::Line> {
    let address = code.first()?.addr.checked_add(offset)?;
    let index = code.binary_search_by_key(&address, |line| line.addr).ok()?;
    code.get(index)
}

fn witnesses(code: &[x86::Line], expected: &[(usize, &str)]) -> bool {
    expected
        .iter()
        .all(|&(offset, text)| at(code, offset).is_some_and(|line| line.text == text))
}

fn call(code: &[x86::Line], offset: usize) -> Option<usize> {
    let line = at(code, offset)?;
    (line.len == 5 && line.text.starts_with("call "))
        .then_some(line.target)
        .flatten()
}

// Each signed build is proved on its own; one result never mixes their digests.
pub(super) fn replay(
    scan: &ReferenceScan<'_, '_>,
    tree: usize,
    pending_tree: usize,
) -> Option<usize> {
    Build::ALL
        .into_iter()
        .find_map(|build| replay_build(scan, build, tree, pending_tree))
}

fn replay_build(
    scan: &ReferenceScan<'_, '_>,
    build: Build,
    tree: usize,
    pending_tree: usize,
) -> Option<usize> {
    // These functions have divergent cached and fresh branches. Pin their entire unwind ranges,
    // then join the direct call edges and the same original Window through each branch.
    let tree = pinned(
        scan,
        build,
        tree,
        0x6bb2,
        [
            "3fddf7a3ea042f8172e27ce7d899ae892bf69c461e824b3e2ac75ae6214a1bf8",
            "3a6ecf1286cdd1832e13076ec59a19066aa9ba375955464231e2e6e94b5dd365",
        ],
    )?;
    let traversal = pinned(
        scan,
        build,
        call(&tree, 0x2281)?,
        0xbf5,
        [
            "363e0809d6caa59a69af30ae35f947a2e67791b9e7383a7c2c4f37605a8d44a7",
            "c0bedd00fab70acaec876d6a563c93408bc3393ad34ba951756dffa268baa7e5",
        ],
    )?;
    let cached = pinned(
        scan,
        build,
        call(&traversal, 0x522)?,
        0x364,
        [
            "2be601dc43ead45668b1133c58d3dccdaf6ed248771a371f5036635982caad4b",
            "3d8eddb77dbddf0cb68fde40b40f85cd7bc4596d3371c77fd905f8a3bad69799",
        ],
    )?;
    let fresh = pinned(
        scan,
        build,
        call(&traversal, 0x5ac)?,
        0x1447,
        [
            "5bf0f484ce771a28aff463e25a5cbf1a8177cc78e3c334cbb91299b6d9ecc930",
            "188b8a7953b51a70194853a078ba03a7b3b7dc95f6d817b42b836b12f66f0c87",
        ],
    )?;
    let replay = call(&cached, 0x1af)?;
    if call(&fresh, 0x447)? != replay
        || call(&fresh, 0x1190)? != replay
        || !witnesses(
            &tree,
            &[
                (0x96, "mov r14,rcx"),
                (0x55c, "mov [rbp+1598h],r14"),
                (0x1f98, "mov rbx,[rbp+1598h]"),
                (0x227e, "mov r8,rbx"),
            ],
        )
        || !witnesses(
            &traversal,
            &[
                (0x3f, "mov rbx,r8"),
                (0x51f, "mov rcx,rbx"),
                (0x5a9, "mov rdx,rbx"),
            ],
        )
        || !witnesses(
            &cached,
            &[
                (0x23, "mov rsi,rcx"),
                (0x1ac, "mov rdx,rsi"),
                (0x1c1, &format!("lea rbx,[rsi+{}]", hex(pending_tree))),
            ],
        )
        || !witnesses(
            &fresh,
            &[
                (0x81, "mov rdi,rdx"),
                (0x272, &format!("lea r15,[rdi+{}]", hex(pending_tree))),
                (0x436, "mov rdx,rdi"),
                (0x118d, "mov rdx,rdi"),
            ],
        )
    {
        return None;
    }
    let code = pinned(
        scan,
        build,
        replay,
        0xc2f,
        [
            "78992e5992d90809290fa98601c225f6b522fb8533be10dbcee79b3fcab08c33",
            "ed250f5e2646849e2a34510b4b84e255cba2347c07cb4437a52e1722c135359b",
        ],
    )?;
    let nodes = pinned(
        scan,
        build,
        call(&code, 0x8ab)?,
        0x5ff,
        [
            "ec8a6f86db2453b1a3a8c72d6641b1d7141ad0991510c7ffe549fcb244b1ceba",
            "eaff85eada5dce15f2d17da4c600a02a4091adbe51d1fbba9816ae432d6659b7",
        ],
    )?;
    // The replay passes pending in RDX and completed as its fifth input. The node replay
    // uses that source's pointer and length as an array of 0x80-byte dispatch nodes.
    (witnesses(
        &code,
        &[
            (0x29, "mov r14,r8"),
            (0x2c, "mov rdi,rdx"),
            (0x86e, &format!("lea rdx,[rdi+{}]", hex(pending_tree))),
            (0x875, "mov r8,[r14+20h]"),
            (0x879, "mov r9,[r14+70h]"),
            (0x89f, "mov [rsp+20h],rax"),
        ],
    ) && witnesses(
        &nodes,
        &[
            (0x23, "mov r14,rdx"),
            (0x38, "mov rax,[rbp+90h]"),
            (0x55, "mov rdx,[rax+50h]"),
            (0x59, "mov rax,[rax+58h]"),
            (0x5d, "shl rax,7"),
        ],
    ))
    .then_some(replay)
}

pub(super) fn clear(
    scan: &ReferenceScan<'_, '_>,
    frame: DrawFrame,
    pending_tree: usize,
    completed_tree: usize,
) -> Option<usize> {
    Build::ALL
        .into_iter()
        .find_map(|build| clear_build(scan, build, frame, pending_tree, completed_tree))
}

fn clear_build(
    scan: &ReferenceScan<'_, '_>,
    build: Build,
    frame: DrawFrame,
    pending_tree: usize,
    completed_tree: usize,
) -> Option<usize> {
    let draw = pinned(
        scan,
        build,
        frame.draw,
        0x515d,
        [
            "ff57c2f2135258d796866c4b5c9f572ac53208a9d8e0adbe6a5705146da15a2f",
            "78634f72d85fde07769fa15132bfbfc6a56c6efdfe214e0cb4b39df45eb3ad58",
        ],
    )?;
    let first = displacement(&at(&draw, 0x15d5)?.text, "lea rax,[rcx+", "h]")?;
    let second = displacement(&at(&draw, 0xbdd)?.text, "lea rdx,[rax+", "h]")?;
    let words = displacement(&at(&draw, 0x24f2)?.text, "mov r8d,", "h")?;
    let bytes = words.checked_mul(8)?;
    let within_frame = completed_tree.checked_sub(first)?;
    if pending_tree.checked_sub(second)? != within_frame
        || second.checked_sub(first)? != bytes
        || within_frame.checked_add(0x58)? >= bytes
        || call(&draw, 0xb6e)? != frame.tree_pass
        || !witnesses(
            &draw,
            &[
                (0x64, "mov rsi,rcx"),
                (0x112, "mov [rbp+458h],rsi"),
                (0xbb7, "mov rax,[rbp+458h]"),
                (0xbf8, "mov [rbp+318h],rdx"),
                (0x15ce, "mov rcx,[rbp+458h]"),
                (0x15d9, "mov [rbp+178h],rax"),
                (0x24f8, "mov rcx,[rbp+178h]"),
                (0x24ff, "mov rdx,[rbp+318h]"),
                (0x2c4a, "mov rax,[rbp+458h]"),
                (0x2c51, &format!("lea rcx,[rax+{}]", hex(pending_tree))),
            ],
        )
    {
        return None;
    }
    // The leaf swaps each word in the exact native frame extent, including both tree members.
    let swap = call(&draw, 0x2506)?;
    let swap_bytes = [
        0x31, 0xc0, 0x4c, 0x8b, 0x0c, 0xc1, 0x4c, 0x8b, 0x14, 0xc2, 0x4c, 0x89, 0x14, 0xc1, 0x4c,
        0x89, 0x0c, 0xc2, 0x48, 0xff, 0xc0, 0x49, 0x39, 0xc0, 0x75, 0xe8, 0xc3,
    ];
    if scan.read(swap, swap_bytes.len())? != swap_bytes {
        return None;
    }
    let clear = call(&draw, 0x2c66)?;
    let code = pinned(
        scan,
        build,
        clear,
        0x2e4,
        [
            "2bba479af573cfc5301c892685b52fe18e11c92fe6c565e54a6a1c94beb15425",
            "e0fd67554d780496e26190052e10df85b28d460a6f2b141c975c9db9a8aaab5b",
        ],
    )?;
    pinned(
        scan,
        build,
        call(&code, 0x1e8)?,
        0x1da,
        [
            "f7a0afb51f96de2f1b258581843cf1e5c063c83bd759e24c7c635b4ac559dbf5",
            "fd868d7e390e49779f3f3444724002c8b094c43d6dbec5a8e2e36f1ed6c7225a",
        ],
    )?;
    Some(clear)
}
