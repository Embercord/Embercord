//! Offline proof of RichText action captures in retained native dispatch nodes. Never installs.
use serde::{Deserialize, Serialize};
use super::{DrawFrame, MountedRender, body, calls, has, one};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{pattern::Pattern, x86};

#[path = "composer_retained_locators/current.rs"]
mod current;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retained {
    pub action_builder: usize,
    pub action_type: [u64; 2],
    pub action_table: usize,
    pub action_consumer: usize,
    pub listener_factory: usize,
    pub listener_table: usize,
    pub append: usize,
    pub replay: usize,
    pub replay_nodes: usize,
    /// Draw swaps the next frame into this slot, then clears the old next-frame slot.
    pub completed_tree: usize,
    pub nodes_pointer: usize,
    pub nodes_length: usize,
    pub node_size: usize,
    pub actions_pointer: usize,
    pub actions_length: usize,
    pub action_size: usize,
    /// Native RcBox payload starts after its two reference counts.
    pub wrapper_capture: usize,
    pub wrapper_table: usize,
}

pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    mounted: MountedRender,
    frame: DrawFrame,
    weak_clone: usize,
    weak_drop: usize,
) -> Result<Retained, String> {
    let fail = || String::from("composer retained action representation changed");
    let render = body(scan, mounted.render, 24 * 1024).ok_or_else(fail)?;
    let current = has(&render, "mov [rbp+15F8h],r8");
    if current || has(&render, "mov [rbp+15C0h],r8") {
        return official(
            scan, mounted, frame, weak_clone, weak_drop, &render, current,
        );
    }
    let mut builders = Vec::new();
    for call in render.iter().filter(|l| l.text.starts_with("call ")) {
        let Some(at) = call.target else { continue };
        let Some(b) = body(scan, at, 20 * 1024) else {
            continue;
        };
        if has(&b, "mov bl,r9b")
            && has(&b, "mov rdi,r8")
            && has(&b, "mov [r14+2C8h],r15")
            && calls(&b).contains(&weak_clone)
        {
            // The real renderer forwards its cloned native model as argument three.
            let index = render
                .iter()
                .position(|l| l.addr == call.addr)
                .ok_or_else(fail)?;
            if render[index.saturating_sub(4)..index]
                .iter()
                .any(|l| l.text == "lea r8,[rbp+1380h]")
                && has(&render, "mov rdx,[rbp+13C0h]")
                && has(
                    &render,
                    &format!("lea rcx,[rdx+{:X}h]", mounted.model_offset),
                )
            {
                builders.push(at);
            }
        }
    }
    let action_builder = one(builders, "retained RichText action builder")?;
    let builder = body(scan, action_builder, 20 * 1024).ok_or_else(fail)?;
    let mut sentinel = None;
    for (i, l) in builder.iter().enumerate() {
        if !l.text.starts_with("lea rdx,[") {
            continue;
        }
        let Some(table) = l.target else { continue };
        if scan.read_usize(table + 8) != Some(32) || scan.read_usize(table + 16) != Some(8) {
            continue;
        }
        let drop = scan.read_usize(table).ok_or_else(fail)?;
        // Native capture is just WeakEntity; its destructor adjusts to the weak map slot.
        let drop_code = x86::disasm(scan.read(drop, 12).ok_or_else(fail)?, drop, 2);
        if !has(&drop_code, "add rcx,8")
            || !drop_code
                .iter()
                .any(|l| l.text.starts_with("jmp ") && l.target == Some(weak_drop))
        {
            continue;
        }
        let prefix = &builder[..i];
        if prefix.iter().any(|l| l.text == "test bl,bl") {
            return Err(fail());
        }
        if !has(prefix, "mov rdx,rdi")
            || !has(prefix, "mov ecx,20h")
            || !has(prefix, "movups [rax+10h],xmm1")
            || !has(prefix, "movups [rax],xmm0")
        {
            return Err(fail());
        }
        let ty = prefix
            .iter()
            .rev()
            .find(|l| l.text.starts_with("movups xmm0,[") && l.target.is_some())
            .and_then(|l| l.target)
            .ok_or_else(fail)?;
        sentinel = Some((
            table,
            [
                scan.read_usize(ty).ok_or_else(fail)? as u64,
                scan.read_usize(ty + 8).ok_or_else(fail)? as u64,
            ],
        ));
        break;
    }
    let (action_table, action_type) = sentinel.ok_or_else(fail)?;

    // This finite consumer takes all four Interactivity listener vectors. Follow its one
    // action factory rather than finding arbitrary global callback tables or capture bytes.
    let seed = Pattern::new(
        "48 C7 81 B8 02 00 00 00 00 00 00 48 C7 81 C0 02 00 00 08 00 00 00 48 C7 81 C8 02 00 00 00 00 00 00",
    );
    let mut consumers = Vec::new();
    for at in scan.scan(seed) {
        let Some((start, _)) = scan.function_bounds(at) else {
            continue;
        };
        let Some(b) = body(scan, start, 2048) else {
            continue;
        };
        if has(&b, "mov rax,[rcx+2C8h]")
            && has(&b, "mov r8,[rdx-10h]")
            && has(&b, "mov r9,[rdx-8]")
            && has(&b, "shl rbx,5")
        {
            consumers.push(start);
        }
    }
    let action_consumer = one(consumers, "native action vector consumer")?;
    let consumer = body(scan, action_consumer, 2048).ok_or_else(fail)?;
    let mut factories = Vec::new();
    for at in calls(&consumer) {
        let Some(b) = body(scan, at, 512) else {
            continue;
        };
        if has(&b, "mov r14,r9")
            && has(&b, "mov r15,r8")
            && has(&b, "mov ecx,28h")
            && has(&b, "mov qword ptr [rax],1")
            && has(&b, "mov qword ptr [rax+8],1")
            && has(&b, "mov [rax+10h],r15")
            && has(&b, "mov [rax+18h],r14")
            && has(&b, "add rdi,1648h")
        {
            factories.push(at);
        }
    }
    let listener_factory = one(factories, "retained action Rc factory")?;
    let factory = body(scan, listener_factory, 512).ok_or_else(fail)?;
    let listener_table = one(
        factory
            .iter()
            .filter(|l| l.text.starts_with("lea r9,["))
            .filter_map(|l| l.target)
            .collect(),
        "retained action wrapper table",
    )?;
    if scan.read_usize(listener_table + 8) != Some(24)
        || scan.read_usize(listener_table + 16) != Some(8)
    {
        return Err(fail());
    }
    let wrapper_drop = scan.read_usize(listener_table).ok_or_else(fail)?;
    let wrapper_drop = body(scan, wrapper_drop, 128).ok_or_else(fail)?;
    if !has(&wrapper_drop, "mov rax,[rcx]")
        || !has(&wrapper_drop, "mov rax,[rcx+8]")
        || !has(&wrapper_drop, "mov rax,[rax]")
        || !has(&wrapper_drop, "mov rdx,[rax+8]")
        || !has(&wrapper_drop, "mov r8,[rax+10h]")
    {
        return Err(fail());
    }
    let invoke = scan.read_usize(listener_table + 40).ok_or_else(fail)?;
    let invoke = body(scan, invoke, 256).ok_or_else(fail)?;
    if !has(&invoke, "mov rcx,[r14]")
        || !has(&invoke, "mov rax,[r14+8]")
        || !has(&invoke, "mov rax,[rax+28h]")
    {
        return Err(fail());
    }
    let append = one(
        factory
            .iter()
            .filter(|l| l.text.starts_with("jmp "))
            .filter_map(|l| l.target)
            .filter(|&at| {
                body(scan, at, 512).is_some_and(|b| {
                    has(&b, "shl rsi,7")
                        && has(&b, "movups [rax+rcx],xmm0")
                        && has(&b, "movups [rax+rcx+10h],xmm1")
                        && has(&b, "mov [rdi+38h],rbx")
                })
            })
            .collect(),
        "retained action node append",
    )?;

    let tree = body(scan, frame.tree_pass, 24 * 1024).ok_or_else(fail)?;
    let replay = one(
        calls(&tree)
            .into_iter()
            .filter(|&at| {
                body(scan, at, 4096).is_some_and(|b| {
                    has(&b, "lea rdx,[rdi+1648h]")
                        && has(&b, "lea rax,[rdi+990h]")
                        && has(&b, "mov r8,[r14+20h]")
                        && has(&b, "mov r9,[r14+70h]")
                })
            })
            .collect(),
        "retained frame replay",
    )?;
    let replay_code = body(scan, replay, 4096).ok_or_else(fail)?;
    let replay_nodes = one(
        calls(&replay_code)
            .into_iter()
            .filter(|&at| {
                body(scan, at, 2048).is_some_and(|b| {
                    has(&b, "shl rbx,7")
                        && has(&b, "mov qword ptr [rcx+28h],0")
                        && has(&b, "mov qword ptr [rcx+38h],0")
                        && has(&b, "mov qword ptr [rcx+50h],0")
                        && has(&b, "mov [rcx+10h],rax")
                })
            })
            .collect(),
        "retained dispatch-node replay",
    )?;
    let draw = body(scan, frame.draw, 16 * 1024).ok_or_else(fail)?;
    if !has(&draw, "lea r14,[rcx+10h]")
        || !has(&draw, "lea rdx,[rax+0CC8h]")
        || !has(&draw, "mov r8d,197h")
        || !calls(&draw).iter().any(|&at| {
            scan.read(at, 29).is_some_and(|bytes| {
                let b = x86::disasm(bytes, at, 12);
                has(&b, "mov r9,[rcx+rax*8]")
                    && has(&b, "mov r10,[rdx+rax*8]")
                    && has(&b, "mov [rcx+rax*8],r10")
                    && has(&b, "mov [rdx+rax*8],r9")
            })
        })
    {
        return Err(fail());
    }
    Ok(Retained {
        action_builder,
        action_type,
        action_table,
        action_consumer,
        listener_factory,
        listener_table,
        append,
        replay,
        replay_nodes,
        completed_tree: 0x990,
        nodes_pointer: 0x50,
        nodes_length: 0x58,
        node_size: 0x80,
        actions_pointer: 0x30,
        actions_length: 0x38,
        action_size: 0x20,
        wrapper_capture: 0x10,
        wrapper_table: 0x18,
    })
}

fn displacement(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    usize::from_str_radix(text.strip_prefix(prefix)?.strip_suffix(suffix)?, 16).ok()
}
fn hex(value: usize) -> String {
    let value = format!("{value:X}");
    if value.starts_with(['A', 'B', 'C', 'D', 'E', 'F']) {
        format!("0{value}h")
    } else {
        format!("{value}h")
    }
}
fn sequence(code: &[phoenix_hook::x86::Line], expected: &[&str]) -> bool {
    code.windows(expected.len()).any(|window| {
        window
            .iter()
            .zip(expected)
            .all(|(line, text)| line.text == *text)
    })
}

/// Current rendering uses one shared traversal between the completed tree pass and cached
/// replay. Follow that actual call chain, including the original Window aliases. These are
/// immutable source witnesses; no callback, native tree or entity is inspected at preparation.
fn official(
    scan: &ReferenceScan<'_, '_>,
    mounted: MountedRender,
    frame: DrawFrame,
    weak_clone: usize,
    weak_drop: usize,
    render: &[phoenix_hook::x86::Line],
    current: bool,
) -> Result<Retained, String> {
    let fail = || String::from("official composer retained ownership graph changed");
    let source = format!("lea rcx,[rdx+{}]", hex(mounted.model_offset));
    let (source_save, clone_args, clone_copy, builder_args) = if current {
        (
            "mov [rbp+1600h],rcx",
            ["lea r15,[rbp+12C0h]", "mov rcx,r15", "mov rdx,[rbp+1600h]"],
            [
                "movups xmm0,[rbp+12C0h]",
                "movups xmm1,[rbp+12D0h]",
                "movaps [rbp+15E0h],xmm1",
                "movaps [rbp+15D0h],xmm0",
            ],
            [
                "lea r8,[rbp+15D0h]",
                "mov rdx,rsi",
                "mov sil,[rbp+160Fh]",
                "mov r9d,esi",
            ],
        )
    } else {
        (
            "mov [rbp+15D0h],rcx",
            ["lea r14,[rbp+1260h]", "mov rcx,r14", "mov rdx,[rbp+15D0h]"],
            [
                "movups xmm0,[rbp+1260h]",
                "movups xmm1,[rbp+1270h]",
                "movaps [rbp+15B0h],xmm1",
                "movaps [rbp+15A0h],xmm0",
            ],
            [
                "lea r8,[rbp+15A0h]",
                "mov rdx,rsi",
                "mov r15b,[rbp+15DFh]",
                "mov r9d,r15d",
            ],
        )
    };
    // The full Entity32 borrowed from props is cloned into a temporary, then both halves
    // become the owned local forwarded as builder argument three.
    if !sequence(render, &[&source, source_save])
        || !sequence(render, &clone_copy)
        || !render.windows(9).any(|w| {
            sequence(&w[..3], &clone_args)
                && (!current || (w[4].text == "nop" && sequence(&w[5..], &clone_copy)))
                && w[3].text.starts_with("call ")
                && w[3].target.is_some_and(|clone| {
                    body(scan, clone, 1024).is_some_and(|b| {
                        has(&b, "movups [rsi+10h],xmm0")
                            && has(&b, "mov [rsi+8],rbx")
                            && has(&b, "movq [rsi],xmm6")
                            && has(&b, "lock xadd [rcx],rax")
                    })
                })
        })
    {
        return Err(fail());
    }
    let mut builders = Vec::new();
    for (i, call) in render
        .iter()
        .enumerate()
        .filter(|(_, l)| l.text.starts_with("call "))
    {
        let Some(at) = call.target else { continue };
        let Some(b) = body(scan, at, 20 * 1024) else {
            continue;
        };
        if has(&b, "mov bl,r9b")
            && has(&b, "mov rdi,r8")
            && has(&b, "mov [r14+2C8h],r15")
            && calls(&b).contains(&weak_clone)
            && sequence(&render[i.saturating_sub(4)..i], &builder_args)
        {
            builders.push(at);
        }
    }
    let action_builder = one(builders, "official retained RichText action builder")?;
    let builder = body(scan, action_builder, 20 * 1024).ok_or_else(fail)?;
    let first_gate = builder
        .iter()
        .position(|l| l.text == "test bl,bl")
        .ok_or_else(fail)?;
    let prefix = &builder[..first_gate];
    if current
        && !prefix.windows(3).any(|w| {
            w[0].text == "lea rcx,[rbp+320h]"
                && w[1].text == "mov rdx,rdi"
                && w[2].text.starts_with("call ")
                && w[2].target == Some(weak_clone)
        })
    {
        return Err(fail());
    }
    let mut sentinels = Vec::new();
    for (i, line) in prefix.iter().enumerate() {
        if !line.text.starts_with("lea rdx,[") {
            continue;
        }
        let Some(table) = line.target else { continue };
        if scan.read_usize(table + 8) != Some(32) || scan.read_usize(table + 16) != Some(8) {
            continue;
        }
        let Some(drop) = scan
            .read_usize(table)
            .and_then(|at| scan.read(at, 12).map(|b| x86::disasm(b, at, 2)))
        else {
            continue;
        };
        if !has(&drop, "add rcx,8")
            || !drop
                .iter()
                .any(|l| l.text.starts_with("jmp ") && l.target == Some(weak_drop))
        {
            continue;
        }
        let ty = prefix[..i]
            .iter()
            .rev()
            .find(|l| l.text.starts_with("movups xmm0,[") && l.target.is_some())
            .and_then(|l| l.target)
            .ok_or_else(fail)?;
        if !has(&prefix[..i], "mov rdx,rdi")
            || !has(&prefix[..i], "mov ecx,20h")
            || !has(&prefix[..i], "movups [rax],xmm0")
            || !has(&prefix[..i], "movups [rax+10h],xmm1")
            || !has(&prefix[i..], "mov [rax+rcx+18h],rdx")
        {
            return Err(fail());
        }
        sentinels.push((
            table,
            [
                scan.read_usize(ty).ok_or_else(fail)? as u64,
                scan.read_usize(ty + 8).ok_or_else(fail)? as u64,
            ],
        ));
    }
    let [(action_table, action_type)] = sentinels.as_slice() else {
        return Err(fail());
    };
    let mut consumers = Vec::new();
    let seed = Pattern::new(
        "48 C7 81 B8 02 00 00 00 00 00 00 48 C7 81 C0 02 00 00 08 00 00 00 48 C7 81 C8 02 00 00 00 00 00 00",
    );
    for at in scan.scan(seed) {
        let Some((entry, _)) = scan.function_bounds(at) else {
            continue;
        };
        if body(scan, entry, 2048).is_some_and(|b| {
            has(&b, "mov rax,[rcx+2C8h]")
                && has(&b, "mov r8,[rdx-10h]")
                && has(&b, "mov r9,[rdx-8]")
                && has(&b, "shl rbx,5")
        }) {
            consumers.push(entry);
        }
    }
    let action_consumer = one(consumers, "official retained action consumer")?;
    let consumer = body(scan, action_consumer, 2048).ok_or_else(fail)?;
    let mut factories = Vec::new();
    for at in calls(&consumer) {
        let Some(b) = body(scan, at, 512) else {
            continue;
        };
        if has(&b, "mov r14,r9")
            && has(&b, "mov r15,r8")
            && has(&b, "mov ecx,28h")
            && has(&b, "mov qword ptr [rax],1")
            && has(&b, "mov qword ptr [rax+8],1")
            && has(&b, "mov [rax+10h],r15")
            && has(&b, "mov [rax+18h],r14")
        {
            factories.push(at);
        }
    }
    let listener_factory = one(factories, "official retained Rc factory")?;
    let factory = body(scan, listener_factory, 512).ok_or_else(fail)?;
    let pending_tree = one(
        factory
            .iter()
            .filter_map(|l| displacement(&l.text, "add rdi,", "h"))
            .collect(),
        "official pending tree field",
    )?;
    let listener_table = one(
        factory
            .iter()
            .filter(|l| l.text.starts_with("lea r9,["))
            .filter_map(|l| l.target)
            .collect(),
        "official retained wrapper table",
    )?;
    if scan.read_usize(listener_table + 8) != Some(24)
        || scan.read_usize(listener_table + 16) != Some(8)
    {
        return Err(fail());
    }
    let drop =
        body(scan, scan.read_usize(listener_table).ok_or_else(fail)?, 128).ok_or_else(fail)?;
    let invoke = body(
        scan,
        scan.read_usize(listener_table + 40).ok_or_else(fail)?,
        256,
    )
    .ok_or_else(fail)?;
    if !has(&drop, "mov rax,[rcx]")
        || !has(&drop, "mov rax,[rcx+8]")
        || !has(&drop, "mov rax,[rax]")
        || !has(&drop, "mov rdx,[rax+8]")
        || !has(&drop, "mov r8,[rax+10h]")
        || !has(&invoke, "mov rcx,[r14]")
        || !has(&invoke, "mov rax,[r14+8]")
        || !has(&invoke, "mov rax,[rax+28h]")
    {
        return Err(fail());
    }
    let append = one(
        factory
            .iter()
            .filter(|l| l.text.starts_with("jmp "))
            .filter_map(|l| l.target)
            .filter(|&at| {
                body(scan, at, 512).is_some_and(|b| {
                    sequence(
                        &b,
                        &[
                            "mov r10,[rcx+8]",
                            "mov rax,[rcx+58h]",
                            "mov rsi,[r10+r11*8-8]",
                        ],
                    ) && has(&b, "shl rsi,7")
                        && has(&b, "mov rax,[rdi+30h]")
                        && has(&b, "shl rcx,5")
                        && has(&b, "movups [rax+rcx],xmm0")
                        && has(&b, "movups [rax+rcx+10h],xmm1")
                        && has(&b, "mov [rdi+38h],rbx")
                })
            })
            .collect(),
        "official retained node append",
    )?;

    let replay = if current {
        current::replay(scan, frame.tree_pass, pending_tree)
            .ok_or("current retained cached/fresh view ownership changed")?
    } else {
        official_replay(scan, frame.tree_pass, pending_tree)?
    };
    let replay_code = body(scan, replay, 4096).ok_or_else(fail)?;
    let completed_tree = one(
        replay_code
            .iter()
            .filter_map(|l| displacement(&l.text, "lea rax,[rdi+", "h]"))
            .collect(),
        "official completed tree field",
    )?;
    let replay_nodes = one(
        calls(&replay_code)
            .into_iter()
            .filter(|&at| {
                body(scan, at, 2048).is_some_and(|b| {
                    has(&b, "mov r14,rdx")
                        && has(&b, "shl rbx,7")
                        && has(&b, "mov qword ptr [rcx+28h],0")
                        && has(&b, "mov qword ptr [rcx+30h],8")
                        && has(&b, "mov qword ptr [rcx+38h],0")
                        && has(&b, "mov qword ptr [rcx+50h],0")
                        && has(&b, "mov [rcx+10h],rax")
                        && has(&b, "mov [rax+rcx+70h],edi")
                        && has(&b, "mov [rax+rcx+74h],r8d")
                })
            })
            .collect(),
        "official dispatch-node replay",
    )?;
    let clear = if current {
        current::clear(scan, frame, pending_tree, completed_tree)
            .ok_or("current retained frame swap or pending tree clear changed")?
    } else {
        official_clear(scan, frame.draw, pending_tree, completed_tree)?
    };
    let clear = body(scan, clear, 1024).ok_or_else(fail)?;
    if !has(&clear, "mov rcx,[rsi+50h]")
        || !has(&clear, "mov rax,[rsi+58h]")
        || !has(&clear, "mov qword ptr [rsi+58h],0")
        || !has(&clear, "sub rcx,0FFFFFFFFFFFFFF80h")
        || !calls(&clear).into_iter().any(|at| {
            body(scan, at, 512).is_some_and(|b| {
                has(&b, "mov rsi,[rax+30h]")
                    && has(&b, "mov rax,[rax+38h]")
                    && has(&b, "add rsi,20h")
                    && has(&b, "mov r8d,20h")
                    && has(&b, "dec qword ptr [rax]")
            })
        })
    {
        return Err(fail());
    }
    Ok(Retained {
        action_builder,
        action_type: *action_type,
        action_table: *action_table,
        action_consumer,
        listener_factory,
        listener_table,
        append,
        replay,
        replay_nodes,
        completed_tree,
        nodes_pointer: 0x50,
        nodes_length: 0x58,
        node_size: 0x80,
        actions_pointer: 0x30,
        actions_length: 0x38,
        action_size: 0x20,
        wrapper_capture: 0x10,
        wrapper_table: 0x18,
    })
}

fn official_replay(
    scan: &ReferenceScan<'_, '_>,
    tree_pass: usize,
    pending_tree: usize,
) -> Result<usize, String> {
    let fail = || String::from("official composer retained tree pass changed");
    // The current tree pass has a larger frame and reaches cached replay through its shared
    // view traversal. Require both real branches, not a global lookalike or renderer census.
    let tree = body(scan, tree_pass, 32 * 1024).ok_or_else(fail)?;
    let mut replays = Vec::new();
    for traversal in calls(&tree) {
        let Some(t) = body(scan, traversal, 4096) else {
            continue;
        };
        if !has(&t, "mov rdi,r8")
            || !has(&tree, "mov r14,rcx")
            || !tree.windows(3).any(|w| {
                w[0].text == "mov rdx,rsi"
                    && w[1].text == "mov r8,r14"
                    && w[2].target == Some(traversal)
            })
        {
            continue;
        }
        for cached in calls(&t) {
            let Some(c) = body(scan, cached, 1024) else {
                continue;
            };
            if !has(&c, "mov rsi,rcx") || !has(&c, &format!("lea rbx,[rsi+{}]", hex(pending_tree)))
            {
                continue;
            }
            for replay in calls(&c) {
                let Some(r) = body(scan, replay, 4096) else {
                    continue;
                };
                if !has(&r, "mov rdi,rdx")
                    || !has(&r, "mov rbx,r8")
                    || !has(&r, &format!("lea rdx,[rdi+{}]", hex(pending_tree)))
                    || !has(&r, "mov r8,[rbx+20h]")
                    || !has(&r, "mov r9,[rbx+70h]")
                {
                    continue;
                }
                if !c
                    .windows(2)
                    .any(|w| w[0].text == "mov rdx,rsi" && w[1].target == Some(replay))
                {
                    continue;
                }
                if !t.windows(3).any(|w| {
                    w[0].text == "lea rdx,[rbp-40h]"
                        && w[1].text == "mov rcx,rdi"
                        && w[2].target == Some(cached)
                }) || !calls(&t).into_iter().any(|fresh| {
                    t.windows(2)
                        .any(|w| w[0].text == "mov rdx,rdi" && w[1].target == Some(fresh))
                        && body(scan, fresh, 8192).is_some_and(|f| {
                            has(&f, "mov rdi,rdx")
                                && calls(&f).contains(&replay)
                                && has(&f, &format!("lea r15,[rdi+{}]", hex(pending_tree)))
                        })
                }) {
                    continue;
                }
                replays.push(replay);
            }
        }
    }
    let replay = one(replays, "official cached view replay")?;
    Ok(replay)
}

fn official_clear(
    scan: &ReferenceScan<'_, '_>,
    draw_entry: usize,
    pending_tree: usize,
    completed_tree: usize,
) -> Result<usize, String> {
    let fail = || String::from("official composer retained frame swap changed");
    let draw = body(scan, draw_entry, 24 * 1024).ok_or_else(fail)?;
    // First-frame and second-frame aliases feed one complete native swap, then the old tree's
    // owning clear. Its exact word count proves that the separately derived tree slots swap.
    let first_frame = one(
        draw.windows(5)
            .filter(|w| {
                w[0].text == "mov rcx,[rbp+440h]"
                    && w[1].text.starts_with("lea rax,[rcx+")
                    && w[2].text == "mov [rbp+98h],rax"
                    && w[4].text == "mov [rbp+1A8h],rax"
            })
            .filter_map(|w| displacement(&w[3].text, "lea rax,[rcx+", "h]"))
            .collect(),
        "official first frame alias",
    )?;
    let second_frame = one(
        draw.iter()
            .filter_map(|l| displacement(&l.text, "lea r15,[r12+", "h]"))
            .collect(),
        "official second frame alias",
    )?;
    let relative_tree = completed_tree.checked_sub(first_frame).ok_or_else(fail)?;
    if pending_tree.checked_sub(second_frame) != Some(relative_tree)
        || !has(&draw, "mov r12,[rbp+440h]")
        || !draw.windows(4).any(|w| {
            let Some(words) = displacement(&w[0].text, "mov r8d,", "h") else {
                return false;
            };
            if w[1].text != "mov rcx,[rbp+1A8h]"
                || w[2].text != "mov rdx,r15"
                || words.checked_mul(8).is_none_or(|bytes| {
                    bytes <= relative_tree + 0x58
                        || second_frame.checked_sub(first_frame) != Some(bytes)
                })
            {
                return false;
            }
            w[3].target.is_some_and(|at| {
                scan.read(at, 29).is_some_and(|b| {
                    let b = x86::disasm(b, at, 12);
                    has(&b, "mov r9,[rcx+rax*8]")
                        && has(&b, "mov r10,[rdx+rax*8]")
                        && has(&b, "mov [rcx+rax*8],r10")
                        && has(&b, "mov [rdx+rax*8],r9")
                })
            })
        })
    {
        return Err(fail());
    }
    let clears: Vec<_> = draw
        .windows(4)
        .filter(|w| {
            w[0].text == format!("lea rcx,[r12+{}]", hex(pending_tree))
                && w[3].text.starts_with("call ")
        })
        .filter_map(|w| w[3].target)
        .collect();
    one(clears, "official old tree clear")
}
