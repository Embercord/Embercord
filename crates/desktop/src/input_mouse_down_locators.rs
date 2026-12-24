//! Bounded immutable proof of the owned Box destructor used by the shared mouse-down Vec.
use serde::{Deserialize, Serialize};
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
use phoenix_sigs::desktop::{Dismiss, DivLayout, Gpui};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub div_drop: usize,
    pub interactivity_drop: usize,
    pub elements_drop: usize,
    pub raw_allocator: usize,
    pub raw_deallocator: usize,
    pub allocator_global: usize,
    pub deallocator_global_witness: usize,
    pub drop_dispatch_slot: usize,
    pub drop_dispatch_witness: usize,
}
fn body(image: &Image<'_>, address: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(address)?;
    if a != address || b.checked_sub(a)? > limit {
        return None;
    }
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn call(line: &Line) -> Option<usize> {
    line.text
        .starts_with("call ")
        .then_some(line.target)
        .flatten()
}
fn direct_calls(lines: &[Line], limit: usize) -> Option<Vec<usize>> {
    let calls = lines.iter().filter_map(call).collect::<Vec<_>>();
    (calls.len() <= limit).then_some(calls)
}
fn div_cleanup(image: &Image<'_>, address: usize, div: &DivLayout) -> Option<(usize, usize)> {
    let lines = body(image, address, 0x400)?;
    // The direct owned branch loads this Div's actual Interactivity, destroys it, then
    // frees the same saved pointer with the already validated native allocation layout.
    let offset = if div.interactivity < 10 {
        div.interactivity.to_string()
    } else {
        format!("{:X}h", div.interactivity)
    };
    let load = format!("mov rcx,[rcx+{offset}]");
    let bytes = format!("mov edx,{:X}h", div.interactivity_size);
    let matches = lines
        .windows(9)
        .filter_map(|w| {
            (w[0].text == load
                && w[1].text == "mov [rbp-8],rcx"
                && w[3].text == "nop"
                && w[4].text == bytes
                && w[5].text == "mov r8d,8"
                && w[6].text == "mov rcx,[rbp-8]")
                .then(|| Some((call(&w[2])?, call(&w[7])?)))
                .flatten()
        })
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [pair] => Some(*pair),
        _ => None,
    }
}
fn div_drop_dispatch(image: &Image<'_>, address: usize) -> Option<usize> {
    let lines = body(image, address, 0x400)?;
    // Independently selected Div destructor: its other Box fields load their own vtable
    // destructor, pass saved data through guarded dispatch, then read that vtable's size.
    let slots = lines
        .windows(8)
        .filter_map(|w| {
            (w[0].text == "mov rax,[rax]"
                && w[1].text == "test rax,rax"
                && w[2].text.starts_with("je ")
                && w[2].target == Some(w[6].addr)
                && matches!(w[3].text.as_str(), "mov rcx,[rbp-8]" | "mov rcx,[rbp-10h]")
                && w[4].text.starts_with("call qword ptr [")
                && w[4].len == 6
                && w[5].text == "nop"
                && matches!(w[6].text.as_str(), "mov rax,[rbp-18h]" | "mov rax,[rbp-8]")
                && w[7].text == "mov rdx,[rax+8]")
                .then_some(w[4].target)
                .flatten()
        })
        .collect::<Vec<_>>();
    match slots.as_slice() {
        [first, second, third] if first == second && second == third => Some(*first),
        _ => None,
    }
}
fn element_cleanup(
    image: &Image<'_>,
    address: usize,
    drop_dispatch: usize,
) -> Option<(usize, usize)> {
    let lines = body(image, address, 0x180)?;
    // Complete small drop loop, including both exits and the only nonzero-payload free.
    // Branch targets are joined to these decoded instruction addresses, never pinned RVAs.
    let expected = [
        "push rbp",
        "push rsi",
        "sub rsp,48h",
        "lea rbp,[rsp+40h]",
        "mov qword ptr [rbp],0FFFFFFFFFFFFFFFEh",
        "mov rax,[rcx+10h]",
        "test rax,rax",
        "END",
        "mov rcx,[rcx+8]",
        "add rcx,18h",
        "mov edx,1",
        "sub rdx,rax",
        "BODY",
        "xchg ax,ax",
        "mov rcx,[rbp-18h]",
        "add rcx,10h",
        "mov rdx,[rbp-8]",
        "inc rdx",
        "cmp rdx,1",
        "END",
        "mov [rbp-8],rdx",
        "mov rax,[rcx-18h]",
        "mov [rbp-20h],rax",
        "mov [rbp-18h],rcx",
        "mov rax,[rcx-10h]",
        "mov [rbp-10h],rax",
        "mov rax,[rax]",
        "test rax,rax",
        "AFTER_DROP",
        "mov rcx,[rbp-20h]",
        "DROP",
        "nop",
        "mov rcx,[rbp-20h]",
        "mov rax,[rbp-10h]",
        "mov rdx,[rax+8]",
        "test rdx,rdx",
        "LOOP_IF_ZERO",
        "mov r8,[rax+10h]",
        "FREE",
        "LOOP",
        "add rsp,48h",
        "pop rsi",
        "pop rbp",
        "ret",
    ];
    if lines.len() != expected.len() {
        return None;
    }
    let mut free = None;
    for (line, want) in lines.iter().zip(expected) {
        let matches = match want {
            "END" => line.text.starts_with("je ") && line.target == Some(lines[40].addr),
            "BODY" => line.text.starts_with("jmp ") && line.target == Some(lines[20].addr),
            "AFTER_DROP" => line.text.starts_with("je ") && line.target == Some(lines[32].addr),
            "LOOP_IF_ZERO" => line.text.starts_with("je ") && line.target == Some(lines[14].addr),
            "LOOP" => line.text.starts_with("jmp ") && line.target == Some(lines[14].addr),
            "DROP" => {
                line.text.starts_with("call qword ptr [")
                    && line.len == 6
                    && line.target == Some(drop_dispatch)
            }
            "FREE" => {
                free = call(line);
                free.is_some()
            }
            _ => line.text == want,
        };
        if !matches {
            return None;
        }
    }
    Some((free?, lines[30].addr + 2))
}
// These three tiny shims are verified in full; only direct callees and RIP targets vary.
fn shim(image: &Image<'_>, lines: &[Line], expected: &[&str]) -> bool {
    lines.len() == expected.len()
        && lines
            .iter()
            .zip(expected)
            .all(|(line, expected)| match *expected {
                "CALL" => {
                    line.len == 5
                        && line.text.starts_with("call ")
                        && line.target.is_some_and(|target| image.is_code(target))
                }
                "LEA" => line.text.starts_with("lea rcx,[") && line.target.is_some(),
                "COUNTER_LOAD" => line.text.starts_with("mov rax,[") && line.target.is_some(),
                "COUNTER_SUB" => {
                    line.text.starts_with("lock sub [")
                        && line.text.ends_with("],rsi")
                        && line.target.is_some()
                }
                "JE" => line.text.starts_with("je ") && line.target.is_some(),
                "JNE" => line.text.starts_with("jne ") && line.target.is_some(),
                text => line.text == text,
            })
}
fn raw_allocation(image: &Image<'_>, wrapper: usize) -> Option<usize> {
    // Current Phoenix has the align-first wrapper independently located by
    // both Switch and Button. It omits the former zero-length fast path.
    // Official 2.0.101989 and 2.0.102170: the same body with relocated calls.
    const BUILDS: [&str; 2] = [
        "f4f7f9b4e19e5c95ceb604aa86e98b1c077e724d170cbcf29630b19fd6b5531f",
        "0fe95cda26274028f78854c885410f6d5b5cac577bc4273b0838f3627f86d855",
    ];
    if let Some(lines) = BUILDS.iter().find_map(|digest| {
        crate::native_layout_read::checked_body(image, wrapper, 0x35, digest)
    }) {
        let edges = direct_calls(&lines, 3)?;
        let [shim, raw, _oom] = edges.as_slice() else {
            return None;
        };
        return (image.read(*shim, 1)? == [0xc3]).then_some(*raw);
    }
    let lines = body(image, wrapper, 0x100)?;
    let expected = [
        "push rsi",
        "push rdi",
        "sub rsp,28h",
        "mov rsi,rcx",
        "test rdx,rdx",
        "JE",
        "mov rdi,rdx",
        "CALL",
        "mov rcx,rdi",
        "mov rdx,rsi",
        "CALL",
        "test rax,rax",
        "JNE",
        "mov rcx,rsi",
        "mov rdx,rdi",
        "CALL",
        "ud2",
        "mov rax,rsi",
        "add rsp,28h",
        "pop rdi",
        "pop rsi",
        "ret",
    ];
    if !shim(image, &lines, &expected)
        || lines[5].target != Some(lines[17].addr)
        || lines[12].target != Some(lines[18].addr)
    {
        return None;
    }
    // Original wrapper (align,size) becomes raw allocation (size,align).
    call(&lines[10])
}
fn allocator_identity(image: &Image<'_>, alloc: usize, free: usize) -> Option<(usize, usize)> {
    // The current allocation counter is checked inline. Require the exact
    // size/align forwarding, the common allocator and both counter views
    // shared by the independent Div and Box deallocation paths.
    // Official 2.0.101989 and 2.0.102170 allocator and deallocator bodies, the
    // same pair the native ready-image profiles pin. One build's pair is used.
    const BUILDS: [(&str, &str); 2] = [
        (
            "96dcfd2f9a7206b705eecc507e169138cfdb1451911bed497a27e775ab352fe2",
            "620bb6c8f541832442eb3cdc954c26efb43b20a0354aec38797d3a1fbd2d1f7e",
        ),
        (
            "608b20c3bd1625cc867c2a6aa2784b4ccc4ccc2d4ca877b2c0bf5305ed7fd1fd",
            "9b4adef2de7e725984b23f42a8801c9f5222c7d7ede26b7a97d9816cca77aab8",
        ),
    ];
    if let Some((a, free_digest)) = BUILDS.iter().find_map(|&(alloc_digest, free_digest)| {
        crate::native_layout_read::checked_body(image, alloc, 0x5d, alloc_digest)
            .map(|a| (a, free_digest))
    }) {
        let d = crate::native_layout_read::checked_body(image, free, 0x34, free_digest)?;
        let global = a[13].target?;
        let counter = a[5].target?;
        return (a[8].target == Some(counter)
            && a[19].target == Some(counter)
            && d[4].target == Some(global)
            && d[7].target == Some(counter)
            && d[10].target == counter.checked_add(8))
            .then_some((global, d[4].addr + 3));
    }
    let allocation = body(image, alloc, 0x100)?;
    let deallocation = body(image, free, 0x100)?;
    let alloc_expected = [
        "push rsi",
        "push rdi",
        "sub rsp,28h",
        "mov rdi,rdx",
        "mov rsi,rcx",
        "CALL",
        "test al,al",
        "JE",
        "LEA",
        "mov rdx,rdi",
        "mov r8,rsi",
        "CALL",
        "test rax,rax",
        "JNE",
        "LEA",
        "mov rdx,rsi",
        "CALL",
        "xor eax,eax",
        "add rsp,28h",
        "pop rdi",
        "pop rsi",
        "ret",
    ];
    let free_expected = [
        "push rsi",
        "sub rsp,20h",
        "mov rsi,rdx",
        "mov rdx,rcx",
        "LEA",
        "mov r9,rsi",
        "CALL",
        "COUNTER_LOAD",
        "test rax,rax",
        "JE",
        "COUNTER_SUB",
        "add rsp,20h",
        "pop rsi",
        "ret",
    ];
    if !shim(image, &allocation, &alloc_expected)
        || !shim(image, &deallocation, &free_expected)
        || allocation[7].target != Some(allocation[17].addr)
        || allocation[13].target != Some(allocation[18].addr)
        || deallocation[9].target != Some(deallocation[11].addr)
    {
        return None;
    }
    // Full prefixes preserve original size/align, and data/size/align respectively. The
    // verified native allocator backend is shared; there is exactly one deallocation call.
    let global = allocation[8].target?;
    let counter = allocation[14].target?;
    (deallocation[4].target == Some(global)
        && deallocation[7].target == Some(counter)
        && deallocation[10].target == counter.checked_add(8))
    .then_some((global, deallocation[4].addr + 3))
}
pub fn locate(
    image: &Image<'_>,
    gpui: &Gpui,
    div: &DivLayout,
    dismiss: Dismiss,
) -> Result<Proof, String> {
    if div
        .interactivity
        .checked_add(size_of::<usize>())
        .is_none_or(|end| end > div.size)
        || div.interactivity_size < dismiss.mouse_down_listeners.saturating_add(24)
    {
        return Err("owned mouse-down Div bounds changed".into());
    }
    let mut into = gpui.div_into_any;
    // A single forwarding thunk is permitted; do not decode adjacent leaf-function noise.
    if let Some(first) = image
        .read(into, 5)
        .and_then(|b| x86::disasm(b, into, 1).into_iter().next())
        && first.text.starts_with("jmp ")
        && first.len == 5
    {
        into = first
            .target
            .ok_or("owned mouse-down conversion thunk changed")?;
    }
    let conversion =
        body(image, into, 0x300).ok_or("owned mouse-down conversion bounds changed")?;
    let calls =
        direct_calls(&conversion, 12).ok_or("owned mouse-down conversion call count changed")?;
    let candidates = calls
        .into_iter()
        .filter_map(|candidate| {
            div_cleanup(image, candidate, div)
                .map(|(interactivity, free)| (candidate, interactivity, free))
        })
        .collect::<Vec<_>>();
    let [(div_drop, interactivity_drop, raw_deallocator)] = candidates.as_slice() else {
        return Err("owned mouse-down Div cleanup is ambiguous".into());
    };
    let drop_dispatch_slot = div_drop_dispatch(image, *div_drop)
        .ok_or("owned mouse-down Div guarded drop dispatch changed")?;
    let interactivity = body(image, *interactivity_drop, 0x1200)
        .ok_or("owned mouse-down Interactivity cleanup bounds changed")?;
    let field = format!("lea rcx,[rax+{:X}h]", dismiss.mouse_down_listeners);
    let candidates = interactivity
        .windows(9)
        .filter_map(|w| {
            (w[0].text == field
                && w[1].text == "mov [rbp-8],rcx"
                && w[3].text == "nop"
                && w[4].text == "mov edx,8"
                && w[5].text == "mov r8d,10h"
                && w[6].text == "mov rcx,[rbp-8]"
                && call(&w[7]).is_some())
            .then(|| call(&w[2]))
            .flatten()
        })
        .collect::<Vec<_>>();
    let [elements_drop] = candidates.as_slice() else {
        return Err("owned mouse-down Vec cleanup is ambiguous".into());
    };
    let (element_free, drop_dispatch_witness) =
        element_cleanup(image, *elements_drop, drop_dispatch_slot)
            .ok_or("owned mouse-down Box element/drop dispatch cleanup changed")?;
    if element_free != *raw_deallocator {
        return Err("owned mouse-down Box element cleanup changed".into());
    }
    let raw_allocator = raw_allocation(image, gpui.alloc_or_oom)
        .ok_or("owned mouse-down host allocation wrapper changed")?;
    let (allocator_global, deallocator_global_witness) =
        allocator_identity(image, raw_allocator, *raw_deallocator)
            .ok_or("owned mouse-down host allocation/deallocation identity changed")?;
    Ok(Proof {
        div_drop: *div_drop,
        interactivity_drop: *interactivity_drop,
        elements_drop: *elements_drop,
        raw_allocator,
        raw_deallocator: *raw_deallocator,
        allocator_global,
        deallocator_global_witness,
        drop_dispatch_slot,
        drop_dispatch_witness,
    })
}
