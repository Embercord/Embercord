//! Current Win32 mouse constructors. Immutable-image metadata only.
//! The payload ABI is corroborated by two down paths and an independent up path;
//! click-count ownership follows the native click tracker, including its stack spill.
use crate::{
    input_locators::{self, MouseLayout},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub layout: MouseLayout,
    pub down_constructor: usize,
    pub independent_down_constructor: usize,
    pub up_constructor: usize,
    pub click_tracker: usize,
    pub key_state_slot: usize,
    /// Displacement of the native down count's destination stack slot.
    pub count_store_witness: usize,
}
fn body(image: &Image<'_>, at: usize, maximum: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(at)?;
    if b.checked_sub(a)? > maximum {
        return None;
    }
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn has(b: &[Line], s: &str) -> bool {
    b.iter().any(|l| l.text == s)
}
fn all(b: &[Line], wanted: &[&str]) -> bool {
    wanted.iter().all(|s| has(b, s))
}
fn stack(text: &str) -> Option<i32> {
    let text = text.strip_prefix("[rbp")?.strip_suffix(']')?;
    if text.is_empty() {
        return Some(0);
    }
    let sign = match text.as_bytes().first()? {
        b'-' => -1,
        b'+' => 1,
        _ => return None,
    };
    Some(sign * i32::from_str_radix(text.get(1..)?.trim_end_matches('h'), 16).ok()?)
}
fn store(text: &str, value: &str) -> Option<i32> {
    stack(
        text.strip_prefix("mov ")?
            .strip_suffix(&format!(",{value}"))?,
    )
}
fn tagged(b: &[Line], tag: &str) -> Option<i32> {
    let mut slots = b
        .iter()
        .filter_map(|l| stack(l.text.strip_prefix("mov dword ptr ")?.strip_suffix(tag)?));
    let one = slots.next()?;
    slots.next().is_none().then_some(one)
}
fn position(b: &[Line]) -> Option<i32> {
    let mut slots = b
        .iter()
        .filter_map(|l| stack(l.text.strip_prefix("movlps ")?.strip_suffix(",xmm0")?));
    let one = slots.next()?;
    slots.next().is_none().then_some(one)
}
fn tracker(image: &Image<'_>, at: usize) -> bool {
    body(image, at, 0x100).is_some_and(|b| {
        all(
            &b,
            &[
                "mov esi,r9d",
                "mov ebp,r8d",
                "mov ebx,edx",
                "mov rdi,rcx",
                "movzx eax,byte ptr [rcx+38h]",
                "cmp cl,r8b",
                "sub r15d,ebp",
                "cmp eax,[rdi+30h]",
                "sub r14d,esi",
                "cmp eax,[rdi+34h]",
                "mov qword ptr [rdi+28h],1",
                "inc qword ptr [rdi+28h]",
                "mov [rdi+20h],ebp",
                "mov [rdi+24h],esi",
                "mov [rdi+38h],bl",
                "mov rax,[rdi+28h]",
            ],
        )
    })
}
fn tracker_call(image: &Image<'_>, b: &[Line]) -> Option<(usize, usize)> {
    let mut found = b.iter().enumerate().filter_map(|(i, l)| {
        if !l.text.starts_with("call ") || i == 0 || b[i - 1].text != "mov edx,ebx" {
            return None;
        }
        let target = l.target?;
        tracker(image, target).then_some((i, target))
    });
    let one = found.next()?;
    found.next().is_none().then_some(one)
}
fn sampled(b: &[Line], slot: usize) -> bool {
    // Both Windows keys must be sampled: right Win only if left Win was not down.
    all(
        b,
        &[
            "mov ecx,11h",
            "mov ecx,12h",
            "mov ecx,10h",
            "mov ecx,5Bh",
            "mov ecx,5Ch",
            "test ax,ax",
            "movzx eax,ax",
            "shr eax,0Fh",
            "shl eax,18h",
        ],
    ) && b
        .iter()
        .any(|l| l.text.starts_with("mov ") && l.target == Some(slot))
        && b.iter()
            .any(|l| l.text.starts_with("call qword ptr [") && l.target == Some(slot))
        && (has(b, "cvtdq2ps xmm0,xmm7")
            || all(
                b,
                &[
                    "pshuflw xmm0,xmm7,60h",
                    "psrad xmm0,10h",
                    "cvtdq2ps xmm0,xmm0",
                ],
            ))
        && all(b, &["movsldup xmm1,xmm6", "divps xmm0,xmm1"])
}
fn tracker_position(b: &[Line], call: usize) -> bool {
    if all(b, &["mov r8d,[rbp+20h]", "mov r9d,[rbp+24h]"]) {
        return true;
    }
    // The newer ordinary down frame reuses the translated point at +28h
    // for both the tracker input and the eventual event position.
    b[call.saturating_sub(5)..call]
        .iter()
        .map(|line| line.text.as_str())
        .eq([
            "mov r8d,[rbp+28h]",
            "mov r9d,[rbp+2Ch]",
            "lea rcx,[rsi+0D0h]",
            "mov byte ptr [rbp+37h],1",
            "mov edx,ebx",
        ])
        && b[..call].windows(2).any(|pair| {
            pair[0].text == "movq [rbp+28h],xmm0" && pair[1].text == "lea rdx,[rbp+28h]"
        })
        && b.get(call + 2)
            .is_some_and(|line| line.text == "movsd xmm7,[rbp+28h]")
}
fn primary(image: &Image<'_>, b: &[Line]) -> Option<(MouseLayout, usize, usize)> {
    if !all(
        b,
        &[
            "mov ebx,r8d",
            "cmp bl,2",
            "movzx ecx,r13w",
            "shr ecx,0Fh",
            "and r12d,8000h",
            "lea eax,[rax+r12*2]",
            "shr r15d,7",
            "and r15d,100h",
            "or r15d,eax",
            "or r15d,ecx",
            "lea rcx,[rsi+0D0h]",
        ],
    ) {
        return None;
    }
    let (call, click_tracker) = tracker_call(image, b)?;
    if !tracker_position(b, call) {
        return None;
    }
    // The tracker owns the count: RAX -> saved stack word -> RAX -> event count.
    let spill = store(&b.get(call + 1)?.text, "rax")?;
    let reload = format!("mov rax,[rbp+{spill:X}h]");
    let (index, _) = b
        .iter()
        .enumerate()
        .skip(call + 2)
        .find(|(_, l)| l.text == reload)?;
    let count = store(&b.get(index + 1)?.text, "rax")?;
    let count_store_witness = b[index + 1].addr + b[index + 1].len - 1;
    let tag = tagged(b, ",0Ah")?;
    let payload = tag + 8;
    let position = position(b)?;
    let button = b.iter().find_map(|l| store(&l.text, "bl"))?;
    let modifiers = b.iter().find_map(|l| store(&l.text, "r15d"))?;
    let tail = b
        .iter()
        .find_map(|l| stack(l.text.strip_prefix("mov word ptr ")?.strip_suffix(",0")?))?;
    if position != payload
        || count != payload + 8
        || button != payload + 16
        || modifiers != payload + 17
        || tail != payload + 21
    {
        return None;
    }
    Some((
        MouseLayout {
            position: 0,
            click_count: (count - payload) as usize,
            button: (button - payload) as usize,
            control: (modifiers - payload) as usize,
            alt: (modifiers + 1 - payload) as usize,
            shift: (modifiers + 2 - payload) as usize,
            platform: (modifiers + 3 - payload) as usize,
            function: (tail - payload) as usize,
            first_mouse: (tail + 1 - payload) as usize,
            bytes: 24,
        },
        click_tracker,
        count_store_witness,
    ))
}
fn independent(image: &Image<'_>, b: &[Line], layout: MouseLayout, click_tracker: usize) -> bool {
    if !all(
        b,
        &[
            "mov ebx,r8d",
            "movzx ecx,r15w",
            "shr ecx,0Fh",
            "and r14d,8000h",
            "lea eax,[rax+r14*2]",
            "shr esi,7",
            "and esi,100h",
            "or esi,eax",
            "or esi,ecx",
            "movsx r8d,si",
            "mov r9d,esi",
            "sar r9d,10h",
            "lea rcx,[r13+0D0h]",
        ],
    ) {
        return false;
    }
    let Some((call, target)) = tracker_call(image, b) else {
        return false;
    };
    if target != click_tracker || b.get(call + 2).is_none_or(|l| l.text != "mov rdi,rax") {
        return false;
    }
    let Some(tag) = tagged(b, ",0Ah") else {
        return false;
    };
    let payload = tag + 8;
    position(b) == Some(payload + layout.position as i32)
        && b.iter()
            .any(|l| store(&l.text, "rdi") == Some(payload + layout.click_count as i32))
        && b.iter()
            .any(|l| store(&l.text, "bl") == Some(payload + layout.button as i32))
        && b.iter()
            .any(|l| store(&l.text, "esi") == Some(payload + layout.control as i32))
        && b.iter().any(|l| {
            stack(
                l.text
                    .strip_prefix("mov word ptr ")
                    .unwrap_or("")
                    .strip_suffix(",0")
                    .unwrap_or(""),
            ) == Some(payload + layout.function as i32)
        })
}
fn up(b: &[Line], layout: MouseLayout) -> bool {
    if !all(
        b,
        &[
            "mov r14d,r8d",
            "movzx ecx,r13w",
            "shr ecx,0Fh",
            "and r12d,8000h",
            "lea eax,[rax+r12*2]",
            "shr r15d,7",
            "and r15d,100h",
            "or r15d,eax",
            "or r15d,ecx",
            "cmp r14b,2",
        ],
    ) {
        return false;
    }
    let Some(tag) = tagged(b, ",0Bh") else {
        return false;
    };
    let payload = tag + 8;
    position(b) == Some(payload + layout.position as i32)
        && b.iter().any(|l| {
            stack(
                l.text
                    .strip_prefix("mov qword ptr ")
                    .unwrap_or("")
                    .strip_suffix(",1")
                    .unwrap_or(""),
            ) == Some(payload + layout.click_count as i32)
        })
        && b.iter()
            .any(|l| store(&l.text, "r14b") == Some(payload + layout.button as i32))
        && b.iter()
            .any(|l| store(&l.text, "r15d") == Some(payload + layout.control as i32))
        && b.iter().any(|l| {
            stack(
                l.text
                    .strip_prefix("mov byte ptr ")
                    .unwrap_or("")
                    .strip_suffix(",0")
                    .unwrap_or(""),
            ) == Some(payload + layout.function as i32)
        })
}
pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<Metadata, String> {
    let key_state_slot = input_locators::import_slot(image, "user32.dll", "GetKeyState")?;
    let mut functions = image
        .code_refs(key_state_slot..key_state_slot + 1)
        .into_iter()
        .map(|r| r.function)
        .collect::<Vec<_>>();
    functions.sort_unstable();
    functions.dedup();
    let mut candidates = Vec::new();
    for at in &functions {
        let Some(b) = body(image, *at, 0x600) else {
            continue;
        };
        if !sampled(&b, key_state_slot) {
            continue;
        }
        if let Some((layout, click_tracker, count_store_witness)) = primary(image, &b) {
            candidates.push((*at, layout, click_tracker, count_store_witness));
        }
    }
    let [(down_constructor, layout, click_tracker, count_store_witness)] = candidates.as_slice()
    else {
        return Err(format!(
            "current native mouse down has {} validated constructors",
            candidates.len()
        ));
    };
    let mut independent_down = Vec::new();
    let mut ups = Vec::new();
    for at in functions {
        if at == *down_constructor {
            continue;
        }
        let Some(b) = body(image, at, 0x600) else {
            continue;
        };
        if !sampled(&b, key_state_slot) {
            continue;
        }
        if independent(image, &b, *layout, *click_tracker) {
            independent_down.push(at);
        }
        if up(&b, *layout) {
            ups.push(at);
        }
    }
    let ([independent_down_constructor], [up_constructor]) =
        (independent_down.as_slice(), ups.as_slice())
    else {
        return Err(format!(
            "current native mouse has {} independent down / {} up witnesses",
            independent_down.len(),
            ups.len()
        ));
    };
    Ok(Metadata {
        layout: *layout,
        down_constructor: *down_constructor,
        independent_down_constructor: *independent_down_constructor,
        up_constructor: *up_constructor,
        click_tracker: *click_tracker,
        key_state_slot,
        count_store_witness: *count_store_witness,
    })
}
