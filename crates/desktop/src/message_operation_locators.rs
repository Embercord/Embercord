//! Native operation ABI and immediate-delete proof; discovery never invokes an operation.
use serde::{Deserialize, Serialize};
use crate::message_action_locators::{Actions, Store};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
#[path = "message_operation_locators/compact_editor.rs"]
pub(super) mod compact_editor;
#[derive(Debug)]
pub struct Symbols {
    pub reply: usize,
    pub edit: usize,
    pub delete: usize,
    pub edit_allowed: usize,
    pub false_service: usize,
    pub message_clone: usize,
    pub delete_immediate: bool,
    pub edit_component_flag: u64,
    pub raw_edit: RawEdit,
}
#[derive(Debug)]
pub struct RawEdit {
    pub factory: usize,
    pub settings: usize,
    pub settings_clone: usize,
    pub settings_drop: usize,
    pub configure: usize,
    pub initialize: usize,
    pub focus: usize,
    pub string_drop: usize,
    pub editor_type: [u64; 2],
    pub subscribe: usize,
    pub subscription: usize,
    pub subscription_drop: usize,
    pub write: usize,
    pub write_location: usize,
    pub tuple_drop: usize,
    pub focused: usize,
    pub notify: usize,
    pub refresh: usize,
    pub editor_drop: usize,
    pub editor_clone: usize,
    pub begin_clear: usize,
    pub needs_notify: usize,
    pub context_notify: usize,
    pub followup: usize,
}
/// The owned editor identity/subscription subset. This is not a callable RawEdit adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EditorSubscriptionFacts {
    pub factory: usize,
    pub subscribe: usize,
    pub editor_type: [u64; 2],
    pub editor_drop: usize,
}
fn sub_number(text: &str) -> Option<usize> {
    usize::from_str_radix(text.trim_end_matches('h'), 16).ok()
}
fn sub_field(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    sub_number(text.strip_prefix(prefix)?.strip_suffix(suffix)?)
}
fn sub_hex(value: usize) -> String {
    let value = format!("{value:X}");
    format!(
        "{}{}h",
        if value.as_bytes()[0].is_ascii_alphabetic() {
            "0"
        } else {
            ""
        },
        value
    )
}
fn sub_body(image: &Image<'_>, at: usize, bound: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(at)?;
    if a != at || b.checked_sub(a)? > bound {
        return None;
    }
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn sub_calls(code: &[Line]) -> impl Iterator<Item = usize> + '_ {
    code.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
}
fn sub_id(image: &Image<'_>, address: usize) -> Option<[u64; 2]> {
    let bytes = image.read(address, 16)?;
    Some([
        u64::from_le_bytes(bytes[..8].try_into().ok()?),
        u64::from_le_bytes(bytes[8..].try_into().ok()?),
    ])
}
fn sub_weak_clone(image: &Image<'_>, at: usize) -> bool {
    let Some(bytes) = image.read(at, 48) else {
        return false;
    };
    let code = x86::disasm(bytes, at, usize::MAX);
    [
        "movsd xmm0,[rdx]",
        "mov rax,[rdx+8]",
        "lock inc qword ptr [rax+8]",
        "movlps [rcx],xmm0",
        "movups xmm0,[rdx+10h]",
        "movups [rcx+10h],xmm0",
        "mov [rcx+8],rax",
        "mov rax,rcx",
    ]
    .iter()
    .all(|s| has(&code, s))
}
fn sub_candidate(
    scan: &ReferenceScan<'_, '_>,
    constructor: usize,
    source: usize,
) -> Option<EditorSubscriptionFacts> {
    const NAME: &[u8] = b"mana_gpui::components::rich_text::state::RichTextState";
    let code = sub_body(scan, constructor, 16 * 1024)?;
    // Incoming Context and Window remain distinct, and the model factory receives App=[Context].
    if !has(&code, "mov r14,r9") || !has(&code, "mov r13,r8") {
        return None;
    }
    let named = code
        .iter()
        .position(|l| l.target == Some(source) && l.text.starts_with("lea r8,["))?;
    if code.get(named + 1)?.text != "push 36h"
        || code.get(named + 2)?.text != "pop r9"
        || code.get(named + 3)?.text != "mov rcx,r13"
        || code.get(named + 4)?.text != "mov rdx,r14"
        || !code.get(named + 5)?.text.starts_with("call ")
        || named < 3
    {
        return None;
    }
    let table = code[named - 3].target?;
    if !code[named - 3].text.starts_with("lea rax,[")
        || code[named - 2].text != "mov [rsp+28h],rax"
        || code[named - 1].text != "mov [rsp+20h],rbx"
        || scan.read_usize(table) != Some(0)
        || scan.read_usize(table + 8) != Some(24)
        || scan.read_usize(table + 16) != Some(8)
    {
        return None;
    }
    let typed = sub_body(scan, scan.read_usize(table + 32)?, 1024)?;
    if !has(&typed, "mov rax,[r8+18h]")
        || !has(&typed, "pmovmskb eax,xmm0")
        || !has(&typed, "cmp eax,0FFFFh")
    {
        return None;
    }
    let id_address = typed
        .iter()
        .find(|l| l.text.starts_with("pcmpeqb xmm0,["))?
        .target?;
    let editor_type = sub_id(scan, id_address)?;
    let weak_clones: Vec<_> = sub_calls(&typed)
        .filter(|&f| sub_weak_clone(scan, f))
        .collect();
    let [weak_clone] = weak_clones.as_slice() else {
        return None;
    };
    let entity = code[..named]
        .iter()
        .rev()
        .find_map(|l| sub_field(&l.text, "lea r14,[rbp+", "]"))?;
    let model_lea = format!("lea rcx,[rbp+{}]", sub_hex(entity));
    let factory_at = code[..named].windows(4).position(|w| {
        w[0].text == "mov rdx,[r14]"
            && w[1].text == model_lea
            && w[2].text == "mov r8,r13"
            && w[3].text.starts_with("call ")
    })? + 3;
    let factory = code[factory_at].target?;
    let factory_code = sub_body(scan, factory, 2048)?;
    if !has(&factory_code, "mov rsi,r8")
        || !has(&factory_code, "mov rbx,rcx")
        || !has(&factory_code, "inc qword ptr [rdx+5E8h]")
        || !has(&factory_code, "movups [rbx+10h],xmm1")
        || !has(&factory_code, "movups [rbx],xmm0")
        || !has(&factory_code, "mov ecx,5D0h")
        || !sub_calls(&factory_code).any(|f| f == *weak_clone)
    {
        return None;
    }
    let map = factory_code
        .iter()
        .find_map(|l| sub_field(&l.text, "lea r14,[rdx+", "]"))?;
    let mut reserve_matches = 0;
    for reserve in sub_calls(&factory_code) {
        let Some(reserve) = sub_body(scan, reserve, 256) else {
            continue;
        };
        if !has(&reserve, "mov [rsi],ebx")
            || !has(&reserve, "mov [rsi+4],r14d")
            || !has(&reserve, "mov [rsi+8],rax")
            || !has(&reserve, "movups [rsi+10h],xmm0")
        {
            continue;
        }
        let Some(map_field) = reserve
            .iter()
            .find_map(|l| sub_field(&l.text, "mov rbx,[rdx+", "]"))
        else {
            continue;
        };
        if map.checked_add(map_field)? == 0
            || !has(&reserve, &format!("add rdi,{}", sub_hex(map_field)))
        {
            return None;
        }
        if !reserve.iter().any(|l| {
            l.text.starts_with("movups xmm0,[")
                && l.target.and_then(|a| sub_id(scan, a)) == Some(editor_type)
        }) {
            continue;
        }
        reserve_matches += 1;
    }
    if reserve_matches != 1 {
        return None;
    }
    // The local Entity from that exact factory is the typed update's model and binder emitter.
    let model_move = code[..named]
        .iter()
        .rposition(|l| l.text == format!("lea r14,[rbp+{}]", sub_hex(entity)))?;
    if factory_at + 1 >= model_move {
        return None;
    }
    let context = code[factory_at + 1..model_move]
        .iter()
        .find_map(|l| sub_field(&l.text, "mov [rbp+", "],r14"))?;
    let window = code[factory_at + 1..model_move]
        .iter()
        .find_map(|l| sub_field(&l.text, "mov [rbp+", "],r13"))?;
    let bind_at = code[named + 6..].windows(6).position(|w| {
        w[1].text == format!("lea rdx,[rbp+{}]", sub_hex(entity))
            && w[2].text == format!("mov rcx,[rbp+{}]", sub_hex(context))
            && w[3].text == format!("mov r8,[rbp+{}]", sub_hex(window))
            && w[4].text == "mov r9,rsi"
            && w[5].text.starts_with("call ")
    })? + named
        + 11;
    let subscribe = code[bind_at].target?;
    let binder = sub_body(scan, subscribe, 512)?;
    if !has(&binder, "mov rsi,r9")
        || !has(&binder, "mov rdi,r8")
        || !has(&binder, "mov rbx,rcx")
        || !sub_calls(&binder).any(|f| f == *weak_clone)
        || !has(&binder, "mov r9d,[rdi+3780h]")
        || !has(&binder, "mov eax,[rdi+3784h]")
        || !has(&binder, "mov [rsp+20h],eax")
        || !has(&binder, "push 50h")
        || !has(&binder, "mov rcx,rbx")
        || !has(&binder, "mov edx,r14d")
        || !has(&binder, "mov r8d,r15d")
    {
        return None;
    }
    let captures = [
        "movups xmm0,[rbp+8]",
        "movups xmm1,[rbp+18h]",
        "movups [rbp-30h],xmm1",
        "movups [rbp-40h],xmm0",
        "movups xmm0,[rbp+28h]",
        "movups [rbp-20h],xmm0",
        "movups xmm0,[rbp+38h]",
        "movups [rbp-10h],xmm0",
        "mov [rbp-50h],rsi",
        "mov [rbp-48h],rax",
    ];
    if !binder
        .windows(captures.len())
        .any(|w| w.iter().zip(captures).all(|(l, s)| l.text == s))
        || !binder.windows(5).any(|w| {
            w[0].text == "push 8"
                && w[1].text == "pop rcx"
                && w[2].text == "push 50h"
                && w[3].text == "pop rdx"
                && w[4].text.starts_with("call ")
        })
        || !binder.windows(5).any(|w| {
            w[0].text == "mov rsi,r9"
                && w[1].text == "mov rdi,r8"
                && w[2].text == "mov rbx,rcx"
                && w[3].text == "lea rcx,[rbp+28h]"
                && w[4].target == Some(*weak_clone)
        })
        || ![
            "mov edx,[rbx+8]",
            "mov r8d,[rbx+0Ch]",
            "mov rax,[rbx+10h]",
            "lock inc qword ptr [rax+8]",
            "lea rcx,[rbx+18h]",
            "movups xmm0,[rcx]",
            "movups [rcx+8],xmm0",
            "mov [rcx-8],edx",
            "mov [rcx-4],r8d",
            "mov [rcx],rax",
        ]
        .iter()
        .all(|s| has(&binder, s))
    {
        return None;
    }
    let native: Vec<_> = sub_calls(&binder)
        .filter(|&f| {
            sub_body(scan, f, 256).is_some_and(|b| {
                has(&b, "lea rdx,[rcx+410h]")
                    && has(&b, "mov [rsp+20h],r9")
                    && has(&b, "mov rax,rdi")
                    && has(&b, "mov rdx,rbx")
                    && has(&b, "mov eax,r8d")
                    && has(&b, "mov r8d,edx")
                    && has(&b, "mov r9d,eax")
            })
        })
        .collect();
    if native.len() != 1 || sub_calls(&binder).last() != native.first().copied() {
        return None;
    }
    // The Box80 is exactly prefix16 + owner Weak32 + model Weak32; native drop proves both slots.
    let mut capture = None;
    for line in binder.iter().filter(|l| l.text.starts_with("lea rax,[")) {
        let Some(table) = line.target else { continue };
        if scan.read_usize(table + 8) != Some(80) || scan.read_usize(table + 16) != Some(8) {
            continue;
        }
        let drop = sub_body(scan, scan.read_usize(table)?, 128)?;
        let drops: Vec<_> = sub_calls(&drop)
            .chain(
                drop.iter()
                    .filter(|l| l.text.starts_with("jmp "))
                    .filter_map(|l| l.target),
            )
            .collect();
        let [a, b] = drops.as_slice() else { continue };
        if a != b
            || !sub_calls(&typed).any(|f| f == *a)
            || !has(&drop, "add rcx,18h")
            || !has(&drop, "add rcx,38h")
        {
            continue;
        }
        let invoke_address = scan.read_usize(table + 32)?;
        let invoke = sub_body(scan, invoke_address, 128)?;
        let once = sub_body(scan, scan.read_usize(table + 24)?, 128)?;
        if sub_calls(&once).collect::<Vec<_>>() != [invoke_address, scan.read_usize(table)?]
            || !has(&once, "mov [rbp-8],rcx")
            || !has(&once, "mov rcx,[rbp-8]")
            || !has(&once, "mov ebx,eax")
            || !has(&once, "mov eax,ebx")
        {
            continue;
        }
        if !has(&invoke, "lea r10,[rcx+10h]") || !has(&invoke, "lea rdx,[rcx+30h]") {
            continue;
        }
        capture = Some(*a);
    }
    let weak_drop = capture?;
    // Both registers of the owning native subscription result are saved before dropping the old
    // three-word Option, then published under tag1 in that SAME source-owned ChatPane field.
    let result_a = sub_field(&code.get(bind_at + 1)?.text, "mov [rbp+", "],rax")?;
    let result_b = sub_field(&code.get(bind_at + 2)?.text, "mov [rbp+", "],rdx")?;
    let slot = sub_field(&code.get(bind_at + 4)?.text, "lea rcx,[rax+", "]")?;
    let old_drop = code.get(bind_at + 5)?.target?;
    let old = x86::disasm(scan.read(old_drop, 16)?, old_drop, usize::MAX);
    if !has(&old, "cmp byte ptr [rcx],0")
        || !has(&old, "add rcx,8")
        || !has(&code, &format!("mov qword ptr [rsi+{}],1", sub_hex(slot)))
        || !has(&code, &format!("mov rax,[rbp+{}]", sub_hex(result_a)))
        || !has(&code, &format!("mov rax,[rbp+{}]", sub_hex(result_b)))
        || !has(&code, &format!("mov [rsi+{}],rax", sub_hex(slot + 8)))
        || !has(&code, &format!("mov [rsi+{}],rax", sub_hex(slot + 16)))
    {
        return None;
    }
    let mut entity_drops = Vec::new();
    for (index, line) in code
        .iter()
        .enumerate()
        .skip(bind_at + 6)
        .filter(|(_, l)| l.text.starts_with("call "))
    {
        let Some(tuple_drop) = line.target else {
            continue;
        };
        let tuple = x86::disasm(scan.read(tuple_drop, 16)?, tuple_drop, usize::MAX);
        if !has(&tuple, "cmp dword ptr [rcx+8],0") || !has(&tuple, "add rcx,8") {
            continue;
        }
        let Some(editor_drop) = tuple
            .iter()
            .find(|l| l.text.starts_with("jmp "))
            .and_then(|l| l.target)
        else {
            continue;
        };
        let drop = sub_body(scan, editor_drop, 128)?;
        if !has(&drop, "add rcx,8")
            || !drop
                .iter()
                .any(|l| l.text.starts_with("jmp ") && l.target == Some(weak_drop))
        {
            continue;
        }
        let strong = sub_calls(&drop)
            .next()
            .and_then(|f| sub_body(scan, f, 1024))?;
        if !has(&strong, "mov rdi,[rcx+8]")
            || !has(&strong, "mov ebx,[rsi+4]")
            || !has(&strong, "mov esi,[rsi]")
            || !has(&strong, "lock xadd [rax],rcx")
        {
            continue;
        }
        if !code[index.saturating_sub(3)..index]
            .iter()
            .any(|l| l.text == "mov rcx,rax")
            || !has(&code[index + 1..], "mov [rcx+20h],rax")
            || !has(&code[index + 1..], "movups [rcx+10h],xmm1")
            || !has(&code[index + 1..], "movups [rcx],xmm0")
            || !has(&code[index + 1..], "inc qword ptr [rax]")
        {
            continue;
        }
        if !code[bind_at + 6..index].windows(2).any(|w| {
            w[0].text == format!("movups xmm0,[rbp+{}]", sub_hex(entity))
                && w[1].text == format!("movups xmm1,[rbp+{}]", sub_hex(entity + 16))
        }) {
            continue;
        }
        entity_drops.push(editor_drop);
    }
    entity_drops.sort_unstable();
    entity_drops.dedup();
    let [editor_drop] = entity_drops.as_slice() else {
        return None;
    };
    if scan.read(source, NAME.len()) != Some(NAME) {
        return None;
    }
    Some(EditorSubscriptionFacts {
        factory,
        subscribe,
        editor_type,
        editor_drop: *editor_drop,
    })
}
/// Find the authoritative current source-owned inline editor graph. No native calls or hooks.
/// A successful subset proof never satisfies the remaining RawEdit operation/layout gates.
pub fn locate_official_editor_subscription(
    scan: &ReferenceScan<'_, '_>,
) -> Result<EditorSubscriptionFacts, String> {
    if let Some(editor) = compact_editor::locate(scan) {
        return Ok(editor.subscription);
    }
    const NAME: &[u8] = b"mana_gpui::components::rich_text::state::RichTextState";
    let mut choices = Vec::new();
    for source in scan.find_bytes(NAME) {
        for reference in scan.code_refs(source..source + 1) {
            if let Some(facts) = sub_candidate(scan, reference.function, source) {
                choices.push(facts)
            }
        }
    }
    choices.sort_unstable_by_key(|f| (f.factory, f.subscribe, f.editor_drop));
    choices.dedup();
    match choices.as_slice() {
        [facts] => Ok(*facts),
        _ => Err(format!(
            "official editor subscription: expected one source-owned graph, found {}",
            choices.len()
        )),
    }
}
fn validate_ready_subscription(scan: &ReferenceScan<'_, '_>, raw: &RawEdit) -> Result<(), String> {
    let factory =
        sub_body(scan, raw.factory, 2048).ok_or("editor subscription factory unavailable")?;
    if !has(&factory, "inc qword ptr [rdx+5E8h]") {
        return Ok(());
    } // Legacy RawEdit has its own complete proof.
    let proved = locate_official_editor_subscription(scan)?;
    if (raw.factory, raw.subscribe, raw.editor_type, raw.editor_drop)
        != (
            proved.factory,
            proved.subscribe,
            proved.editor_type,
            proved.editor_drop,
        )
    {
        return Err("complete RawEdit disagrees with source-owned official subscription".into());
    }
    Ok(())
}

fn body(image: &Image<'_>, at: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(at)?;
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn has(lines: &[Line], s: &str) -> bool {
    lines.iter().any(|l| l.text == s)
}
fn after_call(lines: &[Line], needle: &str) -> Option<usize> {
    let at = lines.iter().position(|l| l.text == needle)?;
    lines[at + 1..]
        .iter()
        .take(5)
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
}
pub fn locate(image: &Image<'_>, a: &Actions, store: &Store) -> Result<Symbols, String> {
    locate_scanned(&ReferenceScan::legacy(image), a, store)
}
pub fn locate_scanned(
    image: &ReferenceScan<'_, '_>,
    a: &Actions,
    store: &Store,
) -> Result<Symbols, String> {
    let reply = body(image, a.reply).ok_or("native reply body")?;
    if ![
        "mov ebp,r9d",
        "mov r13d,r8d",
        "mov r12,rdx",
        "mov rbx,rcx",
        "mov r15,[rsp+5E8h]",
        "mov rsi,[rsp+5E0h]",
        "mov [r14+20h],r12",
        "mov [r14+28h],rsi",
        "mov [r14+30h],r13b",
        "mov [r14+31h],bpl",
    ]
    .iter()
    .all(|s| has(&reply, s))
    {
        return Err("native reply explicit IDs/mention/window/context ABI changed".into());
    }
    let edit = body(image, a.edit).ok_or("native edit body")?;
    if ![
        "mov rbx,r9",
        "mov r13,r8",
        "mov r15,rdx",
        "mov [rbp+558h],rcx",
        "mov rdx,r14",
        "mov r8,r15",
        "mov r9,r12",
        "mov ecx,2A0h",
        "rep movsb [rdi],[rsi]",
    ]
    .iter()
    .all(|s| has(&edit, s))
    {
        return Err("native edit owned message/window/context ABI changed".into());
    }
    let edit_allowed =
        after_call(&edit, "lea rdx,[rbp-50h]").ok_or("native edit eligibility call")?;
    let allowed = body(image, edit_allowed).ok_or("native edit eligibility body")?;
    if ![
        "mov rsi,rdx",
        "mov rdi,rcx",
        "mov r8d,eax",
        "mov rcx,rdi",
        "mov rdx,rsi",
    ]
    .iter()
    .all(|s| has(&allowed, s))
    {
        return Err("native edit eligibility Store/Message ABI changed".into());
    }
    let edit_component_flag = edit_text_guard(image, &edit)?;
    let raw_edit = raw_editor(image, &edit)?;
    validate_ready_subscription(image, &raw_edit)?;
    let delete = body(image, a.delete).ok_or("native delete body")?;
    if ![
        "mov rbx,r8",
        "mov r14,rdx",
        "mov rdi,rcx",
        "mov rsi,[rsp+400h]",
    ]
    .iter()
    .all(|s| has(&delete, s))
    {
        return Err("native delete channel/message/context ABI changed".into());
    }
    let at = delete
        .iter()
        .position(|l| l.text == "test r9b,r9b")
        .ok_or("native delete confirmation bool")?;
    let jump = delete
        .get(at + 1)
        .filter(|l| l.text.starts_with("je "))
        .and_then(|l| l.target)
        .ok_or("native false-mode delete branch")?;
    let start = delete
        .iter()
        .position(|l| l.addr == jump)
        .ok_or("native false-mode delete target")?;
    let tail = &delete[start..];
    if !["mov rcx,rdi", "mov rdx,r14", "mov r8,rbx", "mov r9,rsi"]
        .iter()
        .all(|s| has(tail, s))
    {
        return Err("native false-mode delete argument forwarding changed".into());
    }
    let false_service = tail
        .iter()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or("native false-mode delete service")?;
    // True constructs a retained task environment; false reaches the Workspace delegate above.
    let direct = &delete[at + 2..start];
    if ![
        "lock inc qword ptr [rax]",
        "mov [r8+8],r14",
        "mov [r8+10h],rbx",
        "mov byte ptr [r8+310h],0",
    ]
    .iter()
    .all(|s| has(direct, s))
        || direct
            .iter()
            .filter(|l| l.text.starts_with("call "))
            .count()
            < 5
    {
        return Err("native direct-delete ownership branch changed".into());
    }
    immediate_delete(image, a.delete, direct)?;
    // The snapshot wrapper's fresh getter reaches the same native full Message clone. Derive that
    // clone for future owned-Store Message operations without treating rendered data as membership.
    let fresh = x86::disasm(
        image
            .read(store.fresh, 0x30)
            .ok_or("native snapshot wrapper")?,
        store.fresh,
        10,
    );
    let get = fresh
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or("native snapshot getter")?;
    let getter = body(image, get).ok_or("native snapshot getter body")?;
    let mut clones = getter
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .filter(|&f| {
            body(image, f).is_some_and(|b| {
                has(&b, "mov rdi,rdx")
                    && has(&b, "mov rsi,rcx")
                    && has(&b, "movups xmm7,[rdx+1D8h]")
                    && has(&b, "lock inc qword ptr [rax]")
            })
        })
        .collect::<Vec<_>>();
    clones.sort_unstable();
    clones.dedup();
    let [message_clone] = clones.as_slice() else {
        return Err("native full Message clone ambiguous".into());
    };
    Ok(Symbols {
        reply: a.reply,
        edit: a.edit,
        delete: a.delete,
        edit_allowed,
        false_service,
        message_clone: *message_clone,
        delete_immediate: true,
        edit_component_flag,
        raw_edit,
    })
}

fn raw_editor(image: &Image<'_>, edit: &[Line]) -> Result<RawEdit, String> {
    let calls = edit
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect::<Vec<_>>();
    let factory = calls
        .iter()
        .copied()
        .find(|&f| {
            body(image, f).is_some_and(|b| {
                has(&b, "inc qword ptr [rdx+5D8h]")
                    && has(&b, "movups [rbx+10h],xmm1")
                    && has(&b, "movups [rbx],xmm0")
            })
        })
        .ok_or("native RichTextState owning factory changed")?;
    let factory_at = calls.iter().position(|&f| f == factory).unwrap();
    let [settings, settings_clone, configure, settings_drop] = calls
        .get(factory_at + 1..factory_at + 5)
        .ok_or("native editor configuration sequence changed")?
    else {
        unreachable!()
    };
    // Same cloned48-byte local is forwarded into configuration and dropped afterwards. It is
    // borrowed by configure, not a large indirect-by-value ownership transfer.
    let clone_at = edit
        .iter()
        .position(|l| l.target == Some(*settings_clone) && l.text.starts_with("call "))
        .ok_or("settings clone call")?;
    let configure_at = edit
        .iter()
        .position(|l| l.target == Some(*configure) && l.text.starts_with("call "))
        .ok_or("settings configure call")?;
    let drop_at = edit
        .iter()
        .position(|l| l.target == Some(*settings_drop) && l.text.starts_with("call "))
        .ok_or("settings drop call")?;
    if !(clone_at < configure_at && configure_at < drop_at)
        || !edit[clone_at.saturating_sub(3)..clone_at]
            .iter()
            .any(|l| l.text == "mov rcx,rdi")
        || !edit[configure_at.saturating_sub(5)..configure_at]
            .iter()
            .any(|l| l.text == "mov r9,rdi")
        || !edit[drop_at.saturating_sub(3)..drop_at]
            .iter()
            .any(|l| l.text == "mov rcx,rdi")
    {
        return Err("native editor cloned-settings borrow/drop forwarding changed".into());
    }
    let config = x86::disasm(
        image.read(*configure, 48).ok_or("editor configure")?,
        *configure,
        usize::MAX,
    );
    if !has(&config, "and qword ptr [rsp+28h],0") || !has(&config, "mov byte ptr [rsp+20h],1") {
        return Err("native editor channel/settings configuration ABI changed".into());
    }
    let mut callbacks = Vec::new();
    for table in edit
        .iter()
        .filter(|l| l.text.starts_with("lea rax,["))
        .filter_map(|l| l.target)
    {
        if image.read_usize(table) != Some(0)
            || image.read_usize(table + 8) != Some(24)
            || image.read_usize(table + 16) != Some(8)
        {
            continue;
        }
        let Some(callback) = image.read_usize(table + 32).and_then(|f| body(image, f)) else {
            continue;
        };
        let c = callback
            .iter()
            .filter(|l| l.text.starts_with("call "))
            .filter_map(|l| l.target)
            .filter(|&f| image.is_code(f))
            .collect::<Vec<_>>();
        if let Some(at) = c.iter().position(|&target| {
            body(image, target).is_some_and(|b| has(&b, "test byte ptr [rdx+201h],80h"))
        }) {
            let Some((&initialize, &focus)) = c.get(at + 1).zip(c.get(at + 2)) else {
                continue;
            };
            let type_at = callback
                .iter()
                .find(|l| l.text.starts_with("pcmpeqb xmm0,["))
                .and_then(|l| l.target)
                .ok_or("native editor TypeId")?;
            let bytes = image
                .read(type_at, 16)
                .ok_or("native editor TypeId bytes")?;
            let id = [
                u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                u64::from_le_bytes(bytes[8..].try_into().unwrap()),
            ];
            callbacks.push((initialize, focus, id));
        }
    }
    callbacks.sort_unstable();
    callbacks.dedup();
    let [(initialize, focus, editor_type)] = callbacks.as_slice() else {
        return Err("native raw editor initialization callback changed".into());
    };
    let init = body(image, *initialize).ok_or("native raw editor initializer")?;
    if !has(&init, "mov rax,[rbp-20h]")
        || !has(&init, "movups xmm0,[rax]")
        || !has(&init, "mov r8,[rax+10h]")
    {
        return Err("native editor owned String argument changed".into());
    }
    let string_drop = after_call(&init, "mov byte ptr [rbp-9],0")
        .filter(|&f| {
            image.read(f, 16).is_some_and(|b| {
                let d = x86::disasm(b, f, 3);
                has(&d, "mov edx,1") && has(&d, "mov r8d,1")
            })
        })
        .ok_or("native editor String drop changed")?;
    let focus_body = x86::disasm(
        image.read(*focus, 18).ok_or("editor focus")?,
        *focus,
        usize::MAX,
    );
    if !has(&focus_body, "mov rax,rdx")
        || !has(&focus_body, "lea rdx,[rcx+208h]")
        || !has(&focus_body, "mov rcx,rax")
    {
        return Err("native editor focus ABI changed".into());
    }
    let sub_at = edit
        .iter()
        .position(|l| l.text == "mov [rsi+610h],rax")
        .ok_or("native editor subscription assignment")?;
    let before = &edit[..sub_at];
    let native_calls = before
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .rev()
        .take(2)
        .collect::<Vec<_>>();
    let [subscription_drop, subscribe] = native_calls.as_slice() else {
        return Err("native editor subscription ownership sequence changed".into());
    };
    if !has(before, "mov qword ptr [rsi+608h],1")
        || !has(edit, "mov [rsi+618h],rax")
        || image.read(*subscription_drop, 3) != Some(&[0x80, 0x39, 0])
    {
        return Err("native editor subscription layout/drop changed".into());
    }
    let write_at = edit
        .iter()
        .position(|l| l.text.starts_with("add rax,") && l.text.ends_with("1750h"))
        .ok_or("native editor tuple publication")?;
    let write = edit[..write_at]
        .iter()
        .rev()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or("native editor RefMut")?;
    let write_location = edit[..write_at]
        .iter()
        .rev()
        .find(|l| l.text.starts_with("lea rdx,["))
        .and_then(|l| l.target)
        .ok_or("native editor RefMut Location")?;
    let w = x86::disasm(
        image.read(write, 26).ok_or("RefMut body")?,
        write,
        usize::MAX,
    );
    if !has(&w, "cmp qword ptr [rcx],0")
        || !has(&w, "or qword ptr [rcx],0FFFFFFFFFFFFFFFFh")
        || !has(&w, "lea rax,[rcx+8]")
        || !has(&w, "mov rdx,rcx")
    {
        return Err("native editor RefMut ownership changed".into());
    }
    let after = &edit[write_at + 1..];
    let tuple_drop = after
        .iter()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or("native editor old tuple drop")?;
    let tuple_body = x86::disasm(
        image
            .read(tuple_drop, 16)
            .ok_or("native editor tuple destructor")?,
        tuple_drop,
        usize::MAX,
    );
    let editor_drop = tuple_body
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or("native editor Entity destructor")?;
    if !has(&tuple_body, "cmp dword ptr [rcx+8],0") || !has(&tuple_body, "add rcx,8") {
        return Err("native editor tuple/Entity ownership changed".into());
    }
    if !has(after, "mov [rcx+20h],rax")
        || !has(after, "movups [rcx+10h],xmm1")
        || !has(after, "movups [rcx],xmm0")
        || !has(after, "inc qword ptr [rax]")
    {
        return Err("native editor tuple move/release changed".into());
    }
    let flag_at = after
        .iter()
        .position(|l| l.text == "mov byte ptr [rsi+190Eh],1")
        .ok_or("native editor active flag")?;
    let end = after
        .iter()
        .position(|l| l.text == "lea rcx,[rbp-50h]")
        .ok_or("native editor final refresh")?;
    let refresh = after[..end]
        .iter()
        .rev()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or("native editor refresh call")?;
    let final_calls = after[flag_at..]
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect::<Vec<_>>();
    let needs_notify = *final_calls.first().ok_or("native editor host predicate")?;
    let context_notify = *final_calls
        .get(1)
        .ok_or("native editor Context notification")?;
    if !has(after, "test al,al")
        || !has(after, "and qword ptr [rcx+620h],0")
        || !has(after, "mov [rcx+630h],al")
    {
        return Err("native editor finalization state/notification changed".into());
    }
    let clone_at = after
        .iter()
        .position(|l| l.text == "add rax,1758h")
        .ok_or("native editor retained finalization Entity")?;
    let clone_calls = after[clone_at..]
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .take(3)
        .collect::<Vec<_>>();
    let [editor_clone, followup, clone_drop] = clone_calls.as_slice() else {
        return Err("native editor finalization ownership calls".into());
    };
    if *clone_drop != editor_drop
        || !has(edit, "mov [rsi+191Ah],al")
        || !has(edit, "mov [rsi+191Fh],al")
        || !has(edit, "mov rax,[rsi+1408h]")
        || !has(edit, "mov byte ptr [rax+25h],2")
        || !has(edit, "add rcx,10B0h")
        || !has(edit, "or dword ptr [r14+10D0h],0FFFFFFFFh")
    {
        return Err("native editor start/finalization lifecycle changed".into());
    }
    let notify = after[flag_at..]
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .find(|&f| {
            body(image, f).is_some_and(|b| {
                has(&b, "mov [r14+720h],rdx")
                    && has(&b, "and qword ptr [rax+10h],0")
                    && b.iter().any(|l| l.target == Some(write))
            })
        })
        .ok_or("native editor notification")?;
    Ok(RawEdit {
        factory,
        settings: *settings,
        settings_clone: *settings_clone,
        settings_drop: *settings_drop,
        configure: *configure,
        initialize: *initialize,
        focus: *focus,
        string_drop,
        editor_type: *editor_type,
        subscribe: *subscribe,
        subscription: 0x608,
        subscription_drop: *subscription_drop,
        write,
        write_location,
        tuple_drop,
        focused: 0x190e,
        notify,
        refresh,
        editor_drop,
        editor_clone: *editor_clone,
        begin_clear: *calls.first().ok_or("native editor start clear")?,
        needs_notify,
        context_notify,
        followup: *followup,
    })
}

fn edit_text_guard(image: &Image<'_>, edit: &[Line]) -> Result<u64, String> {
    let mut helpers = Vec::new();
    for table in edit
        .iter()
        .filter(|l| l.text.starts_with("lea rax,["))
        .filter_map(|l| l.target)
    {
        if image.read_usize(table) != Some(0)
            || image.read_usize(table + 8) != Some(24)
            || image.read_usize(table + 16) != Some(8)
        {
            continue;
        }
        let Some(callback) = image.read_usize(table + 32).and_then(|f| body(image, f)) else {
            continue;
        };
        for target in callback
            .iter()
            .filter(|l| l.text.starts_with("call "))
            .filter_map(|l| l.target)
        {
            if body(image, target).is_some_and(|b| {
                has(&b, "test byte ptr [rdx+201h],80h")
                    && has(&b, "add rdx,1C8h")
                    && has(&b, "mov qword ptr [rbp-30h],60000020h")
            }) {
                helpers.push(target);
            }
        }
    }
    helpers.sort_unstable();
    helpers.dedup();
    if helpers.len() != 1 {
        return Err("native editor raw/component text split changed".into());
    }
    // Protocol IS_COMPONENTS_V2 is bit15. The validated native helper tests that same bit in
    // Message.flags before deriving component text; source startEditMessage passes raw content.
    Ok(1 << 15)
}

fn immediate_delete(
    image: &ReferenceScan<'_, '_>,
    delete: usize,
    direct: &[Line],
) -> Result<(), String> {
    const TASK: &[u8] = b"discord_desktop::chat::actions::edit::<impl discord_desktop::chat::pane::ChatPaneView>::chat_delete::{{closure}}";
    // The true branch starts the concrete Store-owned deletion future, not the Workspace UI
    // delegate. Its constructor takes ownership of the318-byte future before native scheduling.
    let tasks = direct
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .filter(|&target| {
            body(image, target).is_some_and(|task| {
                has(&task, "mov ecx,318h")
                    && has(&task, "mov edx,3B0h")
                    && has(&task, "mov byte ptr [rax+2E0h],0")
                    && task
                        .iter()
                        .filter(|l| l.text.starts_with("call "))
                        .filter_map(|l| l.target)
                        .any(|child| {
                            body(image, child).is_some_and(|b| {
                                b.iter()
                                    .filter(|l| l.text.starts_with("lea r8,["))
                                    .filter_map(|l| l.target)
                                    .any(|name| image.read(name, TASK.len()) == Some(TASK))
                            })
                        })
            })
        })
        .collect::<Vec<_>>();
    if tasks.len() != 1 {
        return Err("native immediate-delete concrete task changed".into());
    }
    // Independently prove polarity at the existing confirmation consumer: it takes and clears
    // pending(channel,message), checks the pending tag, and calls this exact entry with true.
    // This is a short native accept thunk; ordinary false-mode UI routing never runs here.
    let mut accepted = Vec::new();
    for reference in image.code_refs(delete..delete + 1) {
        let Some(lines) = body(image, reference.function) else {
            continue;
        };
        if lines.len() > 24 || !has(&lines, "cmp r9,1") {
            continue;
        }
        let Some(at) = lines.iter().position(|l| l.addr == reference.line.addr) else {
            continue;
        };
        if !lines[..at]
            .iter()
            .rev()
            .take(3)
            .any(|l| l.text == "mov r9b,1")
        {
            continue;
        }
        let Some(offset) = lines.iter().find_map(|l| {
            l.text
                .strip_prefix("mov r9,[rcx+")
                .and_then(|s| s.strip_suffix("h]"))
                .and_then(|s| usize::from_str_radix(s, 16).ok())
        }) else {
            continue;
        };
        if has(&lines, &format!("and qword ptr [rcx+{offset:X}h],0"))
            && has(&lines, &format!("mov rax,[rcx+{:X}h]", offset + 8))
            && has(&lines, &format!("mov r8,[rcx+{:X}h]", offset + 16))
            && has(&lines, "mov rdx,rax")
        {
            accepted.push(reference.function);
        }
    }
    accepted.sort_unstable();
    accepted.dedup();
    if accepted.len() != 1 {
        return Err("native confirmation consumer no longer proves direct-delete polarity".into());
    }
    Ok(())
}
