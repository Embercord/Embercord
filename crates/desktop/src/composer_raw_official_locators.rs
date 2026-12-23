//! Official raw-editor initialization subset. Discovery only: never calls or publishes native code.
//! Full write/notification/receiver facts remain separate and this cannot construct legacy RawEdit.
use serde::{Deserialize, Serialize};
use super::EditorSubscriptionFacts;
use crate::reference_scan::ReferenceScan;
use phoenix_hook::x86::{self, Line};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Initialization {
    pub source_constructor: usize,
    pub factory: usize,
    pub editor_type: [u64; 2],
    pub editor_drop: usize,
    /// Borrowed per-window configuration, obtained as (Window, App), then cloned immediately.
    pub configuration_get: usize,
    /// Native (out, borrowed) -> out. Only native clone/drop may inspect this opaque record.
    pub configuration_clone: usize,
    pub configuration_drop: usize,
    pub configuration_bytes: usize,
    pub configuration_alignment: usize,
    pub scopes_type: [u64; 2],
    pub scopes_get: usize,
    /// Five inputs: (&Entity32, channel tag, channel ID, &opaque configuration, App).
    pub configure: usize,
    /// Proof witnesses only. The inner eighth-argument ABI includes inactive opaque payload.
    /// Call the five-input outer wrapper; do not fabricate the inner optional aggregate.
    pub configure_inner: usize,
    pub configure_callback: usize,
    pub typed_update: usize,
    pub weak_clone: usize,
    pub weak_drop: usize,
    /// (leased RichTextState, owned String24 by indirect move, Context<RichTextState>).
    pub initialize: usize,
    pub string_drop: usize,
    pub string_drop_inner: usize,
    /// Native (RichTextState, Window, App); borrows the model's real FocusHandle.
    pub focus: usize,
    pub focus_handle: usize,
    pub selection_start: usize,
    pub selection_end: usize,
    pub retained_editor_clone: usize,
}
fn fail(label: &str) -> String {
    format!("official raw editor initialization: {label}")
}
fn body(s: &ReferenceScan<'_, '_>, f: usize, bound: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(f)?;
    if a != f || b.checked_sub(a)? > bound {
        return None;
    }
    Some(x86::disasm(s.read(a, b - a)?, a, usize::MAX))
}
fn prefix(s: &ReferenceScan<'_, '_>, f: usize, bytes: usize) -> Option<Vec<Line>> {
    Some(x86::disasm(s.read(f, bytes)?, f, usize::MAX))
}
fn calls(b: &[Line]) -> Vec<usize> {
    b.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn has(b: &[Line], t: &str) -> bool {
    b.iter().any(|l| l.text == t)
}
fn need(b: &[Line], ts: &[&str], label: &str) -> Result<(), String> {
    if ts.iter().all(|t| has(b, t)) {
        Ok(())
    } else {
        Err(fail(label))
    }
}
fn number(t: &str, p: &str, z: &str) -> Option<usize> {
    usize::from_str_radix(
        t.strip_prefix(p)?.strip_suffix(z)?.trim_end_matches('h'),
        16,
    )
    .ok()
}
fn hex(v: usize) -> String {
    let h = format!("{v:X}");
    format!(
        "{}{}h",
        if h.as_bytes()[0].is_ascii_alphabetic() {
            "0"
        } else {
            ""
        },
        h
    )
}
fn pair(s: &ReferenceScan<'_, '_>, p: usize) -> Option<[u64; 2]> {
    Some([s.read_usize(p)? as u64, s.read_usize(p + 8)? as u64])
}
fn type_matches(s: &ReferenceScan<'_, '_>, b: &[Line], id: [u64; 2]) -> bool {
    b.iter().any(|l| {
        l.text.starts_with("pcmpeqb xmm0,[") && l.target.and_then(|p| pair(s, p)) == Some(id)
    }) && has(b, "cmp eax,0FFFFh")
}
fn one(mut fs: Vec<usize>, label: &str) -> Result<usize, String> {
    fs.sort_unstable();
    fs.dedup();
    match fs.as_slice() {
        [f] => Ok(*f),
        _ => Err(fail(label)),
    }
}

/// The supplied subscription facts must come from the authoritative scanner over this image.
/// Every address below is joined to its same native constructor and independently checked.
/// Opaque configuration storage is native-owned 56B here; it is NOT the legacy Settings48 ABI.
pub fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    subscription: &EditorSubscriptionFacts,
) -> Result<Initialization, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 || s.pointer_width != 8 {
        return Err(fail("requires Win64"));
    }
    let constructors = s
        .code_refs(subscription.subscribe..subscription.subscribe + 1)
        .into_iter()
        .filter(|r| r.line.text.starts_with("call "))
        .filter_map(|r| {
            body(s, r.function, 0x4000)
                .filter(|b| calls(b).contains(&subscription.factory))
                .map(|_| r.function)
        })
        .collect();
    let source_constructor = one(constructors, "same owning factory/subscription constructor")?;
    let source = body(s, source_constructor, 0x4000).ok_or_else(|| fail("constructor body"))?;
    need(
        &source,
        &["mov r14,r9", "mov r13,r8"],
        "incoming Context/Window distinction",
    )?;
    let factory_at = source
        .iter()
        .position(|l| l.text.starts_with("call ") && l.target == Some(subscription.factory))
        .ok_or_else(|| fail("factory call"))?;
    let model = source[..factory_at]
        .iter()
        .rev()
        .take(3)
        .find_map(|l| number(&l.text, "lea rcx,[rbp+", "]"))
        .ok_or_else(|| fail("factory output Entity slot"))?;
    need(
        &source[factory_at.saturating_sub(3)..factory_at],
        &["mov rdx,[r14]", "mov r8,r13"],
        "factory out/App/Window forwarding",
    )?;
    let after = &source[factory_at + 1..];
    let cs = calls(after);
    let [
        configuration_get,
        configuration_clone,
        configure,
        configuration_drop,
        typed_update,
        ..,
    ] = cs.as_slice()
    else {
        return Err(fail(
            "configuration borrow/clone/configure/drop/update sequence",
        ));
    };
    let get_at = after
        .iter()
        .position(|l| l.target == Some(*configuration_get) && l.text.starts_with("call "))
        .unwrap();
    let clone_at = after
        .iter()
        .position(|l| l.target == Some(*configuration_clone) && l.text.starts_with("call "))
        .unwrap();
    let configure_at = after
        .iter()
        .position(|l| l.target == Some(*configure) && l.text.starts_with("call "))
        .unwrap();
    let drop_at = after
        .iter()
        .position(|l| l.target == Some(*configuration_drop) && l.text.starts_with("call "))
        .unwrap();
    let opaque = after[..clone_at]
        .iter()
        .rev()
        .take(4)
        .find_map(|l| number(&l.text, "lea rbx,[rbp+", "]"))
        .ok_or_else(|| fail("owned opaque configuration local"))?;
    if !(get_at < clone_at && clone_at < configure_at && configure_at < drop_at)
        || !has(&after[..get_at], "mov rcx,r13")
        || !has(&after[..get_at], "mov rdx,[r14]")
        || !has(&after[get_at + 1..clone_at], "mov rcx,rbx")
        || !has(&after[get_at + 1..clone_at], "mov rdx,rax")
        || !has(
            &after[clone_at + 1..configure_at],
            &format!("lea r14,[rbp+{}]", hex(model)),
        )
        || ![
            "mov [rsp+20h],rax",
            "mov rcx,r14",
            "mov rdx,rsi",
            "mov r8,r12",
            "mov r9,rbx",
        ]
        .iter()
        .all(|t| has(&after[clone_at + 1..configure_at], t))
        || !has(&after[configure_at + 1..drop_at], "mov rcx,rbx")
    {
        return Err(fail(
            "same owned configuration borrowed until configure returns",
        ));
    }
    // The following native typed update reuses the same model Entity, not the configuration.
    let update_at = after
        .iter()
        .position(|l| l.target == Some(*typed_update) && l.text.starts_with("call "))
        .unwrap();
    if update_at <= drop_at
        || !has(&after[drop_at + 1..update_at], "mov rdx,r14")
        || !after[drop_at + 1..update_at].iter().any(|l| {
            l.text.starts_with("lea r8,[")
                && l.target.is_some_and(|p| {
                    s.read(p, 54) == Some(b"mana_gpui::components::rich_text::state::RichTextState")
                })
        })
    {
        return Err(fail("typed initializer source identity"));
    }
    let init_table = after[drop_at + 1..update_at]
        .iter()
        .filter(|l| l.text.starts_with("lea rax,["))
        .filter_map(|l| l.target)
        .find(|&t| {
            s.read_usize(t) == Some(0)
                && s.read_usize(t + 8) == Some(24)
                && s.read_usize(t + 16) == Some(8)
        })
        .ok_or_else(|| fail("borrowed initialization capture table"))?;
    let init_callback = body(
        s,
        s.read_usize(init_table + 32)
            .ok_or_else(|| fail("initializer callback"))?,
        1024,
    )
    .ok_or_else(|| fail("initializer callback body"))?;
    if !type_matches(s, &init_callback, subscription.editor_type) {
        return Err(fail("initializer complete RichText TypeId"));
    }

    let clone = body(s, *configuration_clone, 256).ok_or_else(|| fail("configuration clone"))?;
    need(
        &clone,
        &[
            "cmp dword ptr [rdx],1",
            "mov r8d,1",
            "xor r8d,r8d",
            "mov rax,[rdx+8]",
            "lock inc qword ptr [rax]",
            "mov r9,[rdx+20h]",
            "lock inc qword ptr [r9]",
            "mov r10,[rdx+30h]",
            "mov r11,[rdx+10h]",
            "mov rsi,[rdx+18h]",
            "mov rdx,[rdx+28h]",
            "lock inc qword ptr [rdx]",
            "mov [rcx],r8",
            "mov [rcx+8],rax",
            "mov [rcx+20h],r9",
            "mov [rcx+30h],r10",
            "mov [rcx+10h],r11",
            "mov [rcx+18h],rsi",
            "mov [rcx+28h],rdx",
            "mov rax,rcx",
        ],
        "owned configuration variants and seven initialized words",
    )?;
    let configuration_bytes = clone
        .iter()
        .find_map(|l| number(&l.text, "mov [rcx+", "],r10"))
        .and_then(|n| n.checked_add(8))
        .ok_or_else(|| fail("configuration extent"))?;
    let drop = body(s, *configuration_drop, 128).ok_or_else(|| fail("configuration destructor"))?;
    need(
        &drop,
        &["mov [rbp-10h],rcx", "lea rcx,[rax+20h]", "add rcx,28h"],
        "paired configuration destruction",
    )?;
    let dc = calls(&drop);
    let [variant_drop, arc_drop] = dc.as_slice() else {
        return Err(fail("configuration drop graph"));
    };
    let variant = prefix(s, *variant_drop, 41).ok_or_else(|| fail("configuration variant drop"))?;
    need(
        &variant,
        &[
            "add rcx,8",
            "cmp byte ptr [rax],0",
            "lock dec qword ptr [rax]",
        ],
        "variant retain/drop pairing",
    )?;
    let arc = prefix(s, *arc_drop, 15).ok_or_else(|| fail("configuration Arc drop"))?;
    need(
        &arc,
        &["mov rax,[rcx]", "lock dec qword ptr [rax]"],
        "configuration Arc ownership",
    )?;
    let rc_drop = drop
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("configuration final Rc drop"))?;
    need(
        &prefix(s, rc_drop, 15).ok_or_else(|| fail("configuration Rc drop"))?,
        &["mov rax,[rcx]", "lock dec qword ptr [rax]"],
        "configuration Rc ownership",
    )?;

    let get =
        body(s, *configuration_get, 256).ok_or_else(|| fail("per-window configuration getter"))?;
    need(
        &get,
        &[
            "mov rsi,rdx",
            "mov edi,[rcx+3780h]",
            "mov ebx,[rcx+3784h]",
            "movups xmm0,[rcx+3788h]",
            "movups xmm1,[rcx+3798h]",
            "mov r8,rsi",
            "test rax,rax",
        ],
        "source Window/App configuration getter",
    )?;
    let get_calls = calls(&get);
    let [window_scope, fallback] = get_calls.as_slice() else {
        return Err(fail("configuration getter scope graph"));
    };
    let scope = body(s, *window_scope, 128).ok_or_else(|| fail("borrowed window scope"))?;
    let scope_calls = calls(&scope);
    let [_, scopes_get] = scope_calls.as_slice() else {
        return Err(fail("typed Scopes getter"));
    };
    let global = body(s, *scopes_get, 256).ok_or_else(|| fail("typed Scopes body"))?;
    need(
        &global,
        &[
            "add rcx,4C0h",
            "mov rax,[rax+18h]",
            "mov rdx,rsi",
            "cmp eax,0FFFFh",
            "mov rax,rsi",
        ],
        "typed global Scopes service",
    )?;
    let scopes_type = global
        .iter()
        .find(|l| l.text.starts_with("pcmpeqb xmm0,["))
        .and_then(|l| l.target)
        .and_then(|p| pair(s, p))
        .ok_or_else(|| fail("Scopes full TypeId"))?;
    if !global.iter().any(|l| {
        l.text.starts_with("movdqu xmm0,[")
            && l.target.and_then(|p| pair(s, p)) == Some(scopes_type)
    }) {
        return Err(fail("Scopes lookup and cast identity"));
    }
    const SCOPES_NAME: &[u8] = b"discord_desktop_shared::bridge::Scopes";
    if !s
        .find_bytes(SCOPES_NAME)
        .iter()
        .any(|&name| name.checked_sub(16).and_then(|at| pair(s, at)) == Some(scopes_type))
    {
        return Err(fail("source-named typed bridge Scopes identity"));
    }
    let scope_lookup = scope
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("window key lookup"))?;
    let lookup = body(s, scope_lookup, 128).ok_or_else(|| fail("window scope lookup body"))?;
    need(
        &lookup,
        &[
            "mov [rax],edx",
            "mov [rax+4],r8d",
            "add rcx,80h",
            "add rsi,110h",
            "test rax,rax",
        ],
        "generation-paired per-window configuration lookup",
    )?;
    let fallback = body(s, *fallback, 1024).ok_or_else(|| fail("native missing-scope fallback"))?;
    if !calls(&fallback).contains(scopes_get) || !has(&fallback, "mov rax,rdi") {
        return Err(fail("same Scopes fallback borrowed result"));
    }

    let wrapper = body(s, *configure, 64).ok_or_else(|| fail("configuration wrapper"))?;
    need(
        &wrapper,
        &[
            "sub rsp,48h",
            "mov rax,[rsp+70h]",
            "mov [rsp+38h],rax",
            "mov byte ptr [rsp+30h],2",
            "mov byte ptr [rsp+20h],1",
        ],
        "five-input configuration wrapper and native Option bytes",
    )?;
    let configure_inner = one(calls(&wrapper), "one configuration inner")?;
    let inner = body(s, configure_inner, 1024).ok_or_else(|| fail("configuration inner body"))?;
    need(
        &inner,
        &[
            "mov rbx,r9",
            "mov rsi,rcx",
            "mov rdi,[rbp+88h]",
            "mov [rdx+8],rbx",
            "mov rcx,rdi",
            "mov rdx,rsi",
        ],
        "borrowed configuration capture and forwarded App/Entity",
    )?;
    if !calls(&inner).contains(typed_update) {
        return Err(fail("shared typed update"));
    }
    let config_table = inner
        .iter()
        .filter(|l| l.text.starts_with("lea rax,["))
        .filter_map(|l| l.target)
        .find(|&t| {
            s.read_usize(t) == Some(0)
                && s.read_usize(t + 8) == Some(24)
                && s.read_usize(t + 16) == Some(8)
        })
        .ok_or_else(|| fail("configuration projection table"))?;
    let configure_callback = s
        .read_usize(config_table + 32)
        .ok_or_else(|| fail("configuration callback slot"))?;
    let config =
        body(s, configure_callback, 2048).ok_or_else(|| fail("configuration callback body"))?;
    if !type_matches(s, &config, subscription.editor_type)
        || calls(&config)
            .iter()
            .filter(|&&f| f == *configuration_clone)
            .count()
            < 2
    {
        return Err(fail("typed configuration makes independent owned clones"));
    }
    // Model setters retain their own cloned configuration. Native source drops the caller's
    // original clone immediately after this wrapper returns; it cannot be consumed by value.
    let clone_in_config = config
        .iter()
        .position(|line| {
            line.text.starts_with("call ") && line.target == Some(*configuration_clone)
        })
        .ok_or_else(|| fail("owned callback configuration clone"))?;
    let owned_setter = config[clone_in_config + 1..]
        .iter()
        .find(|line| line.text.starts_with("call "))
        .and_then(|line| line.target)
        .ok_or_else(|| fail("same owned callback configuration setter"))?;
    let owned_setter =
        body(s, owned_setter, 256).ok_or_else(|| fail("owned callback allocation body"))?;
    need(
        &owned_setter,
        &[
            "movups xmm0,[rdx]",
            "movups xmm1,[rdx+10h]",
            "movups xmm2,[rdx+20h]",
            "mov rax,[rdx+30h]",
            "mov [rcx+30h],rax",
            "push 48h",
            "push 8",
            "rep movsb [rdi],[rsi]",
        ],
        "owned callback allocation carries complete configuration56 after Rc header16",
    )?;
    if configuration_bytes != 56 || opaque.checked_add(configuration_bytes).is_none() {
        return Err(fail("opaque configuration extent"));
    }

    need(
        &init_callback,
        &[
            "mov r15,r9",
            "mov rdi,rdx",
            "mov rsi,rcx",
            "mov rdx,[rsi+8]",
            "lea r12,[rbp-28h]",
            "mov [r12-8],r15",
            "lea rdx,[rbp-48h]",
            "lea r8,[rbp-30h]",
        ],
        "leased model / owned text / App+Weak Context callback ABI",
    )?;
    let init_calls = calls(&init_callback);
    let weak_clone = one(
        init_calls
            .iter()
            .copied()
            .filter(|&f| {
                prefix(s, f, 48).is_some_and(|b| {
                    has(&b, "lock inc qword ptr [rax+8]")
                        && has(&b, "movups xmm0,[rdx+10h]")
                        && has(&b, "movups [rcx+10h],xmm0")
                })
            })
            .collect(),
        "initializer Context Weak32 retaining clone",
    )?;
    let weak_drop = one(
        init_callback
            .windows(2)
            .filter_map(|w| {
                (w[0].text == "lea rcx,[rbp-20h]" && w[1].text.starts_with("call "))
                    .then_some(w[1].target)
                    .flatten()
            })
            .collect(),
        "initializer Context weak-map cleanup call",
    )?;
    need(
        &prefix(s, weak_drop, 33).ok_or_else(|| fail("Context weak drop leaf"))?,
        &[
            "mov rcx,[rcx]",
            "cmp rcx,0FFFFFFFFFFFFFFFFh",
            "lock dec qword ptr [rcx+8]",
        ],
        "Context weak-map pointer paired drop",
    )?;
    if !init_callback
        .windows(2)
        .any(|w| w[0].text == "lea rcx,[rbp-20h]" && w[1].target == Some(weak_drop))
    {
        return Err(fail("Context Weak32 map-slot cleanup"));
    }

    let initialize = one(
        init_calls
            .iter()
            .copied()
            .filter(|&f| {
                body(s, f, 1024).is_some_and(|b| {
                    has(&b, "movups xmm0,[rax]")
                        && has(&b, "mov r8,[rax+10h]")
                        && has(&b, "mov rdx,[rbp-28h]")
                        && has(&b, "mov rdi,rcx")
                })
            })
            .collect(),
        "owned plain-string initializer",
    )?;
    if !init_callback.windows(4).any(|w| {
        w[0].text == "lea rdx,[rbp-48h]"
            && w[1].text == "lea r8,[rbp-30h]"
            && w[2].text == "mov rcx,rdi"
            && w[3].target == Some(initialize)
    }) {
        return Err(fail(
            "initializer model/owned-String/typed-Context argument order",
        ));
    }
    let init = body(s, initialize, 1024).ok_or_else(|| fail("plain initializer body"))?;
    need(
        &init,
        &[
            "mov [rbp-38h],rdx",
            "mov rsi,r8",
            "mov byte ptr [rbp-9],0",
            "lea rcx,[rbp-30h]",
            "mov rax,[rdi+40h]",
            "mov [rdi+1C0h],rax",
            "mov [rdi+1C8h],rax",
        ],
        "consuming String24 and selection-to-end",
    )?;
    let drop_at = init
        .iter()
        .position(|l| l.text == "mov byte ptr [rbp-9],0")
        .ok_or_else(|| fail("String ownership transfer"))?;
    let string_drop = init[drop_at + 1..]
        .windows(2)
        .find(|w| w[0].text == "lea rcx,[rbp-30h]" && w[1].text.starts_with("call "))
        .and_then(|w| w[1].target)
        .ok_or_else(|| fail("native plain-string drop"))?;
    let string = prefix(s, string_drop, 16).ok_or_else(|| fail("String drop leaf"))?;
    need(
        &string,
        &["mov edx,1", "mov r8d,1"],
        "byte String deallocation ABI",
    )?;
    let string_drop_inner = string
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("String capacity destructor"))?;
    let allocation =
        body(s, string_drop_inner, 128).ok_or_else(|| fail("String allocation body"))?;
    need(
        &allocation,
        &[
            "mov r9,[rcx]",
            "test r9,r9",
            "mov rcx,[rcx+8]",
            "imul r9,r8",
        ],
        "plain String cap/pointer ownership; inactive length need not be inspected",
    )?;
    let focus = one(
        init_calls
            .iter()
            .copied()
            .filter(|&f| {
                prefix(s, f, 18).is_some_and(|b| {
                    has(&b, "mov rax,rdx")
                        && has(&b, "mov rcx,rax")
                        && b.iter().any(|l| l.text.starts_with("lea rdx,[rcx+"))
                })
            })
            .collect(),
        "native RichText focus wrapper",
    )?;
    if !init_callback.windows(4).any(|w| {
        w[0].text == "mov r8,[rbp-30h]"
            && w[1].text == "mov rcx,rdi"
            && w[2].text == "mov rdx,rbx"
            && w[3].target == Some(focus)
    }) {
        return Err(fail("native focus model/Window/App argument order"));
    }
    let focus_code = prefix(s, focus, 18).ok_or_else(|| fail("focus prefix"))?;
    let focus_handle = focus_code
        .iter()
        .find_map(|l| number(&l.text, "lea rdx,[rcx+", "]"))
        .ok_or_else(|| fail("FocusHandle field"))?;
    let focus_target = focus_code
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("focus native tail"))?;
    need(
        &body(s, focus_target, 256).ok_or_else(|| fail("Window focus operation"))?,
        &[
            "mov r9d,[rdx]",
            "mov eax,[rdx+4]",
            "mov [rcx+40B0h],r9d",
            "mov [rcx+40B4h],eax",
            "mov rdx,r8",
        ],
        "full-generation FocusHandle and App forwarding",
    )?;
    let retained_editor_clone = one(
        calls(&source)
            .into_iter()
            .filter(|&f| {
                body(s, f, 1024).is_some_and(|b| {
                    has(&b, "movq xmm6,[rdi]")
                        && has(&b, "movdqu xmm0,[rdi+10h]")
                        && has(&b, "lock xadd [rcx],rax")
                        && has(&b, "lock inc qword ptr [rbx+8]")
                        && has(&b, "movups [rsi+10h],xmm0")
                        && has(&b, "mov [rsi+8],rbx")
                        && has(&b, "movq [rsi],xmm6")
                })
            })
            .collect(),
        "retained editor strong clone",
    )?;
    if !calls(&source).contains(&subscription.editor_drop) {
        return Err(fail("retained editor clone/drop source pairing"));
    }
    Ok(Initialization {
        source_constructor,
        factory: subscription.factory,
        editor_type: subscription.editor_type,
        editor_drop: subscription.editor_drop,
        configuration_get: *configuration_get,
        configuration_clone: *configuration_clone,
        configuration_drop: *configuration_drop,
        configuration_bytes,
        configuration_alignment: 8,
        scopes_type,
        scopes_get: *scopes_get,
        configure: *configure,
        configure_inner,
        configure_callback,
        typed_update: *typed_update,
        weak_clone,
        weak_drop,
        initialize,
        string_drop,
        string_drop_inner,
        focus,
        focus_handle,
        selection_start: 0x1c0,
        selection_end: 0x1c8,
        retained_editor_clone,
    })
}
