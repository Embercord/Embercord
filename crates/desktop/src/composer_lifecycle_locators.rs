//! Native RichText event-subscription ownership discovery. No hook or receiver is published here.
use serde::{Deserialize, Serialize};
use crate::{message_action_locators::Symbols, reference_scan::ReferenceScan};
use phoenix_hook::{
    image::Image,
    pattern::Pattern,
    x86::{self, Line},
};
use std::collections::{BTreeMap, BTreeSet};
#[path = "composer_lifecycle_locators/current.rs"]
mod current;
#[path = "composer_lifecycle_locators/current_draw.rs"]
mod current_draw;
#[path = "composer_lifecycle_locators/current_mounted.rs"]
mod current_mounted;
#[path = "composer_domain_locators.rs"]
pub mod domains;
#[path = "composer_retained_locators.rs"]
pub mod retained;
#[path = "composer_search_locators.rs"]
pub mod search;
#[derive(Clone, Copy)]
pub struct LifecycleFacts {
    pub weak_drop: usize,
    pub update: usize,
    pub downgrade: usize,
    pub upgrade: usize,
}
/// Reuse the existing validated raw-editor graph without exposing its private operation module.
pub struct EditorSubscription {
    pub factory: usize,
    pub subscribe: usize,
    pub editor_type: [u64; 2],
    pub editor_drop: usize,
}

/// Native App::subscribe has the same four inputs and two-register result in these profiles.
/// The entry frame is independent of the event/capture/window proofs required by `Lifecycle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[derive(Serialize, Deserialize)]
pub enum SubscriptionProfile {
    Legacy,
    Official,
}
impl SubscriptionProfile {
    pub fn hook_prefix(self) -> Pattern {
        Pattern::new(match self {
            Self::Legacy => "55 56 57 53 48 83 EC 58 48 8D 6C 24 50 48 C7 45 00 FE FF FF FF",
            Self::Official => {
                "55 41 56 56 57 53 48 83 EC 60 48 8D 6C 24 60 48 C7 45 F8 FE FF FF FF"
            }
        })
    }
    pub fn displaced(self) -> usize {
        match self {
            Self::Legacy => 21,
            Self::Official => 23,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SubscriptionEntry {
    pub entry: usize,
    pub profile: SubscriptionProfile,
}

/// Follow an independently proved typed editor binding, never a global address or RVA fallback.
/// The official inner registry receives the owned 32-byte event/callback blob as its fifth input;
/// that is constructed from R9 here, not an incoming fifth argument to the hooked entry.
pub fn locate_subscription_entry(
    scan: &ReferenceScan<'_, '_>,
    edit: &EditorSubscription,
) -> Result<SubscriptionEntry, String> {
    let inline = body(scan, edit.subscribe, 1024).ok_or("composer lifecycle inline subscribe")?;
    let mut choices = Vec::new();
    for entry in calls(&inline) {
        let Some(code) = body(scan, entry, 256) else {
            continue;
        };
        if !has(&code, "lea rdx,[rcx+410h]") {
            continue;
        }
        let profile = if has(&code, "mov rax,rsi") && has(&code, "mov rdx,rdi") {
            SubscriptionProfile::Legacy
        } else if has(&code, "mov eax,r8d")
            && has(&code, "mov r8d,edx")
            && has(&code, "mov rsi,rcx")
            && has(&code, "mov [rsp+20h],r9")
            && has(&code, "mov r9d,eax")
            && has(&code, "mov rdi,[rbp-28h]")
            && has(&code, "mov rbx,[rbp-20h]")
            && has(&code, "mov r14,[rbp-18h]")
            && has(&code, "mov [rax],r14")
            && code
                .windows(2)
                .any(|w| w[0].text == "mov rax,rdi" && w[1].text == "mov rdx,rbx")
        {
            // The registry consumes exactly two 16-byte chunks and owns the callback's Box
            // drop/size/alignment path. Do not infer this transfer from blob width alone.
            let registries: Vec<_> = calls(&code)
                .into_iter()
                .filter(|&at| {
                    body(scan, at, 2048).is_some_and(|registry| {
                        has(&registry, "mov edi,r9d")
                            && has(&registry, "mov ebx,r8d")
                            && has(&registry, "mov r14,rdx")
                            && has(&registry, "mov r13,[rbp+0B0h]")
                            && has(&registry, "movups xmm0,[r13]")
                            && has(&registry, "movups xmm1,[r13+10h]")
                            && has(&registry, "mov rax,[rax]")
                            && has(&registry, "mov rdx,[rax+8]")
                            && has(&registry, "mov r8,[rax+10h]")
                    })
                })
                .collect();
            if registries.len() != 1
                || !code.windows(8).any(|w| {
                    w[0].text == "mov eax,r8d"
                        && w[1].text == "mov r8d,edx"
                        && w[2].text == "mov rsi,rcx"
                        && w[3].text == "lea rdx,[rcx+410h]"
                        && w[4].text == "mov [rsp+20h],r9"
                        && w[5].text == "lea rcx,[rbp-28h]"
                        && w[6].text == "mov r9d,eax"
                        && w[7].target == Some(registries[0])
                })
            {
                continue;
            }
            SubscriptionProfile::Official
        } else {
            continue;
        };
        // Check the legacy argument forwarding too: return/prefix proof alone could accept a
        // changed EDX forwarding instruction while still returning a subscription pair.
        let app_save = match profile {
            SubscriptionProfile::Legacy => "mov rbx,rcx",
            SubscriptionProfile::Official => "mov rsi,rcx",
        };
        if !code.windows(8).any(|w| {
            w[0].text == "mov eax,r8d"
                && w[1].text == "mov r8d,edx"
                && w[2].text == app_save
                && w[3].text == "lea rdx,[rcx+410h]"
                && w[4].text == "mov [rsp+20h],r9"
                && w[5].text == "lea rcx,[rbp-28h]"
                && w[6].text == "mov r9d,eax"
                && w[7].text.starts_with("call ")
                && w[7].target.is_some()
        }) {
            continue;
        }
        let Some(prefix) = scan.read(entry, profile.displaced()) else {
            continue;
        };
        if profile.hook_prefix().find_in(prefix).first() != Some(&0)
            || !x86::relocatable(prefix, entry)
        {
            continue;
        }
        choices.push((entry, profile));
    }
    choices.sort_unstable_by_key(|(entry, _)| *entry);
    choices.dedup();
    match choices.as_slice() {
        [(entry, profile)] => Ok(SubscriptionEntry {
            entry: *entry,
            profile: *profile,
        }),
        _ => Err(format!(
            "composer lifecycle native subscribe: expected one proved entry, found {}",
            choices.len()
        )),
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountedRender {
    /// Actual four-argument RichText render reached by the erased Element request-layout path.
    /// Outer six-input RenderOnce wrappers are not interchangeable with this entry.
    pub render: usize,
    /// Independently joined real Element transition; an Entity existing in a Store is insufficient.
    pub request_layout: usize,
    /// Borrowed native Entity in the owned properties, read before render consumes those properties.
    pub model_offset: usize,
    pub model_type: [u64; 2],
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrawFrame {
    /// Window/App draw activation owning the native element arena. Not a view factory.
    pub draw: usize,
    pub tree_pass: usize,
}

fn frame_field(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    number(text.strip_prefix(prefix)?.strip_suffix(suffix)?)
}
fn frame_hex(value: usize) -> String {
    let hex = format!("{value:X}");
    if hex.as_bytes()[0].is_ascii_alphabetic() {
        format!("0{hex}h")
    } else {
        format!("{hex}h")
    }
}
fn frame_last_write<'a>(code: &'a [Line], register: &str) -> Option<&'a str> {
    let aliases: &[&str] = match register {
        "rcx" => &["rcx", "ecx", "cx", "cl", "ch"],
        "rdx" => &["rdx", "edx", "dx", "dl", "dh"],
        "rdi" => &["rdi", "edi", "di", "dil"],
        "rsi" => &["rsi", "esi", "si", "sil"],
        "r8" => &["r8", "r8d", "r8w", "r8b"],
        "r14" => &["r14", "r14d", "r14w", "r14b"],
        _ => return None,
    };
    code.iter().rev().find_map(|line| {
        if matches!(register, "rcx" | "rdx" | "r8") && line.text.starts_with("call ") {
            return Some(line.text.as_str());
        }
        let (destination, _) = line.text.split_once(',')?;
        destination
            .split_once(' ')
            .is_some_and(|(operation, destination)| {
                !matches!(operation, "cmp" | "test") && aliases.contains(&destination)
            })
            .then_some(line.text.as_str())
    })
}

/// Official arena scope: derive the App member, TLS pair and stack scope from the actual
/// entry/exit dataflow. These are local proof values, never runtime offsets or an RVA fallback.
/// A separate six-input element renderer shares EXIT; the original Window/App aliases, absence
/// of stack inputs, source arena and independently joined tree pass must all agree first.
fn official_draw_tree(
    scan: &ReferenceScan<'_, '_>,
    code: &[Line],
    diagnostic: usize,
) -> Option<usize> {
    let entry = code
        .iter()
        .position(|line| frame_field(&line.text, "movdqu xmm0,[rcx+", "]").is_some())?;
    if entry < 13 {
        return None;
    }
    let arena = frame_field(&code[entry - 13].text, "mov rax,[rdi+", "]")?;
    let tls = frame_field(&code[entry].text, "movdqu xmm0,[rcx+", "]")?;
    let scope = frame_field(&code.get(entry + 4)?.text, "movdqu [rbp+", "],xmm0")?;
    let app = frame_field(&code[entry - 6].text, "mov [rbp+", "],rdi")?;
    let window = frame_field(&code.get(entry + 7)?.text, "mov [rbp+", "],rsi")?;
    let tls_index = code[entry - 3].target?;
    let app_alias = code[..entry]
        .iter()
        .position(|line| line.text == "mov rdi,rdx")?;
    let window_alias = code[..entry]
        .iter()
        .position(|line| line.text == "mov rsi,rcx")?;
    let equals = |at: usize, text: String| code.get(at).is_some_and(|l| l.text == text);
    if arena == 0
        || tls == 0
        || app == window
        || frame_last_write(&code[..app_alias], "rdx").is_some()
        || frame_last_write(&code[..window_alias], "rcx").is_some()
        || frame_last_write(&code[..entry - 13], "rdi") != Some("mov rdi,rdx")
        || frame_last_write(&code[..entry + 7], "rsi") != Some("mov rsi,rcx")
        || code[entry - 12].text != "cmp qword ptr [rax+10h],0"
        || !code[entry - 11].text.starts_with("jne ")
        || code[entry - 5].text != "inc qword ptr [rax+80h]"
        || code[entry - 3].text.strip_prefix("mov ecx,[").is_none()
        || code[entry - 2].text != "mov rdx,gs:[58h]"
        || code[entry - 1].text != "mov rcx,[rdx+rcx*8]"
        || !equals(
            entry + 1,
            format!("mov qword ptr [rcx+{}],1", frame_hex(tls)),
        )
        || !equals(
            entry + 2,
            format!("mov [rcx+{}],rax", frame_hex(tls.checked_add(8)?)),
        )
        || !equals(
            entry + 3,
            format!("mov [rbp+{}],rax", frame_hex(scope.checked_add(16)?)),
        )
        || !equals(
            entry + 5,
            format!("mov byte ptr [rbp+{}],0", frame_hex(scope.checked_add(24)?)),
        )
    {
        return None;
    }
    // RAX stays the borrowed App arena + its Rc header, including the native lease increment.
    // The intervening saves cannot manufacture a different arena pointer.
    if code[entry - 10..entry - 6]
        .iter()
        .any(|line| !line.text.starts_with("mov [rbp+"))
    {
        return None;
    }
    // The instruction immediately before the TLS index load advances past the Rc header.
    // It is checked independently below because all TLS fields are derived from that RAX.
    let arena_pointer = code[..entry]
        .iter()
        .rposition(|line| line.text == "add rax,10h")?;
    if arena_pointer + 4 != entry {
        return None;
    }
    let exit = code
        .iter()
        .position(|line| line.text == format!("movupd xmm0,[rbp+{}]", frame_hex(scope)))?;
    let output = frame_field(&code.get(exit + 3)?.text, "movapd [rbp+", "],xmm0")?;
    if !equals(
        exit + 1,
        format!("movdqu xmm1,[rbp+{}]", frame_hex(scope.checked_add(16)?)),
    ) || !equals(
        exit + 2,
        format!("movdqa [rbp+{}],xmm1", frame_hex(output.checked_add(16)?)),
    ) || !equals(exit + 4, format!("mov rsi,[r8+{}]", frame_hex(arena)))
        || code.get(exit + 5)?.text != "add rsi,10h"
        || !equals(
            exit + 6,
            format!("cmp [rbp+{}],rsi", frame_hex(output.checked_add(16)?)),
        )
        || !code.get(exit + 7)?.text.starts_with("jne ")
        || !equals(
            exit + 8,
            format!(
                "mov byte ptr [rbp+{}],1",
                frame_hex(output.checked_add(24)?)
            ),
        )
        || frame_last_write(&code[..exit], "r8")
            != Some(format!("mov r8,[rbp+{}]", frame_hex(app)).as_str())
    {
        return None;
    }
    let failure = code[exit + 7].target?;
    let failure = code.iter().position(|line| line.addr == failure)?;
    if !code
        .get(failure..failure + 4)?
        .iter()
        .any(|line| line.addr == diagnostic)
    {
        return None;
    }
    let cleanup = code.get(exit + 9..exit + 16)?.windows(2).find_map(|pair| {
        (pair[0].text == format!("lea rcx,[rbp+{}]", frame_hex(output))
            && pair[1].text.starts_with("call "))
        .then_some(pair[1].target)
        .flatten()
    })?;
    let cleanup = body(scan, cleanup, 512)?;
    if !has(&cleanup, "movups xmm0,[rcx]")
        || !has(&cleanup, "mov rdx,gs:[58h]")
        || !has(&cleanup, "mov rax,[rdx+rax*8]")
        || !has(&cleanup, &format!("movups [rax+{}],xmm0", frame_hex(tls)))
        || !has(&cleanup, "mov rdx,[rcx+10h]")
        || !has(&cleanup, "dec rax")
        || !has(&cleanup, "mov [rdx+70h],rax")
        || !has(&cleanup, "mov qword ptr [rdx],0")
        || !cleanup
            .iter()
            .any(|line| line.text.starts_with("mov eax,[") && line.target == Some(tls_index))
    {
        return None;
    }
    let state = code
        .iter()
        .take(entry)
        .find_map(|line| frame_field(&line.text, "mov rax,[rcx+", "]"))?;
    let mut trees = Vec::new();
    for (index, pair) in code.windows(3).enumerate() {
        if index <= entry
            || index >= exit
            || pair[0].text != "mov rcx,r14"
            || pair[1].text != format!("mov rdx,[rbp+{}]", frame_hex(app))
            || !pair[2].text.starts_with("call ")
            || frame_last_write(&code[..index], "r14")
                != Some(format!("mov r14,[rbp+{}]", frame_hex(window)).as_str())
        {
            continue;
        }
        let Some(tree_pass) = pair[2].target else {
            continue;
        };
        let Some(tree) = body(scan, tree_pass, 32 * 1024) else {
            continue;
        };
        // Same Window-owned state, original App alias, and native per-frame reset. This is
        // the root tree/layout consumer, not a render factory that happens to use an arena.
        if tree.windows(7).any(|lines| {
            lines[0].text == format!("mov rax,[rcx+{}]", frame_hex(state))
                && lines[1].text == "cmp qword ptr [rax+10h],0"
                && lines[2].text.starts_with("jne ")
                && lines[3].text == "mov r15,rdx"
                && lines[4].text == "mov r14,rcx"
                && lines[5].text == "mov byte ptr [rax+70h],1"
                && frame_field(&lines[6].text, "mov qword ptr [rcx+", "],0").is_some()
        }) {
            trees.push(tree_pass);
        }
    }
    one(trees, "official arena tree pass").ok()
}

/// The unique arena-exit diagnostic belongs to the actual native Window draw activation. Its
/// independent arena entry, root tree pass and matching arena exit distinguish it from Debug
/// formatting and request-frame scheduling. No address is accepted without these witnesses.
pub fn locate_draw_frame(scan: &ReferenceScan<'_, '_>) -> Result<DrawFrame, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64 {
        return Err("composer draw frame requires Win64".into());
    }
    if let Some(draw) = current_draw::locate(scan) {
        return Ok(draw);
    }
    const EXIT: &[u8] = b"ElementArenaScope::exit called with a different arena than was entered";
    let mut choices = Vec::new();
    for text in scan.find_bytes(EXIT) {
        for reference in scan.code_refs(text..text + 1) {
            let Some(code) = body(scan, reference.function, 32 * 1024) else {
                continue;
            };
            if !has(&code, "mov rsi,rcx") || !has(&code, "mov rdi,rdx") {
                continue;
            }
            let prefix = scan
                .read(reference.function, 19)
                .ok_or("draw frame prefix unreadable")?;
            if Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ?? ?? ?? ??")
                .find_in(prefix)
                .first()
                != Some(&0)
                || !x86::relocatable(prefix, reference.function)
            {
                continue;
            }
            // Win64 entry ABI: eight saved GPRs, fixed local frame, RBP=RSP+0x80. No
            // incoming stack slot (fifth or later argument) is read/addressed anywhere.
            let allocation = u32::from_le_bytes(prefix[15..19].try_into().unwrap()) as usize;
            // Eight GPR pushes leave RSP eight modulo sixteen. The native calls therefore
            // require an eight-modulo-sixteen local frame, and the RBP alias must agree with
            // our incoming-stack calculation. A wildcard allocation alone proves neither.
            if allocation < 0x80
                || allocation % 16 != 8
                || code
                    .get(9)
                    .is_none_or(|line| line.text != "lea rbp,[rsp+80h]")
            {
                continue;
            }
            let stack_arg = allocation + 8 * 8 + 0x28;
            let uses_incoming = code.iter().any(|line| {
                [("[rbp+", stack_arg - 0x80), ("[rsp+", stack_arg)]
                    .iter()
                    .any(|(base, minimum)| {
                        line.text
                            .split_once(base)
                            .and_then(|(_, tail)| tail.split_once(']'))
                            .and_then(|(delta, _)| number(delta))
                            .is_some_and(|delta| delta >= *minimum)
                    })
            });
            if uses_incoming || !has(&code, "mov rax,rsi") {
                continue;
            }
            // Additional volatile integer registers are defined before first use, not input
            // arguments. The original return is its RAX arena-clear reference; wrapper also
            // preserves RDX and XMM0 without interpreting them.
            if !["r8", "r9"].iter().all(|reg| {
                code.iter().find(|l| l.text.contains(reg)).is_some_and(|l| {
                    l.text.starts_with(&format!("mov {reg},"))
                        || l.text.starts_with(&format!("mov {reg}d,"))
                })
            }) {
                continue;
            }
            if let Some(tree_pass) = official_draw_tree(scan, &code, reference.line.addr) {
                choices.push((reference.function, tree_pass));
            }
            if !has(&code, "mov qword ptr [rcx+1748h],1")
                || !has(&code, "mov [rcx+1750h],rax")
                || !calls(&code).iter().any(|&callee| {
                    body(scan, callee, 512).is_some_and(|exit| {
                        has(&exit, "movups [rax+1748h],xmm0") && has(&exit, "movups xmm0,[rcx]")
                    })
                })
            {
                continue;
            }
            for tree_pass in calls(&code) {
                let Some(tree) = body(scan, tree_pass, 24 * 1024) else {
                    continue;
                };
                // This draw's tree/layout pass resets native per-frame layout state and requires
                // the same Window/App pair; it is independently bracketed by the arena above.
                if has(&tree, "mov r12,rcx")
                    && has(&tree, "mov byte ptr [rax+70h],1")
                    && has(&tree, "mov qword ptr [rcx+1980h],0")
                    && code.windows(3).any(|w| {
                        w[0].text == "mov rcx,r14"
                            && w[1].text == "mov rdx,r15"
                            && w[2].target == Some(tree_pass)
                    })
                {
                    choices.push((reference.function, tree_pass));
                }
            }
        }
    }
    choices.sort_unstable();
    choices.dedup();
    let [(draw, tree_pass)] = choices.as_slice() else {
        return Err(format!(
            "composer draw frame: expected one arena/tree activation, found {}",
            choices.len()
        ));
    };
    Ok(DrawFrame {
        draw: *draw,
        tree_pass: *tree_pass,
    })
}

#[cfg(test)]
mod draw_frame_tests {
    use super::*;
    use phoenix_hook::image::Segment;
    use std::borrow::Cow;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn official_draw_requires_joined_tls_arena_and_tree() {
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = binary.image();
        let scan = ReferenceScan::new(image);
        let frame = locate_draw_frame(&scan).unwrap();
        let draw = body(image, frame.draw, 32 * 1024).unwrap();
        let tree = body(image, frame.tree_pass, 32 * 1024).unwrap();
        let entry = draw
            .iter()
            .position(|line| line.text.starts_with("movdqu xmm0,[rcx+"))
            .expect("official TLS scope entry");
        // The compact draw reloads the App arena from the saved App before comparing.
        let exit = draw
            .iter()
            .find(|line| line.text == "mov rsi,[r15+4B8h]")
            .expect("official App arena exit comparison");
        let reset = tree
            .iter()
            .find(|line| line.text == "mov byte ptr [rax+70h],1")
            .expect("independent tree pass per-frame reset");
        for (line, label, immediate) in [
            (&draw[entry + 2], "TLS arena pointer slot", false),
            (exit, "App arena exit source", false),
            (reset, "root tree per-frame state", false),
            (&draw[8], "draw stack alignment", true),
        ] {
            let mut decoder = iced_x86::Decoder::with_ip(
                64,
                image.read(line.addr, line.len).unwrap(),
                line.addr as u64,
                iced_x86::DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            let offsets = decoder.get_constant_offsets(&instruction);
            let field = if immediate {
                offsets.immediate_offset()
            } else {
                offsets.displacement_offset()
            };
            assert_ne!(field, 0, "{label}");
            let at = line.addr + field;
            // Replace the entire original segment, so find_bytes/read cannot see a stale
            // original body behind a short overlay. This never mutates the installed file.
            let changed = Image {
                path: image.path.clone(),
                build_id: None,
                segments: image
                    .segments
                    .iter()
                    .map(|segment| Segment {
                        addr: segment.addr,
                        bytes: if segment.contains(at) {
                            let mut bytes = segment.bytes.to_vec();
                            bytes[at - segment.addr] ^= 1;
                            Cow::Owned(bytes)
                        } else {
                            Cow::Borrowed(segment.bytes.as_ref())
                        },
                        executable: segment.executable,
                        writable: segment.writable,
                    })
                    .collect(),
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pdata: image.pdata,
                pointer_width: image.pointer_width,
            };
            assert!(
                locate_draw_frame(&ReferenceScan::new(&changed)).is_err(),
                "{label}"
            );
        }
    }
}

/// Prove the primary PanesModel Entity occupies its first slot: its constructor forwards its
/// unchanged output to the main=0 ChatPane Entity factory, then initializes the secondary None
/// and other optional pane slots. The separate placement locator proves Workspace membership.
pub fn locate_primary_pane(
    scan: &ReferenceScan<'_, '_>,
    owner_constructor: usize,
    secondary_presence_delta: usize,
) -> Result<usize, String> {
    let mut constructors = Vec::new();
    for call in scan.code_refs(owner_constructor..owner_constructor + 1) {
        let Some(factory) = body(scan, call.function, 4096) else {
            continue;
        };
        if !factory
            .windows(2)
            .any(|w| w[0].text == "xor edx,edx" && w[1].addr == call.line.addr)
            || !has(&factory, "mov rbx,rcx")
            || !has(&factory, "movups [rbx],xmm0")
            || !has(&factory, "movups [rbx+10h],xmm1")
        {
            continue;
        }
        for parent in scan.code_refs(call.function..call.function + 1) {
            let Some(code) = body(scan, parent.function, 128) else {
                continue;
            };
            let Some(index) = code.iter().position(|l| l.addr == parent.line.addr) else {
                continue;
            };
            if !has(&code, "mov rsi,rcx")
                || !has(
                    &code,
                    &format!("mov byte ptr [rsi+{secondary_presence_delta:X}h],2"),
                )
                || !has(&code, "and dword ptr [rsi+20h],0")
                || !has(&code, "and dword ptr [rsi+48h],0")
                || !has(&code, "and dword ptr [rsi+70h],0")
                || !has(&code, "and dword ptr [rsi+98h],0")
                || code[..index]
                    .iter()
                    .any(|l| l.text.starts_with("mov rcx,") || l.text.starts_with("lea rcx,"))
            {
                continue;
            }
            constructors.push(parent.function);
        }
    }
    one(constructors, "primary PanesModel constructor")?;
    Ok(0)
}

fn mounted_sequence(code: &[Line], expected: &[&str]) -> Option<usize> {
    code.windows(expected.len()).position(|lines| {
        lines
            .iter()
            .zip(expected)
            .all(|(line, expected)| match *expected {
                "$call" => line.text.starts_with("call ") && line.target.is_some(),
                "$je" => line.text.starts_with("je ") && line.target.is_some(),
                "$indirect" => line.text.starts_with("call qword ptr ["),
                _ => line.text == *expected,
            })
    })
}

fn official_mounted_constructor(scan: &ReferenceScan<'_, '_>, layout: usize, state: usize) -> bool {
    // Independent typed conversion: move the complete owned 0x260-byte properties into the
    // RichText element, then erase it using a vtable whose request-layout slot tail-calls the
    // exact layout discovered below. The bare model Entity or a focus path is insufficient.
    for text in scan.find_bytes(b"mana_gpui::components::rich_text::RichTextEditor") {
        for reference in scan.code_refs(text..text + 1) {
            let Some(constructor) = body(scan, reference.function, 256) else {
                continue;
            };
            if !has(&constructor, "mov r8d,260h")
                || !has(&constructor, "mov rsi,rcx")
                || !has(&constructor, "mov qword ptr [rsp+5B8h],30h")
                || !has(&constructor, "mov [rsp+5B0h],rax")
            {
                continue;
            }
            for factory in calls(&constructor) {
                let Some(factory) = body(scan, factory, 1024) else {
                    continue;
                };
                if !has(&factory, &format!("mov r8d,{}", frame_hex(state)))
                    || !has(&factory, "mov [rsi+10h],rax")
                {
                    continue;
                }
                for table in factory
                    .iter()
                    .filter(|line| line.text.starts_with("lea rax,["))
                    .filter_map(|line| line.target)
                {
                    if scan.read_usize(table + 8) != state.checked_add(0x78)
                        || scan.read_usize(table + 16) != Some(8)
                    {
                        continue;
                    }
                    let Some(request) = scan.read_usize(table + 32) else {
                        continue;
                    };
                    // This is a leaf tail thunk without its own unwind record. Decode exactly
                    // the reachable instruction instead of borrowing an adjacent function body.
                    if scan.read(request, 5).is_some_and(|bytes| {
                        let lines = x86::disasm(bytes, request, 1);
                        lines.first().is_some_and(|line| {
                            line.len == 5
                                && line.text.starts_with("jmp ")
                                && line.target == Some(layout)
                        })
                    }) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// The current outer RenderOnce takes six arguments. It is never exposed as the four-input
/// hook. Both native element-id paths must preserve Window/App through their own carrier into
/// the same owned-properties closure, which then calls the actual typed RichText renderer.
fn official_mounted_render(
    scan: &ReferenceScan<'_, '_>,
    outer: usize,
    code: &[Line],
    model_type: [u64; 2],
) -> Option<(usize, usize, usize)> {
    if !has(code, "mov rdi,rdx")
        || !has(code, "mov rsi,rcx")
        || !has(code, "lea rax,[rdi+10h]")
        || !has(code, "mov r8d,30h")
    {
        return None;
    }
    let id = code
        .iter()
        .find_map(|line| frame_field(&line.text, "mov r15d,[rdx+", "]"))?;
    if !has(
        code,
        &format!("mov ebx,[rdi+{}]", frame_hex(id.checked_add(4)?)),
    ) {
        return None;
    }
    let prefix = scan.read(outer, 19)?;
    if Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ?? ?? ?? ??")
        .find_in(prefix)
        .first()
        != Some(&0)
    {
        return None;
    }
    let allocation = u32::from_le_bytes(prefix[15..19].try_into().ok()?) as usize;
    if allocation < 0x80 || allocation % 16 != 8 || !has(code, "lea rbp,[rsp+80h]") {
        return None;
    }
    let arg5 = allocation.checked_add(8 * 8 + 0x28)?.checked_sub(0x80)?;
    let arg6 = arg5.checked_add(8)?;
    let dispatch = mounted_sequence(
        code,
        &[
            &format!("mov rcx,[rbp+{}]", frame_hex(arg6)),
            &format!("mov r9,[rbp+{}]", frame_hex(arg5)),
            &format!("mov r15d,[rdx+{}]", frame_hex(id)),
            "test r15d,r15d",
            "$je",
        ],
    )?;
    if dispatch < 2
        || code[dispatch - 2].text != "mov rdi,rdx"
        || code[dispatch - 1].text != "mov rsi,rcx"
    {
        return None;
    }
    // The zero-id edge carries these original Window/App registers directly into its own
    // call block. Instructions on the nonzero-id fallthrough may redefine both registers;
    // their mere presence elsewhere in this function cannot establish this edge's inputs.
    let no_id_entry = code[dispatch + 4].target?;
    let no_id_entry = code.iter().position(|line| line.addr == no_id_entry)?;
    let no_id_arguments = code.get(no_id_entry..no_id_entry + 11)?;
    let capture = no_id_arguments[1]
        .text
        .strip_prefix("mov ")?
        .strip_suffix(",rdi")?;
    let no_id_table = no_id_arguments[2].target?;
    if no_id_arguments[0].text != "add rdi,10h"
        || !capture.starts_with("[rbp")
        || !capture.ends_with(']')
        || !no_id_arguments[2].text.starts_with("lea rax,[")
        || no_id_arguments[3].text != "mov [rsp+30h],rax"
        || no_id_arguments[4].text != format!("lea rax,{capture}")
        || no_id_arguments[5].text != "mov [rsp+28h],rax"
        || no_id_arguments[6].text != "mov [rsp+20h],rcx"
        || !no_id_arguments[7].text.starts_with("lea rdx,[")
        || no_id_arguments[7].target.and_then(|at| scan.read(at, 48))
            != Some(&b"mana_gpui::components::rich_text::RichTextEditor"[..])
        || no_id_arguments[8].text != "mov r8d,30h"
        || no_id_arguments[9].text != "mov rcx,rsi"
        || !no_id_arguments[10].text.starts_with("call ")
    {
        return None;
    }
    let no_id_target = no_id_arguments[10].target?;
    let mut chains = Vec::new();
    for (index, line) in code.iter().enumerate() {
        let Some(table) = line.target.filter(|_| line.text.starts_with("lea rax,[")) else {
            continue;
        };
        if scan.read_usize(table) != Some(0)
            || scan.read_usize(table + 8) != Some(8)
            || scan.read_usize(table + 16) != Some(8)
        {
            continue;
        }
        let closure = scan.read_usize(table + 32)?;
        if scan.read_usize(table + 24) != Some(closure) {
            continue;
        }
        let closure_code = body(scan, closure, 256)?;
        if mounted_sequence(
            &closure_code,
            &[
                "mov rdx,[rdx]",
                "mov rax,[rdx]",
                "mov qword ptr [rdx],2",
                "cmp rax,2",
            ],
        )
        .is_none()
            || !has(&closure_code, "mov rdi,r9")
            || !has(&closure_code, "mov rbx,r8")
            || !has(&closure_code, "add rdx,8")
            || !has(&closure_code, "mov [rsp+48h],rax")
            || mounted_sequence(
                &closure_code,
                &["lea rcx,[rsp+50h]", "mov r8d,258h", "$call"],
            )
            .is_none()
        {
            continue;
        }
        let call = mounted_sequence(
            &closure_code,
            &[
                "lea rdx,[rsp+48h]",
                "mov rcx,r14",
                "mov r8,rbx",
                "mov r9,rdi",
                "$call",
            ],
        )? + 4;
        let render = closure_code[call].target?;
        let render_code = body(scan, render, 20 * 1024)?;
        let model = render_code
            .iter()
            .take(50)
            .find_map(|line| frame_field(&line.text, "lea rcx,[rdx+", "]"))?;
        if model.checked_add(32)? > 0x260
            || !has(&render_code, &format!("mov ecx,[rax+{}]", frame_hex(model)))
            || !has(
                &render_code,
                &format!("mov edx,[rax+{}]", frame_hex(model.checked_add(4)?)),
            )
            || !render_code.iter().any(|line| {
                line.text.starts_with("pcmpeqb xmm0,[")
                    && line.target.is_some_and(|at| {
                        scan.read_usize(at) == Some(model_type[0] as usize)
                            && scan.read_usize(at + 8) == Some(model_type[1] as usize)
                    })
            })
        {
            continue;
        }
        let prefix = scan.read(render, 17)?;
        if Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 B8 ?? ?? ?? ??")
            .find_in(prefix)
            .first()
            != Some(&0)
            || !x86::relocatable(prefix, render)
            || !has(&render_code, "sub rsp,rax")
            || !has(&render_code, "lea rbp,[rsp+80h]")
        {
            continue;
        }
        // The hooked renderer is four-input even though the outer wrapper is six-input.
        let allocation = u32::from_le_bytes(prefix[13..17].try_into().ok()?) as usize;
        if allocation < 0x80 || allocation % 16 != 8 {
            continue;
        }
        let incoming = allocation.checked_add(8 * 8 + 0x28)?;
        if render_code.iter().any(|line| {
            [("[rbp+", incoming - 0x80), ("[rsp+", incoming)]
                .iter()
                .any(|(prefix, bound)| {
                    line.text
                        .split_once(prefix)
                        .and_then(|(_, tail)| tail.split_once(']'))
                        .and_then(|(delta, _)| number(delta))
                        .is_some_and(|delta| delta >= *bound)
                })
        }) {
            continue;
        }
        // Validate the id-bearing carrier: args5/6 are Window/App; args7/8 are capture/table.
        let Some(carrier_call) = code
            .get(index..index + 12)
            .filter(|lines| {
                lines[1].text == "mov [rsp+38h],rax"
                    && lines[3].text == "mov [rsp+30h],rax"
                    && lines[4].text == format!("mov rax,[rbp+{}]", frame_hex(arg6))
                    && lines[5].text == "mov [rsp+28h],rax"
                    && lines[6].text == format!("mov rax,[rbp+{}]", frame_hex(arg5))
                    && lines[7].text == "mov [rsp+20h],rax"
                    && lines[9].text == "mov edx,r15d"
                    && lines[10].text == "mov r8d,ebx"
            })
            .and_then(|lines| lines[11].target)
        else {
            continue;
        };
        let carrier = body(scan, carrier_call, 4096)?;
        let carrier_prefix = scan.read(carrier_call, 19)?;
        if Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ?? ?? ?? ??")
            .find_in(carrier_prefix)
            .first()
            != Some(&0)
        {
            continue;
        }
        let allocation = u32::from_le_bytes(carrier_prefix[15..19].try_into().ok()?) as usize;
        if allocation < 0x80 || allocation % 16 != 8 || !has(&carrier, "lea rbp,[rsp+80h]") {
            continue;
        }
        let slot = allocation.checked_add(8 * 8 + 0x28)?.checked_sub(0x80)?;
        if !has(&carrier, &format!("mov r14,[rbp+{}]", frame_hex(slot)))
            || !has(
                &carrier,
                &format!("mov rdi,[rbp+{}]", frame_hex(slot.checked_add(8)?)),
            )
            || mounted_sequence(
                &carrier,
                &[
                    &format!("mov rax,[rbp+{}]", frame_hex(slot.checked_add(24)?)),
                    &format!("mov rdx,[rbp+{}]", frame_hex(slot.checked_add(16)?)),
                    "mov rax,[rax+20h]",
                    "lea rcx,[rbp+228h]",
                    "mov r8,r14",
                    "mov r9,rdi",
                    "$indirect",
                ],
            )
            .is_none()
        {
            continue;
        }
        // The no-id carrier invokes the same render closure with the original Window/App.
        let no_id = [no_id_target].into_iter().find_map(|at| {
            let candidate = body(scan, at, 512)?;
            (has(&candidate, "mov rdi,r9")
                && has(&candidate, "sub rsp,68h")
                && has(&candidate, "lea rbp,[rsp+60h]")
                && has(&candidate, "mov r14,[rbp+70h]")
                && has(&candidate, "mov r15,[rbp+78h]")
                && has(&candidate, "mov r13,[rbp+80h]")
                && mounted_sequence(
                    &candidate,
                    &[
                        "mov rax,[r13+20h]",
                        "lea rcx,[rbp-28h]",
                        "mov rdx,r15",
                        "mov r8,rdi",
                        "mov r9,r14",
                        "$indirect",
                    ],
                )
                .is_some())
            .then_some(at)
        })?;
        if no_id != no_id_target
            || scan.read_usize(no_id_table) != Some(0)
            || scan.read_usize(no_id_table + 8) != Some(8)
            || scan.read_usize(no_id_table + 16) != Some(8)
        {
            continue;
        }
        let no_id_closure = scan.read_usize(no_id_table + 32)?;
        if no_id_closure == closure
            || body(scan, no_id_closure, 256).is_none_or(|lines| {
                !calls(&lines).contains(&render)
                    || !has(&lines, "mov rdi,r9")
                    || !has(&lines, "mov rbx,r8")
                    || !has(&lines, "mov r8d,258h")
                    || mounted_sequence(
                        &lines,
                        &[
                            "lea rdx,[rsp+48h]",
                            "mov rcx,r14",
                            "mov r8,rbx",
                            "mov r9,rdi",
                            "$call",
                        ],
                    )
                    .is_none_or(|at| lines[at + 4].target != Some(render))
            })
        {
            continue;
        }
        for caller in scan.code_refs(outer..outer + 1) {
            let layout = body(scan, caller.function, 1024)?;
            let state = layout
                .iter()
                .find_map(|line| frame_field(&line.text, "mov word ptr [rcx+", "],1"))?;
            if has(&layout, "mov rsi,rdx")
                && has(&layout, "mov rdi,r8")
                && has(&layout, "mov rbx,rcx")
                && has(&layout, "test al,al")
                && has(
                    &layout,
                    &format!("mov byte ptr [rcx+{}],0", frame_hex(state)),
                )
                && mounted_sequence(
                    &layout,
                    &[
                        "mov [rsp+28h],rdi",
                        "mov [rsp+20h],rsi",
                        "lea rcx,[rbp+30h]",
                        "mov rdx,rbx",
                        "$call",
                    ],
                )
                .is_some_and(|at| layout[at + 4].target == Some(outer))
                && official_mounted_constructor(scan, caller.function, state)
            {
                chains.push((render, caller.function, model));
            }
        }
    }
    chains.sort_unstable();
    chains.dedup();
    match chains.as_slice() {
        [chain] => Some(*chain),
        _ => None,
    }
}

/// Locate the real Element request-layout -> RichText render chain, not a deferred field builder.
/// This proves tree participation; it does not by itself classify a source chat-input receiver.
pub fn locate_mounted_render(
    scan: &ReferenceScan<'_, '_>,
    model_type: [u64; 2],
) -> Result<MountedRender, String> {
    if let Some(mounted) = current_mounted::locate(scan, model_type) {
        return Ok(mounted);
    }
    let image: &Image<'_> = scan;
    let mut choices = Vec::new();
    for text in scan.find_bytes(b"mana_gpui::components::rich_text::RichTextEditor") {
        for reference in scan.code_refs(text..text + 1) {
            let Some(render_once) = body(image, reference.function, 512) else {
                continue;
            };
            if let Some(chain) =
                official_mounted_render(scan, reference.function, &render_once, model_type)
            {
                choices.push(chain);
            }
            if !has(&render_once, "mov rdi,rdx")
                || !has(&render_once, "mov r12d,[rdx+608h]")
                || !has(&render_once, "lea rax,[rdi+10h]")
                || !has(&render_once, "mov r8d,30h")
            {
                continue;
            }
            for table in render_once
                .iter()
                .filter(|l| l.text.starts_with("lea rax,["))
                .filter_map(|l| l.target)
            {
                if image.read_usize(table) != Some(0)
                    || image.read_usize(table + 8) != Some(8)
                    || image.read_usize(table + 16) != Some(8)
                {
                    continue;
                }
                let Some(call) = image.read_usize(table + 32) else {
                    continue;
                };
                let Some(closure) = body(image, call, 256) else {
                    continue;
                };
                if !has(&closure, "mov rdx,[rdx]") || !has(&closure, "mov r8d,360h") {
                    continue;
                }
                for render in calls(&closure) {
                    let Some(code) = body(image, render, 20 * 1024) else {
                        continue;
                    };
                    if !has(&code, "mov r15,r9") || !has(&code, "mov rbx,r8") {
                        continue;
                    }
                    let model = code.iter().take(50).find_map(|l| {
                        l.text
                            .strip_prefix("lea rcx,[rdx+")
                            .and_then(|s| s.strip_suffix(']'))
                            .and_then(number)
                    });
                    let Some(model_offset) = model else { continue };
                    if !has(&code, &format!("mov ecx,[rax+{model_offset:X}h]"))
                        || !has(&code, &format!("mov edx,[rax+{:X}h]", model_offset + 4))
                        || !code.iter().any(|l| {
                            l.text.starts_with("pcmpeqb xmm0,[")
                                && l.target.is_some_and(|at| {
                                    image.read_usize(at) == Some(model_type[0] as usize)
                                        && image.read_usize(at + 8) == Some(model_type[1] as usize)
                                })
                        })
                    {
                        continue;
                    }
                    let Some(prefix) = image.read(render, 17) else {
                        continue;
                    };
                    if Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 B8 ?? ?? ?? ??")
                        .find_in(prefix)
                        .first()
                        != Some(&0)
                        || !x86::relocatable(prefix, render)
                    {
                        continue;
                    }
                    // Native request-layout enters with the unrendered element state (tag0), calls
                    // this render-once wrapper, then installs tag1 + the resulting native element.
                    for caller in scan.code_refs(reference.function..reference.function + 1) {
                        let Some(layout) = body(image, caller.function, 1024) else {
                            continue;
                        };
                        if has(&layout, "cmp byte ptr [rbp-50h],0")
                            && has(&layout, "mov word ptr [rcx+620h],1")
                            && has(&layout, "mov rdx,r14")
                            && has(&layout, "xor r9d,r9d")
                        {
                            choices.push((render, caller.function, model_offset));
                        }
                    }
                }
            }
        }
    }
    choices.sort_unstable();
    choices.dedup();
    let [(render, request_layout, model_offset)] = choices.as_slice() else {
        return Err(format!(
            "composer mounted render: expected one Element chain, found {}",
            choices.len()
        ));
    };
    Ok(MountedRender {
        render: *render,
        request_layout: *request_layout,
        model_offset: *model_offset,
        model_type,
    })
}

#[cfg(test)]
mod mounted_render_tests {
    use super::*;
    use phoenix_hook::image::Segment;
    use std::borrow::Cow;

    fn changed<'a>(image: &'a Image<'a>, at: usize, mask: u8) -> Image<'a> {
        Image {
            path: image.path.clone(),
            build_id: None,
            segments: image
                .segments
                .iter()
                .map(|segment| Segment {
                    addr: segment.addr,
                    bytes: if segment.contains(at) {
                        let mut bytes = segment.bytes.to_vec();
                        bytes[at - segment.addr] ^= mask;
                        Cow::Owned(bytes)
                    } else {
                        Cow::Borrowed(segment.bytes.as_ref())
                    },
                    executable: segment.executable,
                    writable: segment.writable,
                })
                .collect(),
            eh_frame_hdr: image.eh_frame_hdr,
            arm_exidx: image.arm_exidx,
            pdata: image.pdata,
            pointer_width: image.pointer_width,
        }
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn official_mounted_render_requires_typed_properties_and_real_element_layout() {
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = binary.image();
        let scan = ReferenceScan::new(image);
        // Independently recovered current RichTextEditorModel type, not a last-focused model.
        let model_type = [0x3e09c2eeecd9376a, 0x0984a28b399b447c];
        let metadata = locate_mounted_render(&scan, model_type).unwrap();
        let render = body(image, metadata.render, 20 * 1024).unwrap();
        let layout = body(image, metadata.request_layout, 1024).unwrap();
        let entity = render
            .iter()
            .find(|line| {
                frame_field(&line.text, "lea rcx,[rdx+", "]") == Some(metadata.model_offset)
            })
            .unwrap();
        let state = layout
            .iter()
            .find(|line| frame_field(&line.text, "mov word ptr [rcx+", "],1").is_some())
            .unwrap();
        for (line, immediate, label) in [
            (entity, false, "typed properties Entity field"),
            (state, true, "request-layout mounted transition"),
        ] {
            let mut decoder = iced_x86::Decoder::with_ip(
                64,
                image.read(line.addr, line.len).unwrap(),
                line.addr as u64,
                iced_x86::DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            let offsets = decoder.get_constant_offsets(&instruction);
            let field = if immediate {
                offsets.immediate_offset()
            } else {
                offsets.displacement_offset()
            };
            assert_ne!(field, 0, "{label}");
            let at = line.addr + field;
            let changed = changed(image, at, 1);
            assert!(
                locate_mounted_render(&ReferenceScan::new(&changed), model_type).is_err(),
                "{label}"
            );
        }
        let outer = calls(&layout)
            .into_iter()
            .find_map(|at| {
                let code = body(image, at, 512)?;
                code.iter()
                    .any(|line| line.text.starts_with("mov r15d,[rdx+"))
                    .then_some(code)
            })
            .expect("native RenderOnce outer");
        let app = outer
            .iter()
            .find(|line| line.text == "mov [rsp+20h],rcx")
            .expect("no-id original App argument");
        assert_eq!(
            image.read(app.addr, app.len),
            Some(&[0x48, 0x89, 0x4c, 0x24, 0x20][..])
        );
        // Change just the source register RCX -> RDX in the complete backing segment.
        // A global initial App load and an intact downstream carrier must not authorize it.
        let changed = changed(image, app.addr + 2, 0x18);
        assert!(locate_mounted_render(&ReferenceScan::new(&changed), model_type).is_err());
        assert!(locate_mounted_render(&scan, [model_type[0] ^ 1, model_type[1]]).is_err());
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Callback {
    pub table: usize,
    pub words: [usize; 5],
    pub owner_weak: Option<usize>,
    pub model_weak: Option<usize>,
    /// Public native type name only. Unknown observers must never become insertion receivers.
    pub owner: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lifecycle {
    pub subscribe: usize,
    pub subscription_profile: SubscriptionProfile,
    pub event_type: [u64; 2],
    pub model_type: [u64; 2],
    pub callbacks: Vec<Callback>,
    pub weak_clone: usize,
    pub weak_drop: usize,
    pub upgrade: usize,
    pub strong_drop: usize,
    pub window_lookup: usize,
    pub window_map: usize,
    pub window_id: usize,
    pub entity_map_weak: usize,
    pub event_dispatch: usize,
    pub event_fold: usize,
    pub event_invoke: usize,
}
fn body(image: &Image<'_>, at: usize, bound: usize) -> Option<Vec<Line>> {
    let (start, end) = image.function_bounds(at)?;
    if start != at || end - start > bound {
        return None;
    }
    Some(x86::disasm(
        image.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
fn calls(lines: &[Line]) -> Vec<usize> {
    lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|l| l.text == text)
}
fn one(mut values: Vec<usize>, name: &str) -> Result<usize, String> {
    values.sort_unstable();
    values.dedup();
    match values.as_slice() {
        [value] => Ok(*value),
        _ => Err(format!(
            "composer lifecycle {name}: expected one, found {}",
            values.len()
        )),
    }
}
fn number(text: &str) -> Option<usize> {
    usize::from_str_radix(text.trim_end_matches('h'), 16).ok()
}
fn callback(image: &Image<'_>, table: usize, weak_drop: usize, update: usize) -> Option<Callback> {
    let mut words = [0; 5];
    for (i, word) in words.iter_mut().enumerate() {
        *word = image.read_usize(table + i * 8)?;
    }
    if words[1] > 4096
        || words[2] != 8
        || !image.is_code(words[0])
        || !image.is_code(words[3])
        || !image.is_code(words[4])
    {
        return None;
    }
    let drop = body(image, words[0], 1024)?;
    let offsets: Vec<_> = drop
        .iter()
        .enumerate()
        .filter_map(|(i, line)| {
            (line.target == Some(weak_drop)
                && (line.text.starts_with("call ") || line.text.starts_with("jmp ")))
            .then(|| {
                drop[..i]
                    .iter()
                    .rev()
                    .take(4)
                    .find_map(|l| l.text.strip_prefix("add rcx,").and_then(number))
            })
            .flatten()
        })
        .collect();
    // This is capture metadata, not a heuristic scan of an arbitrary live allocation. Only native
    // drop glue which proves exactly two WeakEntity owner slots authorizes the two 32-byte borrows.
    let weak = if offsets.len() == 2
        && offsets[0] >= 8
        && offsets[1] >= offsets[0] + 32
        && offsets[1] + 24 <= words[1]
    {
        Some((offsets[0] - 8, offsets[1] - 8))
    } else {
        None
    };
    Some(Callback {
        table,
        words,
        owner_weak: weak.map(|x| x.0).or_else(|| {
            (offsets.len() == 1 && offsets[0] >= 8 && offsets[0] + 24 <= words[1])
                .then(|| offsets[0] - 8)
        }),
        model_weak: weak.map(|x| x.1),
        owner: owner_name(image, words[4], update)
            .unwrap_or_else(|| "unclassified native observer".into()),
    })
}
fn owner_name(image: &Image<'_>, entry: usize, update: usize) -> Option<String> {
    let mut pending = vec![(entry, 0)];
    let mut seen = BTreeSet::new();
    while let Some((entry, depth)) = pending.pop() {
        if !seen.insert(entry) || seen.len() > 48 {
            continue;
        }
        let Some(lines) = body(image, entry, 2048) else {
            continue;
        };
        for window in lines.windows(9) {
            if !window
                .iter()
                .any(|l| l.target == Some(update) && l.text.starts_with("call "))
            {
                continue;
            }
            for (i, line) in window.iter().enumerate() {
                if !line.text.starts_with("lea r8,[") {
                    continue;
                }
                let Some(address) = line.target else { continue };
                let length = window[i + 1..]
                    .iter()
                    .find_map(|l| l.text.strip_prefix("mov r9d,").and_then(number))
                    .or_else(|| {
                        window[i + 1..].windows(2).find_map(|w| {
                            (w[1].text == "pop r9")
                                .then(|| w[0].text.strip_prefix("push ").and_then(number))
                                .flatten()
                        })
                    });
                let Some(length) = length.filter(|l| (8..=200).contains(l)) else {
                    continue;
                };
                let Some(bytes) = image.read(address, length) else {
                    continue;
                };
                if let Ok(name) = std::str::from_utf8(bytes) {
                    if name.starts_with("discord_desktop") && name.contains("::") {
                        return Some(name.into());
                    }
                }
            }
        }
        if depth < 3 {
            pending.extend(calls(&lines).into_iter().map(|f| (f, depth + 1)));
        }
    }
    None
}
/// Immutable invocation evidence only. Runtime callers must use the independently
/// validated subscription profile and still prove owner/Window/domain readiness.
pub fn locate_invocation(
    scan: &ReferenceScan<'_, '_>,
    profile: SubscriptionProfile,
) -> Result<(usize, usize, usize), String> {
    match profile {
        SubscriptionProfile::Legacy => invocation_legacy(scan),
        SubscriptionProfile::Official => invocation_official(scan),
    }
}

fn invocation_sequence(code: &[Line], expected: &[&str]) -> Option<usize> {
    let mut found = code
        .windows(expected.len())
        .enumerate()
        .filter_map(|(index, window)| {
            window
                .iter()
                .zip(expected)
                .all(|(line, expected)| match *expected {
                    "$call" => line.text.starts_with("call ") && line.target.is_some(),
                    "$indirect" => line.text.starts_with("call qword ptr ["),
                    "$je" => line.text.starts_with("je ") && line.target.is_some(),
                    "$jne" => line.text.starts_with("jne ") && line.target.is_some(),
                    "$jle" => line.text.starts_with("jle ") && line.target.is_some(),
                    "$jbe" => line.text.starts_with("jbe ") && line.target.is_some(),
                    "$jmp" => line.text.starts_with("jmp ") && line.target.is_some(),
                    "$lea" => line.text.starts_with("lea ") && line.target.is_some(),
                    "$type" => line.text.starts_with("movups xmm0,[") && line.target.is_some(),
                    _ => line.text == *expected,
                })
                .then_some(index)
        });
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

fn invocation_official(scan: &ReferenceScan<'_, '_>) -> Result<(usize, usize, usize), String> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    // The App registry address is independently proved by the native subscribe
    // profile. The current dispatcher saves its address instead of loading it inline.
    for at in scan.scan(Pattern::new("49 8D 85 10 04 00 00")) {
        let Some((entry, _)) = scan.function_bounds(at) else {
            continue;
        };
        if !seen.insert(entry) {
            continue;
        }
        let Some(dispatch) = body(scan, entry, 65536) else {
            continue;
        };
        if let Some((fold, invoke)) = official_dispatch_invocation(scan, &dispatch) {
            found.push((entry, fold, invoke));
        }
    }
    found.sort_unstable();
    found.dedup();
    match found.as_slice() {
        [value] => Ok(*value),
        _ => Err(format!(
            "official composer FnMut dispatch/drop graph: expected one, found {}",
            found.len()
        )),
    }
}

fn official_dispatch_invocation(
    scan: &ReferenceScan<'_, '_>,
    dispatch: &[Line],
) -> Option<(usize, usize)> {
    let app = invocation_sequence(dispatch, &["mov r13,rcx"])?;
    let registry = invocation_sequence(dispatch, &["lea rax,[r13+410h]", "mov [rbp+0D8h],rax"])?;
    let packet = invocation_sequence(
        dispatch,
        &[
            "add rcx,20h",
            "mov [rbp+270h],rsi",
            "mov [rbp+278h],r15",
            "movdqu xmm0,[rcx]",
            "movdqa [rbp+220h],xmm0",
            "mov rcx,[rcx+10h]",
            "mov [rbp+230h],rcx",
            "mov rcx,[rbp+220h]",
            "cmp byte ptr [rcx+10h],0",
            "lea rdx,[rbp+290h]",
            "mov [rbp+2A8h],rcx",
            "$je",
            "movdqu xmm0,[rbp+228h]",
            "mov [rbp+290h],r9d",
            "mov [rbp+294h],eax",
            "mov rax,[rbp+0D8h]",
            "mov rax,[rax]",
            "inc qword ptr [rax]",
            "$je",
            "mov [rbp+2A0h],rax",
            "mov [rbp+1F0h],rax",
            "mov [rbp+100h],rdi",
            "movdqu [rbp+108h],xmm0",
            "mov [rbp+118h],r13",
            "lea rsi,[rbp+1F0h]",
            "mov rcx,rsi",
            "lea r8,[rbp+100h]",
            "$call",
            "nop",
            "mov rax,[rbp+2A0h]",
            "dec qword ptr [rax]",
            "$jne",
            "mov rcx,rsi",
            "$call",
            "nop",
            "mov rax,[rbp+2A8h]",
            "dec qword ptr [rax]",
            "$jne",
            "lea rcx,[rbp+220h]",
            "$call",
        ],
    )?;
    let type_ptr = invocation_sequence(dispatch, &["lea rdi,[rbp+270h]"])?;
    let app_save = invocation_sequence(dispatch, &["mov [rbp+240h],r13"])?;
    // Earlier dispatcher phases use R13 as a temporary. The event-queue phase
    // restores the original App from its pinned slot before constructing this packet.
    let app_restore = dispatch[..packet]
        .iter()
        .rposition(|line| line.text == "mov r13,[rbp+240h]")?;
    if !(app < registry
        && registry < type_ptr
        && type_ptr < app_save
        && app_save < app_restore
        && app_restore < packet)
        || dispatch[app_restore + 1..packet].iter().any(|line| {
            line.text
                .split_once(',')
                .is_some_and(|(dst, _)| dst.ends_with(" r13") || dst.ends_with(" r13d"))
        })
        || dispatch[type_ptr + 1..packet].iter().any(|line| {
            line.text
                .split_once(',')
                .is_some_and(|(dst, _)| dst.ends_with(" rdi") || dst.ends_with(" edi"))
        })
        || dispatch[registry + 2..packet]
            .iter()
            .any(|line| line.text.starts_with("mov [rbp+0D8h],"))
    {
        return None;
    }
    // The two words copied into the TypeId scratch and owner key come from the
    // actual queued event, not from a guessed current Window or focused Entity.
    invocation_sequence(
        dispatch,
        &[
            "movzx r11d,word ptr [r8+rax]",
            "cmp r11d,0FFFFh",
            "$je",
            "lea rcx,[r8+rax]",
            "movzx r10d,word ptr [r8+rax+2]",
            "mov edx,[r8+rax+4]",
            "mov rsi,[r8+rax+8]",
            "mov r15,[r8+rax+10h]",
            "mov r9d,[r8+rax+18h]",
            "mov eax,[r8+rax+1Ch]",
        ],
    )?;
    let fold = dispatch[packet + 27].target?;
    let code = body(scan, fold, 2048)?;
    let invoke = official_fold_invocation(scan, &code)?;
    Some((fold, invoke))
}

fn official_fold_invocation(scan: &ReferenceScan<'_, '_>, fold: &[Line]) -> Option<usize> {
    invocation_sequence(
        fold,
        &[
            "mov r14,[rcx]",
            "cmp qword ptr [r14+10h],0",
            "$jne",
            "mov qword ptr [r14+10h],0FFFFFFFFFFFFFFFFh",
            "mov rax,[r14+18h]",
            "test rax,rax",
            "$je",
            "lea r15,[r14+18h]",
            "mov rcx,[r14+20h]",
            "mov r13d,[rdx]",
            "mov r12d,[rdx+4]",
        ],
    )?;
    // Both owner key words participate in the lookup; an absent/mismatched owner
    // does not yield a callback group. The complete captured group is moved out.
    let owner = invocation_sequence(
        fold,
        &[
            "cmp r12d,[r11+rdx*8+4]",
            "$jne",
            "cmp r13d,[r11+rdx*8]",
            "seta bl",
            "sbb bl,0",
            "cmp bl,1",
            "$jne",
            "lea rdi,[r11+rdx*8]",
            "inc rdx",
            "add r9,18h",
            "add rdi,8",
            "cmp rdi,rsi",
            "$jne",
            "$jmp",
        ],
    )?;
    let equality = invocation_sequence(
        fold,
        &[
            "movzx r10d,bl",
            "test r10d,r10d",
            "$jne",
            "mov rax,[r9+10h]",
            "mov [rbp+50h],rax",
            "movups xmm0,[r9]",
            "movaps [rbp+40h],xmm0",
            "mov qword ptr [r9],0",
            "mov qword ptr [r9+10h],0",
            "mov rax,[rbp+50h]",
            "mov [rbp+30h],rax",
            "movaps xmm0,[rbp+40h]",
            "movaps [rbp+20h],xmm0",
            "inc qword ptr [r14+10h]",
            "mov [rbp+8],r8",
        ],
    )?;
    if fold[owner + 1].target != Some(fold[owner + 3].addr)
        || fold[owner + 6].target != Some(fold[equality].addr)
        || fold[owner + 12].target != Some(fold[owner].addr)
    {
        return None;
    }
    invocation_sequence(
        fold,
        &["lea rax,[rbp+8]", "mov [rbp-58h],rax", "lea rsi,[rbp-50h]"],
    )?;
    invocation_sequence(fold, &["lea rbx,[rbp-28h]", "lea r14,[rbp-58h]"])?;
    let call = invocation_sequence(
        fold,
        &[
            "mov rcx,rbx",
            "mov rdx,rsi",
            "mov r8,r14",
            "$call",
            "nop",
            "cmp qword ptr [rbp-20h],0",
            "$je",
        ],
    )?;
    let invoke = fold[call + 3].target?;
    let invoker = body(scan, invoke, 1024)?;
    official_event_invoke(&invoker)?;
    // Removed records return flag/TypeId16/Box-pair to this fold. Release their
    // subscription flag, call the paired destructor, then deallocate size/align.
    let removed = invocation_sequence(
        fold,
        &[
            "movups xmm0,[rbp-28h]",
            "movups xmm1,[rbp-18h]",
            "movups xmm2,[rbp-8]",
            "movaps [rbp+40h],xmm0",
            "movaps [rbp+60h],xmm2",
            "movaps [rbp+50h],xmm1",
            "mov rax,[rbp+48h]",
            "dec qword ptr [rax]",
            "$jne",
            "mov rcx,rdi",
            "$call",
            "mov rax,[rbp+60h]",
            "mov [rbp+10h],rax",
            "mov rax,[rbp+68h]",
            "mov [rbp+18h],rax",
            "mov rax,[rax]",
            "test rax,rax",
            "$je",
            "mov rcx,[rbp+10h]",
            "$indirect",
            "nop",
            "mov rcx,[rbp+10h]",
            "mov rax,[rbp+18h]",
            "mov rdx,[rax+8]",
            "test rdx,rdx",
            "$je",
            "mov r8,[rax+10h]",
            "$call",
            "$jmp",
        ],
    )?;
    if call + 7 != removed
        || fold[removed + 8].target != Some(fold[removed + 11].addr)
        || fold[removed + 17].target != Some(fold[removed + 21].addr)
        || fold[removed + 25].target != Some(fold[call].addr)
        || fold[removed + 28].target != Some(fold[call].addr)
    {
        return None;
    }
    // Reentrant subscriptions are merged back only after exclusive ownership of
    // this registry is restored. The local moved group is then dropped natively.
    invocation_sequence(
        fold,
        &[
            "mov rsi,[rbp+78h]",
            "cmp qword ptr [rsi+10h],0",
            "$jne",
            "mov qword ptr [rsi+10h],0FFFFFFFFFFFFFFFFh",
        ],
    )?;
    invocation_sequence(
        fold,
        &[
            "mov rax,[rbp+30h]",
            "mov [rbp+50h],rax",
            "movaps xmm0,[rbp+20h]",
            "movaps [rbp+40h],xmm0",
            "mov qword ptr [rbp+20h],0",
            "mov qword ptr [rbp+30h],0",
            "lea rdx,[rbp+40h]",
            "$call",
            "nop",
            "mov rax,[rbp+78h]",
            "inc qword ptr [rax+10h]",
        ],
    )?;
    invocation_sequence(fold, &["lea rcx,[rbp+20h]", "$call", "nop"])?;
    Some(invoke)
}

fn official_event_invoke(code: &[Line]) -> Option<()> {
    invocation_sequence(
        code,
        &[
            "mov rsi,rcx",
            "mov rax,[rdx+10h]",
            "mov r12,[rdx+18h]",
            "mov rbp,[rdx+20h]",
            "mov qword ptr [rdx+10h],0",
            "test rax,rax",
            "$je",
            "mov rdi,rdx",
            "lea r14,[rdx+10h]",
            "mov r15,[r8]",
        ],
    )?;
    let entry = invocation_sequence(
        code,
        &[
            "lea rax,[rbp*4]",
            "add rax,rbp",
            "mov rbx,[r13+rax*8+60h]",
            "movzx ecx,byte ptr [rbx+10h]",
            "test ecx,ecx",
            "$je",
            "cmp ecx,1",
            "$jne",
            "lea rax,[rax*8+60h]",
            "add rax,r13",
            "mov rcx,[r15]",
            "mov rdx,[rcx]",
            "movdqu xmm0,[rax+8]",
            "movdqu xmm1,[rdx]",
            "pcmpeqb xmm1,xmm0",
            "pmovmskb edx,xmm1",
            "cmp edx,0FFFFh",
            "$jne",
            "mov rdx,[rcx+8]",
            "mov r8,[rcx+10h]",
            "mov r9,[rcx+18h]",
            "mov rcx,[rax+18h]",
            "mov rax,[rax+20h]",
            "mov rax,[rax+20h]",
            "$indirect",
            "test al,al",
            "$je",
            "cmp byte ptr [rbx+10h],2",
            "$je",
        ],
    )?;
    // Forty-byte entries contain flag + TypeId16 + the owned Box pair. The
    // callback receives capture, borrowed event data, event vtable and App: R8
    // is NOT a Window. Native owner callbacks resolve their own Window separately.
    let removed = invocation_sequence(
        code,
        &[
            "mov rax,[rdi]",
            "dec qword ptr [rax]",
            "mov [rsp+20h],r13",
            "mov [rsp+28h],r12",
            "mov [rsp+30h],rbp",
            "add rdi,8",
            "lea rcx,[rsp+38h]",
            "lea rdx,[rsp+20h]",
            "mov r8,rdi",
            "$call",
            "lea rcx,[rsp+68h]",
            "mov rax,[rcx+10h]",
            "mov [r14+10h],rax",
            "movups xmm0,[rcx]",
            "movups [r14],xmm0",
            "movups xmm0,[rsp+38h]",
            "movups xmm1,[rsp+48h]",
            "movups xmm2,[rsp+58h]",
            "movups [rsi+20h],xmm2",
            "movups [rsi+10h],xmm1",
            "movups [rsi],xmm0",
            "$jmp",
        ],
    )?;
    if code[entry + 7].target != Some(code[removed].addr)
        || code[entry + 26].target != Some(code[removed].addr)
        || code[entry + 28].target != Some(code[removed].addr)
        || code[entry + 5].target != code[entry + 17].target
    {
        return None;
    }
    invocation_sequence(code, &["mov [rdi+20h],rbp", "movups [rdi+10h],xmm6"])?;
    invocation_sequence(code, &["mov qword ptr [rsi+8],0", "mov rax,rsi"])?;
    Some(())
}

#[cfg(test)]
mod invocation_tests {
    use super::*;
    use phoenix_hook::image::Segment;
    use std::borrow::Cow;

    fn changed<'a>(image: &'a Image<'a>, at: usize) -> Image<'a> {
        Image {
            path: image.path.clone(),
            build_id: None,
            segments: image
                .segments
                .iter()
                .map(|segment| Segment {
                    addr: segment.addr,
                    bytes: if segment.contains(at) {
                        let mut bytes = segment.bytes.to_vec();
                        bytes[at - segment.addr] ^= 1;
                        Cow::Owned(bytes)
                    } else {
                        Cow::Borrowed(segment.bytes.as_ref())
                    },
                    executable: segment.executable,
                    writable: segment.writable,
                })
                .collect(),
            eh_frame_hdr: image.eh_frame_hdr,
            arm_exidx: image.arm_exidx,
            pdata: image.pdata,
            pointer_width: image.pointer_width,
        }
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current PE"]
    fn current_ownership_joins_editor_lookup_window_and_event() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture");
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = binary.image();
        let scan = ReferenceScan::new(image);
        let base = image.pdata.unwrap().0;
        // Fixture values come from the separately verified current Reply and editor bindings.
        let edit = EditorSubscription {
            factory: base + 0x6386e2b,
            subscribe: base + 0x5e25f16,
            editor_type: [0x3506f3ce1040e63f, 0x960ca65a8c998c7a],
            editor_drop: base + 0x773b,
        };
        let facts = LifecycleFacts {
            weak_drop: base + 0x1884bd0,
            update: base + 0xb927da0,
            downgrade: base + 0xb8f97a0,
            upgrade: base + 0xb92fe40,
        };
        let life = locate_from_facts(&scan, facts, &edit).unwrap();
        // 2.0.102170 keeps the inputs and moves these outputs. Select by exact Friends body.
        let (build, _) = current::friends_render(&scan).unwrap();
        let pick = |old: usize, new: usize| match build {
            current::Build::V101989 => old,
            current::Build::V102170 => new,
        };
        assert_eq!(life.subscription_profile, SubscriptionProfile::Official);
        assert_eq!(life.window_map, 0x5c0);
        assert_eq!(life.window_id, 0x3958);
        assert_eq!(life.entity_map_weak, 0x68);
        assert_eq!(life.window_lookup - base, 0x3f39fbf);
        assert_eq!(life.event_dispatch - base, 0xb9214e0);
        assert_eq!(life.event_fold - base, pick(0xce9af90, 0xce9cd00));
        assert_eq!(life.event_invoke - base, pick(0xce97f10, 0xce99c80));
        let panes = life
            .callbacks
            .iter()
            .filter(|c| c.owner == "discord_desktop_chat::chat::pane::ChatPaneView")
            .map(|c| c.table - base)
            .collect::<Vec<_>>();
        // The two Window-owning editor observers share a dispatcher. The third
        // typed pane observer performs its update without Window lookup.
        assert_eq!(
            panes,
            [
                pick(0x148fc9a0, 0x149019b0),
                pick(0x148fc9d8, 0x149019e8),
                pick(0x1494cd70, 0x14951d80),
            ]
        );

        let domains = domains::locate(&scan, &life, &edit, facts.update).unwrap();
        assert_eq!(
            domains.ordinary.map(|table| table - base),
            [pick(0x148fc9a0, 0x149019b0), pick(0x148fc9d8, 0x149019e8)]
        );
        assert_eq!(
            domains.field_state_table - base,
            pick(0x1758dbd0, 0x17592be0)
        );
        assert_eq!(domains.native_fields, [domains.field_state_table]);
        let search = search::locate(&scan, &life, domains.field_state_table).unwrap();
        assert_eq!(search.guild_table - base, pick(0x141af530, 0x141b4540));
        assert_eq!(search.friends_table - base, pick(0x14401e20, 0x14406e30));
        assert_eq!(search.friends_words[1..3], [64, 8]);
        assert_eq!(search.field_state_table, domains.field_state_table);
        assert!(search::locate(&scan, &life, search.guild_table).is_err());
        assert!(domains::locate(&scan, &life, &edit, facts.downgrade).is_err());

        let mut wrong_upgrade = facts;
        wrong_upgrade.upgrade = facts.downgrade;
        assert!(locate_from_facts(&scan, wrong_upgrade, &edit).is_err());
        let mut wrong_type = edit;
        wrong_type.editor_type[0] ^= 1;
        assert!(locate_from_facts(&scan, facts, &wrong_type).is_err());
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn official_ownership_requires_full_owner_and_window_generations() {
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = binary.image();
        // Fixture inputs previously recovered by the source-owned raw editor scanner;
        // these are not runtime discovery fallbacks or callable test operations.
        let edit = EditorSubscription {
            factory: 0x1467e4a52,
            subscribe: 0x146675bed,
            editor_type: [0x3e09c2eeecd9376a, 0x0984a28b399b447c],
            editor_drop: 0x1400090f1,
        };
        let facts = LifecycleFacts {
            weak_drop: 0x141596910,
            update: 0x149b8cef0,
            downgrade: 0x149b656e0,
            upgrade: 0x149b93e00,
        };
        let life = locate_from_facts(&ReferenceScan::new(image), facts, &edit).unwrap();
        assert_eq!(life.subscription_profile, SubscriptionProfile::Official);
        assert!(
            life.callbacks
                .iter()
                .filter(|c| c.words[1] == 80)
                .any(|c| c.owner == "discord_desktop_chat::chat::pane::ChatPaneView")
        );
        let inline = body(image, edit.subscribe, 1024).unwrap();
        let direct = life
            .callbacks
            .iter()
            .find(|c| inline.iter().any(|l| l.target == Some(c.table)))
            .unwrap();
        let callback = body(image, direct.words[4], 128).unwrap();
        let helper = body(image, calls(&callback)[0], 1024).unwrap();
        let enter = calls(&helper)
            .into_iter()
            .find_map(|at| body(image, at, 4096).filter(|b| has(b, "cmp [rcx+110h],rdi")))
            .unwrap();
        let lookup = body(image, life.window_lookup, 512).unwrap();
        let equality = lookup
            .windows(4)
            .find(|w| {
                w[0].text == "mov rcx,rdi"
                    && w[1].text.starts_with("call ")
                    && w[2].text == "test al,al"
            })
            .unwrap()[1]
            .target
            .unwrap();
        let equality = x86::disasm(image.read(equality, 28).unwrap(), equality, usize::MAX);
        let upgrade = body(image, facts.upgrade, 1024).unwrap();
        for (code, expected, label) in [
            (&equality, "cmp eax,3", "complete owner key and generation"),
            (&enter, "cmp [rax+rsi+8],edx", "Window slot generation"),
            (
                &upgrade,
                "cmp [rcx+rax+8],r12d",
                "upgraded Entity generation",
            ),
        ] {
            let line = code.iter().find(|l| l.text == expected).unwrap();
            let mut decoder = iced_x86::Decoder::with_ip(
                64,
                image.read(line.addr, line.len).unwrap(),
                line.addr as u64,
                iced_x86::DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            let offsets = decoder.get_constant_offsets(&instruction);
            let field = if offsets.has_displacement() {
                offsets.displacement_offset()
            } else {
                offsets.immediate_offset()
            };
            assert_ne!(field, 0, "{label}");
            let changed = changed(image, line.addr + field);
            assert!(
                locate_from_facts(&ReferenceScan::new(&changed), facts, &edit).is_err(),
                "{label}"
            );
        }
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn official_invocation_requires_app_full_type_and_owned_box_cleanup() {
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = binary.image();
        let (dispatch, fold, invoke) =
            locate_invocation(&ReferenceScan::new(image), SubscriptionProfile::Official).unwrap();
        for (entry, expected, label) in [
            (
                dispatch,
                "mov [rbp+118h],r13",
                "original App in event envelope",
            ),
            (
                invoke,
                "cmp edx,0FFFFh",
                "complete sixteen-byte event TypeId",
            ),
            (fold, "mov r8,[rax+10h]", "owned Box deallocation alignment"),
        ] {
            let code = body(image, entry, 65536).unwrap();
            let instruction = code.iter().find(|line| line.text == expected).unwrap();
            let mut decoder = iced_x86::Decoder::with_ip(
                64,
                image.read(instruction.addr, instruction.len).unwrap(),
                instruction.addr as u64,
                iced_x86::DecoderOptions::NONE,
            );
            let decoded = decoder.decode();
            let offsets = decoder.get_constant_offsets(&decoded);
            let offset = if offsets.has_displacement() {
                offsets.displacement_offset()
            } else {
                assert!(offsets.has_immediate());
                offsets.immediate_offset()
            };
            let at = instruction.addr + offset;
            // Replace the entire backing segment so function reads see this mutation.
            let changed = Image {
                path: image.path.clone(),
                build_id: None,
                segments: image
                    .segments
                    .iter()
                    .map(|segment| Segment {
                        addr: segment.addr,
                        bytes: if segment.contains(at) {
                            let mut bytes = segment.bytes.to_vec();
                            bytes[at - segment.addr] ^= 1;
                            Cow::Owned(bytes)
                        } else {
                            Cow::Borrowed(segment.bytes.as_ref())
                        },
                        executable: segment.executable,
                        writable: segment.writable,
                    })
                    .collect(),
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pdata: image.pdata,
                pointer_width: image.pointer_width,
            };
            assert!(
                locate_invocation(&ReferenceScan::new(&changed), SubscriptionProfile::Official)
                    .is_err(),
                "{label}"
            );
        }
    }
}

fn invocation_legacy(image: &Image<'_>) -> Result<(usize, usize, usize), String> {
    let mut found = Vec::new();
    let mut visited = BTreeSet::new();
    // The same App+410 registry field is independently checked in the subscribe entry. This is
    // an instruction signature, not an address fallback or a search in live account memory.
    for at in image.scan(Pattern::new("49 8B 85 10 04 00 00")) {
        let Some((entry, _)) = image.function_bounds(at) else {
            continue;
        };
        if !visited.insert(entry) {
            continue;
        }
        let Some(dispatch) = body(image, entry, 65536) else {
            continue;
        };
        for fold in calls(&dispatch) {
            let Some(lines) = body(image, fold, 1600) else {
                continue;
            };
            if !has(&lines, "mov rax,[rbp+78h]")
                || !has(&lines, "mov r8,[rax+10h]")
                || !has(&lines, "mov rdx,[rax+8]")
            {
                continue;
            }
            for invoke in calls(&lines) {
                let Some(b) = body(image, invoke, 768) else {
                    continue;
                };
                if has(&b, "pcmpeqb xmm1,xmm0")
                    && has(&b, "mov rcx,[rax+18h]")
                    && has(&b, "mov rdx,[rcx+8]")
                    && has(&b, "mov r8,[rcx+10h]")
                    && has(&b, "mov r9,[rcx+18h]")
                    && has(&b, "cmp byte ptr [rbp+10h],2")
                    && b.windows(3).any(|w| {
                        w[0].text == "mov rax,[rax+20h]"
                            && w[1].text.starts_with("call qword ptr [")
                            && w[2].text == "test al,al"
                    })
                {
                    found.push((entry, fold, invoke));
                }
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    match found.as_slice() {
        [value] => Ok(*value),
        _ => Err(format!(
            "composer FnMut dispatch/drop graph: expected one, found {}",
            found.len()
        )),
    }
}
pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    actions: &Symbols,
    edit: &EditorSubscription,
) -> Result<Lifecycle, String> {
    locate_from_facts(
        scan,
        LifecycleFacts {
            weak_drop: actions.weak_drop,
            update: actions.update,
            downgrade: actions.downgrade,
            upgrade: actions.upgrade,
        },
        edit,
    )
}
// Current ownership is a connected native graph: original Context/Window in the
// binder, owner-key -> Window-key map, generation-checked Window entry, then the
// named typed owner update. FnMut's R8 remains the event vtable throughout.
fn official_owner_join(
    scan: &ReferenceScan<'_, '_>,
    edit: &EditorSubscription,
    facts: LifecycleFacts,
    life: &Lifecycle,
) -> Option<(Vec<usize>, String)> {
    let inline = body(scan, edit.subscribe, 1024)?;
    let direct = life
        .callbacks
        .iter()
        .filter(|c| inline.iter().any(|l| l.target == Some(c.table)))
        .collect::<Vec<_>>();
    let [direct] = direct.as_slice() else {
        return None;
    };
    if direct.words[1..3] != [80, 8]
        || direct.owner_weak != Some(16)
        || direct.model_weak != Some(48)
    {
        return None;
    }
    let trampoline = body(scan, direct.words[4], 128)?;
    let forward = invocation_sequence(
        &trampoline,
        &[
            "mov rax,r8",
            "mov r8,rdx",
            "lea r10,[rcx+10h]",
            "$lea",
            "mov [rsp+30h],rdx",
            "mov [rsp+28h],rcx",
            "lea rdx,[rcx+30h]",
            "mov [rsp+20h],r9",
            "mov rcx,r10",
            "mov r9,rax",
            "$call",
        ],
    )?;
    let typed_table = trampoline[forward + 3].target?;
    let helper = trampoline[forward + 10].target?;
    let h = body(scan, helper, 1024)?;
    let upgrade = invocation_sequence(
        &h,
        &[
            "mov r15,r9",
            "mov rsi,r8",
            "mov rdi,rdx",
            "mov rdx,rcx",
            "lea rcx,[rbp+20h]",
            "$call",
            "mov byte ptr [rbp+47h],1",
            "mov rcx,rbp",
            "mov rdx,rdi",
            "$call",
        ],
    )?;
    for at in [h[upgrade + 5].target?, h[upgrade + 9].target?] {
        if calls(&body(scan, at, 128)?).as_slice() != [facts.upgrade] {
            return None;
        }
    }
    let u = body(scan, facts.upgrade, 1024)?;
    let index = invocation_sequence(&u, &["mov r15d,[rdi+4]", "cmp [r14+28h],r15", "$jbe"])?;
    let generation = invocation_sequence(
        &u,
        &[
            "mov r12d,[rdi]",
            "mov rcx,[r14+20h]",
            "mov rax,r15",
            "shl rax,4",
            "cmp [rcx+rax+8],r12d",
            "$jne",
            "add rcx,rax",
            "mov rax,[rcx]",
        ],
    )?;
    let absent = invocation_sequence(&u, &["mov dword ptr [rsi],0", "mov rax,0FFFFFFFFFFFFFFF0h"])?;
    if u[generation + 5].target != Some(u[absent].addr)
        || u[index + 2].target != Some(u[absent].addr)
    {
        return None;
    }
    invocation_sequence(
        &u,
        &[
            "lock inc qword ptr [r14+8]",
            "$jle",
            "movups xmm0,[rdi+10h]",
            "movups [rsi+10h],xmm0",
            "mov [rsi],r12d",
            "mov [rsi+4],r15d",
            "mov [rsi+8],r14",
        ],
    )?;
    // Both upgrades must be present before the owner can select a Window. Native
    // drop paths release both borrowed strong identities after the synchronous call.
    let tuple = invocation_sequence(
        &h,
        &[
            "lea rcx,[rbp-40h]",
            "lea rbx,[rbp+20h]",
            "mov rdi,rbp",
            "mov rdx,rbx",
            "mov r8,rdi",
            "$call",
        ],
    )?;
    let pair = body(scan, h[tuple + 5].target?, 256)?;
    invocation_sequence(
        &pair,
        &[
            "mov r9d,[rbp-20h]",
            "mov eax,[rbp]",
            "test r9d,r9d",
            "$je",
            "test eax,eax",
            "$je",
        ],
    )?;
    let cleanup = invocation_sequence(
        &h,
        &[
            "mov rcx,rbp",
            "$call",
            "nop",
            "lea rcx,[rbp+20h]",
            "$call",
            "test r12d,r12d",
            "setne al",
        ],
    )?;
    if h[cleanup + 1].target != Some(edit.editor_drop)
        || h[cleanup + 4].target != Some(edit.editor_drop)
    {
        return None;
    }
    let event = h
        .iter()
        .position(|l| l.text.starts_with("pcmpeqb xmm0,["))?;
    if scan.read(h[event].target?, 16)?
        != [
            life.event_type[0].to_le_bytes(),
            life.event_type[1].to_le_bytes(),
        ]
        .concat()
    {
        return None;
    }
    invocation_sequence(
        &h,
        &[
            "mov rax,[r15+18h]",
            "mov rcx,r14",
            "mov rdx,rsi",
            "$indirect",
        ],
    )?;
    let lookup = invocation_sequence(
        &h,
        &[
            "mov r15,[rbp+0B0h]",
            "mov rax,[rbp+20h]",
            "lea rdx,[rbp-48h]",
            "mov [rdx],rax",
            "lea rcx,[r15+5B8h]",
            "$call",
            "nop",
            "test rax,rax",
            "$je",
        ],
    )?;
    if h[lookup + 5].target != Some(life.window_lookup)
        || life.window_map != 0x5b8
        || life.window_id != 0x3780
    {
        return None;
    }
    let enter = invocation_sequence(
        &h,
        &[
            "mov rcx,[rbp+0C0h]",
            "mov r9,[rbp+0B8h]",
            "mov edx,[rax]",
            "mov r8d,[rax+4]",
            "mov [rbp-40h],rbx",
            "mov [rbp-38h],r9",
            "mov [rbp-30h],rcx",
            "mov [rbp-28h],rdi",
            "mov [rbp-20h],rsi",
            "lea rax,[rbp+46h]",
            "mov byte ptr [rax],0",
            "lea r9,[rbp-58h]",
            "mov [r9],rax",
            "mov [r9+8],r14",
            "$lea",
            "mov [rsp+20h],rax",
            "mov rcx,r15",
            "$call",
        ],
    )?;
    let enter_table = h[enter + 14].target?;
    let native_enter = body(scan, h[enter + 17].target?, 4096)?;
    let slot = invocation_sequence(
        &native_enter,
        &[
            "mov edi,r8d",
            "cmp [rcx+110h],rdi",
            "mov [rbp+0A8h],rcx",
            "$jbe",
            "mov rax,[rcx+108h]",
            "mov rsi,rdi",
            "shl rsi,4",
            "cmp [rax+rsi+8],edx",
            "$jne",
            "add rax,rsi",
            "mov r15,[rax]",
            "mov qword ptr [rax],0",
            "test r15,r15",
            "$je",
        ],
    )?;
    if native_enter[slot + 3].target != native_enter[slot + 8].target
        || native_enter[slot + 3].target != native_enter[slot + 13].target
    {
        return None;
    }
    invocation_sequence(
        &native_enter,
        &[
            "mov r14,[r14+20h]",
            "lea rdx,[rbp+20h]",
            "mov rcx,rbx",
            "mov rax,r14",
            "$indirect",
        ],
    )?;
    // The returned Window includes both its original pointer and App in the
    // WindowContext passed to the typed callback; a failed generation gives None.
    invocation_sequence(
        &native_enter,
        &[
            "mov rcx,[rbp+90h]",
            "mov [rbp],rcx",
            "mov [rbp+8],rax",
            "mov [rbp+58h],rcx",
            "mov [rbp+60h],r12",
        ],
    )?;
    if scan.read_usize(enter_table) != Some(0)
        || scan.read_usize(enter_table + 8) != Some(16)
        || scan.read_usize(enter_table + 16) != Some(8)
    {
        return None;
    }
    let entered = body(scan, scan.read_usize(enter_table + 32)?, 512)?;
    invocation_sequence(
        &entered,
        &[
            "mov rax,[rdx+38h]",
            "mov rdi,[rdx+40h]",
            "mov r11,[rsi+8]",
            "mov rbx,[r11]",
            "mov rcx,[r11+8]",
            "mov r8,[r11+10h]",
            "mov r9,[r11+18h]",
            "mov r10,[r11+20h]",
            "and qword ptr [r11],0",
        ],
    )?;
    let named = invocation_sequence(
        &entered,
        &[
            "$lea",
            "push 2Eh",
            "pop r9",
            "mov rcx,rdi",
            "mov rdx,rbx",
            "$call",
        ],
    )?;
    const OWNER: &str = "discord_desktop_chat::chat::pane::ChatPaneView";
    if scan.read(entered[named].target?, OWNER.len())? != OWNER.as_bytes()
        || entered[named + 5].target != Some(facts.update)
    {
        return None;
    }
    let dispatch = invocation_sequence(
        &entered,
        &["$lea", "mov [rsp+28h],rax", "mov [rsp+20h],rcx"],
    )?;
    let dispatch = body(scan, scan.read_usize(entered[dispatch].target? + 32)?, 512)?;
    let owner_type = dispatch
        .iter()
        .find(|line| line.text.starts_with("pcmpeqb xmm0,["))?
        .target?;
    let named_type = entered[named].target?.checked_sub(16)?;
    if scan.read(owner_type, 16)? != scan.read(named_type, 16)? {
        return None;
    }
    invocation_sequence(&dispatch, &["pmovmskb eax,xmm0", "cmp eax,0FFFFh", "$jne"])?;
    invocation_sequence(
        &dispatch,
        &[
            "mov rax,[r8+18h]",
            "lea r14,[rbp-40h]",
            "mov rcx,r14",
            "$indirect",
        ],
    )?;
    invocation_sequence(
        &dispatch,
        &[
            "mov rax,[rbp-8]",
            "mov rax,[rax+20h]",
            "lea rcx,[rbp-40h]",
            "mov [rsp+28h],rcx",
            "mov [rsp+20h],r13",
            "mov rcx,rbx",
            "mov rdx,rdi",
            "mov r8,r15",
            "mov r9,r12",
            "$indirect",
        ],
    )?;
    if scan.read_usize(typed_table) != Some(0)
        || scan.read_usize(typed_table + 16) != Some(8)
        || !scan.is_code(scan.read_usize(typed_table + 32)?)
    {
        return None;
    }

    // Same native owner's full key is registered with the original Window pair.
    let registration = invocation_sequence(
        &inline,
        &[
            "mov rbx,[rbx]",
            "mov r9d,[rdi+3780h]",
            "mov eax,[rdi+3784h]",
            "mov byte ptr [rbp+4Fh],1",
            "mov [rsp+20h],eax",
            "mov rcx,rbx",
            "$call",
        ],
    )?;
    let registration = body(scan, inline[registration + 6].target?, 1024)?;
    invocation_sequence(
        &registration,
        &[
            "mov edi,r9d",
            "mov ebx,r8d",
            "mov ebp,edx",
            "mov rsi,rcx",
            "mov r12d,[rsp+90h]",
        ],
    )?;
    invocation_sequence(
        &registration,
        &[
            "mov [rax+rdx-10h],ebp",
            "mov [rcx-0Ch],ebx",
            "mov [rcx-8],edi",
            "mov [rcx-4],r12d",
        ],
    )?;
    // Initial probe and post-growth reload must use the same owner->Window map.
    if registration
        .windows(2)
        .filter(|w| w[0].text == "mov rax,[rsi+5B8h]" && w[1].text == "mov rcx,[rsi+5C0h]")
        .count()
        != 2
    {
        return None;
    }
    let hash = invocation_sequence(
        &registration,
        &[
            "lea r14,[rcx+5D8h]",
            "mov rcx,r14",
            "$call",
            "mov r15,rax",
            "mov ecx,ebp",
            "mov edx,ebx",
            "$call",
            "add rax,r15",
        ],
    )?;
    let l = body(scan, life.window_lookup, 512)?;
    let lookup_hash = calls(&l).first().copied()?;
    let hashed = body(scan, lookup_hash, 128)?;
    let full_key = invocation_sequence(
        &hashed,
        &[
            "mov rsi,rdx",
            "$call",
            "mov rdi,rax",
            "mov ecx,[rsi]",
            "mov edx,[rsi+4]",
            "$call",
            "add rax,rdi",
        ],
    )?;
    if registration[hash + 2].target != hashed[full_key + 1].target
        || registration[hash + 6].target != hashed[full_key + 5].target
    {
        return None;
    }
    let equality = invocation_sequence(&l, &["mov rcx,rdi", "$call", "test al,al", "$jne"])?;
    let eq_at = l[equality + 1].target?;
    let eq = x86::disasm(scan.read(eq_at, 28)?, eq_at, usize::MAX);
    invocation_sequence(
        &eq,
        &[
            "movq xmm0,[rcx]",
            "movq xmm1,[rdx]",
            "pcmpeqd xmm1,xmm0",
            "pshufd xmm0,xmm1,50h",
            "movmskpd eax,xmm0",
            "cmp eax,3",
            "sete al",
            "ret",
        ],
    )?;
    invocation_sequence(
        &l,
        &[
            "shl r13,4",
            "sub rsi,r13",
            "xor eax,eax",
            "test r12w,r12w",
            "cmove rsi,rax",
            "add rsi,0FFFFFFFFFFFFFFF8h",
            "test r12w,r12w",
            "cmove rsi,rax",
        ],
    )?;
    // The same EntityMap field creates and weakly retains the exact model identity.
    let factory = body(scan, edit.factory, 2048)?;
    let map = invocation_sequence(
        &factory,
        &[
            "lea r14,[rdx+28h]",
            "lea rcx,[rbp+0BC8h]",
            "mov rdx,r14",
            "$call",
        ],
    )?;
    let reserve = body(scan, factory[map + 3].target?, 256)?;
    if life.entity_map_weak != 0x68 {
        return None;
    }
    invocation_sequence(
        &reserve,
        &["mov rdi,rdx", "mov rsi,rcx", "mov rbx,[rdx+40h]"],
    )?;
    let retain = invocation_sequence(
        &reserve,
        &[
            "mov rcx,rdi",
            "$call",
            "mov [rsi],ebx",
            "mov [rsi+4],r14d",
            "mov [rsi+8],rax",
            "$type",
        ],
    )?;
    let model_type = reserve[retain + 5].target?;
    if scan.read(model_type, 16)?
        != [
            life.model_type[0].to_le_bytes(),
            life.model_type[1].to_le_bytes(),
        ]
        .concat()
    {
        return None;
    }
    let weak = body(scan, reserve[retain + 1].target?, 128)?;
    invocation_sequence(
        &weak,
        &[
            "lea rdx,[rax+1]",
            "lock cmpxchg [rcx+8],rdx",
            "$jne",
            "mov rax,rcx",
        ],
    )?;
    let ordinary = life
        .callbacks
        .iter()
        .filter(|c| body(scan, c.words[4], 128).is_some_and(|b| calls(&b).contains(&helper)))
        .collect::<Vec<_>>();
    if ordinary.len() != 2 {
        return None;
    }
    let paired = ordinary.iter().find(|c| c.table != direct.table)?;
    if paired.words[1..3] != [64, 8]
        || paired.owner_weak != Some(0)
        || paired.model_weak != Some(32)
    {
        return None;
    }
    let main = body(scan, paired.words[4], 128)?;
    let main_call = invocation_sequence(
        &main,
        &[
            "mov rax,r8",
            "mov r8,rdx",
            "lea rdx,[rcx+20h]",
            "lea r10,[rcx+40h]",
            "$lea",
            "mov [rsp+30h],r11",
            "mov [rsp+28h],r10",
            "mov [rsp+20h],r9",
            "mov r9,rax",
            "$call",
        ],
    )?;
    if main[main_call + 9].target != Some(helper) {
        return None;
    }
    Some((
        ordinary.into_iter().map(|c| c.table).collect(),
        OWNER.into(),
    ))
}

pub fn locate_from_facts(
    scan: &ReferenceScan<'_, '_>,
    actions: LifecycleFacts,
    edit: &EditorSubscription,
) -> Result<Lifecycle, String> {
    let image: &Image<'_> = scan;
    let inline = body(image, edit.subscribe, 1024).ok_or("composer lifecycle inline subscribe")?;
    let subscription = locate_subscription_entry(scan, edit)?;
    let subscribe = subscription.entry;
    let event = inline
        .iter()
        .filter(|l| l.text.starts_with("movups xmm0,["))
        .find_map(|l| l.target)
        .ok_or("composer event discriminator")?;
    let bytes = image.read(event, 16).ok_or("composer event type")?;
    let event_type = [
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..].try_into().unwrap()),
    ];
    if event_type == edit.editor_type {
        return Err("composer event/model types unexpectedly equal".into());
    }
    let mut callbacks = BTreeMap::new();
    for copy in image.find_bytes(bytes) {
        for reference in scan.code_refs(copy..copy + 1) {
            let Some(lines) = body(image, reference.function, 2048) else {
                continue;
            };
            if !calls(&lines).contains(&subscribe) {
                continue;
            }
            let Some(index) = lines.iter().position(|l| l.addr == reference.line.addr) else {
                continue;
            };
            for line in lines[index..].iter().take(12) {
                if !line.text.starts_with("lea rax,[") {
                    continue;
                }
                if let Some(found) = line
                    .target
                    .and_then(|t| callback(image, t, actions.weak_drop, actions.update))
                {
                    callbacks.insert(found.table, found);
                }
            }
        }
    }
    if callbacks.is_empty() || callbacks.len() > 128 {
        return Err("composer callback domain unavailable".into());
    }
    let inline_tables: BTreeSet<_> = inline
        .iter()
        .filter(|l| l.text.starts_with("lea rax,["))
        .filter_map(|l| l.target)
        .filter(|t| callbacks.contains_key(t))
        .collect();
    let main_helpers: BTreeSet<_> = inline_tables
        .iter()
        .filter_map(|t| callbacks.get(t))
        .filter_map(|c| body(image, c.words[4], 128))
        .flat_map(|b| calls(&b))
        .collect();
    for callback in callbacks.values_mut() {
        if callback.owner == "unclassified native observer"
            && body(image, callback.words[4], 128)
                .is_some_and(|b| calls(&b).iter().any(|f| main_helpers.contains(f)))
        {
            callback.owner = "discord_desktop::chat::pane::ChatPaneView".into();
        }
    }
    // Owner->Window mapping is also used by the real inline/main callback. It reads the lookup
    // result's generation pair and enters that Window, rather than retaining a Window pointer.
    let window_id = inline
        .windows(2)
        .find_map(|w| {
            let first = w[0]
                .text
                .strip_prefix("mov r9d,[rdi+")?
                .strip_suffix(']')
                .and_then(number)?;
            let second = w[1]
                .text
                .strip_prefix("mov eax,[rdi+")?
                .strip_suffix(']')
                .and_then(number)?;
            (second == first + 4).then_some(first)
        })
        .ok_or("composer subscription Window key forwarding")?;
    if subscription.profile == SubscriptionProfile::Official && window_id == current::WINDOW_ID {
        return current::locate(scan, actions, edit, subscription, event_type, callbacks);
    }
    let mut lookups = Vec::new();
    let mut map_offsets = BTreeSet::new();
    // Decode the callback's dedicated weak-owner update helper, whose +5B0 lookup is independent
    // of the RichText model itself. No entity or window is resolved by this offline locator.
    for c in callbacks.values() {
        let Some(b) = body(image, c.words[4], 1024) else {
            continue;
        };
        for f in calls(&b) {
            let Some(h) = body(image, f, 1024) else {
                continue;
            };
            for (i, w) in h.windows(2).enumerate() {
                if w[1].text.starts_with("call ") && i > 0 && h[i - 1].text == "mov [rdx],rax" {
                    if let (Some(offset), Some(target)) = (
                        w[0].text
                            .strip_prefix("lea rcx,[r15+")
                            .and_then(|s| s.strip_suffix(']'))
                            .and_then(number),
                        w[1].target,
                    ) {
                        lookups.push(target);
                        map_offsets.insert(offset);
                    }
                }
            }
        }
    }
    let window_lookup = one(lookups, "owner-window lookup")?;
    let window_map = one(map_offsets.into_iter().collect(), "owner-window map field")?;
    let factory = body(image, edit.factory, 2048).ok_or("composer model factory")?;
    let entity_map = factory
        .iter()
        .find_map(|l| {
            l.text
                .strip_prefix("lea r14,[rdx+")?
                .strip_suffix(']')
                .and_then(number)
        })
        .ok_or("composer entity-map base")?;
    let map_fields: Vec<_> = calls(&factory)
        .into_iter()
        .filter_map(|f| {
            let b = body(image, f, 192)?;
            if !has(&b, "mov [rsi+8],rax") || !has(&b, "mov [rsi],ebx") {
                return None;
            }
            b.iter().find_map(|l| {
                l.text
                    .strip_prefix("mov rbx,[rdx+")?
                    .strip_suffix(']')
                    .and_then(number)
            })
        })
        .collect();
    let entity_map_weak = entity_map
        .checked_add(one(map_fields, "shared entity-map weak field")?)
        .ok_or("composer entity-map offset overflow")?;
    // The public native WeakEntity constructor is byte-for-byte a 32-byte weak clone: it retains
    // only the shared map's weak counter, preserves key/generation/TypeId, and reads no strong slot.
    let clone = image
        .read(actions.downgrade, 96)
        .ok_or("composer weak clone")?;
    let b = x86::disasm(clone, actions.downgrade, 32);
    if !has(&b, "lock inc qword ptr [rax+8]")
        || !has(&b, "movups xmm0,[rdx+10h]")
        || !has(&b, "movups [rcx+10h],xmm0")
    {
        return Err("composer weak retain changed".into());
    }
    let (event_dispatch, event_fold, event_invoke) = locate_invocation(scan, subscription.profile)?;
    let mut lifecycle = Lifecycle {
        subscribe,
        subscription_profile: subscription.profile,
        event_type,
        model_type: edit.editor_type,
        callbacks: callbacks.into_values().collect(),
        weak_clone: actions.downgrade,
        weak_drop: actions.weak_drop,
        upgrade: actions.upgrade,
        strong_drop: edit.editor_drop,
        window_lookup,
        window_map,
        window_id,
        entity_map_weak,
        event_dispatch,
        event_fold,
        event_invoke,
    };
    if subscription.profile == SubscriptionProfile::Official {
        let (ordinary, owner) = official_owner_join(scan, edit, actions, &lifecycle)
            .ok_or("official composer owner/Window/entity-map join unavailable")?;
        for callback in &mut lifecycle.callbacks {
            if ordinary.contains(&callback.table) {
                callback.owner = owner.clone();
            }
        }
    }
    Ok(lifecycle)
}
