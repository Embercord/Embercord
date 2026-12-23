//! Read-only guild-channel vector layout; scalar projections preserve its original order.
use crate::message_action_locators::{self, SourcePolicy};
use phoenix_hook::image::Image;
#[path = "composer_canonical_channel_locators.rs"]
pub mod canonical;

#[derive(Clone, Copy, Debug)]
pub struct GuildChannels {
    pub pointer: usize,
    pub length: usize,
    pub stride: usize,
    pub id: usize,
    pub position: usize,
    pub channel_id: usize,
}

pub fn locate(
    image: &Image<'_>,
    found: &message_action_locators::Symbols,
    source: &SourcePolicy,
) -> Option<GuildChannels> {
    fn body(image: &Image<'_>, at: usize) -> Option<Vec<phoenix_hook::x86::Line>> {
        let (a, b) = image.function_bounds(at)?;
        (a == at && b - a <= 4096).then_some(())?;
        Some(phoenix_hook::x86::disasm(
            image.read(a, b - a)?,
            a,
            usize::MAX,
        ))
    }
    fn number(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
        usize::from_str_radix(text.strip_prefix(prefix)?.strip_suffix(suffix)?, 16).ok()
    }
    fn immediate(value: usize) -> String {
        let digits = format!("{value:X}");
        if digits.as_bytes()[0].is_ascii_alphabetic() {
            format!("0{digits}h")
        } else {
            format!("{digits}h")
        }
    }
    let lookup = body(image, found.roles.guild_lookup)?;
    // The indexed map returns its VALUE after the eight-byte key, not the bucket/key start.
    // Validate that relationship against the inline iterator's same hash/equality functions.
    let stride = lookup
        .iter()
        .find_map(|l| number(&l.text, "imul rax,r13,", "h"))?;
    let key_delta = lookup
        .iter()
        .find_map(|l| number(&l.text, "add rdx,", "h"))? as i64;
    let value_delta = lookup
        .iter()
        .find_map(|l| number(&l.text, "add rsi,", "h"))? as i64;
    if !(32..=4096).contains(&stride)
        || key_delta != -(stride as i64)
        || value_delta != key_delta + 8
    {
        return None;
    }
    let lookup_calls = lookup
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect::<Vec<_>>();
    if lookup_calls.len() != 2 {
        return None;
    }
    let mut matches = Vec::new();
    // Source SELECTABLE intersected with guild-stored channel kinds. The original iterator's
    // minimum-position/ID policy is NOT reused: only its read layout is proved here.
    for at in image.find_bytes(&[0xbd, 0x61, 0xc0, 0x21, 0]) {
        let Some((start, _)) = image.function_bounds(at) else {
            continue;
        };
        let Some(lines) = body(image, start) else {
            continue;
        };
        let has = |text: &str| lines.iter().any(|l| l.text == text);
        let calls = lines
            .iter()
            .filter(|l| l.text.starts_with("call "))
            .filter_map(|l| l.target)
            .collect::<Vec<_>>();
        if !lookup_calls.iter().all(|f| calls.contains(f))
            || !calls.contains(&found.policy.permissions)
            || !calls.contains(&found.policy.channel_lookup)
            || !has(&format!("mov r14,[rsi+{}]", immediate(found.roles.guilds)))
            || !has(&format!(
                "lea r14,[rsi+{}]",
                immediate(found.policy.channels)
            ))
            || !has(&format!("imul rbp,rcx,{}", immediate(stride)))
            || !has(&format!("add rdx,{}", immediate(key_delta as usize)))
            || !has("add r14,rbp")
            || !has("test eax,400h")
            || !has("add rbx,10h")
            || !has("lea rdx,[rbx-10h]")
        {
            continue;
        }
        let Some(pointer_back) = lines
            .iter()
            .find_map(|l| number(&l.text, "mov rbx,[r14-", "h]"))
        else {
            continue;
        };
        let Some(length_back) = lines
            .iter()
            .find_map(|l| number(&l.text, "mov rdi,[r14-", "h]"))
        else {
            continue;
        };
        let Some(initial) = lines
            .iter()
            .find_map(|l| number(&l.text, "add rbx,", "h").filter(|v| *v > 16))
        else {
            continue;
        };
        let Some(position) = lines
            .iter()
            .find_map(|l| number(&l.text, "mov eax,[r15+", "h]"))
        else {
            continue;
        };
        let Some(channel_id) = lines
            .iter()
            .find_map(|l| number(&l.text, "mov rdx,[r15+", "h]"))
        else {
            continue;
        };
        let Some(kind) = lines
            .iter()
            .find_map(|l| number(&l.text, "movzx eax,word ptr [rax+", "h]"))
        else {
            continue;
        };
        if pointer_back != length_back + 8
            || pointer_back > -value_delta as usize
            || initial != 24
            || !(8..=1024).contains(&position)
            || !has(&format!("mov eax,[r13+{}]", immediate(position)))
            || !has(&format!("mov r12,[r15+{}]", immediate(channel_id)))
        {
            continue;
        }
        // Channel kind is independently tied to the permission getter by SourcePolicy::locate.
        if kind != source.channel_type {
            continue;
        }
        matches.push(GuildChannels {
            pointer: (-value_delta as usize).checked_sub(pointer_back)?,
            length: (-value_delta as usize).checked_sub(length_back)?,
            stride: 16,
            id: initial - 16,
            position,
            channel_id,
        });
    }
    (matches.len() == 1).then(|| matches[0])
}
