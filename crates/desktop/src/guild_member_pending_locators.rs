//! Immutable cached Member pending-field proof. No runtime reads or permission policy.
use crate::{message_action_locators::Roles, reference_scan::ReferenceScan};
use phoenix_hook::x86::{self, Line};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    /// Offset from the exact cached-member pointer returned by Roles.member_lookup.
    pub pending: usize,
    pub none: u8,
    pub truth: u8,
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(at)?;
    (a == at && b.checked_sub(a)? <= limit).then_some(())?;
    Some(x86::disasm(s.read(a, b - a)?, a, usize::MAX))
}
fn number(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    let value = text.strip_prefix(prefix)?.strip_suffix(suffix)?;
    value.strip_suffix('h').map_or_else(
        || value.parse().ok(),
        |value| usize::from_str_radix(value, 16).ok(),
    )
}
fn has(c: &[Line], text: &str) -> bool {
    c.iter().any(|l| l.text == text)
}
fn calls(c: &[Line]) -> impl Iterator<Item = usize> + '_ {
    c.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
}
/// Reuse the independently proved native guild/member map and roles-vector layout. The Member
/// serializer identifies pending by name; a separate cached-member reader identifies its true
/// value. A changed, absent or ambiguous witness makes the complete result unavailable.
pub fn locate(s: &ReferenceScan<'_, '_>, roles: &Roles) -> Result<Metadata, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 || roles.pointer.checked_add(8) != Some(roles.length) {
        return Err("Member pending requires validated Win64 member layout".into());
    }
    let role_base = roles
        .pointer
        .checked_sub(8)
        .ok_or("Member roles vector unavailable")?;
    const FIELDS: &[u8] = b"Memberuseruser_idnickavatarrolesjoined_atpremium_sincedeafmutependingcommunication_disabled_until";
    let name_offset = |name: &[u8]| FIELDS.windows(name.len()).position(|w| w == name);
    let pending_name = name_offset(b"pending").ok_or("Member pending field name unavailable")?;
    let roles_name = name_offset(b"roles").ok_or("Member roles field name unavailable")?;
    let mut choices = BTreeSet::new();
    for label in s.find_bytes(FIELDS) {
        let pending_label = label
            .checked_add(pending_name)
            .ok_or("Member label overflow")?;
        let roles_label = label
            .checked_add(roles_name)
            .ok_or("Member label overflow")?;
        for reference in s.code_refs(pending_label..pending_label + 7) {
            let Some(c) = body(s, reference.function, 4096) else {
                continue;
            };
            if !has(&c, "mov rdi,rdx") {
                continue;
            }
            // Tie the named roles argument to the same cached-member Vec layout, rather than
            // accepting another serialized Member-shaped record with an unrelated ABI.
            let roles_match = c.iter().enumerate().any(|(i, l)| {
                l.target == Some(roles_label)
                    && l.text.starts_with("lea rdx,")
                    && c[i.saturating_sub(4)..i]
                        .iter()
                        .any(|l| number(&l.text, "lea r9,[rdi+", "]") == Some(role_base))
            });
            if !roles_match {
                continue;
            }
            for (i, _) in c
                .iter()
                .enumerate()
                .filter(|(_, l)| l.target == Some(pending_label) && l.text.starts_with("lea rdx,"))
            {
                let Some(pending) = c[i.saturating_sub(4)..i]
                    .iter()
                    .find_map(|l| number(&l.text, "lea r9,[rdi+", "]"))
                else {
                    continue;
                };
                if !c
                    .iter()
                    .any(|l| number(&l.text, "movzx r13d,byte ptr [rdx+", "]") == Some(pending))
                {
                    continue;
                }
                let Some(none) = c
                    .iter()
                    .find_map(|l| number(&l.text, "cmp r13b,", ""))
                    .and_then(|v| u8::try_from(v).ok())
                else {
                    continue;
                };
                let Some(wrapper) = calls(&c[i + 1..c.len().min(i + 6)])
                    .next()
                    .and_then(|at| body(s, at, 512))
                else {
                    continue;
                };
                // The serializer's bool-option helper maps this same niche to JSON null and
                // otherwise forwards the byte as the boolean payload.
                if !has(&wrapper, "mov rsi,r9")
                    || !calls(&wrapper).any(|at| {
                        body(s, at, 512).is_some_and(|leaf| {
                            has(&leaf, "movzx ecx,byte ptr [rdx]")
                                && has(&leaf, &format!("cmp cl,{none}"))
                                && has(&leaf, "sete dl")
                        })
                    })
                {
                    continue;
                }
                for read in s.code_refs(roles.member_lookup..roles.member_lookup + 1) {
                    let Some(r) = body(s, read.function, 512) else {
                        continue;
                    };
                    if calls(&r).collect::<Vec<_>>() != [roles.member_lookup]
                        || !r
                            .iter()
                            .any(|l| number(&l.text, "lea rcx,[r9+", "]") == Some(roles.members))
                    {
                        continue;
                    }
                    let Some(call) = r.iter().position(|l| {
                        l.target == Some(roles.member_lookup) && l.text.starts_with("call ")
                    }) else {
                        continue;
                    };
                    for (j, line) in r.iter().enumerate().skip(call + 1) {
                        let Some((field, value)) = line
                            .text
                            .strip_prefix("cmp byte ptr [rax+")
                            .and_then(|text| text.split_once("],"))
                        else {
                            continue;
                        };
                        let Some(value) = number(value, "", "").and_then(|v| u8::try_from(v).ok())
                        else {
                            continue;
                        };
                        if number(field, "", "") != Some(pending)
                            || value != 1
                            || none != 2
                            || r[call + 1..j].iter().any(|l| {
                                [
                                    "mov rax,", "mov eax,", "lea rax,", "lea eax,", "xor rax,",
                                    "xor eax,",
                                ]
                                .iter()
                                .any(|p| l.text.starts_with(p))
                            })
                        {
                            continue;
                        }
                        choices.insert((pending, none, value));
                    }
                }
            }
        }
    }
    if choices.len() != 1 {
        return Err(format!(
            "Cached Member pending: {} proven layouts",
            choices.len()
        ));
    }
    let (pending, none, truth) = choices.pop_first().unwrap();
    Ok(Metadata {
        pending,
        none,
        truth,
    })
}
