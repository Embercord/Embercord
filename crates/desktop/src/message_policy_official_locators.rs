//! Current self-user identity and optional warm permission hits under the clean official Store.
//! The cold permission query and its provider callbacks are never exported or invoked.
use serde::{Deserialize, Serialize};
use crate::{
    message_actions::{
        official_locators::Metadata as ReplyMetadata, official_store::Metadata as CacheMetadata,
    },
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{self, Line};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub auth_tag: usize,
    pub auth_none: u32,
    pub self_user: usize,
    pub ordinary_dispatcher: usize,
    pub own_user_witness: usize,
    pub flags: usize,
    pub flags_auth_witness: usize,
    /// Optional warm, untimed cache hits only; never authorizes cold computation.
    pub cached_permissions: Option<CachedPermissions>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedPermissions {
    pub query_witness: usize,
    pub mutex: usize,
    pub table: usize,
    pub version: usize,
    pub cache_feature: usize,
    pub cache_override: usize,
    pub lookup: usize,
    pub unlock_slow: usize,
    pub value_version: usize,
    pub value_permissions: usize,
    pub send_bit: u32,
    pub manage_messages: Option<u64>,
    #[cfg(feature = "native-development-hooks")]
    pub create_threads: Option<u64>,
}

#[path = "message_policy_current.rs"]
mod current;

fn sequence(code: &[Line], expected: &[&str]) -> bool {
    code.windows(expected.len()).any(|w| {
        w.iter()
            .zip(expected)
            .all(|(line, text)| line.text == *text)
    })
}
fn short_leaf(s: &ReferenceScan<'_, '_>, at: usize, bytes: usize) -> Result<Vec<Line>, String> {
    if !s.is_code(at) {
        return Err(fail("cache leaf is not code"));
    }
    let code = x86::disasm(
        s.read(at, bytes)
            .ok_or_else(|| fail("cache leaf mapping"))?,
        at,
        usize::MAX,
    );
    if code
        .last()
        .is_none_or(|line| line.text != "ret" || line.addr + line.len != at + bytes)
    {
        return Err(fail("cache leaf extent changed"));
    }
    Ok(code)
}
fn lookup_shape(code: &[Line]) -> String {
    let start = code[0].addr;
    code.iter()
        .map(|line| {
            if line.text.starts_with("call ") {
                "call leaf".to_owned()
            } else if line.text.starts_with('j') {
                format!(
                    "{} @{:x}",
                    line.text.split_whitespace().next().unwrap_or(""),
                    line.target.unwrap_or(0).wrapping_sub(start)
                )
            } else {
                line.text.clone()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A separate capability from the identity projection: only the native memoizer's first,
/// version-current and untimed hit, using its own mutex and canonical u64-key lookup.
/// The cold query and its clock/provider callbacks are witnesses, never exported or invoked.
pub fn prepare_cached_permissions_scanned(
    s: &ReferenceScan<'_, '_>,
    flags: usize,
    auth_tag: usize,
    self_user: usize,
) -> Result<CachedPermissions, String> {
    let f = body(s, flags, 0x1000)?;
    let query = one(
        f.windows(4)
            .filter_map(|w| {
                (w[0].text == "mov rdx,[r15+58h]"
                    && w[1].text == "mov rcx,r12"
                    && w[2].text.starts_with("call ")
                    && w[3].text == "mov r13,rax")
                    .then_some(w[2].target)
                    .flatten()
            })
            .collect(),
        "native raw permission query join changed",
    )?;
    let q = body(s, query, 0x1000)?;
    if !sequence(
        &q,
        &[
            "mov [rbp+1E8h],rdx",
            &format!("cmp dword ptr [rcx+{auth_tag:X}h],2"),
        ],
    ) || !has(&q, &format!("mov r12,[rcx+{self_user:X}h]"))
    {
        return Err(fail("query State and canonical channel key changed"));
    }
    let gate = one(
        q.windows(4)
            .filter_map(|w| {
                (w[0].text == format!("mov r12,[rcx+{self_user:X}h]")
                    && w[1].text.starts_with("call ")
                    && w[2].text == "test al,al"
                    && w[3].text.starts_with("je "))
                .then_some(w[1].target)
                .flatten()
            })
            .collect(),
        "cache feature-gate source changed",
    )?;
    let g = body(s, gate, 0x200)?;
    let (cache_feature, cache_override) = one(
        g.windows(6)
            .filter_map(|w| {
                let feature = field(&w[0].text, "cmp qword ptr [rcx+", "],0")?;
                let toggle = field(&w[3].text, "movzx eax,byte ptr [rcx+", "]")?;
                if !w[1].text.starts_with("je ")
                    || w[2].text != "mov rsi,rcx"
                    || w[4].text != "test al,al"
                    || !w[5].text.starts_with("je ")
                {
                    return None;
                }
                let no_feature = g.iter().position(|line| Some(line.addr) == w[1].target)?;
                let no_override = g.iter().position(|line| Some(line.addr) == w[5].target)?;
                let b = g.get(no_override + 1)?;
                let return_true = g.iter().position(|line| Some(line.addr) == b.target)?;
                (g[no_feature].text == "xor esi,esi"
                    && g[no_override].text == "xor esi,esi"
                    && b.text.starts_with("jmp ")
                    && g[return_true].text == "xor sil,1"
                    && g.get(return_true + 1)?.text == "mov eax,esi")
                    .then_some((feature, toggle))
            })
            .collect(),
        "cache feature direct true/absent false branch changed",
    )?;
    let version = one(
        q.windows(2)
            .filter_map(|w| {
                (w[1].text == "mov [rbp+1F0h],rax")
                    .then(|| field(&w[0].text, "mov rax,[rdi+", "]"))
                    .flatten()
            })
            .collect(),
        "query version source changed",
    )?;
    let mutex = one(
        q.windows(6)
            .filter_map(|w| {
                if w[0].text != format!("mov rax,[rdi+{version:X}h]")
                    || w[1].text != "mov [rbp+1F0h],rax"
                    || w[2].text != "mov cl,1"
                    || w[3].text != "xor eax,eax"
                    || !w[5].text.starts_with("jne ")
                {
                    return None;
                }
                field(&w[4].text, "lock cmpxchg [rdi+", "],cl")
            })
            .collect(),
        "native byte mutex acquisition changed",
    )?;
    let table = one(
        q.iter()
            .filter_map(|line| field(&line.text, "lea r13,[rdi+", "]"))
            .collect(),
        "permission cache State field changed",
    )?;
    let lookup = one(
        q.windows(4)
            .filter_map(|w| {
                (w[0].text == "lea rdx,[rbp+1E8h]"
                    && w[1].text == "mov rbx,r13"
                    && w[2].text == "mov rcx,r13"
                    && w[3].text.starts_with("call "))
                .then_some(w[3].target)
                .flatten()
            })
            .collect(),
        "same cache canonical-key lookup changed",
    )?;
    let lookup_code = body(s, lookup, 0x200)?;
    if lookup_shape(&lookup_code) != CACHED_LOOKUP_SHAPE {
        return Err(fail("complete native cache lookup changed"));
    }
    let calls: Vec<_> = direct(&lookup_code).collect();
    if calls.len() != 2 {
        return Err(fail("cache lookup leaf ownership changed"));
    }
    let hash = short_leaf(s, calls[0], 0x14)?;
    if hash.len() != 6
        || hash[0].text != "mov rax,[rdx]"
        || hash[1].text != "xor rax,[rcx]"
        || !hash[2].text.starts_with("mov rcx,[")
        || hash[2].target.is_none()
        || hash[3].text != "mul qword ptr [rcx]"
        || hash[4].text != "xor rax,rdx"
    {
        return Err(fail("native u64 cache hash changed"));
    }
    let equal = short_leaf(s, calls[1], 0xa)?;
    if equal.len() != 4
        || !sequence(
            &equal,
            &["mov rax,[rcx]", "cmp rax,[rdx]", "sete al", "ret"],
        )
    {
        return Err(fail("native canonical u64 cache equality changed"));
    }
    // Both native lookup implementations use this exact same map/hash/key/value representation.
    if table.checked_sub(mutex) != Some(8)
        || !sequence(
            &q,
            &[
                &format!("lea rcx,[rdi+{:X}h]", table + 0x20),
                "lea rdx,[rbp+1E8h]",
            ],
        )
        || !direct(&q).any(|at| at == calls[0])
        || !direct(&q).any(|at| at == calls[1])
        || !has(&q, &format!("mov r15,[rcx+{table:X}h]"))
        || !sequence(
            &q,
            &[
                "lea r14,[rax+rax*2]",
                "shl r14,4",
                "lea rdx,[r15+r14]",
                "add rdx,0FFFFFFFFFFFFFFD0h",
            ],
        )
        || !sequence(
            &q,
            &["add r15,r14", "mov rax,[rbp+1F0h]", "cmp rax,[r15-10h]"],
        )
        || !has(&q, "cmp dword ptr [r15-28h],1")
        || !has(&q, "mov r14,[r15-8]")
        || !sequence(
            &q,
            &[
                "mov r14,[r13+20h]",
                "mov rax,[rbp+1F0h]",
                "mov [r13+18h],rax",
            ],
        )
        || !sequence(&q, &["xor r15d,r15d"])
        || !has(&q, "mov [rbp+1B0h],r15")
    {
        return Err(fail(
            "canonical cache representation or first-hit version/time join changed",
        ));
    }
    let release = one(
        q.windows(9)
            .filter_map(|w| {
                if w[0].text != "xor edx,edx"
                    || w[1].text != "mov al,1"
                    || w[2].text != "mov rcx,[rbp+200h]"
                    || w[3].text != format!("lock cmpxchg [rcx+{mutex:X}h],dl")
                    || !w[4].text.starts_with("je ")
                    || w[5].text != format!("add rcx,{mutex:X}h")
                    || w[6].text != "xor edx,edx"
                    || !w[7].text.starts_with("call ")
                    || !w[8].text.starts_with("jmp ")
                    || w[4].target != w[8].target
                {
                    return None;
                }
                w[7].target
            })
            .collect(),
        "same native mutex release and waiter handoff changed",
    )?;
    let unlock = body(s, release, 0x200)?;
    if !sequence(&unlock, &["mov ebx,edx", "mov rdi,rcx"])
        || !has(&unlock, "mov byte ptr [rdi],0")
        || !has(&unlock, "mov byte ptr [rdi],1")
        || !has(&unlock, "mov byte ptr [rdi],2")
        || !has(&unlock, "mov [r14+20h],rax")
    {
        return Err(fail("native mutex waiter release ABI changed"));
    }
    // Independent source consumer projects the raw u64 permission's bit 11. Never call it:
    // that larger channel predicate additionally computes other channel-specific policy.
    if !direct(&f).any(|at| {
        body(s, at, 0x400).ok().is_some_and(|code| {
            code.windows(3).any(|w| {
                w[0].text.starts_with("call ")
                    && w[0].target == Some(query)
                    && w[1].text == "shr eax,0Bh"
                    && w[2].text == "and eax,1"
            })
        })
    }) {
        return Err(fail("raw SEND_MESSAGES low-bit consumer changed"));
    }
    Ok(CachedPermissions {
        query_witness: query,
        mutex,
        table,
        version,
        cache_feature,
        cache_override,
        lookup,
        unlock_slow: release,
        value_version: 0x18,
        value_permissions: 0x20,
        send_bit: 11,
        manage_messages: manage_messages_mask(s),
        #[cfg(feature = "native-development-hooks")]
        create_threads: create_thread_mask(s, query),
    })
}

// The official image has separate name/index and name/mask tables. The
// legacy native parser's register allocation is not part of this contract.
// Require the same adjacent named fields in both encodings and anchor the
// first to the raw Send Messages projection already proved for this cache.
fn manage_messages_mask(s: &ReferenceScan<'_, '_>) -> Option<u64> {
    let names: [&[u8]; 4] = [
        b"SEND_MESSAGES",
        b"SEND_TTS_MESSAGES",
        b"MANAGE_MESSAGES",
        b"EMBED_LINKS",
    ];
    let records = s
        .find_bytes(names[0])
        .into_iter()
        .flat_map(|name| s.pointers_to(name))
        .filter_map(|slot| {
            let mut fields = [0usize; 4];
            for (i, label) in names.iter().enumerate() {
                let at = slot.checked_add(i * 24)?;
                if s.read_usize(at + 8)? != label.len()
                    || s.read(s.read_usize(at)?, label.len())? != *label
                {
                    return None;
                }
                fields[i] = s.read_usize(at + 16)?;
            }
            Some(fields)
        });
    paired_message_permissions(records)
}

fn paired_message_permissions(records: impl Iterator<Item = [usize; 4]>) -> Option<u64> {
    let mut index = None;
    let mut mask = None;
    for fields in records {
        match fields[0] {
            11 if fields == [11, 12, 13, 14] => index = Some(fields),
            2048 if fields[1..] == [4096, 8192, 16384] => mask = Some(fields),
            _ => return None,
        }
    }
    let (indices, masks) = (index?, mask?);
    (indices.map(|i| 1usize << i) == masks).then_some(masks[2] as u64)
}

#[test]
fn named_message_permissions_require_matching_indices_masks_and_send_anchor() {
    let indices = [11, 12, 13, 14];
    let masks = [2048, 4096, 8192, 16384];
    let read = |rows: &[[usize; 4]]| paired_message_permissions(rows.iter().copied());
    assert_eq!(read(&[indices, masks]), Some(1 << 13));
    assert_eq!(read(&[masks, indices, masks]), Some(1 << 13));
    assert_eq!(read(&[indices]), None);
    assert_eq!(read(&[masks]), None);
    assert_eq!(read(&[indices, [2048, 4096, 4096, 16384]]), None);
    assert_eq!(read(&[indices, masks, [10, 11, 12, 13]]), None);
    assert_eq!(read(&[[11, 12, 65, 14], masks]), None);
}

#[cfg(feature = "native-development-hooks")]
fn create_thread_mask(s: &ReferenceScan<'_, '_>, query: usize) -> Option<u64> {
    use std::collections::BTreeSet;
    const PUBLIC: &[u8] = b"CREATE_PUBLIC_THREADS";
    const PRIVATE: &[u8] = b"CREATE_PRIVATE_THREADS";
    const NAMES: &[u8] =
        b"MANAGE_THREADSCREATE_PUBLIC_THREADSCREATE_PRIVATE_THREADSUSE_EXTERNAL_STICKERS";
    let mut indices = BTreeSet::new();
    let mut masks = BTreeSet::new();
    for names in s.find_bytes(NAMES) {
        let public = names + b"MANAGE_THREADS".len();
        let private = public + PUBLIC.len();
        for slot in s.pointers_to(public) {
            if s.read_usize(slot + 8) != Some(PUBLIC.len())
                || s.read_usize(slot + 24) != Some(private)
                || s.read_usize(slot + 32) != Some(PRIVATE.len())
            {
                continue;
            }
            let (Some(a), Some(b)) = (s.read_usize(slot + 16), s.read_usize(slot + 40)) else {
                continue;
            };
            if a < u64::BITS as usize && a + 1 == b {
                indices.insert((1u64 << a, 1u64.checked_shl(b as u32)?));
            } else if a.is_power_of_two() && a.checked_mul(2) == Some(b) {
                masks.insert((a as u64, b as u64));
            }
        }
    }
    if indices.len() != 1 || indices != masks {
        return None;
    }
    let (public, private) = indices.pop_first()?;
    let combined = public | private;
    let mask_load = format!("mov rcx,{combined:X}h");
    // Independent native consumer performs the exact OR test on this same raw-u64 query.
    // The full surrounding native policy remains a witness only.
    let matching_consumers = s
        .code_refs(query..query + 1)
        .into_iter()
        .map(|r| r.function)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|&entry| {
            body(s, entry, 0x400).is_ok_and(|code| {
                code.windows(4).any(|w| {
                    w[0].target == Some(query)
                        && w[0].text.starts_with("call ")
                        && w[1].text == mask_load
                        && w[2].text == "test rax,rcx"
                        && w[3].text == "setne al"
                })
            })
        })
        .count();
    (matching_consumers == 1).then_some(combined)
}
fn fail(label: &str) -> String {
    format!("official message policy: {label}")
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Result<Vec<Line>, String> {
    let (a, b) = s
        .function_bounds(at)
        .ok_or_else(|| fail("source bounds absent"))?;
    if a != at || b <= a || b - a > limit || !s.is_code(at) {
        return Err(fail("source body extent changed"));
    }
    Ok(x86::disasm(
        s.read(a, b - a)
            .ok_or_else(|| fail("source mapping absent"))?,
        a,
        usize::MAX,
    ))
}
fn field(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    usize::from_str_radix(
        text.strip_prefix(prefix)?
            .strip_suffix(suffix)?
            .trim_end_matches('h'),
        16,
    )
    .ok()
}
fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    if values.len() != 1 {
        return Err(fail(label));
    }
    Ok(values.remove(0))
}
fn has(code: &[Line], text: &str) -> bool {
    code.iter().any(|line| line.text == text)
}
fn direct(code: &[Line]) -> impl Iterator<Item = usize> + '_ {
    code.iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
}

/// Identity remains available independently of optional warm permission-cache coverage.
/// Failure of the separate cached-hit proof never substitutes a cold query or guessed allow.
pub fn prepare_scanned(
    s: &ReferenceScan<'_, '_>,
    cache: &CacheMetadata,
    reply: &ReplyMetadata,
) -> Result<Metadata, String> {
    if s.pointer_width != 8
        || cache.guard_bytes != 32
        || cache.state_offset != 16
        || cache.none != 0xff
        || cache.none_offset != 24
        || reply.snapshot.bytes != 0x2b0
        || reply.snapshot.none_tag != 2
    {
        return Err(fail("current clean-state and Message profile changed"));
    }
    if reply.abi == crate::message_actions::official_locators::ReplyAbi::Tuple {
        return current::prepare(s, cache, reply);
    }
    let d = body(s, reply.dispatcher, 0x1000)?;
    // The authoritative author ID already has independent Message/User debug and JSON proofs.
    // Its exact same value must reach the native ordinary Reply's own-user comparison.
    let author = one(
        d.windows(2)
            .filter_map(|w| {
                (w[0].text == format!("mov rcx,[rax+{:X}h]", reply.facts.author_owner)
                    && w[1].text == format!("mov rdi,[rcx+{:X}h]", reply.facts.author_id))
                .then_some(w[1].addr)
            })
            .collect(),
        "semantic Message author ID source changed",
    )?;
    if !direct(&d).any(|at| at == reply.snapshot.getter)
        || !direct(&d).any(|at| at == reply.snapshot.drop)
        || !direct(&d).any(|at| at == cache.read_wrapper)
    {
        return Err(fail("same owned Message and Store read route changed"));
    }
    let (auth_lock, self_lock, own_user_witness) = one(
        d.windows(3)
            .filter_map(|w| {
                let auth = field(&w[0].text, "cmp dword ptr [r15+", "],2")?;
                if !w[1].text.starts_with("jne ") || w[2].text != "xor edi,edi" {
                    return None;
                }
                let target = w[1].target?;
                let index = d.iter().position(|line| line.addr == target)?;
                let own = d.get(index)?;
                let self_user = field(&own.text, "cmp [r15+", "],rdi")?;
                (d.get(index + 1)?.text == "sete dil" && author < w[0].addr)
                    .then_some((auth, self_user, own.addr))
            })
            .collect(),
        "native absent/self-author comparison changed",
    )?;
    // The same native read guard's first word is the lock, not State. Its independent channel
    // lookup agrees with the already-proved cache metadata's lock-to-data adjustment.
    let channel_lock = cache
        .channels
        .checked_add(cache.state_offset)
        .ok_or_else(|| fail("state base overflow"))?;
    if !d.windows(4).any(|w| {
        w[0].text == "mov r15,[rbp+258h]"
            && w[1].text == format!("lea rcx,[r15+{channel_lock:X}h]")
            && w[2].text == "lea rdx,[rbp+548h]"
            && w[3].text.starts_with("call ")
            && w[3].target == Some(cache.channel_lookup)
    }) {
        return Err(fail("same lock/State/channel-map base changed"));
    }
    let auth_tag = auth_lock
        .checked_sub(cache.state_offset)
        .ok_or_else(|| fail("auth precedes State"))?;
    let self_user = self_lock
        .checked_sub(cache.state_offset)
        .ok_or_else(|| fail("self user precedes State"))?;
    if self_user.checked_sub(auth_tag) != reply.facts.author_id.checked_sub(0x10)
        || self_user.checked_add(8).is_none()
    {
        return Err(fail("cached user identity scalar layout changed"));
    }
    // Independently cross-check both data-relative fields in the current Message flags helper.
    // The call consumes this exact native read's State+10 pointer and the owned Message2b0.
    let mut flags = Vec::new();
    for (index, line) in d.iter().enumerate() {
        if !line.text.starts_with("call ") {
            continue;
        }
        let Some(at) = line.target.filter(|at| s.is_code(*at)) else {
            continue;
        };
        let Ok(code) = body(s, at, 0x1000) else {
            continue;
        };
        if !has(&code, "mov rdi,r8") || !has(&code, "mov r12,rdx") || !has(&code, "mov rsi,rcx") {
            continue;
        }
        let auth = code.windows(5).find(|w| {
            w[0].text == format!("mov rbx,[rdx+{auth_tag:X}h]")
                && w[1].text == "cmp rbx,2"
                && w[2].text.starts_with("je ")
                && w[3].text == format!("mov rax,[r12+{self_user:X}h]")
                && w[4].text == "mov [rsp+40h],rax"
                && w[2].target
                    == code
                        .iter()
                        .find(|line| line.addr == w[4].addr + w[4].len)
                        .map(|line| line.addr)
        });
        let Some(auth) = auth else { continue };
        let before = &d[index.saturating_sub(4)..index];
        if before.len() != 4
            || before[0].text != "mov rdx,[rbp+520h]"
            || before[1].text != format!("add rdx,{:X}h", cache.state_offset)
            || before[2].text != "lea rcx,[rbp+509h]"
            || before[3].text != "lea r8,[rbp+258h]"
        {
            continue;
        }
        flags.push((at, auth[0].addr));
    }
    let (flags, flags_auth_witness) = one(
        flags,
        "independent State/Message authentication join changed",
    )?;
    Ok(Metadata {
        auth_tag,
        auth_none: 2,
        self_user,
        ordinary_dispatcher: reply.dispatcher,
        own_user_witness,
        flags,
        flags_auth_witness,
        cached_permissions: prepare_cached_permissions_scanned(s, flags, auth_tag, self_user).ok(),
    })
}

// Entire bounded native lookup, including every internal branch; calls separately prove hash/equality.
const CACHED_LOOKUP_SHAPE: &str = r#"push r15
push r14
push r13
push r12
push rsi
push rdi
push rbx
sub rsp,50h
movdqa [rsp+40h],xmm8
movdqa [rsp+30h],xmm7
movdqa [rsp+20h],xmm6
cmp qword ptr [rcx+18h],0
je @e0
mov rsi,rdx
lea rax,[rcx+20h]
mov rbx,rcx
mov rcx,rax
call leaf
mov rcx,rax
shr rcx,39h
mov rdi,[rbx]
mov rbx,[rbx+8]
movd xmm0,ecx
punpcklbw xmm0,xmm0
pshuflw xmm0,xmm0,0
pshufd xmm6,xmm0,44h
pcmpeqd xmm7,xmm7
xor r14d,r14d
and rax,rbx
movdqu xmm8,[rdi+rax]
movdqa xmm0,xmm8
pcmpeqb xmm0,xmm6
pmovmskb r15d,xmm0
test r15d,r15d
je @c0
tzcnt ecx,r15d
mov r12,rax
add rcx,rax
and rcx,rbx
neg rcx
lea r13,[rcx+rcx*2]
shl r13,4
lea rdx,[rdi+r13]
add rdx,0FFFFFFFFFFFFFFD0h
mov rcx,rsi
call leaf
test al,al
jne @db
lea eax,[r15-1]
and ax,r15w
mov r15d,eax
mov rax,r12
jne @82
nop
pcmpeqb xmm8,xmm7
pmovmskb ecx,xmm8
test ecx,ecx
jne @e4
add rax,r14
add rax,10h
add r14,10h
jmp @66
add rdi,r13
jmp @e6
xor eax,eax
jmp @f1
xor edi,edi
lea rax,[rdi-28h]
test rdi,rdi
cmove rax,rdi
movaps xmm6,[rsp+20h]
movaps xmm7,[rsp+30h]
movaps xmm8,[rsp+40h]
add rsp,50h
pop rbx
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
ret"#;

