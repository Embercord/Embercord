//! Optional pending membership for a specific parent under the clean official Store guard.
//! The native permission predicate is a layout witness only. Its other terms do not apply
//! to the New Thread body, and no permission query or member fetch runs here.
use serde::{Deserialize, Serialize};
use super::{CachedChannel, Lease, Metadata, body, fail, field, one};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::x86::Line;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MemberLayout {
    pub(super) auth: usize,
    pub(super) user: usize,
    pub(super) pending: usize,
}

impl Lease<'_> {
    /// Require the caller's current parent, guild and authenticated user to agree with this
    /// lease. A cache miss is unknown. Only a present Member's omitted option gets the
    /// source `isPending ?? false` default (docs/GUILD_MEMBER_PENDING.md).
    pub(crate) fn pending_member(
        &self,
        parent: u64,
        expected_guild: u64,
        expected_self: u64,
    ) -> Option<bool> {
        let s = self.symbols;
        let layout = s.pending_member.as_ref()?;
        let m = &s.metadata;
        if parent == 0
            || expected_guild == 0
            || expected_self == 0
            || self.cached_channel(parent)?
                != (CachedChannel::Cached {
                    id: parent,
                    guild: Some(expected_guild),
                })
        {
            return None;
        }
        // SAFETY: the same State, auth check and both borrowed map lookups are proved
        // together below. Never read an inactive user payload or retain a cache pointer.
        unsafe {
            if self.state.add(layout.auth).cast::<u32>().read_unaligned() >= 2
                || self.state.add(layout.user).cast::<u64>().read_unaligned() != expected_self
            {
                return None;
            }
            let guild = (s.guild)(self.state.add(m.guilds).cast(), &expected_guild);
            if guild.is_null() {
                return None;
            }
            // The validated dense index compares the key itself. Only borrow the returned
            // Member value, never the surrounding map entry.
            let member = (s.member)(guild.add(m.members).cast(), &expected_self);
            if member.is_null() {
                return None;
            }
            match member.add(layout.pending).read() {
                0 | 2 => Some(false),
                1 => Some(true),
                _ => None,
            }
        }
    }
}

fn sequence(b: &[Line], expected: &[&str]) -> bool {
    b.windows(expected.len()).any(|w| {
        w.iter()
            .map(|l| l.text.as_str())
            .eq(expected.iter().copied())
    })
}

fn pending_field(s: &ReferenceScan<'_, '_>, m: &Metadata) -> Result<(), String> {
    let b = body(s, m.member_serializer, 0x1000)?;
    let roles = field(s, &b, b"roles", "5")?;
    let f = field(s, &b, b"pending", "7")?;
    if !roles
        .iter()
        .any(|l| l.addr == m.roles_witness && l.text == "lea r9,[rdi+30h]")
        || !sequence(
            &b,
            &[
                "mov rdi,rdx",
                "mov rsi,rcx",
                "movzx r12d,byte ptr [rdx+0DFh]",
                "xor eax,eax",
                "cmp r12b,2",
                "sete al",
            ],
        )
    {
        return Err(fail("Member pending/roles serializer changed"));
    }
    // The branch skips this exact named field when the byte is 2. Require the same
    // serializer to pass that byte by reference to the Option<bool> value writer.
    let wrapper = one(
        f.windows(11)
            .filter_map(|w| {
                (w[0].text == "cmp r12b,2"
                    && w[1].text.starts_with("je ")
                    && w[1].target == Some(w[10].addr + w[10].len)
                    && w[2].text == "lea r9,[rdi+0DFh]"
                    && w[3].text == "mov byte ptr [rbp+7Fh],1"
                    && w[4].text.starts_with("lea rdx,[")
                    && s.read(w[4].target?, 7)? == b"pending"
                    && w[5].text == "lea rcx,[rbp+18h]"
                    && w[6].text == "mov r8d,7"
                    && w[7].text.starts_with("call "))
                .then_some(w[7].target?)
            })
            .collect(),
        "Member pending omission branch",
    )?;
    let writer = body(s, wrapper, 0x200)?;
    if !sequence(
        &writer,
        &[
            "mov rdi,r9",
            "mov rsi,rcx",
            "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh",
        ],
    ) || !sequence(
        &writer,
        &[
            "movzx eax,byte ptr [rdi]",
            "xor ecx,ecx",
            "cmp rax,2",
            "sete cl",
            "mov rdx,8000000000000001h",
            "xor rdx,rcx",
            "mov [rbp-58h],rdx",
            "mov [rbp-50h],rax",
        ],
    ) {
        return Err(fail("Member pending optional boolean changed"));
    }
    Ok(())
}

// Exact path from Channel.guild_id through authenticated State.user and the cached
// Member. Compare branch destinations as well as instruction text so a changed null
// or pending branch cannot supply the source truth table.
fn reader(b: &[Line], m: &Metadata) -> bool {
    let Some(refuse) = b.iter().find(|l| l.text == "xor ecx,ecx") else {
        return false;
    };
    let Some(auth) = b.iter().find(|l| l.text == "cmp dword ptr [rdi+3740h],2") else {
        return false;
    };
    let Some(next) = b.iter().find(|l| l.text == "mov rcx,rdi") else {
        return false;
    };
    let shape = b.iter().take_while(|l| l.addr < next.addr).map(|l| {
        match (l.text.split_once(' ').map(|p| p.0), l.target) {
            (Some("call"), Some(t)) if t == m.channel_lookup => "channel",
            (Some("call"), Some(t)) if t == m.guild_lookup => "guild",
            (Some("call"), Some(t)) if t == m.member_lookup => "member",
            (Some("je"), Some(t)) if t == refuse.addr => "je refuse",
            (Some("jne"), Some(t)) if t == refuse.addr => "jne refuse",
            (Some("jne"), Some(t)) if t == auth.addr => "jne auth",
            (Some("je"), Some(t)) if t == next.addr => "je next",
            _ => l.text.as_str(),
        }
    });
    shape.eq([
        "push r15",
        "push r14",
        "push r12",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,38h",
        "mov r14,r8",
        "mov rsi,rdx",
        "mov rdi,rcx",
        "lea rdx,[rsp+28h]",
        "mov [rdx],rsi",
        "add rcx,3C50h",
        "channel",
        "test rax,rax",
        "je refuse",
        "mov rbx,rax",
        "cmp dword ptr [rax],1",
        "jne refuse",
        "mov r12,[rbx+8]",
        "lea rdx,[rsp+20h]",
        "mov [rdx],r12",
        "lea r15,[rdi+0AA48h]",
        "mov rcx,r15",
        "guild",
        "test rax,rax",
        "je refuse",
        "mov rax,[rax+1D0h]",
        "not rax",
        "test rax,r14",
        "jne auth",
        "xor ecx,ecx",
        "mov eax,ecx",
        "add rsp,38h",
        "pop rbx",
        "pop rdi",
        "pop rsi",
        "pop r12",
        "pop r14",
        "pop r15",
        "ret",
        "cmp dword ptr [rdi+3740h],2",
        "je next",
        "mov rax,[rdi+3768h]",
        "lea rdx,[rsp+30h]",
        "mov [rdx],r12",
        "mov [rsp+20h],rax",
        "mov rcx,r15",
        "guild",
        "test rax,rax",
        "je next",
        "add rax,288h",
        "lea rdx,[rsp+20h]",
        "mov rcx,rax",
        "member",
        "test rax,rax",
        "je next",
        "test byte ptr [rax+0DFh],1",
        "jne refuse",
    ])
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>, m: &Metadata) -> Result<MemberLayout, String> {
    if (m.channels, m.guild_tag, m.guild_id, m.guilds, m.members) != (0x3c50, 0, 8, 0xaa48, 0x288)
        || (m.roles_pointer, m.roles_length) != (0x38, 0x40)
    {
        return Err(fail("Member pending map layout changed"));
    }
    pending_field(s, m)?;
    let mut witnesses = Vec::new();
    for r in s.code_refs(m.member_lookup..m.member_lookup + 1) {
        if let Ok(b) = body(s, r.function, 0x200)
            && reader(&b, m)
        {
            witnesses.push(r.function);
        }
    }
    one(witnesses, "current self pending Member reader")?;
    Ok(MemberLayout {
        auth: 0x3740,
        user: 0x3768,
        pending: 0xdf,
    })
}

#[test]
#[ignore = "requires explicit EMBERCORD_OFFLINE_PHOENIX public executable"]
fn pending_member_joins_official_identity_and_rejects_changed_reader() {
    let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
    let scan = ReferenceScan::new(file.image());
    let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
    let contribution =
        crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu).unwrap();
    let reply =
        crate::message_actions::official_locators::locate_scanned(&scan, &menu, &contribution)
            .unwrap();
    let store = super::locate_scanned(&scan, &reply).unwrap();
    let policy =
        crate::message_policy_official_locators::prepare_scanned(&scan, &store, &reply).unwrap();
    let layout = locate(&scan, &store).unwrap();
    assert_eq!(
        (layout.auth, layout.user, 2),
        (policy.auth_tag, policy.self_user, policy.auth_none)
    );
    let mut wrong = store;
    wrong.roles_witness += 1;
    assert!(locate(&scan, &wrong).is_err());
    let mut b = scan
        .code_refs(store.member_lookup..store.member_lookup + 1)
        .into_iter()
        .filter_map(|r| body(&scan, r.function, 0x200).ok())
        .find(|b| reader(b, &store))
        .unwrap();
    b.iter_mut()
        .find(|l| l.text == "test byte ptr [rax+0DFh],1")
        .unwrap()
        .text = "test byte ptr [rax+0DEh],1".into();
    assert!(!reader(&b, &store));
}
