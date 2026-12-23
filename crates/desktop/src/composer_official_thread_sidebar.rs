//! Development-only current New Thread ownership read. It never submits or edits a form.
use serde::{Deserialize, Serialize};
use super::{NativeWeak, checked_body, is_call, mounted};
use crate::{
    native_entities::{Downgrade, RawEntity, WeakDrop},
    reference_scan::ReferenceScan,
    workspace_route,
};
use phoenix_hook::x86;
use std::{collections::BTreeSet, ffi::c_void};

crate::fn_ptr_addr!(Downgrade, downgrade_addr);
crate::fn_ptr_addr!(WeakDrop, weak_drop_addr);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sidebar {
    model_pointer: usize,
    model_table: usize,
    panes_table: usize,
    view_adapter: usize,
    owner_type: [u64; 2],
    body_type: [u64; 2],
    title_type: [u64; 2],
    #[serde(with = "downgrade_addr")]
    downgrade: Downgrade,
    #[serde(with = "weak_drop_addr")]
    weak_drop: WeakDrop,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Observation {
    pub(super) state: State,
    pub(super) title_excluded: bool,
    pub(super) body_subscriber: bool,
    pub(super) exact_creation_pair: bool,
}

impl Observation {
    pub(super) fn unclassified(state: State) -> Self {
        Self {
            state,
            title_excluded: false,
            body_subscriber: false,
            exact_creation_pair: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum State {
    Absent,
    Unavailable,
    Unsupported,
    DifferentParent,
    BodyNotRetained,
    BodyRetained,
}

impl State {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Unavailable => "unavailable",
            Self::Unsupported => "unsupported",
            Self::DifferentParent => "different_parent",
            Self::BodyNotRetained => "body_not_retained",
            Self::BodyRetained => "body_retained",
        }
    }
}

fn one<T>(mut matches: impl Iterator<Item = T>) -> Option<T> {
    let value = matches.next()?;
    matches.next().is_none().then_some(value)
}

fn pinned(
    scan: &ReferenceScan<'_, '_>,
    address: usize,
    length: usize,
    digest: &str,
) -> Option<Vec<x86::Line>> {
    checked_body(scan, address, length, digest).map(|code| x86::disasm(code, address, usize::MAX))
}

fn caller(
    scan: &ReferenceScan<'_, '_>,
    address: usize,
    length: usize,
    digest: &str,
) -> Option<(usize, Vec<x86::Line>)> {
    one(scan
        .code_refs(address..address + 1)
        .into_iter()
        .filter_map(|r| pinned(scan, r.function, length, digest).map(|code| (r.function, code))))
}

impl Sidebar {
    pub(super) fn prepare(
        scan: &ReferenceScan<'_, '_>,
        renderer: usize,
        renderer_caller: usize,
        renderer_lines: &[x86::Line],
        body_type: [u64; 2],
        title_type: [u64; 2],
        ownership: mounted::EntityOwnership,
    ) -> Option<Self> {
        let panes = crate::selected_channel_official_locators::locate_scanned(scan).ok()?;
        if panes.model_bytes != 0xd0 || panes.model_alignment != 8 {
            return None;
        }
        // The typed renderer's vtable owns a single callback at +0x20. The actual AnyView
        // adapter takes that table and checks the same CreateThread identity before dispatch.
        let (_, end) = scan.function_bounds(renderer_caller)?;
        let typed = x86::disasm(
            scan.read(renderer_caller, end.checked_sub(renderer_caller)?)?,
            renderer_caller,
            usize::MAX,
        );
        if !typed
            .iter()
            .any(|line| is_call(line) && line.target == Some(renderer))
        {
            return None;
        }
        let type_key = one(typed.iter().filter_map(|line| {
            line.text
                .starts_with("pcmpeqb xmm0,[")
                .then_some(line.target)
                .flatten()
        }))?;
        let owner_type = [
            scan.read_usize(type_key)? as u64,
            scan.read_usize(type_key + 8)? as u64,
        ];
        let (view_adapter, adapter) = one(scan
            .pointers_to(renderer_caller)
            .into_iter()
            .filter_map(|slot| {
                let table = slot.checked_sub(0x20)?;
                caller(
                    scan,
                    table,
                    0x1b7,
                    "61d2ec746377b0a844285961a855cb5a3e13802a19e2f0827ab507e6cf1d5411",
                )
            }))?;
        if !adapter
            .iter()
            .any(|line| line.text.starts_with("pcmpeqb xmm0,[") && line.target == Some(type_key))
        {
            return None;
        }
        let (_, opener) = caller(
            scan,
            view_adapter,
            0x764,
            "3b36e3b264c52053550542ef6b300a8286bbbafe32f872648f2101e2989c7c28",
        )?;
        if !opener
            .windows(2)
            .any(|pair| pair[0].text == "mov rcx,[rbp+248h]" && pair[1].text == "mov [r8+50h],rcx")
        {
            return None;
        }
        // Independently confirm the same typed renderer's channel-key consumer.
        let parent_read = one(renderer_lines.windows(3).filter_map(|lines| {
            (lines[0].text == "mov r8,[r15+760h]"
                && lines[1].text == "lea rcx,[rbp+7E0h]"
                && is_call(&lines[2]))
            .then_some(lines[2].target)
            .flatten()
        }))?;
        checked_body(
            scan,
            parent_read,
            0x40,
            "9e6b408ffdd7d50322fc5bca07e39c9b8d3a25874e47d50033de15c0b6158d53",
        )?;
        // The title builder clones the exact Form FieldState at +0x6d0 into the independently
        // typed hosted TextInput binding at +0x298. It never uses the body's RichText Entity.
        let title_builder = one(renderer_lines.windows(6).filter_map(|lines| {
            (lines[0].text == "lea r13,[r15+6D0h]"
                && lines[4].text == "mov rdx,r13"
                && is_call(&lines[5]))
            .then_some(lines[5].target)
            .flatten()
        }))?;
        checked_body(
            scan,
            title_builder,
            0x12b,
            "d59f79826c8d63208bb893c5da0f184f6139569535d1eca5160d3e546245e1bb",
        )?;
        // The current typed PanesModel replacement overwrites +0x58 in its owning clone,
        // then moves the whole 0xd0-byte model back. Require the exact owning clone and drop.
        let writer = scan
            .code_refs(panes.checked_model_getter..panes.checked_model_getter + 1)
            .into_iter()
            .map(|reference| reference.function)
            .collect::<BTreeSet<_>>();
        let writer = one(writer.into_iter().filter_map(|entry| {
            pinned(
                scan,
                entry,
                0x21e,
                "0c6db03fb7355c95544264ba0c5470396ea68aaccad57e28e41aeb3b729c81f8",
            )
        }))?;
        let owned_calls = writer
            .iter()
            .filter(|line| is_call(line))
            .filter_map(|line| line.target)
            .collect::<BTreeSet<_>>();
        for (length, digest) in [
            (
                0x17f,
                "e3321d7d7eff3373bb9289d7010dbbb9a1922380359a84c844ec3b341927d80d",
            ),
            (
                0x69,
                "6a1644f7e5a8956d99aced5e8205d9de60c0ba178e7206d4d9288be3833bde03",
            ),
        ] {
            one(owned_calls
                .iter()
                .filter_map(|&target| checked_body(scan, target, length, digest)))?;
        }
        Some(Self {
            model_pointer: panes.workspace_model_data,
            model_table: panes.workspace_model_vtable,
            panes_table: panes.model_vtable,
            view_adapter,
            owner_type,
            body_type,
            title_type,
            downgrade: unsafe { std::mem::transmute::<usize, Downgrade>(ownership.weak_clone) },
            weak_drop: unsafe { std::mem::transmute::<usize, WeakDrop>(ownership.weak_drop) },
        })
    }

    fn weak(&self, entity: &RawEntity) -> Result<NativeWeak, String> {
        let mut weak = NativeWeak {
            raw: RawEntity::default(),
            drop: self.weak_drop,
        };
        // Use the independently validated retaining pair while the typed creation owner holds
        // the child. No expired, compare-only identity is passed to the native retaining ABI.
        unsafe { (self.downgrade)(&raw mut weak.raw, entity) };
        if weak.raw != *entity {
            return Err("The current New Thread child downgrade changed".into());
        }
        Ok(weak)
    }

    pub(super) fn current(
        &self,
        window: *mut c_void,
        app: *mut c_void,
    ) -> Result<Option<(NativeWeak, NativeWeak, u64)>, String> {
        let read_slot = |workspace: *const u8| {
            let base = workspace as usize;
            if read::<usize>(base + self.model_table)? != self.panes_table {
                return Err("Workspace PanesModel changed".into());
            }
            let panes = read::<usize>(base + self.model_pointer)?;
            if panes == 0 {
                return Err("Workspace PanesModel pointer is unavailable".into());
            }
            let sidebar = panes.checked_add(0x58).ok_or("Sidebar slot overflow")?;
            // None only initializes the leading Entity key.
            if read::<u32>(sidebar)? == 0 {
                return Ok(None);
            }
            if read::<usize>(sidebar + 0x20)? != self.view_adapter {
                return Err("The sidebar is outside the New Thread form".into());
            }
            Ok(Some((
                read::<RawEntity>(sidebar)?,
                read::<u64>(sidebar + 0x50)?,
            )))
        };
        let Some((owner, parent)) = (unsafe {
            workspace_route::retain_current_child(window, app, self.owner_type, read_slot)
        })?
        else {
            return Ok(None);
        };
        let (title, body) = unsafe {
            workspace_route::with_typed_entity(&owner, app, self.owner_type, |object, raw| {
                let base = object as usize;
                let title = read::<RawEntity>(base + 0x6d0)?;
                let body = read::<RawEntity>(base + 0x6f0)?;
                if [(title, self.title_type), (body, self.body_type)]
                    .iter()
                    .any(|(entity, expected)| {
                        entity.lo == 0
                            || entity.rest[0] != raw.rest[0]
                            || entity.rest[1..] != *expected
                    })
                {
                    return Err("The current New Thread field identity changed".into());
                }
                if parent == 0 || read::<u64>(base + 0x760)? != parent {
                    return Err("The New Thread parent disagrees with the owning sidebar".into());
                }
                Ok((title, body))
            })
        }?;
        // The current typed parent remains strong until both native Weak clones have returned.
        Ok(Some((self.weak(&title)?, self.weak(&body)?, parent)))
    }

    pub(super) fn observe(&self, window: *mut c_void, app: *mut c_void) -> Observation {
        match self.current(window, app) {
            Ok(None) => Observation::unclassified(State::Absent),
            Err(_) => Observation::unclassified(State::Unsupported),
            Ok(Some((title, body, parent))) => {
                let route = unsafe { workspace_route::official_selection(window, app) };
                if !route.is_ok_and(|route| route.guild.is_some() && route.channel == Some(parent))
                {
                    Observation::unclassified(State::DifferentParent)
                } else if mounted::matches_retained_model(&body.raw) {
                    let [title_excluded, body_subscriber, exact_creation_pair] =
                        mounted::creation_evidence(&title.raw, &body.raw);
                    Observation {
                        state: State::BodyRetained,
                        title_excluded,
                        body_subscriber,
                        exact_creation_pair,
                    }
                } else {
                    Observation::unclassified(State::BodyNotRetained)
                }
            }
        }
    }
}

fn read<T: Copy>(address: usize) -> Result<T, String> {
    let bytes = x86::read_memory(address, size_of::<T>())
        .filter(|bytes| bytes.len() == size_of::<T>())
        .ok_or("A proved native sidebar field is unavailable")?;
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}
