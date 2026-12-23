//! Optional current New Thread ownership projection. No insertion, priority or activation.
use crate::{
    composer_locators::Insertion,
    composer_ui::RowMetadata,
    message_action_locators::ThreadPermissions,
    message_actions::{self, ComposerFacts},
    native_entities::{OwnedStrong, RawEntity, StrongDrop, WeakContext},
    reference_scan::ReferenceScan,
    workspace_route::{self, Facts, Place},
};
use std::ffi::c_void;
#[path = "composer_thread_creation_locators.rs"]
mod locators;

#[derive(Clone, Copy)]
pub(crate) struct Prepared {
    metadata: locators::Metadata,
    entities: ComposerFacts,
    body_type: [u64; 2],
    weak_pointer: usize,
    store_ref: usize,
    permissions: Option<ThreadPermissions>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParentFacts {
    pub ordinary_parent: bool,
    pub guild_matches: bool,
    pub authenticated: bool,
    pub pending_member: Option<bool>,
    pub can_create_public: bool,
    pub can_create_private: bool,
    pub source_disabled: Option<bool>,
}
pub(crate) struct Projection {
    pub workspace: Facts,
    pub owner: OwnedStrong,
    pub title: OwnedStrong,
    pub body: OwnedStrong,
    pub parent_channel: u64,
    pub parent: Option<ParentFacts>,
    title_weak: WeakContext,
    body_weak: WeakContext,
}
impl Projection {
    /// Actual native downgrade representation, borrowed only for the current frame scan.
    pub(crate) fn title_weak(&self) -> &RawEntity {
        self.title_weak.entity()
    }
    pub(crate) fn body_weak(&self) -> &RawEntity {
        self.body_weak.entity()
    }
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    row: RowMetadata,
    entities: ComposerFacts,
    insertion: Insertion,
) -> Result<Prepared, String> {
    if insertion.downgrade != entities.weak_clone || insertion.weak_drop != entities.weak_drop {
        return Err("Creation child ownership ABI mismatch".into());
    }
    let metadata = locators::locate(
        scan,
        row.placement.panes_field,
        entities.strong_drop,
        insertion.model_type,
    )?;
    Ok(Prepared {
        metadata,
        entities,
        body_type: insertion.model_type,
        weak_pointer: insertion.weak_pointer,
        store_ref: insertion.store_ref,
        permissions: ThreadPermissions::locate_scanned(scan).ok(),
    })
}
fn at(base: usize, delta: usize) -> Result<usize, String> {
    base.checked_add(delta)
        .ok_or_else(|| "Creation field address overflow".into())
}
fn read<T: Copy>(at: usize) -> Result<T, String> {
    let bytes = phoenix_hook::x86::read_memory(at, size_of::<T>())
        .filter(|b| b.len() == size_of::<T>())
        .ok_or("Creation field unavailable")?;
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}
unsafe fn retain(
    s: &Prepared,
    raw: RawEntity,
    kind: [u64; 2],
    map: u64,
) -> Result<OwnedStrong, String> {
    if raw.lo == 0 || map == 0 || raw.rest[0] != map || raw.rest[1..] != kind {
        return Err("Creation Entity owner/type unsupported".into());
    }
    type Clone = unsafe extern "C" fn(*mut RawEntity, *const RawEntity) -> *mut RawEntity;
    let mut copied = RawEntity::default();
    unsafe { std::mem::transmute::<usize, Clone>(s.metadata.clone)(&raw mut copied, &raw) };
    let drop = unsafe { std::mem::transmute::<usize, StrongDrop>(s.entities.strong_drop) };
    let owned = unsafe { OwnedStrong::from_raw(copied, drop) }
        .ok_or("Creation Entity clone unavailable")?;
    let copied = owned.as_raw();
    if copied.lo != raw.lo || copied.hi != raw.hi || copied.rest != raw.rest {
        return Err("Creation cloned Entity identity mismatch".into());
    }
    Ok(owned)
}
unsafe fn weak_child(
    s: &Prepared,
    entity: &RawEntity,
    app: *mut c_void,
) -> Result<WeakContext, String> {
    let context = unsafe {
        WeakContext::new(
            entity,
            app,
            std::mem::transmute(s.entities.weak_clone),
            std::mem::transmute(s.entities.weak_drop),
            s.weak_pointer,
        )
    }
    .ok_or("Creation child weak identity unavailable")?;
    let weak = context.entity();
    if weak.lo != entity.lo
        || weak.hi != entity.hi
        || weak.rest[0] == 0
        || weak.rest[0] == u64::MAX
        || weak.rest[1..] != entity.rest[1..]
    {
        return Err("Creation child downgrade identity mismatch".into());
    }
    Ok(context)
}
/// Every owner/map scope has ended before this independent immutable Store read. Only scalar
/// capability facts escape; pending state is never guessed from the ordinary composer's state.
unsafe fn read_parent(
    s: &Prepared,
    workspace: Facts,
    parent_channel: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<ParentFacts, String> {
    let masks = s
        .permissions
        .ok_or("Creation permission metadata unavailable")?;
    unsafe {
        crate::local_bot::with_store(s.store_ref, window as usize, app, |store| {
            message_actions::with_store_read(s.store_ref, store, |store| {
                let channel = store
                    .channel(parent_channel)
                    .ok_or("Creation parent channel unavailable")?;
                let ordinary_parent = matches!(channel.kind, 0 | 5);
                let guild_matches =
                    matches!(workspace.place, Place::Guild(guild) if channel.guild == Some(guild));
                let pending_member = channel
                    .guild
                    .zip(channel.self_user)
                    .and_then(|(guild, user)| store.pending_member(guild, user));
                let can_create_public = channel.permissions & masks.create_public != 0;
                let can_create_private = channel.permissions & masks.create_private != 0;
                let authenticated = channel.self_user.is_some();
                let source_disabled = (ordinary_parent && guild_matches && authenticated)
                    .then(|| {
                        embercord_features::composer::thread_creation_disabled(
                            pending_member,
                            false,
                            can_create_public || can_create_private,
                            Some(false),
                        )
                    })
                    .flatten();
                Ok(ParentFacts {
                    ordinary_parent,
                    guild_matches,
                    authenticated,
                    pending_member,
                    can_create_public,
                    can_create_private,
                    source_disabled,
                })
            })?
        })
    }
}
/// Ok(None) proves the current optional sidebar absent. A present unrelated sidebar is an
/// explicit unsupported error. Returned Entities each own a reference; no private contents,
/// view pointer, map borrow or Workspace lease escapes. Ownership does not prove membership.
/// # Safety
/// Call synchronously on the native UI thread with live Window/App and no mutable native
/// Entity-map/Workspace/CreateThread lease. Establish source eligibility separately.
pub(crate) unsafe fn project(
    s: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Option<Projection>, String> {
    let current = unsafe {
        workspace_route::with_current(window, app, |workspace| {
            let facts = workspace.facts();
            if facts.favorites
                || facts.overlay_discriminant.is_some()
                || !matches!(facts.place, Place::Home | Place::Guild(1..))
                || matches!(facts.place, Place::Guild(373))
            {
                return Err("Creation navigation domain unsupported".into());
            }
            let address = at(workspace.object() as usize, s.metadata.sidebar)?;
            // None initializes only this key; never decode/read its remaining payload.
            if read::<u32>(address)? == 0 {
                return Ok(None);
            }
            let raw = read::<RawEntity>(address)?;
            let owner = retain(s, raw, s.metadata.creation_type, workspace.as_raw().rest[0])?;
            let parent_channel =
                read::<u64>(at(workspace.object() as usize, s.metadata.parent_channel)?)?;
            if parent_channel == 0 {
                return Err("Creation parent channel unavailable".into());
            }
            Ok(Some((facts, parent_channel, owner)))
        })
    }?;
    let Some((workspace, parent_channel, owner)) = current else {
        return Ok(None);
    };
    // Release Workspace scope before reading this independently retained owner.
    let (title, body) = unsafe {
        workspace_route::with_typed_entity(&owner, app, s.metadata.creation_type, |object, raw| {
            if read::<u64>(at(object as usize, s.metadata.owner_parent_channel)?)? != parent_channel
            {
                return Err("Current creation parent identity mismatch".into());
            }
            let title = retain(
                s,
                read(at(object as usize, s.metadata.title)?)?,
                s.metadata.title_type,
                raw.rest[0],
            )?;
            let body = retain(
                s,
                read(at(object as usize, s.metadata.body)?)?,
                s.body_type,
                raw.rest[0],
            )?;
            Ok((title, body))
        })
    }?;
    // Validate actual pointed-to child types after ending the owner read scope. The retained
    // identities alone do not substitute for the App map's generation and actual type checks.
    unsafe {
        workspace_route::with_typed_entity(&title, app, s.metadata.title_type, |_, _| Ok(()))
    }?;
    unsafe { workspace_route::with_typed_entity(&body, app, s.body_type, |_, _| Ok(())) }?;
    let title_weak = unsafe { weak_child(s, title.as_raw(), app) }?;
    let body_weak = unsafe { weak_child(s, body.as_raw(), app) }?;
    let parent = unsafe { read_parent(s, workspace, parent_channel, window, app) }.ok();
    Ok(Some(Projection {
        workspace,
        owner,
        title,
        body,
        parent_channel,
        parent,
        title_weak,
        body_weak,
    }))
}
