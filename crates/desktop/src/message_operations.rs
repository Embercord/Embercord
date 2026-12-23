//! Scoped message operations. Inactive until a feature explicitly subscribes and authorizes them.
//! Store leases never survive into a native mutation; no App/Window or borrowed Message is retained.
use serde::{Deserialize, Serialize};
use super::{ChatPane, Delivery, LiveMessageFacts, SYMBOLS, StoreLease, Symbols};
use crate::{
    message_action_locators,
    native_entities::{OwnedStrong, RawEntity},
};
use embercord_features::message_click_actions::Action;
use std::{ffi::c_void, marker::PhantomData, mem::MaybeUninit, rc::Rc};
#[path = "message_operation_locators.rs"]
mod locators;
#[path = "message_raw_edit.rs"]
mod raw_edit;
pub(super) use raw_edit::{EditingOwner, OwnerContract, OwnerMetadata};
#[repr(C, align(16))]
struct MessageSlot([MaybeUninit<u8>; 0x2b0]);
impl MessageSlot {
    fn uninit() -> Self {
        Self([MaybeUninit::uninit(); 0x2b0])
    }
    fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr().cast()
    }
    fn as_mut_ptr(&mut self) -> *mut Self {
        self
    }
    /// Both independently proved native getters initialize this word in every variant.
    unsafe fn is_none(&self) -> bool {
        unsafe { self.as_ptr().cast::<u32>().read_unaligned() == 2 }
    }
}
// Only opaque pointers cross these ABIs. The scratch capacity is not a native aggregate type:
// Legacy writes/drops 0x2a0 bytes; Official writes/drops 0x2b0 bytes, including inactive storage.
type CloneMessage = unsafe extern "C" fn(*mut MessageSlot, *const u8) -> *mut MessageSlot;
type DropMessage = unsafe extern "C" fn(*mut MessageSlot);
type Fresh =
    unsafe extern "C" fn(*mut MessageSlot, *const [*mut c_void; 3], u64) -> *mut MessageSlot;
type Reply = unsafe extern "C" fn(*mut c_void, u64, bool, bool, *mut c_void, *mut c_void);
type ViewSnapshot =
    unsafe extern "C" fn(*mut MessageSlot, *mut c_void, u64, *mut c_void) -> *mut MessageSlot;
type TupleReply = unsafe extern "C" fn(*const [*mut c_void; 3], u64, bool, bool);
crate::fn_ptr_addr!(CloneMessage, clone_message_addr);
crate::fn_ptr_addr!(DropMessage, drop_message_addr);
crate::fn_ptr_addr!(Fresh, fresh_addr);
crate::fn_ptr_addr!(Reply, reply_addr);
crate::fn_ptr_addr!(ViewSnapshot, view_snapshot_addr);
crate::fn_ptr_addr!(TupleReply, tuple_reply_addr);

/// The rendered message lookup and the reply control change together. Keep the
/// two signatures paired, including when both versions use the same Message.
#[derive(Clone, Copy, Serialize, Deserialize)]
enum ReplyBindings {
    Explicit {
        #[serde(with = "fresh_addr")]
        fresh: Fresh,
        #[serde(with = "reply_addr")]
        reply: Reply,
    },
    Tuple {
        #[serde(with = "view_snapshot_addr")]
        fresh: ViewSnapshot,
        #[serde(with = "tuple_reply_addr")]
        reply: TupleReply,
    },
}
impl ReplyBindings {
    /// All addresses and tags must come from the same verified UI profile.
    unsafe fn official(metadata: &super::official_locators::Metadata) -> Result<Self, String> {
        use super::official_locators::{ReplyAbi, SnapshotAbi};
        let getter = metadata.snapshot.getter;
        let target = metadata.ordinary_reply.target;
        match (metadata.abi, metadata.snapshot.abi) {
            (ReplyAbi::Explicit, SnapshotAbi::Tuple) => Ok(Self::Explicit {
                fresh: unsafe { std::mem::transmute::<usize, Fresh>(getter) },
                reply: unsafe { std::mem::transmute::<usize, Reply>(target) },
            }),
            (ReplyAbi::Tuple, SnapshotAbi::ViewApp) => Ok(Self::Tuple {
                fresh: unsafe { std::mem::transmute::<usize, ViewSnapshot>(getter) },
                reply: unsafe { std::mem::transmute::<usize, TupleReply>(target) },
            }),
            _ => Err("incompatible native Reply and snapshot contracts".into()),
        }
    }
}
#[cfg(test)]
type Edit = unsafe extern "C" fn(*mut c_void, u64, *mut c_void, *mut c_void);
type Delete = unsafe extern "C" fn(*mut c_void, u64, u64, bool, *mut c_void);
type GetDeleteService =
    unsafe extern "C" fn(*mut DeleteServiceSlot, *mut c_void) -> *mut DeleteServiceSlot;
#[repr(C, align(16))]
struct DeleteServiceSlot([MaybeUninit<u8>; 0xf0]);
type TupleDelete = unsafe extern "C" fn(*const [*mut c_void; 3], u64, u64, bool);
#[cfg(test)]
crate::fn_ptr_opt_addr!(Edit, edit_opt_addr);
crate::fn_ptr_addr!(Delete, delete_addr);
crate::fn_ptr_opt_addr!(Delete, delete_opt_addr);
crate::fn_ptr_addr!(GetDeleteService, get_delete_service_addr);
crate::fn_ptr_addr!(TupleDelete, tuple_delete_addr);
#[derive(Serialize, Deserialize)]
enum DeleteBinding {
    #[serde(with = "delete_addr")]
    Explicit(Delete),
    #[serde(with = "tuple_delete_addr")]
    Tuple(TupleDelete),
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentDelete {
    #[serde(with = "get_delete_service_addr")]
    get: GetDeleteService,
    forward: DeleteBinding,
    entry: usize,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
enum Profile {
    Legacy,
    Official(OfficialContract),
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OfficialContract {
    pub snapshot: super::official_locators::Snapshot,
    pub facts: super::official_locators::FactsLayout,
    pub owner_type: [u64; 2],
    pub context: super::official_locators::TypedContext,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Functions {
    profile: Profile,
    #[serde(with = "clone_message_addr")]
    clone: CloneMessage,
    #[serde(with = "drop_message_addr")]
    drop: DropMessage,
    bindings: ReplyBindings,
    #[cfg(test)]
    #[serde(with = "edit_opt_addr")]
    edit: Option<Edit>,
    #[serde(with = "delete_opt_addr")]
    delete: Option<Delete>,
    delete_immediate: bool,
    current_delete: Option<CurrentDelete>,
    raw_edit: Option<raw_edit::Functions>,
}
impl Functions {
    pub(super) fn official_contract(&self) -> Option<OfficialContract> {
        match self.profile {
            Profile::Legacy => None,
            Profile::Official(contract) => Some(contract),
        }
    }

    pub(super) fn current_delete_available(&self) -> bool {
        self.official_contract().is_some() && self.current_delete.is_some()
    }

    /// # Safety
    /// The matching typed ChatPane lease is live. Both native Store and Message
    /// read guards ended, and positive policy for this exact channel and message
    /// was copied before entering this operation.
    pub(super) unsafe fn request_current_delete(
        &self,
        target: [*mut c_void; 3],
        channel: u64,
        id: u64,
    ) -> Result<OperationResult, OperationError> {
        if crate::command_runtime::no_send_guard_status().0 {
            return Ok(OperationResult::Ignored);
        }
        if !self.current_delete_available()
            || target[0].is_null()
            || target[2].is_null()
            || channel == 0
            || id == 0
        {
            return Err(OperationError::UnvalidatedDeleteSemantics);
        }
        let delete = self
            .current_delete
            .as_ref()
            .ok_or(OperationError::UnvalidatedDeleteSemantics)?;
        // SAFETY: slot 2 is the typed Context whose initialized first member is its App.
        let app = unsafe { target[2].cast::<*mut c_void>().read_unaligned() };
        if app.is_null() {
            return Err(OperationError::Unavailable);
        }
        let mut service = DeleteServiceSlot([MaybeUninit::uninit(); 0xf0]);
        let slot = &raw mut service;
        // SAFETY: the typed getter writes the present service table or only its first word.
        if unsafe { (delete.get)(slot, app) } != slot
            || unsafe { slot.cast::<usize>().read_unaligned() } == 0
        {
            return Err(OperationError::Unavailable);
        }
        if unsafe {
            service
                .0
                .as_ptr()
                .add(0x28)
                .cast::<usize>()
                .read_unaligned()
        } != delete.entry
        {
            return Err(OperationError::UnvalidatedDeleteSemantics);
        }
        // SAFETY: the matching native service remains registered for this synchronous
        // typed lease. Its stock forwarder uses only this authorized channel and message.
        match delete.forward {
            DeleteBinding::Explicit(forward) => unsafe {
                forward(target[0], channel, id, true, target[2])
            },
            DeleteBinding::Tuple(forward) if !target[1].is_null() => unsafe {
                forward(&target, channel, id, true)
            },
            DeleteBinding::Tuple(_) => return Err(OperationError::Unavailable),
        }
        Ok(OperationResult::Requested(Action::Delete))
    }
    /// Derive the complete current owner contract from the two prepared source profiles.
    /// Only the independently located Lifecycle App-map member is supplied by the aggregate.
    pub(super) fn prepare_owner(&self, entity_map_weak: usize) -> Result<OwnerContract, String> {
        let contract = self
            .official_contract()
            .ok_or("current operations profile unavailable")?;
        let editing = self
            .raw_edit
            .as_ref()
            .and_then(raw_edit::Functions::current_editing)
            .ok_or("current raw editor Editing source profile unavailable")?;
        self.validate_owner(OwnerMetadata {
            update: contract.context.update,
            weak_clone: contract.context.weak_clone,
            weak_drop: contract.context.weak_drop,
            weak_pointer: contract.context.weak_pointer,
            chat_pane_type: contract.owner_type,
            entity_map_weak,
            editing,
        })
    }
    /// # Safety
    /// The matching typed ChatPane UI lease is live and no Store/model guard is held. Only an
    /// owned message ID is copied; unavailable evidence stays distinct from a native inactive edit.
    pub(super) unsafe fn editing_message(
        &self,
        owner: &OwnerContract,
        target: [*mut c_void; 3],
    ) -> Option<Option<u64>> {
        self.official_contract()?;
        unsafe { owner.editing_message(target) }
    }

    /// # Safety
    /// The matching typed ChatPane UI lease is live and no Store/model guard is held.
    pub(super) unsafe fn editing_model(
        &self,
        owner: &OwnerContract,
        target: [*mut c_void; 3],
    ) -> Option<Option<RawEntity>> {
        let (model_type, _) = self.official_editor_focus()?;
        unsafe { owner.editing_model(target, model_type) }
    }
    /// Join the genuine current typed owner/Editing source profile; this calls no native code.
    pub(super) fn validate_owner(&self, metadata: OwnerMetadata) -> Result<OwnerContract, String> {
        let contract = self
            .official_contract()
            .ok_or("current operations profile unavailable")?;
        if metadata.chat_pane_type != contract.owner_type
            || metadata.update != contract.context.update
            || metadata.weak_clone != contract.context.weak_clone
            || metadata.weak_drop != contract.context.weak_drop
            || metadata.weak_pointer != contract.context.weak_pointer
        {
            return Err("official operation typed owner contracts disagree".into());
        }
        self.raw_edit
            .as_ref()
            .ok_or("current raw editor profile unavailable")?
            .validate_owner(metadata)
    }
    /// # Safety
    /// The matching typed current ChatPane UI lease must remain live; all Store/model guards
    /// have ended, and source own-edit/delivery policy has authorized this current message/text.
    pub(super) unsafe fn start_current(
        &self,
        owner: &OwnerContract,
        target: [*mut c_void; 3],
        id: u64,
        text: &str,
    ) -> Result<OperationResult, OperationError> {
        if self.official_contract().is_none() {
            return Err(OperationError::Unavailable);
        }
        let edit = self.raw_edit.as_ref().ok_or(OperationError::Unavailable)?;
        unsafe { raw_edit::start_current(owner, edit, target, id, text) }?;
        Ok(OperationResult::Requested(Action::Edit))
    }
    /// Clone a complete live Message while its immutable native Store lease remains held.
    /// The matching profile owns any initialized Some payload; None owns only its niche word.
    pub(super) unsafe fn clone_owned(&self, source: *const u8) -> Option<OwnedMessage> {
        if source.is_null() {
            return None;
        }
        let mut slot = MessageSlot::uninit();
        unsafe { (self.clone)(slot.as_mut_ptr(), source) };
        unsafe { self.own_some(slot) }
    }
    pub(super) unsafe fn snapshot_owned(
        &self,
        triple: &[*mut c_void; 3],
        id: u64,
    ) -> Option<OwnedMessage> {
        let mut slot = MessageSlot::uninit();
        let out = slot.as_mut_ptr();
        let returned = match self.bindings {
            ReplyBindings::Explicit { fresh, .. } => unsafe { fresh(out, triple, id) },
            ReplyBindings::Tuple { fresh, .. } => {
                if triple.iter().any(|p| p.is_null()) {
                    return None;
                }
                // The caller holds this pane's synchronous UI lease. App is the
                // first word of the matching Context, never the Context itself.
                let app = unsafe { (*triple[2].cast::<crate::native_entities::RawContext>()).app };
                if app.is_null() {
                    return None;
                }
                unsafe { fresh(out, triple[0], id, app) }
            }
        };
        if returned != out {
            return None;
        }
        unsafe { self.own_some(slot) }
    }
    unsafe fn own_some(&self, slot: MessageSlot) -> Option<OwnedMessage> {
        if unsafe { slot.is_none() } {
            return None;
        }
        Some(OwnedMessage {
            slot,
            drop: self.drop,
            _ui_thread: PhantomData,
        })
    }
    /// Explicit feature Reply uses the verified control after the feature policy checks.
    /// # Safety
    /// The caller holds the matching typed current ChatPane UI lease and has released every
    /// Store/model read. The owned fresh snapshot and source policy must already have been checked.
    pub(super) unsafe fn request_reply(
        &self,
        target: [*mut c_void; 3],
        id: u64,
        should_mention: bool,
        show_mention_toggle: bool,
    ) -> Result<OperationResult, OperationError> {
        if self.official_contract().is_none() || target.iter().any(|p| p.is_null()) || id == 0 {
            return Err(OperationError::Unavailable);
        }
        let action = Action::Reply {
            should_mention,
            show_mention_toggle,
        };
        unsafe { invoke(self, target, 0, id, action) }?;
        Ok(OperationResult::Requested(action))
    }
    /// # Safety
    /// UI thread only; the source editor remains live under its immutable native
    /// Editing guard, and owner_map comes from the typed ChatPane Context.
    pub(super) unsafe fn clone_editor(
        &self,
        editor: &RawEntity,
        owner_map: u64,
    ) -> Option<OwnedStrong> {
        unsafe { self.raw_edit.as_ref()?.clone_editor(editor, owner_map) }
    }
    pub(super) fn subscription_metadata(
        &self,
    ) -> Option<crate::composer_lifecycle_locators::EditorSubscription> {
        self.raw_edit
            .as_ref()
            .map(|edit| edit.subscription_metadata())
    }
    pub(super) fn official_editor_focus(
        &self,
    ) -> Option<([u64; 2], crate::composer_insertion_locators::NativeFocus)> {
        self.raw_edit.as_ref()?.official_focus()
    }

    #[cfg(feature = "native-development-hooks")]
    pub(super) fn official_focus_handle(&self) -> Option<([u64; 2], usize)> {
        self.raw_edit.as_ref()?.official_focus_handle()
    }
    pub(super) fn locate(
        image: &phoenix_hook::image::Image<'_>,
        a: &message_action_locators::Symbols,
    ) -> Result<Self, String> {
        Self::locate_scanned(&crate::reference_scan::ReferenceScan::legacy(image), a)
    }
    pub(super) fn locate_scanned(
        image: &crate::reference_scan::ReferenceScan<'_, '_>,
        a: &message_action_locators::Symbols,
    ) -> Result<Self, String> {
        let f = locators::locate_scanned(image, &a.actions, &a.store)?;
        if a.store.message_size != 0x2a0 {
            return Err("native operation Message size changed".into());
        }
        // SAFETY: full native callbacks, paired owned clone/drop, and all argument forwarding are
        // validated against independent native callers; no native operation is invoked here.
        Ok(unsafe {
            Self {
                profile: Profile::Legacy,
                clone: std::mem::transmute::<usize, CloneMessage>(f.message_clone),
                drop: std::mem::transmute::<usize, DropMessage>(a.store.message_drop),
                bindings: ReplyBindings::Explicit {
                    fresh: std::mem::transmute::<usize, Fresh>(a.store.fresh),
                    reply: std::mem::transmute::<usize, Reply>(f.reply),
                },
                #[cfg(test)]
                edit: Some(std::mem::transmute::<usize, Edit>(f.edit)),
                delete: Some(std::mem::transmute::<usize, Delete>(f.delete)),
                delete_immediate: f.delete_immediate,
                current_delete: None,
                raw_edit: Some(raw_edit::Functions::new(&f.raw_edit)),
            }
        })
    }
    /// Prepare a separate current Message/Reply/RawEdit profile from strict source metadata.
    /// This does not install operations or supply missing Store, Facts or typed owner services.
    pub(super) fn prepare_official(
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
        metadata: &super::official_locators::Metadata,
    ) -> Result<Self, String> {
        let snapshot = metadata.snapshot;
        if snapshot.bytes != 0x2b0
            || snapshot.align != align_of::<MessageSlot>()
            || snapshot.none_tag != 2
            || metadata.chat_pane_type == [0, 0]
            || metadata.facts.message_id != 0x1e8
            || metadata.facts.channel_id != 0x1f0
            || [
                snapshot.clone,
                snapshot.drop,
                snapshot.getter,
                metadata.ordinary_reply.target,
            ]
            .iter()
            .any(|&entry| !scan.is_code(entry))
            || metadata.context.weak_pointer != 8
        {
            return Err("official operation Message/Reply profile changed".into());
        }
        let raw_edit = raw_edit::Functions::prepare_official(scan)?;
        if !raw_edit.matches_snapshot(snapshot.getter) {
            return Err("official operation editor and rendered Message source disagree".into());
        }
        if raw_edit.subscription_metadata().editor_drop != metadata.context.strong_drop {
            return Err("official operation editor/owner Entity drop contracts disagree".into());
        }
        let current_delete = match super::official_locators::locate_delete(scan, metadata) {
            // SAFETY: the typed getter, registered slot and forwarding ABI were proved together.
            Ok(delete) => Some(unsafe {
                CurrentDelete {
                    get: std::mem::transmute::<usize, GetDeleteService>(delete.getter),
                    forward: match delete.abi {
                        super::official_locators::DeleteAbi::Explicit => DeleteBinding::Explicit(
                            std::mem::transmute::<usize, Delete>(delete.wrapper),
                        ),
                        super::official_locators::DeleteAbi::Tuple => DeleteBinding::Tuple(
                            std::mem::transmute::<usize, TupleDelete>(delete.wrapper),
                        ),
                    },
                    entry: delete.entry,
                }
            }),
            Err(error) => {
                log::warn!("MessageClickActions ordinary Delete unavailable: {error}");
                None
            }
        };
        // SAFETY: this constructor accepts the independently source-derived current snapshot
        // metadata. Each native function receives only pointers/scalars; no aggregate ABI is cast.
        Ok(unsafe {
            Self {
                profile: Profile::Official(OfficialContract {
                    snapshot,
                    facts: metadata.facts,
                    owner_type: metadata.chat_pane_type,
                    context: metadata.context,
                }),
                clone: std::mem::transmute::<usize, CloneMessage>(snapshot.clone),
                drop: std::mem::transmute::<usize, DropMessage>(snapshot.drop),
                bindings: ReplyBindings::official(metadata)?,
                #[cfg(test)]
                edit: None,
                delete: None,
                delete_immediate: false,
                current_delete,
                raw_edit: Some(raw_edit),
            }
        })
    }
}
pub(super) struct OwnedMessage {
    slot: MessageSlot,
    drop: DropMessage,
    _ui_thread: PhantomData<Rc<()>>,
}
impl OwnedMessage {
    /// Borrow only while this Some(Message)'s matching native ownership remains retained.
    pub(super) fn as_ptr(&self) -> *const u8 {
        self.slot.as_ptr()
    }
}
/// Owned fields from the same native snapshot used by ordinary reply, without MCA eligibility.
pub struct RenderedReplyFacts {
    pub author: u64,
    pub channel_id: u64,
}
impl Drop for OwnedMessage {
    fn drop(&mut self) {
        // SAFETY: initialized only from a successful native Some(Message) clone, never None tag2.
        unsafe { (self.drop)(&raw mut self.slot) };
    }
}
struct Prepared {
    id: u64,
    channel: u64,
    live: LiveMessageFacts,
    content: String,
    native: OwnedMessage,
    action: Action,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationError {
    Unavailable,
    MissingLiveMessage,
    InvalidMessage,
    NativeEditRejected,
    RenderedMessageUnavailable,
    RenderedMessageChanged,
    UnvalidatedDeleteSemantics,
    LoggedMessageUnavailable,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationResult {
    Ignored,
    Requested(Action),
}
impl OperationResult {
    /// Call the shared Window::prevent_default only after a successful synchronous dispatch.
    /// Replies preserve normal click propagation; editing/deletion use the original source order.
    pub fn prevents_default(self) -> bool {
        matches!(self,Self::Requested(action) if action.prevents_default())
    }
}
impl StoreLease<'_> {
    fn prepare_operation(
        &self,
        channel: u64,
        id: u64,
        policy: impl FnOnce(&LiveMessageFacts, &StoreLease<'_>) -> Option<Action>,
    ) -> Result<Option<Prepared>, OperationError> {
        // The current first consumer has scoped Identity/ReplyPolicy projections, not legacy
        // complete Facts. Its aggregate uses the explicit current facade below its clean Store
        // lease; it must never enter this legacy policy/serializer route.
        if self.symbols.operations.official_contract().is_some() {
            return Err(OperationError::Unavailable);
        }
        let live = self
            .message(channel, id)
            .ok_or(OperationError::MissingLiveMessage)?;
        let Some(action) = policy(&live, self) else {
            return Ok(None);
        };
        let s = self.symbols;
        // SAFETY: the same immutable native lease remains held after policy, so identity and live
        // ring membership cannot change. Clone owns all nested Message fields before lease release.
        unsafe {
            let message = (s.message_lookup)(self.as_ptr(), channel, id);
            if message.is_null() {
                return Err(OperationError::MissingLiveMessage);
            }
            let content =
                crate::message::content(message, id).ok_or(OperationError::InvalidMessage)?;
            let native = s
                .operations
                .clone_owned(message)
                .ok_or(OperationError::MissingLiveMessage)?;
            Ok(Some(Prepared {
                id,
                channel,
                live,
                content,
                native,
                action,
            }))
        }
    }
}
impl ChatPane<'_> {
    /// Copy only reply-policy inputs from the ordinary reply's own native snapshot route.
    /// The temporary Message is dropped before any Store read or original reply dispatch.
    pub fn rendered_facts(&self, message_id: u64) -> Option<RenderedReplyFacts> {
        let s = SYMBOLS.get()?;
        // SAFETY: this is the same live leased View/Window/Context tuple and native owned snapshot
        // getter used by explicit reply. None tag2 owns no Message and must not be dropped.
        let snapshot = unsafe { s.operations.snapshot_owned(&self.triple(), message_id) }?;
        let raw = snapshot.slot.as_ptr();
        if let Some(contract) = s.operations.official_contract() {
            let facts = contract.facts;
            // SAFETY: this is an owned current Some(Message), with its native author owner retained.
            let id = unsafe { raw.add(facts.message_id).cast::<u64>().read_unaligned() };
            let channel_id = unsafe { raw.add(facts.channel_id).cast::<u64>().read_unaligned() };
            if id != message_id || channel_id == 0 {
                return None;
            }
            let author_owner = unsafe {
                raw.add(facts.author_owner)
                    .cast::<*const u8>()
                    .read_unaligned()
            };
            if author_owner.is_null() {
                return None;
            }
            let author = unsafe {
                author_owner
                    .add(facts.author_id)
                    .cast::<u64>()
                    .read_unaligned()
            };
            return (author != 0).then_some(RenderedReplyFacts { author, channel_id });
        }
        // SAFETY: both identity offsets are validated against this native owned Message layout.
        let (id, channel_id) = unsafe {
            (
                raw.add(s.message_id).cast::<u64>().read_unaligned(),
                raw.add(s.message_channel).cast::<u64>().read_unaligned(),
            )
        };
        if id != message_id || channel_id == 0 {
            return None;
        }
        // SAFETY: serialization borrows the owned snapshot for this synchronous copy only.
        let facts = unsafe { crate::message::facts(raw, message_id) }?;
        Some(RenderedReplyFacts {
            author: facts.author,
            channel_id,
        })
    }
    /// Run source policy under one immutable Store lease, then release it before invoking a native
    /// operation. Native operations remain uninstalled; this API does not subscribe or synthesize
    /// events. Policy must include source permissions, editing state and enabled-plugin settings.
    pub fn perform(
        &mut self,
        message_id: u64,
        policy: impl FnOnce(&LiveMessageFacts, &StoreLease<'_>) -> Option<Action>,
    ) -> Result<OperationResult, OperationError> {
        let s = SYMBOLS.get().ok_or(OperationError::Unavailable)?;
        let channel = unsafe {
            let view = self.view.cast::<u8>();
            if view.cast::<u32>().read_unaligned() != 1 {
                return Err(OperationError::Unavailable);
            }
            view.add(8).cast::<u64>().read_unaligned()
        };
        let prepared = self
            .with_store(|store| store.prepare_operation(channel, message_id, policy))
            .ok_or(OperationError::Unavailable)??;
        let Some(prepared) = prepared else {
            return Ok(OperationResult::Ignored);
        };
        self.dispatch_prepared(s, prepared)
    }
    fn dispatch_prepared(
        &mut self,
        s: &Symbols,
        prepared: Prepared,
    ) -> Result<OperationResult, OperationError> {
        let f = &s.operations;
        match prepared.action {
            Action::DeleteLoggedMessage => return Err(OperationError::LoggedMessageUnavailable),
            Action::Delete => {
                // Source deleteMessage requests deletion immediately. The dynamic proof selects
                // the native true branch that bypasses confirmation, never its Workspace delegate.
                // It owns its asynchronous Store/task state; this immutable read has already ended.
                unsafe {
                    invoke(
                        f,
                        self.triple(),
                        prepared.channel,
                        prepared.id,
                        prepared.action,
                    )?
                };
                return Ok(OperationResult::Requested(prepared.action));
            }
            Action::Edit => {
                if prepared.live.delivery != Delivery::Sent {
                    return Err(OperationError::NativeEditRejected);
                }
                let edit = f.raw_edit.as_ref().ok_or(OperationError::Unavailable)?;
                raw_edit::start(s, edit, self.triple(), prepared.id, &prepared.content)?;
                return Ok(OperationResult::Requested(Action::Edit));
            }
            _ => {}
        }
        // Native reply/edit refetch a rendered-row snapshot. Refuse stale/unavailable text instead
        // of opening an editor with content different from the owned live Store Message.
        let snapshot = unsafe { f.snapshot_owned(&self.triple(), prepared.id) }
            .ok_or(OperationError::RenderedMessageUnavailable)?;
        let raw = snapshot.slot.as_ptr();
        let content = unsafe { crate::message::content(raw, prepared.id) }
            .ok_or(OperationError::InvalidMessage)?;
        let facts = unsafe { crate::message::facts(raw, prepared.id) }
            .ok_or(OperationError::InvalidMessage)?;
        if content != prepared.content
            || facts.author != prepared.live.facts.author
            || facts.kind != prepared.live.facts.kind
            || facts.flags != prepared.live.facts.flags
        {
            return Err(OperationError::RenderedMessageChanged);
        }
        let action = prepared.action;
        // SAFETY: same live synchronous ChatPane lease, no Store read guard remains. Owned live
        // Message and snapshot stay alive until the native callback returns, then drop exactly once.
        unsafe { invoke(f, self.triple(), prepared.channel, prepared.id, action)? };
        // Keep the complete owned native Message alive through the operation, not just its fields.
        drop(snapshot);
        drop(prepared.native);
        Ok(OperationResult::Requested(action))
    }
}

/// Actual FFI forwarding, independently exercised with local ABI-compatible argument fixtures.
unsafe fn invoke(
    f: &Functions,
    target: [*mut c_void; 3],
    channel: u64,
    id: u64,
    action: Action,
) -> Result<(), OperationError> {
    unsafe {
        match action {
            Action::Reply {
                should_mention,
                show_mention_toggle,
            } => match f.bindings {
                ReplyBindings::Explicit { reply, .. } => reply(
                    target[0],
                    id,
                    should_mention,
                    show_mention_toggle,
                    target[1],
                    target[2],
                ),
                ReplyBindings::Tuple { reply, .. } => {
                    reply(&target, id, should_mention, show_mention_toggle)
                }
            },
            Action::Edit => {
                #[cfg(test)]
                (f.edit.ok_or(OperationError::Unavailable)?)(target[0], id, target[1], target[2]);
                #[cfg(not(test))]
                return Err(OperationError::Unavailable);
            }
            Action::Delete if f.delete_immediate => {
                (f.delete.ok_or(OperationError::UnvalidatedDeleteSemantics)?)(
                    target[0], channel, id, true, target[2],
                )
            }
            Action::Delete => return Err(OperationError::UnvalidatedDeleteSemantics),
            Action::DeleteLoggedMessage => return Err(OperationError::LoggedMessageUnavailable),
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    struct MessageFixture {
        bytes: usize,
        clones: Cell<usize>,
        drops: Cell<usize>,
    }
    unsafe extern "C" fn profile_clone(
        out: *mut MessageSlot,
        source: *const u8,
    ) -> *mut MessageSlot {
        let fixture = unsafe { &*source.cast::<MessageFixture>() };
        assert_eq!(out as usize % 16, 0);
        let bytes = out.cast::<u8>();
        unsafe {
            bytes.cast::<u32>().write_unaligned(0);
            bytes
                .add(8)
                .cast::<*const MessageFixture>()
                .write_unaligned(fixture);
            bytes.add(fixture.bytes - 1).write(0xa5);
        }
        fixture.clones.set(fixture.clones.get() + 1);
        out
    }
    unsafe extern "C" fn profile_drop(slot: *mut MessageSlot) {
        let bytes = slot.cast::<u8>();
        let fixture = unsafe {
            &*bytes
                .add(8)
                .cast::<*const MessageFixture>()
                .read_unaligned()
        };
        assert_eq!(unsafe { bytes.add(fixture.bytes - 1).read() }, 0xa5);
        fixture.drops.set(fixture.drops.get() + 1);
    }
    unsafe extern "C" fn profile_fresh(
        out: *mut MessageSlot,
        triple: *const [*mut c_void; 3],
        id: u64,
    ) -> *mut MessageSlot {
        if id == 0 {
            // Deliberately initialize only the native None niche. Payload remains uninitialized.
            unsafe { out.cast::<u32>().write_unaligned(2) };
            out
        } else {
            unsafe { profile_clone(out, (*triple)[0].cast()) }
        }
    }
    fn profile_functions(bytes: usize) -> Functions {
        let mut f = functions();
        if bytes == 0x2b0 {
            // Synthetic current metadata exercises the selected storage/profile without native
            // preparation or publication. Every callback below is a local Rust fixture.
            f.profile = Profile::Official(OfficialContract {
                snapshot: super::super::official_locators::Snapshot {
                    abi: super::super::official_locators::SnapshotAbi::Tuple,
                    getter: profile_fresh as *const () as usize,
                    entry: 0,
                    clone: profile_clone as *const () as usize,
                    drop: profile_drop as *const () as usize,
                    bytes,
                    align: 16,
                    none_tag: 2,
                    id_match_witness: 0,
                },
                facts: super::super::official_locators::FactsLayout {
                    message_id: 0x1e8,
                    channel_id: 0x1f0,
                    author_owner: 0x1d0,
                    author_id: 0,
                    debug_user: 0,
                    serialized_user: 0,
                    author_field_witness: 0,
                    author_id_witness: 0,
                },
                owner_type: [1, 2],
                context: super::super::official_locators::TypedContext {
                    upgrade: 0,
                    strong_drop: 0,
                    weak_clone: 0,
                    weak_drop: 0,
                    update: 0,
                    weak_pointer: 8,
                },
            });
            f.delete = None;
        }
        f.clone = profile_clone;
        f.drop = profile_drop;
        f.bindings = ReplyBindings::Explicit {
            fresh: profile_fresh,
            reply,
        };
        f
    }
    #[test]
    fn separate_message_profiles_keep_owned_prefix_and_drop_once_after_unwind() {
        assert_eq!(size_of::<MessageSlot>(), 0x2b0);
        assert_eq!(align_of::<MessageSlot>(), 16);
        for bytes in [0x2a0, 0x2b0] {
            let fixture = MessageFixture {
                bytes,
                clones: Cell::new(0),
                drops: Cell::new(0),
            };
            let f = profile_functions(bytes);
            assert_eq!(f.official_contract().is_some(), bytes == 0x2b0);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let owned = unsafe { f.clone_owned(std::ptr::from_ref(&fixture).cast()) }.unwrap();
                assert_eq!(unsafe { owned.as_ptr().add(bytes - 1).read() }, 0xa5);
                assert_eq!(fixture.drops.get(), 0);
                panic!("synthetic failure after cloning a complete native owner");
            }));
            assert!(result.is_err());
            assert_eq!((fixture.clones.get(), fixture.drops.get()), (1, 1));
        }
    }
    #[test]
    fn snapshot_none_reads_only_active_niche_and_never_drops_unowned_payload() {
        for bytes in [0x2a0, 0x2b0] {
            let fixture = MessageFixture {
                bytes,
                clones: Cell::new(0),
                drops: Cell::new(0),
            };
            let f = profile_functions(bytes);
            let triple = [
                std::ptr::from_ref(&fixture).cast_mut().cast(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ];
            assert!(unsafe { f.snapshot_owned(&triple, 0) }.is_none());
            assert_eq!((fixture.clones.get(), fixture.drops.get()), (0, 0));
            let owned = unsafe { f.snapshot_owned(&triple, 1) }.unwrap();
            assert_eq!(fixture.drops.get(), 0);
            drop(owned);
            assert_eq!((fixture.clones.get(), fixture.drops.get()), (1, 1));
        }
    }
    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Reply(u64, bool, bool),
        Edit(u64),
        Delete(u64, u64, bool),
        Drop,
    }
    struct Fixture {
        events: RefCell<Vec<Event>>,
        window: usize,
        context: usize,
    }
    unsafe extern "C" fn reply(
        view: *mut c_void,
        id: u64,
        mention: bool,
        toggle: bool,
        window: *mut c_void,
        context: *mut c_void,
    ) {
        let f = unsafe { &*view.cast::<Fixture>() };
        assert_eq!((window as usize, context as usize), (f.window, f.context));
        f.events
            .borrow_mut()
            .push(Event::Reply(id, mention, toggle));
    }
    unsafe extern "C" fn edit(
        view: *mut c_void,
        id: u64,
        window: *mut c_void,
        context: *mut c_void,
    ) {
        let f = unsafe { &*view.cast::<Fixture>() };
        assert_eq!((window as usize, context as usize), (f.window, f.context));
        f.events.borrow_mut().push(Event::Edit(id));
    }
    unsafe extern "C" fn drop_message(slot: *mut MessageSlot) {
        let pointer = unsafe {
            (*slot)
                .as_ptr()
                .add(8)
                .cast::<*const Fixture>()
                .read_unaligned()
        };
        let f = unsafe { &*pointer };
        f.events.borrow_mut().push(Event::Drop);
    }
    unsafe extern "C" fn clone_message(out: *mut MessageSlot, _: *const u8) -> *mut MessageSlot {
        out
    }
    unsafe extern "C" fn fresh(
        out: *mut MessageSlot,
        _: *const [*mut c_void; 3],
        _: u64,
    ) -> *mut MessageSlot {
        out
    }
    unsafe extern "C" fn delete(
        view: *mut c_void,
        channel: u64,
        id: u64,
        immediate: bool,
        context: *mut c_void,
    ) {
        let f = unsafe { &*view.cast::<Fixture>() };
        assert_eq!(context as usize, f.context);
        f.events
            .borrow_mut()
            .push(Event::Delete(channel, id, immediate));
    }
    fn functions() -> Functions {
        Functions {
            profile: Profile::Legacy,
            clone: clone_message,
            drop: drop_message,
            bindings: ReplyBindings::Explicit { fresh, reply },
            edit: Some(edit),
            delete: Some(delete),
            delete_immediate: false,
            current_delete: None,
            raw_edit: None,
        }
    }
    fn target(f: &Fixture) -> [*mut c_void; 3] {
        [
            std::ptr::from_ref(f).cast_mut().cast(),
            f.window as *mut c_void,
            f.context as *mut c_void,
        ]
    }
    unsafe extern "C" fn fresh_view(
        out: *mut MessageSlot,
        view: *mut c_void,
        id: u64,
        app: *mut c_void,
    ) -> *mut MessageSlot {
        if app != view || id != 41 {
            unsafe { out.cast::<u32>().write_unaligned(2) };
            return out;
        }
        unsafe { profile_clone(out, view.cast()) }
    }
    unsafe extern "C" fn reply_tuple(
        triple: *const [*mut c_void; 3],
        id: u64,
        mention: bool,
        toggle: bool,
    ) {
        let [view, window, context] = unsafe { *triple };
        unsafe { reply(view, id, mention, toggle, window, context) }
    }
    #[test]
    fn tuple_snapshot_borrows_view_and_app_and_drops_only_some() {
        let fixture = MessageFixture {
            bytes: 0x2b0,
            clones: Cell::new(0),
            drops: Cell::new(0),
        };
        let view = std::ptr::from_ref(&fixture).cast_mut().cast::<c_void>();
        let mut context = crate::native_entities::RawContext {
            app: view,
            weak: Default::default(),
        };
        let triple = [view, view, std::ptr::from_mut(&mut context).cast()];
        let mut f = profile_functions(0x2b0);
        f.bindings = ReplyBindings::Tuple {
            fresh: fresh_view,
            reply: reply_tuple,
        };
        assert!(unsafe { f.snapshot_owned(&triple, 42) }.is_none());
        let Some(snapshot) = (unsafe { f.snapshot_owned(&triple, 41) }) else {
            panic!("missing selected snapshot")
        };
        assert_eq!((fixture.clones.get(), fixture.drops.get()), (1, 0));
        drop(snapshot);
        context.app = std::ptr::null_mut();
        assert!(context.app.is_null());
        assert!(unsafe { f.snapshot_owned(&triple, 41) }.is_none());
        assert_eq!((fixture.clones.get(), fixture.drops.get()), (1, 1));
    }
    #[test]
    fn tuple_reply_preserves_context_and_mention_combinations() {
        let fixture = Fixture {
            events: RefCell::new(Vec::new()),
            window: 17,
            context: 23,
        };
        let mut f = profile_functions(0x2b0);
        f.bindings = ReplyBindings::Tuple {
            fresh: fresh_view,
            reply: reply_tuple,
        };
        for mention in [false, true] {
            for toggle in [false, true] {
                unsafe { f.request_reply(target(&fixture), 41, mention, toggle) }.unwrap();
                assert_eq!(
                    fixture.events.borrow_mut().pop(),
                    Some(Event::Reply(41, mention, toggle))
                );
            }
        }
        assert!(unsafe { f.request_reply(target(&fixture), 0, false, true) }.is_err());
        assert!(fixture.events.borrow().is_empty());
    }
    #[test]
    fn native_reply_forwards_every_mention_and_toggle_combination_without_prevention() {
        let fixture = Fixture {
            events: RefCell::new(Vec::new()),
            window: 17,
            context: 23,
        };
        for mention in [false, true] {
            for toggle in [false, true] {
                let action = Action::Reply {
                    should_mention: mention,
                    show_mention_toggle: toggle,
                };
                unsafe { invoke(&functions(), target(&fixture), 37, 41, action) }.unwrap();
                assert!(!OperationResult::Requested(action).prevents_default());
            }
        }
        assert_eq!(
            *fixture.events.borrow(),
            vec![
                Event::Reply(41, false, false),
                Event::Reply(41, false, true),
                Event::Reply(41, true, false),
                Event::Reply(41, true, true)
            ]
        );
    }
    #[test]
    fn owned_native_message_outlives_dispatch_and_drops_once_on_unwind() {
        let fixture = Fixture {
            events: RefCell::new(Vec::new()),
            window: 17,
            context: 23,
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut native = OwnedMessage {
                slot: MessageSlot::uninit(),
                drop: drop_message,
                _ui_thread: PhantomData,
            };
            unsafe {
                native.slot.as_mut_ptr().cast::<u32>().write_unaligned(0);
                native
                    .slot
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(8)
                    .cast::<*const Fixture>()
                    .write_unaligned(std::ptr::from_ref(&fixture));
            }
            unsafe { invoke(&functions(), target(&fixture), 37, 41, Action::Edit) }.unwrap();
            assert!(OperationResult::Requested(Action::Edit).prevents_default());
            assert_eq!(*fixture.events.borrow(), vec![Event::Edit(41)]);
            panic!("synthetic Rust unwind after dispatch");
        }));
        assert_eq!(*fixture.events.borrow(), vec![Event::Edit(41), Event::Drop]);
    }
    #[test]
    fn delete_requires_proven_immediate_mode_and_logged_delete_remains_unavailable() {
        let fixture = Fixture {
            events: RefCell::new(Vec::new()),
            window: 17,
            context: 23,
        };
        assert_eq!(
            unsafe { invoke(&functions(), target(&fixture), 37, 41, Action::Delete) },
            Err(OperationError::UnvalidatedDeleteSemantics)
        );
        assert_eq!(
            unsafe {
                invoke(
                    &functions(),
                    target(&fixture),
                    37,
                    41,
                    Action::DeleteLoggedMessage,
                )
            },
            Err(OperationError::LoggedMessageUnavailable)
        );
        assert!(fixture.events.borrow().is_empty());
        let mut direct = functions();
        direct.delete_immediate = true;
        unsafe { invoke(&direct, target(&fixture), 37, 41, Action::Delete) }.unwrap();
        assert_eq!(*fixture.events.borrow(), [Event::Delete(37, 41, true)]);
        assert!(OperationResult::Requested(Action::Delete).prevents_default());
        assert!(!OperationResult::Ignored.prevents_default());
    }

    unsafe extern "C" fn recorded_service(
        out: *mut DeleteServiceSlot,
        app: *mut c_void,
    ) -> *mut DeleteServiceSlot {
        let entry = unsafe { &*app.cast::<Cell<usize>>() }.get();
        unsafe { out.cast::<usize>().write_unaligned(usize::from(entry != 0)) };
        if entry != 0 {
            unsafe {
                out.cast::<u8>()
                    .add(0x28)
                    .cast::<usize>()
                    .write_unaligned(entry)
            };
        }
        out
    }

    pub(in crate::message_actions) fn with_delete_recorder(
        check: impl FnOnce(&mut dyn FnMut(u64, u64) -> Result<OperationResult, OperationError>),
    ) -> Vec<(u64, u64, bool)> {
        let entry = Cell::new(1usize);
        let context = [std::ptr::from_ref(&entry).cast_mut().cast::<c_void>()];
        let fixture = Fixture {
            events: RefCell::new(Vec::new()),
            window: 17,
            context: std::ptr::from_ref(&context) as usize,
        };
        let mut official = profile_functions(0x2b0);
        official.current_delete = Some(CurrentDelete {
            get: recorded_service,
            forward: DeleteBinding::Explicit(delete),
            entry: 1,
        });
        // All pointers, including the service and its forwarder, are fixture-owned.
        check(&mut |channel, id| unsafe {
            official.request_current_delete(target(&fixture), channel, id)
        });
        fixture
            .events
            .into_inner()
            .into_iter()
            .map(|event| match event {
                Event::Delete(channel, id, immediate) => (channel, id, immediate),
                other => panic!("unexpected local action {other:?}"),
            })
            .collect()
    }

    #[test]
    fn official_delete_requires_the_current_typed_service() {
        let entry = Cell::new(0usize);
        let context = [std::ptr::from_ref(&entry).cast_mut().cast::<c_void>()];
        let fixture = Fixture {
            events: RefCell::new(Vec::new()),
            window: 17,
            context: std::ptr::from_ref(&context) as usize,
        };
        let mut official = profile_functions(0x2b0);
        assert_eq!(
            unsafe { official.request_current_delete(target(&fixture), 37, 41) },
            Err(OperationError::UnvalidatedDeleteSemantics),
        );
        official.current_delete = Some(CurrentDelete {
            get: recorded_service,
            forward: DeleteBinding::Explicit(delete),
            entry: 1,
        });
        assert_eq!(
            unsafe { official.request_current_delete(target(&fixture), 37, 41) },
            Err(OperationError::Unavailable),
        );
        entry.set(2);
        assert_eq!(
            unsafe { official.request_current_delete(target(&fixture), 37, 41) },
            Err(OperationError::UnvalidatedDeleteSemantics),
        );
        assert!(fixture.events.borrow().is_empty());
        entry.set(1);
        let result = unsafe { official.request_current_delete(target(&fixture), 37, 41) };
        assert_eq!(result, Ok(OperationResult::Requested(Action::Delete)));
        assert_eq!(*fixture.events.borrow(), [Event::Delete(37, 41, true)]);
        unsafe extern "C" fn record_tuple(
            triple: *const [*mut c_void; 3],
            channel: u64,
            id: u64,
            immediate: bool,
        ) {
            let [view, _, cx] = unsafe { *triple };
            unsafe { delete(view, channel, id, immediate, cx) };
        }
        let source = official.current_delete.as_mut().unwrap();
        source.forward = DeleteBinding::Tuple(record_tuple);
        fixture.events.borrow_mut().clear();
        entry.set(2);
        assert!(unsafe { official.request_current_delete(target(&fixture), 37, 41) }.is_err());
        assert!(fixture.events.borrow().is_empty());
        entry.set(1);
        assert!(unsafe { official.request_current_delete(target(&fixture), 37, 41) }.is_ok());
        assert_eq!(*fixture.events.borrow(), [Event::Delete(37, 41, true)]);
    }
}
