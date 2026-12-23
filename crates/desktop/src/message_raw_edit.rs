//! Source-content inline editor initialization using the host's existing Entity and event owner.
//! No eligibility override or temporary hook; every borrowed pointer stays inside one UI callback.
use serde::{Deserialize, Serialize};
use super::{
    OperationError, Symbols,
    locators::{EditorSubscriptionFacts, RawEdit, compact_editor},
};
#[path = "composer_raw_official_locators.rs"]
mod official_initialization;
#[path = "composer_write_official_locators.rs"]
mod official_write;
use crate::{
    gpui::{self, RcFnVtbl},
    native_entities::{Downgrade, OwnedStrong, RawEntity, StrongDrop, WeakContext, WeakDrop},
};
use std::{
    ffi::c_void,
    mem::{ManuallyDrop, MaybeUninit},
    ptr,
};
const TYPE: &[u8] = b"mana_gpui::components::rich_text::state::RichTextState";
// Shared scratch capacity only. Legacy48 and current56 retain separate native clone/drop
// contracts; Rust never interprets either record or initializes/reads inactive native bytes.
#[repr(C, align(8))]
struct ConfigurationStorage([MaybeUninit<u8>; 56]);
#[repr(C)]
#[derive(Clone, Copy)]
struct Text {
    cap: usize,
    pointer: *mut u8,
    len: usize,
}
type Factory = unsafe extern "C" fn(*mut RawEntity, *mut c_void, *mut c_void) -> *mut RawEntity;
type SettingsGet = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const c_void;
type SettingsClone = unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void;
type SettingsDrop = unsafe extern "C" fn(*mut c_void);
type Configure = unsafe extern "C" fn(*mut RawEntity, u64, u64, *const c_void, *mut c_void);
type Initialize = unsafe extern "C" fn(*mut c_void, *mut Text, *mut c_void);
type Focus = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
type TextDrop = unsafe extern "C" fn(*mut Text);
type Write = unsafe extern "C" fn(*mut isize, *const c_void) -> *mut u8;
type DropValue = unsafe extern "C" fn(*mut c_void);
type Notify = unsafe extern "C" fn(*mut c_void, *mut c_void);
type NeedsNotify = unsafe extern "C" fn(*mut c_void, *mut c_void) -> bool;
type ContextNotify = unsafe extern "C" fn(*mut c_void);
type Followup = unsafe extern "C" fn(*mut c_void, *const RawEntity, *mut c_void, *mut c_void);
type EntityClone = unsafe extern "C" fn(*mut RawEntity, *const RawEntity) -> *mut RawEntity;
type NativeType = unsafe extern "C" fn(*mut [u64; 2], *mut c_void) -> *mut [u64; 2];
type Update = unsafe extern "C" fn(
    *mut c_void,
    *const RawEntity,
    *const u8,
    usize,
    *mut c_void,
    *const RcFnVtbl,
);
crate::fn_ptr_addr!(Factory, factory_addr);
crate::fn_ptr_addr!(SettingsGet, settings_get_addr);
crate::fn_ptr_addr!(SettingsClone, settings_clone_addr);
crate::fn_ptr_addr!(SettingsDrop, settings_drop_addr);
crate::fn_ptr_addr!(Configure, configure_addr);
crate::fn_ptr_addr!(Initialize, initialize_addr);
crate::fn_ptr_addr!(Focus, focus_addr);
crate::fn_ptr_addr!(TextDrop, text_drop_addr);
crate::fn_ptr_addr!(Write, write_addr);
crate::fn_ptr_addr!(DropValue, drop_value_addr);
crate::fn_ptr_addr!(Notify, notify_addr);
crate::fn_ptr_addr!(NeedsNotify, needs_notify_addr);
crate::fn_ptr_addr!(ContextNotify, context_notify_addr);
crate::fn_ptr_addr!(Followup, followup_addr);
crate::fn_ptr_addr!(EntityClone, entity_clone_addr);
crate::fn_ptr_addr!(Update, update_addr);
crate::fn_ptr_addr!(Downgrade, downgrade_addr);
crate::fn_ptr_addr!(WeakDrop, weak_drop_addr);
crate::fn_ptr_addr!(StrongDrop, strong_drop_addr);

/// Only the actual Editing reader identity needed by raw edit, independent of message/search
/// discovery. The current aggregate supplies these fields from its validated source profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EditingOwner {
    pub shared: usize,
    pub counter_offset: usize,
    pub tuple: usize,
    pub present: usize,
    pub read: usize,
    pub read_location: usize,
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct OwnerMetadata {
    pub update: usize,
    pub weak_clone: usize,
    pub weak_drop: usize,
    pub weak_pointer: usize,
    pub chat_pane_type: [u64; 2],
    /// Validated Lifecycle App field containing the same shared-map Weak pointer as Entity+8.
    pub entity_map_weak: usize,
    pub editing: EditingOwner,
}
/// Immutable function/layout contract only. This retains no native owner, Context, App or Window.
/// Actual leased callback lifetime remains a requirement of start_current's unsafe entry.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerContract {
    #[serde(with = "update_addr")]
    update: Update,
    #[serde(with = "downgrade_addr")]
    weak_clone: Downgrade,
    #[serde(with = "weak_drop_addr")]
    weak_drop: WeakDrop,
    weak_pointer: usize,
    chat_pane_type: [u64; 2],
    entity_map_weak: Option<usize>,
    editing: EditingOwner,
    inline_editing: bool,
}
impl OwnerContract {
    fn legacy(s: &Symbols) -> Self {
        Self {
            update: s.update,
            weak_clone: s.downgrade,
            weak_drop: s.weak_drop,
            weak_pointer: 8,
            chat_pane_type: s.expected_type,
            entity_map_weak: None,
            editing: EditingOwner {
                shared: s.editing.shared,
                counter_offset: s.editing.header,
                tuple: s.editing.message,
                present: s.editing.present,
                read: s.editing_read as usize,
                read_location: s.editing.location,
            },
            inline_editing: false,
        }
    }

    /// Validate only owned scalar identity from the genuine current leased callback tuple.
    /// Check the WeakEntity niche before touching its inactive key/map/type payload.
    unsafe fn current_context(&self, target: [*mut c_void; 3]) -> Option<(RawEntity, *mut c_void)> {
        if target.iter().any(|pointer| pointer.is_null())
            || self.weak_pointer != 8
            || self.chat_pane_type == [0, 0]
        {
            return None;
        }
        let context = target[2].cast::<crate::native_entities::RawContext>();
        let weak = unsafe { ptr::addr_of!((*context).weak) };
        if unsafe { weak.cast::<u32>().read_unaligned() } == 0 {
            return None;
        }
        let weak = unsafe { weak.read_unaligned() };
        if weak.rest[0] == 0 || weak.rest[0] == u64::MAX || weak.rest[1..] != self.chat_pane_type {
            return None;
        }
        let app = unsafe { ptr::addr_of!((*context).app).read_unaligned() };
        if app.is_null() {
            return None;
        }
        let map_offset = self.entity_map_weak?;
        if unsafe {
            app.cast::<u8>()
                .add(map_offset)
                .cast::<u64>()
                .read_unaligned()
        } != weak.rest[0]
        {
            return None;
        }
        Some((weak, app))
    }

    unsafe fn editing_cell(&self, pane: *mut c_void) -> Option<(*mut u8, *mut isize)> {
        let shared = unsafe {
            pane.cast::<u8>()
                .add(self.editing.shared)
                .cast::<*mut u8>()
                .read_unaligned()
        };
        if shared.is_null() || (!self.inline_editing && self.editing.read == 0) {
            return None;
        }
        let counter = unsafe { shared.add(self.editing.counter_offset).cast::<isize>() };
        Some((shared, counter))
    }

    /// Copy the current Editing message ID, ending its native immutable borrow before return.
    /// Outer None is unavailable/refused; Some(None) means only the proved zero Entity.lo niche.
    /// # Safety
    /// target is the actual current leased ChatPane/Window/typed Context on its UI thread. The
    /// contract belongs to the same validated profile; no Store or other entity update is held.
    pub(super) unsafe fn editing_message(&self, target: [*mut c_void; 3]) -> Option<Option<u64>> {
        unsafe {
            self.with_active_edit(target, |editing, _| {
                let Some(editing) = editing else {
                    return Some(None);
                };
                let id = ptr::addr_of!((*editing).message).read_unaligned();
                (id != 0).then_some(Some(id))
            })
        }
    }

    /// Copy the inline model identity from the same proved Editing lease as the message ID.
    /// The copy is only for comparison with a retained model in this UI callback.
    pub(super) unsafe fn editing_model(
        &self,
        target: [*mut c_void; 3],
        model_type: [u64; 2],
    ) -> Option<Option<RawEntity>> {
        unsafe {
            self.with_active_edit(target, |editing, owner_map| {
                let Some(editing) = editing else {
                    return Some(None);
                };
                if ptr::addr_of!((*editing).message).read_unaligned() == 0 {
                    return None;
                }
                let model = ptr::addr_of!((*editing).entity).read_unaligned();
                (model.rest[0] == owner_map && model.rest[1..] == model_type).then_some(Some(model))
            })
        }
    }

    /// Call the scalar projection while native Editing is borrowed. The projection must not
    /// carry its address out of this callback, and gets None on the inactive variant.
    unsafe fn with_active_edit<R>(
        &self,
        target: [*mut c_void; 3],
        project: impl FnOnce(Option<*const Editor>, u64) -> Option<R>,
    ) -> Option<R> {
        let (weak, _) = unsafe { self.current_context(target) }?;
        let (shared, counter) = unsafe { self.editing_cell(target[0]) }?;
        let count = unsafe { counter.read() };
        // Native RefCell::borrow accepts other immutable readers but cannot increment a writer
        // or the maximum positive reader count. Refuse before invoking its panic-only path.
        if !(0..isize::MAX).contains(&count) {
            return None;
        }
        let (data, _lease) = if self.inline_editing {
            // This projection reads only under the current UI lease. Its two private
            // callers copy scalar identity and call no native code while reading it.
            (shared.cast_const(), None)
        } else {
            let mut pair = [0usize; 2];
            unsafe {
                embercord_editor_borrow_pair(
                    &raw mut pair,
                    self.editing.read,
                    counter,
                    self.editing.read_location as *const c_void,
                )
            };
            let lease = ReadBorrow(counter);
            if pair[0] == 0 || pair[1] != counter as usize {
                return None;
            }
            (pair[0] as *const u8, Some(lease))
        };
        // None initializes this key niche only. The message and entity remain unread.
        let active = unsafe {
            data.add(self.editing.present)
                .cast::<u32>()
                .read_unaligned()
        } != 0;
        let editing = active.then(|| unsafe { data.add(self.editing.tuple).cast::<Editor>() });
        project(editing, weak.rest[0])
    }
}
#[derive(Serialize, Deserialize)]
enum Profile {
    Legacy,
    Official(Box<OfficialProfile>),
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OfficialProfile {
    initialization: official_initialization::Initialization,
    write: official_write::Metadata,
}
type OpenEditor = unsafe extern "C" fn(*mut c_void, u64, *mut c_void, *mut c_void);

#[derive(Serialize, Deserialize)]
enum Adapter {
    Expanded(Box<ExpandedFunctions>),
    Compact(compact_editor::CompactEditor),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Functions(Adapter);

impl Functions {
    pub(super) fn new(metadata: &RawEdit) -> Self {
        Self(Adapter::Expanded(Box::new(ExpandedFunctions::new(
            metadata,
        ))))
    }

    pub(super) fn prepare_official(
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    ) -> Result<Self, String> {
        if let Some(compact) = compact_editor::locate(scan) {
            return Ok(Self(Adapter::Compact(compact)));
        }
        let expanded = ExpandedFunctions::prepare_official(scan)?;
        Ok(Self(Adapter::Expanded(Box::new(expanded))))
    }

    pub(super) fn matches_snapshot(&self, native: usize) -> bool {
        match &self.0 {
            Adapter::Expanded(_) => true,
            Adapter::Compact(compact) => compact.snapshot == native,
        }
    }

    pub(super) fn current_editing(&self) -> Option<EditingOwner> {
        match &self.0 {
            Adapter::Expanded(expanded) => expanded.current_editing(),
            Adapter::Compact(compact) => Some(EditingOwner {
                shared: compact.shared,
                counter_offset: compact.counter,
                tuple: compact.message,
                present: compact.message.checked_add(8)?,
                read: 0,
                read_location: 0,
            }),
        }
    }

    pub(super) fn subscription_metadata(
        &self,
    ) -> crate::composer_lifecycle_locators::EditorSubscription {
        match &self.0 {
            Adapter::Expanded(expanded) => expanded.subscription_metadata(),
            Adapter::Compact(compact) => {
                let source = compact.subscription;
                crate::composer_lifecycle_locators::EditorSubscription {
                    factory: source.factory,
                    subscribe: source.subscribe,
                    editor_type: source.editor_type,
                    editor_drop: source.editor_drop,
                }
            }
        }
    }

    pub(super) fn official_focus(
        &self,
    ) -> Option<([u64; 2], crate::composer_insertion_locators::NativeFocus)> {
        match &self.0 {
            Adapter::Expanded(expanded) => expanded.official_focus(),
            Adapter::Compact(compact) => {
                // The native initializer calls this typed RichTextState focus entry.
                let focus = unsafe { std::mem::transmute::<usize, Focus>(compact.focus) };
                Some((compact.subscription.editor_type, focus))
            }
        }
    }

    #[cfg(feature = "native-development-hooks")]
    pub(super) fn official_focus_handle(&self) -> Option<([u64; 2], usize)> {
        match &self.0 {
            Adapter::Expanded(expanded) => expanded.official_focus_handle(),
            Adapter::Compact(compact) => {
                Some((compact.subscription.editor_type, compact.focus_handle))
            }
        }
    }

    pub(super) unsafe fn clone_editor(&self, editor: &RawEntity, map: u64) -> Option<OwnedStrong> {
        match &self.0 {
            Adapter::Expanded(expanded) => unsafe { expanded.clone_editor(editor, map) },
            Adapter::Compact(compact) => unsafe {
                retain_editor(
                    std::mem::transmute::<usize, EntityClone>(compact.clone_editor),
                    std::mem::transmute::<usize, StrongDrop>(compact.subscription.editor_drop),
                    compact.subscription.editor_type,
                    editor,
                    map,
                )
            },
        }
    }

    pub(super) fn validate_owner(&self, metadata: OwnerMetadata) -> Result<OwnerContract, String> {
        let compact = match &self.0 {
            Adapter::Expanded(expanded) => return expanded.validate_owner(metadata),
            Adapter::Compact(compact) => compact,
        };
        if metadata.update != compact.update
            || metadata.weak_clone != compact.weak_clone
            || metadata.weak_drop != compact.weak_drop
            || metadata.weak_pointer != 8
            || metadata.chat_pane_type == [0, 0]
            || metadata.entity_map_weak != 0x68
            || self.current_editing() != Some(metadata.editing)
        {
            return Err("compact raw edit typed owner source profile disagrees".into());
        }
        Ok(unsafe {
            OwnerContract {
                update: std::mem::transmute::<usize, Update>(metadata.update),
                weak_clone: std::mem::transmute::<usize, Downgrade>(metadata.weak_clone),
                weak_drop: std::mem::transmute::<usize, WeakDrop>(metadata.weak_drop),
                weak_pointer: metadata.weak_pointer,
                chat_pane_type: metadata.chat_pane_type,
                entity_map_weak: Some(metadata.entity_map_weak),
                editing: metadata.editing,
                inline_editing: true,
            }
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpandedFunctions {
    profile: Profile,
    #[serde(with = "factory_addr")]
    factory: Factory,
    #[serde(with = "settings_get_addr")]
    settings: SettingsGet,
    #[serde(with = "settings_clone_addr")]
    settings_clone: SettingsClone,
    #[serde(with = "settings_drop_addr")]
    settings_drop: SettingsDrop,
    #[serde(with = "configure_addr")]
    configure: Configure,
    #[serde(with = "initialize_addr")]
    initialize: Initialize,
    #[serde(with = "focus_addr")]
    focus: Focus,
    #[serde(with = "text_drop_addr")]
    text_drop: TextDrop,
    editor_type: [u64; 2],
    subscribe: usize,
    subscription: usize,
    #[serde(with = "drop_value_addr")]
    subscription_drop: DropValue,
    #[serde(with = "write_addr")]
    write: Write,
    location: usize,
    #[serde(with = "drop_value_addr")]
    tuple_drop: DropValue,
    focused: usize,
    #[serde(with = "notify_addr")]
    notify: Notify,
    #[serde(with = "notify_addr")]
    refresh: Notify,
    #[serde(with = "strong_drop_addr")]
    editor_drop: StrongDrop,
    #[serde(with = "entity_clone_addr")]
    editor_clone: EntityClone,
    #[serde(with = "drop_value_addr")]
    begin_clear: DropValue,
    #[serde(with = "needs_notify_addr")]
    needs_notify: NeedsNotify,
    #[serde(with = "context_notify_addr")]
    context_notify: ContextNotify,
    #[serde(with = "followup_addr")]
    followup: Followup,
}
impl ExpandedFunctions {
    pub(super) fn official_focus(
        &self,
    ) -> Option<([u64; 2], crate::composer_insertion_locators::NativeFocus)> {
        matches!(&self.profile, Profile::Official(_)).then_some((self.editor_type, self.focus))
    }

    #[cfg(feature = "native-development-hooks")]
    pub(super) fn official_focus_handle(&self) -> Option<([u64; 2], usize)> {
        let Profile::Official(profile) = &self.profile else {
            return None;
        };
        Some((self.editor_type, profile.initialization.focus_handle))
    }

    /// Export only the Editing reader already proved by this complete current write profile.
    pub(super) fn current_editing(&self) -> Option<EditingOwner> {
        let Profile::Official(profile) = &self.profile else {
            return None;
        };
        Some(EditingOwner {
            shared: profile.write.shared,
            counter_offset: profile.write.counter_offset,
            tuple: profile.write.tuple,
            present: profile.write.tuple.checked_add(8)?,
            read: profile.write.read,
            read_location: profile.write.read_location,
        })
    }
    /// Retain the same RTE Entity as native edit finalization, before the caller
    /// releases its immutable Editing guard. No model update or focus is invoked.
    /// # Safety
    /// Editor is a complete initialized native Some(Entity32) borrowed on the UI
    /// thread. owner_map is the current typed ChatPane Context's shared owner map.
    pub(super) unsafe fn clone_editor(
        &self,
        editor: &RawEntity,
        owner_map: u64,
    ) -> Option<OwnedStrong> {
        unsafe {
            retain_editor(
                self.editor_clone,
                self.editor_drop,
                self.editor_type,
                editor,
                owner_map,
            )
        }
    }
    pub(super) fn subscription_metadata(
        &self,
    ) -> crate::composer_lifecycle_locators::EditorSubscription {
        crate::composer_lifecycle_locators::EditorSubscription {
            factory: self.factory as usize,
            subscribe: self.subscribe,
            editor_type: self.editor_type,
            editor_drop: self.editor_drop as usize,
        }
    }
    /// Legacy-only constructor. Current metadata must use prepare_official's joined profiles.
    pub(super) fn new(s: &RawEdit) -> Self {
        // SAFETY: all signatures, layouts and matching ownership paths are validated together.
        unsafe {
            Self {
                profile: Profile::Legacy,
                factory: std::mem::transmute::<usize, Factory>(s.factory),
                settings: std::mem::transmute::<usize, SettingsGet>(s.settings),
                settings_clone: std::mem::transmute::<usize, SettingsClone>(s.settings_clone),
                settings_drop: std::mem::transmute::<usize, SettingsDrop>(s.settings_drop),
                configure: std::mem::transmute::<usize, Configure>(s.configure),
                initialize: std::mem::transmute::<usize, Initialize>(s.initialize),
                focus: std::mem::transmute::<usize, Focus>(s.focus),
                text_drop: std::mem::transmute::<usize, TextDrop>(s.string_drop),
                editor_type: s.editor_type,
                subscribe: s.subscribe,
                subscription: s.subscription,
                subscription_drop: std::mem::transmute::<usize, DropValue>(s.subscription_drop),
                write: std::mem::transmute::<usize, Write>(s.write),
                location: s.write_location,
                tuple_drop: std::mem::transmute::<usize, DropValue>(s.tuple_drop),
                focused: s.focused,
                notify: std::mem::transmute::<usize, Notify>(s.notify),
                refresh: std::mem::transmute::<usize, Notify>(s.refresh),
                editor_drop: std::mem::transmute::<usize, StrongDrop>(s.editor_drop),
                editor_clone: std::mem::transmute::<usize, EntityClone>(s.editor_clone),
                begin_clear: std::mem::transmute::<usize, DropValue>(s.begin_clear),
                needs_notify: std::mem::transmute::<usize, NeedsNotify>(s.needs_notify),
                context_notify: std::mem::transmute::<usize, ContextNotify>(s.context_notify),
                followup: std::mem::transmute::<usize, Followup>(s.followup),
            }
        }
    }
}
unsafe fn retain_editor(
    clone: EntityClone,
    drop: StrongDrop,
    editor_type: [u64; 2],
    editor: &RawEntity,
    owner_map: u64,
) -> Option<OwnedStrong> {
    if editor.lo == 0
        || owner_map == 0
        || editor.rest[0] != owner_map
        || editor.rest[1..] != editor_type
    {
        return None;
    }
    let mut cloned = RawEntity::default();
    // The owner supplies a live Entity and the locator pairs this native clone and drop.
    unsafe { clone(&raw mut cloned, editor) };
    let owned = unsafe { OwnedStrong::from_raw(cloned, drop) }?;
    let cloned = owned.as_raw();
    (cloned.lo == editor.lo && cloned.hi == editor.hi && cloned.rest == editor.rest)
        .then_some(owned)
}
struct OwnedText {
    raw: Text,
    drop: TextDrop,
}
impl OwnedText {
    fn new(text: &str, drop: TextDrop) -> Option<Self> {
        let pointer = if text.is_empty() {
            ptr::dangling_mut()
        } else {
            gpui::alloc_bytes(1, text.len())?
        };
        if !text.is_empty() {
            unsafe { ptr::copy_nonoverlapping(text.as_ptr(), pointer, text.len()) };
        }
        Some(Self {
            raw: Text {
                cap: text.len(),
                pointer,
                len: text.len(),
            },
            drop,
        })
    }
    fn into_raw(self) -> Text {
        ManuallyDrop::new(self).raw
    }
}
impl Drop for OwnedText {
    fn drop(&mut self) {
        unsafe { (self.drop)(&raw mut self.raw) }
    }
}
struct OwnedSettings {
    raw: MaybeUninit<ConfigurationStorage>,
    drop: SettingsDrop,
}
impl Drop for OwnedSettings {
    fn drop(&mut self) {
        unsafe { (self.drop)(self.raw.as_mut_ptr().cast()) }
    }
}
/// The native five-input configure wrapper borrows both values. Keep the opaque clone owned
/// through that call and release it afterwards; never reconstruct the inner optional aggregate.
unsafe fn configure_editor(
    f: &ExpandedFunctions,
    editor: &RawEntity,
    tag: u64,
    channel: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<(), OperationError> {
    let settings = unsafe { (f.settings)(window, app) };
    if settings.is_null() {
        return Err(OperationError::Unavailable);
    }
    let mut settings_copy = OwnedSettings {
        raw: MaybeUninit::uninit(),
        drop: f.settings_drop,
    };
    unsafe { (f.settings_clone)(settings_copy.raw.as_mut_ptr().cast(), settings) };
    let mut configured = *editor;
    unsafe {
        (f.configure)(
            &raw mut configured,
            tag,
            channel,
            settings_copy.raw.as_ptr().cast(),
            app,
        )
    };
    drop(settings_copy);
    Ok(())
}
struct Subscription {
    raw: [u64; 3],
    drop: DropValue,
}
impl Subscription {
    fn into_raw(self) -> [u64; 3] {
        ManuallyDrop::new(self).raw
    }
}
impl Drop for Subscription {
    fn drop(&mut self) {
        unsafe { (self.drop)(self.raw.as_mut_ptr().cast()) }
    }
}
struct Borrow(*mut isize);
impl Drop for Borrow {
    fn drop(&mut self) {
        unsafe { self.0.write(self.0.read() + 1) }
    }
}
#[repr(C)]
struct Editor {
    message: u64,
    entity: RawEntity,
}
struct Environment<'a> {
    owner: &'a OwnerContract,
    functions: &'a ExpandedFunctions,
    entity: &'a RawEntity,
    text: Option<OwnedText>,
    window: *mut c_void,
    applied: bool,
}
static INIT: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Environment<'static>>(),
    align: align_of::<Environment<'static>>(),
    call_once: initialize as *const c_void,
    call_mut: initialize as *const c_void,
    call: initialize as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn initialize(
    env: *mut Environment<'_>,
    view: *mut c_void,
    metadata: *const u8,
    app: *mut c_void,
) {
    if env.is_null() || view.is_null() || metadata.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        let env = &mut *env;
        let method = metadata.add(24).cast::<usize>().read_unaligned();
        let method = std::mem::transmute::<usize, NativeType>(method);
        let mut actual = [0; 2];
        method(&raw mut actual, view);
        if actual != env.functions.editor_type {
            return;
        }
        let Some(mut context) = WeakContext::new(
            env.entity,
            app,
            env.owner.weak_clone,
            env.owner.weak_drop,
            env.owner.weak_pointer,
        ) else {
            return;
        };
        let Some(text) = env.text.take() else { return };
        let mut text = text.into_raw();
        (env.functions.initialize)(view, &raw mut text, context.as_mut_ptr().cast());
        (env.functions.focus)(view, env.window, app);
        env.applied = true;
    }));
}
// The concrete native subscription returns an owning two-register Rust pair. Win64 C structs
// would use sret, so this small SEH-described call adapter copies RAX/RDX to an explicit out slot.
std::arch::global_asm!(
    ".text",
    ".p2align 4",
    ".globl embercord_editor_subscription",
    ".seh_proc embercord_editor_subscription",
    "embercord_editor_subscription:",
    "push rbx",
    ".seh_pushreg rbx",
    "sub rsp,64",
    ".seh_stackalloc 64",
    ".seh_endprologue",
    "mov rbx,rcx",
    "mov rax,rdx",
    "mov rcx,r8",
    "mov rdx,r9",
    "mov r8,[rsp+112]",
    "mov r9,[rsp+120]",
    "mov r10,[rsp+128]",
    "mov [rsp+32],r10",
    "call rax",
    "mov [rbx],rax",
    "mov [rbx+8],rdx",
    "add rsp,64",
    "pop rbx",
    "ret",
    ".seh_endproc"
);
unsafe extern "C" {
    fn embercord_editor_subscription(
        out: *mut [u64; 2],
        function: usize,
        context: *mut c_void,
        entity: *const RawEntity,
        window: *mut c_void,
        tag: u64,
        channel: u64,
    );
}
fn start_legacy(
    owner: &OwnerContract,
    f: &ExpandedFunctions,
    target: [*mut c_void; 3],
    id: u64,
    text: &str,
) -> Result<(), OperationError> {
    // SAFETY: the caller owns this exact synchronous ChatPane lease and no Store read is held.
    unsafe {
        let app = *target[2].cast::<*mut c_void>();
        let view = target[0].cast::<u8>();
        let tag = view.cast::<u64>().read_unaligned();
        let channel = view.add(8).cast::<u64>().read_unaligned();
        let shared = view
            .add(owner.editing.shared)
            .cast::<*mut u8>()
            .read_unaligned();
        let status = view.add(0x1408).cast::<*mut u8>().read_unaligned();
        if shared.is_null() || status.is_null() {
            return Err(OperationError::Unavailable);
        }
        let counter = shared.add(owner.editing.counter_offset).cast::<isize>();
        if counter.read() != 0 {
            return Err(OperationError::Unavailable);
        }
        let text = OwnedText::new(text, f.text_drop).ok_or(OperationError::Unavailable)?;
        (f.begin_clear)(view.add(0x10b0).cast());
        view.add(0x10d0).cast::<u32>().write_unaligned(u32::MAX);
        let mut raw = RawEntity::default();
        (f.factory)(&raw mut raw, app, target[1]);
        let editor =
            OwnedStrong::from_raw(raw, f.editor_drop).ok_or(OperationError::Unavailable)?;
        configure_editor(f, editor.as_raw(), tag, channel, target[1], app)?;
        let mut env = Environment {
            owner,
            functions: f,
            entity: editor.as_raw(),
            text: Some(text),
            window: target[1],
            applied: false,
        };
        (owner.update)(
            app,
            editor.as_raw(),
            TYPE.as_ptr(),
            TYPE.len(),
            (&raw mut env).cast(),
            &INIT,
        );
        if !env.applied {
            return Err(OperationError::Unavailable);
        }
        drop(env);
        let mut pair = [0; 2];
        embercord_editor_subscription(
            &raw mut pair,
            f.subscribe,
            target[2],
            editor.as_raw(),
            target[1],
            tag,
            channel,
        );
        let subscription = Subscription {
            raw: [1, pair[0], pair[1]],
            drop: f.subscription_drop,
        };
        if counter.read() != 0 {
            return Err(OperationError::Unavailable);
        }
        let mut retained = RawEntity::default();
        (f.editor_clone)(&raw mut retained, editor.as_raw());
        let retained =
            OwnedStrong::from_raw(retained, f.editor_drop).ok_or(OperationError::Unavailable)?;
        // Match native ordering: replacing the subscription may execute its cleanup callback;
        // do that before taking the shared editor RefMut, never while holding that borrow.
        let native_subscription = view.add(f.subscription);
        (f.subscription_drop)(native_subscription.cast());
        native_subscription
            .cast::<[u64; 3]>()
            .write_unaligned(subscription.into_raw());
        view.add(0x191a).write(0);
        view.add(0x191f).write(0);
        status.add(0x25).write(2);
        if counter.read() != 0 {
            return Err(OperationError::Unavailable);
        }
        let state = (f.write)(counter, f.location as *const c_void);
        let borrow = Borrow(counter);
        if state.is_null() {
            return Err(OperationError::Unavailable);
        }
        let destination = state.add(owner.editing.tuple).cast::<Editor>();
        (f.tuple_drop)(destination.cast());
        destination.write_unaligned(Editor {
            message: id,
            entity: editor.into_raw(),
        });
        drop(borrow);
        view.add(f.focused).write(1);
        if (f.needs_notify)(target[0], target[2]) {
            (f.context_notify)(target[2]);
        }
        (f.notify)(target[0], target[2]);
        view.add(0x620).cast::<u64>().write_unaligned(0);
        view.add(0x630).write(0);
        (f.followup)(target[0], retained.as_raw(), target[1], target[2]);
        (f.refresh)(target[0], target[2]);
        Ok(())
    }
}
impl ExpandedFunctions {
    /// Immutable preparation only. This creates no operation service or readiness publication.
    /// The caller still needs complete current message/Store/owner services before installation.
    pub(super) fn prepare_official(
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    ) -> Result<Self, String> {
        let subscription = super::locators::locate_official_editor_subscription(scan)?;
        let initialization = official_initialization::locate_scanned(scan, &subscription)?;
        let write = official_write::locate(scan)?;
        join_official(&subscription, &initialization, &write)?;
        // SAFETY: the two complete source slices agree on source owner, model type and ownership.
        // These casts publish nothing and no address is called by preparation.
        Ok(unsafe {
            Self {
                factory: std::mem::transmute(initialization.factory),
                settings: std::mem::transmute(initialization.configuration_get),
                settings_clone: std::mem::transmute(initialization.configuration_clone),
                settings_drop: std::mem::transmute(initialization.configuration_drop),
                configure: std::mem::transmute(initialization.configure),
                initialize: std::mem::transmute(initialization.initialize),
                focus: std::mem::transmute(initialization.focus),
                text_drop: std::mem::transmute(initialization.string_drop),
                editor_type: initialization.editor_type,
                subscribe: subscription.subscribe,
                subscription: write.subscription,
                subscription_drop: std::mem::transmute(write.subscription_drop),
                write: std::mem::transmute(write.write),
                location: write.write_location,
                tuple_drop: std::mem::transmute(write.tuple_drop),
                focused: write.focused,
                notify: std::mem::transmute(write.notify),
                refresh: std::mem::transmute(write.refresh),
                editor_drop: std::mem::transmute(write.editor_drop),
                editor_clone: std::mem::transmute(write.editor_clone),
                begin_clear: std::mem::transmute(write.begin_clear),
                needs_notify: std::mem::transmute(write.needs_notify),
                context_notify: std::mem::transmute(write.context_notify),
                followup: std::mem::transmute(write.followup),
                profile: Profile::Official(Box::new(OfficialProfile {
                    initialization,
                    write,
                })),
            }
        })
    }
    fn compatible_owner(&self, owner: &OwnerContract) -> bool {
        match &self.profile {
            Profile::Legacy => true,
            Profile::Official(p) => {
                owner.update as usize == p.initialization.typed_update
                    && owner.weak_clone as usize == p.initialization.weak_clone
                    && owner.weak_drop as usize == p.initialization.weak_drop
                    && owner.weak_pointer == 8
                    && owner.editing.shared == p.write.shared
                    && owner.editing.counter_offset == p.write.counter_offset
                    && owner.editing.tuple == p.write.tuple
                    && p.write.tuple.checked_add(8) == Some(owner.editing.present)
                    && owner.editing.read == p.write.read
                    && owner.editing.read_location == p.write.read_location
                    && owner.chat_pane_type != [0, 0]
                    && owner.entity_map_weak.is_some()
            }
        }
    }

    /// Join the separately validated actual ChatPane Context/Lifecycle/Editing source profile.
    /// No legacy Symbols or search capability is constructed. Preparing this immutable contract
    /// invokes no native function; the current callback must still supply its actual live lease.
    pub(super) fn validate_owner(&self, metadata: OwnerMetadata) -> Result<OwnerContract, String> {
        let Profile::Official(profile) = &self.profile else {
            return Err("current raw edit requires its complete official function profile".into());
        };
        if metadata.update != profile.initialization.typed_update
            || metadata.weak_clone != profile.initialization.weak_clone
            || metadata.weak_drop != profile.initialization.weak_drop
            || metadata.update == 0
            || metadata.weak_clone == 0
            || metadata.weak_drop == 0
            || metadata.chat_pane_type == [0, 0]
            || metadata.weak_pointer != 8
            // Current Lifecycle independently proves factory App+28 -> constructor+40 -> Entity+8.
            || metadata.entity_map_weak != 0x68
            || !metadata.entity_map_weak.is_multiple_of(align_of::<usize>())
            || metadata.entity_map_weak.checked_add(size_of::<usize>()).is_none()
        {
            return Err("current raw edit typed owner source profile disagrees".into());
        }
        // SAFETY: all three addresses agree with the complete independently validated current
        // initialization profile, never arbitrary addresses from an otherwise matching layout.
        let owner = unsafe {
            OwnerContract {
                update: std::mem::transmute::<usize, Update>(metadata.update),
                weak_clone: std::mem::transmute::<usize, Downgrade>(metadata.weak_clone),
                weak_drop: std::mem::transmute::<usize, WeakDrop>(metadata.weak_drop),
                weak_pointer: metadata.weak_pointer,
                chat_pane_type: metadata.chat_pane_type,
                entity_map_weak: Some(metadata.entity_map_weak),
                editing: metadata.editing,
                inline_editing: false,
            }
        };
        self.compatible_owner(&owner)
            .then_some(owner)
            .ok_or_else(|| "current raw edit Editing reader source profile disagrees".into())
    }
}
fn join_official(
    sub: &EditorSubscriptionFacts,
    init: &official_initialization::Initialization,
    write: &official_write::Metadata,
) -> Result<(), String> {
    if init.source_constructor != write.edit_start
        || init.factory != sub.factory
        || init.editor_type != sub.editor_type
        || write.editor_type != sub.editor_type
        || init.editor_drop != sub.editor_drop
        || write.editor_drop != sub.editor_drop
        || init.retained_editor_clone != write.editor_clone
        || write.subscribe != sub.subscribe
        || init.configuration_bytes != 56
        || init.configuration_alignment != 8
    {
        return Err(
            "official raw editor source slices disagree; no operation adapter prepared".into(),
        );
    }
    Ok(())
}

// RefCell read/write return a borrowed Rust pair (data,counter) in RAX/RDX. Both registers are
// copied explicitly; no extern-C struct cast or retained native lease survives this frame.
std::arch::global_asm!(
    ".text",
    ".globl embercord_editor_borrow_pair",
    ".seh_proc embercord_editor_borrow_pair",
    "embercord_editor_borrow_pair:",
    "push rbx",
    ".seh_pushreg rbx",
    "sub rsp,32",
    ".seh_stackalloc 32",
    ".seh_endprologue",
    "mov rbx,rcx",
    "mov rax,rdx",
    "mov rcx,r8",
    "mov rdx,r9",
    "call rax",
    "mov [rbx],rax",
    "mov [rbx+8],rdx",
    "add rsp,32",
    "pop rbx",
    "ret",
    ".seh_endproc",
);
unsafe extern "C" {
    fn embercord_editor_borrow_pair(
        out: *mut [usize; 2],
        target: usize,
        counter: *mut isize,
        location: *const c_void,
    );
}
struct ReadBorrow(*mut isize);
impl Drop for ReadBorrow {
    fn drop(&mut self) {
        unsafe { self.0.write(self.0.read() - 1) }
    }
}
unsafe fn official_counter(
    view: *const u8,
    p: &OfficialProfile,
) -> Result<*mut isize, OperationError> {
    let shared = unsafe { view.add(p.write.shared).cast::<*mut u8>().read_unaligned() };
    if shared.is_null() {
        return Err(OperationError::Unavailable);
    }
    Ok(unsafe { shared.add(p.write.counter_offset).cast() })
}
/// Current native semantics re-read the shared editor AFTER notifications, which may have
/// cleared/replaced it. Clone only the active Some(Entity32), then end the read before followup.
unsafe fn current_followup_editor(
    f: &ExpandedFunctions,
    p: &OfficialProfile,
    view: *const u8,
    owner_map: u64,
) -> Result<Option<OwnedStrong>, OperationError> {
    let counter = unsafe { official_counter(view, p) }?;
    if unsafe { counter.read() } < 0 {
        return Err(OperationError::Unavailable);
    }
    let mut pair = [0usize; 2];
    unsafe {
        embercord_editor_borrow_pair(
            &raw mut pair,
            p.write.read,
            counter,
            p.write.read_location as *const c_void,
        )
    };
    let lease = ReadBorrow(counter);
    if pair[0] == 0 || pair[1] != counter as usize {
        return Err(OperationError::Unavailable);
    }
    let entity = unsafe { (pair[0] as *const u8).add(p.write.tuple + 8) };
    if unsafe { entity.cast::<u32>().read_unaligned() } == 0 {
        return Ok(None);
    }
    // Native Some initializes the complete Entity32. None above initializes only its key niche.
    let raw = unsafe { entity.cast::<RawEntity>().read_unaligned() };
    let retained = unsafe { f.clone_editor(&raw, owner_map) }.ok_or(OperationError::Unavailable)?;
    drop(lease);
    Ok(Some(retained))
}

pub(super) fn start(
    s: &Symbols,
    f: &Functions,
    target: [*mut c_void; 3],
    id: u64,
    text: &str,
) -> Result<(), OperationError> {
    let owner = OwnerContract::legacy(s);
    match &f.0 {
        Adapter::Expanded(expanded) if matches!(expanded.profile, Profile::Legacy) => {
            start_legacy(&owner, expanded, target, id, text)
        }
        _ => Err(OperationError::Unavailable),
    }
}
/// # Safety
/// The caller owns the genuine current leased ChatPane/Window/typed Context tuple on its UI
/// thread, with complete key/generation/type identity established by its owner lease. The caller
/// has matched the authorized text to a fresh rendered snapshot of this ID. No Store read or
/// other entity update may remain held. No pointer may outlive this synchronous call.
pub(super) unsafe fn start_current(
    owner: &OwnerContract,
    f: &Functions,
    target: [*mut c_void; 3],
    id: u64,
    text: &str,
) -> Result<(), OperationError> {
    if Some(owner.editing) != f.current_editing() {
        return Err(OperationError::Unavailable);
    }
    match &f.0 {
        Adapter::Expanded(expanded) => {
            let Profile::Official(profile) = &expanded.profile else {
                return Err(OperationError::Unavailable);
            };
            if !expanded.compatible_owner(owner) {
                return Err(OperationError::Unavailable);
            }
            unsafe { start_official(owner, expanded, profile, target, id, text) }
        }
        Adapter::Compact(compact) => {
            if !owner.inline_editing
                || owner.update as usize != compact.update
                || owner.weak_clone as usize != compact.weak_clone
                || owner.weak_drop as usize != compact.weak_drop
                || id == 0
                || unsafe { owner.current_context(target) }.is_none()
            {
                return Err(OperationError::Unavailable);
            }
            let (_, counter) =
                unsafe { owner.editing_cell(target[0]) }.ok_or(OperationError::Unavailable)?;
            if unsafe { counter.read() } != 0 {
                return Err(OperationError::Unavailable);
            }
            // Invoke the registered native editor opener. It checks the rendered message,
            // constructs the source text and model, and owns every mutation and notification.
            let open = unsafe { std::mem::transmute::<usize, OpenEditor>(compact.open) };
            unsafe { open(target[0], id, target[1], target[2]) };
            (unsafe { owner.editing_message(target) } == Some(Some(id)))
                .then_some(())
                .ok_or(OperationError::Unavailable)
        }
    }
}
/// Caller owns the validated synchronous current ChatPane/Window/typed Context lease and no
/// Store lease. The complete current contract check runs before any current native call.
unsafe fn start_official(
    owner: &OwnerContract,
    f: &ExpandedFunctions,
    p: &OfficialProfile,
    target: [*mut c_void; 3],
    id: u64,
    text: &str,
) -> Result<(), OperationError> {
    let (weak, app) =
        unsafe { owner.current_context(target) }.ok_or(OperationError::Unavailable)?;
    let view = target[0].cast::<u8>();
    let tag = unsafe { view.cast::<u64>().read_unaligned() };
    let channel = unsafe { view.add(8).cast::<u64>().read_unaligned() };
    if unsafe { official_counter(view, p)?.read() } != 0 {
        return Err(OperationError::Unavailable);
    }
    let text = OwnedText::new(text, f.text_drop).ok_or(OperationError::Unavailable)?;
    unsafe {
        (f.begin_clear)(view.add(p.write.begin_clear_field).cast());
        view.add(p.write.begin_reset_field)
            .cast::<u32>()
            .write_unaligned(u32::MAX)
    };
    let mut raw = RawEntity::default();
    unsafe { (f.factory)(&raw mut raw, app, target[1]) };
    let editor =
        unsafe { OwnedStrong::from_raw(raw, f.editor_drop) }.ok_or(OperationError::Unavailable)?;
    if editor.as_raw().rest[0] != weak.rest[0] || editor.as_raw().rest[1..] != f.editor_type {
        return Err(OperationError::Unavailable);
    }
    unsafe { configure_editor(f, editor.as_raw(), tag, channel, target[1], app) }?;
    let mut env = Environment {
        owner,
        functions: f,
        entity: editor.as_raw(),
        text: Some(text),
        window: target[1],
        applied: false,
    };
    unsafe {
        (owner.update)(
            app,
            editor.as_raw(),
            TYPE.as_ptr(),
            TYPE.len(),
            (&raw mut env).cast(),
            &INIT,
        )
    };
    if !env.applied {
        return Err(OperationError::Unavailable);
    }
    drop(env);
    let mut pair = [0u64; 2];
    unsafe {
        embercord_editor_subscription(
            &raw mut pair,
            f.subscribe,
            target[2],
            editor.as_raw(),
            target[1],
            tag,
            channel,
        )
    };
    let subscription = Subscription {
        raw: [1, pair[0], pair[1]],
        drop: f.subscription_drop,
    };
    if unsafe { official_counter(view, p)?.read() } != 0 {
        return Err(OperationError::Unavailable);
    }
    let destination = unsafe { view.add(p.write.subscription) };
    unsafe {
        (f.subscription_drop)(destination.cast());
        destination
            .cast::<[u64; 3]>()
            .write_unaligned(subscription.into_raw())
    };
    for flag in p.write.prewrite_flags {
        unsafe { view.add(flag).write(0) }
    }
    // Native subscription cleanup may replace these owners. Read the current status only now.
    let status = unsafe {
        view.add(p.write.status_owner)
            .cast::<*mut u8>()
            .read_unaligned()
    };
    if status.is_null() {
        return Err(OperationError::Unavailable);
    }
    unsafe { status.add(p.write.status_phase).write(p.write.status_value) };
    let counter = unsafe { official_counter(view, p) }?;
    if unsafe { counter.read() } != 0 {
        return Err(OperationError::Unavailable);
    }
    let mut borrowed = [0usize; 2];
    unsafe {
        embercord_editor_borrow_pair(
            &raw mut borrowed,
            p.write.write,
            counter,
            p.write.write_location as *const c_void,
        )
    };
    let borrow = Borrow(counter);
    if borrowed[0] == 0 || borrowed[1] != counter as usize {
        return Err(OperationError::Unavailable);
    }
    let destination = unsafe { (borrowed[0] as *mut u8).add(p.write.tuple).cast::<Editor>() };
    unsafe {
        (f.tuple_drop)(destination.cast());
        destination.write_unaligned(Editor {
            message: id,
            entity: editor.into_raw(),
        })
    };
    drop(borrow);
    unsafe { view.add(p.write.focused).write(1) };
    if unsafe { (f.needs_notify)(target[0], target[2]) } {
        unsafe { (f.context_notify)(target[2]) }
    }
    unsafe {
        (f.notify)(target[0], target[2]);
        view.add(p.write.draft_reset)
            .cast::<u64>()
            .write_unaligned(0);
        view.add(p.write.limit_warning).write(0)
    };
    let retained = unsafe { current_followup_editor(f, p, view, weak.rest[0]) }?;
    if let Some(retained) = retained {
        unsafe { (f.followup)(target[0], retained.as_raw(), target[1], target[2]) };
        drop(retained)
    }
    unsafe { (f.refresh)(target[0], target[2]) };
    Ok(())
}
#[cfg(test)]
mod profile_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    thread_local! { static SEVENTH:Cell<u64>=const{Cell::new(0)}; static DROPS:Cell<u32>=const{Cell::new(0)}; static CLONED:Cell<u32>=const{Cell::new(0)}; static ENTITY_DROP:Cell<u32>=const{Cell::new(0)}; }
    thread_local! {
        static CONFIG_EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
        static CONFIG_SOURCE: Cell<usize> = const { Cell::new(0) };
    }
    unsafe extern "C" fn get56(window: *mut c_void, app: *mut c_void) -> *const c_void {
        assert_eq!(window, app);
        assert_eq!(window as usize, CONFIG_SOURCE.get());
        CONFIG_EVENTS.with_borrow_mut(|events| events.push("get"));
        window
    }
    unsafe extern "C" fn copy56(out: *mut c_void, source: *const c_void) -> *mut c_void {
        assert_eq!(source as usize, CONFIG_SOURCE.get());
        unsafe { ptr::copy_nonoverlapping(source.cast::<u8>(), out.cast::<u8>(), 56) };
        CONFIG_EVENTS.with_borrow_mut(|events| events.push("clone"));
        out
    }
    unsafe extern "C" fn drop56(value: *mut c_void) {
        CONFIG_EVENTS.with_borrow_mut(|events| {
            assert_eq!(events.last(), Some(&"configure"));
            events.push("drop");
        });
        SEVENTH.set(unsafe { value.cast::<u8>().add(48).cast::<u64>().read_unaligned() });
        DROPS.set(DROPS.get() + 1);
    }
    unsafe extern "C" fn configure56(
        editor: *mut RawEntity,
        tag: u64,
        channel: u64,
        configuration: *const c_void,
        app: *mut c_void,
    ) {
        assert_eq!((tag, channel), (1, 23));
        assert_eq!(app as usize, CONFIG_SOURCE.get());
        assert_ne!(configuration as usize, CONFIG_SOURCE.get());
        assert_eq!(
            DROPS.get(),
            0,
            "configuration must remain owned during configure"
        );
        assert!(
            unsafe { *editor }
                == RawEntity {
                    lo: 3,
                    hi: 5,
                    rest: [7, 11, 13]
                }
        );
        let borrowed = unsafe { std::slice::from_raw_parts(configuration.cast::<u64>(), 7) };
        let original = unsafe { std::slice::from_raw_parts(app.cast::<u64>(), 7) };
        assert_eq!(
            borrowed, original,
            "all native56 bytes reach the borrowed configure call"
        );
        CONFIG_EVENTS.with_borrow_mut(|events| events.push("configure"));
    }
    #[test]
    fn configure_borrows_complete_native56_clone_then_drops_once_after_call() {
        assert_eq!(size_of::<ConfigurationStorage>(), 56);
        assert_eq!(align_of::<ConfigurationStorage>(), 8);
        DROPS.set(0);
        SEVENTH.set(0);
        CONFIG_EVENTS.with_borrow_mut(Vec::clear);
        let source = [1u64, 2, 3, 4, 5, 6, 0x1122334455667788];
        CONFIG_SOURCE.set(source.as_ptr() as usize);
        let mut f = fixture_functions();
        f.settings = get56;
        f.settings_clone = copy56;
        f.settings_drop = drop56;
        f.configure = configure56;
        let editor = RawEntity {
            lo: 3,
            hi: 5,
            rest: [7, 11, 13],
        };
        let app = source.as_ptr().cast_mut().cast();
        // This is the same production boundary invoked by current start_official. All callees
        // above are this fixture's Rust functions; the opaque original is never dropped/mutated.
        unsafe { configure_editor(&f, &editor, 1, 23, app, app) }.unwrap();
        assert_eq!(DROPS.get(), 1);
        assert_eq!(SEVENTH.get(), source[6]);
        CONFIG_EVENTS
            .with_borrow(|events| assert_eq!(events, &["get", "clone", "configure", "drop"]));
        assert_eq!(source, [1, 2, 3, 4, 5, 6, 0x1122334455667788]);
        assert!(
            editor
                == RawEntity {
                    lo: 3,
                    hi: 5,
                    rest: [7, 11, 13]
                }
        );
        CONFIG_SOURCE.set(0);
    }
    unsafe extern "C" fn unused() {}
    unsafe extern "C" fn retain(out: *mut RawEntity, source: *const RawEntity) -> *mut RawEntity {
        CLONED.set(unsafe { (*source).lo });
        unsafe { out.write(source.read()) };
        out
    }
    unsafe extern "C" fn release(entity: *mut RawEntity) {
        ENTITY_DROP.set(unsafe { (*entity).lo })
    }
    std::arch::global_asm!(
        ".text",
        ".globl embercord_test_editor_read_pair",
        "embercord_test_editor_read_pair:",
        "inc qword ptr [rcx]",
        "mov rdx,rcx",
        "lea rax,[rcx+8]",
        "ret"
    );
    unsafe extern "C" {
        fn embercord_test_editor_read_pair();
    }
    fn fixture_functions() -> ExpandedFunctions {
        let a = unused as *const () as usize;
        let raw = RawEdit {
            factory: a,
            settings: a,
            settings_clone: a,
            settings_drop: a,
            configure: a,
            initialize: a,
            focus: a,
            string_drop: a,
            editor_type: [17, 19],
            subscribe: a,
            subscription: 0,
            subscription_drop: a,
            write: a,
            write_location: 0,
            tuple_drop: a,
            focused: 0,
            notify: a,
            refresh: a,
            editor_drop: release as *const () as usize,
            editor_clone: retain as *const () as usize,
            begin_clear: a,
            needs_notify: a,
            context_notify: a,
            followup: a,
        };
        ExpandedFunctions::new(&raw)
    }
    #[repr(C)]
    struct Shared {
        counter: isize,
        message: u64,
        entity: MaybeUninit<RawEntity>,
    }
    #[repr(C)]
    struct ReaderShared {
        counter: isize,
        message: MaybeUninit<u64>,
        entity: MaybeUninit<RawEntity>,
    }
    unsafe extern "C" fn unused_update(
        _: *mut c_void,
        _: *const RawEntity,
        _: *const u8,
        _: usize,
        _: *mut c_void,
        _: *const RcFnVtbl,
    ) {
        panic!("the immutable Editing reader must not update an entity");
    }
    unsafe extern "C" fn unused_weak_drop(_: *mut c_void) {
        panic!("the immutable Editing reader must not create/drop a WeakContext");
    }
    #[test]
    fn current_editing_reader_guards_owner_and_reads_only_active_niche_then_releases() {
        let mut f = fixture_functions();
        assert!(
            f.current_editing().is_none(),
            "legacy never exports current metadata"
        );
        let mut profile = OfficialProfile {
            initialization: unsafe { std::mem::zeroed() },
            write: unsafe { std::mem::zeroed() },
        };
        profile.write.read = embercord_test_editor_read_pair as *const () as usize;
        f.profile = Profile::Official(Box::new(profile));
        let editing = f.current_editing().unwrap();
        assert_eq!((editing.tuple, editing.present), (0, 8));
        let owner = OwnerContract {
            update: unused_update,
            weak_clone: retain,
            weak_drop: unused_weak_drop,
            weak_pointer: 8,
            chat_pane_type: [17, 19],
            entity_map_weak: Some(0x68),
            editing,
            inline_editing: false,
        };
        let mut shared = ReaderShared {
            counter: 2,
            message: MaybeUninit::new(29),
            entity: MaybeUninit::uninit(),
        };
        // Only the active Entity key is needed to copy the scalar ID. No Entity clone occurs.
        unsafe { shared.entity.as_mut_ptr().cast::<u32>().write(3) };
        let mut view = [(&raw mut shared).cast::<u8>()];
        let mut app = [0u64; 14];
        app[13] = 13;
        let mut context = crate::native_entities::RawContext {
            app: app.as_mut_ptr().cast(),
            weak: RawEntity {
                lo: 3,
                hi: 5,
                rest: [13, 17, 19],
            },
        };
        let triple = [
            view.as_mut_ptr().cast(),
            app.as_mut_ptr().cast(),
            (&raw mut context).cast(),
        ];
        CLONED.set(0);
        ENTITY_DROP.set(0);
        assert_eq!(unsafe { owner.editing_message(triple) }, Some(Some(29)));
        assert_eq!(
            shared.counter, 2,
            "existing immutable readers retain their count"
        );
        #[cfg(feature = "native-development-hooks")]
        {
            let model = RawEntity {
                lo: 3,
                hi: 7,
                rest: [13, 23, 31],
            };
            shared.entity = MaybeUninit::new(model);
            assert!(unsafe { owner.editing_model(triple, [23, 31]) } == Some(Some(model)));
            assert!(unsafe { owner.editing_model(triple, [17, 19]) }.is_none());
            assert_eq!(shared.counter, 2);
        }
        // None initializes only its Entity.lo niche; the inactive message and Entity payload
        // deliberately stay uninitialized. This must return before either payload is copied.
        shared.message = MaybeUninit::uninit();
        shared.entity = MaybeUninit::uninit();
        unsafe { shared.entity.as_mut_ptr().cast::<u32>().write(0) };
        assert_eq!(unsafe { owner.editing_message(triple) }, Some(None));
        #[cfg(feature = "native-development-hooks")]
        assert!(unsafe { owner.editing_model(triple, [23, 31]) } == Some(None));
        assert_eq!(shared.counter, 2);
        shared.message = MaybeUninit::new(0);
        unsafe { shared.entity.as_mut_ptr().cast::<u32>().write(3) };
        assert_eq!(unsafe { owner.editing_message(triple) }, None);
        assert_eq!(
            shared.counter, 2,
            "refused active ID still releases its read"
        );
        shared.counter = -1;
        assert_eq!(unsafe { owner.editing_message(triple) }, None);
        assert_eq!(shared.counter, -1);
        shared.counter = isize::MAX;
        assert_eq!(unsafe { owner.editing_message(triple) }, None);
        assert_eq!(shared.counter, isize::MAX);
        shared.counter = 0;
        app[13] = 31;
        assert_eq!(unsafe { owner.editing_message(triple) }, None);
        assert_eq!(
            shared.counter, 0,
            "wrong App map refuses before the native reader"
        );
        app[13] = 13;
        context.weak.rest[2] = 31;
        assert_eq!((app[13], context.weak.rest[2]), (13, 31));
        assert_eq!(unsafe { owner.editing_message(triple) }, None);
        assert_eq!(shared.counter, 0);
        let mut none_context = MaybeUninit::<crate::native_entities::RawContext>::uninit();
        unsafe {
            none_context
                .as_mut_ptr()
                .cast::<u8>()
                .add(8)
                .cast::<u32>()
                .write(0)
        };
        assert_eq!(
            unsafe {
                owner.editing_message([triple[0], triple[1], none_context.as_mut_ptr().cast()])
            },
            None
        );
        assert_eq!((CLONED.get(), ENTITY_DROP.get()), (0, 0));
    }
    #[test]
    fn post_notify_followup_reloads_shared_owner_and_reads_only_active_entity() {
        let f = fixture_functions();
        let mut profile = OfficialProfile {
            initialization: unsafe { std::mem::zeroed() },
            write: unsafe { std::mem::zeroed() },
        };
        profile.write.read = embercord_test_editor_read_pair as *const () as usize;
        let entity = |lo| RawEntity {
            lo,
            hi: 11,
            rest: [13, 17, 19],
        };
        let mut old = Shared {
            counter: 0,
            message: 23,
            entity: MaybeUninit::new(entity(1)),
        };
        let mut current = Shared {
            counter: 0,
            message: 29,
            entity: MaybeUninit::new(entity(2)),
        };
        let mut view = [(&raw mut old).cast::<u8>()];
        // The native notify may replace the shared owner. Its old cell remains live in this
        // fixture solely so an incorrect cached-counter implementation is detectable.
        view[0] = (&raw mut current).cast();
        CLONED.set(0);
        ENTITY_DROP.set(0);
        let retained = unsafe { current_followup_editor(&f, &profile, view.as_ptr().cast(), 13) }
            .unwrap()
            .unwrap();
        assert_eq!(CLONED.get(), 2);
        assert_eq!(retained.as_raw().lo, 2);
        assert_eq!((old.counter, current.counter), (0, 0));
        drop(retained);
        assert_eq!(ENTITY_DROP.get(), 2);
        current.entity = MaybeUninit::uninit();
        unsafe { current.entity.as_mut_ptr().cast::<u32>().write(0) };
        CLONED.set(0);
        assert!(
            unsafe { current_followup_editor(&f, &profile, view.as_ptr().cast(), 13) }
                .unwrap()
                .is_none()
        );
        assert_eq!(CLONED.get(), 0);
        assert_eq!(current.counter, 0);
    }
}
