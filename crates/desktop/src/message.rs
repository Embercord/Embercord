//! Native Message content decoding adapted from Sunbird (MIT); see THIRD_PARTY_NOTICES.md.
//! Discord's own serializer and drop glue own the temporary Value. We copy only requested fields.
#[path = "message_facts_official_locators.rs"]
pub(crate) mod official_facts_locators;
#[path = "message_official_locators.rs"]
pub(crate) mod official_locators;
use serde::{Deserialize, Serialize};
use phoenix_hook::{image::Image, x86};
use phoenix_sigs::desktop;
use std::{
    panic::{self, AssertUnwindSafe},
    sync::OnceLock,
};
type Slot = [u64; 16];
type ToValue = unsafe extern "C" fn(*mut Slot, *const u8);
type Drop = unsafe extern "C" fn(*mut Slot);
static FUNCTIONS: OnceLock<(ToValue, Drop)> = OnceLock::new();
static BUCKET: OnceLock<Bucket> = OnceLock::new();
static OFFICIAL: OnceLock<official_locators::Metadata> = OnceLock::new();
static OFFICIAL_FACTS: OnceLock<official_facts_locators::Metadata> = OnceLock::new();
const NICHE: u64 = 0x8000_0000_0000_0000;
const LAST_TAG: u64 = NICHE + 4;
const VALUE_BYTES: usize = 0x48;
const BUCKET_BYTES: usize = 8 + 24 + VALUE_BYTES;
#[derive(Clone, Copy)]
struct Bucket {
    key: usize,
    value: usize,
}
/// Only fields needed for message feature policy, copied from a temporary native serialized Value.
/// These identifiers remain in memory for this callback and are never logged or persisted.
pub struct Facts {
    pub author: u64,
    pub guild: Option<u64>,
    pub kind: u16,
    pub flags: u64,
    pub user_app_owner: Option<u64>,
}
/// Complete owned projection for author-dependent policy; no optional delete
/// fields are invented when their native representation has not been proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub author: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyPolicy {
    pub author: u64,
    pub kind: u16,
    pub flags: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedFacts(official_facts_locators::Metadata);

#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeletionFacts {
    layout: official_facts_locators::Metadata,
    bot_offset: usize,
    user_install: Option<UserInstallOwner>,
}

#[cfg(all(windows, target_arch = "x86_64"))]
type MapInstallLookup = unsafe extern "C" fn(*const u8, *const u8) -> *const u64;
#[cfg(all(windows, target_arch = "x86_64"))]
crate::fn_ptr_addr!(MapInstallLookup, map_install_lookup_addr);

#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UserInstallOwner(UserInstallEntry);

#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Serialize, Deserialize)]
enum UserInstallEntry {
    #[serde(with = "map_install_lookup_addr")]
    Map(MapInstallLookup),
    Message(usize),
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl UserInstallOwner {
    /// # Safety
    /// The caller borrows the complete canonical Message and its interaction owner.
    pub(crate) unsafe fn read(self, message: *const u8) -> Option<std::num::NonZeroU64> {
        use official_facts_locators::{AUTHORIZING_INTEGRATION_OWNERS, INTERACTION_METADATA};
        use std::num::NonZeroU64;

        if message.is_null() {
            return None;
        }
        match self.0 {
            UserInstallEntry::Map(lookup) => {
                // SAFETY: the retained canonical Message owns the optional interaction metadata.
                let metadata = unsafe {
                    message
                        .add(INTERACTION_METADATA)
                        .cast::<*const u8>()
                        .read_unaligned()
                };
                if metadata.is_null() {
                    return None;
                }
                // SAFETY: lookup reads the proved metadata map and one-byte user-install key.
                let found =
                    unsafe { lookup(metadata.add(AUTHORIZING_INTEGRATION_OWNERS), b"1".as_ptr()) };
                if found.is_null() {
                    return None;
                }
                NonZeroU64::new(unsafe { found.read_unaligned() })
            }
            UserInstallEntry::Message(lookup) => {
                let tag: u64;
                let id: u64;
                // SAFETY: the native caller passes the borrowed Message in RCX and reads
                // the RDX payload only when RAX is Some. Reserve Win64 shadow space.
                unsafe {
                    std::arch::asm!(
                        "sub rsp, 32",
                        "call r11",
                        "add rsp, 32",
                        in("r11") lookup,
                        in("rcx") message,
                        lateout("rax") tag,
                        lateout("rdx") id,
                        clobber_abi("C"),
                    );
                }
                if tag == 1 { NonZeroU64::new(id) } else { None }
            }
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl DeletionFacts {
    /// # Safety
    /// The caller holds a canonical Message of this layout and its author Arc
    /// for the whole copy. No native pointer escapes.
    pub(crate) unsafe fn copy(
        &self,
        message: *const u8,
        id: u64,
    ) -> Option<embercord_features::message_logger::UpdateMetadata> {
        use embercord_features::message_logger::{OptionalSnowflake, UpdateMetadata};
        let fields = unsafe { copy_official_reply_policy(&self.layout, message, id) }?;
        // The reply-policy projection already verified the live author Arc owner.
        let owner = unsafe {
            message
                .add(self.layout.identity.author_owner)
                .cast::<*const u8>()
                .read_unaligned()
        };
        let bot = match unsafe { owner.add(self.bot_offset).read() } {
            0 => false,
            1 => true,
            _ => return None,
        };
        let user_app_owner = self
            .user_install
            .and_then(|lookup| unsafe { lookup.read(message) });
        Some(UpdateMetadata {
            flags: fields.flags,
            author: OptionalSnowflake::Id(std::num::NonZeroU64::new(fields.author)?),
            author_is_bot: bot,
            user_app_owner,
            ..UpdateMetadata::default()
        })
    }
}
pub fn prepare_official_facts_scanned(
    scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    selected: &crate::context_menu_official_locators::SelectedMessage,
    reply: &crate::message_actions::official_locators::Metadata,
) -> Result<PreparedFacts, String> {
    official_facts_locators::locate_scanned(scan, selected, reply).map(PreparedFacts)
}
impl PreparedFacts {
    pub fn official_metadata(&self) -> official_facts_locators::Metadata {
        self.0
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn prepare_deletion(
        &self,
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
        user_install: Option<UserInstallOwner>,
    ) -> Result<DeletionFacts, String> {
        Ok(DeletionFacts {
            layout: self.0,
            bot_offset: official_facts_locators::locate_author_bot(scan, self.0.identity)?,
            user_install,
        })
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn prepare_user_install(
        &self,
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    ) -> Result<UserInstallOwner, String> {
        use official_facts_locators::UserInstallLookup;

        let entry = match official_facts_locators::locate_user_install_lookup(scan, self.0)? {
            UserInstallLookup::Map(address) => {
                // SAFETY: the signed Message fields, map key and native lookup ABI agreed.
                UserInstallEntry::Map(unsafe {
                    std::mem::transmute::<usize, MapInstallLookup>(address)
                })
            }
            UserInstallLookup::Message(address) => UserInstallEntry::Message(address),
        };
        Ok(UserInstallOwner(entry))
    }
    /// # Safety
    /// `message` must be the matching native owned Some(Message), with its
    /// author Arc alive throughout this call. No native code is invoked.
    pub unsafe fn identity(&self, message: *const u8, id: u64) -> Option<Identity> {
        unsafe { copy_official_identity(&self.0, message, id) }
    }
    /// # Safety
    /// Same complete synchronous native Message borrow as `identity`.
    pub unsafe fn reply_policy(&self, message: *const u8, id: u64) -> Option<ReplyPolicy> {
        unsafe { copy_official_reply_policy(&self.0, message, id) }
    }
}
pub fn attach_official_facts_prepared(prepared: PreparedFacts) {
    let _ = OFFICIAL_FACTS.set(prepared.0);
}
/// # Safety
/// `message` is a live Message from the currently selected native profile.
pub unsafe fn identity(message: *const u8, id: u64) -> Option<Identity> {
    if let Some(layout) = OFFICIAL_FACTS.get() {
        return unsafe { copy_official_identity(layout, message, id) };
    }
    unsafe { facts(message, id) }.map(|f| Identity { author: f.author })
}
/// # Safety
/// Same synchronous live Message borrow as `identity`.
pub unsafe fn reply_policy(message: *const u8, id: u64) -> Option<ReplyPolicy> {
    if let Some(layout) = OFFICIAL_FACTS.get() {
        return unsafe { copy_official_reply_policy(layout, message, id) };
    }
    unsafe { facts(message, id) }.map(|f| ReplyPolicy {
        author: f.author,
        kind: f.kind,
        flags: f.flags,
    })
}
unsafe fn copy_official_identity(
    layout: &official_facts_locators::Metadata,
    message: *const u8,
    id: u64,
) -> Option<Identity> {
    if message.is_null() || id == 0 {
        return None;
    }
    // The native Option's niche is tag2; only the initialized Some tags0/1
    // may expose payload. In particular None's uninitialized tail is untouched.
    if unsafe { message.cast::<u32>().read_unaligned() } >= layout.snapshot.none_tag {
        return None;
    }
    let f = layout.identity;
    if unsafe { message.add(f.message_id).cast::<u64>().read_unaligned() } != id
        || unsafe { message.add(f.channel_id).cast::<u64>().read_unaligned() } == 0
    {
        return None;
    }
    let owner = unsafe {
        message
            .add(f.author_owner)
            .cast::<*const u8>()
            .read_unaligned()
    };
    if owner.is_null() {
        return None;
    }
    let author = unsafe { owner.add(f.author_id).cast::<u64>().read_unaligned() };
    (author != 0).then_some(Identity { author })
}
unsafe fn copy_official_reply_policy(
    layout: &official_facts_locators::Metadata,
    message: *const u8,
    id: u64,
) -> Option<ReplyPolicy> {
    let identity = unsafe { copy_official_identity(layout, message, id) }?;
    // Both independent native field schemas and clone prove these scalar loads.
    let kind = unsafe { message.add(layout.kind_offset).read() };
    let flags = unsafe {
        message
            .add(layout.flags_offset)
            .cast::<u64>()
            .read_unaligned()
    };
    Some(ReplyPolicy {
        author: identity.author,
        kind: u16::from(kind),
        flags,
    })
}

#[cfg(test)]
pub(crate) mod official_policy_projection_tests {
    use super::*;
    use std::mem::MaybeUninit;

    fn prepared() -> PreparedFacts {
        use crate::message_actions::official_locators::{FactsLayout, Snapshot};
        PreparedFacts(official_facts_locators::Metadata {
            snapshot: Snapshot {
                abi: crate::message_actions::official_locators::SnapshotAbi::Tuple,
                getter: 0,
                entry: 0,
                clone: 0,
                drop: 0,
                bytes: 0x2b0,
                align: 16,
                none_tag: 2,
                id_match_witness: 0,
            },
            identity: FactsLayout {
                message_id: 0x1e8,
                channel_id: 0x1f0,
                author_owner: 0x1d0,
                author_id: 0x38,
                debug_user: 0,
                serialized_user: 0,
                author_field_witness: 0,
                author_id_witness: 0,
            },
            kind_offset: 0x2ab,
            flags_offset: 0x210,
            debug_fields: 0,
            serialized_fields: 0,
            kind_serializer: 0,
            flags_serializer: 0,
            kind_writer: 0,
            flags_writer: 0,
            kind_number: 0,
            flags_number: 0,
            decimal_pairs: 0,
            kind_witness: 0,
            flags_witness: 0,
        })
    }
    #[test]
    fn inactive_message_and_wrong_identity_do_not_read_payload() {
        let p = prepared();
        let mut message = [MaybeUninit::<u8>::uninit(); 0x2b0];
        let raw = message.as_mut_ptr().cast::<u8>();
        // None initializes just its discriminant, never any payload or author.
        unsafe { raw.cast::<u32>().write_unaligned(2) };
        assert_eq!(unsafe { p.identity(raw, 41) }, None);
        assert_eq!(unsafe { p.reply_policy(raw, 41) }, None);
        unsafe { raw.cast::<u32>().write_unaligned(3) };
        assert_eq!(unsafe { p.reply_policy(raw, 41) }, None);
        // Some with a different ID must stop before channel/author/policy.
        unsafe {
            raw.cast::<u32>().write_unaligned(0);
            raw.add(0x1e8).cast::<u64>().write_unaligned(43);
        }
        assert_eq!(unsafe { p.reply_policy(raw, 41) }, None);
    }
    #[test]
    fn owned_policy_reads_only_initialized_fields_without_retaining_author() {
        let p = prepared();
        let mut message = [MaybeUninit::<u8>::uninit(); 0x2b0];
        let raw = message.as_mut_ptr().cast::<u8>();
        let mut author = [MaybeUninit::<u8>::uninit(); 0x40];
        let owner = author.as_mut_ptr().cast::<u8>();
        // All optional fields and padding deliberately remain uninitialized.
        unsafe {
            raw.cast::<u32>().write_unaligned(1);
            raw.add(0x1e8).cast::<u64>().write_unaligned(41);
            raw.add(0x1f0).cast::<u64>().write_unaligned(7);
            raw.add(0x1d0).cast::<*const u8>().write_unaligned(owner);
            owner.cast::<u64>().write_unaligned(9);
            owner.add(8).cast::<u64>().write_unaligned(3);
            owner.add(0x38).cast::<u64>().write_unaligned(51);
            raw.add(0x2ab).write(19);
            raw.add(0x210).cast::<u64>().write_unaligned((1 << 63) | 64);
        }
        let result = unsafe { p.reply_policy(raw, 41) }.unwrap();
        assert_eq!(
            unsafe { p.identity(raw, 41) },
            Some(Identity { author: 51 })
        );
        unsafe {
            owner.add(0x38).cast::<u64>().write_unaligned(53);
            raw.add(0x2ab).write(0);
            raw.add(0x210).cast::<u64>().write_unaligned(0);
        }
        assert_eq!(
            result,
            ReplyPolicy {
                author: 51,
                kind: 19,
                flags: (1 << 63) | 64
            }
        );
        assert_eq!(unsafe { owner.cast::<u64>().read_unaligned() }, 9);
        assert_eq!(unsafe { owner.add(8).cast::<u64>().read_unaligned() }, 3);
        unsafe {
            raw.add(0x1d0)
                .cast::<*const u8>()
                .write_unaligned(std::ptr::null());
        }
        assert_eq!(unsafe { p.identity(raw, 41) }, None);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn projected_owner(
        user: Option<u64>,
        available: bool,
    ) -> embercord_features::message_logger::UpdateMetadata {
        use official_facts_locators::{AUTHORIZING_INTEGRATION_OWNERS, INTERACTION_METADATA};
        // This local map has a guild owner at index 0 and a user owner at 1.
        unsafe extern "C" fn lookup(map: *const u8, key: *const u8) -> *const u64 {
            let index = match unsafe { key.read() } {
                b'0' => 0,
                b'1' => 1,
                _ => return std::ptr::null(),
            };
            let slot = unsafe { map.cast::<u64>().add(index) };
            if unsafe { slot.read_unaligned() } == u64::MAX {
                return std::ptr::null();
            }
            slot
        }
        let facts = DeletionFacts {
            layout: prepared().0,
            bot_offset: 0x92,
            user_install: available.then_some(UserInstallOwner(UserInstallEntry::Map(lookup))),
        };
        let mut message = [0u8; 0x2b0];
        let mut author = [0u8; 0x93];
        let mut interaction = [0u8; AUTHORIZING_INTEGRATION_OWNERS + 16];
        let raw = message.as_mut_ptr();
        let id = facts.layout.identity;
        // All field owners stay local to this copy. No host code runs.
        unsafe {
            raw.add(id.message_id).cast::<u64>().write_unaligned(41);
            raw.add(id.channel_id).cast::<u64>().write_unaligned(17);
            author
                .as_mut_ptr()
                .add(id.author_id)
                .cast::<u64>()
                .write_unaligned(51);
            raw.add(id.author_owner)
                .cast::<*const u8>()
                .write_unaligned(author.as_ptr());
            if let Some(user) = user {
                let table = interaction
                    .as_mut_ptr()
                    .add(AUTHORIZING_INTEGRATION_OWNERS)
                    .cast::<u64>();
                table.write_unaligned(23);
                table.add(1).write_unaligned(user);
                raw.add(INTERACTION_METADATA)
                    .cast::<*const u8>()
                    .write_unaligned(interaction.as_ptr());
            }
            facts.copy(raw, 41).unwrap()
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn current_user_install_reads_only_the_present_register_result() {
        #[unsafe(naked)]
        unsafe extern "C" fn fixture() {
            std::arch::naked_asm!("mov rax, [rcx]", "mov rdx, [rcx+8]", "ret");
        }

        let owner = UserInstallOwner(UserInstallEntry::Message(fixture as *const () as usize));
        for (result, expected) in [
            ([1u64, 53], Some(53)),
            ([0, 53], None),
            ([3, 53], None),
            ([1, 0], None),
        ] {
            let result = unsafe { owner.read(result.as_ptr().cast()) };
            assert_eq!(result.map(std::num::NonZeroU64::get), expected);
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn older_deletion_copies_only_the_user_install_owner() {
        for (user, available, expected) in [
            (Some(42), true, Some(42)),
            (Some(0), true, None),
            (Some(u64::MAX), true, None),
            (None, true, None),
            (Some(42), false, None),
        ] {
            let copied = projected_owner(user, available);
            assert_eq!(
                copied.user_app_owner.map(std::num::NonZeroU64::get),
                expected
            );
        }
    }
}
#[derive(Serialize, Deserialize)]
enum Profile {
    Legacy(desktop::MessageJson),
    Official(official_locators::Metadata),
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared(Profile);
pub fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    desktop::message_json(image).map(|metadata| Prepared(Profile::Legacy(metadata)))
}
/// Additive content-only service. The caller supplies the independently proved
/// shared Message owner profile; no native serializer or hook is installed.
pub fn prepare_official_scanned(
    scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    selected: &crate::context_menu_official_locators::SelectedMessage,
) -> Result<Prepared, String> {
    official_locators::locate_scanned(scan, selected)
        .map(|metadata| Prepared(Profile::Official(metadata)))
}
pub fn official_ready() -> bool {
    OFFICIAL.get().is_some()
}
impl Prepared {
    /// Copy source content from a live Message of this separately prepared current profile.
    /// # Safety
    /// `message` remains a complete current Some(Message), with its native owners alive for
    /// this synchronous call. The result owns every byte; no native serializer is invoked.
    pub unsafe fn copy_content(&self, message: *const u8, id: u64) -> Option<String> {
        match &self.0 {
            Profile::Official(layout) => unsafe { copy_official_content(layout, message, id) },
            Profile::Legacy(_) => None,
        }
    }
    pub fn official_metadata(&self) -> Option<official_locators::Metadata> {
        match self.0 {
            Profile::Official(metadata) => Some(metadata),
            Profile::Legacy(_) => None,
        }
    }
}
pub fn attach_prepared(prepared: Prepared) {
    match prepared.0 {
        Profile::Official(metadata) => {
            let _ = OFFICIAL.set(metadata);
        }
        Profile::Legacy(found) => {
            // SAFETY: both legacy native signatures are shape-checked by its locator.
            let _ = FUNCTIONS.set(unsafe {
                (
                    std::mem::transmute::<usize, ToValue>(found.to_value),
                    std::mem::transmute::<usize, Drop>(found.drop_value),
                )
            });
        }
    }
}
pub fn install(image: &Image<'static>) {
    match prepare(image) {
        Ok(prepared) => attach_prepared(prepared),
        Err(error) => log::warn!("native message content unavailable: {error}"),
    }
}
fn peek(at: *const u8, len: usize) -> Option<Vec<u8>> {
    x86::read_memory(at as usize, len).filter(|v| v.len() == len)
}
fn word(at: *const u8) -> Option<u64> {
    Some(u64::from_le_bytes(peek(at, 8)?.try_into().ok()?))
}
fn vector(at: *const u8) -> Option<(*const u8, usize)> {
    let bytes = peek(at, 24)?;
    let field = |n: usize| u64::from_le_bytes(bytes[n * 8..n * 8 + 8].try_into().unwrap_or([0; 8]));
    let (cap, pointer, len) = (field(0), field(1), field(2));
    if cap >= NICHE || len > cap || (pointer == 0 && len != 0) {
        return None;
    }
    Some((pointer as *const u8, usize::try_from(len).ok()?))
}
fn text(at: *const u8) -> Option<String> {
    let (pointer, len) = vector(at)?;
    if len == 0 {
        return Some(String::new());
    }
    String::from_utf8(peek(pointer, len)?).ok()
}
fn first_is_id(value: *const u8, bucket: Bucket, id: &str) -> bool {
    if word(value).is_none_or(|tag| tag >= NICHE) {
        return false;
    }
    let Some((entries, len)) = vector(value) else {
        return false;
    };
    len > 0
        && text(entries.wrapping_add(bucket.key)).as_deref() == Some("id")
        && word(entries.wrapping_add(bucket.value)) == Some(NICHE + 3)
        && text(entries.wrapping_add(bucket.value + 8)).as_deref() == Some(id)
}
fn decode_bucket(value: *const u8, id: &str) -> Option<Bucket> {
    [(8, 32), (80, 8), (0, 32), (0, 24), (80, 0), (72, 0)]
        .into_iter()
        .map(|(key, value)| Bucket { key, value })
        .find(|&bucket| first_is_id(value, bucket, id))
}
fn property(value: *const u8, key: &str, bucket: Bucket) -> Option<*const u8> {
    if word(value)? >= NICHE {
        return None;
    }
    let (entries, len) = vector(value)?;
    for index in 0..len {
        let offset = index.checked_mul(BUCKET_BYTES)?;
        let entry = entries.wrapping_add(offset);
        if text(entry.wrapping_add(bucket.key)).as_deref() == Some(key) {
            return Some(entry.wrapping_add(bucket.value));
        }
    }
    None
}
fn string_value(value: *const u8) -> Option<String> {
    (word(value) == Some(NICHE + 3))
        .then(|| text(value.wrapping_add(8)))
        .flatten()
}
fn unsigned(value: *const u8) -> Option<u64> {
    if word(value) != Some(NICHE + 2) || peek(value.wrapping_add(8), 1)?.first() != Some(&0) {
        return None;
    }
    word(value.wrapping_add(16))
}
fn snowflake(value: *const u8) -> Option<u64> {
    string_value(value)?.parse().ok()
}
/// Read original message policy fields without converting/caching the entire message or its text.
/// # Safety
/// `message` must be a live native Message with this ID for the complete call.
pub unsafe fn facts(message: *const u8, id: u64) -> Option<Facts> {
    // The official profile proves only borrowed content, never a complete Value.
    if official_ready() || OFFICIAL_FACTS.get().is_some() {
        return None;
    }
    let &(serialize, drop) = FUNCTIONS.get()?;
    let mut slot: Slot = [0; 16];
    // SAFETY: same validated serializer/buffer as content(); the matching native drop frees the Value.
    unsafe { serialize(&raw mut slot, message) };
    if slot[0] > LAST_TAG {
        return None;
    }
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let value = slot.as_ptr().cast::<u8>();
        let id = id.to_string();
        let bucket = BUCKET
            .get()
            .copied()
            .or_else(|| decode_bucket(value, &id).map(|v| *BUCKET.get_or_init(|| v)))?;
        if !first_is_id(value, bucket, &id) {
            return None;
        }
        let author = property(value, "author", bucket)
            .and_then(|v| property(v, "id", bucket))
            .and_then(snowflake)?;
        let guild = property(value, "guild_id", bucket).and_then(snowflake);
        let kind = u16::try_from(unsigned(property(value, "type", bucket)?)?).ok()?;
        let flags = unsigned(property(value, "flags", bucket)?)?;
        let user_app_owner = property(value, "interaction_metadata", bucket)
            .and_then(|v| property(v, "authorizing_integration_owners", bucket))
            .and_then(|v| property(v, "1", bucket))
            .and_then(snowflake);
        Some(Facts {
            author,
            guild,
            kind,
            flags,
            user_app_owner,
        })
    }))
    .ok()
    .flatten();
    // SAFETY: no returned field borrows the serialized native Value.
    unsafe { drop(&raw mut slot) };
    result
}
/// Copies only this menu's selected message content; nothing is persisted or logged.
/// # Safety
/// `message` must remain a live native Message throughout this call, and `id` must be its ID.
pub unsafe fn content(message: *const u8, id: u64) -> Option<String> {
    if let Some(layout) = OFFICIAL.get() {
        // SAFETY: same synchronous live Message borrow required by this API.
        return unsafe { copy_official_content(layout, message, id) };
    }
    let &(serialize, drop) = FUNCTIONS.get()?;
    let mut slot: Slot = [0; 16];
    // SAFETY: the native serializer reads a live Message into a sufficiently large Result buffer.
    unsafe { serialize(&raw mut slot, message) };
    if slot[0] > LAST_TAG {
        return None;
    }
    let content = panic::catch_unwind(AssertUnwindSafe(|| {
        let value = slot.as_ptr().cast::<u8>();
        let id = id.to_string();
        let bucket = BUCKET
            .get()
            .copied()
            .or_else(|| decode_bucket(value, &id).map(|v| *BUCKET.get_or_init(|| v)))?;
        if !first_is_id(value, bucket, &id) {
            return None;
        }
        property(value, "content", bucket).and_then(string_value)
    }))
    .ok()
    .flatten();
    // SAFETY: the native drop glue frees the Ok(Value) allocated by the matching serializer.
    unsafe { drop(&raw mut slot) };
    content
}

/// Copies active scalar fields and initialized str bytes only. No whole native
/// Message/enum is viewed as an initialized byte array and no native code runs.
unsafe fn copy_official_content(
    layout: &official_locators::Metadata,
    message: *const u8,
    id: u64,
) -> Option<String> {
    if message.is_null() || id == 0 {
        return None;
    }
    // SAFETY: caller keeps this immutable native Message and its Arc alive for
    // the entire synchronous call. The IDs are checked before copying text.
    let identity = unsafe { word(message.add(layout.message_id_offset))? };
    if identity != id {
        return None;
    }
    let (owner, len) = unsafe {
        (
            word(message.add(layout.content_owner_offset))?,
            word(message.add(layout.content_length_offset))?,
        )
    };
    if owner == 0 {
        return None;
    }
    let len = usize::try_from(len).ok()?;
    // A corrupted length must not request an unbounded allocation. This is a
    // local copy budget, not an inferred native Message/string layout limit.
    if len > 16 * 1024 * 1024 {
        return None;
    }
    let start = usize::try_from(owner)
        .ok()?
        .checked_add(layout.content_data_offset)?;
    start.checked_add(len)?;
    if len == 0 {
        return Some(String::new());
    }
    String::from_utf8(peek(start as *const u8, len)?).ok()
}

#[cfg(test)]
mod official_tests {
    use super::*;
    #[test]
    fn borrowed_content_is_an_owned_copy_and_refuses_a_different_message_id() {
        #[repr(C)]
        struct ArcText {
            strong: usize,
            weak: usize,
            data: [u8; 22],
        }
        #[repr(C)]
        struct Message {
            id: u64,
            owner: *const ArcText,
            len: usize,
        }
        let mut text = Box::new(ArcText {
            strong: 1,
            weak: 1,
            data: *b"https://example.test/a",
        });
        let message = Message {
            id: 41,
            owner: &raw const *text,
            len: text.data.len(),
        };
        let layout = official_locators::Metadata {
            message_id_offset: 0,
            content_owner_offset: 8,
            content_length_offset: 16,
            content_data_offset: 16,
            debug_fields: 0,
            debug_content_vtable: 0,
            debug_redactor: 0,
            serialized_fields: 0,
            serialized_content: 0,
            string_writer: 0,
            message_clone: 0,
            message_drop: 0,
            content_drop: None,
            content_free: 0,
            content_field_witness: 0,
        };
        let message = (&raw const message).cast::<u8>();
        // SAFETY: this test owns initialized scalar fields and string bytes;
        // these read-only copies never invoke a Discord/native serializer.
        let copied = unsafe { copy_official_content(&layout, message, 41) }.expect("content");
        assert!(unsafe { copy_official_content(&layout, message, 43) }.is_none());
        text.data[0] = b'X';
        assert_eq!(copied, "https://example.test/a");
        assert_eq!((text.strong, text.weak), (1, 1));
    }
}

