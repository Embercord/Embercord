//! The edit history rules are derived from Vencord's GPL-3.0-or-later MessageLogger.
//! See THIRD_PARTY_NOTICES.md. This state is owned by its authenticated cache session.

pub mod media;
pub mod sender;
pub mod spoilers;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    num::NonZeroU64,
    ops::Bound::{Excluded, Included},
    sync::Arc,
};

const EPHEMERAL: u64 = 64;
const VENBOT_USER_ID: u64 = 1017176847865352332;
const SUPPORT_CATEGORY_ID: u64 = 1108135649699180705;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageKey {
    channel: NonZeroU64,
    message: NonZeroU64,
}

impl MessageKey {
    pub fn new(channel: u64, message: u64) -> Option<Self> {
        Some(Self {
            channel: NonZeroU64::new(channel)?,
            message: NonZeroU64::new(message)?,
        })
    }

    pub fn channel(self) -> NonZeroU64 {
        self.channel
    }

    pub fn message(self) -> NonZeroU64 {
        self.message
    }
}

#[derive(Clone)]
pub struct Edit {
    pub timestamp_ms: i64,
    pub previous_content: String,
}

/// Distinguishes the two values Vencord coerces separately inside `String.includes`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum OptionalSnowflake {
    #[default]
    Missing,
    Null,
    Id(NonZeroU64),
}

impl OptionalSnowflake {
    fn is_ignored_by(self, pattern: &str) -> bool {
        if pattern.is_empty() {
            return false;
        }
        match self {
            Self::Missing => pattern.contains("undefined"),
            Self::Null => pattern.contains("null"),
            Self::Id(id) => pattern.contains(&id.to_string()),
        }
    }
}

pub struct EditOptions<'a> {
    pub log_edits: bool,
    pub ignore_bots: bool,
    pub ignore_self: bool,
    pub ignore_users: &'a str,
    pub ignore_channels: &'a str,
    pub ignore_guilds: &'a str,
}

impl Default for EditOptions<'_> {
    fn default() -> Self {
        Self {
            log_edits: true,
            ignore_bots: true,
            ignore_self: false,
            ignore_users: "",
            ignore_channels: "",
            ignore_guilds: "",
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct UpdateMetadata {
    pub flags: u64,
    pub author: OptionalSnowflake,
    pub author_is_bot: bool,
    pub user_app_owner: Option<NonZeroU64>,
    pub parent: OptionalSnowflake,
    pub guild: OptionalSnowflake,
}

#[derive(Clone, Copy, Default)]
pub struct ChannelContext {
    pub parent: OptionalSnowflake,
    pub guild: OptionalSnowflake,
}

pub struct MessageEdit<'a> {
    pub key: MessageKey,
    pub previous_content: &'a str,
    pub incoming_content: Option<&'a str>,
    pub edited_at_ms: Option<i64>,
    pub metadata: UpdateMetadata,
}

impl MessageEdit<'_> {
    fn should_ignore(&self, options: &EditOptions<'_>, account: NonZeroU64) -> bool {
        !options.log_edits || self.metadata.ignored(self.key, options, account)
    }
}

impl UpdateMetadata {
    /// Prefer the current channel over attributes saved when the message first arrived.
    pub fn with_channel(mut self, channel: ChannelContext) -> Self {
        if channel.parent != OptionalSnowflake::Missing {
            self.parent = channel.parent;
        }
        if channel.guild != OptionalSnowflake::Missing {
            self.guild = channel.guild;
        }
        self
    }

    /// Gateway updates may omit author and channel fields that are known from the original message.
    pub fn with_missing_from(mut self, known: Self) -> Self {
        self.flags |= known.flags & EPHEMERAL;
        if self.author == OptionalSnowflake::Missing {
            self.author = known.author;
        }
        if self.author == known.author {
            self.author_is_bot |= known.author_is_bot;
        }
        if self.parent == OptionalSnowflake::Missing {
            self.parent = known.parent;
        }
        if self.guild == OptionalSnowflake::Missing {
            self.guild = known.guild;
        }
        self
    }

    pub fn is_ephemeral(self) -> bool {
        self.flags & EPHEMERAL != 0
    }

    pub fn eligible_for_deletion(
        self,
        key: MessageKey,
        options: &EditOptions<'_>,
        account: NonZeroU64,
    ) -> bool {
        !self.ignored(key, options, account)
    }

    fn ignored(&self, key: MessageKey, options: &EditOptions<'_>, account: NonZeroU64) -> bool {
        self.flags & EPHEMERAL != 0
            || (options.ignore_bots && self.author_is_bot)
            || (options.ignore_self && self.author == OptionalSnowflake::Id(account))
            || self.author.is_ignored_by(options.ignore_users)
            || OptionalSnowflake::Id(key.channel).is_ignored_by(options.ignore_channels)
            || self.parent.is_ignored_by(options.ignore_channels)
            || self.guild.is_ignored_by(options.ignore_guilds)
            || matches!(
                (self.author, self.parent),
                (OptionalSnowflake::Id(author), OptionalSnowflake::Id(parent))
                    if author.get() == VENBOT_USER_ID && parent.get() == SUPPORT_CATEGORY_ID
            )
    }
}

/// A pending action can remember its session without retaining its history or account ID.
#[derive(Clone)]
pub struct HistorySession(Arc<()>);

/// Keeps only prior revisions. Ordinary messages and their current content remain with the host.
#[derive(Default)]
pub struct EditHistory {
    account: Option<(NonZeroU64, HistorySession)>,
    records: BTreeMap<MessageKey, Vec<Edit>>,
}

impl EditHistory {
    /// Call on the authoritative account lifecycle event, before presenting the new session.
    /// `None` clears the log at logout. An authenticated reconnect can keep the same session.
    pub fn bind_account(&mut self, account: Option<NonZeroU64>) -> Option<HistorySession> {
        if let Some((previous, session)) = &self.account {
            if account == Some(*previous) {
                return Some(session.clone());
            }
        }
        self.records = BTreeMap::new();
        self.account = account.map(|account| (account, HistorySession(Arc::new(()))));
        self.account.as_ref().map(|(_, session)| session.clone())
    }

    fn current_account(&self, session: &HistorySession) -> Option<NonZeroU64> {
        self.account
            .as_ref()
            .filter(|(_, current)| Arc::ptr_eq(&current.0, &session.0))
            .map(|(account, _)| *account)
    }

    /// The caller proves canonical ownership and supplies the source event's initialized fields.
    /// An absent incoming content field differs from a cached string in Vencord's comparison.
    pub fn record_edit(
        &mut self,
        session: &HistorySession,
        options: &EditOptions<'_>,
        edit: MessageEdit<'_>,
    ) -> bool {
        let (Some(account), Some(timestamp_ms)) =
            (self.current_account(session), edit.edited_at_ms)
        else {
            return false;
        };
        if edit.incoming_content == Some(edit.previous_content)
            || edit.should_ignore(options, account)
        {
            return false;
        }
        self.records.entry(edit.key).or_default().push(Edit {
            timestamp_ms,
            previous_content: edit.previous_content.to_owned(),
        });
        true
    }

    pub fn edits(&self, session: &HistorySession, key: MessageKey) -> &[Edit] {
        if self.current_account(session).is_none() {
            return &[];
        }
        self.records.get(&key).map_or(&[], Vec::as_slice)
    }

    pub fn clear(&mut self, session: &HistorySession, key: MessageKey) -> bool {
        self.current_account(session).is_some() && self.records.remove(&key).is_some()
    }
}

pub struct IncomingEdit {
    pub key: MessageKey,
    pub content: Option<String>,
    pub edited_at_ms: Option<i64>,
    pub metadata: UpdateMetadata,
}

pub struct LoggedMessage<'a> {
    pub content: &'a str,
    pub deleted: bool,
    pub origin: VersionOrigin,
    pub edits: &'a [Edit],
    pub attachments: &'a [Attachment],
}

/// The current edited marker is independent of the first version we saw.
/// A pre-update snapshot without a time must not inherit the incoming edit's time.
#[derive(Clone, Copy, Default)]
pub struct VersionOrigin {
    pub original_ms: Option<i64>,
    pub first_ms: Option<i64>,
    pub edited_ms: Option<i64>,
}

impl VersionOrigin {
    pub fn from_message(original_ms: Option<i64>, edited_ms: Option<i64>) -> Self {
        Self {
            original_ms,
            first_ms: edited_ms.or(original_ms),
            edited_ms,
        }
    }

    pub fn unavailable_original(self) -> Option<i64> {
        let first = self.first_ms?;
        self.original_ms.filter(|original| *original != first)
    }
}

/// An owned gateway attachment. Preserve fields outside MessageLogger's projection.
pub struct Attachment {
    pub id: NonZeroU64,
    pub fields: serde_json::Value,
    pub deleted: bool,
}

struct ReceivedMessage {
    content: String,
    origin: VersionOrigin,
    deletion_metadata: Option<UpdateMetadata>,
    // These facts are only used by edit capture, including removed files.
    edit_filter_author: Option<EditFilterAuthor>,
    edit_filter_channel: ChannelContext,
    // Keep the original display scope separate from mutable deletion-filter context.
    sender_guild: OptionalSnowflake,
    sender_after_ms: Option<i64>,
    sender: Option<Arc<sender::Presentation>>,
    // Only on a first observed edit with no cached original. Never an
    // authority source. The next edit or a real create discards it.
    pending_sender: Option<Box<UnconfirmedSender>>,
    deleted: bool,
    attachments_known: bool,
}

#[derive(Clone, Copy)]
struct EditFilterAuthor {
    id: NonZeroU64,
    is_bot: bool,
}

struct UnconfirmedSender {
    wire: UpdateMetadata,
    display: sender::Presentation,
}

impl ReceivedMessage {
    fn new(
        content: String,
        deletion_metadata: Option<UpdateMetadata>,
        origin: VersionOrigin,
    ) -> Self {
        Self {
            content,
            origin,
            deletion_metadata,
            edit_filter_author: None,
            edit_filter_channel: ChannelContext::default(),
            sender_guild: deletion_metadata.map_or(OptionalSnowflake::Missing, |m| m.guild),
            sender_after_ms: origin.original_ms.max(origin.edited_ms),
            sender: None,
            pending_sender: None,
            deleted: false,
            attachments_known: false,
        }
    }

    fn remember_edit_author(&mut self, author: OptionalSnowflake, is_bot: bool) {
        if let OptionalSnowflake::Id(id) = author {
            self.edit_filter_author = Some(EditFilterAuthor { id, is_bot });
        }
    }

    fn remember_edit_channel(&mut self, metadata: UpdateMetadata) {
        if metadata.parent != OptionalSnowflake::Missing {
            self.edit_filter_channel.parent = metadata.parent;
        }
        if metadata.guild != OptionalSnowflake::Missing {
            self.edit_filter_channel.guild = metadata.guild;
        }
    }

    fn edit_filter_metadata(&self, metadata: UpdateMetadata) -> UpdateMetadata {
        let mut known = UpdateMetadata {
            parent: self.edit_filter_channel.parent,
            guild: self.edit_filter_channel.guild,
            ..UpdateMetadata::default()
        };
        if let Some(author) = self.edit_filter_author {
            known.author = OptionalSnowflake::Id(author.id);
            known.author_is_bot = author.is_bot;
        }
        metadata.with_missing_from(known)
    }

    fn accepts_sender(
        &self,
        author: NonZeroU64,
        name: Option<&str>,
        avatar: Option<&sender::Asset>,
    ) -> bool {
        let guild = match self.sender_guild {
            OptionalSnowflake::Id(guild) => Some(guild),
            _ => None,
        };
        name.map_or(self.sender.is_some(), valid_author_label)
            && sender::Asset::matches_avatar(avatar, author, guild)
    }
}

/// Identifies one uninterrupted span of history for a key inside its
/// account session. No message content, timestamps or tombstones are kept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryId(NonZeroU64);

#[derive(Default)]
struct LoggedIndex {
    entries: BTreeMap<MessageKey, Option<HistoryId>>,
    last: u64,
}

impl LoggedIndex {
    fn insert(&mut self, key: MessageKey) {
        self.entries.entry(key).or_insert_with(|| {
            // Exhaustion must never make an old control valid again.
            self.last = self.last.checked_add(1)?;
            NonZeroU64::new(self.last).map(HistoryId)
        });
    }

    fn remove(&mut self, key: &MessageKey) -> bool {
        self.entries.remove(key).is_some()
    }
}

struct AccountHistory {
    current: HashMap<MessageKey, ReceivedMessage>,
    attachments: HashMap<MessageKey, Vec<Attachment>>,
    logged: LoggedIndex,
    retained: BTreeSet<MessageKey>,
    edits: EditHistory,
    session: HistorySession,
}

impl AccountHistory {
    // Both indexes sort by channel first. Menu construction only visits
    // messages with history, including attachment-only edits.
    fn logged_keys(&self, channel: NonZeroU64) -> impl Iterator<Item = MessageKey> + '_ {
        let bounds = MessageKey {
            channel,
            message: NonZeroU64::MIN,
        }..=MessageKey {
            channel,
            message: NonZeroU64::MAX,
        };
        self.logged.entries.range(bounds).map(|(&key, _)| key)
    }
}

/// One process-owned cache of messages delivered to the client. Channel navigation
/// never changes its lifetime. The native caller must supply a verified account for
/// every event or read. The caller expires partitions on a verified session transition.
#[derive(Default)]
pub struct ProcessHistory {
    accounts: HashMap<NonZeroU64, AccountHistory>,
}

impl ProcessHistory {
    /// Discard all other partitions after the host verifies an account change.
    /// A reconnect to the current account leaves its accepted baselines intact.
    pub fn retain_account(&mut self, account: NonZeroU64) {
        self.accounts.retain(|owner, _| *owner == account);
    }

    fn account(&mut self, account: NonZeroU64) -> &mut AccountHistory {
        self.accounts.entry(account).or_insert_with(|| {
            let mut edits = EditHistory::default();
            let session = edits.bind_account(Some(account)).unwrap();
            AccountHistory {
                current: HashMap::new(),
                attachments: HashMap::new(),
                logged: LoggedIndex::default(),
                retained: BTreeSet::new(),
                edits,
                session,
            }
        })
    }

    /// Full message data from an accepted create or an independent native snapshot.
    /// A replayed create or later cache read cannot replace an already observed version.
    pub fn receive(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        content: String,
        metadata: UpdateMetadata,
    ) -> bool {
        self.receive_version(
            account,
            key,
            content,
            Some(metadata),
            VersionOrigin::default(),
        )
    }

    /// An update can supply an edit baseline without proving the original message's
    /// author and flags. Deletion policy needs a complete create or native snapshot.
    pub fn seed_edit_baseline(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        content: String,
    ) -> bool {
        self.receive_version(account, key, content, None, VersionOrigin::default())
    }

    /// Only the first accepted version establishes the timeline. A replay can
    /// complete author metadata but must never re-date a previously known edit.
    pub fn receive_version(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        content: String,
        deletion_metadata: Option<UpdateMetadata>,
        origin: VersionOrigin,
    ) -> bool {
        if deletion_metadata.is_some_and(|metadata| metadata.is_ephemeral()) {
            return false;
        }
        let account = self.account(account);
        match account.current.entry(key) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(ReceivedMessage::new(content, deletion_metadata, origin));
                true
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                // A late create can fill missing facts while the latest accepted
                // version and any separately captured edits remain unchanged.
                let row = slot.get_mut();
                row.pending_sender = None;
                if !row.deleted
                    && row.deletion_metadata.is_none()
                    && let Some(metadata) = deletion_metadata
                {
                    row.deletion_metadata = Some(metadata);
                    row.sender_guild = metadata.guild;
                }
                false
            }
        }
    }

    /// Keep a presentation label only on the accepted baseline that supplied its author.
    /// This is never an identity or permission source and has no separate cache lifetime.
    pub fn remember_author_label(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        author: NonZeroU64,
        label: &str,
    ) -> bool {
        self.remember_sender(account, key, author, sender::Presentation::named(label))
    }

    pub fn remember_sender(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        author: NonZeroU64,
        presentation: sender::Presentation,
    ) -> bool {
        let Some(row) = self.sender_row(account, key, author) else {
            return false;
        };
        if row.sender.is_some()
            || !row.accepts_sender(
                author,
                Some(&presentation.name),
                presentation.avatar.as_ref(),
            )
        {
            return false;
        }
        row.sender = Some(Arc::new(presentation));
        true
    }

    /// Called only when an eligible accepted create establishes the baseline's authority.
    /// Complete the original instant independently of the already observed edit timeline.
    pub fn remember_create_display(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        author: NonZeroU64,
        original_ms: Option<i64>,
        presentation: Option<sender::Presentation>,
    ) {
        if let Some(row) = self.sender_row(account, key, author)
            && row.origin.original_ms.is_none()
        {
            row.origin.original_ms = original_ms;
            row.sender_after_ms = row.sender_after_ms.max(original_ms);
        }
        if let Some(presentation) = presentation {
            self.remember_sender(account, key, author, presentation);
        }
    }

    /// A matching accepted update can add display fields to an authoritative row. It cannot
    /// establish ownership, replace existing display fields, or revive a deleted message.
    pub fn remember_update_sender(
        &mut self,
        account: NonZeroU64,
        edit: &IncomingEdit,
        options: &EditOptions<'_>,
        update: sender::Update,
    ) -> bool {
        let key = edit.key;
        let metadata = edit.metadata;
        let OptionalSnowflake::Id(author) = metadata.author else {
            return false;
        };
        let Some(row) = self.sender_row(account, key, author) else {
            return false;
        };
        let Some(known) = row.deletion_metadata else {
            return false;
        };
        // A DM create can omit guild_id. Only an explicit no-guild channel
        // observation can complete that scope. Absence alone proves nothing.
        let same_channel_kind = match row.sender_guild {
            OptionalSnowflake::Missing => {
                metadata.guild == OptionalSnowflake::Null
                    && !matches!(known.guild, OptionalSnowflake::Id(_))
            }
            original => metadata.guild == original,
        };
        if !same_channel_kind
            || !edit
                .edited_at_ms
                .zip(row.sender_after_ms)
                .is_some_and(|(edit, after)| edit > after)
            || (metadata.user_app_owner.is_some()
                && metadata.user_app_owner != known.user_app_owner)
            || !known.eligible_for_deletion(key, options, account)
            || !metadata
                .with_missing_from(known)
                .eligible_for_deletion(key, options, account)
            || !row.accepts_sender(author, update.name.as_deref(), update.avatar.as_ref())
        {
            return false;
        }
        row.sender_guild = metadata.guild;
        let Some(existing) = row.sender.as_mut() else {
            let Some(presentation) = update.into_presentation() else {
                return false;
            };
            row.sender = Some(Arc::new(presentation));
            return true;
        };
        let Some(existing) = Arc::get_mut(existing) else {
            return false;
        };
        existing.fill_artwork(update)
    }

    /// A named edit observed before the host cached the message. Keep the
    /// display data on that exact version until the pre-removal read. It
    /// cannot authorize retention, actions or a download.
    pub fn defer_first_sender(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        wire: UpdateMetadata,
        sent_ms: i64,
        display: sender::Presentation,
    ) {
        let Some(row) = self
            .accounts
            .get_mut(&account)
            .and_then(|state| state.current.get_mut(&key))
        else {
            return;
        };
        if !row.deleted
            && row.deletion_metadata.is_none()
            && row.pending_sender.is_none()
            && matches!(wire.author, OptionalSnowflake::Id(_))
            && wire.guild != OptionalSnowflake::Missing
            && !wire.is_ephemeral()
            && row.origin.edited_ms.is_some_and(|time| time > sent_ms)
            && row.origin.first_ms == row.origin.edited_ms
        {
            row.pending_sender = Some(Box::new(UnconfirmedSender { wire, display }));
        }
    }

    fn sender_row(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        author: NonZeroU64,
    ) -> Option<&mut ReceivedMessage> {
        let row = self.accounts.get_mut(&account)?.current.get_mut(&key)?;
        (!row.deleted
            && row.deletion_metadata.map(|metadata| metadata.author)
                == Some(OptionalSnowflake::Id(author)))
        .then_some(row)
    }

    pub fn retained_author_label(&self, account: NonZeroU64, key: MessageKey) -> Option<&str> {
        self.retained_sender(account, key)
            .map(|sender| sender.name.as_ref())
    }

    pub fn retained_sender(
        &self,
        account: NonZeroU64,
        key: MessageKey,
    ) -> Option<&Arc<sender::Presentation>> {
        let row = self.accounts.get(&account)?.current.get(&key)?;
        row.deleted.then_some(row.sender.as_ref()).flatten()
    }

    /// Process accepted updates in native delivery order, including ones whose channel
    /// has never rendered. A first observation supplies a baseline for later events.
    pub fn edit(
        &mut self,
        account: NonZeroU64,
        options: &EditOptions<'_>,
        edit: IncomingEdit,
    ) -> bool {
        self.edit_with_original_time(account, options, edit, None)
    }

    pub fn edit_with_original_time(
        &mut self,
        account: NonZeroU64,
        options: &EditOptions<'_>,
        edit: IncomingEdit,
        original_ms: Option<i64>,
    ) -> bool {
        let cached = self.accounts.get_mut(&account).and_then(|state| {
            state
                .current
                .get_mut(&edit.key)
                .map(|row| (row, &mut state.edits, &state.session, &mut state.logged))
        });
        let Some((prior, history, session, logged)) = cached else {
            if edit.metadata.flags & EPHEMERAL == 0
                && let Some(content) = edit.content
            {
                let mut row = ReceivedMessage::new(
                    content,
                    None,
                    VersionOrigin::from_message(original_ms, edit.edited_at_ms),
                );
                row.remember_edit_author(edit.metadata.author, edit.metadata.author_is_bot);
                row.remember_edit_channel(edit.metadata);
                self.account(account).current.insert(edit.key, row);
            }
            return false;
        };
        prior.pending_sender = None;
        if prior.deleted || edit.metadata.flags & EPHEMERAL != 0 {
            return false;
        }
        if prior.origin.original_ms.is_none() {
            prior.origin.original_ms = original_ms;
        }
        // A current message can already be edited before logging starts.
        // Keep only the latest accepted marker time, including updates whose
        // previous text the logger settings excluded. Omitted times are inert.
        if edit.edited_at_ms.is_some() {
            prior.origin.edited_ms = edit.edited_at_ms;
        }
        // Presentation backfill needs evidence of a newer event even when normal history
        // records accepted events in delivery order.
        prior.sender_after_ms = prior
            .sender_after_ms
            .max(edit.edited_at_ms)
            .max(original_ms);
        let metadata = prior
            .deletion_metadata
            .as_mut()
            .map_or(edit.metadata, |known| {
                *known = known.with_channel(ChannelContext {
                    parent: edit.metadata.parent,
                    guild: edit.metadata.guild,
                });
                edit.metadata.with_missing_from(*known)
            });
        prior.remember_edit_channel(edit.metadata);
        let metadata = prior.edit_filter_metadata(metadata);
        prior.remember_edit_author(edit.metadata.author, metadata.author_is_bot);
        let recorded = history.record_edit(
            session,
            options,
            MessageEdit {
                key: edit.key,
                previous_content: &prior.content,
                incoming_content: edit.content.as_deref(),
                edited_at_ms: edit.edited_at_ms,
                metadata,
            },
        );
        if let Some(content) = edit.content {
            prior.content = content;
        }
        if recorded {
            logged.insert(edit.key);
        }
        recorded
    }

    /// Only call for the first known version or a separately verified native snapshot.
    pub fn remember_attachments(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        attachments: Vec<Attachment>,
    ) -> bool {
        let Some(state) = self.accounts.get_mut(&account) else {
            return false;
        };
        let Some(row) = state.current.get_mut(&key) else {
            return false;
        };
        if row.deleted || row.attachments_known {
            return false;
        }
        row.attachments_known = true;
        if !attachments.is_empty() {
            state.attachments.insert(key, attachments);
        }
        true
    }

    pub fn needs_attachment_snapshot(&self, account: NonZeroU64, key: MessageKey) -> bool {
        self.accounts
            .get(&account)
            .and_then(|state| state.current.get(&key))
            .is_none_or(|row| !row.deleted && !row.attachments_known)
    }

    /// A provided gateway list replaces the canonical active items. When enabled,
    /// preserve removed items in their original positions as MessageLogger history.
    /// Returns whether any retained attachment was added, changed, or removed.
    pub fn update_attachments(
        &mut self,
        account: NonZeroU64,
        options: &EditOptions<'_>,
        retain_removed: bool,
        key: MessageKey,
        metadata: UpdateMetadata,
        attachments: Vec<Attachment>,
    ) -> bool {
        let Some(state) = self.accounts.get_mut(&account) else {
            return false;
        };
        let Some(row) = state.current.get_mut(&key).filter(|row| !row.deleted) else {
            return false;
        };
        let metadata = row
            .deletion_metadata
            .map_or(metadata, |known| metadata.with_missing_from(known));
        let metadata = row.edit_filter_metadata(metadata);
        if metadata.is_ephemeral() {
            return false;
        }
        row.attachments_known = true;
        let mut current = state.attachments.remove(&key).unwrap_or_default();
        let mut changed = false;
        if retain_removed
            && options.log_edits
            && !metadata.ignored(key, options, account)
            && !current.is_empty()
        {
            let mut incoming = attachments.into_iter().map(Some).collect::<Vec<_>>();
            for existing in &mut current {
                if let Some(replacement) = incoming
                    .iter_mut()
                    .find(|candidate| {
                        candidate
                            .as_ref()
                            .is_some_and(|candidate| candidate.id == existing.id)
                    })
                    .and_then(Option::take)
                {
                    changed |= existing.deleted != replacement.deleted
                        || (existing.deleted && existing.fields != replacement.fields);
                    *existing = replacement;
                } else {
                    changed |= !existing.deleted;
                    existing.deleted = true;
                }
            }
            current.extend(incoming.into_iter().flatten().inspect(|attachment| {
                changed |= attachment.deleted;
            }));
        } else {
            changed = current
                .iter()
                .chain(&attachments)
                .any(|attachment| attachment.deleted);
            current = attachments;
        }
        if current.iter().any(|attachment| attachment.deleted) {
            state.logged.insert(key);
        } else if state.edits.edits(&state.session, key).is_empty() {
            state.logged.remove(&key);
        }
        if !current.is_empty() {
            state.attachments.insert(key, current);
        }
        changed
    }

    /// Check whether an exact canonical snapshot is needed before native deletion.
    pub fn needs_deletion_snapshot(&self, account: NonZeroU64, key: MessageKey) -> bool {
        self.accounts
            .get(&account)
            .and_then(|state| state.current.get(&key))
            .is_none_or(|row| row.deletion_metadata.is_none())
    }

    /// An update-only baseline has text but no independent author. A later
    /// edit with a name can use a fresh canonical pre-edit snapshot. Never
    /// repeat that read for a confirmed, deleted, undated or stale record.
    pub fn needs_sender_confirmation(&self, account: NonZeroU64, edit: &IncomingEdit) -> bool {
        self.accounts
            .get(&account)
            .and_then(|state| state.current.get(&edit.key))
            .is_some_and(|row| {
                !row.deleted
                    && row.deletion_metadata.is_none()
                    && matches!(edit.metadata.author, OptionalSnowflake::Id(_))
                    && !edit.metadata.is_ephemeral()
                    && edit
                        .edited_at_ms
                        .zip(row.sender_after_ms)
                        .is_some_and(|(edit, prior)| edit > prior)
            })
    }

    /// Copy the native version into an incomplete entry while preserving any
    /// recorded revisions. The caller supplies only an independently verified
    /// pre-removal snapshot after the same account's native delete is accepted.
    pub fn use_deletion_snapshot(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        content: String,
        metadata: UpdateMetadata,
    ) -> bool {
        if metadata.flags & EPHEMERAL != 0 {
            return false;
        }
        if let Some(row) = self
            .accounts
            .get_mut(&account)
            .and_then(|state| state.current.get_mut(&key))
        {
            if row.deletion_metadata.is_some() {
                return false;
            }
            row.sender_guild = metadata.guild;
            if let Some(pending) = row.pending_sender.take()
                && let OptionalSnowflake::Id(author) = metadata.author
                && row.content == content
                && pending.wire.author == metadata.author
                && pending.wire.author_is_bot == metadata.author_is_bot
                && pending.wire.guild == metadata.guild
                && pending.wire.user_app_owner == metadata.user_app_owner
                && row.accepts_sender(
                    author,
                    Some(&pending.display.name),
                    pending.display.avatar.as_ref(),
                )
            {
                row.sender = Some(Arc::new(pending.display));
            }
            row.content = content;
            row.deletion_metadata = Some(metadata);
            true
        } else {
            self.receive(account, key, content, metadata)
        }
    }

    /// Returns whether an eligible deleted message is retained locally. A bulk
    /// handler calls this for each exact message key in the native event's order.
    pub fn delete(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        options: &EditOptions<'_>,
        log_deletes: bool,
    ) -> bool {
        self.delete_in_channel(
            account,
            key,
            options,
            log_deletes,
            ChannelContext::default(),
        )
    }

    pub fn delete_in_channel(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        options: &EditOptions<'_>,
        log_deletes: bool,
        channel: ChannelContext,
    ) -> bool {
        let Some(state) = self.accounts.get_mut(&account) else {
            return false;
        };
        let Some(cached) = state.current.get_mut(&key) else {
            return false;
        };
        let deletion = cached
            .deletion_metadata
            .map(|metadata| metadata.with_channel(channel));
        if let Some(metadata) = deletion
            .filter(|metadata| log_deletes && metadata.eligible_for_deletion(key, options, account))
        {
            cached.deletion_metadata = Some(metadata);
            cached.deleted = true;
            if let Some(attachments) = state.attachments.get_mut(&key) {
                for attachment in attachments {
                    attachment.deleted = true;
                }
            }
            state.logged.insert(key);
            state.retained.insert(key);
            return true;
        }
        state.retained.remove(&key);
        state.current.remove(&key);
        state.attachments.remove(&key);
        state.logged.remove(&key);
        state.edits.clear(&state.session, key);
        false
    }

    pub fn message(&self, account: NonZeroU64, key: MessageKey) -> Option<LoggedMessage<'_>> {
        let state = self.accounts.get(&account)?;
        let cached = state.current.get(&key)?;
        Some(LoggedMessage {
            content: &cached.content,
            deleted: cached.deleted,
            origin: cached.origin,
            edits: state.edits.edits(&state.session, key),
            attachments: state.attachments.get(&key).map_or(&[], Vec::as_slice),
        })
    }

    /// Copy ownership facts only for a deletion retained by this authenticated account.
    pub fn retained_metadata(
        &self,
        account: NonZeroU64,
        key: MessageKey,
    ) -> Option<UpdateMetadata> {
        let record = self.accounts.get(&account)?.current.get(&key)?;
        record.deleted.then_some(record.deletion_metadata).flatten()
    }

    /// Ordered deleted records strictly between two same-channel message IDs.
    /// The caller determines whether the bounds cover a contiguous native span.
    pub fn retained_between(
        &self,
        account: NonZeroU64,
        earlier: MessageKey,
        later: MessageKey,
    ) -> impl Iterator<Item = (MessageKey, &str)> {
        self.accounts
            .get(&account)
            .filter(|_| earlier.channel == later.channel && earlier.message < later.message)
            .into_iter()
            .flat_map(move |state| {
                state
                    .retained
                    .range((Excluded(earlier), Excluded(later)))
                    .filter_map(|&key| {
                        let row = state.current.get(&key)?;
                        Some((key, row.content.as_str()))
                    })
            })
    }

    /// Ordered deleted records after a verified newest loaded message.
    pub fn retained_after(
        &self,
        account: NonZeroU64,
        newest: MessageKey,
    ) -> impl Iterator<Item = (MessageKey, &str)> {
        let last = MessageKey {
            channel: newest.channel,
            message: NonZeroU64::MAX,
        };
        self.retained_in(account, (Excluded(newest), Included(last)))
    }

    /// Ordered deleted records before a verified oldest loaded message.
    pub fn retained_before(
        &self,
        account: NonZeroU64,
        oldest: MessageKey,
    ) -> impl Iterator<Item = (MessageKey, &str)> {
        let first = MessageKey {
            channel: oldest.channel,
            message: NonZeroU64::MIN,
        };
        self.retained_in(account, (Included(first), Excluded(oldest)))
    }

    fn retained_in(
        &self,
        account: NonZeroU64,
        bounds: (std::ops::Bound<MessageKey>, std::ops::Bound<MessageKey>),
    ) -> impl Iterator<Item = (MessageKey, &str)> {
        self.accounts
            .get(&account)
            .into_iter()
            .flat_map(move |state| {
                state.retained.range(bounds).filter_map(|&key| {
                    let row = state.current.get(&key)?;
                    Some((key, row.content.as_str()))
                })
            })
    }

    pub fn has_channel_history(&self, account: NonZeroU64, channel: NonZeroU64) -> bool {
        self.accounts
            .get(&account)
            .is_some_and(|state| state.logged_keys(channel).next().is_some())
    }

    pub fn history_id(&self, account: NonZeroU64, key: MessageKey) -> Option<HistoryId> {
        *self.accounts.get(&account)?.logged.entries.get(&key)?
    }

    pub fn has_history(&self, account: NonZeroU64, key: MessageKey) -> bool {
        self.accounts
            .get(&account)
            .is_some_and(|state| state.logged.entries.contains_key(&key))
    }

    /// Resolve membership at activation, under the same exclusive borrow as
    /// removal. Return only affected keys for invalidation after unlocking.
    pub fn clear_channel(&mut self, account: NonZeroU64, channel: NonZeroU64) -> Vec<MessageKey> {
        let Some(state) = self.accounts.get(&account) else {
            return Vec::new();
        };
        let keys: Vec<_> = state.logged_keys(channel).collect();
        for &key in &keys {
            self.clear(account, key);
        }
        keys
    }

    /// Explicit local clear. Remove an entire retained deletion or only the prior
    /// revisions of a live message. This never changes the native message cache.
    pub fn clear(&mut self, account: NonZeroU64, key: MessageKey) -> bool {
        let Some(state) = self.accounts.get_mut(&account) else {
            return false;
        };
        if !state.logged.remove(&key) {
            return false;
        }
        if state.retained.remove(&key) {
            state.current.remove(&key);
            state.attachments.remove(&key);
        } else if let std::collections::hash_map::Entry::Occupied(mut slot) =
            state.attachments.entry(key)
        {
            slot.get_mut().retain(|attachment| !attachment.deleted);
            if slot.get().is_empty() {
                slot.remove();
            }
        }
        state.edits.clear(&state.session, key);
        true
    }
}

/// Reject multiline, directional formatting and oversized display names. Continue
/// to show the message body when optional presentation data cannot be trusted.
pub fn valid_author_label(label: &str) -> bool {
    label.len() <= 320
        && !label.trim().is_empty()
        && label.chars().count() <= 80
        && !label.chars().any(|c| {
            c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_label_requires_the_original_author_and_dies_with_the_row() {
        let account = NonZeroU64::MIN;
        let author = NonZeroU64::new(102).unwrap();
        let key = MessageKey::new(7, 9).unwrap();
        let sibling = MessageKey::new(8, 9).unwrap();
        let metadata = UpdateMetadata {
            author: OptionalSnowflake::Id(author),
            ..Default::default()
        };
        let mut history = ProcessHistory::default();
        assert!(history.receive(account, key, "one".into(), metadata));
        assert!(history.receive(account, sibling, "two".into(), metadata));
        assert!(!history.remember_author_label(author, key, author, "Wrong account"));
        assert!(!history.remember_author_label(account, key, account, "Wrong author"));
        for invalid in ["", " ", "line\nbreak", "a\u{202e}b", &"x".repeat(81)] {
            assert!(!history.remember_author_label(account, key, author, invalid));
        }
        assert!(history.remember_author_label(account, key, author, "Rowan"));
        assert!(!history.remember_author_label(account, key, author, "Replay"));
        assert!(history.remember_author_label(account, sibling, author, "Rowan elsewhere"));
        assert_eq!(history.retained_author_label(account, key), None);
        let options = EditOptions::default();
        assert!(history.delete(account, key, &options, true));
        assert!(history.delete(account, sibling, &options, true));
        assert!(!history.remember_author_label(account, key, author, "Too late"));
        assert_eq!(history.retained_author_label(account, key), Some("Rowan"));
        assert_eq!(history.retained_author_label(author, key), None);
        assert!(history.clear_channel(account, key.channel()) == [key]);
        assert_eq!(history.retained_author_label(account, key), None);
        assert_eq!(
            history.retained_author_label(account, sibling),
            Some("Rowan elsewhere")
        );
        history.retain_account(author);
        assert_eq!(history.retained_author_label(account, sibling), None);
    }

    #[test]
    fn update_sender_requires_existing_exact_authority_and_a_newer_eligible_edit() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(7, 9).unwrap();
        let other_channel = MessageKey::new(8, 9).unwrap();
        let metadata = UpdateMetadata {
            author: OptionalSnowflake::Id(NonZeroU64::new(102).unwrap()),
            guild: OptionalSnowflake::Id(NonZeroU64::new(110).unwrap()),
            ..UpdateMetadata::default()
        };
        let options = EditOptions::default();
        let mut history = ProcessHistory::default();
        assert!(history.receive_version(
            account,
            key,
            "known body".into(),
            Some(metadata),
            VersionOrigin::from_message(Some(10), Some(20)),
        ));
        assert!(history.seed_edit_baseline(account, other_channel, "update only".into()));
        let edit = |key, metadata, edited_at_ms| IncomingEdit {
            key,
            metadata,
            edited_at_ms,
            content: Some("observed edit".into()),
        };
        let remember =
            |history: &mut ProcessHistory, edit: IncomingEdit, options: &EditOptions<'_>| {
                history.remember_update_sender(
                    account,
                    &edit,
                    options,
                    sender::Presentation::named("Exact sender").into(),
                )
            };
        for refused in [
            edit(other_channel, metadata, Some(21)),
            edit(
                key,
                UpdateMetadata {
                    author: OptionalSnowflake::Id(account),
                    ..metadata
                },
                Some(21),
            ),
            edit(
                key,
                UpdateMetadata {
                    guild: OptionalSnowflake::Missing,
                    ..metadata
                },
                Some(21),
            ),
            edit(
                key,
                UpdateMetadata {
                    flags: EPHEMERAL,
                    ..metadata
                },
                Some(21),
            ),
            edit(
                key,
                UpdateMetadata {
                    user_app_owner: Some(account),
                    ..metadata
                },
                Some(21),
            ),
            edit(key, metadata, None),
            edit(key, metadata, Some(20)),
        ] {
            assert!(!remember(&mut history, refused, &options));
        }
        assert!(history.needs_deletion_snapshot(account, other_channel));
        let ignored = EditOptions {
            ignore_guilds: "110",
            ..EditOptions::default()
        };
        assert!(!remember(
            &mut history,
            edit(key, metadata, Some(21)),
            &ignored
        ));

        // Accepted history still uses delivery order. Presentation never uses the
        // resulting older marker as its evidence that an event is fresh.
        history.edit(account, &options, edit(key, metadata, Some(5)));
        assert!(!remember(
            &mut history,
            edit(key, metadata, Some(15)),
            &options
        ));
        assert!(remember(
            &mut history,
            edit(key, metadata, Some(21)),
            &options
        ));
        assert!(history.delete(account, key, &options, true));
        assert!(!remember(
            &mut history,
            edit(key, metadata, Some(22)),
            &options
        ));
        assert_eq!(
            history.retained_author_label(account, key),
            Some("Exact sender")
        );
    }

    #[test]
    fn retained_attachments_follow_source_order_and_clear_without_removing_the_message() {
        let owner = NonZeroU64::MIN;
        let key = MessageKey::new(7, 9).unwrap();
        let sibling = MessageKey::new(8, 9).unwrap();
        let empty = MessageKey::new(8, 10).unwrap();
        let metadata = UpdateMetadata::default();
        let options = EditOptions::default();
        let attachment = |id, name| Attachment {
            id: NonZeroU64::new(id).unwrap(),
            fields: serde_json::json!({ "filename": name, "fixture_details": "preserved" }),
            deleted: false,
        };
        let mut history = ProcessHistory::default();
        assert!(history.receive(owner, key, "text stays".into(), metadata));
        assert!(history.receive(owner, sibling, "another channel".into(), metadata));
        assert!(history.receive(owner, empty, "no attachments".into(), metadata));
        history.remember_attachments(owner, empty, Vec::new());
        assert!(!history.needs_attachment_snapshot(owner, empty));
        history.remember_attachments(owner, empty, vec![attachment(26, "stale snapshot")]);
        assert!(
            history
                .message(owner, empty)
                .unwrap()
                .attachments
                .is_empty()
        );
        assert!(history.needs_attachment_snapshot(owner, key));
        history.remember_attachments(
            owner,
            key,
            vec![attachment(20, "removed"), attachment(21, "old")],
        );
        history.remember_attachments(owner, sibling, vec![attachment(20, "sibling")]);
        assert!(history.update_attachments(
            owner,
            &options,
            true,
            key,
            metadata,
            vec![attachment(22, "added"), attachment(21, "updated")],
        ));
        assert!(!history.update_attachments(
            owner,
            &options,
            true,
            key,
            metadata,
            vec![attachment(22, "added"), attachment(21, "updated")],
        ));

        let message = history.message(owner, key).unwrap();
        assert!(message.edits.is_empty());
        assert_eq!(
            message
                .attachments
                .iter()
                .map(|attachment| (attachment.id.get(), attachment.deleted))
                .collect::<Vec<_>>(),
            [(20, true), (21, false), (22, false)]
        );
        assert_eq!(
            message.attachments[0].fields["fixture_details"],
            "preserved"
        );
        assert_eq!(message.attachments[1].fields["filename"], "updated");
        assert!(history.has_history(owner, key));
        assert!(history.has_channel_history(owner, key.channel()));
        assert!(!history.needs_attachment_snapshot(owner, key));
        history.remember_attachments(owner, key, vec![attachment(25, "stale snapshot")]);

        assert!(history.update_attachments(
            owner,
            &options,
            true,
            key,
            metadata,
            vec![
                attachment(20, "restored"),
                attachment(21, "updated"),
                attachment(22, "added"),
            ],
        ));
        assert!(!history.has_history(owner, key));
        assert!(history.update_attachments(
            owner,
            &options,
            true,
            key,
            metadata,
            vec![attachment(21, "updated"), attachment(22, "added")],
        ));
        assert!(history.clear_channel(owner, key.channel()) == [key]);
        let message = history.message(owner, key).unwrap();
        assert_eq!(message.content, "text stays");
        assert_eq!(message.attachments.len(), 2);
        assert!(!history.has_history(owner, key));
        assert_eq!(
            history.message(owner, sibling).unwrap().attachments.len(),
            1
        );
        assert!(!history.has_channel_history(owner, key.channel()));

        assert!(!history.update_attachments(
            owner,
            &options,
            false,
            key,
            metadata,
            vec![attachment(23, "remaining")],
        ));
        assert!(!history.has_history(owner, key));
        assert!(history.delete(owner, key, &options, true));
        let removed = history.message(owner, key).unwrap();
        assert!(removed.deleted);
        assert_eq!(removed.attachments[0].id.get(), 23);
        assert!(removed.attachments[0].deleted);
        assert!(history.clear(owner, key));
        assert!(history.message(owner, key).is_none());
    }

    #[test]
    fn channel_clear_preserves_live_baselines_and_isolates_accounts_and_channels() {
        let account = NonZeroU64::MIN;
        let other = NonZeroU64::MAX;
        let live = MessageKey::new(4, 1).unwrap();
        let deleted = MessageKey::new(4, u64::MAX).unwrap();
        let ordinary = MessageKey::new(4, 3).unwrap();
        let sibling = MessageKey::new(5, 1).unwrap();
        let channel = live.channel();
        let options = EditOptions::default();
        let metadata = UpdateMetadata::default();
        let mut history = ProcessHistory::default();
        let update = |key, text: &str| IncomingEdit {
            key,
            content: Some(text.into()),
            edited_at_ms: Some(12),
            metadata,
        };
        assert!(history.receive(account, ordinary, "ordinary".into(), metadata));
        assert!(!history.has_channel_history(account, channel));
        for (owner, key) in [
            (account, live),
            (account, deleted),
            (other, deleted),
            (account, sibling),
        ] {
            assert!(history.receive(owner, key, "first".into(), metadata));
            assert!(history.edit(owner, &options, update(key, "second")));
            if key == deleted {
                assert!(history.delete(owner, key, &options, true));
            }
        }
        assert!(history.has_channel_history(account, channel));
        let changed = history.clear_channel(account, channel);
        assert!(changed.len() == 2 && changed.contains(&live) && changed.contains(&deleted));
        assert!(!history.has_channel_history(account, channel));
        assert!(history.clear_channel(account, channel).is_empty());
        assert!(history.message(account, deleted).is_none());
        assert_eq!(
            history.message(account, ordinary).unwrap().content,
            "ordinary"
        );
        assert!(history.message(other, deleted).unwrap().deleted);
        assert!(history.has_channel_history(account, sibling.channel()));
        assert!(history.edit(account, &options, update(live, "third")));
        let edits = history.message(account, live).unwrap().edits;
        assert_eq!(edits.len(), 1);
        assert_eq!(edits[0].previous_content, "second");
        assert!(history.has_channel_history(account, channel));
    }

    #[test]
    fn retained_range_orders_only_the_account_and_channel_and_follows_local_clear() {
        let account = NonZeroU64::MIN;
        let other = NonZeroU64::new(2).unwrap();
        let key = |id| MessageKey::new(41, id).unwrap();
        let other_channel = MessageKey::new(42, 3).unwrap();
        let options = EditOptions::default();
        let mut history = ProcessHistory::default();
        for (owner, key, text) in [
            (account, key(4), "later"),
            (account, key(3), "earlier"),
            (account, key(2), "lower bound"),
            (account, key(5), "upper bound"),
            (other, key(3), "other account"),
            (account, other_channel, "other channel"),
        ] {
            let metadata = UpdateMetadata {
                author: OptionalSnowflake::Id(owner),
                user_app_owner: Some(owner),
                ..UpdateMetadata::default()
            };
            assert!(history.receive(owner, key, text.into(), metadata));
            assert!(history.retained_metadata(owner, key).is_none());
            assert!(history.delete(owner, key, &options, true));
        }
        assert!(history.delete(account, key(3), &options, true));
        assert_eq!(
            history
                .retained_metadata(account, key(3))
                .unwrap()
                .user_app_owner,
            Some(account)
        );
        let texts = |history: &ProcessHistory| {
            history
                .retained_between(account, key(2), key(5))
                .map(|(_, text)| text.to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(texts(&history), ["earlier", "later"]);
        let trailing = |history: &ProcessHistory| {
            history
                .retained_after(account, key(3))
                .map(|(_, text)| text.to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(trailing(&history), ["later", "upper bound"]);
        let preceding = |history: &ProcessHistory| {
            history
                .retained_before(account, key(4))
                .map(|(_, text)| text.to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(preceding(&history), ["lower bound", "earlier"]);
        assert!(history.retained_before(account, key(1)).next().is_none());
        assert!(history.retained_before(other, key(3)).next().is_none());
        assert!(history.retained_after(account, key(5)).next().is_none());
        assert!(history.retained_after(other, key(3)).next().is_none());
        assert!(history.clear(account, key(3)));
        assert!(history.retained_metadata(account, key(3)).is_none());
        assert!(
            matches!(history.retained_metadata(other, key(3)).unwrap().author,
                OptionalSnowflake::Id(author) if author == other)
        );
        assert_eq!(texts(&history), ["later"]);
        assert_eq!(preceding(&history), ["lower bound"]);
        assert_eq!(
            history.message(other, key(3)).unwrap().content,
            "other account"
        );

        assert!(!history.delete(account, key(4), &options, false));
        assert!(texts(&history).is_empty());
        assert_eq!(trailing(&history), ["upper bound"]);
        assert!(
            history
                .retained_between(account, key(5), key(2))
                .next()
                .is_none()
        );
        assert!(
            history
                .retained_between(account, key(2), other_channel)
                .next()
                .is_none()
        );
    }

    #[test]
    fn partial_edit_obeys_cached_authorship_and_advances_the_current_text() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(41, 5).unwrap();
        let own = UpdateMetadata {
            author: OptionalSnowflake::Id(account),
            ..UpdateMetadata::default()
        };
        let mut history = ProcessHistory::default();
        assert!(history.receive(account, key, "original".into(), own));
        let incoming = |content: &str, time| IncomingEdit {
            key,
            content: Some(content.into()),
            edited_at_ms: Some(time),
            metadata: UpdateMetadata::default(),
        };
        let options = EditOptions {
            ignore_self: true,
            ..EditOptions::default()
        };
        assert!(!history.edit(account, &options, incoming("ignored edit", 1)));
        assert!(history.message(account, key).unwrap().edits.is_empty());
        assert!(history.edit(
            account,
            &EditOptions::default(),
            incoming("visible edit", 2),
        ));
        let message = history.message(account, key).unwrap();
        assert_eq!(message.content, "visible edit");
        assert_eq!(message.edits[0].previous_content, "ignored edit");
    }

    #[test]
    fn sparse_edits_use_remembered_author_after_the_ignore_list_changes() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(41, 5).unwrap();
        let author = OptionalSnowflake::Id(NonZeroU64::new(27).unwrap());
        for (first, second) in [
            (author, OptionalSnowflake::Missing),
            (OptionalSnowflake::Missing, author),
        ] {
            let mut history = ProcessHistory::default();
            let update = |content: &str, time, author| IncomingEdit {
                key,
                content: Some(content.into()),
                edited_at_ms: Some(time),
                metadata: UpdateMetadata {
                    author,
                    ..UpdateMetadata::default()
                },
            };
            let allowed = EditOptions::default();
            assert!(!history.edit(account, &allowed, update("B", 1, first)));
            assert!(history.edit(account, &allowed, update("C", 2, second)));
            assert!(history.remember_attachments(
                account,
                key,
                vec![Attachment {
                    id: NonZeroU64::MIN,
                    fields: serde_json::Value::Null,
                    deleted: false,
                }]
            ));

            let ignored = EditOptions {
                ignore_users: "19,27",
                ..allowed
            };
            assert!(!history.edit(
                account,
                &ignored,
                update("D", 3, OptionalSnowflake::Missing)
            ));
            assert!(!history.update_attachments(
                account,
                &ignored,
                true,
                key,
                UpdateMetadata::default(),
                Vec::new()
            ));
            let message = history.message(account, key).unwrap();
            assert_eq!(message.content, "D");
            let [revision] = message.edits else {
                panic!("expected only the previously logged revision");
            };
            assert_eq!(revision.previous_content, "B");
            assert!(message.attachments.is_empty());
            assert!(history.needs_deletion_snapshot(account, key));
        }
    }

    #[test]
    fn sparse_bot_filter_preserves_explicit_null_and_does_not_cross_authors() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(41, 5).unwrap();
        let bot = OptionalSnowflake::Id(NonZeroU64::new(27).unwrap());
        let human = OptionalSnowflake::Id(NonZeroU64::new(29).unwrap());
        let mut history = ProcessHistory::default();
        for (time, (author, author_is_bot, recorded)) in [
            (bot, true, false),
            (OptionalSnowflake::Null, false, true),
            (OptionalSnowflake::Missing, false, false),
            (human, false, true),
            (OptionalSnowflake::Missing, false, true),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                history.edit(
                    account,
                    &EditOptions::default(),
                    IncomingEdit {
                        key,
                        content: Some(time.to_string()),
                        edited_at_ms: Some(time as i64 + 1),
                        metadata: UpdateMetadata {
                            author,
                            author_is_bot,
                            ..UpdateMetadata::default()
                        }
                    }
                ),
                recorded
            );
        }
        assert!(history.needs_deletion_snapshot(account, key));
    }

    #[test]
    fn sparse_edits_after_clear_still_apply_the_last_known_parent_and_guild() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(41, 5).unwrap();
        let parent = ChannelContext {
            parent: OptionalSnowflake::Id(NonZeroU64::new(72).unwrap()),
            ..ChannelContext::default()
        };
        let guild = ChannelContext {
            guild: OptionalSnowflake::Id(NonZeroU64::new(81).unwrap()),
            ..ChannelContext::default()
        };
        for (first, second, ignored) in [
            (
                parent,
                ChannelContext::default(),
                EditOptions {
                    ignore_channels: "72",
                    ..EditOptions::default()
                },
            ),
            (
                ChannelContext::default(),
                guild,
                EditOptions {
                    ignore_guilds: "81",
                    ..EditOptions::default()
                },
            ),
        ] {
            let mut history = ProcessHistory::default();
            let update = |text: &str, time, channel| IncomingEdit {
                key,
                content: Some(text.into()),
                edited_at_ms: Some(time),
                metadata: UpdateMetadata::default().with_channel(channel),
            };
            let allowed = EditOptions::default();
            let sparse = ChannelContext::default();
            assert!(!history.edit(account, &allowed, update("first observed", 1, first)));
            assert!(history.edit(account, &allowed, update("current", 2, second)));
            assert!(history.clear_channel(account, key.channel()) == [key]);
            assert!(!history.has_history(account, key));

            assert!(!history.edit(account, &ignored, update("ignored", 3, sparse)));
            let current = history.message(account, key).unwrap();
            assert_eq!(current.content, "ignored");
            assert!(current.edits.is_empty());

            let no_scope = ChannelContext {
                parent: OptionalSnowflake::Null,
                guild: OptionalSnowflake::Null,
            };
            assert!(history.edit(account, &ignored, update("moved", 4, no_scope)));
            assert!(history.edit(account, &ignored, update("latest", 5, sparse)));
            let current = history.message(account, key).unwrap();
            assert_eq!(current.content, "latest");
            assert_eq!(
                current
                    .edits
                    .iter()
                    .map(|edit| edit.previous_content.as_str())
                    .collect::<Vec<_>>(),
                ["ignored", "moved"]
            );
            assert!(history.needs_deletion_snapshot(account, key));
        }
    }

    #[test]
    fn current_parent_overrides_the_baseline_for_edits_and_both_deletion_paths() {
        let account = NonZeroU64::MIN;
        let ignore = OptionalSnowflake::Id(NonZeroU64::new(72).unwrap());
        let key = |id| MessageKey::new(41, id).unwrap();
        let options = EditOptions {
            ignore_channels: "72",
            ..EditOptions::default()
        };
        let mut history = ProcessHistory::default();
        let baseline = UpdateMetadata {
            parent: ignore,
            ..UpdateMetadata::default()
        };
        let no_parent = ChannelContext {
            parent: OptionalSnowflake::Null,
            ..ChannelContext::default()
        };
        let ignored_parent = ChannelContext {
            parent: ignore,
            ..ChannelContext::default()
        };
        for id in [5, 6, 7] {
            assert!(history.receive(account, key(id), "original".into(), baseline));
        }
        assert!(history.edit(
            account,
            &options,
            IncomingEdit {
                key: key(5),
                content: Some("edit".into()),
                edited_at_ms: Some(1),
                metadata: UpdateMetadata::default().with_channel(no_parent),
            }
        ));
        assert!(history.delete(account, key(5), &options, true));
        assert!(history.delete_in_channel(account, key(6), &options, true, no_parent));
        assert!(!history.delete_in_channel(account, key(7), &options, true, ignored_parent));
        assert!(history.message(account, key(7)).is_none());
    }

    #[test]
    fn edits_and_deletes_are_available_across_unopened_channels_until_the_cache_drops() {
        let account = NonZeroU64::MIN;
        let other = NonZeroU64::new(2).unwrap();
        let guild = MessageKey::new(11, 77).unwrap();
        let dm = MessageKey::new(22, 78).unwrap();
        let options = EditOptions::default();
        let metadata = UpdateMetadata::default();
        let mut history = ProcessHistory::default();
        assert!(history.receive(account, guild, "guild original".into(), metadata));
        assert!(history.receive(account, dm, "DM original".into(), metadata));
        for (key, text) in [(guild, "guild edited"), (dm, "DM edited")] {
            assert!(history.edit(
                account,
                &options,
                IncomingEdit {
                    key,
                    content: Some(text.into()),
                    edited_at_ms: Some(11),
                    metadata,
                }
            ));
        }
        assert!(history.delete(account, dm, &options, true));
        assert!(!history.receive(account, dm, "replayed original".into(), metadata));
        assert!(history.receive(other, guild, "another account".into(), metadata));
        assert!(history.message(other, dm).is_none());
        assert!(history.message(other, guild).unwrap().edits.is_empty());
        let retained = history.message(account, dm).unwrap();
        assert!(retained.deleted);
        assert_eq!(retained.content, "DM edited");
        assert_eq!(retained.edits[0].previous_content, "DM original");
        assert_eq!(
            history.message(account, guild).unwrap().edits[0].previous_content,
            "guild original"
        );
        assert!(history.clear(account, dm));
        assert!(history.message(account, dm).is_none());
        assert!(history.message(account, guild).is_some());
        drop(history);
        assert!(ProcessHistory::default().message(account, guild).is_none());
    }

    #[test]
    fn unseen_edits_seed_current_text_and_excluded_deletes_release_content() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(11, 77).unwrap();
        let options = EditOptions::default();
        let metadata = UpdateMetadata {
            author_is_bot: true,
            ..UpdateMetadata::default()
        };
        let mut history = ProcessHistory::default();
        assert!(!history.edit(
            account,
            &options,
            IncomingEdit {
                key,
                content: Some("latest available".into()),
                edited_at_ms: Some(12),
                metadata,
            }
        ));
        assert_eq!(
            history.message(account, key).unwrap().content,
            "latest available"
        );
        assert!(!history.delete(account, key, &options, true));
        assert!(history.message(account, key).is_none());
    }

    #[test]
    fn deletion_snapshot_completes_update_only_records_and_respects_policy() {
        let account = NonZeroU64::MIN;
        let older = MessageKey::new(11, 77).unwrap();
        let update_only = MessageKey::new(11, 78).unwrap();
        let bot = MessageKey::new(11, 79).unwrap();
        let ephemeral = MessageKey::new(11, 80).unwrap();
        let options = EditOptions::default();
        let mut history = ProcessHistory::default();
        let metadata = UpdateMetadata {
            author: OptionalSnowflake::Id(account),
            ..UpdateMetadata::default()
        };

        assert!(history.needs_deletion_snapshot(account, older));
        history.use_deletion_snapshot(account, older, "older native text".into(), metadata);
        assert!(history.delete(account, older, &options, true));

        assert!(history.seed_edit_baseline(account, update_only, "earlier".into()));
        assert!(history.edit(
            account,
            &options,
            IncomingEdit {
                key: update_only,
                content: Some("latest edit".into()),
                edited_at_ms: Some(11),
                metadata,
            }
        ));
        assert!(history.needs_deletion_snapshot(account, update_only));
        history.use_deletion_snapshot(account, update_only, "canonical text".into(), metadata);
        assert!(history.delete(account, update_only, &options, true));
        let retained = history.message(account, update_only).unwrap();
        assert_eq!(retained.content, "canonical text");
        assert_eq!(retained.edits[0].previous_content, "earlier");

        history.use_deletion_snapshot(
            account,
            bot,
            "excluded bot".into(),
            UpdateMetadata {
                author_is_bot: true,
                ..metadata
            },
        );
        history.use_deletion_snapshot(
            account,
            ephemeral,
            "excluded ephemeral".into(),
            UpdateMetadata {
                flags: EPHEMERAL,
                ..metadata
            },
        );
        assert!(!history.delete(account, bot, &options, true));
        assert!(!history.delete(account, ephemeral, &options, true));
        assert!(history.message(account, bot).is_none());
        assert!(history.message(account, ephemeral).is_none());
    }

    fn update<'a>(
        key: MessageKey,
        previous: &'a str,
        incoming: &'a str,
        edited_at_ms: Option<i64>,
    ) -> MessageEdit<'a> {
        MessageEdit {
            key,
            previous_content: previous,
            incoming_content: Some(incoming),
            edited_at_ms,
            metadata: UpdateMetadata::default(),
        }
    }

    #[test]
    fn history_preserves_edit_order_and_clears_only_the_selected_message() {
        let key = MessageKey::new(1, 2).unwrap();
        let other_channel = MessageKey::new(3, 2).unwrap();
        let mut history = EditHistory::default();
        let session = history.bind_account(NonZeroU64::new(1)).unwrap();
        let options = EditOptions::default();
        assert!(!history.record_edit(&session, &options, update(key, "first", "second", None)));
        assert!(!history.record_edit(&session, &options, update(key, "first", "first", Some(10))));
        assert!(history.edits(&session, key).is_empty());

        assert!(history.record_edit(&session, &options, update(key, "first", "second", Some(10))));
        assert!(history.record_edit(&session, &options, update(key, "second", "third", Some(10))));
        assert!(history.record_edit(
            &session,
            &options,
            update(other_channel, "another message", "updated", Some(11))
        ));
        let edits = history.edits(&session, key);
        assert_eq!(edits.len(), 2);
        assert_eq!(edits[0].previous_content, "first");
        assert_eq!(edits[1].previous_content, "second");
        assert_eq!(edits[1].timestamp_ms, 10);

        assert!(history.clear(&session, key));
        assert!(!history.clear(&session, key));
        assert!(history.edits(&session, key).is_empty());
        assert_eq!(history.edits(&session, other_channel).len(), 1);
    }

    #[test]
    fn logout_and_account_changes_discard_history_and_reject_stale_actions() {
        let first = NonZeroU64::new(1);
        let second = NonZeroU64::new(2);
        let key = MessageKey::new(1, 2).unwrap();
        let mut history = EditHistory::default();
        let original = history.bind_account(first).unwrap();
        let options = EditOptions::default();
        assert!(history.record_edit(&original, &options, update(key, "one", "two", Some(10))));

        let reconnected = history.bind_account(first).unwrap();
        assert_eq!(history.edits(&reconnected, key).len(), 1);
        assert!(history.bind_account(None).is_none());
        assert!(history.records.is_empty());
        assert!(history.edits(&original, key).is_empty());

        let relogged = history.bind_account(first).unwrap();
        assert!(history.record_edit(&relogged, &options, update(key, "three", "four", Some(11))));
        assert!(!history.clear(&original, key));
        assert!(!history.record_edit(&original, &options, update(key, "late", "event", Some(12))));
        assert_eq!(history.edits(&relogged, key).len(), 1);

        let switched = history.bind_account(second).unwrap();
        assert!(history.records.is_empty());
        assert!(history.edits(&switched, key).is_empty());
        assert!(!history.record_edit(&relogged, &options, update(key, "late", "event", Some(12))));
    }

    #[test]
    fn edit_policy_preserves_source_field_presence_and_ignore_rules() {
        use OptionalSnowflake::{Id, Missing, Null};

        let id = |value| NonZeroU64::new(value).unwrap();
        let key = MessageKey::new(23, 45).unwrap();
        let metadata = UpdateMetadata {
            author: Id(id(17)),
            parent: Missing,
            guild: Null,
            ..UpdateMetadata::default()
        };
        let edit = || MessageEdit {
            metadata,
            ..update(key, "before", "after", Some(1))
        };
        let mut history = EditHistory::default();
        let session = history.bind_account(Some(id(17))).unwrap();
        for options in [
            EditOptions {
                log_edits: false,
                ..EditOptions::default()
            },
            EditOptions {
                ignore_self: true,
                ..EditOptions::default()
            },
            EditOptions {
                ignore_users: "170,888",
                ..EditOptions::default()
            },
            EditOptions {
                ignore_channels: "1234",
                ..EditOptions::default()
            },
            EditOptions {
                ignore_channels: "undefined",
                ..EditOptions::default()
            },
            EditOptions {
                ignore_guilds: "null",
                ..EditOptions::default()
            },
        ] {
            assert!(!history.record_edit(&session, &options, edit()));
        }
        let defaults = EditOptions::default();
        let mut bot = edit();
        bot.metadata.author_is_bot = true;
        assert!(!history.record_edit(&session, &defaults, bot));
        let mut ephemeral = edit();
        ephemeral.metadata.flags = EPHEMERAL | 1;
        assert!(!history.record_edit(&session, &defaults, ephemeral));
        let mut support_bot = edit();
        support_bot.metadata.author = Id(id(VENBOT_USER_ID));
        support_bot.metadata.parent = Id(id(SUPPORT_CATEGORY_ID));
        assert!(!history.record_edit(
            &session,
            &EditOptions {
                ignore_bots: false,
                ..defaults
            },
            support_bot,
        ));
        assert!(history.edits(&session, key).is_empty());

        let mut partial = edit();
        partial.incoming_content = None;
        assert!(history.record_edit(&session, &EditOptions::default(), partial));
        assert_eq!(history.edits(&session, key)[0].previous_content, "before");
    }
}
