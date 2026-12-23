//! Process-local history driven by accepted gateway messages, independent of chat rendering.

#[cfg(feature = "native-development-hooks")]
use crate::message_logger_window::Boundary;
use chrono::{DateTime, FixedOffset};
#[cfg(any(feature = "native-development-hooks", test))]
use embercord_features::message_logger::sender::Presentation;
use embercord_features::message_logger::{
    Attachment, ChannelContext, Edit, EditOptions, HistoryId, IncomingEdit, LoggedMessage,
    MessageKey, OptionalSnowflake, ProcessHistory, UpdateMetadata, VersionOrigin,
    sender::{Asset, GuildTag, Update as SenderUpdate},
    valid_author_label,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::{
    collections::HashSet,
    num::NonZeroU64,
    sync::{
        Arc, LazyLock, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

#[cfg(feature = "native-development-hooks")]
const FLAG: &str = "EMBERCORD_OFFICIAL_MESSAGE_LOGGER_BACKGROUND";

#[cfg(feature = "native-development-hooks")]
pub(crate) fn requested() -> bool {
    std::env::var_os(FLAG).is_some_and(|value| value == "1")
}

/// Also enables the cache for the local render trial without opting in to gateway intake.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn fixture_cache_requested() -> bool {
    requested() || crate::context_menu::official::conversation::rendered_fixture_requested()
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn file_fixture_requested() -> bool {
    crate::command_runtime::no_send_guard_status().0
        && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_FILE_FIXTURE")
            .is_some_and(|value| value == "1")
}

pub(crate) struct CaptureOptions<'a> {
    pub(crate) edits: EditOptions<'a>,
    pub(crate) log_deletes: bool,
}

pub(crate) fn capture_options(profile: &embercord_core::Profile) -> CaptureOptions<'_> {
    let preference = profile.plugins.get("MessageLogger");
    let setting = |name| preference.and_then(|entry| entry.settings.get(name));
    // A source import preserves explicitly saved values, including null and zero.
    let enabled = |name, default| setting(name).map_or(default, crate::config::source_condition);
    let ignored = |name| {
        setting(name)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
    };
    CaptureOptions {
        edits: EditOptions {
            log_edits: enabled("logEdits", true),
            ignore_bots: enabled("ignoreBots", true),
            ignore_self: enabled("ignoreSelf", false),
            ignore_users: ignored("ignoreUsers"),
            ignore_channels: ignored("ignoreChannels"),
            ignore_guilds: ignored("ignoreGuilds"),
        },
        log_deletes: enabled("logDeletes", true),
    }
}

#[derive(Deserialize)]
struct Author<'a> {
    id: Option<&'a str>,
    #[serde(default)]
    bot: bool,
    global_name: Option<Value>,
    username: Option<Value>,
    #[serde(default, deserialize_with = "present_value")]
    avatar: Option<Value>,
    discriminator: Option<Value>,
    primary_guild: Option<Value>,
}

#[derive(Deserialize)]
struct MemberName {
    nick: Option<Value>,
    avatar: Option<Value>,
}

#[derive(Deserialize)]
struct InteractionMetadata<'a> {
    #[serde(borrow)]
    authorizing_integration_owners: Option<IntegrationOwners<'a>>,
}

#[derive(Deserialize)]
struct IntegrationOwners<'a> {
    #[serde(rename = "1")]
    user_install: Option<&'a str>,
}

#[derive(Deserialize)]
struct Message<'a> {
    id: &'a str,
    channel_id: &'a str,
    guild_id: Option<&'a str>,
    content: Option<String>,
    timestamp: Option<&'a str>,
    edited_timestamp: Option<&'a str>,
    flags: Option<u64>,
    #[serde(default, deserialize_with = "present_value")]
    attachments: Option<Value>,
    #[serde(borrow)]
    author: Option<Author<'a>>,
    member: Option<MemberName>,
    #[serde(borrow)]
    interaction_metadata: Option<InteractionMetadata<'a>>,
}

fn present_value<'de, D: Deserializer<'de>>(decoder: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(decoder).map(Some)
}

pub(crate) struct GatewayMessage {
    pub(crate) edit: IncomingEdit,
    original_ms: Option<i64>,
    no_timestamp: bool,
    sender: Option<SenderUpdate>,
    pub(crate) attachments: Option<Vec<Attachment>>,
}

fn sender(message: &Message<'_>) -> Option<SenderUpdate> {
    let author = message.author.as_ref()?;
    let id = author.id?.parse().ok()?;
    let member = message
        .guild_id
        .and_then(|guild| Some((guild.parse().ok()?, message.member.as_ref()?)));
    let nick = member.and_then(|(_, member)| member.nick.as_ref());
    let names = [nick, author.global_name.as_ref(), author.username.as_ref()];
    let name = names
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .find(|name| valid_author_label(name));
    if name.is_none() && names.into_iter().flatten().any(|value| !value.is_null()) {
        return None;
    }
    let member_avatar =
        member.and_then(|(guild, member)| Some((guild, member.avatar.as_ref()?.as_str()?)));
    // Missing is not an explicit default avatar. An incomplete update must
    // not replace a profile image with an inferred one.
    let discriminator = if author.avatar == Some(Value::Null) {
        author.discriminator.as_ref().and_then(Value::as_str)
    } else {
        None
    };
    let avatar = Asset::avatar(
        id,
        member_avatar,
        author.avatar.as_ref().and_then(Value::as_str),
        discriminator,
    );
    let tag = author.primary_guild.as_ref().and_then(|guild| {
        GuildTag::displayed(
            guild.get("identity_enabled").and_then(Value::as_bool),
            guild.get("identity_guild_id")?.as_str()?.parse().ok()?,
            guild.get("tag")?.as_str()?,
            guild.get("badge").and_then(Value::as_str),
        )
    });
    (name.is_some() || avatar.is_some() || tag.is_some()).then(|| SenderUpdate {
        name: name.map(Into::into),
        avatar,
        tag,
    })
}

pub(crate) fn gateway_attachments(value: Value) -> Option<Vec<Attachment>> {
    let rows = match value {
        Value::Array(rows) => rows,
        Value::Null => return Some(Vec::new()),
        _ => return None,
    };
    let mut ids = HashSet::with_capacity(rows.len());
    rows.into_iter()
        .map(|fields| {
            let id = fields.get("id")?.as_str()?.parse().ok()?;
            ids.insert(id).then_some(Attachment {
                id,
                fields,
                deleted: false,
            })
        })
        .collect()
}

pub(crate) fn decode(payload: &[u8]) -> Option<GatewayMessage> {
    let message = serde_json::from_slice::<Message<'_>>(payload).ok()?;
    let key = MessageKey::new(message.channel_id.parse().ok()?, message.id.parse().ok()?)?;
    let optional_id = |value: Option<&str>| match value {
        Some(value) => Some(OptionalSnowflake::Id(value.parse().ok()?)),
        None => Some(OptionalSnowflake::Missing),
    };
    let edited_at_ms = match message.edited_timestamp {
        Some(value) => Some(
            DateTime::<FixedOffset>::parse_from_rfc3339(value)
                .ok()?
                .timestamp_millis(),
        ),
        None => None,
    };
    Some(GatewayMessage {
        sender: sender(&message),
        no_timestamp: message.timestamp.is_none(),
        original_ms: message.timestamp.and_then(|value| {
            DateTime::<FixedOffset>::parse_from_rfc3339(value)
                .ok()
                .map(|date| date.timestamp_millis())
        }),
        attachments: message.attachments.and_then(gateway_attachments),
        edit: IncomingEdit {
            key,
            content: message.content,
            edited_at_ms,
            metadata: UpdateMetadata {
                flags: message.flags.unwrap_or_default(),
                author: optional_id(message.author.as_ref().and_then(|author| author.id))?,
                author_is_bot: message.author.is_some_and(|author| author.bot),
                user_app_owner: message
                    .interaction_metadata
                    .and_then(|interaction| interaction.authorizing_integration_owners)
                    .and_then(|owners| owners.user_install)
                    .and_then(|owner| owner.parse().ok()),
                guild: optional_id(message.guild_id)?,
                ..UpdateMetadata::default()
            },
        },
    })
}

#[derive(Deserialize)]
struct Deletion<'a> {
    channel_id: &'a str,
    guild_id: Option<&'a str>,
    id: Option<&'a str>,
    #[serde(borrow)]
    ids: Option<Vec<&'a str>>,
}

pub(crate) struct DeleteKeys {
    pub(crate) keys: Vec<MessageKey>,
    pub(crate) guild: OptionalSnowflake,
}

pub(crate) fn decode_delete(payload: &[u8], bulk: bool) -> Option<DeleteKeys> {
    let deletion = serde_json::from_slice::<Deletion<'_>>(payload).ok()?;
    let channel = deletion.channel_id.parse().ok()?;
    let guild = match deletion.guild_id {
        Some(guild) => OptionalSnowflake::Id(guild.parse().ok()?),
        None => OptionalSnowflake::Missing,
    };
    let key = |id: &str| MessageKey::new(channel, id.parse().ok()?);
    let keys = if bulk {
        deletion.ids?.into_iter().map(key).collect::<Option<_>>()?
    } else {
        vec![key(deletion.id?)?]
    };
    Some(DeleteKeys { keys, guild })
}

pub(crate) enum DeleteBaseline {
    Owned,
    NativeMiss,
    NativeRefused,
    NativeFiltered,
    Native {
        content: String,
        metadata: UpdateMetadata,
        attachments: Option<Vec<Attachment>>,
    },
}

pub(crate) struct EditBaseline {
    pub(crate) content: Option<String>,
    pub(crate) metadata: Option<UpdateMetadata>,
    pub(crate) attachments: Option<Vec<Attachment>>,
}

#[cfg(feature = "native-development-hooks")]
#[derive(Default, Serialize)]
struct Counts {
    accepted_creates: u64,
    accepted_updates: u64,
    accepted_deletes: u64,
    accepted_attachment_lists: u64,
    native_attachment_lists: u64,
    updates_with_channel_parent: u64,
    deletions_with_channel_parent: u64,
    new_baselines: u64,
    recorded_edits: u64,
    retained_deletes: u64,
    retained_native_deletes: u64,
    deleted_native_misses: u64,
    deleted_native_refusals: u64,
    deleted_native_filtered: u64,
    cleared_messages: u64,
    fixture_revisions: u64,
    fixture_conversations: u64,
    fixture_followup_edits: u64,
    fixture_rows_retained: u64,
    fixture_rows_filtered: u64,
}

#[derive(Default)]
struct State {
    history: ProcessHistory,
    #[cfg(feature = "native-development-hooks")]
    counts: Counts,
    #[cfg(feature = "native-development-hooks")]
    channels: HashSet<NonZeroU64>,
    active: Option<Session>,
    workspace: Option<[u32; 2]>,
    signed_out: bool,
    disabled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Session {
    pub(crate) account: NonZeroU64,
    generation: u64,
}

#[cfg(test)]
impl Session {
    pub(crate) fn test(account: NonZeroU64, generation: u64) -> Self {
        Self {
            account,
            generation,
        }
    }
}

impl State {
    /// A message event can initialize a fresh process. Only the authenticated
    /// Workspace can replace the active account after that.
    fn delivery_session(&mut self, account: NonZeroU64) -> Option<Session> {
        match self.active {
            Some(active) if !self.disabled || self.signed_out => {
                (self.is_current(active) && active.account == account).then_some(active)
            }
            _ => self.bind_account(account),
        }
    }

    fn bind_workspace(&mut self, workspace: [u32; 2], account: NonZeroU64) -> Option<Session> {
        if self.signed_out
            && self.active.is_some_and(|active| active.account == account)
            && self.workspace.is_none_or(|previous| previous == workspace)
        {
            return None;
        }
        let session = self.bind_account(account)?;
        self.workspace = Some(workspace);
        Some(session)
    }

    fn bind_account(&mut self, account: NonZeroU64) -> Option<Session> {
        if let Some(active) = self.active
            && self.is_current(active)
            && active.account == account
        {
            return Some(active);
        }
        let generation = self
            .active
            .map_or(Some(1), |active| active.generation.checked_add(1))?;
        self.history.retain_account(account);
        #[cfg(feature = "native-development-hooks")]
        self.channels.clear();
        let session = Session {
            account,
            generation,
        };
        self.active = Some(session);
        self.signed_out = false;
        self.disabled = false;
        Some(session)
    }

    fn is_current(&self, session: Session) -> bool {
        !self.signed_out && !self.disabled && self.active == Some(session)
    }

    fn expire(&mut self, account: NonZeroU64, prior: Option<Session>) -> bool {
        // The first event can bind while the original swap is running.
        // Only that initial generation may complete a previously empty swap.
        let first_bind = prior.is_none()
            && self.active
                == Some(Session {
                    account,
                    generation: 1,
                });
        if self.signed_out
            || (self.active != prior && !first_bind)
            || self.active.is_some_and(|active| active.account != account)
        {
            return false;
        }
        self.active.get_or_insert(Session {
            account,
            generation: 0,
        });
        self.signed_out = true;
        self.history = ProcessHistory::default();
        #[cfg(feature = "native-development-hooks")]
        self.channels.clear();
        true
    }

    fn remember_native_attachments(
        &mut self,
        account: NonZeroU64,
        key: MessageKey,
        attachments: Vec<Attachment>,
    ) -> bool {
        let filled = self.history.remember_attachments(account, key, attachments);
        #[cfg(feature = "native-development-hooks")]
        if filled {
            self.counts.native_attachment_lists =
                self.counts.native_attachment_lists.saturating_add(1);
        }
        filled
    }

    fn clear_channel(&mut self, account: NonZeroU64, channel: NonZeroU64) -> Vec<MessageKey> {
        let changed = self.history.clear_channel(account, channel);
        #[cfg(feature = "native-development-hooks")]
        if !changed.is_empty() {
            self.counts.cleared_messages = self
                .counts
                .cleared_messages
                .saturating_add(changed.len() as u64);
            DIRTY.store(true, Ordering::Release);
        }
        changed
    }

    fn clear(&mut self, account: NonZeroU64, key: MessageKey) -> bool {
        if !self.history.clear(account, key) {
            return false;
        }
        #[cfg(feature = "native-development-hooks")]
        {
            self.counts.cleared_messages = self.counts.cleared_messages.saturating_add(1);
            DIRTY.store(true, Ordering::Release);
        }
        true
    }
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));
static RETAIN_REMOVED_ATTACHMENTS: OnceLock<bool> = OnceLock::new();
#[cfg(feature = "native-development-hooks")]
static DIRTY: AtomicBool = AtomicBool::new(false);
static HAS_SESSION: AtomicBool = AtomicBool::new(false);
static HAS_RECORDED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "native-development-hooks")]
static SHOWN_CURRENT: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "native-development-hooks")]
static SHOWN_PREVIOUS: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "native-development-hooks")]
static OPEN_REQUESTED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "native-development-hooks")]
static OPEN_AUTHORIZED: AtomicBool = AtomicBool::new(false);

pub(crate) fn has_session() -> bool {
    HAS_SESSION.load(Ordering::Acquire)
}

fn log_deleted_attachments(profile: &embercord_core::Profile) -> bool {
    profile
        .plugins
        .get("MessageLogger")
        .and_then(|entry| entry.settings.get("logDeletedAttachments"))
        .map_or(true, crate::config::source_condition)
}

pub(crate) fn configure_attachments(profile: &embercord_core::Profile) {
    let _ = RETAIN_REMOVED_ATTACHMENTS.set(log_deleted_attachments(profile));
}

pub(crate) fn retain_removed_attachments_enabled() -> bool {
    RETAIN_REMOVED_ATTACHMENTS
        .get()
        .copied()
        .unwrap_or_default()
}

pub(crate) fn bind_workspace(workspace: [u32; 2], account: NonZeroU64) -> Option<Session> {
    let mut state = STATE.lock().ok()?;
    let prior = state.active;
    let session = state.bind_workspace(workspace, account)?;
    if prior.is_some_and(|prior| prior != session) {
        HAS_RECORDED.store(false, Ordering::Release);
        #[cfg(feature = "native-development-hooks")]
        DIRTY.store(true, Ordering::Release);
    }
    HAS_SESSION.store(true, Ordering::Release);
    Some(session)
}

pub(crate) fn disabled() {
    let Ok(mut state) = STATE.lock() else { return };
    // Keep the generation and any logout tombstone. Re-enabling the same
    // account must never make an earlier event or menu current again.
    state.disabled = true;
    state.history = ProcessHistory::default();
    HAS_SESSION.store(false, Ordering::Release);
    HAS_RECORDED.store(false, Ordering::Release);
    #[cfg(feature = "native-development-hooks")]
    {
        state.channels.clear();
        DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) struct Delivery {
    pub(crate) session: Session,
    pub(crate) profile: Arc<embercord_core::Profile>,
}

impl Delivery {
    pub(crate) fn begin(account: impl FnOnce() -> Option<NonZeroU64>) -> Option<Self> {
        crate::config::with_logger_enabled(|profile| {
            let account = account()?;
            let session = STATE.lock().ok()?.delivery_session(account)?;
            HAS_SESSION.store(true, Ordering::Release);
            Some(Self { session, profile })
        })
    }

    /// Do not commit across a filter change. Unrelated preference saves
    /// keep the same rules. All record paths recheck the session under STATE.
    pub(crate) fn finish(self, account: Option<NonZeroU64>) -> Option<Self> {
        if account != Some(self.session.account) {
            return None;
        }
        let current = crate::config::active_profile("MessageLogger")?;
        (Arc::ptr_eq(&current, &self.profile)
            || current.plugins.get("MessageLogger") == self.profile.plugins.get("MessageLogger"))
        .then_some(self)
    }
}

pub(crate) fn current_session(account: NonZeroU64) -> Option<Session> {
    let state = STATE.lock().ok()?;
    state
        .active
        .filter(|session| state.is_current(*session) && session.account == account)
}

pub(crate) fn logout_session() -> Option<Session> {
    STATE.lock().ok()?.active
}

pub(crate) fn signed_out(account: NonZeroU64, prior: Option<Session>) {
    let Ok(mut state) = STATE.lock() else { return };
    if state.expire(account, prior) {
        HAS_RECORDED.store(false, Ordering::Release);
        HAS_SESSION.store(true, Ordering::Release);
        #[cfg(feature = "native-development-hooks")]
        DIRTY.store(true, Ordering::Release);
    }
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn opening(authorized: bool) {
    let stage = if authorized {
        &OPEN_AUTHORIZED
    } else {
        &OPEN_REQUESTED
    };
    if !stage.swap(true, Ordering::AcqRel) {
        DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) fn has_recorded() -> bool {
    HAS_RECORDED.load(Ordering::Acquire)
}

/// A native message can be deleted while its menu is still open. Keep the
/// surface that offered the action through activation and the pending draw.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum MenuRow {
    Ordinary,
    Retained,
}

impl MenuRow {
    fn matches(self, message: &LoggedMessage<'_>) -> bool {
        message.deleted == (self == Self::Retained)
    }

    pub(crate) fn entry(self, session: Session, key: MessageKey) -> Option<MenuEntry> {
        STATE.lock().ok()?.menu_entry(session, key, self)
    }
}

/// A clear followed by another edit can reuse the same row, key and
/// authenticated session. Only an action offered for this history may act.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct MenuEntry {
    pub(crate) row: MenuRow,
    id: HistoryId,
}

impl MenuEntry {
    pub(crate) fn available(self, session: Session, key: MessageKey) -> bool {
        self.row.entry(session, key) == Some(self)
    }

    // Called while projecting the retained range. A cached card can outlive
    // a clear and a later deletion at the same message key.
    #[cfg(feature = "native-development-hooks")]
    fn retained(history: &ProcessHistory, account: NonZeroU64, key: MessageKey) -> Option<Self> {
        Some(Self {
            row: MenuRow::Retained,
            id: history.history_id(account, key)?,
        })
    }

    #[cfg(feature = "native-development-hooks")]
    pub(crate) fn retained_text(self, session: Session, key: MessageKey) -> Option<String> {
        let state = STATE.lock().ok()?;
        (state.menu_entry(session, key, MenuRow::Retained)? == self).then_some(())?;
        Some(
            state
                .history
                .message(session.account, key)?
                .content
                .to_owned(),
        )
    }
}

impl State {
    fn menu_entry(&self, session: Session, key: MessageKey, row: MenuRow) -> Option<MenuEntry> {
        if !self.is_current(session) {
            return None;
        }
        let id = self.history.history_id(session.account, key)?;
        row.matches(&self.history.message(session.account, key)?)
            .then_some(MenuEntry { row, id })
    }

    #[cfg(test)]
    fn menu_available(&self, session: Session, key: MessageKey, row: MenuRow) -> bool {
        self.menu_entry(session, key, row).is_some()
    }

    fn clear_from_menu(&mut self, session: Session, key: MessageKey, entry: MenuEntry) -> bool {
        self.menu_entry(session, key, entry.row) == Some(entry) && self.clear(session.account, key)
    }
}

/// A clear, a deletion or a session change can invalidate the originating
/// control while its request is waiting for the Workspace render.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HistorySource {
    Menu(MenuEntry),
    OrdinaryMarker,
    /// A native edited caption can exist before we see any previous text.
    CurrentMarker(i64),
    RetainedMarker,
}

impl HistorySource {
    fn stock(message: &LoggedMessage<'_>) -> Option<Self> {
        if message.deleted {
            None
        } else if !message.edits.is_empty() {
            Some(Self::OrdinaryMarker)
        } else {
            message.origin.edited_ms.map(Self::CurrentMarker)
        }
    }

    fn accepts(self, message: &LoggedMessage<'_>) -> bool {
        match self {
            Self::Menu(entry) => entry.row.matches(message) && !message.edits.is_empty(),
            Self::OrdinaryMarker | Self::CurrentMarker(_) => Self::stock(message) == Some(self),
            Self::RetainedMarker => message.deleted && message.origin.edited_ms.is_some(),
        }
    }

    pub(crate) fn available(self, session: Session, key: MessageKey) -> bool {
        STATE
            .lock()
            .is_ok_and(|state| state.can_open(session, key, self))
    }

    /// Arrow navigation only needs the last index. Do not copy the current
    /// message body and timestamp strip before selecting a different revision.
    pub(crate) fn latest_index(self, session: Session, key: MessageKey) -> Option<usize> {
        let state = STATE.lock().ok()?;
        Some(state.panel_message(session, key, self)?.edits.len())
    }
}

impl State {
    fn can_open(&self, session: Session, key: MessageKey, source: HistorySource) -> bool {
        self.panel_message(session, key, source).is_some()
    }

    fn panel_message(
        &self,
        session: Session,
        key: MessageKey,
        source: HistorySource,
    ) -> Option<LoggedMessage<'_>> {
        if !self.is_current(session) {
            return None;
        }
        if let HistorySource::Menu(entry) = source
            && self.history.history_id(session.account, key) != Some(entry.id)
        {
            return None;
        }
        let message = self.history.message(session.account, key)?;
        source.accepts(&message).then_some(message)
    }

    fn stock_caption(&self, session: Session, key: MessageKey) -> Option<HistorySource> {
        if !self.is_current(session) {
            return None;
        }
        HistorySource::stock(&self.history.message(session.account, key)?)
    }

    fn stock_caption_action(&self, session: Session, key: MessageKey) -> Option<HistorySource> {
        match self.stock_caption(session, key)? {
            HistorySource::OrdinaryMarker => self
                .menu_entry(session, key, MenuRow::Ordinary)
                .map(HistorySource::Menu),
            source @ HistorySource::CurrentMarker(_) => Some(source),
            _ => None,
        }
    }

    fn inline_revisions(&self, session: Session, key: MessageKey) -> Option<&[Edit]> {
        if !self.is_current(session) {
            return None;
        }
        let message = self.history.message(session.account, key)?;
        (!message.deleted && !message.edits.is_empty()).then_some(message.edits)
    }
}

pub(crate) fn stock_caption(session: Session, key: MessageKey) -> Option<HistorySource> {
    STATE.lock().ok()?.stock_caption(session, key)
}

/// Capture the history identity for a stock caption click under the caption's state read.
pub(crate) fn stock_caption_action(session: Session, key: MessageKey) -> Option<HistorySource> {
    STATE.lock().ok()?.stock_caption_action(session, key)
}

pub(crate) fn inline_revisions(session: Session, key: MessageKey) -> Option<Vec<Edit>> {
    Some(STATE.lock().ok()?.inline_revisions(session, key)?.to_vec())
}

pub(crate) fn has_channel_history(session: Session, channel: NonZeroU64) -> bool {
    STATE.lock().is_ok_and(|state| {
        state.is_current(session) && state.history.has_channel_history(session.account, channel)
    })
}

/// Serialize with delivery. Never call into the UI while holding STATE.
pub(crate) fn clear_channel(session: Session, channel: NonZeroU64) -> Vec<MessageKey> {
    let Ok(mut state) = STATE.lock() else {
        return Vec::new();
    };
    if !state.is_current(session) {
        return Vec::new();
    }
    state.clear_channel(session.account, channel)
}

pub(crate) fn inline_edits_enabled(profile: &embercord_core::Profile) -> bool {
    profile
        .plugins
        .get("MessageLogger")
        .and_then(|entry| entry.settings.get("inlineEdits"))
        .map_or(true, crate::config::source_condition)
}

pub(crate) fn is_retained(account: NonZeroU64, key: MessageKey) -> bool {
    STATE.lock().is_ok_and(|state| {
        state
            .history
            .message(account, key)
            .is_some_and(|message| message.deleted)
    })
}

pub(crate) fn retained_body(session: Session, key: MessageKey) -> Option<String> {
    let state = STATE.lock().ok()?;
    state.is_current(session).then_some(())?;
    let message = state.history.message(session.account, key)?;
    message.deleted.then(|| message.content.to_owned())
}

/// Ownership copied while this exact session still has a retained deletion.
/// A shortcut must never turn into a general clear of later inline edits.
#[derive(Clone, Copy)]
pub(crate) struct Shortcut {
    session: Session,
    workspace: [u32; 2],
    history_id: HistoryId,
    pub(crate) key: MessageKey,
    pub(crate) metadata: UpdateMetadata,
}

impl State {
    fn shortcut(&self, session: Session, key: MessageKey) -> Option<Shortcut> {
        self.is_current(session).then_some(())?;
        Some(Shortcut {
            session,
            workspace: self.workspace?,
            history_id: self.history.history_id(session.account, key)?,
            key,
            metadata: self.history.retained_metadata(session.account, key)?,
        })
    }

    fn clear_shortcut(&mut self, shortcut: Shortcut) -> bool {
        let Some(current) = self.shortcut(shortcut.session, shortcut.key) else {
            return false;
        };
        let before = shortcut.metadata;
        let after = current.metadata;
        current.workspace == shortcut.workspace
            && current.history_id == shortcut.history_id
            && before.author == after.author
            && before.user_app_owner == after.user_app_owner
            && before.guild == after.guild
            && self.clear(shortcut.session.account, shortcut.key)
    }
}

pub(crate) fn shortcut(
    session: Session,
    workspace: [u32; 2],
    key: MessageKey,
    entry: MenuEntry,
) -> Option<Shortcut> {
    let grant = STATE.lock().ok()?.shortcut(session, key)?;
    (grant.workspace == workspace && entry.row == MenuRow::Retained && entry.id == grant.history_id)
        .then_some(grant)
}

pub(crate) fn clear_shortcut(shortcut: Shortcut) -> bool {
    STATE
        .lock()
        .is_ok_and(|mut state| state.clear_shortcut(shortcut))
}

/// Bound the native controls and interned widget IDs, never the number of edits.
pub(crate) const TABS_PER_PAGE: usize = 6;

pub(crate) struct Revision {
    pub(crate) index: usize,
    pub(crate) earlier_count: usize,
    pub(crate) start: usize,
    pub(crate) timestamps: Vec<Option<i64>>,
    pub(crate) unavailable_original: Option<i64>,
    pub(crate) content: String,
}

fn project_revision(message: LoggedMessage<'_>, selected_index: Option<usize>) -> Option<Revision> {
    let earlier_count = message.edits.len();
    if earlier_count == 0 && !message.deleted && message.origin.edited_ms.is_none() {
        return None;
    }
    let index = selected_index.unwrap_or(earlier_count);
    if index > earlier_count {
        return None;
    }
    let content = message
        .edits
        .get(index)
        .map_or(message.content, |edit| edit.previous_content.as_str());
    // The edit at i replaced content i. Its timestamp belongs to version i+1.
    // Start the last page at the newest end so the current tab opens in context.
    let end = earlier_count + 1 - (earlier_count - index) / TABS_PER_PAGE * TABS_PER_PAGE;
    let start = end.saturating_sub(TABS_PER_PAGE);
    let timestamps = (start..end)
        .map(|i| match i.checked_sub(1) {
            Some(previous) => Some(message.edits[previous].timestamp_ms),
            None => message.origin.first_ms,
        })
        .collect();
    Some(Revision {
        index,
        earlier_count,
        start,
        timestamps,
        unavailable_original: message.origin.unavailable_original().filter(|_| start == 0),
        content: content.to_owned(),
    })
}

impl State {
    #[cfg(test)]
    fn revision(
        &self,
        session: Session,
        key: MessageKey,
        index: Option<usize>,
    ) -> Option<Revision> {
        if !self.is_current(session) {
            return None;
        }
        project_revision(self.history.message(session.account, key)?, index)
    }

    fn panel_revision(
        &self,
        session: Session,
        key: MessageKey,
        source: HistorySource,
        index: Option<usize>,
    ) -> Option<Revision> {
        // Never reinterpret an old menu or inline tab as the newly surviving
        // current-only caption after a clear. Check and copy in one borrow.
        project_revision(self.panel_message(session, key, source)?, index)
    }
}

pub(crate) fn revision(
    session: Session,
    key: MessageKey,
    source: HistorySource,
    index: Option<usize>,
) -> Option<Revision> {
    STATE
        .lock()
        .ok()?
        .panel_revision(session, key, source, index)
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn shown(earlier: bool) {
    let shown = if earlier {
        &SHOWN_PREVIOUS
    } else {
        &SHOWN_CURRENT
    };
    if !shown.swap(true, Ordering::AcqRel) {
        DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) fn clear_from_menu(session: Session, key: MessageKey, entry: MenuEntry) -> bool {
    let Ok(mut state) = STATE.lock() else {
        return false;
    };
    state.clear_from_menu(session, key, entry)
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn receipt_changed() {
    DIRTY.store(true, Ordering::Release);
}

/// Disposable records for a verified range trial. No fixture overwrites a cached key.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn seed_deleted_fixture(account: NonZeroU64, keys: [MessageKey; 3]) -> bool {
    let Ok(mut state) = STATE.lock() else {
        return false;
    };
    seed_deleted(&mut state, account, keys)
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn saved_filters_requested() -> bool {
    crate::settings_official::no_send_trial_requested()
        && !requested()
        && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_SAVED_FILTER_FIXTURE")
            .is_some_and(|value| value == "1")
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn seed_boundary_fixture(
    session: Session,
    anchor: MessageKey,
    boundary: Boundary,
    context: Option<ChannelContext>,
) -> bool {
    let keys = [1, 2, 3].map(|step| {
        let id = match boundary {
            Boundary::Newest => anchor.message().get().checked_add(step)?,
            Boundary::Oldest => anchor.message().get().checked_sub(4 - step)?,
        };
        MessageKey::new(anchor.channel().get(), id)
    });
    let [Some(a), Some(b), Some(c)] = keys else {
        return false;
    };
    // This opt-in exercises the real saved capture filters on local rows. Never
    // use it for the fixed three-row measurement fixture or gateway traffic.
    if !crate::command_runtime::no_send_guard_status().0
        || context.is_some() != saved_filters_requested()
        || context.is_some_and(|c| {
            c.parent == OptionalSnowflake::Missing || c.guild == OptionalSnowflake::Missing
        })
    {
        return false;
    }
    let profile = context.map(|channel| (crate::config::snapshot(), channel));
    let Ok(mut state) = STATE.lock() else {
        return false;
    };
    if !state.is_current(session) {
        return false;
    }
    match profile {
        Some((profile, channel)) => seed_local_rows(
            &mut state,
            session.account,
            [a, b, c],
            &capture_options(&profile),
            channel,
        ),
        None => seed_deleted(&mut state, session.account, [a, b, c]),
    }
}

#[cfg(feature = "native-development-hooks")]
fn fixture_other_author(account: NonZeroU64) -> NonZeroU64 {
    if account == NonZeroU64::MIN {
        NonZeroU64::new(2).unwrap()
    } else {
        NonZeroU64::MIN
    }
}

#[cfg(feature = "native-development-hooks")]
fn fixture_guild_tag() -> Option<GuildTag> {
    GuildTag::displayed(
        Some(true),
        NonZeroU64::MIN,
        "DUSK",
        Some("f1000000000000000000000000000003"),
    )
}

/// Reserved in-memory fixture descriptors in portrait A, portrait B, badge order.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn fixture_sender_assets(account: NonZeroU64) -> [Option<Asset>; 3] {
    [
        Asset::avatar(
            account,
            None,
            Some("f1000000000000000000000000000001"),
            None,
        ),
        Asset::avatar(
            fixture_other_author(account),
            None,
            Some("f1000000000000000000000000000002"),
            None,
        ),
        fixture_guild_tag().and_then(|tag| tag.badge),
    ]
}

#[cfg(feature = "native-development-hooks")]
fn seed_deleted(state: &mut State, account: NonZeroU64, keys: [MessageKey; 3]) -> bool {
    seed_local_rows(
        state,
        account,
        keys,
        &CaptureOptions {
            edits: EditOptions::default(),
            log_deletes: true,
        },
        ChannelContext::default(),
    )
}

// Keep the newest edge and row B's final content unchanged. With Inline
// Edits off, the long-history run changes only the marker's revision list.
#[cfg(feature = "native-development-hooks")]
fn seed_edited_row(
    state: &mut State,
    account: NonZeroU64,
    key: MessageKey,
    options: &EditOptions<'_>,
    metadata: UpdateMetadata,
    latest: &str,
    paged: bool,
) -> bool {
    let sent = 1_704_110_400_000;
    let initial = if latest.contains("||") {
        "Local B ||before|| text"
    } else {
        "Earlier local deletion B"
    };
    if !state.history.receive_version(
        account,
        key,
        initial.into(),
        Some(metadata),
        VersionOrigin::from_message(Some(sent), paged.then_some(sent + 1_000)),
    ) {
        return false;
    }
    let mut edit = |offset, content| {
        if state.history.edit(
            account,
            options,
            IncomingEdit {
                key,
                content: Some(content),
                edited_at_ms: Some(sent + offset),
                metadata,
            },
        ) {
            state.counts.fixture_revisions = state.counts.fixture_revisions.saturating_add(1);
        }
    };
    if paged {
        // Two independent versions deliberately share a localized time label.
        for (index, ms) in [5_000, 10_000, 15_000, 20_000, 20_500, 35_000, 45_000]
            .into_iter()
            .enumerate()
        {
            let version = index + 2;
            let content = if version <= 3 {
                // Equal, scrollable heights make a carried scroll offset
                // observable on switching between plain and masked content.
                let mut lines = (1..=28)
                    .map(|line| format!("Local B version {version} · line {line}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                if version == 3 {
                    lines.push_str(" ||hidden 3||");
                }
                lines
            } else {
                format!("Local B version {version} ||hidden {version}||")
            };
            edit(ms, content);
        }
    }
    edit(60_000, latest.into());
    true
}

#[cfg(feature = "native-development-hooks")]
fn seed_local_rows(
    state: &mut State,
    account: NonZeroU64,
    keys: [MessageKey; 3],
    capture: &CaptureOptions<'_>,
    context: ChannelContext,
) -> bool {
    if keys
        .iter()
        .any(|&key| state.history.message(account, key).is_some())
    {
        return false;
    }
    let other = fixture_other_author(account);
    let [first_avatar, other_avatar, _] = fixture_sender_assets(account);
    let metadata = [
        UpdateMetadata {
            author: OptionalSnowflake::Id(account),
            ..UpdateMetadata::default()
        },
        UpdateMetadata {
            author: OptionalSnowflake::Id(other),
            ..UpdateMetadata::default()
        },
        UpdateMetadata {
            author: OptionalSnowflake::Id(other),
            user_app_owner: Some(account),
            ..UpdateMetadata::default()
        },
    ];
    let options = &capture.edits;
    let file_fixture = file_fixture_requested();
    let edited_fixture = crate::command_runtime::no_send_guard_status().0
        && !requested()
        && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_DELETED_EDIT_FIXTURE")
            .is_some_and(|value| value == "1");
    let spoilers = edited_fixture
        && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_SPOILER_FIXTURE")
            .is_some_and(|value| value == "1");
    let paged = spoilers
        && saved_filters_requested()
        && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_PAGED_FIXTURE")
            .is_some_and(|value| value == "1");
    let texts = if spoilers {
        [
            "Local A ||blue sky|| and ||🌙 night||.",
            "Local B ||latest|| text",
            "Local test deletion C",
        ]
    } else {
        [
            "Local test deletion A",
            "Local test deletion B",
            "Local test deletion C",
        ]
    };
    // Keep an older header next to two recent ones in the guarded row trial.
    // Read the clock once at seeding, never during measurement or redraw.
    let recent = (!edited_fixture
        && !requested()
        && crate::message_click_runtime::manual_trial_requested()
        && crate::command_runtime::no_send_guard_status().0)
        .then(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
        })
        .flatten()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok());
    let mut retained = 0u64;
    // Delivery order and display order deliberately differ in the fixture.
    for ((key, text), metadata) in keys.into_iter().zip(texts).zip(metadata).rev() {
        let metadata = metadata.with_channel(context);
        let received = if edited_fixture && key == keys[1] {
            seed_edited_row(state, account, key, options, metadata, text, paged)
        } else if edited_fixture && key == keys[2] {
            // This edit predates capture. Only the current message is known.
            let sent = 1_704_110_400_000;
            state.history.receive_version(
                account,
                key,
                text.into(),
                Some(metadata),
                VersionOrigin::from_message(Some(sent), Some(sent + 120_000)),
            )
        } else {
            let minute = keys.iter().position(|&id| id == key).unwrap_or_default() as i64;
            let sent = match (minute, recent) {
                (1, Some(now)) => now - 60_000,
                (2, Some(now)) => now,
                _ => 1_704_110_400_000 + minute * 60_000,
            };
            state.history.receive_version(
                account,
                key,
                text.into(),
                Some(metadata),
                VersionOrigin::from_message(Some(sent), None),
            )
        };
        if received && let OptionalSnowflake::Id(author) = metadata.author {
            let first = key == keys[0];
            let label = if first { "Rowan" } else { "Kai" };
            let mut profile = Presentation::named(label);
            if first {
                profile.avatar = first_avatar.clone();
                profile.tag = fixture_guild_tag();
            } else {
                profile.avatar = other_avatar.clone();
            }
            state.history.remember_sender(account, key, author, profile);
        }
        if received && file_fixture && key == keys[0] {
            let files = if !requested()
                && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_MIXED_FILES_FIXTURE")
                    .is_some_and(|value| value == "1")
            {
                mixed_fixture_files()
            } else {
                vec![fixture_file(key.message())]
            };
            state.history.remember_attachments(account, key, files);
        }
        if !received {
            for key in keys {
                state.history.clear(account, key);
            }
            return false;
        }
        retained += u64::from(
            state
                .history
                .delete(account, key, options, capture.log_deletes),
        );
    }
    // Count only completed local batches. All filtered is distinct from
    // an unverified edge, a duplicate key or an unavailable Store read.
    state.counts.fixture_rows_retained =
        state.counts.fixture_rows_retained.saturating_add(retained);
    state.counts.fixture_rows_filtered = state
        .counts
        .fixture_rows_filtered
        .saturating_add(keys.len() as u64 - retained);
    DIRTY.store(true, Ordering::Release);
    if retained == 0 {
        return false;
    }
    HAS_RECORDED.store(true, Ordering::Release);
    true
}

/// Copy only owned test records from the cache's ordered authenticated range.
/// The UI consumes these after the history lock is released.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn retained_fixture_between(
    account: NonZeroU64,
    earlier: MessageKey,
    later: MessageKey,
    members: [MessageKey; 3],
) -> Vec<(usize, MessageKey, String, MenuEntry)> {
    let Ok(state) = STATE.lock() else {
        return Vec::new();
    };
    state
        .history
        .retained_between(account, earlier, later)
        .filter_map(|(key, text)| {
            let slot = members.iter().position(|member| *member == key)?;
            let entry = MenuEntry::retained(&state.history, account, key)?;
            Some((slot, key, text.to_owned(), entry))
        })
        .collect()
}

#[cfg(any(feature = "native-development-hooks", test))]
#[derive(Default)]
pub(crate) struct RowHistory {
    pub(crate) retained: Vec<RetainedRow>,
    pub(crate) revisions: Vec<Edit>,
    pub(crate) files: Vec<RetainedFile>,
}

#[cfg(any(feature = "native-development-hooks", test))]
pub(crate) struct RetainedRow {
    pub(crate) key: MessageKey,
    #[cfg(feature = "native-development-hooks")]
    pub(crate) entry: Option<MenuEntry>,
    pub(crate) sender: Option<Arc<Presentation>>,
    pub(crate) sent_ms: Option<i64>,
    pub(crate) text: Option<String>,
    pub(crate) files: Vec<RetainedFile>,
    pub(crate) edits: Option<RetainedEdits>,
}

#[cfg(any(feature = "native-development-hooks", test))]
pub(crate) struct RetainedEdits {
    pub(crate) latest_ms: i64,
    pub(crate) prior: Vec<Edit>,
}

#[cfg(any(feature = "native-development-hooks", test))]
impl RetainedRow {
    pub(crate) fn layout_key(&self) -> (MessageKey, usize) {
        (
            self.key,
            self.edits.as_ref().map_or(0, |edits| edits.prior.len() + 1),
        )
    }
}

#[cfg(any(feature = "native-development-hooks", test))]
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RetainedFile {
    pub(crate) filename: String,
    pub(crate) bytes: Option<u64>,
}

#[cfg(any(feature = "native-development-hooks", test))]
fn retained_file(attachment: &Attachment) -> Option<RetainedFile> {
    let fields = &attachment.fields;
    let filename = fields.get("filename")?.as_str()?;
    // A plain label bypasses the native media and concealment controls. Do not
    // expose names or sizes when supplied protection metadata is unrecognized.
    let unverified = fields
        .get("flags")
        .is_some_and(|flags| flags.as_u64() != Some(0))
        || fields
            .get("ephemeral")
            .is_some_and(|value| value.as_bool() != Some(false));
    let media = fields
        .get("content_type")
        .and_then(Value::as_str)
        .and_then(|mime| mime.split_once('/'))
        .is_some_and(|(kind, _)| {
            ["image", "video", "audio"]
                .iter()
                .any(|media| kind.trim().eq_ignore_ascii_case(media))
        });
    if !attachment.deleted
        || unverified
        || media
        || fields.get("width").and_then(Value::as_u64).is_some()
        || fields.get("height").and_then(Value::as_u64).is_some()
        || filename.is_empty()
        || filename.starts_with("SPOILER_")
    {
        return None;
    }
    Some(RetainedFile {
        filename: filename.chars().take(160).collect(),
        bytes: fields.get("size").and_then(Value::as_u64),
    })
}

#[cfg(any(feature = "native-development-hooks", test))]
fn project_retained(
    history: &ProcessHistory,
    account: NonZeroU64,
    key: MessageKey,
    text: &str,
    show_text: bool,
    show_revisions: bool,
) -> RetainedRow {
    let message = show_text
        .then(|| history.message(account, key))
        .flatten()
        .filter(|message| message.deleted);
    let edits = message.as_ref().and_then(|message| {
        Some(RetainedEdits {
            latest_ms: message.origin.edited_ms?,
            prior: if show_revisions {
                message.edits.to_vec()
            } else {
                Vec::new()
            },
        })
    });
    let sent_ms = message
        .as_ref()
        .and_then(|message| message.origin.original_ms);
    let files = message.map_or_else(Vec::new, |message| {
        message
            .attachments
            .iter()
            .filter_map(retained_file)
            .collect()
    });
    RetainedRow {
        key,
        #[cfg(feature = "native-development-hooks")]
        entry: show_text
            .then(|| MenuEntry::retained(history, account, key))
            .flatten(),
        sent_ms,
        sender: if show_text {
            history.retained_sender(account, key).cloned()
        } else {
            None
        },
        text: show_text.then(|| text.to_owned()),
        files,
        edits,
    }
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn has_boundary_history(
    account: NonZeroU64,
    key: MessageKey,
    boundary: Boundary,
) -> bool {
    STATE.lock().is_ok_and(|state| match boundary {
        Boundary::Newest => state.history.retained_after(account, key).next().is_some(),
        Boundary::Oldest => state.history.retained_before(account, key).next().is_some(),
    })
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn boundary_history(
    account: NonZeroU64,
    key: MessageKey,
    boundary: Boundary,
    show_text: bool,
    show_revisions: bool,
) -> Vec<RetainedRow> {
    let Ok(state) = STATE.lock() else {
        return Vec::new();
    };
    let project = |(key, text)| {
        project_retained(
            &state.history,
            account,
            key,
            text,
            show_text,
            show_revisions,
        )
    };
    match boundary {
        Boundary::Newest => state
            .history
            .retained_after(account, key)
            .map(project)
            .collect(),
        Boundary::Oldest => state
            .history
            .retained_before(account, key)
            .map(project)
            .collect(),
    }
}

#[cfg(any(feature = "native-development-hooks", test))]
pub(crate) fn row_history(
    account: NonZeroU64,
    key: MessageKey,
    previous: Option<MessageKey>,
    show_retained_text: bool,
    current: bool,
    show_revisions: bool,
) -> RowHistory {
    if previous.is_none() && !current {
        return RowHistory::default();
    }
    let Ok(state) = STATE.lock() else {
        return RowHistory::default();
    };
    project_row_history(
        &state.history,
        account,
        key,
        previous,
        show_retained_text,
        current,
        show_revisions,
    )
}

#[cfg(any(feature = "native-development-hooks", test))]
fn project_row_history(
    history: &ProcessHistory,
    account: NonZeroU64,
    key: MessageKey,
    previous: Option<MessageKey>,
    show_retained_text: bool,
    current: bool,
    show_revisions: bool,
) -> RowHistory {
    let retained = previous.map_or_else(Vec::new, |earlier| {
        history
            .retained_between(account, earlier, key)
            .map(|(key, text)| {
                project_retained(
                    history,
                    account,
                    key,
                    text,
                    show_retained_text,
                    show_revisions,
                )
            })
            .collect()
    });
    let current = current
        .then(|| history.message(account, key))
        .flatten()
        .filter(|message| !message.deleted);
    let revisions = current
        .as_ref()
        .filter(|_| show_revisions)
        .map_or_else(Vec::new, |message| message.edits.to_vec());
    let files = current.map_or_else(Vec::new, |message| {
        message
            .attachments
            .iter()
            .filter_map(retained_file)
            .collect()
    });
    RowHistory {
        retained,
        revisions,
        files,
    }
}

#[cfg(any(feature = "native-development-hooks", test))]
fn fixture_file(id: NonZeroU64) -> Attachment {
    Attachment {
        id,
        deleted: false,
        fields: serde_json::json!({
            "id": id.to_string(),
            "filename": "local-attachment.txt",
            "size": 1024,
            "content_type": "text/plain",
        }),
    }
}

/// Local metadata only. The first and last entries should produce ordinary file tiles.
#[cfg(any(feature = "native-development-hooks", test))]
fn mixed_fixture_files() -> Vec<Attachment> {
    let mut files: Vec<_> = (1..=6)
        .map(|id| fixture_file(NonZeroU64::new(id).unwrap()))
        .collect();
    files[0].fields["filename"] = "first-notes.txt".into();
    files[0].fields["flags"] = 0.into();
    files[1].fields["filename"] = "SPOILER_hidden.txt".into();
    files[2].fields["ephemeral"] = true.into();
    files[3].fields["flags"] = 1.into();
    files[4].fields["filename"] = "still.png".into();
    files[4].fields["content_type"] = "Image/PNG".into();
    files[5].fields["filename"] = "last-notes.txt".into();
    files[5].fields["ephemeral"] = false.into();
    files[5].fields["size"] = 2048.into();
    files
}

/// Seed an attachment-only removal in the fixture cache for a live native row.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn seed_test_attachment_removal(
    account: NonZeroU64,
    key: MessageKey,
    current: String,
) -> bool {
    let Ok(mut state) = STATE.lock() else {
        return false;
    };
    if state.history.message(account, key).is_some() {
        return false;
    }
    let metadata = UpdateMetadata::default();
    if !state.history.receive(account, key, current, metadata)
        || !state
            .history
            .remember_attachments(account, key, vec![fixture_file(key.message())])
    {
        return false;
    }
    if !state.history.update_attachments(
        account,
        &EditOptions::default(),
        true,
        key,
        metadata,
        Vec::new(),
    ) {
        return false;
    }
    HAS_RECORDED.store(true, Ordering::Release);
    DIRTY.store(true, Ordering::Release);
    true
}

/// Exact native row fixture. Used only when both development modes are requested.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn seed_test_revision(account: NonZeroU64, key: MessageKey, current: &str) {
    let Ok(mut state) = STATE.lock() else { return };
    let metadata = UpdateMetadata::default();
    const FIRST: &str = "Earlier local test revision";
    const SECOND: &str = "Second local test revision";
    // Four consecutive civil minutes, including an unseen original. Never
    // derive fixture times from a real conversation or the system clock.
    const SENT: i64 = 1_704_110_400_000;
    if matches!(current, FIRST | SECOND)
        || !state.history.receive_version(
            account,
            key,
            FIRST.into(),
            Some(metadata),
            VersionOrigin::from_message(Some(SENT), Some(SENT + 60_000)),
        )
    {
        return;
    }
    for (content, edited_at_ms) in [(SECOND, SENT + 120_000), (current, SENT + 180_000)] {
        if state.history.edit(
            account,
            &EditOptions::default(),
            IncomingEdit {
                key,
                content: Some(content.to_owned()),
                edited_at_ms: Some(edited_at_ms),
                metadata,
            },
        ) {
            state.counts.fixture_revisions = state.counts.fixture_revisions.saturating_add(1);
            HAS_RECORDED.store(true, Ordering::Release);
            DIRTY.store(true, Ordering::Release);
        }
    }
}

#[cfg(test)]
fn missing(account: NonZeroU64, key: MessageKey) -> bool {
    STATE
        .lock()
        .is_ok_and(|state| state.history.message(account, key).is_none())
}

/// Isolated menu trial only. No live event intake is enabled in this mode.
/// A second click after clearing must use the original surviving baselines.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn seed_conversation_fixture(account: NonZeroU64, channel: NonZeroU64) {
    let key = |id| MessageKey::new(channel.get(), id).unwrap();
    let Ok(mut state) = STATE.lock() else { return };
    let State {
        history, counts, ..
    } = &mut *state;
    if history.has_channel_history(account, channel) {
        return;
    }
    let metadata = UpdateMetadata::default();
    let options = EditOptions::default();
    let update = |text: &str| IncomingEdit {
        key: key(1),
        content: Some(text.into()),
        edited_at_ms: Some(60_000),
        metadata,
    };
    match (
        history.message(account, key(1)),
        history.message(account, key(2)),
    ) {
        (None, None) if history.message(account, key(3)).is_none() => {
            if !history.receive(account, key(1), "before".into(), metadata)
                || !history.receive(account, key(2), "ordinary".into(), metadata)
                || !history.receive(account, key(3), "removed".into(), metadata)
                || !history.edit(account, &options, update("edited"))
                || !history.delete(account, key(3), &options, true)
            {
                return;
            }
            counts.fixture_conversations += 1;
        }
        (Some(live), Some(ordinary))
            if ordinary.content == "ordinary"
                && !ordinary.deleted
                && ordinary.edits.is_empty()
                && !live.deleted
                && live.edits.is_empty()
                && history.message(account, key(3)).is_none() =>
        {
            let (before, after) = match live.content {
                "edited" => ("edited", "follow-up"),
                "follow-up" => ("follow-up", "edited"),
                _ => return,
            };
            if !history.edit(account, &options, update(after))
                || !history.message(account, key(1)).is_some_and(|row| {
                    row.edits.len() == 1 && row.edits[0].previous_content == before
                })
            {
                return;
            }
            counts.fixture_followup_edits += 1;
        }
        _ => return,
    }
    counts.fixture_revisions += 1;
    HAS_RECORDED.store(true, Ordering::Release);
    DIRTY.store(true, Ordering::Release);
}

pub(crate) fn needs_deletion_snapshot(account: NonZeroU64, key: MessageKey) -> (bool, bool) {
    STATE.lock().map_or((false, false), |state| {
        (
            state.history.needs_deletion_snapshot(account, key),
            state.history.needs_attachment_snapshot(account, key),
        )
    })
}

fn can_retry_sender(
    history: &ProcessHistory,
    account: NonZeroU64,
    message: &GatewayMessage,
) -> bool {
    message
        .sender
        .as_ref()
        .is_some_and(|sender| sender.name.is_some())
        && history.needs_sender_confirmation(account, &message.edit)
}

pub(crate) fn needs_edit_snapshot(
    account: NonZeroU64,
    event: &GatewayMessage,
    context: ChannelContext,
    profile: &embercord_core::Profile,
) -> (bool, bool) {
    let key = event.edit.key;
    let Ok(state) = STATE.lock() else {
        return (false, false);
    };
    let attachments = state.history.needs_attachment_snapshot(account, key);
    if state.history.message(account, key).is_none() {
        return (true, attachments);
    }
    let retry = can_retry_sender(&state.history, account, event);
    drop(state);
    let allowed = retry && {
        let options = capture_options(profile);
        options.log_deletes
            && event
                .edit
                .metadata
                .with_channel(context)
                .eligible_for_deletion(key, &options.edits, account)
    };
    (allowed, attachments)
}

pub(crate) fn accepted_create(delivery: Delivery, message: GatewayMessage) {
    let Delivery { session, profile } = delivery;
    let options = capture_options(&profile);
    let Ok(mut state) = STATE.lock() else { return };
    if !record_create(&mut state, session, message, &options) {
        return;
    }
    #[cfg(feature = "native-development-hooks")]
    DIRTY.store(true, Ordering::Release);
}

fn record_create(
    state: &mut State,
    session: Session,
    message: GatewayMessage,
    options: &CaptureOptions<'_>,
) -> bool {
    let GatewayMessage {
        edit: message,
        original_ms,
        attachments,
        sender,
        ..
    } = message;
    let Some(content) = message.content else {
        return false;
    };
    if !state.is_current(session) {
        return false;
    }
    let account = session.account;
    #[cfg(feature = "native-development-hooks")]
    {
        state.counts.accepted_creates = state.counts.accepted_creates.saturating_add(1);
        state.channels.insert(message.key.channel());
    }
    let first_authority = state.history.needs_deletion_snapshot(account, message.key);
    let added = !message.metadata.is_ephemeral()
        && state.history.receive_version(
            account,
            message.key,
            content,
            matches!(message.metadata.author, OptionalSnowflake::Id(_)).then_some(message.metadata),
            VersionOrigin::from_message(original_ms, message.edited_at_ms),
        );
    if first_authority
        && options.log_deletes
        && let OptionalSnowflake::Id(author) = message.metadata.author
        && message
            .metadata
            .eligible_for_deletion(message.key, &options.edits, account)
    {
        state.history.remember_create_display(
            account,
            message.key,
            author,
            original_ms,
            sender.and_then(SenderUpdate::into_presentation),
        );
    }
    if added {
        #[cfg(feature = "native-development-hooks")]
        {
            state.counts.new_baselines = state.counts.new_baselines.saturating_add(1);
        }
        if let Some(attachments) = attachments {
            state
                .history
                .remember_attachments(account, message.key, attachments);
            #[cfg(feature = "native-development-hooks")]
            {
                state.counts.accepted_attachment_lists =
                    state.counts.accepted_attachment_lists.saturating_add(1);
            }
        }
    }
    true
}

pub(crate) fn accepted_update(
    delivery: Delivery,
    message: GatewayMessage,
    prior: Option<EditBaseline>,
    context: ChannelContext,
) {
    let Delivery { session, profile } = delivery;
    let options = capture_options(&profile);
    let Ok(mut state) = STATE.lock() else { return };
    let Some((key, recorded, attachment_history_changed)) = record_update(
        &mut state,
        session,
        message,
        prior,
        context,
        &options,
        retain_removed_attachments_enabled(),
    ) else {
        return;
    };
    if recorded || attachment_history_changed {
        HAS_RECORDED.store(true, Ordering::Release);
    }
    #[cfg(not(feature = "native-development-hooks"))]
    let _ = key;
    #[cfg(feature = "native-development-hooks")]
    {
        DIRTY.store(true, Ordering::Release);
        drop(state);
        if (attachment_history_changed || (recorded && inline_edits_enabled(&profile)))
            && crate::message_logger_rows::active_retained_channel(session.account)
                == Some(key.channel())
        {
            crate::refresh::redraw();
        }
    }
}

// A retry can only confirm the same already-observed version. An update
// alone cannot attach authority to locally retained text.
fn confirms_cached_version(
    history: &ProcessHistory,
    account: NonZeroU64,
    event: &GatewayMessage,
    prior: &EditBaseline,
    context: ChannelContext,
    options: &CaptureOptions<'_>,
) -> bool {
    let (Some(known), Some(content)) = (prior.metadata, prior.content.as_deref()) else {
        return false;
    };
    let edit = &event.edit;
    let wire = edit.metadata;
    let incoming = wire.with_channel(context);
    options.log_deletes
        && can_retry_sender(history, account, event)
        && known.author == incoming.author
        && known.guild == incoming.guild
        && known.guild != OptionalSnowflake::Missing
        && (wire.guild == OptionalSnowflake::Missing || wire.guild == known.guild)
        && (incoming.user_app_owner.is_none() || incoming.user_app_owner == known.user_app_owner)
        && known.eligible_for_deletion(edit.key, &options.edits, account)
        && incoming.with_missing_from(known).eligible_for_deletion(
            edit.key,
            &options.edits,
            account,
        )
        && history
            .message(account, edit.key)
            .is_some_and(|row| row.content == content)
}

fn record_update(
    state: &mut State,
    session: Session,
    message: GatewayMessage,
    prior: Option<EditBaseline>,
    context: ChannelContext,
    options: &CaptureOptions<'_>,
    retain_removed: bool,
) -> Option<(MessageKey, bool, bool)> {
    if !state.is_current(session) {
        return None;
    }
    let account = session.account;
    let new = state.history.message(account, message.edit.key).is_none();
    let first_miss = new && prior.is_none();
    let accept_baseline = new
        || prior.as_ref().is_some_and(|prior| {
            confirms_cached_version(&state.history, account, &message, prior, context, options)
        });
    let GatewayMessage {
        edit: mut message,
        original_ms,
        no_timestamp,
        attachments,
        sender,
    } = message;
    #[cfg(feature = "native-development-hooks")]
    {
        state.counts.accepted_updates = state.counts.accepted_updates.saturating_add(1);
        if matches!(context.parent, OptionalSnowflake::Id(_)) {
            state.counts.updates_with_channel_parent =
                state.counts.updates_with_channel_parent.saturating_add(1);
        }
        state.channels.insert(message.key.channel());
    }
    let wire_guild = message.metadata.guild;
    message.metadata = message.metadata.with_channel(context);
    let mut baseline_metadata = None;
    let prior_attachments = if let Some(prior) = prior.filter(|_| !message.metadata.is_ephemeral())
    {
        if accept_baseline && let Some(content) = prior.content {
            if let Some(metadata) = prior.metadata {
                // Only the canonical pre-edit message establishes authority.
                // A sparse edit can omit creation time. Only use the message's
                // own timestamp bits for the confirmed canonical baseline.
                // Never infer when the earlier text version began. A malformed
                // supplied timestamp is not evidence for sender backfill.
                baseline_metadata = Some(metadata);
                let original_ms = crate::message_logger_ui::original_time(
                    original_ms,
                    message.key.message().get(),
                    no_timestamp,
                );
                state.history.receive_version(
                    account,
                    message.key,
                    content,
                    Some(metadata),
                    VersionOrigin {
                        original_ms,
                        ..VersionOrigin::default()
                    },
                );
            } else {
                state
                    .history
                    .seed_edit_baseline(account, message.key, content);
            }
        }
        prior.attachments
    } else {
        None
    };
    // Validate display facts before filling omitted fields from the baseline.
    // A copied author ID must never authorize the sender on an update.
    let mut pending = None;
    if options.log_deletes
        && let Some(sender) = sender
        && (wire_guild == OptionalSnowflake::Missing || wire_guild == message.metadata.guild)
    {
        if first_miss {
            if message.content.is_some()
                && message
                    .metadata
                    .eligible_for_deletion(message.key, &options.edits, account)
            {
                let sent = crate::message_logger_ui::original_time(
                    original_ms,
                    message.key.message().get(),
                    no_timestamp,
                );
                pending = sent.zip(sender.into_presentation());
            }
        } else {
            state
                .history
                .remember_update_sender(account, &message, &options.edits, sender);
        }
    }
    if let Some(metadata) = baseline_metadata {
        message.metadata = message.metadata.with_missing_from(metadata);
    }
    let key = message.key;
    let metadata = message.metadata;
    let recorded =
        state
            .history
            .edit_with_original_time(account, &options.edits, message, original_ms);
    // Incoming text can establish the first row when the pre-edit text copy
    // failed. Seed its independently copied attachments before applying the update.
    if let Some(attachments) = prior_attachments {
        state.remember_native_attachments(account, key, attachments);
    }
    if let Some((sent, display)) = pending {
        state
            .history
            .defer_first_sender(account, key, metadata, sent, display);
    }
    let attachment_history_changed = attachments.is_some_and(|attachments| {
        #[cfg(feature = "native-development-hooks")]
        {
            state.counts.accepted_attachment_lists =
                state.counts.accepted_attachment_lists.saturating_add(1);
        }
        state.history.update_attachments(
            account,
            &options.edits,
            retain_removed,
            key,
            metadata,
            attachments,
        )
    });
    #[cfg(feature = "native-development-hooks")]
    {
        if recorded {
            state.counts.recorded_edits = state.counts.recorded_edits.saturating_add(1);
        }
        if new && state.history.message(account, key).is_some() {
            state.counts.new_baselines = state.counts.new_baselines.saturating_add(1);
        }
    }
    Some((key, recorded, attachment_history_changed))
}

pub(crate) fn accepted_delete(
    session: Session,
    keys: Vec<(MessageKey, DeleteBaseline)>,
    options: &CaptureOptions<'_>,
    context: ChannelContext,
) {
    #[cfg(feature = "native-development-hooks")]
    let active = crate::message_logger_rows::active_retained_channel(session.account);
    let Ok(mut state) = STATE.lock() else { return };
    let Some(effects) = record_deletions(
        &mut state,
        session,
        keys,
        options,
        context,
        #[cfg(feature = "native-development-hooks")]
        active,
    ) else {
        return;
    };
    if effects.retained {
        HAS_RECORDED.store(true, Ordering::Release);
    }
    #[cfg(feature = "native-development-hooks")]
    {
        DIRTY.store(true, Ordering::Release);
        drop(state);
        if effects.redraw {
            crate::refresh::redraw();
        }
    }
}

#[derive(Default)]
struct DeleteEffects {
    retained: bool,
    #[cfg(feature = "native-development-hooks")]
    redraw: bool,
}

fn record_deletions(
    state: &mut State,
    session: Session,
    keys: Vec<(MessageKey, DeleteBaseline)>,
    options: &CaptureOptions<'_>,
    context: ChannelContext,
    #[cfg(feature = "native-development-hooks")] active: Option<NonZeroU64>,
) -> Option<DeleteEffects> {
    if !state.is_current(session) {
        return None;
    }
    let account = session.account;
    let mut effects = DeleteEffects::default();
    for (key, baseline) in keys {
        #[cfg(feature = "native-development-hooks")]
        {
            state.counts.accepted_deletes = state.counts.accepted_deletes.saturating_add(1);
            if matches!(context.parent, OptionalSnowflake::Id(_)) {
                state.counts.deletions_with_channel_parent =
                    state.counts.deletions_with_channel_parent.saturating_add(1);
            }
            state.channels.insert(key.channel());
        }
        // A missing file list can trigger a read even when the older author
        // facts are complete. An explicit current exclusion wins over those
        // facts. A cache miss or unavailable reader says nothing about policy.
        let allowed = options.log_deletes && !matches!(baseline, DeleteBaseline::NativeFiltered);
        let native = match baseline {
            DeleteBaseline::Native {
                content,
                metadata,
                attachments,
            } => {
                let filled_message = state
                    .history
                    .use_deletion_snapshot(account, key, content, metadata);
                let filled_attachments = attachments.is_some_and(|attachments| {
                    state.remember_native_attachments(account, key, attachments)
                });
                filled_message || filled_attachments
            }
            DeleteBaseline::NativeMiss => {
                #[cfg(feature = "native-development-hooks")]
                {
                    state.counts.deleted_native_misses =
                        state.counts.deleted_native_misses.saturating_add(1);
                }
                false
            }
            DeleteBaseline::NativeRefused => {
                #[cfg(feature = "native-development-hooks")]
                {
                    state.counts.deleted_native_refusals =
                        state.counts.deleted_native_refusals.saturating_add(1);
                }
                false
            }
            DeleteBaseline::NativeFiltered => {
                #[cfg(feature = "native-development-hooks")]
                {
                    state.counts.deleted_native_filtered =
                        state.counts.deleted_native_filtered.saturating_add(1);
                }
                false
            }
            DeleteBaseline::Owned => false,
        };
        #[cfg(not(feature = "native-development-hooks"))]
        let _ = native;
        #[cfg(feature = "native-development-hooks")]
        let had_history = state.history.has_history(account, key);
        let retained =
            state
                .history
                .delete_in_channel(account, key, &options.edits, allowed, context);
        effects.retained |= retained;
        #[cfg(feature = "native-development-hooks")]
        {
            effects.redraw |= (retained || had_history) && active == Some(key.channel());
            if retained {
                state.counts.retained_deletes = state.counts.retained_deletes.saturating_add(1);
                if native {
                    state.counts.retained_native_deletes =
                        state.counts.retained_native_deletes.saturating_add(1);
                }
            }
        }
    }
    Some(effects)
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn flush() {
    if !DIRTY.swap(false, Ordering::AcqRel) {
        return;
    }
    let receipt = STATE.lock().ok().and_then(|state| {
        let [
            no_row,
            ambiguous,
            wrong_pane,
            wrong_scope,
            absent_revision,
            refused,
            wrapped,
        ] = crate::message_logger_rows::render_receipt();
        let [
            primary_capture,
            primary_bubble,
            wrapped_after_press,
        ] = crate::message_logger_rows::control_receipt();
        serde_json::to_vec_pretty(&serde_json::json!({
            "counts": &state.counts,
            "distinct_channels": state.channels.len(),
            "history_open_requested": OPEN_REQUESTED.load(Ordering::Acquire),
            "history_open_authorized": OPEN_AUTHORIZED.load(Ordering::Acquire),
            "history_current_shown": SHOWN_CURRENT.load(Ordering::Acquire),
            "history_previous_shown": SHOWN_PREVIOUS.load(Ordering::Acquire),
            "deleted_row_fixture_stages": crate::message_logger_rows::receipt(),
            "deleted_row_fixture_extent": crate::message_logger_rows::extent_receipt(),
            "retained_native_rows": crate::message_logger_rows::live_receipt(),
            "physical_shortcut": crate::message_click_runtime::manual_receipt(),
            "physical_click": crate::message_click_runtime::manual_click_receipt(),
            "physical_phase_counts": crate::message_click_runtime::manual_phase_counts(),
            "retained_current_files": crate::message_logger_rows::current_file_receipt(),
            "retained_native_groups": crate::message_logger_rows::live_group_receipt(),
            "inline_native_revisions": crate::message_logger_rows::inline_receipt(),
            "inline_text_column": crate::message_logger_rows::column_receipt(),
            "retained_native_menu": crate::message_logger_rows::live_menu_receipt(),
            "pin_menu_placement": crate::context_menu::official::conversation::pin_placement::receipt(),
            "pin_menu_actions": crate::pin_dms::trial::receipt(),
            "newest_window_edge_trial": crate::message_logger_window::receipt(crate::message_logger_window::Boundary::Newest),
            "oldest_window_edge_trial": crate::message_logger_window::receipt(crate::message_logger_window::Boundary::Oldest),
            "trailing_measure_trial": crate::message_logger_rows::tail_measure_receipt(),
            "deleted_row_fixture_press": crate::message_logger_rows::press_receipt(),
            "deleted_row_fixture_cards": crate::message_logger_rows::card_receipt(),
            "deleted_row_fixture_control": {
                "primary_capture": primary_capture,
                "primary_bubble": primary_bubble,
                "wrapped_after_press": wrapped_after_press,
            },
            "deleted_row_fixture_measure": crate::message_logger_rows::measure_receipt(),
            "deleted_row_fixture_release": crate::message_logger_rows::release_receipt(),
            "deleted_row_fixture_outputs": {
                "anchor_view_without_row": no_row,
                "ambiguous": ambiguous,
                "wrong_pane": wrong_pane,
                "wrong_scope": wrong_scope,
                "absent_revision": absent_revision,
                "builder_refused": refused,
                "wrapped": wrapped,
            },
        }))
        .ok()
    });
    if let Some(bytes) = receipt
        && let Ok(directory) = embercord_core::data_directory()
        && std::fs::write(directory.join("message-logger-background.json"), bytes).is_ok()
    {
        return;
    }
    DIRTY.store(true, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_cannot_restore_history_across_logout_or_disable() {
        use crate::{
            gateway_dispatch_observation::forward_create, message_logger_logout::forward_swap,
        };
        const ID: &str = "MessageLogger";
        const DATA: &[u8] = br#"{"id":"7","channel_id":"9","author":{"id":"3"},"content":"local"}"#;
        crate::plugin_settings::private_restart::isolated(
            "message_logger_background::tests::delivery_cannot_restore_history_across_logout_or_disable",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if !restarted {
                    let mut seed = embercord_core::Profile::default();
                    seed.preference_or_insert(ID, true);
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    seed.save(&path).unwrap();
                }
                let account = NonZeroU64::MIN;
                let key = MessageKey::new(9, 7).unwrap();
                let create = |during: &dyn Fn()| {
                    let mut calls = 0;
                    let returned = forward_create(
                        || Some(account),
                        || Some(DATA),
                        || {
                            calls += 1;
                            during();
                            42
                        },
                        |v| v == 42,
                    );
                    assert_eq!((calls, returned), (1, 42));
                };
                let switch = |enabled| {
                    crate::gpui::test_plugin_switch(ID, enabled);
                    assert_eq!(crate::config::active_profile(ID).is_some(), enabled);
                };
                let refused = || {
                    let reads = std::cell::Cell::new(0);
                    let read = || reads.set(reads.get() + 1);
                    let result = forward_create(
                        || {
                            read();
                            Some(account)
                        },
                        || {
                            read();
                            Some(DATA)
                        },
                        || 42,
                        |_| true,
                    );
                    assert_eq!((result, reads.get()), (42, 0));
                };
                if !cfg!(feature = "native-development-hooks") {
                    assert!(crate::config::snapshot().plugins[ID].requested_enabled);
                    assert!(crate::config::active_profile(ID).is_none());
                    refused();
                    assert!(missing(account, key));
                    return;
                }
                assert!(missing(account, key));
                if restarted {
                    refused();
                    switch(true);
                }
                // The very first delivery lands while the host releases the old account.
                forward_swap(
                    true,
                    1,
                    || {
                        create(&|| {});
                        assert!(!missing(account, key));
                        bind_workspace([1, 1], account).unwrap();
                        1
                    },
                    || Some(account),
                );
                assert!(missing(account, key));
                assert!(bind_workspace([1, 1], account).is_none());
                let first = bind_workspace([1, 2], account).unwrap();
                create(&|| {});
                assert_eq!(bind_workspace([1, 3], account), Some(first));
                forward_swap(
                    true,
                    1,
                    || 2,
                    || panic!("failed swap read the previous account"),
                );
                assert!(!missing(account, key));
                create(&|| {
                    forward_swap(true, 1, || 1, || Some(account));
                    assert_ne!(bind_workspace([1, 4], account).unwrap(), first);
                });
                assert!(missing(account, key));
                create(&|| {});
                assert!(!missing(account, key));
                create(&|| {
                    switch(false);
                    assert!(missing(account, key));
                    refused();
                    switch(true);
                    bind_workspace([1, 4], account).unwrap();
                });
                assert!(missing(account, key));
                create(&|| {});
                assert!(!missing(account, key));
                switch(false);
                assert!(missing(account, key));
                refused();
            },
        );
    }

    #[cfg(feature = "native-development-hooks")]
    fn fixture_revision(
        account: NonZeroU64,
        key: MessageKey,
        index: Option<usize>,
    ) -> Option<Revision> {
        project_revision(STATE.lock().ok()?.history.message(account, key)?, index)
    }

    #[test]
    fn history_uses_version_start_times_and_never_dates_a_snapshot_from_the_next_edit() {
        let account = NonZeroU64::MIN;
        let event = decode(br#"{"id":"7","channel_id":"9","timestamp":"2024-01-01T13:00:00+01:00","edited_timestamp":"2024-01-01T12:01:00Z","content":"first seen"}"#).unwrap();
        let original = 1_704_110_400_000;
        assert_eq!(event.original_ms, Some(original));
        let key = event.edit.key;
        let options = EditOptions::default();
        let mut history = ProcessHistory::default();
        assert!(!history.edit_with_original_time(account, &options, event.edit, event.original_ms));
        let update = |i: usize| IncomingEdit {
            key,
            content: Some(format!("revision {i}")),
            edited_at_ms: Some(original + 60_000 * (i as i64 + 1)),
            metadata: UpdateMetadata::default(),
        };
        for i in 1..=TABS_PER_PAGE {
            assert!(history.edit(account, &options, update(i)));
        }
        let project =
            |selection| project_revision(history.message(account, key).unwrap(), selection);
        let latest = project(None).unwrap();
        assert_eq!(latest.start, 1);
        assert_eq!(latest.index, TABS_PER_PAGE);
        assert_eq!(latest.timestamps[0], Some(original + 120_000));
        assert_eq!(latest.content, format!("revision {TABS_PER_PAGE}"));
        let first = project(Some(0)).unwrap();
        assert_eq!(first.unavailable_original, Some(original));
        assert_eq!(first.timestamps, [Some(original + 60_000)]);
        assert_eq!(first.content, "first seen");
        assert!(project(Some(TABS_PER_PAGE + 1)).is_none());
        let mut snapshot = ProcessHistory::default();
        assert!(snapshot.seed_edit_baseline(account, key, "undated".to_owned()));
        assert!(snapshot.edit_with_original_time(account, &options, update(1), Some(original)));
        let first = project_revision(snapshot.message(account, key).unwrap(), Some(0)).unwrap();
        assert_eq!(first.timestamps, [None, Some(original + 120_000)]);
        assert_eq!(first.unavailable_original, None);
    }

    #[test]
    fn active_capture_uses_saved_toggles_and_filters() {
        let mut profile = embercord_core::Profile::default();
        let defaults = capture_options(&profile);
        assert!(defaults.log_deletes);
        assert!(defaults.edits.log_edits);
        assert!(defaults.edits.ignore_bots);
        assert!(!defaults.edits.ignore_self);
        let entry = profile.plugins.entry("MessageLogger".into()).or_default();
        for (name, value) in [
            ("logDeletes", serde_json::json!(false)),
            ("logEdits", serde_json::json!(false)),
            ("ignoreBots", serde_json::json!(false)),
            ("ignoreSelf", serde_json::json!(true)),
            ("ignoreUsers", serde_json::json!("27,29")),
            ("ignoreChannels", serde_json::json!("31")),
            ("ignoreGuilds", serde_json::json!("37")),
        ] {
            entry.settings.insert(name.into(), value);
        }
        let saved = capture_options(&profile);
        assert!(!saved.log_deletes);
        assert!(!saved.edits.log_edits);
        assert!(!saved.edits.ignore_bots);
        assert!(saved.edits.ignore_self);
        assert_eq!(saved.edits.ignore_users, "27,29");
        assert_eq!(saved.edits.ignore_channels, "31");
        assert_eq!(saved.edits.ignore_guilds, "37");
    }

    #[test]
    fn imported_falsy_capture_toggles_prune_removed_files_and_skip_deletion_retention() {
        let account = NonZeroU64::MIN;
        let mut state = State::default();
        let session = state.delivery_session(account).unwrap();
        let mut profile = embercord_core::Profile::default();
        let options = capture_options(&profile);
        let create = decode(br#"{"id":"7","channel_id":"9","author":{"id":"27"},"content":"before","attachments":[{"id":"17"},{"id":"18"}]}"#)
            .unwrap();
        let key = create.edit.key;
        assert!(record_create(&mut state, session, create, &options));
        let edit = decode(br#"{"id":"7","channel_id":"9","content":"first edit","edited_timestamp":"2026-12-16T10:00:00Z","attachments":[{"id":"18"}]}"#)
            .unwrap();
        assert!(
            record_update(
                &mut state,
                session,
                edit,
                None,
                ChannelContext::default(),
                &options,
                true,
            ) == Some((key, true, true))
        );

        embercord_core::import_vencord_bytes(
            br#"{"settings":{"plugins":{"MessageLogger":{"enabled":true,"logEdits":null,"logDeletes":0}}},"quickCss":""}"#,
            &mut profile,
        )
        .unwrap();
        let options = capture_options(&profile);
        assert!(!options.edits.log_edits && !options.log_deletes);
        let edit = decode(br#"{"id":"7","channel_id":"9","content":"second edit","edited_timestamp":"2026-12-16T10:01:00Z","attachments":[{"id":"19"}]}"#)
            .unwrap();
        assert!(
            record_update(
                &mut state,
                session,
                edit,
                None,
                ChannelContext::default(),
                &options,
                true,
            ) == Some((key, false, true))
        );
        let row = state.history.message(account, key).unwrap();
        assert_eq!(row.content, "second edit");
        let [prior] = row.edits else {
            panic!("expected only the edit recorded before the preference change");
        };
        assert_eq!(prior.previous_content, "before");
        let [file] = row.attachments else {
            panic!("expected only the current attachment");
        };
        assert_eq!(file.id.get(), 19);
        assert!(!file.deleted);

        let effects = record_deletions(
            &mut state,
            session,
            vec![(key, DeleteBaseline::Owned)],
            &options,
            ChannelContext::default(),
            #[cfg(feature = "native-development-hooks")]
            Some(key.channel()),
        )
        .unwrap();
        assert!(!effects.retained);
        #[cfg(feature = "native-development-hooks")]
        assert!(effects.redraw);
        assert!(state.history.message(account, key).is_none());
        assert!(!state.history.has_channel_history(account, key.channel()));
    }

    #[test]
    fn accepted_author_labels_are_scoped_display_data_only() {
        let account = NonZeroU64::MIN;
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let event = || {
            decode(br#"{"id":"7","channel_id":"9","guild_id":"10","content":"body","timestamp":"2024-01-01T12:00:00Z","edited_timestamp":"2024-01-01T12:01:00Z","author":{"id":"11","global_name":"Global","username":"handle"},"member":{"nick":"Local"}}"#).unwrap()
        };
        let options = EditOptions::default();
        let capture = CaptureOptions {
            edits: EditOptions::default(),
            log_deletes: true,
        };
        let key = event().edit.key;
        assert!(record_create(&mut state, session, event(), &capture));
        let mut replay = event();
        replay.sender = Some(Presentation::named("Different").into());
        assert!(record_create(&mut state, session, replay, &capture));
        assert!(state.history.delete(account, key, &options, true));
        let project = |state: &State, visible| {
            project_retained(&state.history, account, key, "body", visible, false)
                .sender
                .map(|s| s.name.clone())
        };
        assert_eq!(project(&state, false), None);
        assert_eq!(project(&state, true).as_deref(), Some("Local"));
        let sent = |state: &State, visible| {
            project_retained(&state.history, account, key, "body", visible, false).sent_ms
        };
        assert_eq!(sent(&state, true), Some(1_704_110_400_000));
        assert_eq!(sent(&state, false), None);
        assert!(state.history.clear(account, key));
        assert_eq!(sent(&state, true), None);
        let mut filtered = capture;
        filtered.edits.ignore_users = "11";
        assert!(record_create(&mut state, session, event(), &filtered));
        assert!(state.history.delete(account, key, &options, true));
        assert_eq!(project(&state, true), None);
        assert!(state.expire(account, Some(session)));
        assert!(!record_create(&mut state, session, event(), &filtered));
        assert_eq!(project(&state, true), None);
    }

    #[test]
    fn late_accepted_create_completes_update_first_sender_and_original_time() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(9, 7).unwrap();
        let capture = CaptureOptions {
            edits: EditOptions::default(),
            log_deletes: true,
        };
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        for (text, edited) in [("first observed", "12:01"), ("latest", "12:02")] {
            let event = serde_json::json!({
                "id": "7", "channel_id": "9", "guild_id": "10", "content": text,
                "edited_timestamp": format!("2024-01-01T{edited}:00Z"),
                "author": {"id": "11", "global_name": "Update name"},
            });
            let event = decode(&serde_json::to_vec(&event).unwrap()).unwrap();
            assert!(
                record_update(
                    &mut state,
                    session,
                    event,
                    None,
                    ChannelContext::default(),
                    &capture,
                    false
                )
                .is_some()
            );
        }
        assert!(state.history.needs_deletion_snapshot(account, key));
        let create = || {
            decode(
                br#"{
            "id":"7", "channel_id":"9", "guild_id":"10", "content":"original",
            "timestamp":"2024-01-01T12:00:00Z", "author":{"id":"11", "global_name":"Create name"}
        }"#,
            )
            .unwrap()
        };
        let stale = Session::test(account, session.generation + 1);
        assert!(!record_create(&mut state, stale, create(), &capture));
        let mut ephemeral = create();
        ephemeral.edit.metadata.flags = 64;
        assert!(record_create(&mut state, session, ephemeral, &capture));
        assert!(state.history.needs_deletion_snapshot(account, key));
        assert_eq!(
            state
                .history
                .message(account, key)
                .unwrap()
                .origin
                .original_ms,
            None
        );
        assert!(record_create(&mut state, session, create(), &capture));
        assert!(!state.history.needs_deletion_snapshot(account, key));

        let mut replay = create();
        replay.original_ms = Some(42);
        replay.sender = Some(Presentation::named("Replay").into());
        assert!(record_create(&mut state, session, replay, &capture));
        assert!(state.history.delete(account, key, &capture.edits, true));
        let record = state.history.message(account, key).unwrap();
        assert_eq!(record.content, "latest");
        assert_eq!(record.origin.original_ms, Some(1_704_110_400_000));
        assert_eq!(record.origin.first_ms, Some(1_704_110_460_000));
        assert_eq!(record.origin.edited_ms, Some(1_704_110_520_000));
        assert_eq!(record.edits.len(), 1);
        assert_eq!(record.edits[0].previous_content, "first observed");
        assert_eq!(
            state.history.retained_author_label(account, key),
            Some("Create name")
        );

        let ignored_key = MessageKey::new(8, 7).unwrap();
        assert!(
            state
                .history
                .seed_edit_baseline(account, ignored_key, "ignored".into())
        );
        let mut ignored = create();
        ignored.edit.key = ignored_key;
        let filtered = CaptureOptions {
            edits: EditOptions {
                ignore_channels: "8",
                ..EditOptions::default()
            },
            log_deletes: true,
        };
        assert!(record_create(&mut state, session, ignored, &filtered));
        assert_eq!(
            state
                .history
                .message(account, ignored_key)
                .unwrap()
                .origin
                .original_ms,
            None
        );
        assert!(
            state
                .history
                .delete(account, ignored_key, &capture.edits, true)
        );
        assert_eq!(
            state.history.retained_author_label(account, ignored_key),
            None
        );
    }

    #[test]
    fn deletion_can_confirm_the_sender_of_a_single_uncached_edit() {
        let account = NonZeroU64::MIN;
        for case in [
            "exact",
            "other text",
            "other author",
            "other guild",
            "bot",
            "owner",
            "unknown guild",
            "conflict",
            "same time",
            "invalid time",
            "ignored",
            "disabled",
            "renamed version",
            "another account",
            "other channel",
            "no snapshot",
        ] {
            let mut state = State::default();
            let session = state.bind_workspace([1, 2], account).unwrap();
            let mut options = CaptureOptions {
                edits: EditOptions::default(),
                log_deletes: true,
            };
            let mut event = decode(
                br#"{
                    "id":"7","channel_id":"9","guild_id":"10","content":"current",
                    "timestamp":"2024-01-01T12:00:00Z","edited_timestamp":"2024-01-01T12:01:00Z",
                    "author":{"id":"11","global_name":"Kai","avatar":"11111111111111111111111111111111",
                        "primary_guild":{"identity_enabled":true,"identity_guild_id":"42","tag":"DUSK"}}
                }"#,
            ).unwrap();
            let mut key = event.edit.key;
            let mut native = event.edit.metadata;
            let mut channel = ChannelContext::default();
            let mut text = "current";
            let mut owner = account;
            match case {
                "other text" => text = "other",
                "other author" => native.author = OptionalSnowflake::Id(account),
                "other guild" => native.guild = OptionalSnowflake::Null,
                "bot" => native.author_is_bot = true,
                "owner" => event.edit.metadata.user_app_owner = Some(account),
                "unknown guild" => {
                    native.guild = OptionalSnowflake::Missing;
                    event.edit.metadata.guild = OptionalSnowflake::Missing;
                }
                "conflict" => {
                    channel.guild = native.guild;
                    event.edit.metadata.guild = OptionalSnowflake::Null;
                }
                "same time" => event.edit.edited_at_ms = event.original_ms,
                "invalid time" => event.original_ms = None,
                "ignored" => options.edits.ignore_users = "11",
                "disabled" => options.log_deletes = false,
                _ => {}
            }
            record_update(&mut state, session, event, None, channel, &options, false).unwrap();
            assert!(state.history.needs_deletion_snapshot(account, key));
            assert!(state.history.retained_sender(account, key).is_none());
            assert!(state.history.retained_metadata(account, key).is_none());
            match case {
                "no snapshot" => {
                    assert!(
                        !state
                            .history
                            .delete(account, key, &EditOptions::default(), true)
                    );
                    continue;
                }
                "another account" => owner = NonZeroU64::new(12).unwrap(),
                "other channel" => key = MessageKey::new(12, 7).unwrap(),
                "renamed version" => {
                    let next = decode(br#"{"id":"7","channel_id":"9","content":"new"}"#).unwrap();
                    record_update(&mut state, session, next, None, channel, &options, false)
                        .unwrap();
                    text = "new";
                }
                _ => {}
            }
            assert!(
                state
                    .history
                    .use_deletion_snapshot(owner, key, text.into(), native)
            );
            let allow = EditOptions {
                ignore_bots: false,
                ..EditOptions::default()
            };
            assert!(state.history.delete(owner, key, &allow, true));
            let sender = state.history.retained_sender(owner, key);
            assert_eq!(sender.is_some(), case == "exact", "{case}");
            if let Some(sender) = sender {
                assert_eq!(&*sender.name, "Kai");
                assert!(sender.avatar.is_some());
                assert_eq!(&*sender.tag.as_ref().unwrap().text, "DUSK");
                let message = state.history.message(owner, key).unwrap();
                assert!(message.edits.is_empty());
                assert_eq!(message.content, "current");
            }
        }
    }

    #[test]
    fn a_later_edit_can_confirm_an_update_only_baseline_once() {
        let account = NonZeroU64::MIN;
        let event = || {
            decode(
                br#"{
            "id":"7","channel_id":"9","guild_id":"10","content":"after",
            "edited_timestamp":"2024-01-01T12:02:00Z",
            "author":{"id":"11","global_name":"Kai","avatar":"11111111111111111111111111111111",
                "primary_guild":{"identity_enabled":true,"identity_guild_id":"42","tag":"DUSK"}}
        }"#,
            )
            .unwrap()
        };
        for case in [
            "matching",
            "mismatch",
            "author",
            "guild",
            "stale",
            "owner",
            "ignore",
            "no authority",
            "no name",
            "disabled",
        ] {
            let mut state = State::default();
            let session = state.bind_workspace([1, 2], account).unwrap();
            let mut options = CaptureOptions {
                edits: EditOptions::default(),
                log_deletes: true,
            };
            let context = ChannelContext::default();
            let first = decode(
                br#"{
                "id":"7","channel_id":"9","guild_id":"10","content":"before",
                "edited_timestamp":"2024-01-01T12:01:00Z"
            }"#,
            )
            .unwrap();
            let first_time = first.edit.edited_at_ms;
            let key = first.edit.key;
            record_update(&mut state, session, first, None, context, &options, false).unwrap();
            assert!(state.history.needs_deletion_snapshot(account, key));
            let mut edit = event();
            let mut prior = EditBaseline {
                content: Some("before".to_owned()),
                metadata: Some(edit.edit.metadata),
                attachments: None,
            };
            match case {
                "mismatch" => prior.content = Some("different".into()),
                "author" => {
                    prior.metadata.as_mut().unwrap().author = OptionalSnowflake::Id(account)
                }
                "guild" => prior.metadata.as_mut().unwrap().guild = OptionalSnowflake::Null,
                "owner" => edit.edit.metadata.user_app_owner = Some(account),
                "stale" => edit.edit.edited_at_ms = first_time,
                "ignore" => options.edits.ignore_users = "11",
                "no authority" => prior.metadata = None,
                "no name" => edit.sender.as_mut().unwrap().name = None,
                "disabled" => options.log_deletes = false,
                _ => {}
            }
            assert_eq!(
                can_retry_sender(&state.history, account, &edit),
                !matches!(case, "stale" | "no name")
            );
            record_update(
                &mut state,
                session,
                edit,
                Some(prior),
                context,
                &options,
                false,
            )
            .unwrap();
            assert_eq!(
                state.history.needs_deletion_snapshot(account, key),
                case != "matching",
                "{case}"
            );
            if case == "matching" {
                let mut next = event();
                next.edit.edited_at_ms = next.edit.edited_at_ms.map(|t| t + 1);
                assert!(!can_retry_sender(&state.history, account, &next));
                assert!(state.history.delete(account, key, &options.edits, true));
                let owner = state.history.retained_sender(account, key).unwrap();
                assert_eq!(&*owner.name, "Kai");
                assert!(owner.avatar.is_some());
                assert_eq!(&*owner.tag.as_ref().unwrap().text, "DUSK");
                let row = state.history.message(account, key).unwrap();
                assert_eq!(row.origin.first_ms, first_time);
                assert_eq!(row.edits[0].previous_content, "before");
                assert_eq!(row.content, "after");
            }
        }
    }

    #[test]
    fn cached_first_edit_can_date_its_own_sender_without_a_wire_creation_time() {
        let account = NonZeroU64::MIN;
        let sent = 1_704_110_400_000_i64;
        let id = (((sent - 1_420_070_400_000) as u64) << 22) | 42;
        let options = CaptureOptions {
            edits: EditOptions::default(),
            log_deletes: true,
        };
        for (case, expected) in [
            ("omitted", true),
            ("malformed", false),
            ("same instant", false),
            ("earlier", false),
            ("wrong author", false),
            ("different guild", false),
            ("no prior", false),
            ("wire wins", false),
        ] {
            let mut state = State::default();
            let session = state.bind_workspace([1, 2], account).unwrap();
            let mut payload = serde_json::json!({
                "id":id.to_string(), "channel_id":"9", "guild_id":"10", "content":"after",
                "edited_timestamp":"2024-01-01T12:01:00Z",
                "author":{"id":"11", "global_name":"Kai", "avatar":"11111111111111111111111111111111",
                    "primary_guild":{"identity_enabled":true,"identity_guild_id":"42","tag":"DUSK"}}
            });
            match case {
                "malformed" => payload["timestamp"] = "invalid".into(),
                "same instant" => payload["edited_timestamp"] = "2024-01-01T12:00:00Z".into(),
                "earlier" => payload["edited_timestamp"] = "2024-01-01T11:59:59Z".into(),
                "wrong author" => payload["author"]["id"] = "12".into(),
                "different guild" => payload["guild_id"] = "99".into(),
                "wire wins" => payload["timestamp"] = "2024-01-01T12:01:00Z".into(),
                _ => {}
            }
            let event = decode(&serde_json::to_vec(&payload).unwrap()).unwrap();
            let key = event.edit.key;
            let prior = (case != "no prior").then(|| EditBaseline {
                content: Some("before".to_owned()),
                metadata: Some(UpdateMetadata {
                    author: OptionalSnowflake::Id(NonZeroU64::new(11).unwrap()),
                    guild: OptionalSnowflake::Id(NonZeroU64::new(10).unwrap()),
                    ..UpdateMetadata::default()
                }),
                attachments: None,
            });
            record_update(
                &mut state,
                session,
                event,
                prior,
                ChannelContext::default(),
                &options,
                false,
            )
            .unwrap();
            if case == "no prior" {
                assert!(state.history.needs_deletion_snapshot(account, key));
                assert!(!state.history.delete(account, key, &options.edits, true));
                continue;
            }
            assert!(
                state.history.delete(account, key, &options.edits, true),
                "{case}"
            );
            let sender = state.history.retained_sender(account, key);
            assert_eq!(sender.is_some(), expected, "{case}");
            if let Some(sender) = sender {
                assert_eq!(&*sender.name, "Kai");
                assert!(sender.avatar.is_some());
                assert_eq!(&*sender.tag.as_ref().unwrap().text, "DUSK");
                let record = state.history.message(account, key).unwrap();
                assert_eq!(record.origin.original_ms, Some(sent));
                assert_eq!(record.origin.first_ms, None);
                assert_eq!(record.edits[0].previous_content, "before");
            }
        }
    }

    #[test]
    fn first_edit_can_confirm_a_cached_sender_without_borrowing_its_author_id() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(9, 7).unwrap();
        let cached = UpdateMetadata {
            author: OptionalSnowflake::Id(NonZeroU64::new(11).unwrap()),
            guild: OptionalSnowflake::Id(NonZeroU64::new(10).unwrap()),
            ..UpdateMetadata::default()
        };
        for case in [
            "matching",
            "author",
            "no wire author",
            "guild",
            "conflict",
            "undated",
            "same time",
            "no metadata",
            "disabled",
        ] {
            let mut state = State::default();
            let session = state.bind_workspace([1, 2], account).unwrap();
            let mut event = decode(
                br#"{
                "id":"7","channel_id":"9","guild_id":"10","content":"after",
                "timestamp":"2024-01-01T12:00:00Z","edited_timestamp":"2024-01-01T12:01:00Z",
                "author":{"id":"11","global_name":"Local","primary_guild":{
                    "identity_enabled":true,"identity_guild_id":"42","tag":"DUSK"
                }},
                "member":{"nick":"Local nick","avatar":"1234567890abcdef1234567890abcdef"}
            }"#,
            )
            .unwrap();
            let mut context = ChannelContext::default();
            let mut metadata = Some(cached);
            let mut options = CaptureOptions {
                edits: EditOptions::default(),
                log_deletes: true,
            };
            match case {
                "author" => metadata.as_mut().unwrap().author = OptionalSnowflake::Id(account),
                "no wire author" => event.edit.metadata.author = OptionalSnowflake::Missing,
                "guild" => metadata.as_mut().unwrap().guild = OptionalSnowflake::Null,
                "conflict" => {
                    context.guild = cached.guild;
                    event.edit.metadata.guild = OptionalSnowflake::Id(account);
                }
                "undated" => event.original_ms = None,
                "same time" => event.edit.edited_at_ms = event.original_ms,
                "no metadata" => metadata = None,
                "disabled" => options.log_deletes = false,
                _ => {}
            }
            let prior = EditBaseline {
                content: Some("before".to_owned()),
                metadata,
                attachments: None,
            };
            record_update(
                &mut state,
                session,
                event,
                Some(prior),
                context,
                &options,
                false,
            )
            .unwrap();
            if case == "no metadata" {
                assert!(state.history.needs_deletion_snapshot(account, key));
                continue;
            }
            assert!(
                state.history.delete(account, key, &options.edits, true),
                "{case}"
            );
            let profile = state.history.retained_sender(account, key);
            assert_eq!(profile.is_some(), case == "matching", "{case}");
            if let Some(profile) = profile {
                assert_eq!(&*profile.name, "Local nick");
                assert!(profile.avatar.is_some());
                assert_eq!(&*profile.tag.as_ref().unwrap().text, "DUSK");
                let record = state.history.message(account, key).unwrap();
                assert_eq!(record.content, "after");
                assert_eq!(record.edits[0].previous_content, "before");
                assert_eq!(record.origin.first_ms, None);
                assert_eq!(record.origin.original_ms, Some(1_704_110_400_000));
            }
        }
    }

    #[test]
    fn update_display_uses_the_original_guild_even_after_a_conflicting_channel_observation() {
        let account = NonZeroU64::MIN;
        let capture = CaptureOptions {
            edits: EditOptions::default(),
            log_deletes: true,
        };
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let create = decode(
            br#"{
            "id":"7", "channel_id":"9", "guild_id":"10", "content":"original",
            "timestamp":"2024-01-01T12:00:00Z", "author":{"id":"11", "global_name":"Original name"}
        }"#,
        )
        .unwrap();
        let key = create.edit.key;
        assert!(record_create(&mut state, session, create, &capture));
        for (guild, minute, hash) in [
            ("99", 1, "11111111111111111111111111111111"),
            ("99", 2, "22222222222222222222222222222222"),
            ("10", 3, "33333333333333333333333333333333"),
            ("10", 4, "44444444444444444444444444444444"),
        ] {
            let event = serde_json::json!({
                "id": "7", "channel_id": "9", "guild_id": guild, "content": "updated",
                "edited_timestamp": format!("2024-01-01T12:{minute:02}:00Z"),
                "author": {"id": "11", "global_name": "Changed name", "primary_guild": {
                    "identity_enabled": true, "identity_guild_id": "42", "tag": format!("TAG{minute}")
                }},
                "member": {"nick": "Changed nick", "avatar": hash},
            });
            let event = decode(&serde_json::to_vec(&event).unwrap()).unwrap();
            assert!(
                record_update(
                    &mut state,
                    session,
                    event,
                    None,
                    ChannelContext::default(),
                    &capture,
                    false
                )
                .is_some()
            );
        }
        assert!(state.history.delete(account, key, &capture.edits, true));
        let sender = state.history.retained_sender(account, key).unwrap();
        assert_eq!(&*sender.name, "Original name");
        assert_eq!(&*sender.tag.as_ref().unwrap().text, "TAG3");
        assert!(
            sender
                .avatar
                .as_ref()
                .unwrap()
                .url()
                .contains("/guilds/10/users/11/avatars/333")
        );
    }

    #[test]
    fn omitted_create_guild_needs_a_confirmed_dm_before_showing_sender_artwork() {
        let account = NonZeroU64::MIN;
        let capture = CaptureOptions {
            edits: EditOptions::default(),
            log_deletes: true,
        };
        for (guild, wire, accepted) in [
            (OptionalSnowflake::Missing, None, false),
            (OptionalSnowflake::Id(account), None, false),
            (OptionalSnowflake::Null, Some("20"), false),
            (OptionalSnowflake::Null, None, true),
        ] {
            let mut state = State::default();
            let session = state.bind_workspace([1, 2], account).unwrap();
            let create = decode(
                br#"{
                "id":"7","channel_id":"9","content":"before",
                "timestamp":"2024-01-01T12:00:00Z","author":{"id":"11","username":"Kai"}
            }"#,
            )
            .unwrap();
            let key = create.edit.key;
            assert!(record_create(&mut state, session, create, &capture));
            let mut event = serde_json::json!({
                "id":"7","channel_id":"9","content":"after",
                "edited_timestamp":"2024-01-01T12:01:00Z",
                "author":{"id":"11","avatar":"11111111111111111111111111111111"}
            });
            if let Some(wire) = wire {
                event["guild_id"] = wire.into();
            }
            let edit = decode(&serde_json::to_vec(&event).unwrap()).unwrap();
            let context = ChannelContext {
                guild,
                ..ChannelContext::default()
            };
            assert!(
                record_update(&mut state, session, edit, None, context, &capture, false).is_some()
            );
            assert!(state.history.delete(account, key, &capture.edits, true));
            let profile = state.history.retained_sender(account, key).unwrap();
            assert_eq!(profile.avatar.is_some(), accepted);
            assert_eq!(&*profile.name, "Kai");
        }
    }

    #[test]
    fn sparse_edits_fill_only_the_original_senders_missing_artwork() {
        let account = NonZeroU64::MIN;
        let options = CaptureOptions {
            edits: EditOptions::default(),
            log_deletes: true,
        };
        for named in [true, false] {
            let mut state = State::default();
            let session = state.bind_workspace([1, 2], account).unwrap();
            let mut original = serde_json::json!({
                "id":"7", "channel_id":"9", "guild_id":"10", "content":"before",
                "timestamp":"2024-01-01T12:00:00Z",
                "author":{"id":"11", "primary_guild":{
                    "identity_enabled":true, "identity_guild_id":"42", "tag":"DUSK"
                }}
            });
            if named {
                original["author"]["username"] = "Kai".into();
            }
            let create = decode(&serde_json::to_vec(&original).unwrap()).unwrap();
            let key = create.edit.key;
            assert!(record_create(&mut state, session, create, &options));
            for (minute, author, guild, tag, hash) in [
                (1, "12", "42", "DUSK", "11111111111111111111111111111111"),
                (2, "11", "43", "DUSK", "22222222222222222222222222222222"),
                (3, "11", "42", "DAWN", "33333333333333333333333333333333"),
                (2, "11", "42", "DUSK", "44444444444444444444444444444444"),
                (4, "11", "42", "DUSK", "55555555555555555555555555555555"),
                (5, "11", "42", "DUSK", "66666666666666666666666666666666"),
            ] {
                let event = serde_json::json!({
                    "id":"7", "channel_id":"9", "guild_id":"10", "content":"after",
                    "edited_timestamp":format!("2024-01-01T12:{minute:02}:00Z"),
                    "author":{"id":author, "avatar":hash, "primary_guild":{
                        "identity_enabled":true, "identity_guild_id":guild, "tag":tag, "badge":hash
                    }}
                });
                let edit = decode(&serde_json::to_vec(&event).unwrap()).unwrap();
                assert!(
                    record_update(
                        &mut state,
                        session,
                        edit,
                        None,
                        ChannelContext::default(),
                        &options,
                        false
                    )
                    .is_some()
                );
            }
            assert!(state.history.delete(account, key, &options.edits, true));
            let profile = state.history.retained_sender(account, key);
            assert_eq!(profile.is_some(), named);
            if let Some(profile) = profile {
                assert_eq!(&*profile.name, "Kai");
                assert!(
                    profile
                        .avatar
                        .as_ref()
                        .unwrap()
                        .url()
                        .contains("/avatars/11/222")
                );
                let tag = profile.tag.as_ref().unwrap();
                assert_eq!(&*tag.text, "DUSK");
                assert!(
                    tag.badge
                        .as_ref()
                        .unwrap()
                        .url()
                        .contains("/guild-tag-badges/42/555")
                );
            }
        }
    }

    #[test]
    fn displayed_tag_and_member_avatar_belong_to_the_received_author() {
        let user = decode(br#"{"id":"7","channel_id":"9","guild_id":"10","author":{"id":"11","global_name":"Global","avatar":"11111111111111111111111111111111","primary_guild":{"identity_enabled":true,"identity_guild_id":"42","tag":"DUSK","badge":"22222222222222222222222222222222"}},"member":{"nick":"Local","avatar":"33333333333333333333333333333333"}}"#).unwrap().sender.unwrap();
        assert_eq!(user.name.as_deref(), Some("Local"));
        assert!(
            user.avatar
                .unwrap()
                .url()
                .contains("/guilds/10/users/11/avatars/333")
        );
        let tag = user.tag.unwrap();
        assert_eq!(&*tag.text, "DUSK");
        assert!(
            tag.badge
                .unwrap()
                .url()
                .contains("/guild-tag-badges/42/222")
        );
        let dm = decode(br#"{"id":"7","channel_id":"9","author":{"id":"11","global_name":"Global","avatar":"11111111111111111111111111111111","primary_guild":{"identity_enabled":false,"identity_guild_id":"42","tag":"DUSK"}},"member":{"nick":"Local","avatar":"33333333333333333333333333333333"}}"#).unwrap().sender.unwrap();
        assert!(dm.tag.is_none());
        assert!(dm.avatar.unwrap().url().contains("/avatars/11/111"));
        let missing = decode(br#"{"id":"7","channel_id":"9","author":{"id":"11","username":"handle","discriminator":"0","primary_guild":"invalid"}}"#).unwrap().sender.unwrap();
        assert!(missing.avatar.is_none() && missing.tag.is_none());
    }

    #[test]
    fn direct_message_names_ignore_member_nicks_and_fall_back_to_username() {
        let name = |payload: &[u8]| decode(payload).unwrap().sender.and_then(|s| s.name);
        assert_eq!(name(br#"{"id":"7","channel_id":"9","author":{"id":"11","global_name":"Global","username":"handle"},"member":{"nick":"Elsewhere"}}"#).as_deref(), Some("Global"));
        assert_eq!(name(br#"{"id":"7","channel_id":"9","author":{"id":"11","global_name":"unsupported\nname","username":"handle"}}"#).as_deref(), Some("handle"));
        assert_eq!(
            name(br#"{"id":"7","channel_id":"9","author":{"username":"absent owner"}}"#),
            None
        );
    }

    fn retain_test_messages(state: &mut State, account: NonZeroU64, keys: [MessageKey; 3]) {
        let options = EditOptions::default();
        for (index, key) in keys.into_iter().enumerate() {
            let author = if index == 0 { account } else { NonZeroU64::MIN };
            let metadata = UpdateMetadata {
                author: OptionalSnowflake::Id(author),
                guild: OptionalSnowflake::Null,
                user_app_owner: (index == 2).then_some(account),
                ..UpdateMetadata::default()
            };
            assert!(
                state
                    .history
                    .receive(account, key, "original".into(), metadata)
            );
            assert!(state.history.delete(account, key, &options, true));
        }
    }

    #[test]
    fn local_shortcut_cannot_cross_workspaces_even_when_the_account_is_unchanged() {
        let account = NonZeroU64::new(117).unwrap();
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let keys = [1, 2, 3].map(|id| MessageKey::new(118, id).unwrap());
        retain_test_messages(&mut state, account, keys);
        let old = state.shortcut(session, keys[0]).unwrap();
        assert!(state.bind_workspace([1, 3], account) == Some(session));
        assert!(!state.clear_shortcut(old));
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(state.counts.cleared_messages, 0);

        let current = state.shortcut(session, keys[0]).unwrap();
        assert!(state.clear_shortcut(current));
        assert!(state.shortcut(session, keys[0]).is_none());
        assert!(!state.clear_shortcut(current));
        assert!(state.shortcut(session, keys[1]).is_some());
        assert!(state.shortcut(session, keys[2]).is_some());
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(state.counts.cleared_messages, 1);
    }

    #[test]
    fn shortcut_clears_only_the_same_retained_owner_in_the_same_session() {
        let account = NonZeroU64::new(117).unwrap();
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let [own, neighbor, app] = [1, 2, 3].map(|id| MessageKey::new(118, id).unwrap());
        retain_test_messages(&mut state, account, [own, neighbor, app]);
        let grant = state.shortcut(session, app).unwrap();
        assert_eq!(grant.metadata.user_app_owner, Some(account));
        let mut changed = grant;
        changed.metadata.user_app_owner = None;
        assert!(!state.clear_shortcut(changed));
        changed = grant;
        changed.metadata.author = OptionalSnowflake::Id(account);
        assert!(!state.clear_shortcut(changed));
        changed = grant;
        changed.metadata.guild = OptionalSnowflake::Id(NonZeroU64::MIN);
        assert!(!state.clear_shortcut(changed));
        changed = grant;
        changed.session.generation += 1;
        assert!(!state.clear_shortcut(changed));
        assert!(state.clear_shortcut(grant));
        assert!(!state.clear_shortcut(grant));
        // Even a replay of the same key with the same author and install
        // grants belongs to a different local record after a clear.
        assert!(
            state
                .history
                .receive(account, app, "original".into(), grant.metadata)
        );
        assert!(
            state
                .history
                .delete(account, app, &EditOptions::default(), true)
        );
        assert!(!state.clear_shortcut(grant));
        assert!(state.shortcut(session, app).is_some());
        assert!(state.shortcut(session, own).is_some());
        assert!(state.shortcut(session, neighbor).is_some());
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(state.counts.cleared_messages, 1);
        let old = state.shortcut(session, own).unwrap();
        state.bind_workspace([3, 4], NonZeroU64::MIN).unwrap();
        assert!(!state.clear_shortcut(old));
    }

    #[test]
    fn only_a_user_install_grants_retained_app_ownership() {
        let both = decode(br#"{"id":"7","channel_id":"9","author":{"id":"11"},"interaction_metadata":{"authorizing_integration_owners":{"0":"13","1":"17"}}}"#)
            .unwrap();
        let guild = decode(br#"{"id":"7","channel_id":"9","author":{"id":"11"},"interaction_metadata":{"authorizing_integration_owners":{"0":"13"}}}"#)
            .unwrap();
        assert_eq!(both.edit.metadata.user_app_owner, NonZeroU64::new(17));
        assert_eq!(guild.edit.metadata.user_app_owner, None);
        assert!(matches!(both.edit.metadata.author, OptionalSnowflake::Id(id) if id.get() == 11));
    }

    #[test]
    fn gateway_attachment_updates_distinguish_omitted_empty_and_malformed_lists() {
        let omitted = decode(br#"{"id":"7","channel_id":"9","content":"new"}"#).unwrap();
        let empty = decode(br#"{"id":"7","channel_id":"9","attachments":[]}"#).unwrap();
        let null = decode(br#"{"id":"7","channel_id":"9","attachments":null}"#).unwrap();
        let malformed =
            decode(br#"{"id":"7","channel_id":"9","attachments":[{"id":"0"}],"content":"new"}"#)
                .unwrap();
        let valid = decode(br#"{"id":"7","channel_id":"9","attachments":[{"id":"17","filename":"fixture","description":"local test"}]}"#).unwrap();
        assert!(omitted.attachments.is_none());
        assert!(empty.attachments.unwrap().is_empty());
        assert!(null.attachments.unwrap().is_empty());
        assert!(malformed.attachments.is_none());
        assert_eq!(malformed.edit.content.as_deref(), Some("new"));
        let attachments = valid.attachments.unwrap();
        assert_eq!(attachments[0].id.get(), 17);
        assert_eq!(attachments[0].fields["description"], "local test");
    }

    #[test]
    fn first_update_keeps_verified_attachment_baseline_when_prior_text_is_unavailable() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(9, 7).unwrap();
        for (has_snapshot, ignored, removed) in [
            (true, false, true),
            (true, true, false),
            (false, false, false),
        ] {
            let mut state = State::default();
            let session = state.bind_workspace([1, 2], account).unwrap();
            let attachment = |id| Attachment {
                id: NonZeroU64::new(id).unwrap(),
                fields: Value::Null,
                deleted: false,
            };
            let event = GatewayMessage {
                edit: IncomingEdit {
                    key,
                    content: Some("current".into()),
                    edited_at_ms: Some(50),
                    metadata: UpdateMetadata::default(),
                },
                original_ms: None,
                no_timestamp: true,
                sender: None,
                attachments: Some(vec![attachment(18)]),
            };
            let prior = has_snapshot.then(|| EditBaseline {
                content: None,
                metadata: None,
                attachments: Some(vec![attachment(17), attachment(18)]),
            });
            let options = CaptureOptions {
                edits: EditOptions {
                    ignore_channels: if ignored { "9" } else { "" },
                    ..EditOptions::default()
                },
                log_deletes: true,
            };

            assert!(
                record_update(
                    &mut state,
                    session,
                    event,
                    prior,
                    ChannelContext::default(),
                    &options,
                    true,
                ) == Some((key, false, removed))
            );
            let entry = state.history.message(account, key).unwrap();
            assert_eq!(entry.content, "current");
            assert!(entry.edits.is_empty());
            assert!(state.history.needs_deletion_snapshot(account, key));
            assert_eq!(state.history.has_history(account, key), removed);
            let actual: Vec<_> = entry
                .attachments
                .iter()
                .map(|file| (file.id.get(), file.deleted))
                .collect();
            let expected: &[_] = if removed {
                &[(17, true), (18, false)]
            } else {
                &[(18, false)]
            };
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn single_and_bulk_deletions_keep_the_wire_channel_and_bulk_order() {
        let single = decode_delete(br#"{"channel_id":"7","id":"9"}"#, false).unwrap();
        let bulk = decode_delete(
            br#"{"channel_id":"7","guild_id":"11","ids":["9","8"]}"#,
            true,
        )
        .unwrap();
        assert!(single.keys == bulk.keys[..1]);
        assert!(matches!(single.guild, OptionalSnowflake::Missing));
        assert!(matches!(bulk.guild, OptionalSnowflake::Id(id) if id.get() == 11));
        assert!(
            bulk.keys
                == [
                    MessageKey::new(7, 9).unwrap(),
                    MessageKey::new(7, 8).unwrap()
                ]
        );
        assert!(decode_delete(br#"{"channel_id":"7","id":"9"}"#, true).is_none());
    }

    #[test]
    fn mixed_bulk_deletion_applies_the_current_native_filter_before_projecting_rows() {
        let account = NonZeroU64::MIN;
        let mut state = State::default();
        let session = state.delivery_session(account).unwrap();
        let profile = embercord_core::Profile::default();
        let options = capture_options(&profile);
        let [left, a, filtered, missing, c, right] =
            [6, 7, 8, 9, 10, 11].map(|id| MessageKey::new(3, id).unwrap());
        let author = UpdateMetadata {
            author: OptionalSnowflake::Id(NonZeroU64::new(4).unwrap()),
            ..UpdateMetadata::default()
        };
        for key in [a, filtered, right] {
            assert!(state.history.receive(account, key, "before".into(), author));
            assert!(state.history.edit(
                account,
                &options.edits,
                IncomingEdit {
                    key,
                    content: Some("latest".into()),
                    edited_at_ms: Some(30),
                    metadata: author,
                }
            ));
        }
        // The author was known, but a missing attachment list required a native read.
        assert!(!state.history.needs_deletion_snapshot(account, filtered));
        assert!(state.history.needs_attachment_snapshot(account, filtered));
        let current = UpdateMetadata {
            author_is_bot: true,
            ..author
        };
        assert!(!current.eligible_for_deletion(filtered, &options.edits, account));
        let bulk = decode_delete(br#"{"channel_id":"3","ids":["10","9","8","7"]}"#, true).unwrap();
        let keys = bulk
            .keys
            .into_iter()
            .zip([
                DeleteBaseline::Native {
                    content: "native".into(),
                    metadata: author,
                    attachments: Some(vec![fixture_file(NonZeroU64::MIN)]),
                },
                DeleteBaseline::NativeMiss,
                DeleteBaseline::NativeFiltered,
                DeleteBaseline::Owned,
            ])
            .collect();
        let result = record_deletions(
            &mut state,
            session,
            keys,
            &options,
            ChannelContext::default(),
            #[cfg(feature = "native-development-hooks")]
            Some(a.channel()),
        )
        .unwrap();
        assert!(result.retained);
        #[cfg(feature = "native-development-hooks")]
        assert!(result.redraw);
        assert!(state.history.message(account, filtered).is_none());
        assert!(state.history.message(account, missing).is_none());
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(state.counts.accepted_deletes, 4);
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(state.counts.retained_deletes, 2);
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(state.counts.deleted_native_filtered, 1);
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(state.counts.deleted_native_misses, 1);
        let rows =
            project_row_history(&state.history, account, right, Some(left), true, true, true);
        assert!(rows.retained.iter().map(|row| row.key).eq([a, c]));
        assert_eq!(rows.retained[0].edits.as_ref().unwrap().prior.len(), 1);
        assert_eq!(rows.retained[1].files.len(), 1);
        assert_eq!(rows.revisions.len(), 1);
        state.bind_account(NonZeroU64::new(2).unwrap()).unwrap();
        assert!(
            record_deletions(
                &mut state,
                session,
                vec![(right, DeleteBaseline::Owned)],
                &options,
                ChannelContext::default(),
                #[cfg(feature = "native-development-hooks")]
                Some(a.channel()),
            )
            .is_none()
        );
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(state.counts.accepted_deletes, 4);
    }

    #[test]
    fn authenticated_workspace_switch_discards_history_and_expires_delivery_tokens() {
        let mut state = State::default();
        let a = NonZeroU64::MIN;
        let b = NonZeroU64::new(2).unwrap();
        let revision = MessageKey::new(1, 1).unwrap();
        let retained = MessageKey::new(2, 1).unwrap();
        let baseline = MessageKey::new(2, 2).unwrap();
        let options = EditOptions::default();
        let facts = UpdateMetadata::default();
        let first = state.delivery_session(a).unwrap();
        for key in [revision, retained, baseline] {
            assert!(state.history.receive(a, key, "original".into(), facts));
        }
        assert!(state.history.edit(
            a,
            &options,
            IncomingEdit {
                key: revision,
                content: Some("changed".into()),
                edited_at_ms: Some(50),
                metadata: facts,
            },
        ));
        assert!(state.history.delete(a, retained, &options, true));

        assert_eq!(state.bind_workspace([1, 0], a), Some(first));
        assert_eq!(state.delivery_session(a), Some(first));
        assert_eq!(state.delivery_session(b), None);
        assert!(state.history.has_channel_history(a, revision.channel()));
        assert!(state.history.has_channel_history(a, retained.channel()));
        assert_eq!(
            state.revision(first, revision, Some(0)).unwrap().content,
            "original"
        );
        assert_eq!(state.inline_revisions(first, revision).unwrap().len(), 1);
        assert!(state.inline_revisions(first, retained).is_none());

        let switched = state.bind_workspace([2, 0], b).unwrap();
        assert!(state.is_current(switched));
        assert!(!state.is_current(first));
        assert_eq!(state.delivery_session(a), None);
        assert!(
            [revision, retained, baseline]
                .into_iter()
                .all(|key| state.history.message(a, key).is_none())
        );
        assert!(state.history.receive(b, baseline, "other".into(), facts));

        let returned = state.bind_workspace([3, 0], a).unwrap();
        assert!(state.is_current(returned));
        assert!(!state.is_current(first));
        assert!(!state.is_current(switched));
        assert_eq!(state.delivery_session(a), Some(returned));
        assert!(state.history.message(b, baseline).is_none());
        assert!(state.history.message(a, baseline).is_none());

        assert!(state.history.receive(a, revision, "reopened".into(), facts));
        assert!(state.history.delete(a, revision, &options, true));
        assert!(state.revision(first, revision, None).is_none());
        assert!(state.inline_revisions(first, revision).is_none());
        assert!(state.inline_revisions(returned, revision).is_none());
        assert_eq!(
            state.revision(returned, revision, None).unwrap().content,
            "reopened"
        );
    }

    #[cfg(feature = "native-development-hooks")]
    fn fixture_has_channel_history(account: NonZeroU64, channel: NonZeroU64) -> bool {
        STATE
            .lock()
            .unwrap()
            .history
            .has_channel_history(account, channel)
    }

    #[test]
    fn logout_clears_the_account_and_blocks_delayed_gateway_and_workspace_callbacks() {
        let account = NonZeroU64::MIN;
        let other = NonZeroU64::new(2).unwrap();
        let key = MessageKey::new(1, 1).unwrap();
        let workspace = [4, 8];
        let mut state = State::default();
        let session = state.bind_workspace(workspace, account).unwrap();
        assert!(
            state
                .history
                .receive(account, key, "original".into(), UpdateMetadata::default())
        );
        assert!(!state.expire(other, Some(session)));
        assert!(state.is_current(session));

        assert!(state.expire(account, Some(session)));
        assert!(!state.expire(account, Some(session)));
        assert!(!state.is_current(session));
        assert!(state.history.message(account, key).is_none());
        assert_eq!(state.delivery_session(account), None);
        assert_eq!(state.delivery_session(other), None);
        assert_eq!(state.bind_workspace(workspace, account), None);

        let signed_in = state.bind_workspace([4, 9], account).unwrap();
        assert!(!state.expire(account, Some(session)));
        assert!(!state.is_current(session));
        assert_eq!(state.delivery_session(account), Some(signed_in));
        assert!(state.history.receive(
            account,
            key,
            "new session".into(),
            UpdateMetadata::default()
        ));
    }

    #[cfg(feature = "native-development-hooks")]
    fn fixture_clear_channel(account: NonZeroU64, channel: NonZeroU64) -> Vec<MessageKey> {
        STATE.lock().unwrap().clear_channel(account, channel)
    }

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn local_boundary_fixture_obeys_saved_actor_and_delete_filters_without_gateway_counts() {
        let account = NonZeroU64::new(117).unwrap();
        let [a, b, c] = [1, 2, 3].map(|id| MessageKey::new(118, id).unwrap());
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let mut profile = embercord_core::Profile::default();
        let settings = &mut profile
            .plugins
            .entry("MessageLogger".into())
            .or_default()
            .settings;
        settings.insert("ignoreSelf".into(), true.into());
        assert!(seed_local_rows(
            &mut state,
            account,
            [a, b, c],
            &capture_options(&profile),
            ChannelContext::default(),
        ));
        assert!(state.history.message(account, a).is_none());
        assert!(state.menu_available(session, b, MenuRow::Retained));
        assert!(state.menu_available(session, c, MenuRow::Retained));
        assert_eq!(state.clear_channel(account, a.channel()).len(), 2);
        let settings = &mut profile.plugins.get_mut("MessageLogger").unwrap().settings;
        settings.insert("ignoreSelf".into(), false.into());
        settings.insert("ignoreUsers".into(), "1".into());
        assert!(seed_local_rows(
            &mut state,
            account,
            [a, b, c],
            &capture_options(&profile),
            ChannelContext::default(),
        ));
        assert!(state.menu_available(session, a, MenuRow::Retained));
        assert!(state.history.message(account, b).is_none());
        assert!(state.history.message(account, c).is_none());
        let entry = state.menu_entry(session, a, MenuRow::Retained).unwrap();
        assert!(state.clear_from_menu(session, a, entry));
        profile
            .plugins
            .get_mut("MessageLogger")
            .unwrap()
            .settings
            .insert("logDeletes".into(), false.into());
        assert!(!seed_local_rows(
            &mut state,
            account,
            [a, b, c],
            &capture_options(&profile),
            ChannelContext::default(),
        ));
        assert!(
            [a, b, c]
                .into_iter()
                .all(|key| state.history.message(account, key).is_none())
        );
        assert_eq!(state.counts.accepted_deletes, 0);
    }

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn saved_boundary_filters_use_current_parent_guild_and_channel_without_counting_a_refusal() {
        let account = NonZeroU64::MIN;
        let keys = [1, 2, 3].map(|id| MessageKey::new(118, id).unwrap());
        let channel = ChannelContext {
            parent: OptionalSnowflake::Id(NonZeroU64::new(723).unwrap()),
            guild: OptionalSnowflake::Id(NonZeroU64::new(490).unwrap()),
        };
        let direct = ChannelContext {
            parent: OptionalSnowflake::Null,
            guild: OptionalSnowflake::Null,
        };
        for (context, field, pattern) in [
            (channel, "ignoreChannels", "118"),
            (channel, "ignoreChannels", "17230"),
            (channel, "ignoreGuilds", "111\n490"),
            (direct, "ignoreChannels", "null"),
            (direct, "ignoreGuilds", "null"),
        ] {
            let mut state = State::default();
            let session = state.bind_workspace([1, 2], account).unwrap();
            let mut profile = embercord_core::Profile::default();
            profile
                .preference_or_insert("MessageLogger", false)
                .settings
                .insert(field.into(), pattern.into());
            let seed = |state: &mut State, profile: &embercord_core::Profile| {
                seed_local_rows(state, account, keys, &capture_options(profile), context)
            };
            assert!(!seed(&mut state, &profile));
            assert_eq!(state.counts.fixture_rows_filtered, 3);
            assert_eq!(state.counts.fixture_rows_retained, 0);
            assert!(
                keys.into_iter()
                    .all(|k| state.history.message(account, k).is_none())
            );
            profile
                .preference_or_insert("MessageLogger", false)
                .settings
                .insert(field.into(), "undefined".into());
            assert!(seed(&mut state, &profile));
            assert!(
                keys.into_iter()
                    .all(|k| state.menu_available(session, k, MenuRow::Retained))
            );
            assert!(
                !seed(&mut state, &profile),
                "cannot replace an existing key"
            );
            assert_eq!(state.counts.fixture_rows_filtered, 3);
            assert_eq!(state.counts.fixture_rows_retained, 3);
            assert_eq!(state.counts.accepted_deletes, 0);
        }
    }

    #[test]
    fn retained_menu_clears_only_the_selected_middle_record_in_the_opening_session() {
        let account = NonZeroU64::new(117).unwrap();
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let [a, b, c] = [1, 2, 3].map(|id| MessageKey::new(118, id).unwrap());
        retain_test_messages(&mut state, account, [a, b, c]);
        let row = MenuRow::Retained;
        assert!(state.menu_available(session, b, row));
        let entry = state.menu_entry(session, b, row).unwrap();
        assert!(state.menu_entry(session, b, MenuRow::Ordinary).is_none());
        assert!(!state.clear_from_menu(Session::test(account, session.generation + 1), b, entry));
        assert!(!state.clear_from_menu(session, MessageKey::new(119, 2).unwrap(), entry));
        assert!(!state.clear_from_menu(session, c, entry));
        assert!(state.clear_from_menu(session, b, entry));
        assert!(!state.clear_from_menu(session, b, entry));
        assert!(state.menu_available(session, a, row));
        assert!(state.menu_available(session, c, row));
        assert!(!state.menu_available(session, b, row));
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(state.counts.cleared_messages, 1);
    }

    #[test]
    fn queued_marker_requires_its_original_kind_and_a_current_session() {
        use HistorySource::*;
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(61, 93).unwrap();
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let options = EditOptions::default();
        let metadata = UpdateMetadata::default();
        assert!(
            state
                .history
                .receive(account, key, "original".into(), metadata)
        );
        assert!(!state.can_open(session, key, OrdinaryMarker));
        assert!(state.history.edit(
            account,
            &options,
            IncomingEdit {
                key,
                content: Some("latest".into()),
                edited_at_ms: Some(50),
                metadata,
            }
        ));
        assert!(state.can_open(session, key, OrdinaryMarker));
        let ordinary = state.menu_entry(session, key, MenuRow::Ordinary).unwrap();
        assert!(state.can_open(session, key, Menu(ordinary)));
        assert!(state.menu_entry(session, key, MenuRow::Retained).is_none());
        assert!(!state.can_open(session, key, RetainedMarker));
        assert!(!state.can_open(session, MessageKey::new(62, 93).unwrap(), OrdinaryMarker));
        assert!(state.history.delete(account, key, &options, true));
        assert!(!state.can_open(session, key, OrdinaryMarker));
        assert!(!state.can_open(session, key, Menu(ordinary)));
        assert!(!state.clear_from_menu(session, key, ordinary));
        let retained = state.menu_entry(session, key, MenuRow::Retained).unwrap();
        assert!(state.can_open(session, key, Menu(retained)));
        assert!(state.can_open(session, key, RetainedMarker));
        assert!(!state.can_open(
            Session::test(account, session.generation + 1),
            key,
            RetainedMarker
        ));
        assert!(state.clear(account, key));
        for source in [
            Menu(ordinary),
            Menu(retained),
            OrdinaryMarker,
            RetainedMarker,
        ] {
            assert!(!state.can_open(session, key, source));
        }
    }

    #[test]
    fn paged_retained_edits_keep_distinct_versions_with_the_same_display_time() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(61, 89).unwrap();
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let options = EditOptions::default();
        let source = HistorySource::RetainedMarker;
        let latest = "Local B ||latest|| text";
        let sent = 1_704_110_400_000;
        let metadata = UpdateMetadata::default();
        assert!(state.history.receive_version(
            account,
            key,
            "original".into(),
            Some(metadata),
            VersionOrigin::from_message(Some(sent), Some(sent + 1_000)),
        ));
        let plain_lines = (1..=28)
            .map(|line| format!("Local B version 2 · line {line}"))
            .collect::<Vec<_>>()
            .join("\n");
        let masked_lines = format!("{plain_lines} ||hidden 3||");
        for (offset, text) in [
            (5_000, plain_lines.as_str()),
            (10_000, masked_lines.as_str()),
            (15_000, "Local B version 4 ||hidden 4||"),
            (20_000, "Local B version 5 ||hidden 5||"),
            (20_500, "Local B version 6 ||hidden 6||"),
            (35_000, "seventh"),
            (45_000, "eighth"),
            (60_000, latest),
        ] {
            assert!(state.history.edit(
                account,
                &options,
                IncomingEdit {
                    key,
                    content: Some(text.into()),
                    edited_at_ms: Some(sent + offset),
                    metadata,
                },
            ));
        }
        assert!(state.history.delete(account, key, &options, true));
        let read = |selected| {
            state
                .panel_revision(session, key, source, selected)
                .unwrap()
        };
        let current = read(None);
        assert_eq!(current.start, 3);
        assert_eq!(current.index, 8);
        assert_eq!(current.content, latest);
        assert_eq!(current.timestamps.len(), 6);
        assert!(current.unavailable_original.is_none());
        let first = read(Some(current.start - 1));
        assert_eq!(first.index, 2);
        assert_eq!(first.start, 0);
        assert_eq!(first.timestamps.len(), 3);
        assert_eq!(first.unavailable_original, Some(1_704_110_400_000));
        assert_eq!(first.content.lines().count(), 28);
        assert!(first.content.ends_with("line 28 ||hidden 3||"));
        let plain = read(Some(1));
        assert_eq!(plain.content.lines().count(), 28);
        assert!(plain.content.starts_with("Local B version 2 · line 1\n"));
        assert!(plain.content.ends_with("line 28"));
        let newer = read(Some(first.start + first.timestamps.len()));
        assert_eq!(newer.content, "Local B version 4 ||hidden 4||");
        assert_eq!(newer.start, current.start);
        assert_eq!(
            newer.timestamps[1].unwrap() / 1000,
            newer.timestamps[2].unwrap() / 1000
        );
        assert_eq!(read(Some(4)).content, "Local B version 5 ||hidden 5||");
        assert_eq!(read(Some(5)).content, "Local B version 6 ||hidden 6||");
        assert!(state.clear(account, key));
        assert!(
            state
                .panel_revision(session, key, source, Some(4))
                .is_none()
        );
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(state.counts.accepted_deletes, 0);
    }

    #[test]
    fn a_retained_first_seen_edit_opens_only_the_known_state() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(61, 89).unwrap();
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let options = EditOptions::default();
        assert!(state.history.receive_version(
            account,
            key,
            "known".into(),
            Some(UpdateMetadata::default()),
            VersionOrigin::from_message(Some(10), Some(30)),
        ));
        assert!(!state.history.has_history(account, key));
        let source = state.stock_caption(session, key).unwrap();
        assert_eq!(source, HistorySource::CurrentMarker(30));
        let known = state.panel_revision(session, key, source, None).unwrap();
        assert_eq!(known.content, "known");
        assert_eq!(known.timestamps, [Some(30)]);
        assert_eq!(known.unavailable_original, Some(10));
        assert!(
            state
                .panel_revision(session, key, source, Some(1))
                .is_none()
        );
        assert!(state.inline_revisions(session, key).is_none());
        assert!(state.menu_entry(session, key, MenuRow::Ordinary).is_none());
        assert!(state.history.delete(account, key, &options, true));
        assert!(state.stock_caption(session, key).is_none());
        assert!(state.panel_revision(session, key, source, None).is_none());
        assert!(state.can_open(session, key, HistorySource::RetainedMarker));
        assert!(!state.can_open(session, key, HistorySource::OrdinaryMarker));
        let entry = state.menu_entry(session, key, MenuRow::Retained).unwrap();
        assert!(!state.can_open(session, key, HistorySource::Menu(entry)));
        let project =
            |show, inline| project_retained(&state.history, account, key, "known", show, inline);
        assert!(project(false, true).edits.is_none());
        for inline in [false, true] {
            let row = project(true, inline);
            assert!(row.layout_key() == (key, 1));
            let marker = row.edits.unwrap();
            assert!(marker.prior.is_empty());
            assert_eq!(marker.latest_ms, 30);
        }
        let current = state.revision(session, key, None).unwrap();
        assert_eq!(current.content, "known");
        assert_eq!(current.index, 0);
        assert_eq!(current.timestamps, [Some(30)]);
        assert_eq!(current.unavailable_original, Some(10));
        assert!(state.revision(session, key, Some(1)).is_none());
        assert!(state.clear(account, key));
        assert!(state.revision(session, key, None).is_none());
    }

    #[test]
    fn current_edit_marker_survives_omitted_time_without_recording_ignored_text() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(61, 90).unwrap();
        let mut history = ProcessHistory::default();
        let off = EditOptions {
            log_edits: false,
            ..Default::default()
        };
        assert!(history.receive(account, key, "initial".into(), UpdateMetadata::default()));
        for (text, time) in [("changed", Some(31)), ("current", None)] {
            assert!(!history.edit(
                account,
                &off,
                IncomingEdit {
                    key,
                    content: Some(text.into()),
                    edited_at_ms: time,
                    metadata: UpdateMetadata::default(),
                }
            ));
        }
        assert!(!history.has_history(account, key));
        assert!(history.delete(account, key, &off, true));
        let row = project_retained(&history, account, key, "current", true, true);
        let marker = row.edits.unwrap();
        assert_eq!(marker.latest_ms, 31);
        assert!(marker.prior.is_empty());
        let current = history.message(account, key).unwrap();
        assert!(current.edits.is_empty());
        assert_eq!(current.content, "current");
        assert_eq!(current.origin.first_ms, None);
    }

    #[test]
    fn plain_file_labels_reject_uncertain_flags_and_mixed_case_media() {
        for (field, value) in [
            ("ephemeral", Value::Null),
            ("ephemeral", "false".into()),
            ("flags", "0".into()),
            ("flags", (-1).into()),
            ("content_type", " AUDIO/ogg".into()),
            ("content_type", "Video/mp4".into()),
        ] {
            let mut file = fixture_file(NonZeroU64::MIN);
            file.deleted = true;
            assert!(retained_file(&file).is_some());
            file.fields[field] = value;
            assert!(retained_file(&file).is_none());
        }
    }

    #[test]
    fn retained_tiles_skip_concealed_files_and_keep_eligible_neighbors_in_order() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(4, 5).unwrap();
        let mut history = ProcessHistory::default();
        assert!(history.receive(account, key, "local".into(), UpdateMetadata::default()));
        assert!(history.remember_attachments(account, key, mixed_fixture_files()));
        assert!(history.delete(account, key, &EditOptions::default(), true));
        let row = project_retained(&history, account, key, "local", true, true);
        assert_eq!(
            row.files
                .iter()
                .map(|file| (file.filename.as_str(), file.bytes))
                .collect::<Vec<_>>(),
            [
                ("first-notes.txt", Some(1024)),
                ("last-notes.txt", Some(2048))
            ]
        );
        assert_eq!(history.message(account, key).unwrap().attachments.len(), 6);
        assert!(history.clear(account, key));
        assert!(history.message(account, key).is_none());
    }

    #[test]
    fn retained_rows_project_visible_edits_and_removed_files_and_clear_them_together() {
        let account = NonZeroU64::new(117).unwrap();
        let [earlier, removed, later] = [1, 2, 3].map(|id| MessageKey::new(118, id).unwrap());
        let attachment = |id, name, mime| Attachment {
            id: NonZeroU64::new(id).unwrap(),
            deleted: false,
            fields: serde_json::json!({
                "filename": name,
                "content_type": mime,
                "size": 1024,
            }),
        };
        let file = attachment(1, "local.txt", "text/plain");
        assert!(retained_file(&file).is_none());
        {
            let mut state = STATE.lock().unwrap();
            assert!(state.history.receive(
                account,
                removed,
                String::new(),
                UpdateMetadata::default(),
            ));
            assert!(state.history.edit(
                account,
                &EditOptions::default(),
                IncomingEdit {
                    key: removed,
                    content: Some("last version".into()),
                    edited_at_ms: Some(50),
                    metadata: UpdateMetadata::default(),
                }
            ));
            assert!(state.history.remember_attachments(
                account,
                removed,
                vec![
                    file,
                    attachment(2, "local.mp4", "video/mp4"),
                    attachment(3, "SPOILER_local.txt", "text/plain"),
                ],
            ));
            assert!(
                state
                    .history
                    .delete(account, removed, &EditOptions::default(), true)
            );
        }
        let collapsed = row_history(account, later, Some(earlier), false, false, true);
        assert!(collapsed.retained[0].files.is_empty());
        assert!(collapsed.retained[0].edits.is_none());
        let expanded = row_history(account, later, Some(earlier), true, false, false);
        let hidden = expanded.retained[0].edits.as_ref().unwrap();
        assert_eq!(hidden.latest_ms, 50);
        assert!(hidden.prior.is_empty());
        let visible = row_history(account, later, Some(earlier), true, false, true);
        let card = &visible.retained[0];
        assert_eq!(card.text.as_deref(), Some("last version"));
        assert_eq!(card.edits.as_ref().unwrap().prior.len(), 1);
        assert!(card.layout_key() != expanded.retained[0].layout_key());
        let [file] = expanded.retained[0].files.as_slice() else {
            panic!("expected precisely the removed file's metadata");
        };
        assert_eq!(file.filename, "local.txt");
        assert_eq!(file.bytes, Some(1024));
        assert!(STATE.lock().unwrap().clear(account, removed));
        assert!(
            row_history(account, later, Some(earlier), true, false, false)
                .retained
                .is_empty()
        );
    }

    #[test]
    fn stock_caption_tracks_known_edits_without_reviving_cleared_requests() {
        use HistorySource::*;
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(61, 93).unwrap();
        let neighbor = MessageKey::new(61, 94).unwrap();
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let metadata = UpdateMetadata::default();
        let edit = |state: &mut State, key, content: &str, timestamp| {
            assert!(state.history.edit(
                account,
                &EditOptions::default(),
                IncomingEdit {
                    key,
                    content: Some(content.to_owned()),
                    edited_at_ms: Some(timestamp),
                    metadata,
                },
            ));
        };
        assert_eq!(state.stock_caption(session, key), None);
        assert_eq!(state.stock_caption_action(session, key), None);
        assert!(state.history.receive_version(
            account,
            key,
            "first observed".into(),
            Some(metadata),
            VersionOrigin::from_message(Some(10), Some(30)),
        ));
        let first = state.stock_caption_action(session, key).unwrap();
        assert_eq!(first, CurrentMarker(30));
        assert_eq!(state.stock_caption(session, key), Some(first));
        edit(&mut state, key, "latest", 50);
        assert!(state.panel_revision(session, key, first, None).is_none());
        let old = state.stock_caption(session, key).unwrap();
        assert_eq!(old, OrdinaryMarker);
        assert_eq!(
            state
                .panel_revision(session, key, old, Some(0))
                .unwrap()
                .content,
            "first observed"
        );
        let entry = state.menu_entry(session, key, MenuRow::Ordinary).unwrap();
        let clicked = state.stock_caption_action(session, key).unwrap();
        assert_eq!(clicked, Menu(entry));
        assert!(state.can_open(session, key, clicked));

        assert!(
            state
                .history
                .receive(account, neighbor, "neighbor original".into(), metadata)
        );
        edit(&mut state, neighbor, "neighbor edit", 60);
        let neighbor_action = state.stock_caption_action(session, neighbor).unwrap();
        assert!(!state.can_open(session, neighbor, clicked));

        assert!(state.clear(account, key));
        for stale in [first, old, clicked, RetainedMarker] {
            assert!(!state.can_open(session, key, stale));
            assert!(state.panel_revision(session, key, stale, Some(0)).is_none());
        }
        let current = state.stock_caption_action(session, key).unwrap();
        assert_eq!(current, CurrentMarker(50));
        assert_eq!(state.stock_caption(session, key), Some(current));
        let surviving = state.panel_revision(session, key, current, None).unwrap();
        assert_eq!(surviving.content, "latest");
        assert_eq!(surviving.timestamps, [Some(30)]);
        assert_eq!(surviving.unavailable_original, Some(10));
        assert_eq!(surviving.earlier_count, 0);
        assert!(!state.history.has_history(account, key));
        assert!(!state.clear(account, key));

        edit(&mut state, key, "replacement", 70);
        let replacement = state.stock_caption_action(session, key).unwrap();
        assert!(matches!(replacement, Menu(_)));
        assert_ne!(replacement, clicked);
        assert!(!state.can_open(session, key, clicked));
        assert!(state.panel_revision(session, key, clicked, None).is_none());
        assert_eq!(
            state
                .panel_revision(session, key, replacement, Some(0))
                .unwrap()
                .content,
            "latest"
        );
        assert_eq!(
            state.stock_caption_action(session, neighbor),
            Some(neighbor_action)
        );
        assert_eq!(
            state
                .panel_revision(session, neighbor, neighbor_action, Some(0))
                .unwrap()
                .content,
            "neighbor original"
        );

        state
            .bind_workspace([3, 4], NonZeroU64::new(9).unwrap())
            .unwrap();
        assert!(state.stock_caption(session, key).is_none());
        assert!(state.stock_caption_action(session, key).is_none());
        assert!(
            state
                .panel_revision(session, key, replacement, None)
                .is_none()
        );
    }

    #[test]
    fn hiding_inline_edits_keeps_the_ordinary_caption_and_menu_until_clear() {
        let account = NonZeroU64::MIN;
        let key = MessageKey::new(61, 93).unwrap();
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let mut profile = embercord_core::Profile::default();
        let metadata = UpdateMetadata::default();
        assert!(
            state
                .history
                .receive(account, key, "original".into(), metadata)
        );
        for (latest, time) in [("prior", 10), ("current", 20)] {
            assert!(state.history.edit(
                account,
                &EditOptions::default(),
                IncomingEdit {
                    key,
                    content: Some(latest.to_owned()),
                    edited_at_ms: Some(time),
                    metadata
                }
            ));
        }
        let displayed = |state: &State, profile: &embercord_core::Profile| {
            project_row_history(
                &state.history,
                account,
                key,
                None,
                false,
                true,
                inline_edits_enabled(profile),
            )
            .revisions
            .len()
        };
        assert_eq!(displayed(&state, &profile), 2);
        let entry = state.menu_entry(session, key, MenuRow::Ordinary).unwrap();
        assert!(log_deleted_attachments(&profile));
        for (value, enabled) in [
            (Value::Null, false),
            (serde_json::json!(0), false),
            (Value::Bool(true), true),
            (serde_json::json!(1), true),
            (Value::Bool(false), false),
        ] {
            let backup = serde_json::to_vec(&serde_json::json!({
                "settings": {"plugins": {"MessageLogger": {
                    "enabled": true,
                    "inlineEdits": value.clone(),
                    "logDeletedAttachments": value,
                }}},
                "quickCss": "",
            }))
            .unwrap();
            embercord_core::import_vencord_bytes(&backup, &mut profile).unwrap();
            assert_eq!(displayed(&state, &profile), if enabled { 2 } else { 0 });
            assert_eq!(log_deleted_attachments(&profile), enabled);
            assert!(state.can_open(session, key, HistorySource::OrdinaryMarker));
            assert!(state.can_open(session, key, HistorySource::Menu(entry)));
            assert_eq!(
                state.revision(session, key, None).unwrap().content,
                "current"
            );
        }
        assert!(state.clear(account, key));
        assert!(!state.can_open(session, key, HistorySource::OrdinaryMarker));
        assert!(!state.can_open(session, key, HistorySource::Menu(entry)));
        assert_eq!(displayed(&state, &profile), 0);
    }

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn surviving_row_files_do_not_depend_on_inline_revisions() {
        let account = NonZeroU64::new(119).unwrap();
        let key = MessageKey::new(120, 1).unwrap();
        assert!(seed_test_attachment_removal(
            account,
            key,
            "original".into()
        ));
        let row = row_history(account, key, None, false, true, false);
        assert!(row.revisions.is_empty());
        assert_eq!(row.files.len(), 1);
        assert_eq!(row.files[0].filename, "local-attachment.txt");
        assert!(
            row_history(account, key, None, false, false, false)
                .files
                .is_empty()
        );
        let mut state = STATE.lock().unwrap();
        assert!(state.clear(account, key));
        let original = state.history.message(account, key).unwrap();
        assert_eq!(original.content, "original");
        assert!(original.attachments.is_empty());
        assert!(!state.history.has_history(account, key));
    }

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn conversation_fixture_reuses_both_live_baselines_after_clear() {
        let account = NonZeroU64::new(109).unwrap();
        let channel = NonZeroU64::new(110).unwrap();
        let live = MessageKey::new(channel.get(), 1).unwrap();
        seed_conversation_fixture(account, channel);
        assert_eq!(fixture_clear_channel(account, channel).len(), 2);
        assert!(!fixture_has_channel_history(account, channel));
        seed_conversation_fixture(account, channel);
        assert_eq!(
            fixture_revision(account, live, Some(0)).unwrap().content,
            "edited"
        );
        assert_eq!(fixture_clear_channel(account, channel).len(), 1);
    }

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn channel_clear_serializes_with_delivery_and_preserves_the_latest_baseline() {
        let account = NonZeroU64::new(72).unwrap();
        let live = MessageKey::new(73, 1).unwrap();
        let deleted = [2, 3, 4].map(|id| MessageKey::new(73, id).unwrap());
        let channel = live.channel();
        seed_test_revision(account, live, "before");
        assert!(seed_deleted_fixture(account, deleted));
        assert!(fixture_has_channel_history(account, channel));
        let deliver = |text: &str| {
            STATE.lock().unwrap().history.edit(
                account,
                &EditOptions::default(),
                IncomingEdit {
                    key: live,
                    content: Some(text.into()),
                    edited_at_ms: Some(90_000),
                    metadata: UpdateMetadata::default(),
                },
            )
        };
        std::thread::scope(|scope| {
            let delivery = scope.spawn(|| deliver("during"));
            let changed = fixture_clear_channel(account, channel);
            assert!(delivery.join().unwrap());
            assert_eq!(changed.len(), 4);
            assert!(changed.contains(&live) && deleted.iter().all(|key| changed.contains(key)));
        });
        assert!(deleted.iter().all(|&key| missing(account, key)));
        // The racing edit either preceded clear or was the first fresh revision.
        let remaining = row_history(account, live, None, false, true, true).revisions;
        assert!(
            remaining.is_empty()
                || (remaining.len() == 1 && remaining[0].previous_content == "before")
        );
        assert_eq!(
            fixture_has_channel_history(account, channel),
            !remaining.is_empty()
        );
        assert!(deliver("after"));
        let latest = row_history(account, live, None, false, true, true).revisions;
        assert_eq!(latest.last().unwrap().previous_content, "during");
        assert_eq!(fixture_clear_channel(account, channel).len(), 1);
        assert!(!fixture_has_channel_history(account, channel));
    }

    #[test]
    fn clearing_the_selected_message_preserves_sibling_and_other_account_history() {
        let account = NonZeroU64::MIN;
        let other = NonZeroU64::new(2).unwrap();
        let selected = MessageKey::new(63, 23).unwrap();
        let sibling = MessageKey::new(63, 24).unwrap();
        let mut state = State::default();
        let session = state.bind_workspace([1, 2], account).unwrap();
        let metadata = UpdateMetadata::default();
        let options = EditOptions::default();
        for (owner, key, current) in [
            (account, selected, "selected current"),
            (account, sibling, "sibling current"),
            (other, selected, "other current"),
        ] {
            assert!(state.history.receive_version(
                owner,
                key,
                "first".into(),
                Some(metadata),
                VersionOrigin::from_message(Some(10), Some(20)),
            ));
            for (text, timestamp) in [("second", 30), (current, 40)] {
                assert!(state.history.edit(
                    owner,
                    &options,
                    IncomingEdit {
                        key,
                        content: Some(text.into()),
                        edited_at_ms: Some(timestamp),
                        metadata,
                    },
                ));
            }
        }

        let latest = state.revision(session, selected, None).unwrap();
        assert_eq!(latest.content, "selected current");
        assert_eq!(latest.index, 2);
        assert_eq!(latest.unavailable_original, Some(10));
        assert_eq!(latest.timestamps, [Some(20), Some(30), Some(40)]);
        assert_eq!(
            state.revision(session, selected, Some(0)).unwrap().content,
            "first"
        );
        assert_eq!(
            state
                .inline_revisions(session, selected)
                .unwrap()
                .iter()
                .map(|edit| (edit.previous_content.as_str(), edit.timestamp_ms))
                .collect::<Vec<_>>(),
            [("first", 30), ("second", 40)]
        );
        assert!(state.clear(account, selected));
        assert!(state.inline_revisions(session, selected).is_none());
        let after_clear = state.revision(session, selected, None).unwrap();
        assert_eq!(after_clear.earlier_count, 0);
        assert_eq!(after_clear.content, "selected current");
        assert_eq!(after_clear.timestamps, [Some(20)]);
        assert!(!state.history.has_history(account, selected));
        assert!(!state.clear(account, selected));
        assert!(state.history.has_history(account, sibling));
        let other_message = state.history.message(other, selected).unwrap();
        assert_eq!(other_message.content, "other current");
        assert_eq!(other_message.edits.len(), 2);
    }
}
