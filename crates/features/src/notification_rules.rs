//! NotificationRules domain behavior, from the local Vencord plugin (2026 contributors,
//! GPL-3.0-or-later). Source SHA256: fb4caec3f8a3e61088bf3716ab097ee8625d276a0166e9858f5b9d58208fbfb4.
//! No native notifications, timer, settings writes, account access or IO occur here.
//!
//! The consumer owns the cooldown history and ordered digest collection. The source defines no
//! cap, expiry, dedupe or persistence for either: do not silently introduce those here. Each call
//! processes only caller-supplied data. A native memory cap requires an explicit policy decision.
//! `on_message_create` records an immediate attempt before constructing its payload, so failures
//! and unavailable delivery still consume cooldown. The consumer removes a digest batch and calls
//! `DigestClock::nonempty_flush` before attempting delivery; failed delivery never restores it.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Options {
    pub watch_users_enabled: bool,
    pub watch_channels_enabled: bool,
    pub keywords_enabled: bool,
    pub watched_user_ids: String,
    pub watched_channel_ids: String,
    pub keywords: String,
    pub excluded_user_ids: String,
    pub excluded_channel_ids: String,
    pub excluded_guild_ids: String,
    pub case_sensitive_keywords: bool,
    pub quiet_hours_enabled: bool,
    pub quiet_hours_start: String,
    pub quiet_hours_end: String,
    pub cooldown_seconds: f64,
    pub digest_mode: bool,
    pub digest_interval_minutes: f64,
    pub ignore_bots: bool,
    pub include_message_preview: bool,
    pub notify_for_own_messages: bool,
    /// Settings live in the shared private settings layer; retain unknown imported keys.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            watch_users_enabled: true,
            watch_channels_enabled: true,
            keywords_enabled: true,
            watched_user_ids: String::new(),
            watched_channel_ids: String::new(),
            keywords: String::new(),
            excluded_user_ids: String::new(),
            excluded_channel_ids: String::new(),
            excluded_guild_ids: String::new(),
            case_sensitive_keywords: false,
            quiet_hours_enabled: false,
            quiet_hours_start: "22:00".into(),
            quiet_hours_end: "08:00".into(),
            cooldown_seconds: 15.0,
            digest_mode: false,
            digest_interval_minutes: 5.0,
            ignore_bots: true,
            include_message_preview: true,
            notify_for_own_messages: false,
            extra: BTreeMap::new(),
        }
    }
}

fn whitespace(c: char) -> bool {
    // ECMAScript \s/trim, including BOM and excluding Rust's additional U+0085.
    matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}'
        | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}'
        | '\u{205f}' | '\u{3000}' | '\u{feff}')
}

pub fn parse_ids(value: &str) -> Vec<&str> {
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    for id in value
        .split(|c| whitespace(c) || c == ',')
        .filter(|s| !s.is_empty())
    {
        if seen.insert(id) {
            ids.push(id);
        }
    }
    ids
}

pub fn parse_keywords(value: &str) -> Vec<&str> {
    value
        .split('\n')
        .map(|s| s.trim_matches(whitespace))
        .filter(|s| !s.is_empty())
        .collect()
}

/// Apply the checkbox's captured desired state to the latest saved list, retaining set order.
/// This neither enables its rule family nor removes exclusions.
pub fn update_id_list(latest: &str, id: &str, enabled: bool) -> String {
    let mut ids = parse_ids(latest);
    if enabled {
        if !ids.contains(&id) {
            ids.push(id);
        }
    } else {
        ids.retain(|candidate| *candidate != id);
    }
    ids.join(", ")
}

pub fn parse_time(value: &str) -> Option<u16> {
    let value = value.trim_matches(whitespace);
    let (hours, minutes) = value.split_once(':')?;
    if !(1..=2).contains(&hours.len())
        || minutes.len() != 2
        || !hours
            .bytes()
            .chain(minutes.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let hours = hours.parse::<u16>().ok()?;
    let minutes = minutes.parse::<u16>().ok()?;
    (hours <= 23 && minutes <= 59).then_some(hours * 60 + minutes)
}

pub fn is_quiet_hours(options: &Options, local_minutes: u16) -> bool {
    if !options.quiet_hours_enabled {
        return false;
    }
    let (Some(start), Some(end)) = (
        parse_time(&options.quiet_hours_start),
        parse_time(&options.quiet_hours_end),
    ) else {
        return false;
    };
    if start == end {
        false
    } else if start < end {
        local_minutes >= start && local_minutes < end
    } else {
        local_minutes >= start || local_minutes < end
    }
}

/// Numeric editor conversion after the adapter has applied JavaScript Number(value).
pub fn editor_number(number: f64, minimum: f64) -> f64 {
    if number.is_nan() || number == 0.0 {
        minimum
    } else {
        number.max(minimum)
    }
}

fn js_max(minimum: f64, value: f64) -> f64 {
    if value.is_nan() {
        f64::NAN
    } else {
        value.max(minimum)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Author<'a> {
    pub id: &'a str,
    pub username: &'a str,
    /// Some("") remains an empty display name, matching nullish coalescing.
    pub global_name: Option<&'a str>,
    pub bot: bool,
    /// Adapter invokes getAvatarURL(guild_id, 128, false), if present.
    pub avatar_url: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
pub struct Channel<'a> {
    pub id: &'a str,
    pub guild_id: Option<&'a str>,
    /// Missing channel names use the source's falsy DM fallback, or "undefined" in a guild title.
    pub name: Option<&'a str>,
    /// None means GuildStore did not resolve this channel's guild.
    pub guild_name: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
pub enum Content<'a> {
    Text(&'a str),
    Missing,
    /// Malformed non-string content must never become an empty-string match fallback.
    /// A falsy value can reach the media fallback in case-sensitive, keyword-disabled mode.
    NonString {
        truthy: bool,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct MessageCreate<'a> {
    pub optimistic: bool,
    pub author: Option<Author<'a>>,
    pub current_user_id: Option<&'a str>,
    pub channel: Option<Channel<'a>>,
    pub channel_id: &'a str,
    pub message_id: &'a str,
    pub content: Content<'a>,
    pub attachments: usize,
    pub embeds: usize,
    pub stickers: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JumpTarget {
    pub guild_id: Option<String>,
    pub channel_id: String,
    pub message_id: String,
}
impl JumpTarget {
    /// Navigation adapter also focuses the client; source does no fresh permission/store check.
    pub fn path(&self) -> String {
        format!(
            "/channels/{}/{}/{}",
            self.guild_id.as_deref().unwrap_or("@me"),
            self.channel_id,
            self.message_id
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Notification {
    pub title: String,
    /// UTF-16 preserves source slice(0, 239), which may end in an unpaired surrogate.
    /// A native adapter must choose an explicit conversion policy if its API requires UTF-8.
    pub body: Vec<u16>,
    pub icon: Option<String>,
    pub jump: Option<JumpTarget>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DigestItem {
    pub author_name: String,
    pub location: String,
    pub jump: JumpTarget,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Receipt {
    Ignored,
    Digest(DigestItem),
    Immediate(Notification),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvaluationError {
    ContentIsNotString,
}

/// The caller supplies process-local history, cleared on stop and never persisted. No expiry or
/// success acknowledgement belongs here. `record_attempt` is called before payload construction.
pub trait CooldownHistory {
    fn last_attempt(&self, key: &str) -> Option<f64>;
    fn record_attempt(&mut self, key: String, now_ms: f64);
}
impl CooldownHistory for BTreeMap<String, f64> {
    fn last_attempt(&self, key: &str) -> Option<f64> {
        self.get(key).copied()
    }
    fn record_attempt(&mut self, key: String, now_ms: f64) {
        self.insert(key, now_ms);
    }
}

/// MESSAGE_CREATE only. The adapter must not pass edits/history here. `now_ms` is Date.now-style
/// wall-clock time; `local_minutes` is the current local hour * 60 + minute, not UTC.
pub fn on_message_create(
    options: &Options,
    event: MessageCreate<'_>,
    now_ms: f64,
    local_minutes: u16,
    cooldowns: &mut impl CooldownHistory,
) -> Result<Receipt, EvaluationError> {
    let Some(author) = event.author else {
        return Ok(Receipt::Ignored);
    };
    if event.optimistic
        || (!options.notify_for_own_messages && Some(author.id) == event.current_user_id)
        || (options.ignore_bots && author.bot)
    {
        return Ok(Receipt::Ignored);
    }
    let Some(channel) = event.channel else {
        return Ok(Receipt::Ignored);
    };
    if is_quiet_hours(options, local_minutes)
        || parse_ids(&options.excluded_user_ids).contains(&author.id)
        || parse_ids(&options.excluded_channel_ids).contains(&event.channel_id)
        || channel.guild_id.is_some_and(|id| {
            !id.is_empty() && parse_ids(&options.excluded_guild_ids).contains(&id)
        })
    {
        return Ok(Receipt::Ignored);
    }
    let watched_user =
        options.watch_users_enabled && parse_ids(&options.watched_user_ids).contains(&author.id);
    let watched_channel = options.watch_channels_enabled
        && parse_ids(&options.watched_channel_ids).contains(&event.channel_id);
    // Source builds this before testing keywordsEnabled, even for user/channel-only rules.
    let haystack = match event.content {
        Content::Text(text) => Some(if options.case_sensitive_keywords {
            text.to_owned()
        } else {
            text.to_lowercase()
        }),
        _ if !options.case_sensitive_keywords => return Err(EvaluationError::ContentIsNotString),
        _ => None,
    };
    let mut keyword = None;
    if options.keywords_enabled {
        for configured in parse_keywords(&options.keywords) {
            let haystack = haystack
                .as_deref()
                .ok_or(EvaluationError::ContentIsNotString)?;
            let needle = if options.case_sensitive_keywords {
                configured.to_owned()
            } else {
                configured.to_lowercase()
            };
            if haystack.contains(needle.as_str()) {
                keyword = Some(configured);
                break;
            }
        }
    }
    if !watched_user && !watched_channel && keyword.is_none() {
        return Ok(Receipt::Ignored);
    }
    let location =
        if channel.guild_id.is_some_and(|id| !id.is_empty()) && channel.guild_name.is_some() {
            format!(
                "{} · #{}",
                channel.guild_name.unwrap(),
                channel.name.unwrap_or("undefined")
            )
        } else if channel.name.is_none_or(str::is_empty) {
            "Direct Message".into()
        } else {
            channel.name.unwrap().into()
        };
    let author_name = author.global_name.unwrap_or(author.username).to_owned();
    let jump = JumpTarget {
        guild_id: channel.guild_id.map(str::to_owned),
        channel_id: channel.id.into(),
        message_id: event.message_id.into(),
    };
    if options.digest_mode {
        return Ok(Receipt::Digest(DigestItem {
            author_name,
            location,
            jump,
        }));
    }
    // Retain the source string key, including its behavior for opaque IDs containing ':'.
    let key = format!("{}:{}", author.id, event.channel_id);
    if now_ms - cooldowns.last_attempt(&key).unwrap_or(0.0)
        < js_max(0.0, options.cooldown_seconds) * 1000.0
    {
        return Ok(Receipt::Ignored);
    }
    cooldowns.record_attempt(key, now_ms);
    let mut reasons = Vec::new();
    if watched_user {
        reasons.push("watched user".into());
    }
    if watched_channel {
        reasons.push("watched channel".into());
    }
    if let Some(keyword) = keyword {
        reasons.push(format!("keyword: {keyword}"));
    }
    let mut body = message_preview(options.include_message_preview, event)?;
    body.extend(format!(" ({})", reasons.join(", ")).encode_utf16());
    Ok(Receipt::Immediate(Notification {
        title: format!("{author_name} · {location}"),
        body,
        icon: author.avatar_url.map(str::to_owned),
        jump: Some(jump),
    }))
}

fn message_preview(include: bool, event: MessageCreate<'_>) -> Result<Vec<u16>, EvaluationError> {
    if !include {
        return Ok("Click to jump to the message.".encode_utf16().collect());
    }
    if let Content::Text(text) = event.content {
        if !text.is_empty() {
            let normalized = text
                .split(whitespace)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let mut units: Vec<_> = normalized.encode_utf16().collect();
            if units.len() > 240 {
                units.truncate(239);
                units.push(0x2026);
            }
            return Ok(units);
        }
    } else if matches!(event.content, Content::NonString { truthy: true }) {
        return Err(EvaluationError::ContentIsNotString);
    }
    let mut parts = Vec::new();
    for (count, label) in [
        (event.attachments, "attachment"),
        (event.embeds, "embed"),
        (event.stickers, "sticker"),
    ] {
        if count > 0 {
            parts.push(format!(
                "{count} {label}{}",
                if count == 1 { "" } else { "s" }
            ));
        }
    }
    Ok(if parts.is_empty() {
        "Sent a message.".into()
    } else {
        format!("Sent {}.", parts.join(", "))
    }
    .encode_utf16()
    .collect())
}

/// A batch is supplied in receipt order, without reapplying current exclusions or quiet hours.
/// The caller removes it before delivery; latest identity and callbacks survive plugin stop.
pub fn digest_notification(items: &[DigestItem]) -> Option<Notification> {
    let latest = items.last()?;
    let mut senders = Vec::new();
    let mut seen_senders = HashSet::new();
    let mut locations = HashSet::new();
    for item in items {
        if seen_senders.insert(item.author_name.as_str()) {
            senders.push(item.author_name.as_str());
        }
        locations.insert(item.location.as_str());
    }
    let more = if senders.len() > 3 {
        format!(" +{} more", senders.len() - 3)
    } else {
        String::new()
    };
    Some(Notification {
        title: format!(
            "Notification Rules · {} new match{}",
            items.len(),
            if items.len() == 1 { "" } else { "es" }
        ),
        body: format!(
            "{}{more} in {} location{}. Click for the latest.",
            senders[..senders.len().min(3)].join(", "),
            locations.len(),
            if locations.len() == 1 { "" } else { "s" }
        )
        .encode_utf16()
        .collect(),
        icon: None,
        jump: Some(latest.jump.clone()),
    })
}

/// Caller-owned native lifecycle scheduling invokes this only on its 30-second tick. This is not
/// a scheduler and does not create workers. Empty/disabled ticks preserve the start anchor.
#[derive(Clone, Copy, Debug)]
pub struct DigestClock {
    started_at_ms: f64,
}
impl DigestClock {
    pub fn start(now_ms: f64) -> Self {
        Self {
            started_at_ms: now_ms,
        }
    }
    pub fn should_flush(&self, options: &Options, now_ms: f64, pending_count: usize) -> bool {
        options.digest_mode
            && pending_count != 0
            && now_ms - self.started_at_ms
                >= js_max(1.0, options.digest_interval_minutes) * 60_000.0
    }
    pub fn nonempty_flush(&mut self, now_ms: f64) {
        self.started_at_ms = now_ms;
    }
}

pub fn preview_notification() -> Notification {
    Notification {
        title: "Notification Rules · preview".into(),
        body: "A matching message would appear here. Click it to jump to the message."
            .encode_utf16()
            .collect(),
        icon: None,
        jump: None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeMode {
    Always,
    NotFocused,
    Other,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Permission {
    Granted,
    Denied,
    Default,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Native,
    RequestPermission,
    InAppQueue,
}

/// Shared notification-service planning only. Request log persistence first, independently and
/// without awaiting it; this plugin never sets noPersist. A rejected permission request or throwing
/// native constructor is an error, not an in-app fallback. No delivery API is invoked here.
pub fn notification_route(
    mode: NativeMode,
    focused: bool,
    native_available: bool,
    permission: Permission,
) -> Route {
    if !native_available
        || !(mode == NativeMode::Always || (mode == NativeMode::NotFocused && !focused))
    {
        return Route::InAppQueue;
    }
    match permission {
        Permission::Granted => Route::Native,
        Permission::Denied => Route::InAppQueue,
        Permission::Default => Route::RequestPermission,
    }
}

/// A rejected request remains an error. Only a resolved non-grant takes the queued fallback.
pub fn permission_result<E>(result: Result<bool, E>) -> Result<Route, E> {
    result.map(|granted| {
        if granted {
            Route::Native
        } else {
            Route::InAppQueue
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(content: Content<'_>) -> MessageCreate<'_> {
        MessageCreate {
            optimistic: false,
            author: Some(Author {
                id: "u",
                username: "User",
                global_name: None,
                bot: false,
                avatar_url: Some("avatar"),
            }),
            current_user_id: Some("self"),
            channel: Some(Channel {
                id: "c",
                guild_id: Some("g"),
                name: Some("chat"),
                guild_name: Some("Guild"),
            }),
            channel_id: "c",
            message_id: "m",
            content,
            attachments: 1,
            embeds: 2,
            stickers: 0,
        }
    }
    fn body(notification: &Notification) -> String {
        String::from_utf16(&notification.body).unwrap()
    }

    #[test]
    fn settings_parsing_filters_and_matching_follow_source_order() {
        let mut options: Options = serde_json::from_str(r#"{"future":{"x":1},"watchedUserIds":"u, u z","watchedChannelIds":"c","keywords":" HELLO\r\nhello\nworld"}"#).unwrap();
        assert_eq!(serde_json::to_value(&options).unwrap()["future"]["x"], 1);
        assert_eq!(
            parse_ids("a, b\u{feff}a\u{0085}b"),
            ["a", "b", "a\u{0085}b"]
        );
        assert_eq!(parse_ids("z,a z,b,a"), ["z", "a", "b"]);
        assert_eq!(update_id_list("a, b a", "a", false), "b");
        assert_eq!(update_id_list("a, b a", "c", true), "a, b, c");
        let mut cooldowns = BTreeMap::new();
        let Receipt::Immediate(notification) = on_message_create(
            &options,
            event(Content::Text(" Hello\n world ")),
            20_000.0,
            600,
            &mut cooldowns,
        )
        .unwrap() else {
            panic!("expected one notification");
        };
        assert_eq!(notification.title, "User · Guild · #chat");
        assert_eq!(
            body(&notification),
            "Hello world (watched user, watched channel, keyword: HELLO)"
        );
        assert_eq!(notification.jump.unwrap().path(), "/channels/g/c/m");
        options.excluded_user_ids = "u".into();
        assert_eq!(
            on_message_create(
                &options,
                event(Content::Missing),
                40_000.0,
                600,
                &mut cooldowns
            )
            .unwrap(),
            Receipt::Ignored
        );
        options.excluded_user_ids.clear();
        options.keywords_enabled = false;
        assert_eq!(
            on_message_create(
                &options,
                event(Content::Missing),
                40_000.0,
                600,
                &mut cooldowns
            ),
            Err(EvaluationError::ContentIsNotString)
        );
        options.case_sensitive_keywords = true;
        let Receipt::Immediate(notification) = on_message_create(
            &options,
            event(Content::Missing),
            40_000.0,
            600,
            &mut cooldowns,
        )
        .unwrap() else {
            panic!("case-sensitive, disabled keywords permits media fallback");
        };
        assert_eq!(
            body(&notification),
            "Sent 1 attachment, 2 embeds. (watched user, watched channel)"
        );
    }

    #[test]
    fn quiet_hours_boundaries_and_attempt_cooldown_are_not_success_based() {
        let mut options = Options {
            watched_user_ids: "u".into(),
            quiet_hours_enabled: true,
            ..Options::default()
        };
        for (minute, quiet) in [
            (1319, false),
            (1320, true),
            (0, true),
            (479, true),
            (480, false),
        ] {
            assert_eq!(is_quiet_hours(&options, minute), quiet);
        }
        for invalid in ["24:00", "8:0", "+8:00", "08:60"] {
            assert_eq!(parse_time(invalid), None);
        }
        assert_eq!(parse_time(" 8:00\u{feff}"), Some(480));
        options.quiet_hours_end = options.quiet_hours_start.clone();
        assert!(!is_quiet_hours(&options, 1320));
        let mut cooldowns = BTreeMap::new();
        assert!(matches!(
            on_message_create(
                &options,
                event(Content::Text("one")),
                20_000.0,
                600,
                &mut cooldowns
            )
            .unwrap(),
            Receipt::Immediate(_)
        ));
        // No acknowledgement follows. An unavailable/failed notification still consumes cooldown.
        assert_eq!(
            on_message_create(
                &options,
                event(Content::Text("two")),
                34_999.0,
                600,
                &mut cooldowns
            )
            .unwrap(),
            Receipt::Ignored
        );
        assert!(matches!(
            on_message_create(
                &options,
                event(Content::Text("three")),
                35_000.0,
                600,
                &mut cooldowns
            )
            .unwrap(),
            Receipt::Immediate(_)
        ));
        options.case_sensitive_keywords = true;
        options.keywords_enabled = false;
        assert_eq!(
            on_message_create(
                &options,
                event(Content::NonString { truthy: true }),
                50_000.0,
                600,
                &mut cooldowns
            ),
            Err(EvaluationError::ContentIsNotString)
        );
        assert_eq!(cooldowns["u:c"], 50_000.0);
    }

    #[test]
    fn digest_timing_batch_summary_utf16_and_permission_routes_preserve_source_branches() {
        let mut options = Options {
            watched_user_ids: "u".into(),
            digest_mode: true,
            digest_interval_minutes: 1.0,
            ..Options::default()
        };
        let mut cooldowns = BTreeMap::new();
        let Receipt::Digest(item) = on_message_create(
            &options,
            event(Content::Text("hello")),
            0.0,
            600,
            &mut cooldowns,
        )
        .unwrap() else {
            panic!("digest bypasses cooldown");
        };
        assert!(cooldowns.is_empty());
        let mut clock = DigestClock::start(0.0);
        assert!(!clock.should_flush(&options, 90_000.0, 0));
        assert!(clock.should_flush(&options, 90_000.0, 1));
        options.digest_mode = false;
        assert!(!clock.should_flush(&options, 100_000.0, 1));
        options.digest_mode = true;
        assert!(clock.should_flush(&options, 100_000.0, 1));
        let items: Vec<_> = ["Z", "B", "Z", "A", "C"]
            .into_iter()
            .enumerate()
            .map(|(index, name)| DigestItem {
                author_name: name.into(),
                location: format!("location {}", index % 2),
                jump: JumpTarget {
                    message_id: index.to_string(),
                    ..item.jump.clone()
                },
            })
            .collect();
        let digest = digest_notification(&items).unwrap();
        assert_eq!(digest.title, "Notification Rules · 5 new matches");
        assert_eq!(
            body(&digest),
            "Z, B, A +1 more in 2 locations. Click for the latest."
        );
        assert_eq!(digest.jump.unwrap().message_id, "4");
        clock.nonempty_flush(100_000.0);
        assert!(!clock.should_flush(&options, 159_999.0, 1));
        assert!(clock.should_flush(&options, 160_000.0, 1));
        let text = format!("{}😀x", "a".repeat(238));
        let preview = message_preview(true, event(Content::Text(&text))).unwrap();
        assert_eq!(preview.len(), 240);
        assert_eq!(&preview[238..], &[0xd83d, 0x2026]);
        assert_eq!(
            notification_route(NativeMode::NotFocused, true, true, Permission::Default),
            Route::InAppQueue
        );
        assert_eq!(
            notification_route(NativeMode::Always, true, true, Permission::Default),
            Route::RequestPermission
        );
        assert_eq!(
            notification_route(NativeMode::Always, false, true, Permission::Denied),
            Route::InAppQueue
        );
        assert_eq!(permission_result::<()>(Ok(true)), Ok(Route::Native));
        assert_eq!(permission_result::<()>(Ok(false)), Ok(Route::InAppQueue));
        assert_eq!(permission_result(Err("rejected")), Err("rejected"));
        assert!(preview_notification().jump.is_none());
    }
}
