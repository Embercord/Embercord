//! MultiCallCompanion domain behavior from the local Vencord custom source (2026 Vencord
//! contributors, GPL-3.0-or-later). No timer, store, notification, browser or voice action runs here.
//! The host supplies owned snapshots and source-cadence ticks through its shared scheduler.
use url::Url;

pub const ENABLED_BY_DEFAULT: bool = true;
pub const WEB_URL: &str = "https://discord.com/app";
pub const WATCH_DURATION_MS: f64 = 10.0 * 60_000.0;
pub const WATCH_TICK_MS: f64 = 1_000.0;
pub const LOSS_DELAY_MS: f64 = 5_000.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub show_chat_button: bool,
    pub rejoin_alert: bool,
    /// Keep the control's raw string; normalization is only for the launch target.
    pub saved_call_url: String,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            show_chat_button: true,
            rejoin_alert: true,
            saved_call_url: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Calls,
    Drafts,
    Links,
    Alerts,
    Voice,
    Native,
}
impl Tab {
    pub const ORDER: [Self; 6] = [
        Self::Calls,
        Self::Drafts,
        Self::Links,
        Self::Alerts,
        Self::Voice,
        Self::Native,
    ];
    pub fn id(self) -> &'static str {
        match self {
            Self::Calls => "calls",
            Self::Drafts => "drafts",
            Self::Links => "links",
            Self::Alerts => "alerts",
            Self::Voice => "voice",
            Self::Native => "native",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Calls => "Second call",
            Self::Drafts => "Drafts",
            Self::Links => "Links",
            Self::Alerts => "Notifications",
            Self::Voice => "Voice history",
            Self::Native => "Vencord plugins",
        }
    }
}

/// A separate instance is created for every modal. Fallback does not rewrite its selection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hub {
    pub selected_tab: Tab,
}
impl Hub {
    pub fn new(initial_tab: Tab) -> Self {
        Self {
            selected_tab: initial_tab,
        }
    }
    pub fn visible_tabs(&self, native_plugins_available: bool) -> Vec<Tab> {
        Tab::ORDER
            .into_iter()
            .filter(|tab| *tab != Tab::Native || native_plugins_available)
            .collect()
    }
    pub fn active_tab(&self, native_plugins_available: bool) -> Tab {
        if self.selected_tab == Tab::Native && !native_plugins_available {
            Tab::Calls
        } else {
            self.selected_tab
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command {
    pub name: &'static str,
    pub description: &'static str,
}
pub const COMMANDS: [Command; 2] = [
    Command {
        name: "custom-tools",
        description: "Open the custom tools window.",
    },
    Command {
        name: "second-call",
        description: "Open a companion browser call without leaving your desktop call.",
    },
];

/// These registered commands declare no options or argument parser. Both only open a modal;
/// neither arms a watch nor requests an external launch. Names are already host-dispatched.
pub fn command_initial_tab(name: &str) -> Option<Tab> {
    COMMANDS
        .iter()
        .any(|command| command.name == name)
        .then_some(Tab::Calls)
}

/// Composer disabled/native-button presence/global visibility are shared host gates, independent
/// of the plugin's own isMainChat/showChatButton checks. Modal opening has no such enable guard.
pub fn chat_button_visible(
    options: &Options,
    is_main_chat: bool,
    composer_disabled: bool,
    host_buttons_present: bool,
    global_visibility: bool,
) -> bool {
    is_main_chat
        && options.show_chat_button
        && !composer_disabled
        && host_buttons_present
        && global_visibility
}

fn js_trim(value: &str) -> &str {
    value.trim_matches(|c| {
        matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}'
            | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}'
            | '\u{205f}' | '\u{3000}' | '\u{feff}')
    })
}

/// WHATWG parsing plus the source's exact ASCII pathname pattern. Credentials/query/fragment
/// are omitted through origin + pathname; accepted nondefault HTTPS ports and trailing / remain.
pub fn validate_discord_channel_url(value: &str) -> Option<String> {
    let url = Url::parse(js_trim(value)).ok()?;
    if url.scheme() != "https" || url.host_str() != Some("discord.com") {
        return None;
    }
    let path = url.path();
    let path_without_slash = path.strip_suffix('/').unwrap_or(path);
    let mut segments = path_without_slash.split('/');
    let (Some(""), Some("channels"), Some(guild), Some(channel), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return None;
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if (guild != "@me" && !digits(guild)) || !digits(channel) {
        return None;
    }
    Some(format!("{}{path}", url.origin().ascii_serialization()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    pub id: String,
    pub guild_id: Option<String>,
    pub name: Option<String>,
}

/// This channel is resolved from the selected text-channel ID, not the selected voice channel.
/// No existence/type/permission check beyond the caller's successful ChannelStore lookup exists.
pub fn current_channel_url(channel: Option<&Channel>) -> Option<String> {
    channel.map(|channel| {
        format!(
            "https://discord.com/channels/{}/{}",
            channel.guild_id.as_deref().unwrap_or("@me"),
            channel.id
        )
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchButton {
    DiscordWeb,
    SavedChannel,
    CurrentChannel,
}

/// Captures render-time launch targets, including Open current. A click uses these captured
/// strings even if the stores/settings change before that click; the next render replaces them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondCallPanel {
    pub raw_url: String,
    pub saved_target: Option<String>,
    pub current_target: Option<String>,
    pub invalid_url: bool,
}
impl SecondCallPanel {
    pub fn render(options: &Options, selected_channel: Option<&Channel>) -> Self {
        let saved_target = validate_discord_channel_url(&options.saved_call_url);
        Self {
            raw_url: options.saved_call_url.clone(),
            invalid_url: !options.saved_call_url.is_empty() && saved_target.is_none(),
            saved_target,
            current_target: current_channel_url(selected_channel),
        }
    }
    pub fn launch_target(&self, button: LaunchButton) -> Option<&str> {
        match button {
            LaunchButton::DiscordWeb => Some(WEB_URL),
            LaunchButton::SavedChannel => self.saved_target.as_deref(),
            LaunchButton::CurrentChannel => self.current_target.as_deref(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallSnapshot {
    pub selected_voice_channel_id: Option<String>,
    pub rtc_connected: bool,
    pub rtc_channel_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct Watch {
    channel_id: String,
    deadline_ms: f64,
    disconnected_since_ms: Option<f64>,
    was_connected: bool,
}

/// One plugin-global instance, independent of modal instances. This stores decisions only:
/// the host schedules source-cadence ticks via its shared scheduler, with no plugin poller.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CallWatcher {
    watch: Option<Watch>,
}
impl CallWatcher {
    /// Call immediately BEFORE the external-open request for every accepted launch button.
    /// A failed opener does not roll back this rearm. Settings changes do not call this method.
    pub fn arm_for_launch(&mut self, now_ms: f64, options: &Options, calls: &CallSnapshot) {
        self.stop();
        if !options.rejoin_alert {
            return;
        }
        let Some(channel_id) = calls
            .selected_voice_channel_id
            .as_ref()
            .filter(|id| !id.is_empty())
        else {
            return;
        };
        self.watch = Some(Watch {
            channel_id: channel_id.clone(),
            deadline_ms: now_ms + WATCH_DURATION_MS,
            disconnected_since_ms: None,
            // Deliberately no initial RTC-channel comparison: that is the source capture rule.
            was_connected: calls.rtc_connected,
        });
    }
    pub fn deadline_ms(&self) -> Option<f64> {
        self.watch.as_ref().map(|watch| watch.deadline_ms)
    }
    /// Plugin stop cancels only this watch, not surviving panels or notification callbacks.
    pub fn stop(&mut self) {
        self.watch = None;
    }
    /// Invoke on source-cadence scheduler ticks. Check expiry before connection/loss decisions.
    /// A returned request means the watch was already stopped BEFORE the channel lookup.
    pub fn tick(&mut self, now_ms: f64, calls: &CallSnapshot) -> Option<AlertRequest> {
        let watch = self.watch.as_mut()?;
        if now_ms >= watch.deadline_ms {
            self.stop();
            return None;
        }
        let connected = calls.rtc_connected
            && calls.rtc_channel_id.as_deref() == Some(watch.channel_id.as_str());
        if connected {
            watch.was_connected = true;
        }
        let lost = calls.selected_voice_channel_id.as_deref() != Some(watch.channel_id.as_str())
            || (watch.was_connected && !connected);
        if !lost {
            watch.disconnected_since_ms = None;
            return None;
        }
        let since = watch.disconnected_since_ms.get_or_insert(now_ms);
        if now_ms - *since < LOSS_DELAY_MS {
            return None;
        }
        let request = AlertRequest {
            channel_id: watch.channel_id.clone(),
        };
        self.stop();
        Some(request)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertRequest {
    pub channel_id: String,
}
impl AlertRequest {
    /// Resolve the original channel only after tick has stopped the watch. Missing suppresses
    /// notification. Empty names remain empty; only null/missing uses the source fallback.
    pub fn resolve(self, channel: Option<&Channel>) -> Option<RejoinNotification> {
        channel.map(|channel| RejoinNotification {
            channel_id: self.channel_id,
            title: "Desktop call ended",
            body: format!(
                "Click to rejoin {}.",
                channel.name.as_deref().unwrap_or("the call")
            ),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejoinNotification {
    pub channel_id: String,
    pub title: &'static str,
    pub body: String,
}
impl RejoinNotification {
    /// Only an explicit click may request rejoin, after a fresh existence lookup of this ID.
    /// This decision survives plugin stop. Returning an ID performs no voice/account action.
    pub fn click(&self, original_channel_still_exists: bool) -> Option<&str> {
        original_channel_still_exists.then_some(self.channel_id.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calls(selected: Option<&str>, connected: bool, rtc_channel: Option<&str>) -> CallSnapshot {
        CallSnapshot {
            selected_voice_channel_id: selected.map(str::to_owned),
            rtc_connected: connected,
            rtc_channel_id: rtc_channel.map(str::to_owned),
        }
    }
    fn channel(name: Option<&str>) -> Channel {
        Channel {
            id: "22".into(),
            guild_id: None,
            name: name.map(str::to_owned),
        }
    }

    #[test]
    fn source_url_and_panel_targets_preserve_raw_input_ports_and_render_time_selection() {
        let raw = "\u{feff} HTTPS://user:pass@DISCORD.com:8443/channels/@me/22/?x=1#fragment \n";
        let mut options = Options {
            saved_call_url: raw.into(),
            ..Options::default()
        };
        let mut selected = channel(None);
        let panel = SecondCallPanel::render(&options, Some(&selected));
        assert_eq!(panel.raw_url, raw);
        assert!(!panel.invalid_url);
        assert_eq!(
            panel.saved_target.as_deref(),
            Some("https://discord.com:8443/channels/@me/22/")
        );
        selected.id = "99".into();
        options.saved_call_url.clear();
        assert_eq!(
            panel.launch_target(LaunchButton::CurrentChannel),
            Some("https://discord.com/channels/@me/22")
        );
        assert_eq!(panel.launch_target(LaunchButton::DiscordWeb), Some(WEB_URL));
        for invalid in [
            "https://discord.com/channels/@me/22//",
            "https://discord.com/channels/1/\u{0662}",
            "http://discord.com/channels/1/2",
            "https://canary.discord.com/channels/1/2",
            "https://discord.com/channels/1/2/3",
            "https://discord.com/channels/1/%32",
        ] {
            assert_eq!(validate_discord_channel_url(invalid), None, "{invalid}");
        }
        assert_eq!(
            validate_discord_channel_url("https://discord.com:443/channels/01/002"),
            Some("https://discord.com/channels/01/002".into())
        );
        assert!(!SecondCallPanel::render(&options, None).invalid_url);
        options.saved_call_url = " ".into();
        let panel = SecondCallPanel::render(&options, None);
        assert!(panel.invalid_url);
        assert_eq!(panel.launch_target(LaunchButton::SavedChannel), None);
        assert_eq!(panel.launch_target(LaunchButton::CurrentChannel), None);
        selected.guild_id = Some(String::new());
        assert_eq!(
            current_channel_url(Some(&selected)),
            Some("https://discord.com/channels//99".into())
        );
    }

    #[test]
    fn defaults_commands_button_gates_and_native_tab_fallback_do_not_arm_watches() {
        let options = Options::default();
        assert!(
            options.show_chat_button && options.rejoin_alert && options.saved_call_url.is_empty()
        );
        for command in COMMANDS {
            assert_eq!(command_initial_tab(command.name), Some(Tab::Calls));
        }
        assert_eq!(command_initial_tab("/second-call"), None);
        assert!(chat_button_visible(&options, true, false, true, true));
        assert!(!chat_button_visible(&options, false, false, true, true));
        assert!(!chat_button_visible(&options, true, true, true, true));
        assert!(!chat_button_visible(&options, true, false, false, true));
        assert!(!chat_button_visible(&options, true, false, true, false));
        let hub = Hub::new(Tab::Native);
        assert_eq!(hub.active_tab(false), Tab::Calls);
        assert_eq!(hub.selected_tab, Tab::Native);
        assert_eq!(hub.active_tab(true), Tab::Native);
        assert_eq!(hub.visible_tabs(false), Tab::ORDER[..5]);
        assert_eq!(Hub::default().selected_tab, Tab::Calls);
    }

    #[test]
    fn watch_debounce_recovery_notification_and_click_preserve_source_lifecycle() {
        let mut watch = CallWatcher::default();
        let mut options = Options::default();
        let connected = calls(Some("22"), true, Some("22"));
        let dropped = calls(Some("22"), false, None);
        watch.arm_for_launch(0.0, &options, &connected);
        options.rejoin_alert = false; // Read only at arm; it does not cancel the captured watch.
        assert_eq!(watch.tick(1_000.0, &dropped), None);
        assert_eq!(watch.tick(5_000.0, &dropped), None);
        assert_eq!(watch.tick(6_000.0, &connected), None); // Recovery resets the loss timestamp.
        assert_eq!(watch.tick(7_000.0, &dropped), None);
        assert_eq!(watch.tick(11_999.0, &dropped), None);
        let request = watch.tick(12_000.0, &dropped).unwrap();
        assert_eq!(watch.deadline_ms(), None); // Stop before resolution/delivery.
        let notification = request.resolve(Some(&channel(Some("")))).unwrap();
        assert_eq!(notification.title, "Desktop call ended");
        assert_eq!(notification.body, "Click to rejoin .");
        watch.stop();
        assert_eq!(watch.tick(13_000.0, &dropped), None);
        assert_eq!(notification.click(false), None);
        assert_eq!(notification.click(true), Some("22"));
        // A surviving panel can rearm after stop, while a disabled rejoin option replaces it
        // with no watcher. Browser opening itself is a caller operation in both cases.
        options.rejoin_alert = true;
        watch.arm_for_launch(20_000.0, &options, &connected);
        options.rejoin_alert = false;
        watch.arm_for_launch(21_000.0, &options, &connected);
        assert_eq!(watch.deadline_ms(), None);
    }

    #[test]
    fn never_connected_initial_rtc_mismatch_expiry_and_missing_channel_branches() {
        let options = Options::default();
        let waiting = calls(Some("22"), false, None);
        let mut watch = CallWatcher::default();
        watch.arm_for_launch(0.0, &options, &waiting);
        assert_eq!(watch.tick(1_000.0, &waiting), None);
        assert_eq!(watch.tick(6_000.0, &waiting), None); // Never connected isn't a loss.
        let left = calls(None, false, None);
        assert_eq!(watch.tick(7_000.0, &left), None);
        let request = watch.tick(12_000.0, &left).unwrap();
        assert_eq!(request.resolve(None), None);
        let mismatch = calls(Some("22"), true, Some("other"));
        watch.arm_for_launch(0.0, &options, &mismatch); // Initial wasConnected ignores channel.
        assert_eq!(watch.tick(1_000.0, &mismatch), None);
        let notification = watch
            .tick(6_000.0, &mismatch)
            .unwrap()
            .resolve(Some(&channel(None)))
            .unwrap();
        assert_eq!(notification.body, "Click to rejoin the call.");
        watch.arm_for_launch(0.0, &options, &mismatch);
        assert_eq!(watch.tick(595_000.0, &left), None);
        assert_eq!(watch.tick(600_000.0, &left), None); // Deadline wins over five-second loss.
        assert_eq!(watch.deadline_ms(), None);
        watch.arm_for_launch(0.0, &options, &calls(None, true, Some("22")));
        assert_eq!(watch.deadline_ms(), None);
        watch.arm_for_launch(0.0, &options, &calls(Some(""), true, Some("22")));
        assert_eq!(watch.deadline_ms(), None);
    }
}
