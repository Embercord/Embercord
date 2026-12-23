//! Source-ordered plugin settings, independent of the native widget ABI.
use embercord_core::{OptionSchema, Plugin, Preference};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const FIELD_SLOTS: usize = 64;
/// Original Vencord PluginTags display order, followed by any custom catalog tags.
pub const PLUGIN_TAGS: &[&str] = &[
    "Accessibility",
    "Activity",
    "Appearance",
    "Chat",
    "Commands",
    "Console",
    "Customisation",
    "Developers",
    "Emotes",
    "Friends",
    "Fun",
    "Media",
    "Notifications",
    "Organisation",
    "Privacy",
    "Reactions",
    "Roles",
    "Servers",
    "Shortcuts",
    "Utility",
    "Voice",
];
pub fn matches_tags(plugin: &Plugin, selected: &[String]) -> bool {
    selected.iter().all(|tag| plugin.tags.contains(tag))
}

// Experimental ships reply and edit. Keep the saved delete preference
// intact for a future release, but do not register or arm it in this one.
pub(crate) const MESSAGE_CLICK_DELETE: bool = cfg!(all(
    feature = "native-development-hooks",
    windows,
    target_arch = "x86_64"
));

/// Keep search and both settings views aligned with the enabled gestures.
/// The reference catalog and imported preferences retain the original schema.
pub(crate) fn description(plugin: &Plugin) -> &str {
    if plugin.id == "MessageClickActions" && !MESSAGE_CLICK_DELETE {
        "Double-click your own message to edit it or another message to reply."
    } else if plugin.id == "ImageZoom" {
        "Hold left-click to magnify an image or GIF."
    } else {
        &plugin.description
    }
}

/// Short, complete card text. Preserve canonical IDs, full details and search terms.
pub(crate) fn card_copy(plugin: &Plugin) -> (&str, &str) {
    match plugin.id.as_str() {
        "AlwaysExpandRoles" => (
            "Always Expand Roles",
            "Show every role when you open a profile.",
        ),
        "FixImagesQuality" => (
            "Fix Image Quality",
            "Load images at their original resolution.",
        ),
        "GameActivityToggle" => (
            "Game Activity Toggle",
            "Control game sharing next to the mic button.",
        ),
        "ImageZoom" => ("Image Zoom", "Hold left-click to magnify an image or GIF."),
        "LinkInspector" => (
            "Link Inspector",
            "Check links and copy them without tracking tags.",
        ),
        "MessageClickActions" => (
            "Message Click Actions",
            "Double-click your message to edit it or another to reply.",
        ),
        "NoF1" => ("No F1", "Stop F1 from opening Discord Help."),
        "NoReplyMention" => (
            "No Reply Mention",
            "Start replies with mentions turned off.",
        ),
        "NoTrack" => (
            "NoTrack",
            "Block Discord analytics, metrics and crash reports.",
        ),
        "NoTypingAnimation" => (
            "No Typing Animation",
            "Keep the typing text and stop the moving dots.",
        ),
        "PinDMs" => ("Pin DMs", "Pin conversations to the top of your DM list."),
        "ReadAllNotificationsButton" => (
            "Read All Notifications",
            "Mark server channels as read from the sidebar.",
        ),
        "RelationshipNotifier" => (
            "Relationship Notifier",
            "See when a friend removes you or you lose access to a group or server.",
        ),
        "SendTimestamps" => (
            "Send Timestamps",
            "Pick a date and time to show in each reader’s time zone.",
        ),
        "ServerInfo" => (
            "Server Info",
            "See when a server was created and when you joined.",
        ),
        "VoiceChatDoubleClick" => (
            "Voice Chat Double Click",
            "Double-click to join a voice channel.",
        ),
        _ => (&plugin.id, description(plugin)),
    }
}

/// Public catalog search text, normalized once rather than allocated on every key/render.
pub struct SearchText {
    name: String,
    description: String,
    acronym: String,
    terms: Vec<String>,
}
impl SearchText {
    pub fn new(plugin: &embercord_core::Plugin) -> Self {
        Self {
            name: plugin.id.to_lowercase(),
            description: description(plugin).to_lowercase(),
            acronym: plugin
                .id
                .chars()
                .filter(char::is_ascii_uppercase)
                .collect::<String>()
                .to_lowercase(),
            terms: plugin
                .search_terms
                .iter()
                .map(|term| term.to_lowercase())
                .chain([
                    card_copy(plugin).0.to_lowercase(),
                    card_copy(plugin).1.to_lowercase(),
                ])
                .collect(),
        }
    }
    pub fn matches(&self, query: &str) -> bool {
        query.is_empty()
            || self.name.contains(query)
            || self.acronym.contains(query)
            || self.description.contains(query)
            || self.terms.iter().any(|term| term.contains(query))
    }
    pub fn sort_name(&self) -> &str {
        &self.name
    }
}

pub fn is_api(plugin: &Plugin) -> bool {
    plugin.id.ends_with("API")
}
pub fn visible_plugin(plugin: &Plugin, show_api: bool) -> bool {
    !plugin.hidden && (show_api || !is_api(plugin) || plugin.has_settings)
}

fn is_internal_service(plugin: &Plugin) -> bool {
    plugin.required
        || plugin
            .source
            .as_deref()
            .is_some_and(|source| source.starts_with("plugins/_api/"))
}

/// Effective requirements are derived without changing an imported disabled preference.
#[derive(Default)]
pub struct RequiredPlugins {
    dependencies: BTreeSet<String>,
    blocked: BTreeMap<String, DependencyBlock>,
}

enum DependencyBlock {
    Choice(String),
    Unavailable,
}

struct DependencyCandidate<'a> {
    plugin: &'a Plugin,
    requested: bool,
    internal_service: bool,
    allowed: bool,
}

impl RequiredPlugins {
    /// Declarative API inference is initialization-only. A service reached through that
    /// inference can resolve its ordinary dependencies, but cannot infer further APIs.
    pub fn startup(catalog: &[Plugin], preferences: &BTreeMap<String, Preference>) -> Self {
        Self::resolve(catalog, preferences, &BTreeSet::new(), true)
    }

    /// The public catalog has one layer of internal APIs. Walk consumers
    /// before providers, applying the current choices on every launch. The
    /// general resolver handles new dependency shapes and policy failures.
    pub(crate) fn prepared_startup(
        catalog: &[Plugin],
        preferences: &BTreeMap<String, Preference>,
        order: &[usize],
    ) -> Option<Self> {
        if order.len() != catalog.len() {
            return None;
        }
        let mut result = Self::default();
        let mut pending = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for &index in order.iter().rev() {
            let plugin = catalog.get(index)?;
            if !seen.insert(plugin.id.as_str()) {
                return None;
            }
            let required = pending.remove(plugin.id.as_str());
            if required && !is_internal_service(plugin) {
                return None;
            }
            let requested = plugin.required || preferences.get(&plugin.id)
                .map_or(plugin.enabled_by_default, |p| p.requested_enabled);
            if !requested && !required {
                continue;
            }
            embercord_core::plugin_policy::validate_activation(plugin).ok()?;
            if required {
                result.dependencies.insert(plugin.id.clone());
            }
            if is_internal_service(plugin) &&
                !(plugin.dependencies.is_empty() && plugin.startup_api_requirements.is_empty()) {
                return None;
            }
            pending.extend(plugin.dependencies.iter().chain(&plugin.startup_api_requirements)
                .map(String::as_str));
        }
        pending.is_empty().then_some(result)
    }

    /// Ordinary dependency starts remain explicit-only, including later saved enable changes.
    pub fn new(catalog: &[Plugin], preferences: &BTreeMap<String, Preference>) -> Self {
        Self::with_session(catalog, preferences, &BTreeSet::new())
    }

    /// Recheck ordinary dependencies of already admitted services against current preferences.
    pub fn with_session(
        catalog: &[Plugin],
        preferences: &BTreeMap<String, Preference>,
        session_dependencies: &BTreeSet<String>,
    ) -> Self {
        Self::resolve(catalog, preferences, session_dependencies, false)
    }

    fn resolve(
        catalog: &[Plugin],
        preferences: &BTreeMap<String, Preference>,
        session_dependencies: &BTreeSet<String>,
        startup: bool,
    ) -> Self {
        let by_name = catalog
            .iter()
            .map(|plugin| {
                let requested = plugin.required
                    || preferences
                        .get(&plugin.id)
                        .map_or(plugin.enabled_by_default, |saved| saved.requested_enabled);
                let internal_service = is_internal_service(plugin);
                let allowed = (requested || internal_service)
                    && embercord_core::plugin_policy::validate_activation(plugin).is_ok();
                (
                    plugin.id.as_str(),
                    DependencyCandidate {
                        plugin,
                        requested,
                        internal_service,
                        allowed,
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        let mut result = Self::default();
        let mut admitted = BTreeSet::new();
        let mut pending = Vec::new();
        let mut visited = Vec::new();
        let mut services = Vec::new();
        for (&root, candidate) in &by_name {
            let latched = candidate.internal_service && session_dependencies.contains(root);
            if !candidate.requested && !latched {
                continue;
            }

            pending.push((root, startup, latched));
            let blocked = loop {
                let Some((id, infer_apis, needed_as_service)) = pending.pop() else {
                    break None;
                };
                let Some(candidate) = by_name.get(id) else {
                    break Some(DependencyBlock::Unavailable);
                };
                if !candidate.requested && !candidate.internal_service {
                    break Some(DependencyBlock::Choice(id.to_owned()));
                }
                if !candidate.allowed {
                    break Some(DependencyBlock::Unavailable);
                }
                if needed_as_service && candidate.internal_service {
                    services.push(id);
                }
                let infer_apis = infer_apis || (startup && candidate.requested);
                if !admitted.insert((id, infer_apis)) {
                    continue;
                }
                visited.push((id, infer_apis));
                pending.extend(
                    candidate
                        .plugin
                        .startup_api_requirements
                        .iter()
                        .rev()
                        .filter(|dependency| {
                            infer_apis || session_dependencies.contains(*dependency)
                        })
                        .map(|dependency| (dependency.as_str(), false, true)),
                );
                pending.extend(
                    candidate
                        .plugin
                        .dependencies
                        .iter()
                        .rev()
                        .map(|dependency| (dependency.as_str(), infer_apis, true)),
                );
            };
            if let Some(blocked) = blocked {
                // This entire branch is paused. Only previously admitted roots can keep its
                // services on. Roll back the provisional visits, including cycles.
                for visit in visited.drain(..) {
                    admitted.remove(&visit);
                }
                pending.clear();
                services.clear();
                result.blocked.insert(root.to_owned(), blocked);
                if latched {
                    result.dependencies.insert(root.to_owned());
                }
            } else {
                result
                    .dependencies
                    .extend(services.drain(..).map(str::to_owned));
                visited.clear();
            }
        }
        result
    }

    pub fn is_required(&self, plugin: &Plugin) -> bool {
        plugin.required || (self.dependencies.contains(&plugin.id) && is_internal_service(plugin))
    }
    pub fn enabled(&self, plugin: &Plugin, preference: Option<&Preference>) -> bool {
        !self.blocked.contains_key(&plugin.id)
            && (self.is_required(plugin) || plugin.requested_enabled(preference))
    }
    pub fn missing_choice(&self, plugin: &Plugin) -> Option<&str> {
        match self.blocked.get(&plugin.id)? {
            DependencyBlock::Choice(id) => Some(id),
            DependencyBlock::Unavailable => None,
        }
    }
    pub fn session_dependencies(&self) -> &BTreeSet<String> {
        &self.dependencies
    }
    pub fn dependency_names(&self) -> impl Iterator<Item = &String> {
        self.dependencies.iter()
    }
    pub fn into_dependency_names(self) -> BTreeSet<String> {
        self.dependencies
    }
}
pub fn favorite(preference: Option<&Preference>) -> bool {
    preference
        .and_then(|preference| preference.settings.get("isFavorite"))
        .and_then(Value::as_bool)
        == Some(true)
}

pub fn title(option: &OptionSchema) -> String {
    if let Some(name) = &option.display_name {
        return name.clone();
    }
    let chars: Vec<_> = option.key.chars().collect();
    let mut result = String::new();
    for (index, &ch) in chars.iter().enumerate() {
        let previous = index.checked_sub(1).and_then(|i| chars.get(i));
        let next = chars.get(index + 1);
        if ch == '_' || ch == '-' {
            if !result.ends_with(' ') {
                result.push(' ');
            }
        } else {
            if ch.is_uppercase()
                && previous.is_some_and(|c| {
                    c.is_lowercase() || (c.is_uppercase() && next.is_some_and(|c| c.is_lowercase()))
                })
            {
                result.push(' ');
            }
            if index == 0 || result.ends_with(' ') {
                result.extend(ch.to_uppercase());
            } else {
                result.push(ch);
            }
        }
    }
    result
}

pub fn private(option: &OptionSchema) -> bool {
    option.sensitive
        || (option.kind == "string" && option.key.to_lowercase().contains("session"))
        || ["token", "secret", "password", "credential", "apikey"]
            .iter()
            .any(|word| option.key.to_lowercase().contains(word))
}

pub fn visible(option: &OptionSchema) -> bool {
    !option.hidden && option.kind != "custom"
}

pub fn editable(option: &OptionSchema) -> bool {
    visible(option) && !private(option) && !option.disabled && option.native_rules.is_empty()
}

/// Source NoTrack keeps the badge choice saved while its analytics switch disables that control.
/// Resolve missing/null without materializing defaults or changing an imported choice.
pub fn disabled_for(plugin: &str, option: &OptionSchema, preference: &Preference) -> bool {
    option.disabled
        || (plugin == "NoTrack"
            && option.key == "allowBadgeTracking"
            && !preference
                .settings
                .get("disableAnalytics")
                .and_then(Value::as_bool)
                .unwrap_or(embercord_features::no_track::Options::default().disable_analytics))
}

/// Matches Vencord's nullish preference/default selection without writing defaults to disk.
pub fn effective(option: &OptionSchema, preference: &Preference) -> Option<Value> {
    preference
        .settings
        .get(&option.key)
        .filter(|v| !v.is_null())
        .cloned()
        .or_else(|| option.default.clone().filter(|v| !v.is_null()))
        .or_else(|| match option.kind.as_str() {
            "boolean" => Some(false.into()),
            "string" => Some("".into()),
            "number" => Some(0.into()),
            _ => None,
        })
}

pub fn parse_text(option: &OptionSchema, text: &str) -> Result<Value, &'static str> {
    match option.kind.as_str() {
        "string" => Ok(text.into()),
        "number" => {
            let text = text.trim();
            // Source NumberSetting converts with Number(value), rather than JSON.parse.
            // Accept complete finite decimals such as 01 and +2, while an unfinished
            // edit (including a trailing decimal point) must not overwrite the saved value.
            let value = text
                .parse::<f64>()
                .ok()
                .filter(|value| value.is_finite() && !text.ends_with('.'))
                .ok_or("Enter a valid number.")?;
            if option.min.is_some_and(|min| !min.is_finite())
                || option.max.is_some_and(|max| !max.is_finite())
                || matches!((option.min, option.max), (Some(min), Some(max)) if min > max)
            {
                return Err("The number range is unavailable.");
            }
            // Source NumberSetting validates the converted number before onChange/save.
            if option.min.is_some_and(|min| value < min) {
                return Err("The number is below the allowed minimum.");
            }
            if option.max.is_some_and(|max| value > max) {
                return Err("The number is above the allowed maximum.");
            }
            // Number(value) always rounds to IEEE754, including digit-only input above 2^53.
            // Keep safe whole numbers in the profile's existing integer representation; do not
            // recover a more precise integer from the original text after conversion.
            if value.fract() == 0.0 && value.abs() <= 9_007_199_254_740_991.0 {
                Ok((value as i64).into())
            } else {
                serde_json::Number::from_f64(value)
                    .map(Value::Number)
                    .ok_or("Enter a valid number.")
            }
        }
        _ => Err("The native editor for this setting is pending."),
    }
}

pub fn text(value: Option<&Value>) -> String {
    value.map_or_else(String::new, |value| {
        value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_order_preserves_current_service_consent() {
        let catalog = embercord_core::experimental_catalog().unwrap();
        let mut order = (0..catalog.len()).collect::<Vec<_>>();
        order.sort_by_key(|&i| !catalog[i].dependencies.is_empty()
            || !catalog[i].startup_api_requirements.is_empty());
        let mut choices = BTreeMap::new();
        let consumers: Vec<_> = catalog.iter()
            .filter(|p| !p.dependencies.is_empty() || !p.startup_api_requirements.is_empty())
            .collect();
        for mask in 0..(1usize << consumers.len()) {
            for (i, plugin) in consumers.iter().enumerate() {
                choices.insert(plugin.id.clone(), Preference {
                    requested_enabled: mask & (1 << i) != 0,
                    ..Default::default()
                });
            }
            let expected = RequiredPlugins::startup(&catalog, &choices);
            let actual = RequiredPlugins::prepared_startup(&catalog, &choices, &order).unwrap();
            assert_eq!(expected.session_dependencies(), actual.session_dependencies());
            for plugin in &catalog {
                let pref = choices.get(&plugin.id);
                assert_eq!(actual.enabled(plugin, pref), expected.enabled(plugin, pref));
            }
        }
        order.reverse();
        assert!(RequiredPlugins::prepared_startup(&catalog, &choices, &order).is_none());
        order[0] = order[1];
        assert!(RequiredPlugins::prepared_startup(&catalog, &choices, &order).is_none());
    }
    fn plugin(name: &str, dependencies: &[&str]) -> Plugin {
        serde_json::from_value(serde_json::json!({"id":name,"description":"Example plugin", "origin":"vencord", "source":null,"dependencies":dependencies,"options":[],"status":"queued","native_module":null})).unwrap()
    }
    fn api(name: &str, dependencies: &[&str]) -> Plugin {
        let mut service = plugin(name, dependencies);
        service.source = Some(format!("plugins/_api/{name}.ts"));
        service
    }
    fn requested(enabled: bool) -> Preference {
        Preference {
            requested_enabled: enabled,
            ..Default::default()
        }
    }
    #[test]
    fn source_acronyms_and_search_terms_find_plugins_without_name_substrings() {
        let mut folders = plugin("BetterFolders", &[]);
        folders.search_terms = vec!["Server organisation".into()];
        let search = SearchText::new(&folders);
        assert!(search.matches("bf"));
        assert!(search.matches("organisation"));
        assert!(!search.matches("bd"));
        let unicode = SearchText::new(&plugin("ÜberFolders", &[]));
        assert!(unicode.matches("über"));
        assert!(
            !unicode.matches("uf"),
            "the original acronym expression is ASCII [A-Z]"
        );
    }
    #[test]
    fn hidden_entries_and_api_settings_follow_source_visibility_rules() {
        let mut api = plugin("ClientAPI", &[]);
        assert!(is_api(&api));
        assert!(!visible_plugin(&api, false));
        assert!(visible_plugin(&api, true));
        api.has_settings = true;
        assert!(visible_plugin(&api, false));
        api.hidden = true;
        assert!(!visible_plugin(&api, true));
        let mut ordinary = plugin("ApiClient", &[]);
        ordinary.source = Some("src/plugins/_api/client/index.ts".into());
        assert!(
            !is_api(&ordinary),
            "the source API filter uses the name suffix"
        );
        assert!(visible_plugin(&ordinary, false));
    }
    #[test]
    fn tag_selection_requires_every_selected_tag_and_clear_removes_the_filter() {
        let mut plugin = plugin("Example", &[]);
        plugin.tags = vec!["Chat".into(), "Shortcuts".into()];
        assert!(matches_tags(&plugin, &[]));
        assert!(matches_tags(&plugin, &["Shortcuts".into(), "Chat".into()]));
        assert!(!matches_tags(&plugin, &["Chat".into(), "Privacy".into()]));
    }
    #[test]
    fn enabled_dependencies_group_transitively_without_mutating_saved_requests() {
        // Use included IDs so the real exclusion/dependency policy stays active in this synthetic graph.
        let mut core = plugin("NoF1", &["CommandsAPI"]);
        core.required = true;
        let catalog = vec![
            core,
            api("CommandsAPI", &[]),
            plugin("SilentTyping", &["MessageEventsAPI"]),
            api("MessageEventsAPI", &["MessageUpdaterAPI"]),
            api("MessageUpdaterAPI", &[]),
            plugin("GameActivityToggle", &["UserSettingsAPI"]),
            api("UserSettingsAPI", &["MemberListDecoratorsAPI"]),
            api("MemberListDecoratorsAPI", &["UserSettingsAPI"]),
        ];
        let mut preferences = BTreeMap::from([
            ("SilentTyping".into(), requested(true)),
            (
                "MessageUpdaterAPI".into(),
                Preference {
                    requested_enabled: false,
                    settings: BTreeMap::from([("unchanged".into(), 7.into())]),
                    ..Default::default()
                },
            ),
        ]);
        let required = RequiredPlugins::new(&catalog, &preferences);
        assert!(required.is_required(&catalog[0]));
        assert!(!required.is_required(&catalog[2]));
        let remembered = required.into_dependency_names();
        assert_eq!(
            remembered,
            BTreeSet::from([
                "CommandsAPI".into(),
                "MessageEventsAPI".into(),
                "MessageUpdaterAPI".into()
            ])
        );
        assert!(!preferences["MessageUpdaterAPI"].requested_enabled);
        assert_eq!(preferences["MessageUpdaterAPI"].settings["unchanged"], 7);

        preferences.insert("SilentTyping".into(), requested(false));
        let required = RequiredPlugins::new(&catalog, &preferences);
        assert!(!required.is_required(&catalog[3]));
        let session = RequiredPlugins::with_session(&catalog, &preferences, &remembered);
        assert!(
            session.is_required(&catalog[3]),
            "Vencord's isDependency flag remains set for the session"
        );
        preferences.insert("GameActivityToggle".into(), requested(true));
        let required = RequiredPlugins::new(&catalog, &preferences);
        assert!(required.is_required(&catalog[6]) && required.is_required(&catalog[7]));
    }

    #[test]
    fn optional_dependency_choice_pauses_only_affected_consumers_and_their_apis() {
        let mut consumer = plugin("SilentTyping", &["LinkInspector", "MessageEventsAPI"]);
        consumer.startup_api_requirements.push("CommandsAPI".into());
        let mut dependency = plugin("LinkInspector", &["NoReplyMention", "UserSettingsAPI"]);
        dependency
            .startup_api_requirements
            .push("ChatInputButtonAPI".into());
        let mut leaf = plugin("NoReplyMention", &[]);
        leaf.enabled_by_default = true;
        let catalog = [
            consumer,
            dependency,
            leaf,
            plugin("ReadAllNotificationsButton", &["ServerListAPI"]),
            api("MessageEventsAPI", &[]),
            api("CommandsAPI", &[]),
            api("UserSettingsAPI", &[]),
            api("ChatInputButtonAPI", &[]),
            api("ServerListAPI", &[]),
        ];
        let mut preferences = BTreeMap::from([
            ("SilentTyping".into(), requested(true)),
            ("ReadAllNotificationsButton".into(), requested(true)),
            ("NoReplyMention".into(), requested(false)),
            (
                "LinkInspector".into(),
                Preference {
                    settings: BTreeMap::from([("saved".into(), true.into())]),
                    ..requested(false)
                },
            ),
        ]);
        for resolve in [RequiredPlugins::new, RequiredPlugins::startup] {
            let required = resolve(&catalog, &preferences);
            assert_eq!(required.missing_choice(&catalog[0]), Some("LinkInspector"));
            assert!(!required.enabled(&catalog[0], preferences.get("SilentTyping")));
            assert!(!required.enabled(&catalog[1], preferences.get("LinkInspector")));
            assert!(required.enabled(&catalog[3], preferences.get("ReadAllNotificationsButton")));
            assert_eq!(
                required.into_dependency_names(),
                BTreeSet::from(["ServerListAPI".into()])
            );
        }
        assert!(preferences["SilentTyping"].requested_enabled);
        assert!(!preferences["LinkInspector"].requested_enabled);
        assert_eq!(preferences["LinkInspector"].settings["saved"], true);

        preferences
            .get_mut("LinkInspector")
            .unwrap()
            .requested_enabled = true;
        let required = RequiredPlugins::startup(&catalog, &preferences);
        assert_eq!(required.missing_choice(&catalog[0]), Some("NoReplyMention"));
        assert_eq!(required.missing_choice(&catalog[1]), Some("NoReplyMention"));
        assert_eq!(
            required.into_dependency_names(),
            BTreeSet::from(["ServerListAPI".into()])
        );

        preferences
            .get_mut("NoReplyMention")
            .unwrap()
            .requested_enabled = true;
        let required = RequiredPlugins::startup(&catalog, &preferences);
        for plugin in &catalog[..3] {
            assert!(required.enabled(plugin, preferences.get(&plugin.id)));
            assert!(!required.is_required(plugin));
            assert_eq!(required.missing_choice(plugin), None);
        }
        assert_eq!(required.dependency_names().count(), 5);
    }

    #[test]
    fn remembered_api_checks_current_consent_without_repeating_startup_inference() {
        let mut consumer = plugin("SilentTyping", &[]);
        consumer.startup_api_requirements.push("CommandsAPI".into());
        let mut inferred = api("CommandsAPI", &["LinkInspector"]);
        inferred
            .startup_api_requirements
            .push("ChatInputButtonAPI".into());
        let catalog = [
            consumer,
            inferred,
            plugin("LinkInspector", &[]),
            api("ChatInputButtonAPI", &[]),
        ];
        let mut preferences = BTreeMap::from([
            ("SilentTyping".into(), requested(true)),
            ("CommandsAPI".into(), requested(false)),
            ("LinkInspector".into(), requested(true)),
        ]);

        let hot = RequiredPlugins::new(&catalog, &preferences);
        assert!(hot.enabled(&catalog[0], preferences.get("SilentTyping")));
        assert!(!hot.enabled(&catalog[1], preferences.get("CommandsAPI")));
        let startup = RequiredPlugins::startup(&catalog, &preferences);
        assert!(startup.enabled(&catalog[1], preferences.get("CommandsAPI")));
        assert!(!startup.enabled(&catalog[3], None));
        let remembered = startup.into_dependency_names();
        assert_eq!(remembered, BTreeSet::from(["CommandsAPI".into()]));

        preferences
            .get_mut("LinkInspector")
            .unwrap()
            .requested_enabled = false;
        let paused = RequiredPlugins::with_session(&catalog, &preferences, &remembered);
        for plugin in &catalog[..2] {
            assert_eq!(paused.missing_choice(plugin), Some("LinkInspector"));
            assert!(!paused.enabled(plugin, preferences.get(&plugin.id)));
        }
        assert_eq!(paused.into_dependency_names(), remembered);
        preferences
            .get_mut("LinkInspector")
            .unwrap()
            .requested_enabled = true;
        let resumed = RequiredPlugins::with_session(&catalog, &preferences, &remembered);
        assert!(resumed.enabled(&catalog[0], preferences.get("SilentTyping")));
        assert!(resumed.enabled(&catalog[1], preferences.get("CommandsAPI")));
        assert!(!resumed.enabled(&catalog[3], None));
        assert!(!preferences["CommandsAPI"].requested_enabled);
    }

    #[test]
    fn unavailable_or_excluded_requirements_are_not_offered_as_choices() {
        let mut excluded = plugin("FakeNitro", &[]);
        excluded.required = true;
        let catalog = [
            plugin("SilentTyping", &["CommandsAPI"]),
            plugin("NoReplyMention", &["FakeNitro"]),
            excluded,
        ];
        let preferences = BTreeMap::from([
            ("SilentTyping".into(), requested(true)),
            ("NoReplyMention".into(), requested(true)),
        ]);
        let startup = RequiredPlugins::startup(&catalog, &preferences);
        for plugin in &catalog {
            assert!(!startup.enabled(plugin, preferences.get(&plugin.id)));
            assert_eq!(startup.missing_choice(plugin), None);
        }
        assert!(startup.into_dependency_names().is_empty());
    }

    #[test]
    fn source_default_and_local_preference_are_distinct() {
        let option = OptionSchema {
            key: "someSetting".into(),
            kind: "number".into(),
            default: Some(42.into()),
            default_known: true,
            ..Default::default()
        };
        let mut preference = Preference::default();
        assert_eq!(effective(&option, &preference), Some(42.into()));
        assert!(preference.settings.is_empty());
        preference.settings.insert(option.key.clone(), 0.into());
        assert_eq!(effective(&option, &preference), Some(0.into()));
        assert_eq!(title(&option), "Some Setting");
    }
    #[test]
    fn incomplete_numbers_never_overwrite_a_saved_value() {
        let option = OptionSchema {
            kind: "number".into(),
            ..Default::default()
        };
        for invalid in ["", "-", "1.", "NaN", "true", "null", "[]"] {
            assert!(parse_text(&option, invalid).is_err(), "{invalid}");
        }
        assert_eq!(parse_text(&option, "-1.25"), Ok(serde_json::json!(-1.25)));
    }
    #[test]
    fn complete_number_edits_accept_source_decimals_and_refuse_nonfinite_values() {
        let option = OptionSchema {
            key: "maxDrafts".into(),
            kind: "number".into(),
            default: Some(100.into()),
            ..Default::default()
        };
        for (text, expected) in [
            ("01", 1.0),
            ("+2", 2.0),
            (".5", 0.5),
            (" -01.25 ", -1.25),
            ("9007199254740993", 9_007_199_254_740_992.0),
            ("-9007199254740993", -9_007_199_254_740_992.0),
        ] {
            assert_eq!(
                parse_text(&option, text).unwrap().as_f64(),
                Some(expected),
                "{text}"
            );
        }
        for invalid in [
            "+", ".", "1e", "1e+", "1e309", "Infinity", "-inf", "0x10", "0b10",
        ] {
            assert!(parse_text(&option, invalid).is_err(), "{invalid}");
        }
        assert_eq!(parse_text(&option, "42"), Ok(42.into()));
        assert_eq!(parse_text(&option, "01"), Ok(1.into()));
        assert_eq!(parse_text(&option, "1e2"), Ok(100.into()));
        assert_ne!(
            parse_text(&option, "9007199254740993"),
            Ok(9_007_199_254_740_993u64.into())
        );
    }
    #[test]
    fn source_number_bounds_reject_edits_without_changing_imported_values() {
        let catalog = embercord_core::catalog().unwrap();
        let interval = catalog
            .iter()
            .find(|plugin| plugin.id == "BetterSessions")
            .unwrap()
            .options
            .iter()
            .find(|option| option.key == "checkInterval")
            .unwrap();
        assert_eq!(interval.min, Some(1.0));
        assert_eq!(
            parse_text(interval, "0"),
            Err("The number is below the allowed minimum.")
        );
        assert_eq!(parse_text(interval, "1"), Ok(1.into()));

        let lightness = catalog
            .iter()
            .find(|plugin| plugin.id == "IrcColors")
            .unwrap()
            .options
            .iter()
            .find(|option| option.key == "lightness")
            .unwrap();
        assert_eq!((lightness.min, lightness.max), (Some(0.0), Some(100.0)));
        assert_eq!(
            parse_text(lightness, "101"),
            Err("The number is above the allowed maximum.")
        );
        assert_eq!(parse_text(lightness, "100"), Ok(100.into()));
        let mut preference = Preference::default();
        preference.settings.insert("lightness".into(), 150.into());
        assert_eq!(effective(lightness, &preference), Some(150.into()));
        assert_eq!(preference.settings["lightness"], 150);
    }
    #[test]
    fn labels_keep_explicit_names_and_expand_acronyms() {
        let mut option = OptionSchema {
            key: "showHTTPLinks".into(),
            ..Default::default()
        };
        assert_eq!(title(&option), "Show HTTP Links");
        option.display_name = Some("Exact source label".into());
        assert_eq!(title(&option), "Exact source label");
    }

    #[test]
    fn source_runtime_rules_gate_edits_until_ported() {
        let mut option = OptionSchema {
            kind: "boolean".into(),
            ..Default::default()
        };
        assert!(editable(&option));
        option.native_rules.push("isValid".into());
        assert!(!editable(&option));
        option.native_rules.clear();
        option.disabled = true;
        assert!(!editable(&option));
    }
    #[test]
    fn badge_control_dependency_preserves_imported_choice_and_nullish_default() {
        let option = OptionSchema {
            key: "allowBadgeTracking".into(),
            kind: "boolean".into(),
            ..Default::default()
        };
        let mut preference = Preference::default();
        preference
            .settings
            .insert("allowBadgeTracking".into(), false.into());
        assert!(!disabled_for("NoTrack", &option, &preference));
        preference
            .settings
            .insert("disableAnalytics".into(), Value::Null);
        assert!(!disabled_for("NoTrack", &option, &preference));
        preference
            .settings
            .insert("disableAnalytics".into(), false.into());
        let before = preference.settings.clone();
        assert!(disabled_for("NoTrack", &option, &preference));
        assert!(!disabled_for("Other", &option, &preference));
        assert_eq!(before, preference.settings);
        preference
            .settings
            .insert("disableAnalytics".into(), true.into());
        assert!(!disabled_for("NoTrack", &option, &preference));
        assert_eq!(preference.settings["allowBadgeTracking"], false);
    }
    #[test]
    fn session_credentials_are_hidden_without_hiding_numeric_session_limits() {
        let mut option = OptionSchema {
            key: "kagiSession".into(),
            kind: "string".into(),
            ..Default::default()
        };
        assert!(private(&option));
        assert!(!editable(&option));
        option.key = "sessionTimeout".into();
        option.kind = "number".into();
        assert!(!private(&option));
    }
}
