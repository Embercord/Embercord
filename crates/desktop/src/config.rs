//! Immutable snapshots keep native feature callbacks independent of the settings page's UI lock.

use crate::settings_model::RequiredPlugins;
use embercord_core::{
    Plugin, Preference, Profile,
    catalog_activation::{Activation, Transition},
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, LazyLock, PoisonError, RwLock},
};

static STARTUP_ORDER: std::sync::OnceLock<Vec<usize>> = std::sync::OnceLock::new();
static CATALOG: LazyLock<Result<Vec<Plugin>, String>> = LazyLock::new(|| {
    let catalog = if cfg!(feature = "native-development-hooks") {
        embercord_core::catalog()
    } else {
        embercord_core::experimental_startup_catalog().map(|(plugins, order)| {
            if let Some(order) = order {
                let _ = STARTUP_ORDER.set(order);
            }
            plugins
        })
    };
    catalog.map_err(|error| {
        eprintln!("Plugin catalog policy rejected; all plugin activation disabled: {error}");
        error.to_string()
    })
});
fn bundled() -> &'static [Plugin] {
    CATALOG.as_deref().unwrap_or_default()
}

// Only a configured public runtime prepares catalog changes. Local development
// and adjacent fixtures must not touch the user's activated-catalog record.
static ACTIVATION: LazyLock<std::io::Result<Option<Activation>>> = LazyLock::new(|| {
    if cfg!(feature = "native-development-hooks") || !crate::update_ui::source_configured() {
        return Ok(None);
    }
    // Standalone test executables have no installed DLL or release store.
    // Keep profile-only fixtures separate from signed catalog transition tests.
    #[cfg(test)]
    if crate::update_host::runtime_module_path().is_err() {
        return Ok(None);
    }
    Transition::prepare_version(
        &embercord_core::data_directory()?,
        bundled(),
        env!("CARGO_PKG_VERSION"),
        || {
            let runtime = crate::update_host::runtime_module_path()
                .map_err(|_| std::io::Error::other("missing installed runtime"))?;
            let publisher = embercord_core::release_update::production_source()
                .ok_or_else(|| std::io::Error::other("missing release source"))?;
            embercord_core::runtime_selection::previous_catalog(&runtime, publisher.keys)
                .map_err(std::io::Error::other)
        },
    )
    .map(Some)
});

pub(crate) fn catalog_pending() -> bool {
    matches!(&*ACTIVATION, Ok(Some(plan)) if plan.pending().is_some())
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CatalogFailure {
    PackageCollision,
    Unavailable,
}

/// Run before reading plugin choices or preparing official controls. A
/// failed update may not treat existing custom options as bundled consent.
/// A settled install with a damaged baseline retains its read-only UI.
pub(crate) fn check_catalog_startup() -> Result<(), CatalogFailure> {
    catalog_startup(&ACTIVATION, crate::startup_commit::required())
}

fn catalog_startup(
    activation: &std::io::Result<Option<Activation>>,
    pending_update: bool,
) -> Result<(), CatalogFailure> {
    match activation {
        Err(error) if embercord_core::catalog_activation::package_collision(error) => {
            Err(CatalogFailure::PackageCollision)
        }
        Err(_) if pending_update => Err(CatalogFailure::Unavailable),
        _ => Ok(()),
    }
}

pub(crate) fn new_plugins() -> Option<&'static BTreeSet<String>> {
    ACTIVATION
        .as_ref()
        .ok()?
        .as_ref()?
        .additions()
        .filter(|ids| !ids.is_empty())
}

pub(crate) fn stage_switches(profile: &mut Profile) -> bool {
    match &*ACTIVATION {
        Ok(Some(plan)) => {
            if let Some(transition) = plan.pending() {
                transition.apply(profile);
            }
        }
        Ok(None) => {}
        Err(_) => {
            // A damaged baseline must never be treated as a fresh installation.
            for plugin in bundled().iter().filter(|p| !p.required) {
                profile.preference_or_insert(&plugin.id, false);
            }
            return false;
        }
    }
    true
}

pub(crate) fn commit_catalog() -> std::io::Result<()> {
    if let Some(plan) = ACTIVATION
        .as_ref()
        .map_err(|_| std::io::Error::other("could not load the activated plugin catalog"))?
        && let Some(transition) = plan.pending()
    {
        transition.commit_after_health(&embercord_core::data_directory()?)?;
    }
    Ok(())
}

/// Settings shares the runtime catalog. Development can append native package
/// rows to the base on each refresh.
pub(crate) fn settings_catalog(rows: Vec<Plugin>) -> Result<Cow<'static, [Plugin]>, &'static str> {
    let mut catalog = Cow::Borrowed(CATALOG.as_deref().map_err(String::as_str)?);
    if cfg!(feature = "native-development-hooks") && !rows.is_empty() {
        catalog.to_mut().extend(rows);
    }
    Ok(catalog)
}
static DEFAULTS: LazyLock<BTreeMap<String, bool>> = LazyLock::new(|| {
    bundled()
        .iter()
        .map(|plugin| {
            (
                plugin.id.clone(),
                plugin.required || plugin.enabled_by_default,
            )
        })
        .collect()
});

pub(crate) fn plugin_in_scope(id: &str) -> bool {
    if cfg!(feature = "native-development-hooks") {
        embercord_core::plugin_policy::policy().is_ok_and(|policy| !policy.is_excluded(id))
    } else {
        bundled().iter().any(|plugin| plugin.id == id)
    }
}

#[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
pub(crate) fn full_experimental_profile() -> bool {
    // Every public plugin in the shipped catalog, whatever their number.
    let mut visible = bundled().iter().filter(|item| !item.hidden).peekable();
    visible.peek().is_some()
        && visible.into_iter().all(|item| active_profile(&item.id).is_some())
}

/// Effective enablement is published separately from the saved preferences.
pub(crate) struct EffectiveEnable {
    enabled: BTreeMap<String, bool>,
}
impl EffectiveEnable {
    pub(crate) fn enabled(&self, id: &str) -> bool {
        self.enabled.get(id).copied().unwrap_or(false)
    }
}

struct PublishedProfile {
    profile: Arc<Profile>,
    loaded: bool,
    effective: Arc<EffectiveEnable>,
    parsed_listeners: Arc<crate::message_events::parsed::ContentListeners>,
    session_dependencies: BTreeSet<String>,
}
impl PublishedProfile {
    fn from_load(result: std::io::Result<Profile>) -> Self {
        let (mut profile, loaded) = match result {
            Ok(profile) => (profile, true),
            Err(_) => (Profile::default(), false),
        };
        stage_switches(&mut profile);
        // startup already includes the ordinary transitive dependency walk.
        let catalog = bundled();
        let startup = STARTUP_ORDER
            .get()
            .and_then(|order| RequiredPlugins::prepared_startup(catalog, &profile.plugins, order))
            .unwrap_or_else(|| RequiredPlugins::startup(catalog, &profile.plugins));
        Self::from_profile(profile, loaded, startup)
    }
    fn from_profile(profile: Profile, loaded: bool, required: RequiredPlugins) -> Self {
        let mut enabled = bundled()
            .iter()
            .map(|plugin| {
                (
                    plugin.id.clone(),
                    required.enabled(plugin, profile.plugins.get(&plugin.id)),
                )
            })
            .collect::<BTreeMap<_, _>>();
        if cfg!(feature = "native-development-hooks") {
            // Local packages and historical preferences can express their own
            // development choices without activating bundled dependencies.
            for (id, preference) in &profile.plugins {
                if !enabled.contains_key(id) {
                    enabled.insert(
                        id.clone(),
                        plugin_in_scope(id) && preference.requested_enabled,
                    );
                }
            }
        }
        let effective = Arc::new(EffectiveEnable { enabled });
        let mut listeners = crate::message_events::parsed::ContentListeners::default();
        crate::send_timestamps::set_pre_send_active(
            &mut listeners,
            effective.enabled(embercord_features::send_timestamps::ID),
        );
        Self {
            profile: Arc::new(profile),
            loaded,
            effective,
            parsed_listeners: Arc::new(listeners),
            session_dependencies: required.into_dependency_names(),
        }
    }
    fn replace(&mut self, mut profile: Profile) {
        stage_switches(&mut profile);
        let unchanged = self.profile.plugins.len() == profile.plugins.len()
            && self.profile.plugins.iter().zip(&profile.plugins).all(
                |((old_id, old), (new_id, new))| {
                    old_id == new_id && old.requested_enabled == new.requested_enabled
                },
            );
        if unchanged {
            // Option/text autosaves publish fresh values and authority without rebuilding
            // the effective Arc or the existing process-lifetime dependency requirements.
            self.profile = Arc::new(profile);
            self.loaded = true;
        } else {
            // Later preference changes retain admitted dependencies and must
            // never repeat the startup-only inference pass.
            let required = RequiredPlugins::with_session(
                bundled(),
                &profile.plugins,
                &self.session_dependencies,
            );
            *self = Self::from_profile(profile, true, required);
        }
    }
    fn policy(&self) -> Result<Arc<Profile>, ()> {
        self.loaded.then(|| Arc::clone(&self.profile)).ok_or(())
    }
    fn active_profile(&self, id: &str) -> Option<Arc<Profile>> {
        (self.loaded && self.effective.enabled(id)).then(|| Arc::clone(&self.profile))
    }
}
/// Product startup validates the saved profile. The release fixture also
/// requires services that the owner has not enabled. Both scopes validate
/// every required surface before publishing anything.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartupChecks {
    Profile,
    #[cfg(test)]
    All,
}

impl StartupChecks {
    pub(crate) const fn all(self) -> bool {
        !matches!(self, Self::Profile)
    }

    /// Keep direct locator tests exhaustive, including those outside the
    /// shared settings fixture. Only the test binary exposes this choice.
    #[cfg(test)]
    pub(crate) const DEFAULT: Self = Self::All;
    #[cfg(not(test))]
    pub(crate) const DEFAULT: Self = Self::Profile;
}

static PROFILE: LazyLock<RwLock<PublishedProfile>> = LazyLock::new(|| {
    RwLock::new(PublishedProfile::from_load(
        embercord_core::data_directory().and_then(|dir| Profile::load(&dir.join("profile.json"))),
    ))
});

pub fn snapshot() -> Arc<Profile> {
    Arc::clone(
        &PROFILE
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .profile,
    )
}

/// No catalog parsing, dependency traversal or allocation occurs when cloning this snapshot.
/// Command attachment primes the existing lazy profile load before any native callback runs.
pub(crate) fn effective_enable_snapshot() -> Arc<EffectiveEnable> {
    Arc::clone(
        &PROFILE
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .effective,
    )
}

/// Admission came from the actual config initialization, plus later explicit dependency starts.
/// Lazy settings-page creation must not infer startup APIs from a later set of enabled plugins.
pub(crate) fn session_dependencies_snapshot() -> BTreeSet<String> {
    PROFILE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .session_dependencies
        .clone()
}

/// Source feature defaults permit a fresh missing profile, but not fallback after a failed read.
/// This shares the existing read. Updater authorization still requires its strict saved-profile API.
pub fn policy_snapshot() -> Result<Arc<Profile>, ()> {
    PROFILE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .policy()
}

/// Check admission and take options from the same committed publication.
/// The returned profile holds no lock during a UI callback.
pub(crate) fn active_profile(id: &str) -> Option<Arc<Profile>> {
    PROFILE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .active_profile(id)
}

/// A single publication decides listener membership and options. Never hold the
/// profile lock across clock conversion, plugin calls or a host continuation.
pub(crate) fn parsed_listeners() -> Option<(
    Arc<Profile>,
    Arc<crate::message_events::parsed::ContentListeners>,
)> {
    let stored = PROFILE.read().unwrap_or_else(PoisonError::into_inner);
    Some((stored.policy().ok()?, Arc::clone(&stored.parsed_listeners)))
}

/// Take the session while the enabled publication is still current. The
/// callback only binds history. Never hold this lock over decoding or the host.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn with_logger_enabled<T>(bind: impl FnOnce(Arc<Profile>) -> Option<T>) -> Option<T> {
    let stored = PROFILE.read().ok()?;
    bind(stored.active_profile("MessageLogger")?)
}

pub fn publish(profile: Profile) {
    let published = {
        let mut stored = PROFILE.write().unwrap_or_else(PoisonError::into_inner);
        #[cfg(all(windows, target_arch = "x86_64"))]
        let logging = stored.active_profile("MessageLogger").is_some();
        #[cfg(all(windows, target_arch = "x86_64"))]
        let relationships = stored.active_profile("RelationshipNotifier").is_some();
        #[cfg(all(windows, target_arch = "x86_64"))]
        let calendar = |state: &PublishedProfile| {
            let id = embercord_features::send_timestamps::ID;
            (state.loaded && state.effective.enabled(id))
                .then(|| crate::composer_ui::button_visible_in(&state.profile, id))
        };
        #[cfg(all(windows, target_arch = "x86_64"))]
        let previous = calendar(&stored);
        stored.replace(profile);
        #[cfg(all(windows, target_arch = "x86_64"))]
        if previous.is_some() && previous != calendar(&stored) {
            // A disabled plugin also retires a hidden control's settings token.
            crate::composer_ui::retire_generation(embercord_features::send_timestamps::ID);
        }
        // Same lock order as with_logger_enabled. A fast off/on pair must
        // retire old sessions before new events can enter.
        #[cfg(all(windows, target_arch = "x86_64"))]
        if logging && stored.active_profile("MessageLogger").is_none() {
            crate::message_logger_background::disabled();
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            let enabled = stored.active_profile("RelationshipNotifier").is_some();
            if enabled != relationships {
                crate::relationship_notifier::native::activation_changed(enabled);
            }
        }
        // Publish the sidebar position in commit order, including restores
        // and catalog refreshes. This only changes an atomic layout choice.
        crate::sidebar::set_position(crate::sidebar::Position::from_profile(&stored.profile));
        Arc::clone(&stored.profile)
    };
    // Only an explicitly published loaded/committed profile authorizes updater preferences;
    // PROFILE's fallback-default initializer must never authorize automatic traffic.
    crate::update_ui::preferences_changed(&published);
    crate::draft_runtime::preferences_changed(&published);
    crate::message_click_runtime::preferences_changed();
    crate::notification_rules_command::preferences_changed();
}

pub fn preference(id: &str) -> Preference {
    let mut preference = snapshot().preference_or_default(id, default_enabled(id));
    if !cfg!(feature = "native-development-hooks") && preference.requested_enabled {
        preference.requested_enabled = plugin_in_scope(id);
    }
    preference
}

pub fn default_enabled(id: &str) -> bool {
    DEFAULTS.get(id).copied().unwrap_or(false)
}

/// For plugin options read directly as a condition by the source. Its
/// SettingsStore supplies the default only for an absent key. This conversion
/// is not a permission check or a substitute for typed activation settings.
pub(crate) fn source_condition(value: &serde_json::Value) -> bool {
    use serde_json::Value;
    match value {
        Value::Null => false,
        Value::Bool(enabled) => *enabled,
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_collision_stops_before_publishing_a_local_plugins_preferences() {
        let root = std::env::temp_dir().join(format!(
            "embercord-catalog-startup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let folder = root.join("plugins/old-local");
        std::fs::create_dir_all(&folder).unwrap();
        let mut plugin = bundled()[0].clone();
        plugin.id = "Old-Local".into();
        let prepare = || {
            Transition::prepare_version(&root, std::slice::from_ref(&plugin), "2", || Ok(None))
                .map(Some)
        };
        let blocked = prepare();
        for pending in [false, true] {
            assert_eq!(
                catalog_startup(&blocked, pending),
                Err(CatalogFailure::PackageCollision)
            );
        }
        std::fs::remove_dir(&folder).unwrap();
        assert_eq!(catalog_startup(&prepare(), true), Ok(()));
        assert_eq!(catalog_startup(&Ok(None), false), Ok(()));
        let unreadable = Err(std::io::ErrorKind::AlreadyExists.into());
        assert_eq!(
            catalog_startup(&unreadable, true),
            Err(CatalogFailure::Unavailable)
        );
        assert_eq!(catalog_startup(&unreadable, false), Ok(()));
        std::fs::remove_dir(root.join("plugins")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn settings_borrow_the_runtime_catalog_and_scope_native_rows() {
        let base = bundled();
        let initial = settings_catalog(Vec::new()).unwrap();
        assert!(std::ptr::eq(initial.as_ref(), base));
        let mut row = base[0].clone();
        row.id = "synthetic-native".into();
        row.origin = "custom-native".into();
        let extended = settings_catalog(vec![row]).unwrap();
        if cfg!(feature = "native-development-hooks") {
            assert_eq!(extended.len(), base.len() + 1);
            assert_eq!(extended.last().unwrap().id, "synthetic-native");
        } else {
            assert!(std::ptr::eq(extended.as_ref(), base));
        }
        let refreshed = settings_catalog(Vec::new()).unwrap();
        assert!(std::ptr::eq(refreshed.as_ref(), base));
        assert!(base.iter().all(|p| p.id != "synthetic-native"));
    }

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    fn experimental_preserves_dormant_choices_through_load_and_publish() {
        let dormant = [
            "MessageLogger",
            "SilentTyping",
            "ValidReply",
            "ValidUser",
            "VolumeBooster",
            "BetterSearch",
            "WebKeybinds",
            "synthetic-native",
        ];
        let mut profile = Profile::default();
        let mut published = PublishedProfile::from_load(Ok(profile.clone()));
        // Link Inspector ships off by default; the user turns it on.
        assert!(!default_enabled("LinkInspector"));
        assert!(published.active_profile("LinkInspector").is_none());
        // NoTrack ships on by default and stays an optional switch.
        assert!(plugin_in_scope("NoTrack"));
        assert!(default_enabled("NoTrack"));
        assert!(published.active_profile("NoTrack").is_some());
        assert!(plugin_in_scope("MessageClickActions"));
        assert!(plugin_in_scope("MessageEventsAPI"));
        for id in dormant {
            assert!(!plugin_in_scope(id));
            assert!(!default_enabled(id));
            assert!(published.active_profile(id).is_none());
            let preference = profile.preference_or_insert(id, true);
            preference
                .settings
                .insert("saved-option".into(), true.into());
            preference.extra.insert("saved-field".into(), "keep".into());
        }
        published.replace(profile.clone());
        let restarted = PublishedProfile::from_load(Ok(profile.clone()));
        for state in [published, restarted] {
            assert_eq!(*state.policy().unwrap(), profile);
            assert!(!state.effective.enabled("ChatInputButtonAPI"));
            for id in dormant {
                assert!(state.active_profile(id).is_none());
                assert!(!state.effective.enabled(id));
            }
        }
    }

    #[test]
    fn click_admission_and_options_share_one_committed_profile() {
        const ID: &str = "MessageClickActions";
        let mut profile = Profile::default();
        profile
            .preference_or_insert(ID, true)
            .settings
            .insert("requireModifier".into(), true.into());
        let mut published = PublishedProfile::from_load(Ok(profile));
        let original = published.active_profile(ID).unwrap();
        assert!(Arc::ptr_eq(&original, &published.profile));
        let mut changed = (*original).clone();
        changed
            .plugins
            .get_mut(ID)
            .unwrap()
            .settings
            .insert("requireModifier".into(), false.into());
        published.replace(changed);
        assert_eq!(original.plugins[ID].settings["requireModifier"], true);
        let current = published.active_profile(ID).unwrap();
        assert_eq!(current.plugins[ID].settings["requireModifier"], false);
        let mut disabled = (*current).clone();
        disabled.plugins.get_mut(ID).unwrap().requested_enabled = false;
        published.replace(disabled);
        assert!(published.active_profile(ID).is_none());
        assert!(published.effective.enabled("MessageEventsAPI"));
        let unavailable = PublishedProfile::from_load(Err(std::io::ErrorKind::InvalidData.into()));
        assert!(unavailable.active_profile("NoTrack").is_none());
    }

    #[test]
    fn policy_provenance_preserves_explicit_choices_and_rejects_error_fallback() {
        let mut profile = Profile::default();
        let no_track = profile.preference_or_insert("NoTrack", true);
        no_track.requested_enabled = false;
        no_track
            .settings
            .insert("allowBadgeTracking".into(), false.into());
        profile.preference_or_insert("FakeNitro", true);
        profile.preference_or_insert("MessageClickActions", true);
        profile.preference_or_insert("MessageEventsAPI", false);
        profile.preference_or_insert("LinkInspector", false);
        profile.preference_or_insert("unknown-native-package", true);
        let raw = profile.plugins.clone();
        let mut loaded = PublishedProfile::from_load(Ok(profile));
        // An explicit off choice is kept, like any other optional plugin.
        assert!(!loaded.effective.enabled("NoTrack"));
        assert!(!loaded.effective.enabled("FakeNitro"));
        assert!(loaded.effective.enabled("MessageEventsAPI"));
        assert!(!loaded.effective.enabled("LinkInspector"));
        assert_eq!(
            loaded.effective.enabled("unknown-native-package"),
            cfg!(feature = "native-development-hooks")
        );
        assert!(!loaded.effective.enabled("unknown-absent-package"));
        assert_eq!(loaded.profile.plugins, raw);
        assert_eq!(
            loaded.policy().unwrap().plugins["NoTrack"].settings["allowBadgeTracking"],
            false
        );
        let previous = Arc::clone(&loaded.effective);
        let previous_policy = loaded.policy().unwrap();
        let mut option_only = (*previous_policy).clone();
        option_only
            .plugins
            .get_mut("NoTrack")
            .unwrap()
            .settings
            .insert("allowBadgeTracking".into(), true.into());
        loaded.replace(option_only);
        assert!(Arc::ptr_eq(&previous, &loaded.effective));
        assert_eq!(
            loaded.policy().unwrap().plugins["NoTrack"].settings["allowBadgeTracking"],
            true
        );
        assert_eq!(
            previous_policy.plugins["NoTrack"].settings["allowBadgeTracking"],
            false
        );
        let mut changed = (*loaded.profile).clone();
        changed
            .plugins
            .get_mut("FakeNitro")
            .unwrap()
            .requested_enabled = false;
        changed
            .plugins
            .get_mut("MessageClickActions")
            .unwrap()
            .requested_enabled = false;
        changed
            .plugins
            .get_mut("LinkInspector")
            .unwrap()
            .requested_enabled = true;
        loaded.replace(changed);
        assert!(!loaded.effective.enabled("FakeNitro"));
        assert!(loaded.effective.enabled("LinkInspector"));
        assert!(loaded.effective.enabled("MessageEventsAPI"));
        assert!(!loaded.profile.plugins["NoTrack"].requested_enabled);
        assert!(!loaded.profile.plugins["MessageEventsAPI"].requested_enabled);
        assert!(!previous.enabled("FakeNitro") && !previous.enabled("LinkInspector"));
        let restarted = PublishedProfile::from_load(Ok((*loaded.profile).clone()));
        assert!(!restarted.effective.enabled("MessageEventsAPI"));
        assert!(restarted.policy().is_ok());
        let mut excluded_only = Profile::default();
        let excluded = [
            "FakeNitro",
            "DraftWorkspace",
            "VoiceSessionToolkit",
            "NotificationRules",
            "MultiCallCompanion",
        ];
        for id in excluded {
            excluded_only.preference_or_insert(id, true);
        }
        excluded_only.preference_or_insert("MessageEventsAPI", false);
        let excluded_only = PublishedProfile::from_load(Ok(excluded_only));
        for id in excluded {
            assert!(excluded_only.profile.plugins[id].requested_enabled);
            assert!(!excluded_only.effective.enabled(id));
        }
        assert!(!excluded_only.effective.enabled("MessageEventsAPI"));
        let failed = PublishedProfile::from_load(Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "synthetic unreadable profile",
        )));
        assert!(failed.policy().is_err());
        // Rendering can still use harmless display defaults without granting policy provenance.
        assert!(failed.profile.plugins.is_empty());
        assert!(
            PublishedProfile::from_load(Ok(Profile::default()))
                .policy()
                .is_ok()
        );
        // Initialization-only API inference, independent of other enabled bundled consumers.
        let mut raw = Profile::default();
        for plugin in bundled() {
            raw.preference_or_insert(&plugin.id, false)
                .requested_enabled = false;
        }
        let mut initial = PublishedProfile::from_load(Ok(raw.clone()));
        assert_eq!(
            initial.effective.enabled("CommandsAPI"),
            cfg!(feature = "native-development-hooks")
        );
        assert!(!initial.effective.enabled("ChatInputButtonAPI"));
        assert!(!initial.effective.enabled("MessageEventsAPI"));
        assert_eq!(initial.profile.plugins, raw.plugins);
        raw.plugins
            .get_mut("SendTimestamps")
            .unwrap()
            .requested_enabled = true;
        initial.replace(raw.clone());
        assert!(initial.effective.enabled("SendTimestamps"));
        let mut restarted = PublishedProfile::from_load(Ok(raw.clone()));
        for api in ["ChatInputButtonAPI", "MessageEventsAPI"] {
            assert!(
                !initial.effective.enabled(api),
                "hot enable is explicit-only"
            );
            assert!(restarted.effective.enabled(api));
        }
        raw.plugins
            .get_mut("SendTimestamps")
            .unwrap()
            .requested_enabled = false;
        restarted.replace(raw.clone());
        for api in ["CommandsAPI", "ChatInputButtonAPI", "MessageEventsAPI"] {
            assert!(
                restarted.effective.enabled(api) == (api != "CommandsAPI" || cfg!(feature = "native-development-hooks")),
                "only services required at startup remain latched: {api}"
            );
            assert!(
                !restarted.profile.plugins[api].requested_enabled,
                "raw false survives"
            );
        }
        assert_eq!(restarted.profile.plugins, raw.plugins);
        let next_session = PublishedProfile::from_load(Ok(raw));
        // The development catalog's required SupportHelper still contributes CommandsAPI.
        assert_eq!(
            next_session.effective.enabled("CommandsAPI"),
            cfg!(feature = "native-development-hooks")
        );
        for api in ["ChatInputButtonAPI", "MessageEventsAPI"] {
            assert!(!next_session.effective.enabled(api));
        }
    }
}
