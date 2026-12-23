//! Option-free local NotificationRules command. Reuses the shared descriptor,
//! submission and modal services; no native pointer or composer text is queued.
use crate::{
    command_runtime::{self, ExecuteContext, Registration},
    commands::CommandIdentity,
    config, modal, ui_queue,
};
use std::sync::Mutex;

const PLUGIN: &str = "NotificationRules";
pub(crate) const IDENTITY: CommandIdentity<'static> = CommandIdentity {
    name: "notification-rules",
    id: "embercord:NotificationRules:notification-rules",
};

#[derive(Clone, Copy, Default)]
struct Lifecycle {
    registered: bool,
    enabled: bool,
    generation: u64,
}
impl Lifecycle {
    fn registered(enabled: bool) -> Result<Self, String> {
        let mut lifecycle = Self {
            registered: true,
            ..Self::default()
        };
        lifecycle.reconcile(enabled)?;
        Ok(lifecycle)
    }

    fn reconcile(&mut self, enabled: bool) -> Result<(), String> {
        if !self.registered || self.enabled == enabled {
            return Ok(());
        }
        // A stop invalidates the old generation immediately. Each subsequent
        // start gets a new identity even if no UI frame drained the old request.
        self.enabled = false;
        if enabled {
            self.generation = self
                .generation
                .checked_add(1)
                .ok_or("NotificationRules command generation exhausted")?;
            self.enabled = true;
        }
        Ok(())
    }

    fn current_generation(&self) -> Option<u64> {
        (self.registered && self.enabled && self.generation != 0).then_some(self.generation)
    }
}

static LIFECYCLE: Mutex<Lifecycle> = Mutex::new(Lifecycle {
    registered: false,
    enabled: false,
    generation: 0,
});

/// Register metadata before command attachment seals the shared registry. No
/// native function is invoked and command availability still checks the real
/// modal capability. Root startup must call this once for its selected profile.
pub(crate) fn register() -> Result<(), String> {
    if !config::plugin_in_scope(PLUGIN) {
        return Ok(());
    }
    let enabled = config::effective_enable_snapshot().enabled(PLUGIN);
    let mut lifecycle = LIFECYCLE
        .lock()
        .map_err(|_| "NotificationRules command lifecycle unavailable")?;
    if lifecycle.registered {
        return Err("NotificationRules command already registered".into());
    }
    let registered = Lifecycle::registered(enabled)?;
    command_runtime::register(Registration {
        plugin: PLUGIN,
        identity: IDENTITY,
        description: "Open your custom notification rules.",
        available,
        execute,
    })?;
    *lifecycle = registered;
    Ok(())
}

/// Called after the committed profile and effective plugin view are published,
/// outside the config lock. Same-state edits do not restart the plugin.
pub(crate) fn preferences_changed() {
    let enabled = config::effective_enable_snapshot().enabled(PLUGIN);
    let result = LIFECYCLE
        .lock()
        .map_err(|_| "NotificationRules command lifecycle unavailable".to_owned())
        .and_then(|mut lifecycle| lifecycle.reconcile(enabled));
    if let Err(error) = result {
        log::warn!("NotificationRules command unavailable: {error}");
    }
}

/// Shared UI queue checks this incarnation again after native command cleanup.
/// None also fails closed on a poisoned lifecycle lock; no queued work is revived.
pub(crate) fn current_generation() -> Option<u64> {
    LIFECYCLE.lock().ok()?.current_generation()
}

fn available() -> bool {
    current_generation().is_some() && modal::available()
}

fn execute(_: ExecuteContext) -> Result<(), String> {
    let generation = current_generation().ok_or("NotificationRules command is not enabled")?;
    // Queue owns only the plugin incarnation. Native Window/App borrows come
    // from the existing verified render drain, and are never retained here.
    ui_queue::open_notification_rules(generation)
}

#[cfg(test)]
mod tests {
    use super::Lifecycle;

    #[test]
    fn fresh_starts_invalidate_queued_incarnations_without_restarting_same_state_edits() {
        let mut lifecycle = Lifecycle::default();
        lifecycle.reconcile(true).unwrap();
        assert_eq!(
            lifecycle.current_generation(),
            None,
            "no startup registration"
        );

        let mut lifecycle = Lifecycle::registered(false).unwrap();
        assert_eq!(lifecycle.current_generation(), None);
        lifecycle.reconcile(true).unwrap();
        let queued = lifecycle.current_generation().unwrap();
        assert_ne!(queued, 0);
        lifecycle.reconcile(true).unwrap();
        assert_eq!(lifecycle.current_generation(), Some(queued));
        lifecycle.reconcile(false).unwrap();
        assert_eq!(lifecycle.current_generation(), None);
        lifecycle.reconcile(false).unwrap();
        lifecycle.reconcile(true).unwrap();
        assert!(lifecycle.current_generation().unwrap() > queued);
        assert_ne!(
            lifecycle.current_generation(),
            Some(queued),
            "stale request rejected after stop/start"
        );
        assert_eq!(
            Lifecycle::registered(true).unwrap().current_generation(),
            Some(1)
        );
    }

    #[test]
    fn generation_exhaustion_refuses_start_instead_of_reusing_a_stale_identity() {
        let mut lifecycle = Lifecycle {
            registered: true,
            enabled: false,
            generation: u64::MAX,
        };
        assert!(lifecycle.reconcile(true).is_err());
        assert_eq!(lifecycle.current_generation(), None);
        assert_eq!(lifecycle.generation, u64::MAX);
    }
}
