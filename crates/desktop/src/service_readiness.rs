//! Validate the service observations before official startup commits.
use serde_json::Value;

const SERVICES: [&str; 22] = [
    "commands",
    "composer_buttons",
    "conversation_menus",
    "dialogs",
    "game_activity_toggle",
    "help_binding",
    "image_sources",
    "image_zoom",
    "message_input",
    "message_menu",
    "ordinary_text",
    "pinned_dm_menu",
    "pinned_dm_sidebar",
    "read_all",
    "relationship_notifier",
    "reply",
    "role_expansion",
    "select_labels",
    "send_to",
    "server_info",
    "typing_motion",
    "voice_clicks",
];

#[derive(Default)]
pub(super) struct Requests {
    pub(super) conversation_menus: bool,
    pub(super) image_sources: bool,
    pub(super) server_info: bool,
    pub(super) read_all: bool,
    pub(super) relationship_notifier: bool,
    pub(super) game_activity_toggle: bool,
    pub(super) voice_clicks: bool,
    pub(super) pinned_dms: bool,
}

impl Requests {
    fn requires(&self, service: &str) -> bool {
        match service {
            "conversation_menus" => self.conversation_menus,
            "game_activity_toggle" => self.game_activity_toggle,
            "image_sources" => self.image_sources,
            "pinned_dm_menu" | "pinned_dm_sidebar" => self.pinned_dms,
            "read_all" => self.read_all,
            "relationship_notifier" => self.relationship_notifier,
            "server_info" => self.server_info,
            "voice_clicks" => self.voice_clicks,
            _ => true,
        }
    }
}

#[derive(Debug)]
pub(super) struct Verified {
    pub(super) capabilities: Value,
    pub(super) intentionally_inactive: Vec<&'static str>,
    /// Requested services that did not attach on a Discord build the release does not list.
    /// Always empty on a tested build, where any such service fails startup instead.
    pub(super) untested_unavailable: Vec<&'static str>,
}

/// Tested builds keep the strict gate. On an untested build a requested service that did not
/// attach is reported instead of stopping startup: an unattached service patched nothing.
/// Malformed, missing or unexpected observations still fail on every build.
pub(super) fn verify_for_host(
    capabilities: Value,
    requests: Requests,
    tested_host: bool,
) -> Result<Verified, String> {
    verify_with(capabilities, requests, tested_host)
}

#[cfg(test)]
pub(super) fn verify(capabilities: Value, requests: Requests) -> Result<Verified, String> {
    verify_with(capabilities, requests, true)
}

fn verify_with(
    capabilities: Value,
    requests: Requests,
    tested_host: bool,
) -> Result<Verified, String> {
    let observations = capabilities
        .as_object()
        .ok_or("official service observations must be an object")?;
    let mut missing_required = Vec::new();
    let mut intentionally_inactive = Vec::new();
    for service in SERVICES {
        let ready = observations
            .get(service)
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                format!("missing or invalid official service observation for {service}")
            })?;
        if !ready {
            if requests.requires(service) {
                missing_required.push(service);
            } else {
                intentionally_inactive.push(service);
            }
        }
    }
    if let Some(extra) = observations
        .keys()
        .find(|name| !SERVICES.contains(&name.as_str()))
    {
        return Err(format!(
            "unexpected official service observation for {extra}"
        ));
    }
    if !missing_required.is_empty() && tested_host {
        return Err(format!(
            "required official services unavailable ({})",
            missing_required.join(", ")
        ));
    }
    Ok(Verified {
        capabilities,
        intentionally_inactive,
        untested_unavailable: missing_required,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPTIONAL: [&str; 9] = [
        "conversation_menus",
        "game_activity_toggle",
        "image_sources",
        "pinned_dm_menu",
        "pinned_dm_sidebar",
        "read_all",
        "relationship_notifier",
        "server_info",
        "voice_clicks",
    ];

    fn observations(unavailable: &[&str]) -> Value {
        Value::Object(
            SERVICES
                .into_iter()
                .map(|name| (name.to_owned(), Value::Bool(!unavailable.contains(&name))))
                .collect(),
        )
    }

    #[test]
    fn accepts_disabled_optional_services_and_preserves_every_boolean() {
        let observed = observations(&OPTIONAL);
        let verified = verify(observed.clone(), Requests::default()).unwrap();
        assert_eq!(verified.capabilities, observed);
        assert_eq!(verified.intentionally_inactive, OPTIONAL);
    }

    #[test]
    fn untested_hosts_report_missing_requested_services_instead_of_failing() {
        let full = Requests {
            conversation_menus: true,
            image_sources: true,
            server_info: true,
            read_all: true,
            relationship_notifier: true,
            game_activity_toggle: true,
            voice_clicks: true,
            pinned_dms: true,
        };
        let verified =
            verify_for_host(observations(&["commands", "server_info"]), full, false).unwrap();
        assert_eq!(verified.untested_unavailable, ["commands", "server_info"]);
        assert!(verified.intentionally_inactive.is_empty());
        // Tested builds keep the strict gate.
        assert!(verify_for_host(observations(&["commands"]), Requests::default(), true).is_err());
        // Malformed observations still fail on an untested build.
        let mut absent = observations(&[]);
        absent.as_object_mut().unwrap().remove("commands");
        assert!(verify_for_host(absent, Requests::default(), false).is_err());
        let mut extra = observations(&[]);
        extra["unrecognized"] = Value::Bool(true);
        assert!(verify_for_host(extra, Requests::default(), false).is_err());
    }

    #[test]
    fn rejects_a_false_shared_service_with_every_optional_service_disabled() {
        let mut observed = observations(&OPTIONAL);
        observed["commands"] = Value::Bool(false);
        let error = verify(observed, Requests::default()).unwrap_err();
        assert_eq!(error, "required official services unavailable (commands)");
    }

    #[test]
    fn requires_both_pin_surfaces_and_conversation_menus_when_requested() {
        let requests = Requests {
            conversation_menus: true,
            pinned_dms: true,
            ..Requests::default()
        };
        let error = verify(
            observations(&["pinned_dm_sidebar", "conversation_menus", "image_sources"]),
            requests,
        )
        .unwrap_err();
        assert_eq!(
            error,
            "required official services unavailable (conversation_menus, pinned_dm_sidebar)"
        );
    }

    #[test]
    fn requires_every_service_for_the_full_profile() {
        let full = || Requests {
            conversation_menus: true,
            image_sources: true,
            server_info: true,
            read_all: true,
            relationship_notifier: true,
            game_activity_toggle: true,
            voice_clicks: true,
            pinned_dms: true,
        };
        for service in SERVICES {
            assert!(full().requires(service));
            let error = verify(observations(&[service]), full()).unwrap_err();
            assert_eq!(
                error,
                format!("required official services unavailable ({service})")
            );
            let mut absent = observations(&[]);
            absent.as_object_mut().unwrap().remove(service);
            let error = verify(absent, full()).unwrap_err();
            assert_eq!(
                error,
                format!("missing or invalid official service observation for {service}")
            );
        }
        let verified = verify(observations(&[]), full()).unwrap();
        assert!(verified.intentionally_inactive.is_empty());
        assert_eq!(verified.capabilities.as_object().unwrap().len(), 22);
    }

    #[test]
    fn rejects_missing_non_boolean_and_unexpected_observations() {
        let mut observed = observations(&[]);
        observed.as_object_mut().unwrap().remove("image_sources");
        let error = verify(observed, Requests::default()).unwrap_err();
        assert_eq!(
            error,
            "missing or invalid official service observation for image_sources"
        );

        let mut observed = observations(&[]);
        observed["image_sources"] = Value::String("false".to_owned());
        let error = verify(observed, Requests::default()).unwrap_err();
        assert_eq!(
            error,
            "missing or invalid official service observation for image_sources"
        );

        let mut observed = observations(&[]);
        observed["unrecognized"] = Value::Bool(true);
        let error = verify(observed, Requests::default()).unwrap_err();
        assert_eq!(
            error,
            "unexpected official service observation for unrecognized"
        );
    }
}
