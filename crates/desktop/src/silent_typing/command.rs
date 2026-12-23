//! Typed SilentTyping command for the shared native command service.

use crate::command_service::{Candidate, Implementation};
use embercord_core::commands::{
    ArgumentValue, CommandError, CommandSpec, InputType, Invocation, LocalResponse, OptionKind,
    OptionSpec, Response, ResponseKind,
};
use embercord_features::silent_typing::{
    COMMAND_DESCRIPTION, COMMAND_NAME, COMMAND_VALUE_DESCRIPTION, COMMAND_VALUE_NAME, ChangeError,
    ID, PrivacyChange, Session,
};
use std::sync::Arc;

/// The provider commits the change inside its shared settings transaction and returns the
/// published value. The shared command adapter owns cleanup and responding in the invoking channel.
pub(crate) fn candidate(
    session: Arc<Session>,
    commit: impl Fn(PrivacyChange) -> Result<bool, CommandError> + Send + Sync + 'static,
) -> Candidate {
    Candidate {
        spec: CommandSpec {
            plugin: ID.into(),
            name: COMMAND_NAME.into(),
            description: COMMAND_DESCRIPTION.into(),
            input: InputType::Builtin,
            options: vec![OptionSpec {
                name: COMMAND_VALUE_NAME.into(),
                description: COMMAND_VALUE_DESCRIPTION.into(),
                kind: OptionKind::Boolean,
                required: false,
                choices: Vec::new(),
                options: Vec::new(),
                default: None,
            }],
            responses: [ResponseKind::LocalText].into(),
            async_completion: false,
            dynamic: false,
            services: Default::default(),
            subcommand_path: Vec::new(),
        },
        handler: Implementation::Sync(Arc::new(move |invocation| {
            execute(&session, invocation, &commit)
        })),
        predicate: None,
    }
}

fn execute(
    session: &Session,
    invocation: Invocation,
    commit: impl FnOnce(PrivacyChange) -> Result<bool, CommandError>,
) -> Result<Response, CommandError> {
    if invocation
        .context
        .channel
        .is_none_or(|channel| channel == 0)
    {
        return Err(CommandError::BackendUnavailable(
            "SilentTyping's invoking channel is unavailable.".into(),
        ));
    }
    let value = match invocation.arguments.get(COMMAND_VALUE_NAME) {
        None => None,
        Some(ArgumentValue::Boolean(value)) => Some(*value),
        Some(_) => {
            return Err(CommandError::InvalidArgument {
                name: COMMAND_VALUE_NAME.into(),
                expected: OptionKind::Boolean,
            });
        }
    };
    let text = session
        .run_command(value, commit)
        .map_err(|error| match error {
            ChangeError::Inactive => CommandError::Disabled,
            ChangeError::Save(error) => error,
        })?;
    Ok(Response::Local(LocalResponse::Text(text.into())))
}

#[cfg(test)]
pub(super) use tests::verify_settings_acknowledgement;

#[cfg(test)]
mod tests {
    use super::super::{options, save_privacy_enabled, stage_privacy_change};
    use super::*;
    use crate::command_service::Service;
    use embercord_core::{
        Profile,
        commands::{Arguments, Capability, Context, LocalResponseHost, Registry},
    };
    use std::{path::Path, sync::Mutex};

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Attempted(PrivacyChange),
        Committed(bool),
        Acknowledged(u64, String),
    }

    struct Transaction {
        profile: Profile,
        events: Vec<Event>,
        reject_save: bool,
    }

    impl Transaction {
        fn save(&mut self, change: PrivacyChange) -> Result<bool, CommandError> {
            self.events.push(Event::Attempted(change));
            let mut pending = self.profile.clone();
            let value = stage_privacy_change(&mut pending, change);
            if self.reject_save {
                return Err(CommandError::BackendUnavailable(
                    "synthetic save rejected".into(),
                ));
            }
            self.profile = pending;
            self.events.push(Event::Committed(value));
            Ok(value)
        }
    }

    #[derive(Clone)]
    struct RecordingHost(Arc<Mutex<Transaction>>);

    impl LocalResponseHost for RecordingHost {
        fn respond(&self, context: &Context, response: LocalResponse) -> Result<(), CommandError> {
            let LocalResponse::Text(text) = response else {
                panic!("SilentTyping returns only local text");
            };
            let channel = context.channel.expect("invoking channel");
            self.0
                .lock()
                .unwrap()
                .events
                .push(Event::Acknowledged(channel, text));
            Ok(())
        }
    }

    fn fixture(session_active: bool) -> (Registry, String, RecordingHost) {
        let mut profile = Profile::default();
        profile.preference_or_insert(ID, true);
        let recorder = RecordingHost(Arc::new(Mutex::new(Transaction {
            profile,
            events: Vec::new(),
            reject_save: false,
        })));
        let saver = recorder.clone();
        let candidate = candidate(Arc::new(Session::start(session_active)), move |change| {
            saver.0.lock().unwrap().save(change)
        });
        let (registry, id) = register(candidate);
        (registry, id, recorder)
    }

    fn register(candidate: Candidate) -> (Registry, String) {
        let Candidate {
            spec,
            handler,
            predicate,
        } = candidate;
        let Implementation::Sync(handler) = handler else {
            panic!("SilentTyping's registry handler is synchronous");
        };
        let mut registry = Registry::new(spec.requirements(predicate.is_some()));
        let id = registry.register(spec, handler, predicate).unwrap();
        (registry, id)
    }

    fn args(value: Option<bool>) -> Arguments {
        value
            .map(|value| (COMMAND_VALUE_NAME.into(), ArgumentValue::Boolean(value)))
            .into_iter()
            .collect()
    }

    fn context(channel: Option<u64>) -> Context {
        Context {
            channel,
            guild: Some(31),
            user: None,
        }
    }

    pub(in crate::silent_typing) fn verify_settings_acknowledgement(path: &Path) {
        let before = crate::config::policy_snapshot().unwrap();
        assert!(options(&before).is_enabled);
        let host = RecordingHost(Arc::new(Mutex::new(Transaction {
            profile: (*before).clone(),
            events: Vec::new(),
            reject_save: false,
        })));
        let (registry, id) = register(candidate(Arc::new(Session::start(true)), |change| {
            let committed = crate::config::policy_snapshot().unwrap();
            let value = change.resolve(options(&committed).is_enabled);
            save_privacy_enabled(value).then_some(value).ok_or_else(|| {
                CommandError::BackendUnavailable("SilentTyping preference save failed".into())
            })
        }));
        let invoking = context(Some(20));
        let response = registry
            .execute(&id, invoking.clone(), args(Some(false)), true)
            .unwrap();
        let mut expected = (*before).clone();
        stage_privacy_change(&mut expected, PrivacyChange::Set(false));
        assert_eq!(*crate::config::policy_snapshot().unwrap(), expected);
        assert_eq!(Profile::load_existing(path).unwrap(), expected);
        assert!(host.0.lock().unwrap().events.is_empty());
        registry.dispatch_local(response, &invoking, &host).unwrap();

        // A conflicting edit to this disposable profile refuses the real writer's next commit.
        let mut changed_on_disk = expected.clone();
        changed_on_disk
            .preference_or_insert(ID, false)
            .settings
            .insert(
                "contextMenu".into(),
                (!options(&expected).context_menu).into(),
            );
        changed_on_disk.save(path).unwrap();
        let result = registry
            .execute(&id, invoking.clone(), args(Some(true)), true)
            .and_then(|response| registry.dispatch_local(response, &invoking, &host));
        assert_eq!(
            result,
            Err(CommandError::BackendUnavailable(
                "SilentTyping preference save failed".into()
            ))
        );
        assert_eq!(*crate::config::policy_snapshot().unwrap(), expected);
        assert_eq!(Profile::load_existing(path).unwrap(), changed_on_disk);
        assert_eq!(
            host.0.lock().unwrap().events,
            [Event::Acknowledged(20, "Silent typing disabled!".into())]
        );
    }

    #[test]
    fn typed_metadata_requires_capabilities_and_is_invisible_when_unavailable() {
        let candidate = candidate(Arc::new(Session::start(true)), |_| {
            panic!("unavailable adapter must not commit");
        });
        let spec = &candidate.spec;
        assert_eq!(spec.id(), "embercord:SilentTyping:silenttype");
        assert_eq!(spec.name, "silenttype");
        assert_eq!(spec.input, InputType::Builtin);
        assert_eq!(
            spec.description,
            "Toggle whether you're hiding that you're typing or not."
        );
        assert_eq!(
            spec.options,
            [OptionSpec {
                name: "value".into(),
                description: "Whether to hide or not that you're typing (default is toggle)".into(),
                kind: OptionKind::Boolean,
                required: false,
                choices: Vec::new(),
                options: Vec::new(),
                default: None,
            }]
        );
        assert_eq!(spec.responses, [ResponseKind::LocalText].into());

        let service = Service::prepare(
            crate::command_service::NativeActivation::inactive(),
            vec![candidate],
        );
        assert!(
            service
                .registry()
                .by_id("embercord:SilentTyping:silenttype")
                .is_none()
        );
        let CommandError::MissingCapabilities(missing) = &service.unavailable()[0].reason else {
            panic!("native activation should refuse unsupported capabilities");
        };
        assert!(missing.contains(&Capability::Input(InputType::Builtin)));
        assert!(missing.contains(&Capability::Argument(OptionKind::Boolean)));
        assert!(missing.contains(&Capability::Response(ResponseKind::LocalText)));
    }

    #[test]
    fn typed_invocation_commits_then_acknowledges_in_its_own_channel() {
        let (registry, id, host) = fixture(true);
        for (channel, value) in [(20, None), (21, Some(false)), (22, Some(true))] {
            let invoking = context(Some(channel));
            let response = registry
                .execute(&id, invoking.clone(), args(value), true)
                .unwrap();
            registry.dispatch_local(response, &invoking, &host).unwrap();
        }

        let saved = host.0.lock().unwrap();
        assert!(options(&saved.profile).is_enabled);
        assert_eq!(
            saved.events,
            [
                Event::Attempted(PrivacyChange::Toggle),
                Event::Committed(false),
                Event::Acknowledged(20, "Silent typing disabled!".into()),
                Event::Attempted(PrivacyChange::Set(false)),
                Event::Committed(false),
                Event::Acknowledged(21, "Silent typing disabled!".into()),
                Event::Attempted(PrivacyChange::Set(true)),
                Event::Committed(true),
                Event::Acknowledged(22, "Silent typing enabled!".into()),
            ]
        );
    }

    #[test]
    fn rejected_commit_has_no_success_reply_or_published_change() {
        let (registry, id, host) = fixture(true);
        host.0.lock().unwrap().reject_save = true;
        let invoking = context(Some(20));
        let result = registry
            .execute(&id, invoking.clone(), args(Some(false)), true)
            .and_then(|response| registry.dispatch_local(response, &invoking, &host));

        assert_eq!(
            result,
            Err(CommandError::BackendUnavailable(
                "synthetic save rejected".into()
            ))
        );
        let saved = host.0.lock().unwrap();
        assert!(options(&saved.profile).is_enabled);
        assert_eq!(saved.events, [Event::Attempted(PrivacyChange::Set(false))]);
    }

    #[test]
    fn raw_malformed_unrouted_and_inactive_invocations_cannot_commit() {
        let (registry, id, host) = fixture(true);
        let raw = registry.match_name("/silenttype false", true).unwrap();
        assert_eq!(
            registry.execute_raw(&raw, context(Some(20)), true),
            Err(CommandError::RawArgumentsUnsupported)
        );
        assert_eq!(
            registry.execute(
                &id,
                context(Some(20)),
                [(
                    COMMAND_VALUE_NAME.into(),
                    ArgumentValue::String("false".into())
                )]
                .into(),
                true,
            ),
            Err(CommandError::InvalidArgument {
                name: COMMAND_VALUE_NAME.into(),
                expected: OptionKind::Boolean,
            })
        );
        assert!(matches!(
            registry.execute(&id, context(None), args(None), true),
            Err(CommandError::BackendUnavailable(_))
        ));
        assert_eq!(
            registry.execute(&id, context(Some(20)), args(None), false),
            Err(CommandError::Disabled)
        );
        assert!(host.0.lock().unwrap().events.is_empty());

        let (inactive, id, host) = fixture(false);
        assert_eq!(
            inactive.execute(&id, context(Some(20)), args(None), true),
            Err(CommandError::Disabled)
        );
        assert!(host.0.lock().unwrap().events.is_empty());
    }
}
