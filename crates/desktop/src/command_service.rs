//! Shared command service state. Empty native capabilities keep every command unavailable.
use embercord_core::commands::{
    AsyncHandler, Capabilities, CommandError, CommandSpec, Context, Handler, LocalResponseHost,
    Predicate, Registry,
};
use std::sync::{Arc, OnceLock};

pub struct Candidate {
    pub spec: CommandSpec,
    pub handler: Implementation,
    pub predicate: Option<Predicate>,
}
pub enum Implementation {
    Sync(Handler),
    Async(AsyncHandler),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unavailable {
    pub plugin: String,
    pub name: String,
    pub reason: CommandError,
}
/// Constructed only after all shared native adapters are installed and validated together. No
/// constructor currently grants capabilities: input/autocomplete/submit ownership is unproved.
#[derive(Default)]
pub struct NativeActivation {
    capabilities: Capabilities,
}
impl NativeActivation {
    pub fn inactive() -> Self {
        Self::default()
    }
}
pub struct Service {
    registry: Arc<Registry>,
    unavailable: Vec<Unavailable>,
}
impl Service {
    pub fn prepare(activation: NativeActivation, candidates: Vec<Candidate>) -> Self {
        let mut registry = Registry::new(activation.capabilities);
        let mut unavailable = Vec::new();
        for candidate in candidates {
            let plugin = candidate.spec.plugin.clone();
            let name = candidate.spec.name.clone();
            let registered = match candidate.handler {
                Implementation::Sync(handler) => {
                    registry.register(candidate.spec, handler, candidate.predicate)
                }
                Implementation::Async(handler) => {
                    registry.register_async(candidate.spec, handler, candidate.predicate)
                }
            };
            if let Err(reason) = registered {
                unavailable.push(Unavailable {
                    plugin,
                    name,
                    reason,
                });
            }
        }
        Self {
            registry: Arc::new(registry),
            unavailable,
        }
    }
    pub fn registry(&self) -> Arc<Registry> {
        self.registry.clone()
    }
    pub fn unavailable(&self) -> &[Unavailable] {
        &self.unavailable
    }
    /// Return None only for an unrecognized/disabled command. A recognized command's error stays
    /// consumed; the native submit adapter must never delegate that error to message sending.
    /// The caller applies the pending-edit barrier before calling, then clears draft state only
    /// after accepted response dispatch, using the validated source-mode-specific native path.
    pub fn dispatch_local_composer(
        &self,
        input: &str,
        context: Context,
        enabled: &dyn Fn(&str) -> bool,
        host: &dyn LocalResponseHost,
    ) -> Option<Result<(), CommandError>> {
        let matched = self.registry.match_name(input, true)?;
        if !enabled(&matched.command.spec.plugin) {
            return None;
        }
        Some(
            self.registry
                .execute_raw(&matched, context.clone(), true)
                .and_then(|response| self.registry.dispatch_local(response, &context, host)),
        )
    }
}
static SERVICE: OnceLock<Arc<Service>> = OnceLock::new();
/// Safe minimal runtime integration. It installs no hooks and registers no placeholder commands.
pub fn initialize() {
    SERVICE.get_or_init(|| Arc::new(Service::prepare(NativeActivation::inactive(), vec![])));
}
pub fn snapshot() -> Option<Arc<Service>> {
    SERVICE.get().cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_core::commands::{InputType, LocalResponse, PanelTarget, Response, ResponseKind};
    use std::sync::atomic::{AtomicUsize, Ordering};
    fn candidate() -> Candidate {
        Candidate {
            spec: CommandSpec {
                plugin: "Example".into(),
                name: "example-panel".into(),
                description: "Open example panel.".into(),
                input: InputType::BuiltinText,
                options: vec![],
                responses: [ResponseKind::LocalPanel].into(),
                async_completion: false,
                dynamic: false,
                services: std::collections::BTreeSet::new(),
                subcommand_path: vec![],
            },
            handler: Implementation::Sync(Arc::new(|_| {
                Ok(Response::Local(LocalResponse::Panel(PanelTarget {
                    plugin: "Example".into(),
                    panel: None,
                })))
            })),
            predicate: None,
        }
    }
    struct Host(AtomicUsize);
    impl LocalResponseHost for Host {
        fn respond(&self, _: &Context, _: LocalResponse) -> Result<(), CommandError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(CommandError::BackendUnavailable(
                "synthetic unavailable queue".into(),
            ))
        }
    }
    #[test]
    fn inactive_gate_exposes_nothing_and_reports_missing_capabilities() {
        let service = Service::prepare(NativeActivation::inactive(), vec![candidate()]);
        assert_eq!(
            service
                .registry()
                .visible(&Context::default(), &|_| true)
                .count(),
            0
        );
        assert!(matches!(
            &service.unavailable()[0].reason,
            CommandError::MissingCapabilities(_)
        ));
        assert!(
            service
                .dispatch_local_composer(
                    "/example-panel",
                    Context::default(),
                    &|_| true,
                    &Host(AtomicUsize::new(0))
                )
                .is_none()
        );
    }
    #[test]
    fn generic_local_dispatch_consumes_failure_and_never_handles_ordinary_text() {
        let candidate = candidate();
        let capabilities = candidate.spec.requirements(false);
        // Synthetic service proof only. Production has no capability-granting constructor.
        let service = Service::prepare(NativeActivation { capabilities }, vec![candidate]);
        let host = Host(AtomicUsize::new(0));
        assert!(
            service
                .dispatch_local_composer("/EXAMPLE-PANEL", Context::default(), &|_| true, &host)
                .unwrap()
                .is_err()
        );
        assert_eq!(host.0.load(Ordering::SeqCst), 1);
        assert!(
            service
                .dispatch_local_composer(
                    "/example-panel extra",
                    Context::default(),
                    &|_| true,
                    &host
                )
                .unwrap()
                .is_err()
        );
        assert_eq!(host.0.load(Ordering::SeqCst), 2);
        assert!(
            service
                .dispatch_local_composer("example-panel", Context::default(), &|_| true, &host)
                .is_none()
        );
        assert!(
            service
                .dispatch_local_composer("/example-panel", Context::default(), &|_| false, &host)
                .is_none()
        );
    }
}
