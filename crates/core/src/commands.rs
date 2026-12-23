//! Shared Rust command contracts. No client ABI, networking, UI, worker, or plugin-code evaluator.
//! A registered contract is infrastructure metadata, never proof of a completed plugin port.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputType {
    BuiltinText,
    Builtin,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OptionKind {
    String,
    Boolean,
    Integer,
    Number,
    User,
    Attachment,
    Subcommand,
    SubcommandGroup,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResponseKind {
    None,
    LocalPanel,
    LocalText,
    MessageText,
    UploadPrompt,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    Registry,
    ComposerSubmit,
    Autocomplete,
    NativeStrings,
    Input(InputType),
    Argument(OptionKind),
    Response(ResponseKind),
    AsyncCompletion,
    Predicates,
    DynamicRegistration,
    Service(String),
}
pub type Capabilities = BTreeSet<Capability>;

#[derive(Clone, PartialEq)]
pub enum ArgumentValue {
    String(String),
    Boolean(bool),
    Integer(i64),
    Number(f64),
    User(u64),
    Attachment(Attachment),
    Subcommand { name: String, arguments: Arguments },
}
impl fmt::Debug for ArgumentValue {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{:?}(<private>)", self.kind())
    }
}
impl ArgumentValue {
    pub fn kind(&self) -> OptionKind {
        match self {
            Self::String(_) => OptionKind::String,
            Self::Boolean(_) => OptionKind::Boolean,
            Self::Integer(_) => OptionKind::Integer,
            Self::Number(_) => OptionKind::Number,
            Self::User(_) => OptionKind::User,
            Self::Attachment(_) => OptionKind::Attachment,
            Self::Subcommand { .. } => OptionKind::Subcommand,
        }
    }
}
#[derive(Clone, PartialEq)]
pub struct Attachment {
    pub id: String,
    pub filename: String,
    pub content_type: Option<String>,
}
pub type Arguments = BTreeMap<String, ArgumentValue>;
#[derive(Clone, Debug, PartialEq)]
pub struct Choice {
    pub label: String,
    pub value: ArgumentValue,
}
#[derive(Clone, Debug, PartialEq)]
pub struct OptionSpec {
    pub name: String,
    pub description: String,
    pub kind: OptionKind,
    pub required: bool,
    pub choices: Vec<Choice>,
    pub options: Vec<OptionSpec>,
    pub default: Option<ArgumentValue>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct CommandSpec {
    pub plugin: String,
    pub name: String,
    pub description: String,
    pub input: InputType,
    pub options: Vec<OptionSpec>,
    pub responses: BTreeSet<ResponseKind>,
    pub async_completion: bool,
    pub dynamic: bool,
    pub services: BTreeSet<String>,
    pub subcommand_path: Vec<String>,
}
impl CommandSpec {
    pub fn id(&self) -> String {
        format!("embercord:{}:{}", self.plugin, self.name)
    }
    pub fn requirements(&self, has_predicate: bool) -> Capabilities {
        let mut result: Capabilities = [
            Capability::Registry,
            Capability::ComposerSubmit,
            Capability::Autocomplete,
            Capability::NativeStrings,
            Capability::Input(self.input),
        ]
        .into_iter()
        .collect();
        fn options(list: &[OptionSpec], result: &mut Capabilities) {
            for option in list {
                result.insert(Capability::Argument(option.kind));
                options(&option.options, result);
            }
        }
        options(&self.options, &mut result);
        for response in &self.responses {
            result.insert(Capability::Response(*response));
        }
        for service in &self.services {
            result.insert(Capability::Service(service.clone()));
        }
        if self.async_completion {
            result.insert(Capability::AsyncCompletion);
        }
        if self.dynamic {
            result.insert(Capability::DynamicRegistration);
        }
        if has_predicate {
            result.insert(Capability::Predicates);
        }
        if !self.subcommand_path.is_empty() {
            result.insert(Capability::Argument(OptionKind::Subcommand));
        }
        result
    }
    pub fn missing(&self, available: &Capabilities, has_predicate: bool) -> Capabilities {
        self.requirements(has_predicate)
            .difference(available)
            .cloned()
            .collect()
    }
}

#[derive(Clone, Default)]
pub struct Context {
    pub channel: Option<u64>,
    pub guild: Option<u64>,
    pub user: Option<u64>,
}
impl fmt::Debug for Context {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Context")
            .field("channel_present", &self.channel.is_some())
            .field("guild_present", &self.guild.is_some())
            .field("user_present", &self.user.is_some())
            .finish()
    }
}
#[derive(Clone, Debug)]
pub struct Invocation {
    pub command: Arc<CommandSpec>,
    pub context: Context,
    pub arguments: Arguments,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PanelTarget {
    pub plugin: String,
    pub panel: Option<String>,
}
#[derive(Clone, PartialEq, Eq)]
pub enum LocalResponse {
    None,
    Panel(PanelTarget),
    Text(String),
}
#[derive(Clone, PartialEq, Eq)]
pub struct MessageDraft {
    pub content: String,
    pub preserve_reply: bool,
    pub clear_reply_after_send: bool,
}
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedFile {
    pub filename: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}
#[derive(Clone, PartialEq, Eq)]
pub enum Response {
    Local(LocalResponse),
    Message(MessageDraft),
    UploadPrompt(Vec<GeneratedFile>),
}
impl Response {
    pub fn kind(&self) -> ResponseKind {
        match self {
            Self::Local(LocalResponse::None) => ResponseKind::None,
            Self::Local(LocalResponse::Panel(_)) => ResponseKind::LocalPanel,
            Self::Local(LocalResponse::Text(_)) => ResponseKind::LocalText,
            Self::Message(_) => ResponseKind::MessageText,
            Self::UploadPrompt(_) => ResponseKind::UploadPrompt,
        }
    }
}
impl fmt::Debug for Response {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{:?}(<private>)", self.kind())
    }
}
/// UI/backend implementation queues local responses onto its existing native event loop.
/// Implementations must not convert Text into a network message send.
pub trait LocalResponseHost: Send + Sync {
    fn respond(&self, context: &Context, response: LocalResponse) -> Result<(), CommandError>;
}
pub type Handler = Arc<dyn Fn(Invocation) -> Result<Response, CommandError> + Send + Sync>;
/// Polled by the client's existing executor. The service never starts threads or blocks on a task.
pub type CommandTask =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response, CommandError>> + Send>>;
pub type AsyncHandler = Arc<dyn Fn(Invocation) -> CommandTask + Send + Sync>;
#[derive(Clone)]
enum Implementation {
    Sync(Handler),
    Async(AsyncHandler),
}
pub enum Execution {
    Ready(Result<Response, CommandError>),
    Pending(CommandTask),
}
pub type Predicate = Arc<dyn Fn(&Context) -> bool + Send + Sync>;
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandError {
    InvalidDefinition(String),
    Duplicate(String),
    Unknown,
    Disabled,
    MissingCapabilities(Capabilities),
    InvalidArgument { name: String, expected: OptionKind },
    MissingArgument(String),
    UnexpectedArgument(String),
    UnexpectedResponse(ResponseKind),
    RawArgumentsUnsupported,
    BackendUnavailable(String),
}
impl fmt::Display for CommandError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{self:?}")
    }
}
impl std::error::Error for CommandError {}
#[derive(Clone)]
pub struct RegisteredCommand {
    pub spec: Arc<CommandSpec>,
    handler: Implementation,
    predicate: Option<Predicate>,
}
#[derive(Clone, Default)]
pub struct Registry {
    commands: BTreeMap<String, RegisteredCommand>,
    names: Vec<String>,
    capabilities: Capabilities,
}
pub struct Matched<'a> {
    pub command: &'a RegisteredCommand,
    pub matched_bytes: usize,
    pub tail: &'a str,
}
impl Registry {
    pub fn new(capabilities: Capabilities) -> Self {
        Self {
            capabilities,
            ..Self::default()
        }
    }
    pub fn register(
        &mut self,
        spec: CommandSpec,
        handler: Handler,
        predicate: Option<Predicate>,
    ) -> Result<String, CommandError> {
        if spec.async_completion {
            return Err(CommandError::InvalidDefinition(
                "asynchronous contract requires register_async".into(),
            ));
        }
        self.register_impl(spec, Implementation::Sync(handler), predicate)
    }
    pub fn register_async(
        &mut self,
        spec: CommandSpec,
        handler: AsyncHandler,
        predicate: Option<Predicate>,
    ) -> Result<String, CommandError> {
        if !spec.async_completion {
            return Err(CommandError::InvalidDefinition(
                "asynchronous handler requires async_completion".into(),
            ));
        }
        self.register_impl(spec, Implementation::Async(handler), predicate)
    }
    fn register_impl(
        &mut self,
        spec: CommandSpec,
        handler: Implementation,
        predicate: Option<Predicate>,
    ) -> Result<String, CommandError> {
        validate_spec(&spec)?;
        let missing = spec.missing(&self.capabilities, predicate.is_some());
        if !missing.is_empty() {
            return Err(CommandError::MissingCapabilities(missing));
        }
        let name = spec.name.to_ascii_lowercase();
        if self.names.iter().any(|existing| existing == &name) {
            return Err(CommandError::Duplicate(spec.name));
        }
        let id = spec.id();
        self.commands.insert(
            id.clone(),
            RegisteredCommand {
                spec: Arc::new(spec),
                handler,
                predicate,
            },
        );
        self.names.push(name);
        self.names.sort_by_key(|name| std::cmp::Reverse(name.len()));
        Ok(id)
    }
    pub fn by_id(&self, id: &str) -> Option<&RegisteredCommand> {
        self.commands.get(id)
    }
    pub fn visible<'a>(
        &'a self,
        context: &'a Context,
        enabled: &'a dyn Fn(&str) -> bool,
    ) -> impl Iterator<Item = &'a RegisteredCommand> {
        self.commands.values().filter(move |command| {
            enabled(&command.spec.plugin)
                && command
                    .predicate
                    .as_ref()
                    .is_none_or(|predicate| predicate(context))
        })
    }
    pub fn match_name<'a>(&'a self, input: &'a str, slash_required: bool) -> Option<Matched<'a>> {
        let trimmed = input.trim_start();
        let text = if slash_required {
            trimmed.strip_prefix('/')?
        } else {
            if trimmed.starts_with('/') {
                return None;
            }
            trimmed
        };
        for name in &self.names {
            if text.len() < name.len()
                || !text.is_char_boundary(name.len())
                || !text[..name.len()].eq_ignore_ascii_case(name)
            {
                continue;
            }
            let tail = &text[name.len()..];
            if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
                continue;
            }
            let command = self
                .commands
                .values()
                .find(|command| command.spec.name.eq_ignore_ascii_case(name))?;
            return Some(Matched {
                command,
                matched_bytes: input.len() - text.len() + name.len(),
                tail,
            });
        }
        None
    }
    /// Clone the Arc registry before invoking this when a host stores it behind a lock. No service
    /// lock is held by Registry itself while a handler or predicate runs.
    pub fn execute(
        &self,
        id: &str,
        context: Context,
        arguments: Arguments,
        enabled: bool,
    ) -> Result<Response, CommandError> {
        if self
            .by_id(id)
            .is_some_and(|command| matches!(command.handler, Implementation::Async(_)))
        {
            return Err(CommandError::BackendUnavailable(
                "asynchronous contract requires begin on the client executor".into(),
            ));
        }
        match self.begin(id, context, arguments, enabled)? {
            Execution::Ready(result) => result,
            Execution::Pending(_) => unreachable!("checked synchronous implementation"),
        }
    }
    pub fn begin(
        &self,
        id: &str,
        context: Context,
        mut arguments: Arguments,
        enabled: bool,
    ) -> Result<Execution, CommandError> {
        let command = self.by_id(id).ok_or(CommandError::Unknown)?;
        if !enabled
            || command
                .predicate
                .as_ref()
                .is_some_and(|predicate| !predicate(&context))
        {
            return Err(CommandError::Disabled);
        }
        validate_arguments(&command.spec.options, &mut arguments)?;
        let invocation = Invocation {
            command: command.spec.clone(),
            context,
            arguments,
        };
        let spec = command.spec.clone();
        let checked = move |result: Result<Response, CommandError>| {
            let response = result?;
            if !spec.responses.contains(&response.kind()) {
                return Err(CommandError::UnexpectedResponse(response.kind()));
            }
            Ok(response)
        };
        Ok(match &command.handler {
            Implementation::Sync(handler) => Execution::Ready(checked(handler(invocation))),
            Implementation::Async(handler) => {
                let task = handler(invocation);
                Execution::Pending(Box::pin(async move { checked(task.await) }))
            }
        })
    }
    /// Raw text is supported only for option-free commands. Typed argument shapes need their
    /// validated native parser; this method never guesses booleans/users/attachments from text.
    pub fn execute_raw(
        &self,
        matched: &Matched<'_>,
        context: Context,
        enabled: bool,
    ) -> Result<Response, CommandError> {
        if !matched.command.spec.options.is_empty() {
            return Err(CommandError::RawArgumentsUnsupported);
        }
        // A source command with no options receives an empty argument vector. Its unused raw tail
        // is ignored, matching native command parsing; it never becomes message content.
        self.execute(
            &matched.command.spec.id(),
            context,
            Arguments::new(),
            enabled,
        )
    }
    pub fn dispatch_local(
        &self,
        response: Response,
        context: &Context,
        host: &dyn LocalResponseHost,
    ) -> Result<(), CommandError> {
        match response {
            Response::Local(local) => host.respond(context, local),
            other => Err(CommandError::UnexpectedResponse(other.kind())),
        }
    }
}
fn validate_spec(spec: &CommandSpec) -> Result<(), CommandError> {
    if spec.plugin.is_empty()
        || spec.plugin.len() > 128
        || !spec
            .plugin
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || spec.name.is_empty()
        || spec.name.len() > 128
        || spec.name.trim() != spec.name
        || spec.name.starts_with('/')
        || spec.name.chars().any(char::is_control)
        || spec.description.is_empty()
        || spec.description.len() > 4096
        || spec.responses.is_empty()
    {
        return Err(CommandError::InvalidDefinition(
            "invalid command metadata".into(),
        ));
    }
    fn options(list: &[OptionSpec], depth: usize) -> Result<(), CommandError> {
        if list.len() > 25 || depth > 3 {
            return Err(CommandError::InvalidDefinition(
                "option schema exceeds bounds".into(),
            ));
        }
        let mut names = BTreeSet::new();
        for option in list {
            if option.name.is_empty()
                || option.name.len() > 128
                || option.name.chars().any(char::is_control)
                || !names.insert(option.name.clone())
            {
                return Err(CommandError::InvalidDefinition(
                    "invalid or duplicate option name".into(),
                ));
            }
            if option
                .default
                .as_ref()
                .is_some_and(|value| value.kind() != option.kind)
            {
                return Err(CommandError::InvalidDefinition(
                    "option default has wrong type".into(),
                ));
            }
            if option
                .choices
                .iter()
                .any(|choice| choice.value.kind() != option.kind)
            {
                return Err(CommandError::InvalidDefinition(
                    "option choice has wrong type".into(),
                ));
            }
            if !option.options.is_empty()
                && !matches!(
                    option.kind,
                    OptionKind::Subcommand | OptionKind::SubcommandGroup
                )
            {
                return Err(CommandError::InvalidDefinition(
                    "nested options require a subcommand".into(),
                ));
            }
            options(&option.options, depth + 1)?;
        }
        Ok(())
    }
    options(&spec.options, 0)
}
fn validate_arguments(
    schema: &[OptionSpec],
    arguments: &mut Arguments,
) -> Result<(), CommandError> {
    for name in arguments.keys() {
        if !schema.iter().any(|option| option.name == *name) {
            return Err(CommandError::UnexpectedArgument(name.clone()));
        }
    }
    for option in schema {
        if !arguments.contains_key(&option.name) {
            if let Some(default) = &option.default {
                arguments.insert(option.name.clone(), default.clone());
            } else if option.required {
                return Err(CommandError::MissingArgument(option.name.clone()));
            } else {
                continue;
            }
        }
        let value = arguments
            .get_mut(&option.name)
            .expect("defaulted/present argument");
        let type_matches = value.kind() == option.kind
            || (option.kind == OptionKind::SubcommandGroup
                && value.kind() == OptionKind::Subcommand);
        if !type_matches
            || matches!(value, ArgumentValue::Number(number) if !number.is_finite())
            || (!option.choices.is_empty()
                && !option.choices.iter().any(|choice| choice.value == *value))
        {
            return Err(CommandError::InvalidArgument {
                name: option.name.clone(),
                expected: option.kind,
            });
        }
        if let ArgumentValue::Subcommand { name, arguments } = value {
            if name != &option.name {
                return Err(CommandError::InvalidArgument {
                    name: option.name.clone(),
                    expected: option.kind,
                });
            }
            validate_arguments(&option.options, arguments)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    fn spec(name: &str) -> CommandSpec {
        CommandSpec {
            plugin: "Example".into(),
            name: name.into(),
            description: "Exact source description".into(),
            input: InputType::BuiltinText,
            options: vec![],
            responses: [ResponseKind::LocalPanel].into_iter().collect(),
            async_completion: false,
            dynamic: false,
            services: BTreeSet::new(),
            subcommand_path: vec![],
        }
    }
    fn panel() -> Handler {
        Arc::new(|_| {
            Ok(Response::Local(LocalResponse::Panel(PanelTarget {
                plugin: "Example".into(),
                panel: None,
            })))
        })
    }
    fn registry(definition: CommandSpec) -> Registry {
        let mut registry = Registry::new(definition.requirements(false));
        registry.register(definition, panel(), None).unwrap();
        registry
    }
    fn option(name: &str, kind: OptionKind) -> OptionSpec {
        OptionSpec {
            name: name.into(),
            description: "Source option description".into(),
            kind,
            required: false,
            choices: vec![],
            options: vec![],
            default: None,
        }
    }
    #[test]
    fn unsupported_shapes_never_register_or_become_visible() {
        let mut definition = spec("toggle");
        definition
            .options
            .push(option("value", OptionKind::Boolean));
        let mut registry = Registry::new(spec("toggle").requirements(false));
        assert!(
            matches!(registry.register(definition, panel(), None), Err(CommandError::MissingCapabilities(missing)) if missing.contains(&Capability::Argument(OptionKind::Boolean)))
        );
        assert_eq!(registry.visible(&Context::default(), &|_| true).count(), 0);
        assert!(
            Registry::default()
                .register(spec("panel"), panel(), None)
                .is_err()
        );
    }
    #[test]
    fn names_use_native_ascii_folding_longest_match_and_boundaries() {
        let mut registry = registry(spec("tags"));
        registry.register(spec("tags list"), panel(), None).unwrap();
        let matched = registry.match_name("  /TAGS LIST  extra", true).unwrap();
        assert_eq!(matched.command.spec.name, "tags list");
        assert_eq!(matched.tail, "  extra");
        assert_eq!(matched.matched_bytes, "  /TAGS LIST".len());
        assert!(registry.match_name("tags", true).is_none());
        assert!(registry.match_name("/tags", false).is_none());
        assert!(registry.match_name("/tags-extra", true).is_none());
        assert!(registry.register(spec("TAGS"), panel(), None).is_err());
    }
    #[test]
    fn typed_defaults_are_applied_and_values_never_coerced() {
        let mut definition = spec("toggle");
        let mut value = option("value", OptionKind::Boolean);
        value.default = Some(ArgumentValue::Boolean(false));
        definition.options.push(value);
        let mut registry = Registry::new(definition.requirements(false));
        let id = registry
            .register(
                definition,
                Arc::new(|invocation| {
                    assert_eq!(
                        invocation.arguments.get("value"),
                        Some(&ArgumentValue::Boolean(false))
                    );
                    panel()(invocation)
                }),
                None,
            )
            .unwrap();
        assert!(
            registry
                .execute(&id, Context::default(), Arguments::new(), true)
                .is_ok()
        );
        assert!(matches!(
            registry.execute(
                &id,
                Context::default(),
                [("value".into(), ArgumentValue::String("false".into()))].into(),
                true
            ),
            Err(CommandError::InvalidArgument { .. })
        ));
        assert!(matches!(
            registry.execute(
                &id,
                Context::default(),
                [("extra".into(), ArgumentValue::Boolean(false))].into(),
                true
            ),
            Err(CommandError::UnexpectedArgument(_))
        ));
    }
    #[test]
    fn raw_text_never_guesses_typed_options_or_sends_arguments() {
        let mut definition = spec("toggle");
        definition
            .options
            .push(option("value", OptionKind::Boolean));
        let registry = registry(definition);
        assert!(matches!(
            registry.execute_raw(
                &registry.match_name("/toggle false", true).unwrap(),
                Context::default(),
                true
            ),
            Err(CommandError::RawArgumentsUnsupported)
        ));
        let registry = self::registry(spec("panel"));
        assert!(
            registry
                .execute_raw(
                    &registry.match_name("/panel extra", true).unwrap(),
                    Context::default(),
                    true
                )
                .is_ok()
        );
    }
    #[test]
    fn predicates_and_disabled_preferences_rechecked_at_execution() {
        let definition = spec("panel");
        let mut registry = Registry::new(definition.requirements(true));
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let id = registry
            .register(
                definition,
                Arc::new(move |invocation| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    panel()(invocation)
                }),
                Some(Arc::new(|context| context.channel.is_some())),
            )
            .unwrap();
        assert_eq!(registry.visible(&Context::default(), &|_| true).count(), 0);
        assert_eq!(
            registry
                .execute(&id, Context::default(), Arguments::new(), true)
                .unwrap_err(),
            CommandError::Disabled
        );
        let context = Context {
            channel: Some(1),
            ..Context::default()
        };
        assert_eq!(
            registry
                .execute(&id, context.clone(), Arguments::new(), false)
                .unwrap_err(),
            CommandError::Disabled
        );
        assert!(
            registry
                .execute(&id, context, Arguments::new(), true)
                .is_ok()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn local_dispatch_cannot_turn_message_or_upload_into_send() {
        struct Host(AtomicUsize);
        impl LocalResponseHost for Host {
            fn respond(&self, _: &Context, _: LocalResponse) -> Result<(), CommandError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        let registry = registry(spec("panel"));
        let host = Host(AtomicUsize::new(0));
        assert!(matches!(
            registry.dispatch_local(
                Response::Message(MessageDraft {
                    content: "private".into(),
                    preserve_reply: true,
                    clear_reply_after_send: true
                }),
                &Context::default(),
                &host
            ),
            Err(CommandError::UnexpectedResponse(ResponseKind::MessageText))
        ));
        assert!(
            registry
                .dispatch_local(Response::UploadPrompt(vec![]), &Context::default(), &host)
                .is_err()
        );
        assert_eq!(host.0.load(Ordering::SeqCst), 0);
        registry
            .dispatch_local(
                Response::Local(LocalResponse::None),
                &Context::default(),
                &host,
            )
            .unwrap();
        assert_eq!(host.0.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn nested_arguments_and_required_choices_are_checked() {
        let mut count = option("count", OptionKind::Integer);
        count.required = true;
        count.choices.push(Choice {
            label: "One".into(),
            value: ArgumentValue::Integer(1),
        });
        let mut child = option("create", OptionKind::Subcommand);
        child.required = true;
        child.options.push(count);
        let schema = [child];
        assert!(matches!(
            validate_arguments(&schema, &mut Arguments::new()),
            Err(CommandError::MissingArgument(_))
        ));
        let nested = |name: &str, number| {
            [(
                "create".into(),
                ArgumentValue::Subcommand {
                    name: name.into(),
                    arguments: [("count".into(), ArgumentValue::Integer(number))].into(),
                },
            )]
            .into()
        };
        assert!(validate_arguments(&schema, &mut nested("create", 1)).is_ok());
        assert!(validate_arguments(&schema, &mut nested("different", 1)).is_err());
        assert!(validate_arguments(&schema, &mut nested("create", 2)).is_err());
    }
    #[test]
    fn output_contract_and_private_debug_and_namespace_are_enforced() {
        let definition = spec("panel");
        let mut registry = Registry::new(definition.requirements(false));
        let id = registry
            .register(
                definition,
                Arc::new(|_| {
                    Ok(Response::Local(LocalResponse::Text(
                        "private content".into(),
                    )))
                }),
                None,
            )
            .unwrap();
        assert!(matches!(
            registry.execute(&id, Context::default(), Arguments::new(), true),
            Err(CommandError::UnexpectedResponse(ResponseKind::LocalText))
        ));
        assert!(
            !format!("{:?}", ArgumentValue::String("private content".into()))
                .contains("private content")
        );
        assert!(
            !format!(
                "{:?}",
                Context {
                    channel: Some(123456789),
                    ..Context::default()
                }
            )
            .contains("123456789")
        );
        let mut invalid = spec("panel");
        invalid.plugin = "a:b".into();
        assert!(validate_spec(&invalid).is_err());
    }
    #[test]
    fn async_tasks_run_only_when_polled_and_validate_completed_response() {
        use std::task::{Context as TaskContext, Poll, Wake, Waker};
        struct NoWake;
        impl Wake for NoWake {
            fn wake(self: Arc<Self>) {}
        }
        let mut definition = spec("async");
        definition.async_completion = true;
        let mut registry = Registry::new(definition.requirements(false));
        let polls = Arc::new(AtomicUsize::new(0));
        let observed = polls.clone();
        let id = registry
            .register_async(
                definition,
                Arc::new(move |_| {
                    let observed = observed.clone();
                    Box::pin(async move {
                        observed.fetch_add(1, Ordering::SeqCst);
                        Ok(Response::Local(LocalResponse::Text(
                            "wrong response type".into(),
                        )))
                    })
                }),
                None,
            )
            .unwrap();
        assert!(
            registry
                .execute(&id, Context::default(), Arguments::new(), true)
                .is_err()
        );
        let Execution::Pending(mut task) = registry
            .begin(&id, Context::default(), Arguments::new(), true)
            .unwrap()
        else {
            panic!("expected a future")
        };
        assert_eq!(polls.load(Ordering::SeqCst), 0);
        let waker = Waker::from(Arc::new(NoWake));
        let mut context = TaskContext::from_waker(&waker);
        assert!(matches!(
            task.as_mut().poll(&mut context),
            Poll::Ready(Err(CommandError::UnexpectedResponse(
                ResponseKind::LocalText
            )))
        ));
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }
}
