//! Current reply/edit consumer assembled from independently proved native services.
//! Preparation publishes nothing. Row-event attachment is a separate required capability.
use serde::{Deserialize, Serialize};
use super::{official_locators, official_scope, official_store, operations};
use crate::{
    composer_lifecycle_locators::{self, LifecycleFacts},
    context_menu_official_locators::{ContributionMetadata, Metadata as MenuMetadata},
    message::{self, PreparedFacts},
    message_events::Context64,
    message_policy_official::{self, PolicyPrepared},
    no_reply_mention::ReplyStore,
    reference_scan::ReferenceScan,
};
use embercord_features::message_click_actions::{self as feature, Action};
use operations::{OperationError, OperationResult};
use std::{cell::Cell, ffi::c_void};

/// The caller holds the typed native pane lease and the validated composer field offset.
unsafe fn primary_model(
    pane: *mut c_void,
    model_offset: usize,
) -> Option<crate::native_entities::RawEntity> {
    let model = unsafe {
        pane.cast::<u8>()
            .add(model_offset)
            .cast::<crate::native_entities::RawEntity>()
    };
    (unsafe { model.cast::<u32>().read_unaligned() } != 0)
        .then(|| unsafe { model.read_unaligned() })
}

pub(crate) type MentionPolicy<'a> = dyn Fn(u64, u64, &dyn ReplyStore, bool) -> Option<bool> + 'a;

#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "message_click_delete.rs"]
mod deletion;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    pub(crate) window_identity: crate::composer_lifecycle::WindowIdentity,
    scope: official_scope::Prepared,
    store: official_store::Prepared,
    facts: PreparedFacts,
    content: message::Prepared,
    policy: PolicyPrepared,
    operations: operations::Functions,
    owner: operations::OwnerContract,
    #[cfg(all(windows, target_arch = "x86_64"))]
    user_install: Option<message::UserInstallOwner>,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    logger_window: Option<crate::message_logger_window::Reader>,
}
struct Request {
    id: u64,
    channel: u64,
    action: Action,
    content: Option<String>,
    reply: Option<message::ReplyPolicy>,
    // Keep an independent owner through dispatch; the Store borrow has already ended.
    _message: operations::OwnedMessage,
}

/// No addresses are invoked or published. Generic composer Search is deliberately separate:
/// this consumer creates an editor under the exact typed ChatPane lease.
pub(crate) fn prepare_scanned(
    scan: &ReferenceScan<'_, '_>,
    menu: &MenuMetadata,
    contribution: &ContributionMetadata,
) -> Result<Prepared, String> {
    let reply = official_locators::locate_scanned(scan, menu, contribution)?;
    prepare_from_reply_scanned(scan, menu, contribution, &reply)
}

/// Share one independently located Reply contract with the current row-event preparation.
pub(crate) fn prepare_from_reply_scanned(
    scan: &ReferenceScan<'_, '_>,
    menu: &MenuMetadata,
    contribution: &ContributionMetadata,
    reply: &official_locators::Metadata,
) -> Result<Prepared, String> {
    let operations = operations::Functions::prepare_official(scan, reply)?;
    let editor = operations
        .subscription_metadata()
        .ok_or("current operations editor subscription unavailable")?;
    let lifecycle_facts = LifecycleFacts {
        weak_drop: reply.context.weak_drop,
        update: reply.context.update,
        downgrade: reply.context.weak_clone,
        upgrade: reply.context.upgrade,
    };
    let lifecycle = composer_lifecycle_locators::locate_from_facts(scan, lifecycle_facts, &editor)?;
    let scope = official_scope::prepare(
        &reply.context,
        reply.chat_pane_type,
        &lifecycle,
        lifecycle_facts,
    )?;
    let owner = operations.prepare_owner(lifecycle.entity_map_weak)?;
    let store = official_store::prepare_messages_scanned(scan, menu, reply)?;
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let logger_window = if crate::message_logger_window::requested() {
        Some(crate::message_logger_window::Reader::prepare(scan, &store)?)
    } else {
        None
    };
    let facts = message::prepare_official_facts_scanned(scan, &contribution.selected, reply)?;
    #[cfg(all(windows, target_arch = "x86_64"))]
    let user_install = {
        #[cfg(feature = "native-development-hooks")]
        let history = crate::message_logger_background::requested();
        #[cfg(not(feature = "native-development-hooks"))]
        let history = crate::config::active_profile("MessageLogger").is_some();
        if operations.current_delete_available() || history {
            facts
                .prepare_user_install(scan)
                .inspect_err(|error| {
                    log::warn!("Official user-install ownership unavailable: {error}");
                })
                .ok()
        } else {
            None
        }
    };
    let content = message::prepare_official_scanned(scan, &contribution.selected)?;
    let content_metadata = content
        .official_metadata()
        .ok_or("current content profile unavailable")?;
    let facts_metadata = facts.official_metadata();
    official_locators::paired_drop(scan, reply.snapshot.drop, content_metadata.message_drop)?;
    if content_metadata.message_clone != reply.snapshot.clone
        || facts_metadata.snapshot.clone != reply.snapshot.clone
        || facts_metadata.snapshot.drop != reply.snapshot.drop
        || facts_metadata.snapshot.bytes != reply.snapshot.bytes
    {
        return Err("current operation/content/policy Message owners disagree".into());
    }
    let policy = message_policy_official::prepare_scanned(scan, store.metadata(), reply)?;
    Ok(Prepared {
        window_identity: crate::composer_lifecycle::WindowIdentity::new(&lifecycle),
        scope,
        store,
        facts,
        content,
        policy,
        operations,
        owner,
        #[cfg(all(windows, target_arch = "x86_64"))]
        user_install,
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        logger_window,
    })
}

impl Prepared {
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(crate) fn assert_ordinary_click_services(&self) {
        assert!(self.current_delete_available());
        assert!(self.user_install.is_some());
        let permissions = self.policy.metadata().cached_permissions.unwrap();
        assert_eq!(permissions.manage_messages, Some(1 << 13));
    }

    pub(crate) fn current_delete_available(&self) -> bool {
        #[cfg(all(windows, target_arch = "x86_64"))]
        return self.operations.current_delete_available();
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        false
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn quote_projection(
        &self,
        scan: &ReferenceScan<'_, '_>,
    ) -> Option<(crate::valid_reply::cache::Projection, crate::valid_reply::render::Renderer)> {
        let messages = self.store.message_metadata()?;
        Some((
            crate::valid_reply::cache::Projection::locate(scan, messages)?,
            crate::valid_reply::render::Renderer::locate(scan, messages)?,
        ))
    }

    /// # Safety
    /// The current Workspace reader lends its Store without a nested lease.
    #[cfg(target_arch = "x86_64")]
    pub(crate) unsafe fn with_account_messages<T>(
        &self,
        arc: &official_store::BorrowedArcRef<'_>,
        read: impl for<'a> FnOnce(std::num::NonZeroU64, &official_store::Lease<'a>) -> Option<T>,
    ) -> Option<T> {
        unsafe {
            self.store.with_arc_read(arc, |lease| {
                read(self.policy.account(lease)?, lease)
            })?
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn server_info_store(&self) -> &official_store::Prepared {
        &self.store
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn account_reader(&self) -> message_policy_official::AccountReader {
        self.policy.account_reader()
    }

    /// # Safety
    /// Arc from the currently verified Workspace, outside any native Store lease.
    pub(crate) unsafe fn account(
        &self,
        arc: &official_store::BorrowedArcRef<'_>,
    ) -> Option<Option<std::num::NonZeroU64>> {
        unsafe {
            self.store
                .with_arc_read(arc, |lease| self.policy.account(lease))
        }
    }

    /// # Safety
    /// Borrowed from this Workspace's prepared reader with no outstanding
    /// Store lease. Check the clicked channel and account in the same read.
    pub(crate) unsafe fn menu_account(
        &self,
        arc: &official_store::BorrowedArcRef<'_>,
        target: Option<official_store::MenuChannel>,
    ) -> Option<std::num::NonZeroU64> {
        unsafe {
            self.store.with_arc_read(arc, |lease| {
                if let Some(target) = target
                    && !target.matches(lease.cached_channel(target.id().get()))
                {
                    return None;
                }
                self.policy.account(lease)
            })?
        }
    }

    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    pub(crate) fn logger_window_available(&self) -> bool {
        self.logger_window.is_some()
    }

    /// # Safety
    /// Arc from the currently verified Workspace, outside any native Store lease.
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    pub(crate) unsafe fn logger_window_edge(
        &self,
        arc: &official_store::BorrowedArcRef<'_>,
        account: std::num::NonZeroU64,
        key: embercord_features::message_logger::MessageKey,
        boundary: crate::message_logger_window::Boundary,
        filter_context: Option<&mut embercord_features::message_logger::ChannelContext>,
    ) -> Option<crate::message_logger_window::Edge> {
        let reader = self.logger_window.as_ref()?;
        unsafe {
            self.store.with_arc_read(arc, |lease| {
                if self.policy.account(lease) != Some(account) {
                    return None;
                }
                let edge = reader.check(lease, key, boundary)?;
                if edge == crate::message_logger_window::Edge::Terminal
                    && let Some(context) = filter_context
                {
                    *context = reader.filter_context(lease, key)?;
                }
                Some(edge)
            })
        }
        .flatten()
    }

    /// # Safety
    /// Arc from the currently verified Workspace, outside any native Store lease.
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    pub(crate) unsafe fn retained_delete_allowed(
        &self,
        arc: &official_store::BorrowedArcRef<'_>,
        scope: crate::message_logger_ui::Scope,
        guild: Option<u64>,
        metadata: embercord_features::message_logger::UpdateMetadata,
    ) -> bool {
        // SAFETY: the matching Workspace supplies its own clean Store's retained Arc.
        unsafe {
            self.store.with_arc_read(arc, |lease| {
                if self.policy.account(lease) != Some(scope.account) {
                    return false;
                }
                deletion::authorize_retained(scope.account, guild, metadata, |id| {
                    self.policy
                        .can_manage_messages(lease, scope.channel.get(), id)
                })
            })
        }
        .unwrap_or(false)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn message_reader(&self) -> Option<official_store::MessageReader> {
        self.store.message_reader()
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn channel_context_reader(
        &self,
        scan: &ReferenceScan<'_, '_>,
    ) -> Result<official_store::ChannelContextReader, String> {
        self.store.channel_context_reader(scan)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn deletion_facts(
        &self,
        scan: &ReferenceScan<'_, '_>,
    ) -> Result<message::DeletionFacts, String> {
        self.facts.prepare_deletion(scan, self.user_install)
    }

    /// # Safety
    /// The current Workspace draft reader lends its exact Store Arc outside other leases.
    #[cfg(feature = "native-development-hooks")]
    pub(crate) unsafe fn guild_thread_facts(
        &self,
        arc: &official_store::BorrowedArcRef<'_>,
        parent: u64,
        guild: u64,
    ) -> Option<message_policy_official::ThreadPolicyFacts> {
        unsafe {
            self.store
                .with_arc_read(arc, |lease| self.policy.thread_facts(lease, parent, guild))
        }?
    }

    /// # Safety
    /// The Workspace draft reader lends its matching Store Arc after the getter and its
    /// native guards have returned. Never enter this read under another Store lease.
    pub(crate) unsafe fn guild_can_send(
        &self,
        arc: &official_store::BorrowedArcRef<'_>,
        channel: u64,
        guild: u64,
    ) -> Option<bool> {
        unsafe {
            self.store.with_arc_read(arc, |lease| {
                let policy = self.policy.copy(lease, channel)?;
                policy.guild.filter(|id| *id == guild)?;
                policy.can_send_messages
            })
        }?
    }

    pub(crate) fn prepare_composer_receiver(
        &self,
        scan: &ReferenceScan<'_, '_>,
        composer: &crate::command_runtime::official_locators::Composer,
        focus_state: crate::focus_locators::FocusState,
    ) -> Result<crate::composer_lifecycle::official::Prepared, String> {
        let contract = self
            .operations
            .official_contract()
            .ok_or("Current composer Context is unavailable")?;
        let editor = self
            .operations
            .subscription_metadata()
            .ok_or("Current composer subscription is unavailable")?;
        crate::composer_lifecycle::official::prepare(
            scan,
            contract.context,
            &editor,
            contract.owner_type,
            composer,
            self.operations.official_editor_focus(),
            focus_state,
            #[cfg(feature = "native-development-hooks")]
            self.operations.official_focus_handle(),
        )
    }

    /// Project the current primary model for comparison with the independently retained
    /// draw receiver. The returned bytes do not retain or authorize use of an Entity.
    /// # Safety
    /// Primary is a retained native ChatPane on the original Window/App UI thread.
    pub(crate) unsafe fn ordinary_main_model(
        &self,
        primary: &crate::native_entities::OwnedStrong,
        window: *mut c_void,
        app: *mut c_void,
        channel: u64,
        model_offset: usize,
    ) -> Option<crate::native_entities::RawEntity> {
        unsafe {
            self.scope
                .with_entity(primary.as_raw(), window, app, |pane| {
                    if pane.current_channel() != channel
                        || self.operations.editing_message(&self.owner, *pane.triple())
                            != Some(None)
                    {
                        return None;
                    }
                    primary_model(pane.triple()[0], model_offset)
                })
        }
        .flatten()
    }

    /// Project the main and optional active inline model from one typed lease for comparison.
    /// # Safety
    /// Primary is a retained native ChatPane on the original Window/App UI thread.
    pub(crate) unsafe fn ordinary_models(
        &self,
        primary: &crate::native_entities::OwnedStrong,
        window: *mut c_void,
        app: *mut c_void,
        channel: u64,
        model_offset: usize,
    ) -> Option<(
        crate::native_entities::RawEntity,
        Option<crate::native_entities::RawEntity>,
    )> {
        unsafe {
            self.scope
                .with_entity(primary.as_raw(), window, app, |pane| {
                    if pane.current_channel() != channel {
                        return None;
                    }
                    let inline = self.operations.editing_model(&self.owner, *pane.triple())?;
                    let main = primary_model(pane.triple()[0], model_offset)?;
                    if inline.is_some_and(|inline| main.rest != inline.rest || main == inline) {
                        return None;
                    }
                    Some((main, inline))
                })
        }
        .flatten()
    }

    /// The current Draft locator uses the same native typed editor and retained Store as
    /// message actions. Preparing the read does not publish an insertion receiver.
    pub(crate) fn prepare_workspace_draft(
        &self,
        scan: &ReferenceScan<'_, '_>,
        composer: &crate::command_runtime::official_locators::Composer,
    ) -> Result<crate::composer_draft::WorkspacePrepared, String> {
        let clear =
            crate::command_runtime::official_locators::composer_clear_target(scan, composer)?;
        let context = self
            .operations
            .official_contract()
            .ok_or("Current Draft editor Context is unavailable")?
            .context;
        let editor = self
            .operations
            .subscription_metadata()
            .ok_or("Current Draft editor type is unavailable")?;
        let draft = crate::composer_draft::prepare_scanned(
            scan,
            crate::composer_draft::locators::Seed {
                clear,
                entity_offset: composer.entity_offset,
                update: context.update,
                model_type: editor.editor_type,
            },
            &self.store,
        )?;
        crate::composer_draft::WorkspacePrepared::prepare(scan, draft)
    }

    /// Only call from the separately verified current row completed-click adapter.
    /// # Safety
    /// Context64, Window and App are the original current native callback borrows. No native
    /// entity, Store or Embercord mutex lease may be held by the caller. No pointer is retained.
    /// The mention policy may only inspect the supplied Store and owned configuration; it must
    /// not re-enter UI/entity updates, mutate native state or acquire another Store lease.
    pub(crate) unsafe fn perform_click(
        &self,
        context: &Context64,
        window: *mut c_void,
        app: *mut c_void,
        id: u64,
        state: &feature::State,
        options: feature::Options,
        click: feature::Click,
        mention: Option<&MentionPolicy<'_>>,
    ) -> Option<Result<OperationResult, OperationError>> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if id != 0
            && state.wants_delete(options.enable_delete_on_click)
            && self.operations.current_delete_available()
        {
            let guarded = crate::command_runtime::no_send_guard_status().0;
            #[cfg(feature = "native-development-hooks")]
            let record_only = guarded && crate::message_click_diagnostics::delete_fixture_enabled();
            #[cfg(not(feature = "native-development-hooks"))]
            let record_only = false;
            if !record_only && (guarded || !crate::input::backspace_owner_is_current()) {
                return Some(Ok(OperationResult::Ignored));
            }
            // SAFETY: the retained native row Context authorizes the same scoped
            // Store and rendered snapshot reads used by the accepted Reply path.
            return unsafe {
                self.scope.with_context(context, window, app, |pane| {
                    self.with_delete(pane, id, guarded)
                })
            };
        }
        if id == 0 || !state.may_handle_reply_edit(options, click) {
            return Some(Ok(OperationResult::Ignored));
        }
        unsafe {
            self.scope.with_context(context, window, app, |pane| {
                self.with_pane(pane, id, state, options, click, mention)
            })
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn with_delete(
        &self,
        pane: &mut official_scope::BorrowedPane<'_>,
        id: u64,
        guarded: bool,
    ) -> Result<OperationResult, OperationError> {
        let triple = *pane.triple();
        self.with_permission(pane, id, guarded, |channel, id| {
            if !crate::message_click_runtime::ordinary_delete_current()
                || !unsafe { same_channel(&triple, channel) }
            {
                return Ok(OperationResult::Ignored);
            }
            // SAFETY: the live pane lease covers this synchronous operation.
            unsafe { self.operations.request_current_delete(triple, channel, id) }
        })
    }

    /// Use the ordinary clicked row to compare its permission with the stock
    /// menu. No gesture is synthesized and the native operation is absent.
    /// # Safety
    /// Called only from the same verified row callback as perform_click.
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    pub(crate) unsafe fn review_permission(
        &self,
        context: &Context64,
        window: *mut c_void,
        app: *mut c_void,
        id: u64,
    ) -> Option<Result<OperationResult, OperationError>> {
        if id == 0
            || !crate::command_runtime::no_send_guard_status().0
            || !crate::message_click_diagnostics::review_requested()
        {
            return None;
        }
        unsafe {
            self.scope.with_context(context, window, app, |pane| {
                self.with_permission(pane, id, true, |_, _| Err(OperationError::Unavailable))
            })
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn with_permission(
        &self,
        pane: &mut official_scope::BorrowedPane<'_>,
        id: u64,
        guarded: bool,
        request: impl FnOnce(u64, u64) -> Result<OperationResult, OperationError>,
    ) -> Result<OperationResult, OperationError> {
        use crate::message_click_diagnostics::{Stage, record};
        record(Stage::ScopeEntered);
        let channel = pane.current_channel();
        let triple = *pane.triple();
        // SAFETY: the validated native pane lease lends Store for this synchronous read.
        // Only owned scalar policy for this exact canonical Message leaves that guard.
        let (author, permission) = unsafe {
            self.store.with_borrowed(&triple, |store| {
                record(Stage::StoreEntered);
                let policy = self.policy.copy(store, channel)?;
                store.with_message(channel, id, |raw, canonical| {
                    record(Stage::CanonicalFound);
                    if canonical.state != official_store::MessageState::Sent {
                        return None;
                    }
                    let author = self.facts.identity(raw, id)?.author;
                    let permission = deletion::authorize(
                        policy.self_user,
                        Some(author),
                        || {
                            policy.guild.and_then(|guild| {
                                self.policy.can_manage_messages(store, channel, guild)
                            })
                        },
                        || self.user_install?.read(raw),
                    );
                    Some((author, permission))
                })
            })
        }
        .flatten()
        .ok_or(OperationError::Unavailable)?;
        if !unsafe { same_channel(&triple, channel) } {
            return Err(OperationError::RenderedMessageChanged);
        }
        let Some(permission) = permission else {
            #[cfg(feature = "native-development-hooks")]
            if guarded {
                record(Stage::DeleteFixtureDenied);
            }
            record(Stage::ActionIgnored);
            return Ok(OperationResult::Ignored);
        };
        // SAFETY: the Store lease ended. The scoped pane provides an independently
        // owned rendered Message for this exact id, as it does for ordinary Reply.
        let rendered = unsafe { self.operations.snapshot_owned(&triple, id) }
            .ok_or(OperationError::RenderedMessageUnavailable)?;
        let raw = rendered.as_ptr();
        let layout = self.facts.official_metadata().identity;
        let visible = deletion::Row {
            channel: unsafe { raw.add(layout.channel_id).cast::<u64>().read_unaligned() },
            id,
            author: unsafe { self.facts.identity(raw, id) }
                .ok_or(OperationError::RenderedMessageChanged)?
                .author,
        };
        permission.finish(
            deletion::Row {
                channel,
                id,
                author,
            },
            visible,
            || unsafe { self.user_install.and_then(|lookup| lookup.read(raw)) },
            guarded,
            request,
        )
    }

    fn with_pane(
        &self,
        pane: &mut official_scope::BorrowedPane<'_>,
        id: u64,
        state: &feature::State,
        options: feature::Options,
        click: feature::Click,
        mention: Option<&MentionPolicy<'_>>,
    ) -> Result<OperationResult, OperationError> {
        use crate::message_click_diagnostics::{Stage, record};
        record(Stage::ScopeEntered);
        let channel = pane.current_channel();
        let triple = *pane.triple();
        // This distinct immutable Editing borrow is finished before acquiring Store.
        let editing = unsafe { self.operations.editing_message(&self.owner, triple) };
        let prepared = unsafe {
            self.store.with_borrowed(&triple, |store| {
                record(Stage::StoreEntered);
                store.with_message(channel, id, |raw, canonical| {
                    record(Stage::CanonicalFound);
                    Some(self.prepare_request(
                        store, raw, canonical, editing, state, options, click, mention,
                    ))
                })
            })
        }
        .ok_or(OperationError::Unavailable)?
        .ok_or(OperationError::MissingLiveMessage)??;
        let Some(request) = prepared else {
            record(Stage::ActionIgnored);
            return Ok(OperationResult::Ignored);
        };
        record(Stage::RequestPrepared);
        // Both native read guards and the Store owner have ended. Recheck the leased channel
        // before any action; the owned Message/content are the only surviving projections.
        if !unsafe { same_channel(&triple, request.channel) } || request.id != id {
            return Err(OperationError::RenderedMessageChanged);
        }
        // Explicit Reply is a service forwarder, so it does not establish that this message
        // still exists in the rendered pane. Reproduce the source snapshot precondition after
        // releasing Store, and keep both independent native owners alive through dispatch.
        // The current native editor opens from the rendered message. Verify
        // the retained text against the canonical copy before entering it.
        let rendered_edit = request.action == Action::Edit
            && self
                .operations
                .official_contract()
                .is_some_and(|c| c.snapshot.abi == official_locators::SnapshotAbi::ViewApp);
        let _rendered = if rendered_edit || matches!(request.action, Action::Reply { .. }) {
            let snapshot = unsafe { self.operations.snapshot_owned(&triple, id) }
                .ok_or(OperationError::RenderedMessageUnavailable)?;
            record(Stage::RenderedSnapshotFound);
            let raw = snapshot.as_ptr();
            let layout = self.facts.official_metadata().identity;
            let rendered_channel =
                unsafe { raw.add(layout.channel_id).cast::<u64>().read_unaligned() };
            if rendered_channel != request.channel {
                return Err(OperationError::RenderedMessageChanged);
            }
            if rendered_edit {
                let text = unsafe { self.content.copy_content(raw, id) }
                    .ok_or(OperationError::InvalidMessage)?;
                if Some(text.as_str()) != request.content.as_deref() {
                    return Err(OperationError::RenderedMessageChanged);
                }
            } else {
                let rendered = unsafe { self.facts.reply_policy(raw, id) }
                    .ok_or(OperationError::InvalidMessage)?;
                if Some(rendered) != request.reply {
                    return Err(OperationError::RenderedMessageChanged);
                }
            }
            Some(snapshot)
        } else {
            None
        };
        match request.action {
            Action::Reply {
                should_mention,
                show_mention_toggle,
            } => unsafe {
                self.operations
                    .request_reply(triple, id, should_mention, show_mention_toggle)
            },
            Action::Edit => unsafe {
                self.operations.start_current(
                    &self.owner,
                    triple,
                    id,
                    request
                        .content
                        .as_deref()
                        .ok_or(OperationError::InvalidMessage)?,
                )
            },
            Action::Delete | Action::DeleteLoggedMessage => {
                Err(OperationError::UnvalidatedDeleteSemantics)
            }
        }
    }

    fn prepare_request(
        &self,
        store: &official_store::Lease<'_>,
        raw: *const u8,
        canonical: official_store::CanonicalMessage,
        editing: Option<Option<u64>>,
        state: &feature::State,
        options: feature::Options,
        click: feature::Click,
        mention: Option<&MentionPolicy<'_>>,
    ) -> Result<Option<Request>, OperationError> {
        use crate::message_click_diagnostics::{Stage, record};
        let policy = self
            .policy
            .copy(store, canonical.channel)
            .ok_or(OperationError::Unavailable)?;
        record(Stage::PolicyCopied);
        // Source checks guild SEND_MESSAGES before both own-edit and other-author reply.
        // The current partial permission reader does not invent an allow result.
        if policy.guild.is_some() && policy.can_send_messages != Some(true) {
            record(Stage::GuildPermissionUnknown);
            return Err(OperationError::Unavailable);
        }
        let identity = unsafe { self.facts.identity(raw, canonical.id) }
            .ok_or(OperationError::InvalidMessage)?;
        let mut reply_policy = None;
        let target = if identity.author == policy.self_user {
            let editing = editing.ok_or(OperationError::Unavailable)?;
            feature::ReplyEditTarget::Own {
                sent: canonical.state == official_store::MessageState::Sent,
                editing: editing == Some(canonical.id),
            }
        } else {
            let reply = unsafe { self.facts.reply_policy(raw, canonical.id) }
                .ok_or(OperationError::InvalidMessage)?;
            reply_policy = Some(reply);
            feature::ReplyEditTarget::Other {
                replyable: super::REPLYABLE.contains(&reply.kind),
                ephemeral: reply.flags & EPHEMERAL != 0,
            }
        };
        let mention_known = Cell::new(true);
        let mention_fn = |shift| match mention
            .and_then(|read| read(identity.author, canonical.channel, store, shift))
        {
            Some(value) => value,
            None => {
                mention_known.set(false);
                false
            }
        };
        let action = state.reply_edit(
            options,
            target,
            feature::ReplyEditChannel {
                is_guild: policy.guild.is_some(),
                can_send_messages: policy.guild.is_none() || policy.can_send_messages == Some(true),
            },
            click,
            mention.map(|_| &mention_fn as &dyn Fn(bool) -> bool),
        );
        let Some(action) = action else {
            return Ok(None);
        };
        if matches!(action, Action::Reply { .. }) && !mention_known.get() {
            return Err(OperationError::Unavailable);
        }
        let content = if action == Action::Edit {
            Some(
                unsafe { self.content.copy_content(raw, canonical.id) }
                    .ok_or(OperationError::InvalidMessage)?,
            )
        } else {
            None
        };
        let message =
            unsafe { self.operations.clone_owned(raw) }.ok_or(OperationError::InvalidMessage)?;
        Ok(Some(Request {
            id: canonical.id,
            channel: canonical.channel,
            action,
            content,
            reply: reply_policy,
            _message: message,
        }))
    }
}

// Public Discord MessageFlags.EPHEMERAL. Keep this source policy independent of native offsets.
const EPHEMERAL: u64 = 1 << 6;

/// Same source-owned ChatPane tag/channel fields as the current snapshot and typed scope.
/// Check the active tag before reading channel bytes, which may be inactive in another variant.
unsafe fn same_channel(triple: &[*mut c_void; 3], expected: u64) -> bool {
    let view = triple[0].cast::<u8>();
    !view.is_null()
        && expected != 0
        && unsafe { view.cast::<u32>().read_unaligned() } == 1
        && unsafe { view.add(8).cast::<u64>().read_unaligned() } == expected
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{mem::MaybeUninit, ptr};

    #[test]
    #[ignore = "requires explicit EMBERCORD_OFFLINE_PHOENIX current public executable"]
    fn independent_reply_sources_use_the_same_signed_ui() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let seed = crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
            .unwrap();
        let reply = official_locators::locate_scanned(&scan, &menu, &seed).unwrap();
        let facts = message::prepare_official_facts_scanned(&scan, &seed.selected, &reply);
        let store = official_store::prepare_scanned(&scan, &reply);
        let mut errors = Vec::new();
        macro_rules! check {
            ($label:literal,$value:expr) => {
                if let Err(error) = $value {
                    errors.push(format!("{}: {}", $label, error));
                }
            };
        }
        check!("store", store.as_ref());
        #[cfg(all(windows, target_arch = "x86_64"))]
        check!(
            "edited label",
            crate::message_logger_edited_marker::prepare(&scan)
        );
        check!(
            "secondary button",
            crate::pin_dms::header::Secondary::prepare(&scan).ok_or("unresolved")
        );
        let ops = operations::Functions::prepare_official(&scan, &reply).unwrap();
        let editor = ops.subscription_metadata().unwrap();
        let render = composer_lifecycle_locators::locate_mounted_render(&scan, editor.editor_type);
        let frame = composer_lifecycle_locators::locate_draw_frame(&scan);
        check!("mounted editor", render.as_ref());
        check!("draw frame", frame.as_ref());
        if let (Ok(render), Ok(frame)) = (render, frame) {
            check!(
                "retained editor",
                composer_lifecycle_locators::retained::locate(
                    &scan,
                    render,
                    frame,
                    reply.context.weak_clone,
                    reply.context.weak_drop
                )
            );
        }
        check!(
            "assembled Reply",
            prepare_from_reply_scanned(&scan, &menu, &seed, &reply)
        );
        let gpui = phoenix_sigs::desktop::gpui(file.image()).unwrap();
        let layout = phoenix_sigs::desktop::gpui_layouts(file.image(), &gpui).unwrap();
        check!(
            "row",
            crate::message_events::prepare_current_scanned(
                &scan,
                &gpui,
                &layout.div,
                &menu,
                &reply
            )
        );
        check!(
            "message creation",
            crate::gateway_dispatch_locators::locate_gateway_create(&scan)
        );
        check!("facts", facts.as_ref());
        check!(
            "delete availability",
            official_locators::locate_delete(&scan, &reply)
        );
        if let Ok(facts) = facts {
            check!("message ownership", facts.prepare_user_install(&scan));
        }
        if let Ok(store) = store {
            check!(
                "cached message",
                official_store::messages::locate_scanned(&scan, &menu, &reply, store.metadata())
            );
            check!(
                "policy",
                message_policy_official::prepare_scanned(&scan, store.metadata(), &reply)
            );
        }
        assert!(errors.is_empty(), "changed dependencies {errors:?}");
    }
    #[test]
    #[ignore = "requires explicit EMBERCORD_OFFLINE_PHOENIX current public executable"]
    fn current_reply_edit_prepares_without_native_calls_or_publication() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX")
            .expect("explicit immutable public executable");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let contribution =
            crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                .unwrap();
        let reply = official_locators::locate_scanned(&scan, &menu, &contribution).unwrap();
        let prepared = prepare_from_reply_scanned(&scan, &menu, &contribution, &reply).unwrap();
        let contract = prepared.operations.official_contract().unwrap();
        assert_eq!(contract.snapshot.bytes, official_locators::MESSAGE_BYTES);
        assert_eq!(contract.snapshot.align, 16);
        assert!(prepared.store.message_metadata().is_some());
        assert!(prepared.policy.metadata().cached_permissions.is_some());
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            let delete = official_locators::locate_delete(&scan, &reply)
                .expect("signed ordinary Delete contract");
            let base = scan.pdata.unwrap().0;
            #[cfg(feature = "native-development-hooks")]
            crate::message_logger_window::Reader::prepare(&scan, &prepared.store)
                .expect("signed message window edge contract");
            let expected = match reply.snapshot.abi {
                official_locators::SnapshotAbi::Tuple => (
                    official_locators::DeleteAbi::Explicit,
                    0x6cbc338,
                    0x676a2f6,
                    0x6f3dd20,
                ),
                official_locators::SnapshotAbi::ViewApp => (
                    official_locators::DeleteAbi::Tuple,
                    0x6172bc8,
                    0x5eea07d,
                    0x6573a80,
                ),
            };
            assert_eq!(
                (
                    delete.abi,
                    delete.wrapper - base,
                    delete.getter - base,
                    delete.entry - base
                ),
                expected
            );
            assert!(
                prepared.current_delete_available(),
                "signed ordinary Delete contract"
            );
            prepared.assert_ordinary_click_services();
            #[cfg(feature = "native-development-hooks")]
            assert_eq!(
                prepared
                    .policy
                    .metadata()
                    .cached_permissions
                    .unwrap()
                    .create_threads,
                Some(0x1800000000)
            );
            let lookup = message::official_facts_locators::locate_user_install_lookup(
                &scan,
                prepared.facts.official_metadata(),
            )
            .expect("canonical Message user-install key and lookup");
            use message::official_facts_locators::UserInstallLookup;
            assert_eq!(
                lookup,
                match reply.snapshot.abi {
                    official_locators::SnapshotAbi::Tuple =>
                        UserInstallLookup::Map(base + 0xc2fb4bc),
                    official_locators::SnapshotAbi::ViewApp =>
                        UserInstallLookup::Message(base + 0xeb06271),
                }
            );
        }
        phoenix_sigs::desktop::release_call_index();
        println!(
            "current reply/edit services prepare together; no native calls, publication or row hook"
        );
    }

    #[test]
    #[ignore = "requires explicit EMBERCORD_OFFLINE_PHOENIX current public executable"]
    fn current_composer_primitives_join_independent_command_and_message_profiles() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX")
            .expect("explicit immutable public executable");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let contribution =
            crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                .unwrap();
        let actions = prepare_scanned(&scan, &menu, &contribution).unwrap();
        let command = crate::command_runtime::official_locators::locate_scanned(&scan)
            .unwrap()
            .composer;
        let clear =
            crate::command_runtime::official_locators::composer_clear_target(&scan, &command)
                .unwrap();
        let contract = actions.operations.official_contract().unwrap();
        let facts = LifecycleFacts {
            weak_drop: contract.context.weak_drop,
            update: contract.context.update,
            downgrade: contract.context.weak_clone,
            upgrade: contract.context.upgrade,
        };
        let editor = actions.operations.subscription_metadata().unwrap();
        let life = composer_lifecycle_locators::locate_from_facts(&scan, facts, &editor).unwrap();
        // Include current domain/Search preparation without publishing a receiver or inserter.
        let full_life =
            crate::composer_lifecycle::prepare_from_facts(&scan, facts, &editor).unwrap();
        assert_ne!(full_life.window_id_metadata(), 0);
        let insertion = crate::composer_insertion_locators::Prepared::prepare(
            &scan,
            crate::composer_insertion_locators::Seed {
                clear,
                entity_read: command.entity_read,
                text_pointer: command.text_pointer_offset,
                text_length: command.text_length_offset,
            },
            &life,
            &contract.context,
        )
        .unwrap();
        let insertion_metadata = insertion.metadata();
        let draft = crate::composer_draft::prepare_scanned(
            &scan,
            crate::composer_draft::locators::Seed {
                clear,
                entity_offset: command.entity_offset,
                update: insertion_metadata.update,
                model_type: insertion_metadata.model_type,
            },
            &actions.store,
        )
        .unwrap();
        assert_eq!(
            draft.metadata().store_owner_get,
            actions.store.metadata().owner_get
        );
        assert!(!crate::composer_service::insertion_available());
        phoenix_sigs::desktop::release_call_index();
        println!(
            "current composer insertion, Draft, lifecycle and Search join; no native calls or receiver publication"
        );
    }

    #[test]
    fn fresh_channel_refuses_changed_owner_and_inactive_payload() {
        let mut view = [MaybeUninit::<u8>::uninit(); 16];
        let pointer = view.as_mut_ptr().cast::<u8>();
        let triple = [pointer.cast(), ptr::null_mut(), ptr::null_mut()];
        unsafe {
            pointer.cast::<u32>().write_unaligned(0);
        }
        assert!(!unsafe { same_channel(&triple, 17) });
        unsafe {
            pointer.cast::<u32>().write_unaligned(1);
            pointer.add(8).cast::<u64>().write_unaligned(17);
        }
        assert!(unsafe { same_channel(&triple, 17) });
        unsafe {
            pointer.add(8).cast::<u64>().write_unaligned(29);
        }
        assert!(!unsafe { same_channel(&triple, 17) });
    }
}

