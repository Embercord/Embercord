//! Exercise registered ordinary message actions without a client or network.
use super::*;
use crate::{context_menu::test_message_menu, plugin_settings::private_restart};
use embercord_features::message_logger::ChannelContext;

fn bind(account: NonZeroU64, workspace: [u32; 2]) -> Scope {
    let session =
        crate::config::with_logger_enabled(|_| history::bind_workspace(workspace, account))
            .unwrap();
    let scope = Scope {
        account,
        workspace,
        channel: NonZeroU64::new(17).unwrap(),
        session,
    };
    *OFFER.lock().unwrap() = Some(scope);
    scope
}

#[cfg(feature = "native-development-hooks")]
#[test]
fn retained_popup_expires_when_a_deleted_message_is_recreated() {
    private_restart::isolated(
        "message_logger_ui::menu_tests::retained_popup_expires_when_a_deleted_message_is_recreated",
        |restarted| {
            if restarted {
                assert!(!history::has_recorded());
                return;
            }
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            let mut profile = embercord_core::Profile::default();
            profile.preference_or_insert("MessageLogger", true);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            profile.save(&path).unwrap();
            assert!(context_menu::register_including_retained(
                "MessageLogger",
                menu
            ));
            let scope = bind(NonZeroU64::MIN, [2, 4]);
            crate::message_logger_rows::verify_retained_actions(scope, scope.session);
        },
    );
}

fn edit(scope: Scope, id: u64) -> MessageKey {
    let key = MessageKey::new(scope.channel.get(), id).unwrap();
    let event = |edited| {
        let mut data = serde_json::json!({
            "id": id.to_string(),
            "channel_id": scope.channel.to_string(),
            "author": {"id": "41"},
            "content": if edited { "later" } else { "earlier" },
            "timestamp": "2026-01-01T10:00:00Z"
        });
        if edited {
            data["edited_timestamp"] = "2026-01-01T10:01:00Z".into();
        }
        history::decode(&serde_json::to_vec(&data).unwrap()).unwrap()
    };
    let delivery = || {
        history::Delivery::begin(|| Some(scope.account))
            .unwrap()
            .finish(Some(scope.account))
            .unwrap()
    };
    history::accepted_create(delivery(), event(false));
    history::accepted_update(delivery(), event(true), None, ChannelContext::default());
    key
}

#[cfg(not(feature = "native-development-hooks"))]
fn check_ordinary_history_keys(scope: Scope, key: MessageKey, source: history::HistorySource) {
    use modal::PopupKey::{Down, Up};

    // The menu already supplied a first edit. Add enough distinct revisions
    // for the ordinary panel to cross a page boundary in both directions.
    let latest = history::TABS_PER_PAGE + 1;
    for i in 2..=latest {
        let data = serde_json::json!({
            "id": "2",
            "channel_id": scope.channel.to_string(),
            "author": {"id": "41"},
            "content": format!("edit {i}"),
            "edited_timestamp": format!("2026-01-01T10:{i:02}:00Z")
        });
        let delivery = history::Delivery::begin(|| Some(scope.account))
            .unwrap()
            .finish(Some(scope.account))
            .unwrap();
        let event = history::decode(&serde_json::to_vec(&data).unwrap()).unwrap();
        history::accepted_update(delivery, event, None, ChannelContext::default());
    }
    assert_eq!(source.latest_index(scope.session, key), Some(latest));
    assert!(scope.can_open(key, source));
    open_panel(scope, key, source);
    let id = modal::active_id().unwrap();
    assert!(history_panel(id));
    let next = || PENDING.lock().unwrap().take();
    let press = |direction, expected| {
        step_revision(id, direction);
        let Some(Request::Select { panel_id, index }) = next() else {
            panic!("missing revision selection")
        };
        assert_eq!((panel_id, index), (id, expected));
        select_tab(scope, panel_id, index);
        let panel = navigation_panel(id).unwrap();
        assert_eq!(panel.selected, Some(expected));
        history::revision(scope.session, key, source, panel.selected).unwrap()
    };
    step_revision(id, Down);
    assert!(next().is_none());
    step_revision(id, Up);
    step_revision(id, Up);
    assert!(matches!(next(), Some(Request::Select { panel_id, index })
        if panel_id == id && index == latest - 2));
    let click_tab = |panel_id: u64, index: usize| {
        let token = (panel_id << 32) | index as u64;
        // SAFETY: the tab callback only reads the registered scalar token.
        unsafe { select(&token, ptr::null(), ptr::null_mut(), ptr::null_mut()) };
    };
    click_tab(id, latest + 1);
    assert!(next().is_none());
    click_tab(id, 1);
    assert!(matches!(next(), Some(Request::Select { panel_id, index: 1 }) if panel_id == id));
    let history::HistorySource::Menu(entry) = source else {
        panic!("missing registered menu entry");
    };
    enqueue(Request::Clear(scope, key, entry));
    click_tab(id, 1);
    step_revision(id, Up);
    assert!(matches!(next(), Some(Request::Clear(..))));
    for i in (0..latest).rev() {
        let revision = press(Up, i);
        if i == 0 {
            assert_eq!(revision.start, 0);
            assert_eq!(revision.content, "earlier");
        }
    }
    step_revision(id, Up);
    assert!(next().is_none());
    for i in 1..=latest {
        let revision = press(Down, i);
        if i == latest {
            assert!(revision.start > 0);
            assert_eq!(revision.content, format!("edit {latest}"));
        }
    }
    *OFFER.lock().unwrap() = None;
    step_revision(id, Up);
    assert!(next().is_none());
    *OFFER.lock().unwrap() = Some(scope);
    step_revision(id, Up);
    let Some(Request::Select { panel_id, index }) = next() else {
        panic!("missing selection before close");
    };
    modal::close();
    open_panel(scope, key, source);
    let replacement = modal::active_id().unwrap();
    assert_ne!(id, replacement);
    click_tab(id, 1);
    assert!(next().is_none());
    select_tab(scope, panel_id, index);
    assert_eq!(navigation_panel(replacement).unwrap().selected, None);
    step_revision(id, Up);
    assert!(next().is_none());
    modal::close();
}

#[cfg(not(feature = "native-development-hooks"))]
#[test]
fn ordinary_guild_log_keeps_the_parent_when_clearing_an_unselected_thread() {
    use crate::message_actions::official_store::CachedChannel;
    private_restart::isolated(
        "message_logger_ui::menu_tests::ordinary_guild_log_keeps_the_parent_when_clearing_an_unselected_thread",
        |restarted| {
            if !restarted {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                let mut seed = embercord_core::Profile::default();
                seed.preference_or_insert("MessageLogger", true);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                seed.save(&path).unwrap();
            }
            if !cfg!(feature = "native-development-hooks") {
                // In Experimental the imported switch must survive without
                // granting any message menu access to the deferred logger.
                assert!(crate::config::snapshot().plugins["MessageLogger"].requested_enabled);
                assert!(crate::config::with_logger_enabled(|_| Some(())).is_none());
                assert!(crate::gpui::catalog_plugin("MessageLogger").is_none());
                assert!(!history::has_recorded());
                return;
            }
            let parent = bind(NonZeroU64::MIN, [7, 4]);
            let owner = MenuOwner {
                workspace: parent.workspace,
                account: parent.account,
                session: parent.session,
                window: Some(11),
            };
            MENU_OWNER.set(Some(owner));
            let thread = Scope {
                channel: NonZeroU64::new(21).unwrap(),
                ..parent
            };
            let item = || local_item_for(MenuChannel::Guild(thread.channel), |_| Some(11));
            assert!(item().is_none());
            if restarted {
                assert!(!history::has_recorded());
                return;
            }
            let a = edit(parent, 5);
            let b = edit(thread, 5);
            let c = edit(thread, 6);
            let source = history::HistorySource::OrdinaryMarker;
            let invoke = |cached| {
                let action = item().unwrap();
                assert_eq!(
                    action.test_description(),
                    ("vc-ml-clear-channel", "Clear Message Log", true)
                );
                action.test_local_history_action();
                let request = PENDING.lock().unwrap().take().unwrap();
                let target = request.menu_target().unwrap();
                assert_eq!(target, MenuChannel::Guild(thread.channel));
                let Request::ClearLog(clear) = request else {
                    panic!("expected local clear")
                };
                clear.apply(target.matches(cached).then_some(owner))
            };
            for other in [
                None,
                Some(CachedChannel::NotCached),
                Some(CachedChannel::Cached {
                    id: 21,
                    guild: None,
                }),
                Some(CachedChannel::Cached {
                    id: 21,
                    guild: Some(0),
                }),
                Some(CachedChannel::Cached {
                    id: parent.channel.get(),
                    guild: Some(3),
                }),
            ] {
                assert!(invoke(other).is_empty());
                assert!(source.available(parent.session, b));
            }
            let changed = invoke(Some(CachedChannel::Cached {
                id: 21,
                guild: Some(3),
            }));
            assert!(changed.len() == 2 && changed.contains(&b) && changed.contains(&c));
            assert!(item().is_none());
            assert!(source.available(parent.session, a));
            assert!(!source.available(parent.session, b));
            assert!(!source.available(parent.session, c));
            assert_eq!(retained_scope().unwrap().channel, parent.channel);
            assert!(local_item_for(MenuChannel::Guild(parent.channel), |_| Some(11)).is_some());
        },
    );
}

#[cfg(not(feature = "native-development-hooks"))]
#[test]
fn ordinary_private_menu_clears_only_the_clicked_conversation_from_friends() {
    private_restart::isolated(
        "message_logger_ui::menu_tests::ordinary_private_menu_clears_only_the_clicked_conversation_from_friends",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            let id = "MessageLogger";
            if !restarted {
                let mut seed = embercord_core::Profile::default();
                seed.preference_or_insert(id, true);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                seed.save(&path).unwrap();
            }
            if !cfg!(feature = "native-development-hooks") {
                // In Experimental the imported switch must survive without
                // granting any message menu access to the deferred logger.
                assert!(crate::config::snapshot().plugins["MessageLogger"].requested_enabled);
                assert!(crate::config::with_logger_enabled(|_| Some(())).is_none());
                assert!(crate::gpui::catalog_plugin("MessageLogger").is_none());
                assert!(!history::has_recorded());
                return;
            }
            let scope = bind(NonZeroU64::MIN, [2, 4]);
            let owner = MenuOwner {
                workspace: scope.workspace,
                account: scope.account,
                session: scope.session,
                window: Some(11),
            };
            let other = Scope {
                channel: NonZeroU64::new(18).unwrap(),
                ..scope
            };
            let item = |target| local_item_for(MenuChannel::Private(target), |_| Some(11));
            let pending = || PENDING.lock().unwrap().take();
            MENU_OWNER.set(Some(owner));
            assert!(item(scope.channel).is_none());
            if restarted {
                assert!(!history::has_recorded());
                return;
            }
            let a = edit(scope, 1);
            assert!(item(other.channel).is_none());
            let b = edit(other, 1);
            let c = edit(other, 2);
            let source = history::HistorySource::OrdinaryMarker;
            // Click the unselected channel. Both conversations have message 1.
            let stale = item(other.channel).unwrap();
            local_item_for(MenuChannel::Private(other.channel), |_| Some(12))
                .unwrap()
                .test_local_history_action();
            assert!(pending().is_none());
            MENU_OWNER.set(Some(MenuOwner {
                workspace: [3, 5],
                ..owner
            }));
            stale.test_local_history_action();
            assert!(pending().is_none());
            MENU_OWNER.set(Some(owner));
            item(other.channel).unwrap().test_local_history_action();
            let request = pending().expect("missing local clear");
            assert_eq!(
                request.menu_target(),
                Some(MenuChannel::Private(other.channel))
            );
            let Request::ClearLog(clear) = request else {
                panic!("wrong request")
            };
            assert!(
                clear
                    .apply(Some(MenuOwner {
                        window: Some(12),
                        ..owner
                    }))
                    .is_empty()
            );
            assert!(clear.apply(None).is_empty());
            assert!(source.available(scope.session, b));
            // No selected route on Friends. The clicked target remains authoritative.
            *OFFER.lock().unwrap() = None;
            let action = item(other.channel).unwrap();
            assert_eq!(
                action.test_description(),
                ("vc-ml-clear-channel", "Clear Message Log", true)
            );
            action.test_local_history_action();
            let Some(Request::ClearLog(clear)) = pending() else {
                panic!("missing Friends clear")
            };
            let changed = clear.apply(Some(owner));
            assert!(changed.len() == 2 && changed.contains(&b) && changed.contains(&c));
            assert!(source.available(scope.session, a));
            assert!(item(other.channel).is_none());
            assert!(!source.available(scope.session, b));
            assert!(!source.available(scope.session, c));
            let stale = item(scope.channel).unwrap();
            crate::gpui::test_plugin_switch(id, false);
            assert!(item(scope.channel).is_none());
            stale.test_local_history_action();
            assert!(pending().is_none());
            crate::gpui::test_plugin_switch(id, true);
            let fresh = bind(scope.account, scope.workspace);
            edit(fresh, 1);
            assert!(item(scope.channel).is_none());
            let next = MenuOwner {
                session: fresh.session,
                ..owner
            };
            MENU_OWNER.set(Some(next));
            item(scope.channel).unwrap().test_local_history_action();
            let Some(Request::ClearLog(clear)) = pending() else {
                panic!("missing fresh clear")
            };
            let replacement = bind(NonZeroU64::new(7).unwrap(), [4, 6]);
            edit(replacement, 1);
            assert!(clear.apply(Some(next)).is_empty());
            assert!(source.available(replacement.session, a));
        },
    );
}

#[test]
fn ordinary_history_menu_clears_only_the_selected_edit_and_retires_old_actions() {
    private_restart::isolated(
        "message_logger_ui::menu_tests::ordinary_history_menu_clears_only_the_selected_edit_and_retires_old_actions",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            let id = "MessageLogger";
            if !restarted {
                let mut seed = embercord_core::Profile::default();
                seed.preference_or_insert(id, true);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                seed.save(&path).unwrap();
            }
            if !cfg!(feature = "native-development-hooks") {
                // In Experimental the imported switch must survive without
                // granting any message menu access to the deferred logger.
                assert!(crate::config::snapshot().plugins["MessageLogger"].requested_enabled);
                assert!(crate::config::with_logger_enabled(|_| Some(())).is_none());
                assert!(crate::gpui::catalog_plugin("MessageLogger").is_none());
                assert!(!history::has_recorded());
                return;
            }
            assert!(context_menu::register(id, menu));
            let account = NonZeroU64::MIN;
            let scope = bind(account, [2, 4]);
            let actions = |id| test_message_menu(17, id);
            assert!(actions(2).is_empty());
            if restarted {
                assert!(!history::has_recorded());
                return;
            }
            let [a, b, c] = [1, 2, 3].map(|id| edit(scope, id));
            assert!(test_message_menu(18, 2).is_empty());
            assert!(actions(4).is_empty());
            let mut selected = actions(2);
            assert_eq!(
                selected
                    .iter()
                    .map(Contribution::test_description)
                    .collect::<Vec<_>>(),
                [
                    ("ml-history", "View Message History", false),
                    ("ml-remove-history", "Clear Message History", true),
                ]
            );
            let clear = selected.pop().unwrap();
            let retired = actions(2);
            selected.pop().unwrap().test_local_history_action();
            let pending = || PENDING.lock().unwrap().take();
            let open = pending().expect("missing local history request");
            assert!(accepts_message_request(&open, Some(scope)));
            let Request::Open(expected, key, source) = open else {
                panic!("unexpected local history request");
            };
            assert!(expected == scope && key == b);
            assert_eq!(
                history::revision(scope.session, b, source, Some(0))
                    .unwrap()
                    .content,
                "earlier"
            );
            assert_eq!(
                history::revision(scope.session, b, source, None)
                    .unwrap()
                    .content,
                "later"
            );
            #[cfg(not(feature = "native-development-hooks"))]
            check_ordinary_history_keys(scope, b, source);
            clear.test_local_history_action();
            let request = pending().expect("missing local clear request");
            assert!(!accepts_message_request(&request, None));
            let other = Scope {
                workspace: [7, 9],
                ..scope
            };
            assert!(!accepts_message_request(&request, Some(other)));
            assert!(accepts_message_request(&request, Some(scope)));
            let Request::Clear(expected, key, entry) = request else {
                panic!("unexpected local clear request");
            };
            assert!(expected == scope && key == b && entry.row == history::MenuRow::Ordinary);
            assert!(history::clear_from_menu(expected.session, key, entry));
            assert!(!accepts_message_request(&request, Some(scope)));
            assert!(!accepts_message_request(&open, Some(scope)));
            assert!(actions(2).is_empty());
            // Same account, channel, message and row type. Only the history
            // changed. A response to the old menu must not touch the new edit.
            let event = serde_json::json!({
                "id": "2",
                "channel_id": "17",
                "author": {"id": "41"},
                "content": "fresh edit",
                "edited_timestamp": "2026-01-01T10:11:00Z"
            });
            let delivery = history::Delivery::begin(|| Some(account))
                .unwrap()
                .finish(Some(account))
                .unwrap();
            let event = history::decode(&serde_json::to_vec(&event).unwrap()).unwrap();
            history::accepted_update(delivery, event, None, ChannelContext::default());
            assert_eq!(actions(2).len(), 2);
            for action in retired {
                action.test_local_history_action();
                assert!(pending().is_none());
            }
            assert!(!accepts_message_request(&request, Some(scope)));
            assert!(!accepts_message_request(&open, Some(scope)));
            assert!(history::revision(scope.session, b, source, None).is_none());
            assert!(!history::clear_from_menu(expected.session, key, entry));
            let fresh = history::MenuRow::Ordinary.entry(scope.session, b).unwrap();
            let new_source = history::HistorySource::Menu(fresh);
            assert_eq!(
                history::revision(scope.session, b, new_source, None)
                    .unwrap()
                    .content,
                "fresh edit"
            );
            assert!(history::clear_from_menu(scope.session, b, fresh));
            for key in [a, c] {
                assert!(history::HistorySource::OrdinaryMarker.available(scope.session, key));
            }
            let old = actions(1).pop().unwrap();
            crate::gpui::test_plugin_switch(id, false);
            assert!(actions(1).is_empty());
            crate::gpui::test_plugin_switch(id, true);
            let rebound = bind(account, scope.workspace);
            assert_ne!(scope.session, rebound.session);
            edit(rebound, 1);
            old.test_local_history_action();
            assert!(pending().is_none());
            assert!(history::HistorySource::OrdinaryMarker.available(rebound.session, a));
            let old = actions(1).pop().unwrap();
            let new_account = bind(NonZeroU64::new(7).unwrap(), [3, 5]);
            edit(new_account, 1);
            old.test_local_history_action();
            assert!(pending().is_none());
            assert!(history::HistorySource::OrdinaryMarker.available(new_account.session, a));
        },
    );
}
