use super::*;
use crate::dynamic_image_modal::Dimensions as ViewerDimensions;
use embercord_features::server_info::{GuildMark, RelationshipKind};
use std::collections::BTreeMap;

const CHOSEN_GUILD: u64 = 10;
const OTHER_GUILD: u64 = 20;
const OWNER: u64 = 30;
const PARENT: Parent = Parent {
    window: 40,
    generation: 1,
};
const REPLACEMENT: Parent = Parent {
    generation: 2,
    ..PARENT
};
const FRIENDS: Tab = Tab::Relationships(RelationshipKind::Friends);

fn snapshot<T>(guild: u64, revision: u64, data: T) -> StoreSnapshot<u64, T> {
    StoreSnapshot {
        guild,
        revision,
        data,
    }
}

fn guild(banner: &str) -> Guild<u64, String> {
    Guild {
        name: "Synthetic guild".into(),
        description: Some("Fixture description".into()),
        icon: Some("fixture-guild-icon-512".into()),
        banner: Some(banner.into()),
        owner: OWNER,
        created_at_ms: 1_500_000_000_000,
        joined_at_ms: None,
        vanity_code: Some("fixture".into()),
        preferred_locale: None,
        verification_level: 4,
        boost_count: None,
        boost_tier: None,
        channel_count_with_null_category: Some(4),
        role_count_with_everyone: 2,
    }
}

fn action(surface: MenuSurface, guild: u64) -> Action {
    menu_action(surface, true, Some(guild)).unwrap()
}

fn mount(adapter: &mut ServerInfoModal, viewer: &mut DynamicImageModal) -> Opened {
    adapter
        .activate(
            action(MenuSurface::GuildContext, CHOSEN_GUILD),
            PARENT,
            viewer,
        )
        .unwrap()
        .modal
}

#[test]
fn menu_and_header_actions_open_their_exact_guild_and_begin_on_info() {
    assert!(menu_action(MenuSurface::GuildContext, false, Some(CHOSEN_GUILD)).is_none());
    assert!(menu_action(MenuSurface::GuildHeader, true, None).is_none());
    let mut adapter = ServerInfoModal::default();
    let mut viewer = DynamicImageModal::default();

    for (surface, choice, parent, icon) in [
        (MenuSurface::GuildContext, CHOSEN_GUILD, PARENT, false),
        (MenuSurface::GuildHeader, OTHER_GUILD, REPLACEMENT, true),
    ] {
        let action = action(surface, choice);
        let item = action.item();
        assert_eq!(
            (item.id, item.label, item.show_info_icon),
            ("vc-server-info", "Server Info", icon)
        );
        let opened = adapter.activate(action, parent, &mut viewer).unwrap().modal;
        assert_eq!(opened.selection().guild(), &choice);
        let wrong = if choice == CHOSEN_GUILD {
            OTHER_GUILD
        } else {
            CHOSEN_GUILD
        };
        assert!(!adapter.accept_guild(&opened, snapshot(wrong, 1, guild("fixture-banner"))));
        assert!(adapter.model().header(opened.selection()).is_none());
        assert!(adapter.accept_guild(&opened, snapshot(choice, 1, guild("fixture-banner"))));
        let header = adapter.model().header(opened.selection()).unwrap();
        assert_eq!(header.name, "Synthetic guild");
        assert_eq!(header.description, Some("Fixture description"));
        assert!(matches!(header.mark, GuildMark::Icon(icon) if icon == "fixture-guild-icon-512"));
        let details = adapter.model().details(opened.selection()).unwrap();
        assert_eq!(details.verification, "Highest");
        assert_eq!((details.channels, details.roles), (Some(3), 1));
        assert_eq!(
            details.vanity_link_text.as_deref(),
            Some("discord.gg/fixture")
        );
    }
}

#[test]
fn images_use_current_tab_and_handoff_to_the_shared_viewer() {
    let mut adapter = ServerInfoModal::default();
    let mut viewer = DynamicImageModal::default();
    let opened = mount(&mut adapter, &mut viewer);
    assert!(adapter.accept_guild(
        &opened,
        snapshot(CHOSEN_GUILD, 1, guild("fixture-banner?size=256")),
    ));

    let banner = adapter
        .open_image(&opened, ImageKind::Banner, &mut viewer)
        .unwrap();
    assert_eq!(banner.replaces, None);
    assert_eq!(
        banner.image.size,
        RequestedSize::new(Some(1024), None).unwrap()
    );
    assert_eq!(banner.image.source, "fixture-banner?size=1024");
    assert_eq!(banner.image.original_source(), &banner.image.source);
    let intrinsic = ViewerDimensions::new(2400, 600).unwrap();
    assert_eq!(
        viewer.image_ready(&banner.ticket, intrinsic),
        ViewerDimensions::new(1024, 256)
    );
    assert_eq!(viewer.image_closed(&banner.ticket), Some(PARENT));

    let info_visit = adapter.select_tab(&opened, Tab::Info).unwrap();
    let owner = || {
        snapshot(
            CHOSEN_GUILD,
            1,
            Owner {
                user: OWNER,
                guild_avatar: Some("fixture-guild-avatar".into()),
                account_avatar: Some("fixture-account-avatar".into()),
            },
        )
    };
    assert!(adapter.accept_owner(&info_visit, 1, owner()));
    let avatar = adapter
        .open_image(&opened, ImageKind::OwnerAvatar, &mut viewer)
        .unwrap();
    assert_eq!(avatar.image.source, "fixture-guild-avatar");
    assert_eq!(
        avatar.image.size,
        RequestedSize::new(Some(512), Some(512)).unwrap()
    );
    assert_eq!(viewer.image_closed(&avatar.ticket), Some(PARENT));

    adapter.select_tab(&opened, FRIENDS).unwrap();
    assert!(adapter.model().details(opened.selection()).is_none());
    assert!(!adapter.accept_owner(&info_visit, 1, owner()));
    for kind in [ImageKind::Banner, ImageKind::OwnerAvatar] {
        assert!(adapter.open_image(&opened, kind, &mut viewer).is_none());
    }
    let icon = adapter
        .open_image(&opened, ImageKind::GuildIcon, &mut viewer)
        .unwrap();
    assert_eq!(icon.image.source, "fixture-guild-icon-512");
    assert_eq!(
        icon.image.size,
        RequestedSize::new(Some(512), Some(512)).unwrap()
    );
    assert_eq!(viewer.image_ready(&icon.ticket, intrinsic), None);
    assert_eq!(viewer.image_closed(&icon.ticket), Some(PARENT));
}

#[test]
fn reopening_same_guild_invalidates_the_old_parent_child_and_modal_actions() {
    let mut adapter = ServerInfoModal::default();
    let mut viewer = DynamicImageModal::default();
    for invalid in [
        Parent {
            window: 0,
            ..PARENT
        },
        Parent {
            generation: 0,
            ..PARENT
        },
    ] {
        assert!(
            adapter
                .activate(
                    action(MenuSurface::GuildHeader, CHOSEN_GUILD),
                    invalid,
                    &mut viewer
                )
                .is_none()
        );
    }
    let opened = mount(&mut adapter, &mut viewer);
    assert!(adapter.accept_guild(&opened, snapshot(CHOSEN_GUILD, 1, guild("old"))));
    let old_child = adapter
        .open_image(&opened, ImageKind::Banner, &mut viewer)
        .unwrap();

    assert!(
        adapter
            .activate(
                action(MenuSurface::GuildHeader, CHOSEN_GUILD),
                PARENT,
                &mut viewer
            )
            .is_none()
    );
    let current = adapter
        .activate(
            action(MenuSurface::GuildHeader, CHOSEN_GUILD),
            REPLACEMENT,
            &mut viewer,
        )
        .unwrap();
    assert_eq!(
        current.dismiss_previous_image,
        Some(old_child.ticket.clone())
    );
    assert!(
        adapter
            .activate(
                action(MenuSurface::GuildHeader, CHOSEN_GUILD),
                PARENT,
                &mut viewer
            )
            .is_none()
    );
    assert!(adapter.close(&opened, &mut viewer).is_none());
    assert!(
        adapter
            .open_image(&opened, ImageKind::Banner, &mut viewer)
            .is_none()
    );
    assert!(!adapter.accept_guild(&opened, snapshot(CHOSEN_GUILD, 2, guild("stale"))));
    assert!(adapter.select_tab(&opened, FRIENDS).is_none());
    assert_eq!(viewer.image_closed(&old_child.ticket), None);
    assert_eq!(
        viewer.image_ready(&old_child.ticket, ViewerDimensions::new(200, 100).unwrap()),
        None
    );

    let banner_source = "fixture-banner?size=256&other=1";
    assert!(adapter.accept_guild(
        &current.modal,
        snapshot(CHOSEN_GUILD, 1, guild(banner_source))
    ));
    let banner = adapter
        .open_image(&current.modal, ImageKind::Banner, &mut viewer)
        .unwrap();
    assert_eq!(banner.image.source, banner_source);
    let dismissal = adapter.close(&current.modal, &mut viewer).unwrap();
    assert_eq!(dismissal.dismiss_image, Some(banner.ticket.clone()));
    assert!(
        adapter
            .open_image(&current.modal, ImageKind::Banner, &mut viewer)
            .is_none()
    );
    assert_eq!(viewer.image_closed(&banner.ticket), None);
    let mut new_viewer = DynamicImageModal::default();
    assert!(
        adapter
            .activate(
                action(MenuSurface::GuildHeader, CHOSEN_GUILD),
                REPLACEMENT,
                &mut new_viewer
            )
            .is_none()
    );
}

#[test]
fn handoff_refuses_to_open_if_the_shared_viewer_has_another_parent() {
    let mut adapter = ServerInfoModal::default();
    let mut viewer = DynamicImageModal::default();
    let opened = mount(&mut adapter, &mut viewer);
    assert!(adapter.accept_guild(&opened, snapshot(CHOSEN_GUILD, 1, guild("fixture-banner"))));
    assert_eq!(viewer.mount_parent(REPLACEMENT), None);
    assert!(
        adapter
            .open_image(&opened, ImageKind::GuildIcon, &mut viewer)
            .is_none()
    );

    let unrelated = viewer
        .open(
            REPLACEMENT,
            ImageItem {
                source: "fixture-unrelated",
                original: None,
                size: RequestedSize::new(Some(512), Some(512)).unwrap(),
            },
        )
        .unwrap();
    let dismissal = adapter.close(&opened, &mut viewer).unwrap();
    assert_eq!(dismissal.dismiss_image, None);
    assert_eq!(viewer.image_closed(&unrelated.ticket), Some(REPLACEMENT));
}

fn relationships(
    kind: RelationshipKind,
    related_ids: &[u64],
    members: &[u64],
) -> Relationships<u64> {
    Relationships {
        kind,
        related_ids: related_ids.to_vec(),
        guild_members: members.iter().copied().collect(),
        statuses: BTreeMap::from([(52, "idle".into()), (61, String::new())]),
    }
}

#[test]
fn relationship_counts_and_rows_follow_observed_membership_and_keep_source_order() {
    let mut adapter = ServerInfoModal::default();
    let mut viewer = DynamicImageModal::default();
    let opened = mount(&mut adapter, &mut viewer);
    let friends = adapter.select_tab(&opened, FRIENDS).unwrap();
    assert_eq!(
        adapter
            .model()
            .tab_label(opened.selection(), FRIENDS)
            .as_deref(),
        Some("Friends")
    );
    assert!(adapter.model().rows(opened.selection()).is_none());

    assert!(adapter.accept_relationships(
        &friends,
        snapshot(
            CHOSEN_GUILD,
            1,
            relationships(RelationshipKind::Friends, &[61, 70, 52], &[52, 61])
        ),
    ));
    let rows = adapter.model().rows(opened.selection()).unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| (row.user, row.status.as_str()))
            .collect::<Vec<_>>(),
        [(61, "offline"), (52, "idle")],
    );
    assert_eq!(
        adapter
            .model()
            .tab_label(opened.selection(), FRIENDS)
            .as_deref(),
        Some("Friends (2)")
    );

    let blocked = Tab::Relationships(RelationshipKind::Blocked);
    let blocked_visit = adapter.select_tab(&opened, blocked).unwrap();
    assert!(adapter.model().rows(opened.selection()).is_none());
    assert!(adapter.accept_relationships(
        &blocked_visit,
        snapshot(
            CHOSEN_GUILD,
            1,
            relationships(RelationshipKind::Blocked, &[70], &[52, 61])
        ),
    ));
    assert!(adapter.model().rows(opened.selection()).unwrap().is_empty());
    assert_eq!(
        adapter
            .model()
            .tab_label(opened.selection(), blocked)
            .as_deref(),
        Some("Blocked Users (0)")
    );

    adapter.select_tab(&opened, FRIENDS).unwrap();
    assert!(adapter.model().rows(opened.selection()).is_none());
    assert_eq!(
        adapter
            .model()
            .tab_label(opened.selection(), FRIENDS)
            .as_deref(),
        Some("Friends (2)")
    );
    assert_eq!(
        adapter
            .model()
            .tab_label(opened.selection(), blocked)
            .as_deref(),
        Some("Blocked Users (0)")
    );
}

#[test]
fn member_request_recorder_rejects_wrong_guild_and_stale_mounts_then_records_a_reopen() {
    let mut adapter = ServerInfoModal::default();
    let mut viewer = DynamicImageModal::default();
    let mut requests = Vec::new();
    let mut observe = |adapter: &mut ServerInfoModal, visit: &TabVisit<u64>, guild, revision| {
        adapter.accept_relationships_with_request(
            visit,
            snapshot(
                guild,
                revision,
                relationships(RelationshipKind::Friends, &[61, 70, 52], &[70]),
            ),
            |intent| requests.push(intent),
        )
    };
    let opened = mount(&mut adapter, &mut viewer);
    let previous = adapter.select_tab(&opened, FRIENDS).unwrap();
    assert!(!observe(&mut adapter, &previous, OTHER_GUILD, 9));
    assert!(observe(&mut adapter, &previous, CHOSEN_GUILD, 1));
    assert!(adapter.close(&opened, &mut viewer).is_some());
    assert!(!observe(&mut adapter, &previous, CHOSEN_GUILD, 2));

    let reopened = adapter
        .activate(
            action(MenuSurface::GuildHeader, CHOSEN_GUILD),
            REPLACEMENT,
            &mut viewer,
        )
        .unwrap()
        .modal;
    let current = adapter.select_tab(&reopened, FRIENDS).unwrap();
    assert!(!observe(&mut adapter, &previous, CHOSEN_GUILD, 8));
    assert!(!observe(&mut adapter, &current, OTHER_GUILD, 9));
    assert!(observe(&mut adapter, &current, CHOSEN_GUILD, 1));
    assert!(observe(&mut adapter, &current, CHOSEN_GUILD, 2));
    assert_eq!(
        adapter
            .model()
            .tab_label(reopened.selection(), FRIENDS)
            .as_deref(),
        Some("Friends (1)")
    );
    let expected = || MemberRequestIntent {
        guild: CHOSEN_GUILD,
        kind: RelationshipKind::Friends,
        user_ids: vec![61, 52],
    };
    assert_eq!(requests, [expected(), expected()]);
}

#[test]
fn stale_modal_tab_and_revision_cannot_publish_relationship_rows() {
    let mut adapter = ServerInfoModal::default();
    let mut viewer = DynamicImageModal::default();
    let opened = mount(&mut adapter, &mut viewer);
    let old_visit = adapter.select_tab(&opened, FRIENDS).unwrap();
    adapter.select_tab(&opened, Tab::Info).unwrap();
    let current_visit = adapter.select_tab(&opened, FRIENDS).unwrap();
    let friends = || relationships(RelationshipKind::Friends, &[52], &[52]);
    assert!(!adapter.accept_relationships(&old_visit, snapshot(CHOSEN_GUILD, 50, friends())));
    assert!(!adapter.accept_relationships(&current_visit, snapshot(OTHER_GUILD, 50, friends())));
    assert!(!adapter.accept_relationships(
        &current_visit,
        snapshot(
            CHOSEN_GUILD,
            50,
            relationships(RelationshipKind::Blocked, &[52], &[52])
        ),
    ));
    assert!(adapter.model().rows(opened.selection()).is_none());
    assert!(adapter.accept_relationships(&current_visit, snapshot(CHOSEN_GUILD, 3, friends())));
    assert!(!adapter.accept_relationships(
        &current_visit,
        snapshot(
            CHOSEN_GUILD,
            2,
            relationships(RelationshipKind::Friends, &[], &[])
        ),
    ));
    assert_eq!(
        adapter.model().rows(opened.selection()).unwrap()[0].user,
        52
    );

    let reopened = adapter
        .activate(
            action(MenuSurface::GuildHeader, CHOSEN_GUILD),
            REPLACEMENT,
            &mut viewer,
        )
        .unwrap()
        .modal;
    let new_visit = adapter.select_tab(&reopened, FRIENDS).unwrap();
    assert!(!adapter.accept_relationships(&current_visit, snapshot(CHOSEN_GUILD, 51, friends())));
    assert_eq!(
        adapter
            .model()
            .tab_label(reopened.selection(), FRIENDS)
            .as_deref(),
        Some("Friends")
    );
    assert!(adapter.model().rows(reopened.selection()).is_none());
    assert!(adapter.accept_relationships(&new_visit, snapshot(CHOSEN_GUILD, 1, friends())));
    assert_eq!(
        adapter.model().rows(reopened.selection()).unwrap()[0].user,
        52
    );
}
