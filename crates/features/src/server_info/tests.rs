use super::*;

type Info = ServerInfo<u16, u16, &'static str>;

const OUTSIDE_GUILD: u16 = 3;
const CHOSEN_GUILD: u16 = 8;
const OWNER: u16 = 11;
const FRIENDS: Tab = Tab::Relationships(RelationshipKind::Friends);
const BLOCKED: Tab = Tab::Relationships(RelationshipKind::Blocked);
const IGNORED: Tab = Tab::Relationships(RelationshipKind::Ignored);

fn snapshot<T>(guild: u16, revision: u64, data: T) -> StoreSnapshot<u16, T> {
    StoreSnapshot {
        guild,
        revision,
        data,
    }
}

fn guild() -> Guild<u16, &'static str> {
    Guild {
        name: "Synthetic guild".into(),
        description: Some("Fixture description".into()),
        icon: Some("fixture-guild-icon"),
        banner: Some("fixture-banner"),
        owner: OWNER,
        created_at_ms: 1_500_000_000_000,
        joined_at_ms: Some(1_600_000_000_000),
        vanity_code: Some("fixture".into()),
        preferred_locale: Some("en-US".into()),
        verification_level: 4,
        boost_count: Some(15),
        boost_tier: Some(2),
        channel_count_with_null_category: Some(4),
        role_count_with_everyone: 2,
    }
}

fn owner(guild_avatar: Option<&'static str>) -> Owner<u16, &'static str> {
    Owner {
        user: OWNER,
        guild_avatar,
        account_avatar: Some("fixture-account-avatar"),
    }
}

fn relations(kind: RelationshipKind, ids: &[u16], members: &[u16]) -> Relationships<u16> {
    Relationships {
        kind,
        related_ids: ids.to_vec(),
        guild_members: members.iter().copied().collect(),
        statuses: BTreeMap::from([(12, "idle".into()), (19, String::new())]),
    }
}

#[test]
fn menu_item_retains_its_context_guild_and_header_only_adds_the_icon() {
    assert!(menu_item(MenuSurface::GuildContext, false, Some(CHOSEN_GUILD)).is_none());
    assert!(menu_item::<u16>(MenuSurface::GuildHeader, true, None).is_none());
    let action = menu_item(MenuSurface::GuildContext, true, Some(CHOSEN_GUILD)).unwrap();
    assert_eq!(action.id, "vc-server-info");
    assert_eq!(action.label, "Server Info");
    assert!(!action.show_info_icon);
    assert!(
        menu_item(MenuSurface::GuildHeader, true, Some(CHOSEN_GUILD))
            .unwrap()
            .show_info_icon
    );

    let mut info = Info::default();
    let selection = info.open(action.guild);
    assert_eq!(selection.guild(), &CHOSEN_GUILD);
    assert!(!info.accept_guild(&selection, snapshot(OUTSIDE_GUILD, 5, guild())));
    assert!(info.header(&selection).is_none());
    assert!(info.accept_guild(&selection, snapshot(CHOSEN_GUILD, 1, guild())));
    let header = info.header(&selection).unwrap();
    assert_eq!(header.name, "Synthetic guild");
    assert_eq!(header.description, Some("Fixture description"));
    assert_eq!(header.mark, GuildMark::Icon(&"fixture-guild-icon"));

    let details = info.details(&selection).unwrap();
    assert!(details.owner.is_none());
    assert_eq!(details.created_at_ms, 1_500_000_000_000);
    assert_eq!(details.joined_at_ms, Some(1_600_000_000_000));
    assert_eq!(
        details.vanity_link_text.as_deref(),
        Some("discord.gg/fixture")
    );
    assert_eq!(details.preferred_locale, Some("en-US"));
    assert_eq!(details.verification, "Highest");
    assert_eq!((details.boost_count, details.boost_tier), (15, 2));
    assert_eq!((details.channels, details.roles), (Some(3), 1));
    assert_eq!(details.banner, Some(&"fixture-banner"));
}

#[test]
fn metadata_keeps_the_source_fallbacks_and_store_count_boundaries() {
    let mut info = Info::default();
    let selection = info.open(CHOSEN_GUILD);
    let mut without = guild();
    without.name = "Moe's Café Club!".into();
    without.description = Some(String::new());
    without.icon = None;
    without.banner = None;
    without.joined_at_ms = None;
    without.vanity_code = None;
    without.preferred_locale = Some(String::new());
    without.verification_level = 6;
    without.boost_count = None;
    without.boost_tier = None;
    without.channel_count_with_null_category = Some(1);
    without.role_count_with_everyone = 0;
    assert!(info.accept_guild(&selection, snapshot(CHOSEN_GUILD, 1, without)));

    let header = info.header(&selection).unwrap();
    assert_eq!(header.description, None);
    assert_eq!(header.mark, GuildMark::Acronym("MCéC!".into()));
    let details = info.details(&selection).unwrap();
    assert_eq!(details.joined_at_ms, None);
    assert_eq!(details.vanity_link_text, None);
    assert_eq!(details.preferred_locale, None);
    assert_eq!(details.verification, "?");
    assert_eq!((details.boost_count, details.boost_tier), (0, 0));
    assert_eq!((details.channels, details.roles), (None, -1));

    let mut no_channels = guild();
    no_channels.channel_count_with_null_category = Some(0);
    assert!(info.accept_guild(&selection, snapshot(CHOSEN_GUILD, 2, no_channels)));
    assert_eq!(info.details(&selection).unwrap().channels, Some(-1));
}

#[test]
fn relationship_counts_filter_membership_and_keep_source_row_order() {
    let mut info = Info::default();
    let selection = info.open(CHOSEN_GUILD);
    let labels: Vec<_> = Tab::ORDER
        .into_iter()
        .map(|tab| info.tab_label(&selection, tab).unwrap())
        .collect();
    assert_eq!(
        labels,
        ["Server Info", "Friends", "Blocked Users", "Ignored Users"]
    );

    let friends = info.select_tab(&selection, FRIENDS).unwrap();
    assert!(info.rows(&selection).is_none());
    assert!(!info.accept_relationships(
        &friends,
        snapshot(
            OUTSIDE_GUILD,
            9,
            relations(RelationshipKind::Friends, &[6], &[6])
        )
    ));
    assert!(!info.accept_relationships(
        &friends,
        snapshot(
            CHOSEN_GUILD,
            9,
            relations(RelationshipKind::Blocked, &[6], &[6])
        )
    ));
    assert!(info.accept_relationships(
        &friends,
        snapshot(
            CHOSEN_GUILD,
            1,
            relations(RelationshipKind::Friends, &[19, 13, 12], &[12, 19, 20])
        )
    ));
    assert_eq!(
        info.tab_label(&selection, FRIENDS).as_deref(),
        Some("Friends (2)")
    );
    assert_eq!(
        info.rows(&selection).unwrap(),
        [
            RelationshipRow {
                user: 19,
                status: "offline".into()
            },
            RelationshipRow {
                user: 12,
                status: "idle".into()
            },
        ]
    );
    assert!(!info.accept_relationships(
        &friends,
        snapshot(
            CHOSEN_GUILD,
            0,
            relations(RelationshipKind::Friends, &[], &[])
        )
    ));

    let blocked = info.select_tab(&selection, BLOCKED).unwrap();
    assert!(info.rows(&selection).is_none());
    assert!(info.accept_relationships(
        &blocked,
        snapshot(
            CHOSEN_GUILD,
            1,
            relations(RelationshipKind::Blocked, &[14], &[12])
        )
    ));
    assert_eq!(
        info.tab_label(&selection, BLOCKED).as_deref(),
        Some("Blocked Users (0)")
    );
    assert_eq!(info.rows(&selection), Some([].as_slice()));

    let ignored = info.select_tab(&selection, IGNORED).unwrap();
    assert!(info.accept_relationships(
        &ignored,
        snapshot(
            CHOSEN_GUILD,
            1,
            relations(RelationshipKind::Ignored, &[14, 16], &[14])
        )
    ));
    assert_eq!(
        info.tab_label(&selection, IGNORED).as_deref(),
        Some("Ignored Users (1)")
    );
    assert_eq!(
        info.tab_label(&selection, FRIENDS).as_deref(),
        Some("Friends (2)")
    );
}

#[test]
fn missing_member_intent_runs_on_tab_mount_and_only_once_for_each_tab_type() {
    let mut info = Info::default();
    let selection = info.open(CHOSEN_GUILD);
    let mut requests = Vec::new();
    let mut accept = |info: &mut Info, visit: &TabVisit<u16>, kind, revision, related, present| {
        info.accept_relationships_with_request(
            visit,
            snapshot(CHOSEN_GUILD, revision, relations(kind, related, present)),
            |intent| requests.push(intent),
        )
    };

    let friends = info.select_tab(&selection, FRIENDS).unwrap();
    assert!(accept(
        &mut info,
        &friends,
        RelationshipKind::Friends,
        1,
        &[19, 12],
        &[19, 12]
    ));
    // A membership update can change rows, but it does not rerun this visit's mount effect.
    assert!(accept(
        &mut info,
        &friends,
        RelationshipKind::Friends,
        2,
        &[21, 19, 12],
        &[19, 12]
    ));

    let blocked = info.select_tab(&selection, BLOCKED).unwrap();
    assert!(accept(
        &mut info,
        &blocked,
        RelationshipKind::Blocked,
        1,
        &[21, 19, 17],
        &[19]
    ));
    let returned = info.select_tab(&selection, FRIENDS).unwrap();
    assert!(!accept(
        &mut info,
        &friends,
        RelationshipKind::Friends,
        3,
        &[31],
        &[]
    ));
    assert!(accept(
        &mut info,
        &returned,
        RelationshipKind::Friends,
        2,
        &[21, 19, 12],
        &[19, 12]
    ));
    assert!(accept(
        &mut info,
        &returned,
        RelationshipKind::Friends,
        3,
        &[21, 19, 12],
        &[21, 19, 12]
    ));
    assert_eq!(
        info.tab_label(&selection, FRIENDS).as_deref(),
        Some("Friends (3)")
    );

    let blocked_again = info.select_tab(&selection, BLOCKED).unwrap();
    assert!(accept(
        &mut info,
        &blocked_again,
        RelationshipKind::Blocked,
        2,
        &[30],
        &[]
    ));
    let ignored = info.select_tab(&selection, IGNORED).unwrap();
    assert!(accept(
        &mut info,
        &ignored,
        RelationshipKind::Ignored,
        1,
        &[21],
        &[]
    ));
    assert_eq!(
        requests,
        [
            MemberRequestIntent {
                guild: CHOSEN_GUILD,
                kind: RelationshipKind::Blocked,
                user_ids: vec![21, 17]
            },
            MemberRequestIntent {
                guild: CHOSEN_GUILD,
                kind: RelationshipKind::Friends,
                user_ids: vec![21]
            },
            MemberRequestIntent {
                guild: CHOSEN_GUILD,
                kind: RelationshipKind::Ignored,
                user_ids: vec![21]
            },
        ]
    );
}

#[test]
fn late_guild_owner_and_tab_results_cannot_change_a_new_mount_or_visit() {
    let mut info = Info::default();
    let old = info.open(OUTSIDE_GUILD);
    assert!(info.accept_guild(&old, snapshot(OUTSIDE_GUILD, 1, guild())));
    let old_owner_visit = info.select_tab(&old, Tab::Info).unwrap();
    let old_visit = info.select_tab(&old, FRIENDS).unwrap();

    let current = info.open(CHOSEN_GUILD);
    let current_owner_visit = info.select_tab(&current, Tab::Info).unwrap();
    assert!(!info.accept_guild(&old, snapshot(OUTSIDE_GUILD, 8, guild())));
    assert!(!info.accept_owner(&old_owner_visit, 1, snapshot(OUTSIDE_GUILD, 8, owner(None))));
    assert!(!info.accept_relationships(
        &old_visit,
        snapshot(
            OUTSIDE_GUILD,
            8,
            relations(RelationshipKind::Friends, &[12], &[12])
        )
    ));
    assert_eq!(
        info.tab_label(&current, FRIENDS).as_deref(),
        Some("Friends")
    );
    assert!(!info.close(&old));

    assert!(info.accept_guild(&current, snapshot(CHOSEN_GUILD, 2, guild())));
    assert!(!info.accept_owner(
        &current_owner_visit,
        1,
        snapshot(CHOSEN_GUILD, 8, owner(None))
    ));
    let mut wrong_owner = owner(None);
    wrong_owner.user = 22;
    assert!(!info.accept_owner(
        &current_owner_visit,
        2,
        snapshot(CHOSEN_GUILD, 8, wrong_owner)
    ));
    assert!(info.accept_owner(
        &current_owner_visit,
        2,
        snapshot(CHOSEN_GUILD, 1, owner(None))
    ));
    assert_eq!(info.details(&current).unwrap().owner.unwrap().user, OWNER);

    let old_friends = info.select_tab(&current, FRIENDS).unwrap();
    assert!(!info.accept_owner(
        &current_owner_visit,
        2,
        snapshot(CHOSEN_GUILD, 2, owner(None))
    ));
    info.select_tab(&current, BLOCKED).unwrap();
    let returned = info.select_tab(&current, FRIENDS).unwrap();
    assert!(!info.accept_relationships(
        &old_friends,
        snapshot(
            CHOSEN_GUILD,
            8,
            relations(RelationshipKind::Friends, &[12], &[12])
        )
    ));
    assert!(info.accept_relationships(
        &returned,
        snapshot(
            CHOSEN_GUILD,
            1,
            relations(RelationshipKind::Friends, &[], &[])
        )
    ));
    assert_eq!(
        info.tab_label(&current, FRIENDS).as_deref(),
        Some("Friends (0)")
    );

    assert!(info.close(&current));
    assert!(!info.accept_relationships(
        &returned,
        snapshot(
            CHOSEN_GUILD,
            2,
            relations(RelationshipKind::Friends, &[12], &[12])
        )
    ));
    let reopened = info.open(CHOSEN_GUILD);
    assert_eq!(
        info.tab_label(&reopened, FRIENDS).as_deref(),
        Some("Friends")
    );
    assert!(!info.accept_guild(&current, snapshot(CHOSEN_GUILD, 8, guild())));
}

#[derive(Default)]
struct RecordingViewer(Vec<(&'static str, Dimensions)>);

impl ImageViewer<&'static str> for RecordingViewer {
    fn open(&mut self, item: ViewerItem<'_, &'static str>) {
        self.0.push((*item.asset, item.dimensions));
    }
}

#[test]
fn viewer_receives_square_icon_and_avatar_but_width_only_banner() {
    let mut info = Info::default();
    let selection = info.open(CHOSEN_GUILD);
    let owner_visit = info.select_tab(&selection, Tab::Info).unwrap();
    let mut viewer = RecordingViewer::default();
    assert!(!info.open_image(&selection, ImageKind::GuildIcon, &mut viewer));
    assert!(info.accept_guild(&selection, snapshot(CHOSEN_GUILD, 1, guild())));
    assert!(!info.open_image(&selection, ImageKind::OwnerAvatar, &mut viewer));

    let square = Dimensions::WidthAndHeight {
        width: 512,
        height: 512,
    };
    assert!(info.open_image(&selection, ImageKind::GuildIcon, &mut viewer));
    assert!(info.open_image(&selection, ImageKind::Banner, &mut viewer));
    assert!(info.accept_owner(
        &owner_visit,
        1,
        snapshot(CHOSEN_GUILD, 1, owner(Some("fixture-guild-avatar")))
    ));
    assert!(info.open_image(&selection, ImageKind::OwnerAvatar, &mut viewer));
    assert!(info.accept_owner(&owner_visit, 1, snapshot(CHOSEN_GUILD, 2, owner(None))));
    assert!(info.open_image(&selection, ImageKind::OwnerAvatar, &mut viewer));
    assert_eq!(
        viewer.0,
        [
            ("fixture-guild-icon", square),
            ("fixture-banner", Dimensions::WidthOnly { width: 1024 }),
            ("fixture-guild-avatar", square),
            ("fixture-account-avatar", square),
        ]
    );

    info.select_tab(&selection, FRIENDS).unwrap();
    assert!(!info.open_image(&selection, ImageKind::Banner, &mut viewer));
    assert!(!info.open_image(&selection, ImageKind::OwnerAvatar, &mut viewer));
    assert!(info.open_image(&selection, ImageKind::GuildIcon, &mut viewer));
    let other = info.open(OUTSIDE_GUILD);
    assert!(info.accept_guild(&other, snapshot(OUTSIDE_GUILD, 1, guild())));
    assert!(!info.open_image(&selection, ImageKind::GuildIcon, &mut viewer));
    assert_eq!(viewer.0.len(), 5);
}
