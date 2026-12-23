use super::*;

fn category(id: &str, channels: &[&str], collapsed: bool) -> Category {
    Category {
        id: id.into(),
        name: id.into(),
        color: DEFAULT_COLOR,
        channels: channels.iter().map(|channel| (*channel).into()).collect(),
        collapsed,
    }
}

fn custom() -> Options {
    Options {
        pin_order: PinOrder::Custom,
        ..Options::default()
    }
}

#[test]
fn reconnect_and_restart_restore_only_the_bound_account() {
    let saved = BTreeMap::from([
        ("alpha", vec![category("same-id", &["alpha-dm"], true)]),
        ("beta", vec![category("same-id", &["beta-dm"], false)]),
    ]);
    let mut pins = PinDms::new(saved);
    let alpha = pins.bind_account(Some("alpha")).unwrap();
    let reconnected = pins.bind_account(Some("alpha")).unwrap();
    assert_eq!(pins.categories(&alpha).unwrap()[0].channels, ["alpha-dm"]);
    assert!(pins.edit_category(&reconnected, "same-id", "Friends".into(), 23));
    assert!(pins.pin(&reconnected, "same-id", "group-dm".into()));

    let beta = pins.bind_account(Some("beta")).unwrap();
    assert!(pins.categories(&alpha).is_none());
    assert_eq!(pins.categories(&beta).unwrap()[0].channels, ["beta-dm"]);
    assert!(!pins.remove_category(&reconnected, "same-id"));
    assert!(!pins.set_collapsed(&reconnected, "same-id", true));

    let latest_alpha = pins.bind_account(Some("alpha")).unwrap();
    assert!(pins.categories(&beta).is_none());
    assert!(!pins.unpin(&alpha, "alpha-dm"));
    assert!(!pins.create_category(
        &alpha,
        "old-modal".into(),
        "Old modal".into(),
        DEFAULT_COLOR,
        "old-dm".into(),
    ));
    assert_eq!(
        pins.categories(&latest_alpha).unwrap()[0].channels,
        ["alpha-dm", "group-dm"]
    );

    assert!(pins.bind_account(None).is_none());
    assert!(pins.categories(&latest_alpha).is_none());
    assert!(
        pins.layout(
            &latest_alpha,
            Options::default(),
            &["alpha-dm"],
            None,
            |_| true
        )
        .is_none()
    );
    let mut restarted = PinDms::new(pins.saved_categories().clone());
    assert!(restarted.categories(&latest_alpha).is_none());
    let owner = restarted.bind_account(Some("alpha")).unwrap();
    let restored = &restarted.categories(&owner).unwrap()[0];
    assert_eq!(restored.id, "same-id");
    assert_eq!(restored.name, "Friends");
    assert_eq!(restored.color, 23);
    assert_eq!(restored.channels, ["alpha-dm", "group-dm"]);
    assert!(restored.collapsed);
}

#[test]
fn duplicate_imports_keep_first_identity_and_membership_and_missing_dms_stay_saved() {
    let duplicate = Category {
        name: "Conflicting header".into(),
        color: 23,
        ..category("first", &["b", "c"], true)
    };
    let saved = BTreeMap::from([(
        "alpha",
        vec![
            category("first", &["a", "missing", "a"], false),
            category("second", &["a", "b"], false),
            duplicate,
            category("empty", &[], false),
        ],
    )]);
    let mut pins = PinDms::new(saved);
    let owner = pins.bind_account(Some("alpha")).unwrap();
    let categories = pins.categories(&owner).unwrap();
    assert_eq!(categories.len(), 3);
    assert_eq!(categories[0].name, "first");
    assert_eq!(categories[0].color, DEFAULT_COLOR);
    assert!(!categories[0].collapsed);
    assert_eq!(categories[0].channels, ["a", "missing", "c"]);
    assert_eq!(categories[1].channels, ["b"]);

    let stock = ["a", "a", "b", "missing", "c", "ordinary", "ordinary"];
    let layout = pins
        .layout(&owner, custom(), &stock, None, |id| id != "missing")
        .unwrap();
    assert_eq!(layout.categories[0].channels, ["a", "c"]);
    assert_eq!(layout.categories[1].channels, ["b"]);
    assert!(layout.categories[2].channels.is_empty());
    assert_eq!(layout.uncategorized.unwrap().channels, ["ordinary"]);

    let reopened = pins
        .layout(&owner, custom(), &stock, None, |_| true)
        .unwrap();
    assert_eq!(reopened.categories[0].channels, ["a", "missing", "c"]);
}

#[test]
fn recent_order_uses_stock_order_inside_each_category_without_rewriting_custom_order() {
    let saved = BTreeMap::from([(
        "alpha",
        vec![
            category("first", &["a", "b", "custom-only"], false),
            category("second", &["group"], false),
        ],
    )]);
    let mut pins = PinDms::new(saved);
    let owner = pins.bind_account(Some("alpha")).unwrap();
    let stock = ["group", "ordinary-1", "b", "ordinary-2", "a", "unknown"];
    let available = |id: &str| id != "unknown";

    let recent = pins
        .layout(&owner, Options::default(), &stock, None, available)
        .unwrap();
    assert_eq!(recent.categories[0].category.id, "first");
    assert_eq!(recent.categories[0].channels, ["b", "a"]);
    assert_eq!(recent.categories[1].channels, ["group"]);
    assert_eq!(
        recent.navigation,
        ["b", "a", "group", "ordinary-1", "ordinary-2"]
    );

    let manual = pins
        .layout(&owner, custom(), &stock, None, available)
        .unwrap();
    assert_eq!(manual.categories[0].channels, ["a", "b", "custom-only"]);
    assert_eq!(
        manual.uncategorized.unwrap().channels,
        ["ordinary-1", "ordinary-2"]
    );
}

#[test]
fn collapsed_category_displays_its_selected_dm_only_and_keeps_navigation_in_source_order() {
    let saved = BTreeMap::from([(
        "alpha",
        vec![
            category("collapsed", &["a", "b"], true),
            category("expanded", &["group"], false),
        ],
    )]);
    let mut pins = PinDms::new(saved);
    let owner = pins.bind_account(Some("alpha")).unwrap();
    let stock = ["a", "ordinary", "b", "group"];
    let mut options = Options {
        can_collapse_dm_section: true,
        dm_section_collapsed: true,
        ..Options::default()
    };
    let layout = pins
        .layout(&owner, options, &stock, Some("b"), |_| true)
        .unwrap();
    assert_eq!(layout.categories[0].channels, ["b"]);
    assert_eq!(layout.categories[1].channels, ["group"]);
    let uncategorized = layout.uncategorized.unwrap();
    assert!(uncategorized.collapse_enabled);
    assert!(uncategorized.collapsed);
    assert!(uncategorized.channels.is_empty());
    assert_eq!(layout.navigation, ["group", "ordinary"]);

    let layout = pins
        .layout(&owner, options, &stock, Some("ordinary"), |_| true)
        .unwrap();
    assert!(layout.categories[0].channels.is_empty());
    assert!(layout.uncategorized.unwrap().channels.is_empty());
    options.can_collapse_dm_section = false;
    let layout = pins
        .layout(&owner, options, &stock, None, |_| true)
        .unwrap();
    let uncategorized = layout.uncategorized.unwrap();
    assert!(!uncategorized.collapse_enabled);
    assert!(!uncategorized.collapsed);
    assert_eq!(uncategorized.channels, ["ordinary"]);
    assert!(
        pins.layout(&owner, options, &["a"], None, |_| true)
            .unwrap()
            .uncategorized
            .is_none()
    );
}

#[test]
fn manual_adjacent_moves_use_stored_membership_and_category_order() {
    let saved = BTreeMap::from([(
        "alpha",
        vec![
            category("first", &["a", "closed-dm", "b"], false),
            category("second", &["group"], false),
        ],
    )]);
    let mut pins = PinDms::new(saved);
    let owner = pins.bind_account(Some("alpha")).unwrap();
    assert!(!pins.can_move_category(&owner, "first", Direction::Up));
    assert!(!pins.move_category(&owner, "second", Direction::Down));
    assert!(!pins.move_category(&owner, "missing", Direction::Up));
    assert!(pins.can_move_category(&owner, "second", Direction::Up));
    assert!(pins.move_category(&owner, "second", Direction::Up));

    assert!(!pins.can_move_channel(&owner, "a", PinOrder::LastMessage, Direction::Down));
    assert!(!pins.move_channel(&owner, "a", PinOrder::LastMessage, Direction::Down));
    assert!(!pins.can_move_channel(&owner, "a", PinOrder::Custom, Direction::Up));
    assert!(!pins.move_channel(&owner, "b", PinOrder::Custom, Direction::Down));
    assert!(!pins.move_channel(&owner, "missing", PinOrder::Custom, Direction::Down));
    assert!(pins.can_move_channel(&owner, "a", PinOrder::Custom, Direction::Down));
    assert!(pins.move_channel(&owner, "a", PinOrder::Custom, Direction::Down));

    let categories = pins.categories(&owner).unwrap();
    assert_eq!(categories[0].id, "second");
    assert_eq!(categories[1].id, "first");
    assert_eq!(categories[1].channels, ["closed-dm", "a", "b"]);
}

#[test]
fn local_edits_keep_other_rows_and_never_assign_a_channel_twice() {
    let mut pins = PinDms::new(BTreeMap::new());
    let owner = pins.bind_account(Some("alpha")).unwrap();
    assert_eq!(
        pins.next_category_name(&owner).as_deref(),
        Some("Pin Category 1")
    );
    assert!(pins.create_category(
        &owner,
        "first".into(),
        "Friends".into(),
        DEFAULT_COLOR,
        "a".into()
    ));
    assert_eq!(
        pins.next_category_name(&owner).as_deref(),
        Some("Pin Category 2")
    );
    assert!(!pins.create_category(
        &owner,
        "second".into(),
        "Friends".into(),
        DEFAULT_COLOR,
        "a".into()
    ));
    assert!(!pins.create_category(
        &owner,
        "first".into(),
        "Friends".into(),
        DEFAULT_COLOR,
        "b".into()
    ));
    assert!(!pins.create_category(
        &owner,
        "second".into(),
        "".into(),
        DEFAULT_COLOR,
        "b".into()
    ));
    assert!(pins.create_category(
        &owner,
        "second".into(),
        "Friends".into(),
        DEFAULT_COLOR,
        "group".into()
    ));
    assert!(!pins.pin(&owner, "missing", "b".into()));
    assert!(!pins.pin(&owner, "second", "a".into()));
    assert!(pins.pin(&owner, "second", "b".into()));
    assert!(!pins.pin(&owner, "second", "b".into()));
    assert!(!pins.edit_category(&owner, "second", "".into(), 0));
    assert!(!pins.edit_category(&owner, "second", "Same".into(), 0x100_0000));
    assert!(pins.edit_category(&owner, "second", "Work".into(), 0));
    assert!(!pins.edit_category(&owner, "second", "Work".into(), 0));
    assert!(pins.set_collapsed(&owner, "second", true));
    assert!(!pins.set_collapsed(&owner, "second", true));

    assert!(pins.unpin(&owner, "b"));
    assert!(!pins.unpin(&owner, "b"));
    assert!(pins.remove_category(&owner, "first"));
    assert!(!pins.remove_category(&owner, "first"));
    let layout = pins
        .layout(
            &owner,
            custom(),
            &["b", "group", "unchanged", "a"],
            None,
            |_| true,
        )
        .unwrap();
    assert_eq!(layout.categories[0].category.name, "Work");
    assert_eq!(layout.categories[0].category.channels, ["group"]);
    assert_eq!(
        layout.uncategorized.unwrap().channels,
        ["b", "unchanged", "a"]
    );
}
