use super::*;
use serde_json::json;

fn plugin(json: Value) -> PluginSettings {
    serde_json::from_value(json).unwrap()
}

fn restore(settings: &PluginSettings, account: &str) -> (PinDms<String>, Session, Vec<Category>) {
    let before = read_account(settings, account).unwrap();
    let mut pins = PinDms::new(BTreeMap::from([(account.into(), before.clone())]));
    let session = pins.bind_account(Some(account.into())).unwrap();
    (pins, session, before)
}

#[test]
fn numeric_options_default_without_writes_and_leave_other_source_fields_intact() {
    let mut settings = plugin(json!({
        "enabled": true,
        "futureOption": {"numeric": 3},
        "userBasedCategoryList": {"account-b": []}
    }));
    let initial = settings.clone();
    assert_eq!(read_options(&settings), Ok(Options::default()));
    assert!(!write_option(
        &mut settings,
        OptionEdit::PinOrder(PinOrder::LastMessage)
    ));
    assert_eq!(settings, initial);
    assert!(write_option(
        &mut settings,
        OptionEdit::PinOrder(PinOrder::Custom)
    ));
    assert!(write_option(
        &mut settings,
        OptionEdit::DmSectionCollapsed(true)
    ));
    assert!(write_option(
        &mut settings,
        OptionEdit::CanCollapseDmSection(true)
    ));
    assert!(write_option(
        &mut settings,
        OptionEdit::CanCollapseDmSection(false)
    ));
    assert_eq!(
        read_options(&settings),
        Ok(Options {
            pin_order: PinOrder::Custom,
            can_collapse_dm_section: false,
            dm_section_collapsed: true,
        })
    );
    assert_eq!(settings[PIN_ORDER], json!(1));
    assert_eq!(settings["enabled"], initial["enabled"]);
    assert_eq!(settings["futureOption"], initial["futureOption"]);
    assert_eq!(settings[USER_CATEGORIES], initial[USER_CATEGORIES]);
    settings.insert(PIN_ORDER.into(), json!("Custom"));
    assert_eq!(
        read_options(&settings),
        Err(SettingsError::InvalidOption(PIN_ORDER))
    );
}

#[test]
fn active_account_round_trip_preserves_other_accounts_and_fields_by_category_identity() {
    let mut settings = plugin(json!({
        "enabled": true,
        "pinOrder": 0,
        "notificationStyle": {"version": 4},
        "userBasedCategoryList": {
            "account-a": [
                {"id": "cat-a", "name": "First", "color": 10070709, "channels": ["101"],
                 "futureAttrs": {"icon": "a"}},
                {"id": "cat-b", "name": "Second", "color": 9, "channels": ["102", "103"],
                 "collapsed": true, "futureAttrs": {"icon": "b"}}
            ],
            "account-b": [{"laterSchema": "leave raw"}]
        }
    }));
    let before_write = settings.clone();
    let (mut pins, owner, before) = restore(&settings, "account-a");
    assert_eq!(
        pins.write_account_settings(&owner, &mut settings, &before),
        Ok(false)
    );
    assert_eq!(settings, before_write);

    assert!(pins.move_category(&owner, "cat-b", super::super::Direction::Up));
    assert!(pins.edit_category(&owner, "cat-b", "New name".into(), 5));
    assert!(pins.set_collapsed(&owner, "cat-b", false));
    assert!(pins.create_category(
        &owner,
        "cat-c".into(),
        "Third".into(),
        super::super::DEFAULT_COLOR,
        "104".into()
    ));
    assert!(pins.unpin(&owner, "103"));
    assert!(pins.pin(&owner, "cat-a", "103".into()));
    settings.get_mut(USER_CATEGORIES).unwrap()["account-a"][0]["futureAttrs"]["later"] = json!(7);

    assert_eq!(
        pins.write_account_settings(&owner, &mut settings, &before),
        Ok(true)
    );
    assert_eq!(
        pins.write_account_settings(&owner, &mut settings, &before),
        Ok(false)
    );
    assert_eq!(settings["enabled"], before_write["enabled"]);
    assert_eq!(settings[PIN_ORDER], before_write[PIN_ORDER]);
    assert_eq!(
        settings["notificationStyle"],
        before_write["notificationStyle"]
    );
    assert_eq!(
        settings[USER_CATEGORIES]["account-b"],
        before_write[USER_CATEGORIES]["account-b"]
    );
    let account = &settings[USER_CATEGORIES]["account-a"];
    assert_eq!(account[1]["id"], json!("cat-a"));
    assert_eq!(account[1]["channels"], json!(["101", "103"]));
    assert!(account[1].get("collapsed").is_none());
    assert_eq!(account[1]["futureAttrs"], json!({"icon": "a", "later": 7}));
    assert_eq!(
        account[0],
        json!({"id": "cat-b", "name": "New name", "color": 5, "channels": ["102"],
               "collapsed": false, "futureAttrs": {"icon": "b"}})
    );
    assert_eq!(
        account[2],
        json!({"id": "cat-c", "name": "Third", "color": 10070709, "channels": ["104"],
               "collapsed": false})
    );

    let persisted = serde_json::to_string(&settings).unwrap();
    let decoded: PluginSettings = serde_json::from_str(&persisted).unwrap();
    let (reopened, restored_owner, _) = restore(&decoded, "account-a");
    assert!(reopened.categories(&restored_owner) == pins.categories(&owner));
}

#[test]
fn missing_account_is_written_only_after_an_edit_and_stale_owner_cannot_write() {
    let mut settings = PluginSettings::new();
    let (mut pins, owner, before) = restore(&settings, "account-a");
    assert_eq!(
        pins.write_account_settings(&owner, &mut settings, &before),
        Ok(false)
    );
    assert!(settings.is_empty());
    assert!(pins.create_category(&owner, "cat-a".into(), "First".into(), 5, "101".into()));
    let other = pins.bind_account(Some("account-b".into())).unwrap();
    assert_eq!(
        pins.write_account_settings(&owner, &mut settings, &before),
        Err(SettingsError::StaleSession)
    );
    assert!(settings.is_empty());
    assert!(pins.create_category(&other, "cat-a".into(), "First".into(), 5, "102".into()));
    assert_eq!(
        pins.write_account_settings(&other, &mut settings, &[]),
        Ok(true)
    );
    assert_eq!(
        settings[USER_CATEGORIES]["account-b"][0]["channels"],
        json!(["102"])
    );
    assert!(settings[USER_CATEGORIES].get("account-a").is_none());
}

#[test]
fn write_preserves_unsupported_or_concurrently_edited_active_categories() {
    let mut settings = plugin(json!({
        "userBasedCategoryList": {
            "account-a": [{"id": "cat-a", "name": "First", "color": 14, "channels": ["101"]}]
        }
    }));
    let (mut pins, owner, before) = restore(&settings, "account-a");
    assert!(pins.edit_category(&owner, "cat-a", "Staged name".into(), 5));
    settings.get_mut(USER_CATEGORIES).unwrap()["account-a"][0]["name"] = json!("Latest name");
    let latest = settings.clone();
    assert_eq!(
        pins.write_account_settings(&owner, &mut settings, &before),
        Err(SettingsError::CategoriesChanged)
    );
    assert_eq!(settings, latest);

    settings.get_mut(USER_CATEGORIES).unwrap()["account-a"][0]["channels"] = json!([101]);
    let malformed = settings.clone();
    assert_eq!(
        pins.write_account_settings(&owner, &mut settings, &before),
        Err(SettingsError::InvalidCategoryField("channels"))
    );
    assert_eq!(settings, malformed);
}

#[test]
fn edit_keeps_conflicting_unknown_fields_on_duplicate_imports() {
    let mut settings = plugin(json!({
        "userBasedCategoryList": {
            "account-a": [
                {"id": "cat-a", "name": "First", "color": 14, "channels": ["101"],
                 "futureAttrs": {"icon": "left"}},
                {"id": "cat-a", "name": "Duplicate", "color": 15, "channels": ["102"],
                 "futureAttrs": {"icon": "right"}}
            ]
        }
    }));
    let (mut pins, owner, before) = restore(&settings, "account-a");
    assert_eq!(before[0].channels, ["101", "102"]);
    assert!(pins.edit_category(&owner, "cat-a", "New name".into(), 5));
    let original = settings.clone();
    assert_eq!(
        pins.write_account_settings(&owner, &mut settings, &before),
        Err(SettingsError::ConflictingCategoryFields)
    );
    assert_eq!(settings, original);
}
