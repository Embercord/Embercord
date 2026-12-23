use super::*;
use embercord_core::backups::commit_preference_change;
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs, io,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) struct Fixture(PathBuf);

impl Fixture {
    pub(super) fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "embercord-pin-dms-profile-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    pub(super) fn profile_path(&self) -> PathBuf {
        self.0.join("profile.json")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.profile_path());
        let _ = fs::remove_file(self.0.join(".profile.json.embercord-lock"));
        let _ = fs::remove_dir(&self.0);
    }
}

fn saved_profile() -> Profile {
    let mut profile = Profile::default();
    let pin = profile.preference_or_insert(ID, true);
    pin.extra
        .insert("futurePinPreference".into(), json!([true, null]));
    pin.settings.insert("pinOrder".into(), json!(1));
    pin.settings.insert(
        "userBasedCategoryList".into(),
        json!({
            "1001": [{"id": "cat-a", "name": "Local", "color": 10, "channels": ["11"],
                      "futureCategory": {"mark": 1}}],
            "1002": [{"id": "cat-a", "name": "Other", "color": 20, "channels": ["21"],
                      "collapsed": true}]
        }),
    );
    profile.preference_or_insert("NoF1", false);
    profile.extra.insert("futureProfile".into(), json!(true));
    profile
}

fn menu_categories(profile: &Profile) -> (PinDms<String>, Session, Vec<Category>) {
    let account = NonZeroU64::new(1001).unwrap();
    let before = read_account(profile, account).unwrap();
    let account = account.to_string();
    let mut pins = PinDms::new(BTreeMap::from([(account.clone(), before.clone())]));
    let session = pins.bind_account(Some(account)).unwrap();
    (pins, session, before)
}

#[test]
fn pin_dms_edit_round_trips_through_the_private_profile_commit() {
    let fixture = Fixture::new();
    let path = fixture.profile_path();
    let original = saved_profile();
    original.save(&path).unwrap();
    let mut committed = Profile::load_existing(&path).unwrap();

    let (mut pins, owner, before) = menu_categories(&committed);
    assert!(pins.pin(&owner, "cat-a", "12".into()));
    let mut pending = committed.clone();
    assert_eq!(
        stage_categories(&mut pending, &pins, &owner, &before),
        Ok(true)
    );
    assert_eq!(Profile::load_existing(&path).unwrap(), original);
    assert_eq!(committed, original);
    commit_preference_change(&mut pending, &mut committed, &path).unwrap();
    let reloaded = Profile::load_existing(&path).unwrap();
    assert_eq!(reloaded, committed);
    let restored = read_account(&reloaded, NonZeroU64::new(1001).unwrap()).unwrap();
    assert_eq!(restored[0].channels, ["11", "12"]);

    let updated = &reloaded.plugins[ID];
    let previous = &original.plugins[ID];
    assert!(updated.requested_enabled);
    assert_eq!(updated.extra, previous.extra);
    assert_eq!(updated.settings["pinOrder"], previous.settings["pinOrder"]);
    let list = &updated.settings["userBasedCategoryList"];
    assert_eq!(
        list["1002"],
        previous.settings["userBasedCategoryList"]["1002"]
    );
    assert_eq!(list["1001"][0]["futureCategory"], json!({"mark": 1}));
    assert!(list["1001"][0].get("collapsed").is_none());
    assert_eq!(reloaded.plugins["NoF1"], original.plugins["NoF1"]);
    assert_eq!(reloaded.extra, original.extra);
    assert!(
        reloaded.shareable_preferences().plugins[ID]
            .settings
            .is_empty()
    );
}

#[test]
fn pin_dms_commit_rolls_back_when_another_writer_saved_first_and_can_retry_after_reload() {
    let fixture = Fixture::new();
    let path = fixture.profile_path();
    let original = saved_profile();
    original.save(&path).unwrap();
    let mut committed = Profile::load_existing(&path).unwrap();
    let (mut pins, owner, before) = menu_categories(&committed);

    let mut other_committed = committed.clone();
    let mut other_pending = other_committed.clone();
    other_pending
        .plugins
        .get_mut(ID)
        .unwrap()
        .settings
        .get_mut("userBasedCategoryList")
        .unwrap()["1002"][0]["name"] = json!("Latest");
    commit_preference_change(&mut other_pending, &mut other_committed, &path).unwrap();

    assert!(pins.unpin(&owner, "11"));
    let mut pending = committed.clone();
    assert_eq!(
        stage_categories(&mut pending, &pins, &owner, &before),
        Ok(true)
    );
    let failure = commit_preference_change(&mut pending, &mut committed, &path).unwrap_err();
    assert_eq!(failure.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(pending, original);
    assert_eq!(committed, original);
    assert_eq!(Profile::load_existing(&path).unwrap(), other_committed);

    let mut committed = Profile::load_existing(&path).unwrap();
    let mut pending = committed.clone();
    assert_eq!(
        stage_categories(&mut pending, &pins, &owner, &before),
        Ok(true)
    );
    commit_preference_change(&mut pending, &mut committed, &path).unwrap();
    let reloaded = Profile::load_existing(&path).unwrap();
    let list = &reloaded.plugins[ID].settings["userBasedCategoryList"];
    assert_eq!(list["1001"][0]["channels"], json!([]));
    assert_eq!(list["1002"][0]["name"], json!("Latest"));
}
