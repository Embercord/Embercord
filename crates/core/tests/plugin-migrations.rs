use embercord_core::migrations;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn migrate(value: Value) -> (BTreeMap<String, Value>, usize) {
    let mut entries = serde_json::from_value(value).unwrap();
    let count = migrations::migrate(&mut entries).unwrap();
    (entries, count)
}

#[test]
fn migrates_complete_entry_preserving_explicit_false_and_nested_values() {
    let entry = json!({"enabled":false,"nested":{"items":[null,1,"x"]}});
    let (map, count) = migrate(json!({"ShowAllRoles":entry,"Unrelated":{"enabled":true}}));
    assert_eq!(count, 1);
    assert_eq!(map["AlwaysExpandRoles"], entry);
    assert!(!map.contains_key("ShowAllRoles"));
    assert_eq!(map["Unrelated"], json!({"enabled":true}));
}

#[test]
fn new_name_presence_wins_without_deleting_legacy_names() {
    for present in [json!({"enabled":false}), Value::Null, json!(false)] {
        let (map, count) =
            migrate(json!({"AlwaysExpandRoles":present,"ShowAllRoles":{"enabled":true}}));
        assert_eq!(count, 0);
        assert_eq!(map["AlwaysExpandRoles"], present);
        assert!(map.contains_key("ShowAllRoles"));
    }
}

#[test]
fn first_present_alias_wins_and_only_that_alias_is_deleted() {
    let (map, count) =
        migrate(json!({"ExpressionCloner":{"enabled":false},"EmoteCloner":{"enabled":true}}));
    assert_eq!(count, 1);
    assert_eq!(map["ExpressionManager"], json!({"enabled":false}));
    assert!(!map.contains_key("ExpressionCloner"));
    assert!(map.contains_key("EmoteCloner"));
    let (map, count) = migrate(json!({"EmoteCloner":null}));
    assert_eq!(count, 1);
    assert_eq!(map["ExpressionManager"], Value::Null);
}

#[test]
fn all_public_renames_are_applied_once_and_idempotent() {
    let rules = migrations::catalog().unwrap();
    assert_eq!(rules.migrations.len(), 8);
    assert_eq!(
        rules
            .migrations
            .iter()
            .map(|rule| rule.old_names.len())
            .sum::<usize>(),
        9
    );
    let mut entries: BTreeMap<_, _> = rules
        .migrations
        .iter()
        .enumerate()
        .map(|(index, rule)| (rule.old_names[0].clone(), index))
        .collect();
    assert_eq!(migrations::apply(&mut entries, &rules.migrations), 8);
    for (index, rule) in rules.migrations.iter().enumerate() {
        assert_eq!(entries[&rule.new_name], index);
    }
    assert_eq!(migrations::apply(&mut entries, &rules.migrations), 0);
    assert_eq!(migrate(json!({})).1, 0);
}

#[test]
fn rejects_unknown_schema_and_order_dependent_metadata() {
    let mut catalog = migrations::catalog().unwrap();
    catalog.schema = 2;
    assert!(migrations::validate(&catalog).is_err());
    catalog.schema = 1;
    let overlapping = catalog.migrations[1].new_name.clone();
    catalog.migrations[0].old_names.push(overlapping);
    assert!(migrations::validate(&catalog).is_err());
}

#[test]
fn independent_normalization_preserves_callers_merge_policy() {
    let (incoming, _) = migrate(json!({"ShowAllRoles":{"enabled":true}}));
    let (mut saved, _) = migrate(json!({"AlwaysExpandRoles":{"enabled":false}}));
    saved.extend(incoming);
    assert_eq!(saved["AlwaysExpandRoles"], json!({"enabled":true}));
    // The development importer deliberately uses the reverse merge policy.
    let (mut incoming, _) = migrate(json!({"ShowAllRoles":{"enabled":true}}));
    incoming.extend(migrate(json!({"AlwaysExpandRoles":{"enabled":false}})).0);
    assert_eq!(incoming["AlwaysExpandRoles"], json!({"enabled":false}));
}

#[test]
fn native_preference_representation_moves_without_reinterpreting_settings() {
    let mut preferences: BTreeMap<String, embercord_core::Preference> =
        serde_json::from_value(json!({"ShowAllRoles":{
            "requested_enabled":false,"settings":{"unknown":[false,null,"x"]}
        }}))
        .unwrap();
    assert_eq!(migrations::migrate(&mut preferences).unwrap(), 1);
    assert!(!preferences["AlwaysExpandRoles"].requested_enabled);
    assert_eq!(
        preferences["AlwaysExpandRoles"].settings["unknown"],
        json!([false, null, "x"])
    );
    assert!(!preferences.contains_key("ShowAllRoles"));
}
