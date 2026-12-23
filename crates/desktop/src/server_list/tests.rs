use super::*;

// Synthetic item descriptions deliberately contain no actions.
#[derive(Debug, PartialEq)]
struct Item(&'static str);

fn read_all() -> Option<Item> {
    Some(Item("Read All"))
}

fn first() -> Option<Item> {
    Some(Item("first"))
}

fn second() -> Option<Item> {
    Some(Item("second"))
}

#[test]
fn places_read_all_after_stock_top_items_and_in_before_the_server_list() {
    let registry = Registry::new();
    assert!(registry.add(Position::Above, "ReadAllNotificationsButton", read_all));
    assert!(registry.add(Position::Above, "separate-top", second));
    assert!(registry.add(Position::In, "first", first));
    assert!(registry.add(Position::In, "second", second));

    let top = vec![Item("Home"), Item("Friends")];
    let servers = vec![Item("server A"), Item("folder"), Item("server B")];
    assert_eq!(
        registry.compose(Position::Above, top),
        [
            Item("Home"),
            Item("Friends"),
            Item("Read All"),
            Item("second")
        ]
    );
    assert_eq!(
        registry.compose(Position::In, servers),
        [
            Item("first"),
            Item("second"),
            Item("server A"),
            Item("folder"),
            Item("server B")
        ]
    );
    assert!(registry.remove(Position::Above, "ReadAllNotificationsButton"));
    assert_eq!(
        registry.compose(Position::Above, vec![Item("Home"), Item("Friends")]),
        [Item("Home"), Item("Friends"), Item("second")]
    );
}

#[test]
fn identities_deduplicate_per_position_and_readdition_moves_to_the_end() {
    let registry = Registry::new();
    assert!(registry.add(Position::Above, "same", first));
    assert!(!registry.add(Position::Above, "same", second));
    assert!(registry.add(Position::Above, "next", second));
    assert!(registry.add(Position::In, "same", read_all));
    assert_eq!(
        registry.compose(Position::Above, vec![]),
        [Item("first"), Item("second")]
    );

    assert!(registry.remove(Position::Above, "same"));
    assert!(!registry.remove(Position::Above, "same"));
    assert!(registry.add(Position::Above, "same", first));
    assert_eq!(
        registry.compose(Position::Above, vec![]),
        [Item("second"), Item("first")]
    );
    assert_eq!(registry.compose(Position::In, vec![]), [Item("Read All")]);

    assert!(registry.remove(Position::In, "same"));
    assert_eq!(
        registry.compose(Position::In, vec![Item("server")]),
        [Item("server")]
    );
}

#[test]
fn a_skipped_or_panicking_factory_does_not_remove_other_items() {
    fn panic_factory() -> Option<Item> {
        panic!("synthetic render failure")
    }
    fn skip_factory() -> Option<Item> {
        None
    }

    let registry = Registry::new();
    for position in [Position::Above, Position::In] {
        assert!(registry.add(position, "first", first));
        assert!(registry.add(position, "panic", panic_factory));
        assert!(registry.add(position, "skip", skip_factory));
        assert!(registry.add(position, "second", second));
    }
    assert_eq!(
        registry.compose(Position::Above, vec![Item("top")]),
        [Item("top"), Item("first"), Item("second")]
    );
    assert_eq!(
        registry.compose(Position::In, vec![Item("server")]),
        [Item("first"), Item("second"), Item("server")]
    );
}

#[test]
fn render_factories_run_unlocked_against_one_snapshot() {
    static REGISTRY: Registry<Item> = Registry::new();
    fn change_registry() -> Option<Item> {
        assert!(REGISTRY.at(Position::Above).try_lock().is_ok());
        REGISTRY.remove(Position::Above, "previous");
        REGISTRY.add(Position::Above, "replacement", second);
        Some(Item("change"))
    }

    assert!(REGISTRY.add(Position::Above, "change", change_registry));
    assert!(REGISTRY.add(Position::Above, "previous", first));
    assert_eq!(
        REGISTRY.compose(Position::Above, vec![]),
        [Item("change"), Item("first")]
    );
    assert_eq!(
        REGISTRY.compose(Position::Above, vec![]),
        [Item("change"), Item("second")]
    );
}
