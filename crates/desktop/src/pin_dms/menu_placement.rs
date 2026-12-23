//! Verified DM menu placement. Current direct menus provide an inline
//! action ID. Other menus use the observed inline or static label.
use super::{super::Contribution, MenuItem, RawMenuVec};
#[cfg(feature = "native-development-hooks")]
use std::sync::{Mutex, OnceLock};
use std::{num::NonZeroU64, panic::AssertUnwindSafe};

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Direct,
    Group,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "native-development-hooks", derive(serde::Serialize))]
pub(crate) struct Placement {
    mark_read: usize,
    matches: usize,
    index: Option<usize>,
    preceding_tag: Option<u64>,
    following_tag: Option<u64>,
    inline_labels: usize,
    static_labels: usize,
    shared_labels: usize,
}

#[cfg(feature = "native-development-hooks")]
static RESULTS: Mutex<[Option<Placement>; 2]> = Mutex::new([None, None]);

#[cfg(feature = "native-development-hooks")]
pub(crate) fn receipt() -> Option<[Option<Placement>; 2]> {
    let rows = *RESULTS.lock().ok()?;
    rows.iter().any(Option::is_some).then_some(rows)
}

/// # Safety
/// The caller owns the verified direct or group DM builder's initialized output.
pub(super) unsafe fn contribute_local(
    out: *mut RawMenuVec,
    kind: Kind,
    target: NonZeroU64,
) -> bool {
    unsafe { insert(out, kind, |_| {}, || Some(target), Vec::new) }
}

/// # Safety
/// The caller owns the verified, guarded DM builder's initialized output.
#[cfg(feature = "native-development-hooks")]
pub(super) unsafe fn contribute_trial(out: *mut RawMenuVec, kind: Kind, target: NonZeroU64) {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if !*ENABLED.get_or_init(|| {
        super::rendered_fixture_requested()
            && std::env::var_os("EMBERCORD_OFFICIAL_PIN_DMS_PLACEMENT").is_some_and(|s| s == "1")
    }) || !super::guard_ready()
    {
        return;
    }
    unsafe {
        insert(
            out,
            kind,
            |placement| record(kind, placement),
            || None,
            || {
                if matches!(kind, Kind::Group)
                    && crate::message_logger_ui::verified_group_target(target).is_none()
                {
                    return Vec::new();
                }
                crate::pin_dms::trial::offers(target)
            },
        )
    };
}

/// # Safety
/// The caller owns the complete native output until return and it has the
/// item layout proved by the conversation preflight.
unsafe fn insert(
    out: *mut RawMenuVec,
    kind: Kind,
    report: impl FnOnce(Placement),
    target: impl FnOnce() -> Option<NonZeroU64>,
    actions: impl FnOnce() -> Vec<Contribution>,
) -> bool {
    std::panic::catch_unwind(AssertUnwindSafe(|| {
        let Some(symbols) = super::super::SYMBOLS.get() else {
            return false;
        };
        match symbols.item_bytes {
            0x210 => unsafe { insert_items::<0x210>(symbols, out, kind, report, target, actions) },
            0x220 => unsafe { insert_items::<0x220>(symbols, out, kind, report, target, actions) },
            _ => false,
        }
    }))
    .unwrap_or(false)
}

/// # Safety
/// The verified conversation converter returns an owned Vec of N-byte items.
unsafe fn insert_items<const N: usize>(
    symbols: &super::super::Symbols,
    out: *mut RawMenuVec,
    kind: Kind,
    report: impl FnOnce(Placement),
    target: impl FnOnce() -> Option<NonZeroU64>,
    actions: impl FnOnce() -> Vec<Contribution>,
) -> bool {
    let menu = unsafe { &*out };
    if menu.len == 0 || !valid_storage::<N>(menu) {
        return false;
    }
    let items = unsafe { std::slice::from_raw_parts(menu.ptr.cast::<MenuItem<N>>(), menu.len) };
    let placement = unsafe { inspect(items, kind) };
    report(placement);
    let Some(index) = placement.anchor(kind) else {
        return false;
    };
    let before = menu.len;
    if let Some(target) = target() {
        let Some(factory) = crate::pin_dms::menu::children(target) else {
            return true;
        };
        if !unsafe { super::super::append_pin_submenu(symbols, out, factory) } {
            return false;
        }
    } else {
        let actions = actions();
        if actions.is_empty() {
            return true;
        }
        unsafe { super::super::append(symbols, out, actions) };
    }
    // Both forms can grow the Vec. Reacquire its actual initialized prefix.
    let after = unsafe { &mut *out };
    if valid_storage::<N>(after) {
        let items =
            unsafe { std::slice::from_raw_parts_mut(after.ptr.cast::<MenuItem<N>>(), after.len) };
        return position_appended(items, before, index);
    }
    false
}

pub(super) fn valid_storage<const N: usize>(out: &RawMenuVec) -> bool {
    matches!(N, 0x210 | 0x220)
        && out.len <= out.cap
        && out.cap <= isize::MAX as usize / N
        && !out.ptr.is_null()
        && out.ptr.cast::<u64>().is_aligned()
}

fn position_appended<const N: usize>(
    items: &mut [MenuItem<N>],
    before: usize,
    index: usize,
) -> bool {
    if index >= before || before >= items.len() {
        return false;
    }
    let count = items.len() - before;
    // Rotate complete MaybeUninit slots. Each stock and contributed item retains its
    // label and callback owners, and both sets keep their relative order.
    items[index..].rotate_right(count);
    true
}

#[cfg(feature = "native-development-hooks")]
fn record(kind: Kind, placement: Placement) {
    if let Ok(mut results) = RESULTS.lock()
        && results[kind as usize].replace(placement) != Some(placement)
    {
        crate::message_logger_background::receipt_changed();
    }
}

impl Placement {
    fn anchor(self, kind: Kind) -> Option<usize> {
        let index = self.index?;
        // On this host Close DM ends a section and Leave Group is a singleton
        // section. Refuse an unexpected layout instead of guessing its position.
        let before = self.preceding_tag?;
        let after = self.following_tag?;
        (self.matches == 1
            && after != 2
            && match kind {
                Kind::Direct => before == 2,
                Kind::Group => before == after,
            })
        .then_some(index)
    }
}

/// # Safety
/// All tags are initialized. Only Action2 has the two checked SharedString fields.
unsafe fn inspect<const N: usize>(items: &[MenuItem<N>], kind: Kind) -> Placement {
    let expected: &[u8] = match kind {
        Kind::Direct => b"Close DM",
        Kind::Group => b"Leave Group",
    };
    let tag = |item: &MenuItem<N>| unsafe { item.as_ptr().cast::<u64>().read_unaligned() };
    let mut result = Placement::default();
    for (i, item) in items.iter().enumerate() {
        if tag(item) != 2 {
            continue;
        }
        // The shared locator verifies the moved label at props+0x90 and the
        // item ID at props+0xa8. Only the inline variant initializes bytes 1..=len.
        let props = unsafe { item.as_ptr().cast::<u8>().add(0x20) };
        let equals = |offset: usize, value: &[u8]| unsafe {
            let slot = props.add(offset);
            value.len() < 0x18
                && usize::from(slot.read()) == value.len()
                && std::slice::from_raw_parts(slot.add(1), value.len()) == value
        };
        result.mark_read += usize::from(equals(0xa8, b"mark-channel-read"));
        let label = unsafe { props.add(0x90) };
        let variant = unsafe { label.read() };
        match variant {
            0..=0x17 => result.inline_labels += 1,
            0x18 => result.static_labels += 1,
            0x19 => result.shared_labels += 1,
            _ => continue,
        }
        let matched = match (N, kind, variant) {
            // The current direct builder assigns the eight-byte ID through
            // the verified Action2 setter. Never follow the localized label's
            // pointer or accept an unrelated action with the same text.
            (0x220, Kind::Direct, _) => equals(0xa8, b"close-dm"),
            (_, _, 0..=0x17) => equals(0x90, expected),
            (_, _, 0x18) => {
                // Same representation as OwnedLabel::from_static. The checked
                // native constructor and drop pair identify an immutable borrowed
                // string. Only compare exactly sized literals during this borrow.
                let len = unsafe { label.add(16).cast::<usize>().read_unaligned() };
                if len == expected.len() {
                    let ptr = unsafe { label.add(8).cast::<*const u8>().read_unaligned() };
                    !ptr.is_null() && unsafe { std::slice::from_raw_parts(ptr, len) } == expected
                } else {
                    false
                }
            }
            _ => false,
        };
        if matched {
            result.matches += 1;
            result.index = (result.matches == 1).then_some(i);
        }
    }
    if let Some(index) = result.index {
        result.preceding_tag = index.checked_sub(1).map(|i| tag(&items[i]));
        result.following_tag = items.get(index + 1).map(tag);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(tag: u64, id: &[u8], label: &[u8]) -> MenuItem {
        sized_item(tag, id, label)
    }

    fn sized_item<const N: usize>(tag: u64, id: &[u8], label: &[u8]) -> MenuItem<N> {
        assert!(matches!(N, 0x210 | 0x220));
        let mut item = MenuItem::<N>::uninit();
        let ptr = item.as_mut_ptr().cast::<u8>();
        unsafe {
            ptr.cast::<u64>().write_unaligned(tag);
            if tag == 2 {
                for (offset, value) in [(0xb0, label), (0xc8, id)] {
                    assert!(value.len() < 0x18);
                    ptr.add(offset).write(value.len() as u8);
                    ptr.add(offset + 1)
                        .copy_from_nonoverlapping(value.as_ptr(), value.len());
                }
            }
        }
        item
    }

    #[test]
    fn current_direct_menu_requires_one_close_id_independent_of_label_storage() {
        let action = sized_item::<0x220>;
        let note = action(2, b"note", b"Add Friend Nickname");
        let close = action(2, b"close-dm", b"DM schliessen");
        let divider = action(4, b"", b"");
        let position =
            |rows: &[MenuItem<0x220>]| unsafe { inspect(rows, Kind::Direct).anchor(Kind::Direct) };
        assert_eq!(position(&[note, close, divider]), Some(1));
        for variant in [0x18, 0x19] {
            let mut localized = close;
            // Only the label tag is needed. No borrowed or shared pointer
            // should be followed when the builder supplies the action ID.
            unsafe { localized.as_mut_ptr().cast::<u8>().add(0xb0).write(variant) };
            assert_eq!(position(&[note, localized, divider]), Some(1));
        }
        let wrong_id = action(2, b"other", b"Close DM");
        assert_eq!(position(&[note, wrong_id, divider]), None);
        assert_eq!(
            position(&[note, close, divider, note, close, divider]),
            None
        );
        assert_eq!(position(&[divider, close, divider]), None);
        assert_eq!(position(&[note, close, note]), None);
        assert_eq!(position(&[note, action(3, b"", b""), divider]), None);
    }

    #[test]
    fn placement_is_specific_to_the_menu_and_refuses_duplicate_matches() {
        let mark = item(2, b"mark-channel-read", b"Mark as Read");
        let built_in = item(2, b"", b"Pin");
        let close = item(2, b"", b"Close DM");
        let leave = item(2, b"", b"Leave Group");
        let other = item(4, b"", b"");
        let direct = [mark, built_in, close, other];
        let result = unsafe { inspect(&direct, Kind::Direct) };
        assert_eq!(
            (result.mark_read, result.matches, result.index),
            (1, 1, Some(2))
        );
        assert_eq!(
            (result.preceding_tag, result.following_tag),
            (Some(2), Some(4))
        );
        assert_eq!(unsafe { inspect(&direct, Kind::Group) }.index, None);
        let group = [mark, other, leave, other];
        let result = unsafe { inspect(&group, Kind::Group) };
        assert_eq!((result.index, result.preceding_tag), (Some(2), Some(4)));
        let duplicate = unsafe { inspect(&[mark, close, close], Kind::Direct) };
        assert_eq!(
            (duplicate.matches, duplicate.index, duplicate.preceding_tag),
            (2, None, None)
        );
    }

    #[test]
    fn inactive_and_shared_variants_and_wrong_length_static_are_not_followed() {
        let mut labels = [item(2, b"", b""); 2];
        for (item, tag) in labels.iter_mut().zip([0x18, 0x19]) {
            unsafe { item.as_mut_ptr().cast::<u8>().add(0xb0).write(tag) };
        }
        unsafe {
            labels[0]
                .as_mut_ptr()
                .cast::<u8>()
                .add(0xc0)
                .cast::<usize>()
                .write_unaligned(0)
        };
        let result = unsafe { inspect(&labels, Kind::Group) };
        assert_eq!(
            (result.static_labels, result.shared_labels, result.matches),
            (1, 1, 0)
        );
    }

    fn static_action(label: &'static [u8]) -> MenuItem {
        let mut action = item(2, b"", b"");
        unsafe {
            let slot = action.as_mut_ptr().cast::<u8>().add(0xb0);
            slot.write(0x18);
            slot.add(8)
                .cast::<*const u8>()
                .write_unaligned(label.as_ptr());
            slot.add(16).cast::<usize>().write_unaligned(label.len());
        }
        action
    }

    fn static_label(item: &MenuItem) -> Option<&[u8]> {
        let ptr = item.as_ptr().cast::<u8>();
        // SAFETY: the tests construct each row with item or static_action. Only the latter
        // initializes a static label pointer and length, which are borrowed here.
        unsafe {
            if ptr.cast::<u64>().read_unaligned() != 2 || ptr.add(0xb0).read() != 0x18 {
                return None;
            }
            let bytes = ptr.add(0xb8).cast::<*const u8>().read_unaligned();
            let len = ptr.add(0xc0).cast::<usize>().read_unaligned();
            Some(std::slice::from_raw_parts(bytes, len))
        }
    }

    #[test]
    fn guarded_static_anchors_keep_stock_and_successfully_appended_actions_in_order() {
        let pin = static_action(b"Pin");
        let note = static_action(b"Add Friend Nickname");
        let close = static_action(b"Close DM");
        let leave = static_action(b"Leave Group");
        let first = static_action(b"New Test Category");
        let last = static_action(b"Pin to Test Category");
        let divider = item(4, b"", b"");
        for (kind, prior, anchor) in [(Kind::Direct, note, close), (Kind::Group, divider, leave)] {
            let mut rows = vec![pin, prior, anchor, divider];
            let position = unsafe { inspect(&rows, kind) }.anchor(kind);
            assert_eq!(position, Some(2));
            let before = rows.len();
            // The middle contribution was refused while the other two were appended.
            rows.extend([Some(first), None, Some(last)].into_iter().flatten());
            assert!(position_appended(&mut rows, before, position.unwrap()));
            assert_eq!(unsafe { inspect(&rows, kind) }.index, Some(4));
            assert_eq!(
                rows.iter().map(static_label).collect::<Vec<_>>(),
                [&pin, &prior, &first, &last, &anchor, &divider].map(static_label)
            );
        }
        let misplaced = [pin, note, leave, divider];
        assert_eq!(
            unsafe { inspect(&misplaced, Kind::Group) }.anchor(Kind::Group),
            None
        );
        let duplicated = [pin, close, divider, note, close, divider];
        assert_eq!(
            unsafe { inspect(&duplicated, Kind::Direct) }.anchor(Kind::Direct),
            None
        );
    }

    #[test]
    fn single_pin_dms_action_precedes_only_an_exact_stock_anchor() {
        let mark = static_action(b"Mark as Read");
        let close = static_action(b"Close DM");
        let leave = static_action(b"Leave Group");
        let pin_dms = static_action(b"Pin DMs");
        let divider = item(4, b"", b"");
        for (kind, prior, anchor) in [(Kind::Direct, mark, close), (Kind::Group, divider, leave)] {
            let mut rows = vec![mark, prior, anchor, divider];
            let index = unsafe { inspect(&rows, kind) }.anchor(kind).unwrap();
            let before = rows.len();
            rows.push(pin_dms);
            assert!(position_appended(&mut rows, before, index));
            assert_eq!(
                rows.iter().map(static_label).collect::<Vec<_>>(),
                [&mark, &prior, &pin_dms, &anchor, &divider].map(static_label)
            );
            assert_eq!(
                unsafe { inspect(&[mark, prior, divider], kind) }.anchor(kind),
                None
            );
            assert_eq!(
                unsafe {
                    inspect(
                        &[mark, prior, anchor, divider, prior, anchor, divider],
                        kind,
                    )
                }
                .anchor(kind),
                None
            );
        }
    }

    #[test]
    fn current_menu_rotates_entire_slots_at_the_verified_label() {
        fn slot(tag: u64, text: &[u8], owner: u8) -> MenuItem<0x220> {
            let mut item = [owner; 0x220];
            item[..8].copy_from_slice(&tag.to_ne_bytes());
            item[0xb0] = text.len() as u8;
            item[0xb1..0xb1 + text.len()].copy_from_slice(text);
            item[0xc8] = 0;
            MenuItem::new(item)
        }
        let divider = slot(4, b"", 0xaa);
        let leave = slot(2, b"Leave Group", 0xbb);
        let pin = slot(2, b"Pin DMs", 0xcc);
        let mut items = [divider, leave, divider, pin];
        // These slots have complete labels, tags and IDs. The last item
        // represents one successful append after the menu was inspected.
        let placement = unsafe { inspect(&items[..3], Kind::Group) };
        let index = placement.anchor(Kind::Group).unwrap();
        assert_eq!(index, 1);
        assert!(position_appended(&mut items, 3, index));
        for (got, expected) in items.into_iter().zip([divider, pin, leave, divider]) {
            assert_eq!(unsafe { got.assume_init() }, unsafe {
                expected.assume_init()
            });
        }
    }

    #[test]
    fn position_appended_refuses_no_additions_and_invalid_ranges() {
        let pin = static_action(b"Pin");
        let close = static_action(b"Close DM");
        let last = static_action(b"Pin to Test Category");
        let original = [pin, close, last];
        for (before, anchor) in [(3, 1), (4, 1), (0, 0), (2, 2), (2, usize::MAX)] {
            let mut rows = original;
            assert!(!position_appended(&mut rows, before, anchor));
            assert_eq!(
                rows.iter().map(static_label).collect::<Vec<_>>(),
                original.each_ref().map(static_label)
            );
        }
    }
}
