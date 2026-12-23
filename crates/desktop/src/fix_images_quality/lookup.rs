//! Resolve one borrowed image source before the ordinary viewer checks its
//! providers. Do not retain native pointers, query strings, or resource owners.
use super::viewer::ViewerSource;
#[cfg(test)]
use super::{Handoff, SelectedStill};
use crate::native_layout_read::read;
use embercord_features::fix_images_quality::select_viewer_still;
use phoenix_hook::x86;

const ITEM_BYTES: usize = 0x2f8;
pub(super) const MAX_SOURCE_BYTES: usize = 16 * 1024;

/// Synchronous arguments of the ordinary viewer's source call. The native
/// renderer clones the selected item, so compare bytes, not allocation identity.
#[cfg(test)]
pub(super) struct ViewerLookup<'a> {
    pub(super) site: usize,
    pub(super) viewer: usize,
    pub(super) owner: SelectedStill,
    pub(super) source: &'a str,
    /// A missing argument uses the default only on the verified ordinary
    /// branch with no alternate source or motion parameter.
    pub(super) freeze: Option<bool>,
}

fn word(base: usize, offset: usize) -> Option<usize> {
    read(base, offset).map(usize::from_le_bytes)
}

#[cfg(test)]
impl ViewerLookup<'_> {
    fn matches(&self, selection_offset: usize) -> Option<()> {
        let owner = self.owner;
        if !owner.valid() {
            return None;
        }
        let current = Selection::read(self.viewer, selection_offset)?;
        if (current.items, current.count, current.index)
            != (owner.items, owner.count, owner.selection)
        {
            return None;
        }
        current.matches_source(self.source)
    }
}

/// A viewer lent by its own render callback. This value never outlives that
/// callback. Unlike deferred UI actions it has no cached selection to refresh.
struct Selection {
    items: usize,
    #[cfg(test)]
    count: usize,
    index: usize,
}

impl Selection {
    fn read(viewer: usize, selection_offset: usize) -> Option<Self> {
        if viewer == 0 || !viewer.is_multiple_of(8) {
            return None;
        }
        let items = word(viewer, 0x218)?;
        let count = word(viewer, 0x220)?;
        let index = word(viewer, selection_offset)?;
        if items == 0 || !items.is_multiple_of(8) || index >= count {
            return None;
        }
        items.checked_add(count.checked_mul(ITEM_BYTES)?)?;
        Some(Self {
            items,
            #[cfg(test)]
            count,
            index,
        })
    }

    fn matches_source(&self, source: &str) -> Option<()> {
        if source.is_empty() || source.len() > MAX_SOURCE_BYTES {
            return None;
        }
        let item = self
            .items
            .checked_add(self.index.checked_mul(ITEM_BYTES)?)?;
        // The ordinary visible branch excludes the alternate provider tag,
        // both presentation flags and the three non-image media kinds.
        if !matches!(u32::from_le_bytes(read(item, 0x10)?), 0 | 1 | 3 | 4)
            || read::<1>(item, 0x2e8)? != [0]
            || read::<1>(item, 0x2f1)? != [0]
            || read::<1>(item, 0x2f2)?[0] < 3
        {
            return None;
        }
        (owned_source(item, 0x40)? == source).then_some(())
    }
}

/// Only the verified 101989 render calls this synchronously. Inspect the
/// cloned span, then re-read the *live* selection immediately before use.
/// No deferred key, synthetic window identity, or saved URL is needed.
pub(super) fn ordinary_viewer(
    layout: &ViewerSource,
    viewer: usize,
    bytes: usize,
    len: usize,
    secondary: u8,
) -> Option<String> {
    if !layout.omitted_motion
        || secondary != 0
        || bytes == 0
        || !(1..=MAX_SOURCE_BYTES).contains(&len)
    {
        return None;
    }
    bytes.checked_add(len)?;
    let value = x86::read_memory(bytes, len)?;
    if value.len() != len {
        return None;
    }
    let source = std::str::from_utf8(&value).ok()?;
    let selected = select_viewer_still(source, false, true)?;
    if selected.as_str().len() > MAX_SOURCE_BYTES {
        return None;
    }
    // A non-default provider can resolve its own image before the ordinary
    // path. Its request and cache key must stay together.
    let provider = word(viewer, 0x398)?;
    if matches!(provider, 0x8000_0000_0000_0002 | 0x8000_0000_0000_0004) {
        return None;
    }
    Selection::read(viewer, layout.selection_offset)?.matches_source(source)?;
    Some(selected.into())
}

/// Read exactly one bounded native String during its owner's immutable borrow.
pub(super) fn owned_source(owner: usize, offset: usize) -> Option<String> {
    let slot = owner.checked_add(offset)?;
    let capacity = word(slot, 0)?;
    let data = word(slot, 8)?;
    let len = word(slot, 16)?;
    if data == 0
        || !(1..=MAX_SOURCE_BYTES).contains(&len)
        || len > capacity
        || capacity > isize::MAX as usize
    {
        return None;
    }
    data.checked_add(len)?;
    let bytes = x86::read_memory(data, len)?;
    if bytes.len() != len {
        return None;
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
impl Handoff {
    /// The caller lends a verified live ordinary viewer for this call only.
    /// The host copies the selected bytes synchronously and returns its own
    /// result. An absent override leaves all original host arguments untouched.
    pub(super) fn with_viewer_source<T>(
        &self,
        layout: &ViewerSource,
        input: ViewerLookup<'_>,
        current: impl FnOnce() -> Option<(usize, SelectedStill)>,
        load: impl FnOnce(&str) -> T,
    ) -> Option<T> {
        if !self.enabled_at_startup
            || layout.site != input.site
            || input.source.len() > MAX_SOURCE_BYTES
        {
            return None;
        }
        let freeze = match input.freeze {
            Some(explicit) => explicit,
            None if layout.omitted_motion => false,
            None => return None,
        };
        let selected = select_viewer_still(input.source, freeze, self.enabled_at_startup)?;
        if current()? != (input.viewer, input.owner) {
            return None;
        }
        // Check the list, item and live string after the last callback.
        input.matches(layout.selection_offset)?;
        Some(load(selected.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, num::NonZeroU64};

    const SOURCE: &str = "https://media.discordapp.net/attachments/10/20/item.gif?width=97&hm=synthetic&animated=true#image";
    const CDN: &str = "https://cdn.discordapp.com/attachments/10/20/item.gif?width=97&hm=synthetic&animated=false&format=webp#image";

    fn put(bytes: &mut [u64], offset: usize, value: usize) {
        bytes[offset / 8] = value as u64;
    }

    fn exercise(layout: &ViewerSource) {
        let enabled = Handoff {
            enabled_at_startup: true,
        };
        let disabled = Handoff {
            enabled_at_startup: false,
        };
        let mut items = [0u64; ITEM_BYTES * 2 / 8];
        let mut viewer = [0u64; 0x580 / 8];
        let base = viewer.as_ptr() as usize;
        let key = SelectedStill {
            window: 10,
            viewer_key: 20,
            viewer_map: 30,
            items: items.as_ptr() as usize,
            count: 2,
            selection: 1,
            generation: NonZeroU64::MIN,
        };
        put(&mut viewer, 0x218, key.items);
        put(&mut viewer, 0x220, key.count);
        put(&mut viewer, layout.selection_offset, key.selection);
        let selected = SOURCE.to_owned();
        let cloned = selected.clone();
        assert_ne!(cloned.as_ptr(), selected.as_ptr());
        let item = &mut items[ITEM_BYTES / 8..];
        put(item, 0x40, selected.capacity());
        put(item, 0x48, selected.as_ptr() as usize);
        put(item, 0x50, selected.len());
        put(item, 0x2f0, 3 << 16);
        let input = || ViewerLookup {
            site: layout.site,
            viewer: base,
            owner: key,
            source: &cloned,
            freeze: Some(true),
        };
        let current = || Some((base, key));
        let calls = Cell::new(0);
        let load = |src: &str| {
            calls.set(calls.get() + 1);
            assert_eq!(src, CDN);
            41
        };
        assert_eq!(
            enabled.with_viewer_source(layout, input(), current, load),
            Some(41)
        );
        assert_eq!(calls.get(), 1);

        let ordinary = || ViewerLookup {
            freeze: None,
            ..input()
        };
        let unfrozen = "https://cdn.discordapp.com/attachments/10/20/item.gif?width=97&hm=synthetic&animated=true#image";
        assert_eq!(
            enabled.with_viewer_source(layout, ordinary(), current, str::to_owned),
            layout.omitted_motion.then(|| unfrozen.to_owned())
        );
        let direct = |src: &str, secondary| {
            ordinary_viewer(layout, base, src.as_ptr() as usize, src.len(), secondary)
        };
        assert_eq!(
            direct(&cloned, 0),
            layout.omitted_motion.then(|| unfrozen.to_owned())
        );
        assert!(direct(&cloned, 1).is_none());
        assert!(
            direct(
                "https://media.discordapp.net/attachments/10/20/stale.gif",
                0
            )
            .is_none()
        );
        for provider in [0x8000_0000_0000_0002, 0x8000_0000_0000_0004] {
            put(&mut viewer, 0x398, provider);
            assert!(direct(&cloned, 0).is_none());
        }
        put(&mut viewer, 0x398, 0);
        // A stock fallback must not receive an override or a stale borrow.
        assert!(
            disabled
                .with_viewer_source(layout, input(), || panic!(), load)
                .is_none()
        );
        for changed in [
            ViewerLookup {
                site: layout.site + 1,
                ..input()
            },
            ViewerLookup {
                source: "https://media.discordapp.net/attachments/10/20/item.gif?width=97&hm=different&animated=true#image",
                ..input()
            },
        ] {
            assert!(
                enabled
                    .with_viewer_source(layout, changed, current, load)
                    .is_none()
            );
        }
        for state in [
            None,
            Some((base + 8, key)),
            Some((
                base,
                SelectedStill {
                    generation: NonZeroU64::new(2).unwrap(),
                    ..key
                },
            )),
        ] {
            assert!(
                enabled
                    .with_viewer_source(layout, input(), || state, load)
                    .is_none()
            );
        }
        for (off, value) in [(0x218, 0), (0x220, 1), (layout.selection_offset, 0)] {
            let original = viewer[off / 8];
            let replaced = || {
                put(&mut viewer, off, value);
                current()
            };
            assert!(
                enabled
                    .with_viewer_source(layout, input(), replaced, load)
                    .is_none()
            );
            viewer[off / 8] = original;
        }
        for (off, value) in [
            (0x10, 2),
            (0x10, 5),
            (0x2e8, 1),
            (0x2f0, 3 << 16 | 1 << 8),
            (0x2f0, 2 << 16),
            (0x40, 0),
            (0x48, 0),
            (0x50, usize::MAX),
        ] {
            let original = item[off / 8];
            put(item, off, value);
            assert!(
                enabled
                    .with_viewer_source(layout, input(), current, load)
                    .is_none()
            );
            assert!(
                enabled
                    .with_viewer_source(layout, ordinary(), current, |_| panic!())
                    .is_none()
            );
            assert!(direct(&cloned, 0).is_none());
            item[off / 8] = original;
        }
        assert_eq!(calls.get(), 1);
        assert_eq!(
            enabled.with_viewer_source(layout, input(), current, load),
            Some(41)
        );
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn current_selected_source_accepts_only_the_live_cloned_still() {
        for selection_offset in [0x4b8, 0x4f8] {
            exercise(&ViewerSource {
                site: 1,
                target: 2,
                selection_offset,
                omitted_motion: selection_offset == 0x4f8,
            });
        }
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn signed_viewer_layout_scopes_source_to_current_item_before_delivery() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = crate::reference_scan::ReferenceScan::new(file.image());
        let layout = super::super::viewer::locate(&scan).expect("ordinary native viewer source");
        exercise(&layout)
    }
}
