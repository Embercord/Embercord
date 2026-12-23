use super::*;

/// A publication is private to the verified Workspace, including on Friends.
/// A weak pointer detects a settings save without keeping old profiles alive.
#[derive(Clone)]
pub(super) struct Stamp {
    pub view: usize,
    pub route: menu::MenuRoute,
    pub profile: Weak<Profile>,
}
impl Stamp {
    pub(super) fn read(view: usize, window: usize) -> Option<Self> {
        if view == 0 {
            return None;
        }
        Some(Self {
            view,
            route: menu::workspace_route_for_window(window as *mut c_void)?,
            profile: Arc::downgrade(&config::active_profile(super::super::ID)?),
        })
    }

    pub(super) fn same(a: Option<&Self>, b: Option<&Self>) -> bool {
        match (a, b) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.view == b.view && a.route == b.route && a.profile.ptr_eq(&b.profile)
            }
            _ => false,
        }
    }
}

pub(super) struct Projection {
    pub stamp: Stamp,
    pub workspace: usize,
    pub scroller: usize,
    pub top_count: usize,
    pub serial: u64,
    pub index: index::Index,
    pub key_inputs: Vec<u64>,
    pub empty: bool,
    pub stock: Vec<NonZeroU64>,
    headers: header_actions::List,
}

fn keys(index: &index::Index, stock: &[NonZeroU64]) -> Option<Vec<u64>> {
    // The existing last shortcut key now hosts the first visible header.
    // New keys distinguish each remaining category and the ordinary section.
    // These are only inputs to the stock list's ephemeral key hash.
    if !matches!(
        index.slots.first()?.kind,
        SlotKind::Category { .. } | SlotKind::Ordinary { .. }
    ) {
        return None;
    }
    // The list retains the row's interactive state by key. Moving the row
    // across the pinned boundary must retire that state along with its menu.
    // Only the list's presentation key changes. Selection, navigation and
    // the actual row callback continue to use the original channel ID.
    const PINNED: u64 = 1 << 63;
    let mut pinned = matches!(index.slots[0].kind, SlotKind::Category { .. });
    let mut extra = u64::MAX;
    let mut reserved: std::collections::HashSet<_> = stock.iter().map(|n| n.get()).collect();
    let mut result = Vec::with_capacity(index.slots.len() - 1);
    for slot in &index.slots[1..] {
        let input = match slot.kind {
            SlotKind::Channel { channel, .. } if !pinned => channel.get(),
            SlotKind::Channel { channel, .. } => {
                let key = channel.get() ^ PINNED;
                if key == 0 || !reserved.insert(key) {
                    return None;
                }
                key
            }
            _ => {
                pinned = matches!(slot.kind, SlotKind::Category { .. });
                let key = extra;
                if !reserved.insert(key) {
                    return None;
                }
                extra = extra.checked_sub(1)?;
                key
            }
        };
        result.push(input);
    }
    Some(result)
}

impl Projection {
    pub(super) fn matches(&self, pass: &Pass, stamp: &Stamp, top: usize, ids: &[u64]) -> bool {
        self.workspace == pass.workspace
            && self.top_count == top
            && Stamp::same(Some(&self.stamp), Some(stamp))
            && self.stock.iter().map(|n| n.get()).eq(ids.iter().copied())
            && word(pass.view, 0x4f8).and_then(|state| word(state as usize, 0x48))
                == Some(self.scroller as u64)
    }

    pub(super) unsafe fn new(
        pass: Pass,
        stamp: Stamp,
        top_count: usize,
        stock: Vec<NonZeroU64>,
    ) -> Option<Self> {
        if !(1..=128).contains(&top_count) {
            return None;
        }
        // Use the exact top model just published by the update. Each shortcut
        // has its own measurement. The last is the movable DM section header.
        let state = usize::try_from(word(pass.view, 0x4f8)?).ok()?;
        if state == 0 || word(state, 0x140)? != top_count as u64 || word(state, 0x68)? == u64::MAX {
            return None;
        }
        let scroller = word(state, 0x48)? as usize;
        let top = state.checked_add(0x68)?;
        let len = word(top, 0x10)?;
        let extra = crate::native_layout_read::read::<1>(top, 0x18)?[0];
        if scroller == 0 || extra > 1 || len.checked_add(1 + u64::from(extra))? != top_count as u64
        {
            return None;
        }
        let total = top_count.checked_add(stock.len())?.checked_add(1)?;
        let height = |n| {
            let px = unsafe { (binding().height)(n, top, total) };
            (px.is_finite() && px > 0.0 && px < 2048.0).then_some(px)
        };
        let mut y = 0.0;
        for i in 0..top_count - 1 {
            y += height(i)?;
        }
        let ordinary = height(top_count - 1)?;
        let selected = unsafe { binding().selection.selected(pass.workspace, pass.context) }?;
        if selected != stamp.route.selected
            && (selected.is_some() || stock.contains(&stamp.route.selected?))
        {
            return None;
        }
        let measured = stock
            .iter()
            .enumerate()
            .map(|(i, &channel)| {
                Some(StockRow {
                    channel,
                    ordinal: top_count + i,
                    height: height(top_count + i)?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let mut index = trial::sidebar_index(stamp.route, &measured, y)?;
        let mut categories = 0;
        for slot in &mut index.slots {
            slot.top = y;
            match slot.kind {
                // The original heading, divider and Create Message action keep
                // the same native measurement with or without the chevron.
                SlotKind::Ordinary { .. } => slot.height = ordinary,
                SlotKind::Category { .. } => categories += 1,
                SlotKind::Channel { channel, .. } if Some(channel) == selected => {
                    index.selected_top = Some(y)
                }
                _ => {}
            }
            y += slot.height;
        }
        if categories > 256 {
            return None;
        }
        index.extent = y;
        let key_inputs = keys(&index, &stock)?;
        let headers = header_actions::List::new(pass.window as *mut c_void)?;
        let serial = SERIAL.with(|n| {
            n.set(n.get().checked_add(1)?);
            Some(n.get())
        })?;
        Some(Self {
            stamp,
            workspace: pass.workspace,
            scroller,
            top_count,
            serial,
            index,
            empty: key_inputs.is_empty(),
            key_inputs,
            stock,
            headers,
        })
    }

    pub(super) unsafe fn draw(&self, row: rows::RowContext) -> Option<rows::Row> {
        let i = row.ordinal.checked_sub(row.stock_header)?;
        if i >= self.index.slots.len() {
            let original_end = self.top_count + self.stock.len();
            // The host appends an empty-state row when no additional keys
            // remain. Never let it resolve to a hidden conversation.
            return Some(rows::Row::Stock(
                original_end
                    + usize::from(
                        self.stock.is_empty() && (!self.empty || i > self.index.slots.len()),
                    ),
            ));
        }
        let slot = &self.index.slots[i];
        match &slot.kind {
            SlotKind::Channel { stock_ordinal, .. } => Some(rows::Row::Stock(*stock_ordinal)),
            SlotKind::Ordinary {
                collapse_enabled: false,
                ..
            } => Some(rows::Row::Stock(row.stock_header)),
            SlotKind::Ordinary { collapsed, .. } => Some(rows::Row::Ordinary {
                key: self.serial,
                height: slot.height,
                collapsed: *collapsed,
                activate: toggle_section,
            }),
            SlotKind::Category { id, .. } => {
                let ordinal = self.index.slots[..i]
                    .iter()
                    .filter(|s| matches!(s.kind, SlotKind::Category { .. }))
                    .count();
                let header = trial::header(self.stamp.route, id)?;
                let divs = crate::message_events::current_div_owner()?;
                let div = unsafe {
                    self.headers
                        .render_slot(row.window as *mut c_void, divs, ordinal, header)
                }?;
                Some(rows::Row::Header(div.into_raw()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_features::pin_dms::{Category, Options, PinDms, PinOrder};
    use std::collections::BTreeMap;

    #[test]
    fn list_refreshes_once_per_publication_route_or_disable() {
        let saved = Arc::new(Profile::default());
        let next = Arc::new(Profile::default());
        let stamp = |profile: &Arc<Profile>, generation| Stamp {
            view: 1,
            route: menu::MenuRoute::for_test(None, generation),
            profile: Arc::downgrade(profile),
        };
        let old = stamp(&saved, 1);
        assert!(Stamp::same(Some(&old), Some(&stamp(&saved, 1))));
        let published = stamp(&next, 1);
        drop(saved);
        assert!(!Stamp::same(Some(&old), Some(&published)));
        assert!(Stamp::same(Some(&published), Some(&stamp(&next, 1))));
        assert!(!Stamp::same(Some(&published), Some(&stamp(&next, 2))));
        assert!(!Stamp::same(Some(&published), None));
        assert!(Stamp::same(None, None));
        assert!(!Stamp::same(None, Some(&published)));
    }

    #[test]
    fn native_keys_match_category_header_then_stock_displacement() {
        let categories = vec![
            Category {
                id: "x".into(),
                name: "Focus".into(),
                color: 1,
                channels: vec!["300".into(), "100".into()],
                collapsed: true,
            },
            Category {
                id: "y".into(),
                name: "Empty".into(),
                color: 2,
                channels: vec![],
                collapsed: false,
            },
        ];
        let mut pins = PinDms::new(BTreeMap::from([(1, categories)]));
        let session = pins.bind_account(Some(1)).unwrap();
        let stock = [100, 200, 300].map(|n| NonZeroU64::new(n).unwrap());
        let measured = stock
            .iter()
            .enumerate()
            .map(|(i, &channel)| StockRow {
                channel,
                ordinal: i + 4,
                height: 44.0,
            })
            .collect::<Vec<_>>();
        let options = Options {
            pin_order: PinOrder::Custom,
            ..Options::default()
        };
        let index =
            index::build(&pins, &session, options, &measured, 110., Some(stock[0])).unwrap();
        assert_eq!(
            keys(&index, &stock),
            Some(vec![(1 << 63) | 100, u64::MAX, u64::MAX - 1, 200])
        );
        assert_eq!(index.selected_top, Some(150.));
        assert_eq!(index.navigation, vec![stock[1]]);
        assert!(matches!(
            index.slots[1].kind,
            SlotKind::Channel {
                stock_ordinal: 4,
                ..
            }
        ));
        assert_eq!(keys(&index, &[NonZeroU64::MAX]), None);
        assert_eq!(
            keys(&index, &[NonZeroU64::new((1 << 63) | 100).unwrap()]),
            None
        );
    }

    #[test]
    fn pin_dms_only_rekeys_the_moved_row_on_pin_and_unpin() {
        let stock = [101, 202, 303].map(|n| NonZeroU64::new(n).unwrap());
        let measured = stock
            .iter()
            .enumerate()
            .map(|(i, &channel)| StockRow {
                channel,
                ordinal: i + 4,
                height: 44.0,
            })
            .collect::<Vec<_>>();
        let render = |channels: &[&str]| {
            let categories = vec![Category {
                id: "p".into(),
                name: "Pinned".into(),
                color: 1,
                channels: channels.iter().map(|s| s.to_string()).collect(),
                collapsed: false,
            }];
            let mut pins = PinDms::new(BTreeMap::from([(1, categories)]));
            let session = pins.bind_account(Some(1)).unwrap();
            let index = index::build(
                &pins,
                &session,
                Options {
                    pin_order: PinOrder::Custom,
                    ..Options::default()
                },
                &measured,
                110.,
                None,
            )
            .unwrap();
            let keys = keys(&index, &stock).unwrap();
            index.slots[1..]
                .iter()
                .zip(keys)
                .filter_map(|(slot, key)| {
                    let SlotKind::Channel {
                        channel,
                        stock_ordinal,
                    } = slot.kind
                    else {
                        return None;
                    };
                    assert_eq!(stock[stock_ordinal - 4], channel);
                    Some((channel.get(), key))
                })
                .collect::<BTreeMap<_, _>>()
        };
        let ordinary = render(&["101"]);
        let pinned = render(&["101", "202"]);
        assert_eq!(ordinary[&101], pinned[&101]);
        assert_eq!(ordinary[&303], pinned[&303]);
        assert_ne!(ordinary[&202], pinned[&202]);
        assert_eq!(pinned, render(&["202", "101"]));
        assert_eq!(ordinary, render(&["101"]));
    }
}
