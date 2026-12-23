//! Positions the stock private rows selected by the PinDMs layout.

use embercord_features::pin_dms::{Options, PinDms, Session};
use std::{collections::HashMap, num::NonZeroU64};

pub(crate) const HEADER_HEIGHT: f32 = 40.0;

/// One current stock private row and its measurement in logical pixels.
#[derive(Clone, Copy)]
pub(crate) struct StockRow {
    pub(crate) channel: NonZeroU64,
    pub(crate) ordinal: usize,
    pub(crate) height: f32,
}

pub(crate) enum SlotKind {
    Category {
        id: String,
        collapsed: bool,
    },
    Ordinary {
        collapse_enabled: bool,
        collapsed: bool,
    },
    Channel {
        channel: NonZeroU64,
        stock_ordinal: usize,
    },
}

pub(crate) struct Slot {
    pub(crate) top: f32,
    pub(crate) height: f32,
    pub(crate) kind: SlotKind,
}

pub(crate) struct Index {
    pub(crate) shortcut_extent: f32,
    pub(crate) slots: Vec<Slot>,
    pub(crate) selected_top: Option<f32>,
    pub(crate) navigation: Vec<NonZeroU64>,
    pub(crate) extent: f32,
}

impl Index {
    fn push(&mut self, kind: SlotKind, height: f32) -> Option<()> {
        let top = self.extent;
        let next = top + height;
        if !next.is_finite() || next <= top {
            return None;
        }
        self.slots.push(Slot { top, height, kind });
        self.extent = next;
        Some(())
    }

    fn push_channels(
        &mut self,
        channels: &[&str],
        measured: &HashMap<&str, &StockRow>,
        selected: Option<NonZeroU64>,
    ) -> Option<()> {
        for &channel in channels {
            let row = measured.get(channel)?;
            if selected == Some(row.channel) {
                self.selected_top = Some(self.extent);
            }
            self.push(
                SlotKind::Channel {
                    channel: row.channel,
                    stock_ordinal: row.ordinal,
                },
                row.height,
            )?;
        }
        Some(())
    }
}

/// Stock private rows arrive in the owner's current order. The caller retains
/// the leading shortcuts and supplies their combined extent in logical pixels.
pub(crate) fn build<A: Clone + Ord>(
    pins: &PinDms<A>,
    session: &Session,
    options: Options,
    stock: &[StockRow],
    shortcut_extent: f32,
    selected: Option<NonZeroU64>,
) -> Option<Index> {
    if !shortcut_extent.is_finite()
        || shortcut_extent < 0.0
        || stock
            .windows(2)
            .any(|pair| pair[0].ordinal >= pair[1].ordinal)
    {
        return None;
    }

    // The feature uses the saved string IDs. Every admitted ID also needs
    // an unambiguous original stock row so its renderer and height are known.
    let stock_ids: Vec<_> = stock.iter().map(|row| row.channel.to_string()).collect();
    let stock_order: Vec<_> = stock_ids.iter().map(String::as_str).collect();
    let mut measured = HashMap::with_capacity(stock.len());
    for (&id, row) in stock_order.iter().zip(stock) {
        if !row.height.is_finite() || row.height <= 0.0 || measured.insert(id, row).is_some() {
            return None;
        }
    }

    let selected_id = selected.map(|channel| channel.to_string());
    let layout = pins.layout(
        session,
        options,
        &stock_order,
        selected_id.as_deref(),
        |channel| measured.contains_key(channel),
    )?;
    let navigation = layout
        .navigation
        .into_iter()
        .map(|channel| measured.get(channel).map(|row| row.channel))
        .collect::<Option<Vec<_>>>()?;
    let mut index = Index {
        shortcut_extent,
        slots: Vec::new(),
        selected_top: None,
        navigation,
        extent: shortcut_extent,
    };
    for rows in layout.categories {
        index.push(
            SlotKind::Category {
                id: rows.category.id.clone(),
                collapsed: rows.category.collapsed,
            },
            HEADER_HEIGHT,
        )?;
        index.push_channels(&rows.channels, &measured, selected)?;
    }
    if let Some(rows) = layout.uncategorized {
        index.push(
            SlotKind::Ordinary {
                collapse_enabled: rows.collapse_enabled,
                collapsed: rows.collapsed,
            },
            HEADER_HEIGHT,
        )?;
        index.push_channels(&rows.channels, &measured, selected)?;
    }
    Some(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_features::pin_dms::{Category, DEFAULT_COLOR, PinOrder};
    use std::collections::BTreeMap;

    fn id(n: u64) -> NonZeroU64 {
        NonZeroU64::new(n).unwrap()
    }

    fn stock(channel: u64, ordinal: usize, height: f32) -> StockRow {
        StockRow {
            channel: id(channel),
            ordinal,
            height,
        }
    }

    fn category(id: &str, channels: &[&str]) -> Category {
        Category {
            id: id.into(),
            name: id.into(),
            color: DEFAULT_COLOR,
            channels: channels
                .iter()
                .map(|channel| (*channel).to_owned())
                .collect(),
            collapsed: false,
        }
    }

    fn channel_rows(index: &Index) -> Vec<(NonZeroU64, usize, f32)> {
        index
            .slots
            .iter()
            .filter_map(|row| match row.kind {
                SlotKind::Channel {
                    channel,
                    stock_ordinal,
                } => Some((channel, stock_ordinal, row.height)),
                _ => None,
            })
            .collect()
    }

    fn category_top(index: &Index, expected: &str) -> f32 {
        index
            .slots
            .iter()
            .find_map(|row| {
                matches!(&row.kind, SlotKind::Category {id, ..} if id == expected)
                    .then_some(row.top)
            })
            .unwrap()
    }

    #[test]
    fn collapsing_selected_category_moves_the_next_group_by_the_measured_hidden_row() {
        let mut pins = PinDms::new(BTreeMap::from([(
            "account",
            vec![
                category("first", &["11", "99", "12"]),
                category("next", &["21"]),
                category("empty", &[]),
            ],
        )]));
        let session = pins.bind_account(Some("account")).unwrap();
        let stock = [
            stock(12, 4, 43.5),
            stock(30, 5, 51.0),
            stock(21, 7, 62.0),
            stock(11, 8, 31.25),
        ];
        let options = Options {
            pin_order: PinOrder::Custom,
            can_collapse_dm_section: true,
            ..Options::default()
        };
        let expanded = build(&pins, &session, options, &stock, 112.5, Some(id(12))).unwrap();
        assert_eq!(expanded.shortcut_extent, 112.5);
        assert_eq!(expanded.slots[0].top, expanded.shortcut_extent);
        assert_eq!(expanded.slots[0].height, HEADER_HEIGHT);
        assert_eq!(
            channel_rows(&expanded),
            [
                (id(11), 8, 31.25),
                (id(12), 4, 43.5),
                (id(21), 7, 62.0),
                (id(30), 5, 51.0)
            ]
        );
        assert_eq!(expanded.selected_top, Some(183.75));
        assert_eq!(expanded.navigation, [id(11), id(12), id(21), id(30)]);

        assert!(pins.set_collapsed(&session, "first", true));
        let collapsed = build(&pins, &session, options, &stock, 112.5, Some(id(12))).unwrap();
        assert!(matches!(
            &collapsed.slots[0].kind,
            SlotKind::Category { id, collapsed: true } if id == "first"
        ));
        assert_eq!(collapsed.slots[0].height, HEADER_HEIGHT);
        assert_eq!(
            channel_rows(&collapsed),
            [(id(12), 4, 43.5), (id(21), 7, 62.0), (id(30), 5, 51.0)]
        );
        assert_eq!(collapsed.selected_top, Some(152.5));
        assert_eq!(collapsed.navigation, [id(21), id(30)]);
        for header in ["next", "empty"] {
            assert_eq!(
                category_top(&expanded, header) - category_top(&collapsed, header),
                stock[3].height
            );
        }
        assert_eq!(expanded.extent - collapsed.extent, stock[3].height);
        assert!(matches!(
            collapsed.slots[collapsed.slots.len() - 2].kind,
            SlotKind::Ordinary {
                collapse_enabled: true,
                collapsed: false
            }
        ));

        let options = Options {
            dm_section_collapsed: true,
            ..options
        };
        let ordinary_collapsed =
            build(&pins, &session, options, &stock, 112.5, Some(id(30))).unwrap();
        assert!(ordinary_collapsed.selected_top.is_none());
        assert_eq!(ordinary_collapsed.navigation, [id(21), id(30)]);
        assert!(matches!(
            ordinary_collapsed.slots.last().unwrap().kind,
            SlotKind::Ordinary {
                collapse_enabled: true,
                collapsed: true
            }
        ));
        let only_pins = [stock[0], stock[2], stock[3]];
        let no_ordinary = build(&pins, &session, options, &only_pins, 112.5, Some(id(12))).unwrap();
        assert!(
            matches!(&no_ordinary.slots.last().unwrap().kind, SlotKind::Category { id, .. } if id == "empty")
        );
    }

    #[test]
    fn incomplete_or_ambiguous_stock_measurements_refuse_the_index() {
        let mut pins = PinDms::new(BTreeMap::from([(
            "account",
            vec![category("pinned", &["11"])],
        )]));
        let session = pins.bind_account(Some("account")).unwrap();
        let options = Options::default();
        for rows in [
            [stock(11, 3, 32.0), stock(12, 4, f32::NAN)],
            [stock(11, 3, 32.0), stock(12, 4, 0.0)],
            [stock(11, 3, 32.0), stock(12, 3, 42.0)],
            [stock(11, 3, 32.0), stock(11, 4, 42.0)],
        ] {
            assert!(build(&pins, &session, options, &rows, 90.0, None).is_none());
        }
        let rows = [stock(11, 3, 32.0)];
        for extent in [-1.0, f32::INFINITY, f32::MAX] {
            assert!(build(&pins, &session, options, &rows, extent, None).is_none());
        }
        pins.bind_account(Some("replacement")).unwrap();
        assert!(build(&pins, &session, options, &rows, 90.0, None).is_none());
    }
}
