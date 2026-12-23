use super::{Category, Options, PinDms, PinOrder, Session};
use std::collections::{HashMap, HashSet};

pub struct CategoryRows<'a> {
    pub category: &'a Category,
    pub channels: Vec<&'a str>,
}

pub struct UncategorizedRows<'a> {
    pub collapse_enabled: bool,
    pub collapsed: bool,
    pub channels: Vec<&'a str>,
}

/// The host retains its static rows above the categories and supplies its usual row renderer.
pub struct Layout<'a> {
    pub categories: Vec<CategoryRows<'a>>,
    pub uncategorized: Option<UncategorizedRows<'a>>,
    /// Source keyboard traversal prepends expanded pins to the ordinary DM order.
    pub navigation: Vec<&'a str>,
}

impl<A: Clone + Ord> PinDms<A> {
    /// Stock order comes from the current account's private-channel sort store.
    /// The caller resolves only private conversations that have a current native row.
    pub fn layout<'a>(
        &'a self,
        session: &Session,
        options: Options,
        stock_order: &[&'a str],
        selected: Option<&str>,
        available: impl Fn(&str) -> bool,
    ) -> Option<Layout<'a>> {
        let categories = self.categories(session)?;
        let membership: HashMap<_, _> = categories
            .iter()
            .enumerate()
            .flat_map(|(index, category)| {
                category
                    .channels
                    .iter()
                    .map(move |channel| (channel.as_str(), index))
            })
            .collect();

        let mut rows = vec![Vec::new(); categories.len()];
        let mut ordinary = Vec::new();
        let mut seen = HashSet::new();
        for channel in stock_order.iter().copied() {
            if !seen.insert(channel) || !available(channel) {
                continue;
            }
            match membership.get(channel) {
                Some(&index) if options.pin_order == PinOrder::LastMessage => {
                    rows[index].push(channel);
                }
                Some(_) => (),
                None => ordinary.push(channel),
            }
        }
        if options.pin_order == PinOrder::Custom {
            for (category, channels) in categories.iter().zip(&mut rows) {
                channels.extend(
                    category
                        .channels
                        .iter()
                        .map(String::as_str)
                        .filter(|channel| available(channel)),
                );
            }
        }

        let mut navigation = Vec::new();
        let categories = categories
            .iter()
            .zip(rows)
            .map(|(category, mut channels)| {
                if category.collapsed {
                    channels.retain(|channel| Some(*channel) == selected);
                } else {
                    navigation.extend_from_slice(&channels);
                }
                CategoryRows { category, channels }
            })
            .collect();
        navigation.extend_from_slice(&ordinary);
        let collapsed = options.can_collapse_dm_section && options.dm_section_collapsed;
        let uncategorized = (!ordinary.is_empty()).then(|| UncategorizedRows {
            collapse_enabled: options.can_collapse_dm_section,
            collapsed,
            channels: if collapsed { Vec::new() } else { ordinary },
        });
        Some(Layout {
            categories,
            uncategorized,
            navigation,
        })
    }
}
