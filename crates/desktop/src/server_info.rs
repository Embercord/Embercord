//! Server Info's guild-menu and shared image viewer handoff.
//! The caller owns native menu, parent and cache witnesses.

use crate::dynamic_image_modal::{
    DynamicImageModal, ImageItem, OpenImage, Parent, RequestedSize, Ticket,
};
use embercord_features::server_info::{
    self, Dimensions, Guild, ImageKind, ImageViewer, MemberRequestIntent, MenuItem, MenuSurface,
    Owner, Relationships, Selection, ServerInfo, StoreSnapshot, Tab, TabVisit, ViewerItem,
};

#[cfg(target_arch = "x86_64")]
#[path = "server_info/people.rs"]
pub(crate) mod people;
#[cfg(target_arch = "x86_64")]
mod panel;
#[cfg(target_arch = "x86_64")]
#[path = "server_info/guild.rs"]
pub(crate) mod guild;
#[cfg(target_arch = "x86_64")]
pub(crate) mod native;
#[cfg(target_arch = "x86_64")]
mod display;
#[cfg(target_arch = "x86_64")]
mod art;

pub(crate) fn panel_open() -> bool {
    #[cfg(target_arch = "x86_64")]
    { native::panel_open() }
    #[cfg(not(target_arch = "x86_64"))]
    { false }
}

pub(crate) struct Action(MenuItem<u64>);

impl Action {
    pub(crate) fn item(&self) -> &MenuItem<u64> {
        &self.0
    }
}

pub(crate) fn menu_action(
    surface: MenuSurface,
    has_privacy_group: bool,
    guild: Option<u64>,
) -> Option<Action> {
    server_info::menu_item(surface, has_privacy_group, guild).map(Action)
}

pub(crate) struct Opened {
    parent: Parent,
    selection: Selection<u64>,
}

impl Opened {
    pub(crate) fn selection(&self) -> &Selection<u64> {
        &self.selection
    }
}

pub(crate) struct Opening {
    pub(crate) modal: Opened,
    pub(crate) dismiss_previous_image: Option<Ticket>,
}

pub(crate) struct Dismissal {
    pub(crate) dismiss_image: Option<Ticket>,
}

/// Scoped to the native Window which owns the Server Info modal.
#[derive(Default)]
pub(crate) struct ServerInfoModal {
    model: ServerInfo<u64, u64, String>,
    last_parent: Option<Parent>,
}

impl ServerInfoModal {
    /// Activate the action's exact guild under a verified fresh parent mount.
    pub(crate) fn activate(
        &mut self,
        action: Action,
        parent: Parent,
        viewer: &mut DynamicImageModal,
    ) -> Option<Opening> {
        if !parent.follows(self.last_parent) || !viewer.can_mount_parent(parent) {
            return None;
        }
        let selection = self.model.open(action.0.guild);
        self.last_parent = Some(parent);
        Some(Opening {
            modal: Opened { parent, selection },
            dismiss_previous_image: viewer.mount_parent(parent),
        })
    }

    pub(crate) fn model(&self) -> &ServerInfo<u64, u64, String> {
        &self.model
    }

    pub(crate) fn accept_guild(
        &mut self,
        opened: &Opened,
        mut guild: StoreSnapshot<u64, Guild<u64, String>>,
    ) -> bool {
        if let Some(banner) = &mut guild.data.banner
            && let Some((prefix, size)) = banner.rsplit_once("?size=")
            && !size.is_empty()
            && size.bytes().all(|byte| byte.is_ascii_digit())
        {
            banner.replace_range(prefix.len() + "?size=".len().., "1024");
        }
        self.model.accept_guild(opened.selection(), guild)
    }

    pub(crate) fn select_tab(&mut self, opened: &Opened, tab: Tab) -> Option<TabVisit<u64>> {
        self.model.select_tab(opened.selection(), tab)
    }

    pub(crate) fn accept_owner(
        &mut self,
        visit: &TabVisit<u64>,
        guild_revision: u64,
        owner: StoreSnapshot<u64, Owner<u64, String>>,
    ) -> bool {
        self.model.accept_owner(visit, guild_revision, owner)
    }

    /// Accept a guild-tagged cache projection for this exact tab visit.
    pub(crate) fn accept_relationships(
        &mut self,
        visit: &TabVisit<u64>,
        snapshot: StoreSnapshot<u64, Relationships<u64>>,
    ) -> bool {
        self.model.accept_relationships(visit, snapshot)
    }

    /// Record local intent for the current modal and tab. Store updates still arrive as snapshots.
    pub(crate) fn accept_relationships_with_request(
        &mut self,
        visit: &TabVisit<u64>,
        snapshot: StoreSnapshot<u64, Relationships<u64>>,
        record: impl FnOnce(MemberRequestIntent<u64, u64>),
    ) -> bool {
        self.model
            .accept_relationships_with_request(visit, snapshot, record)
    }

    pub(crate) fn open_image(
        &self,
        opened: &Opened,
        kind: ImageKind,
        viewer: &mut DynamicImageModal,
    ) -> Option<OpenImage<String>> {
        let mut handoff = ImageHandoff {
            parent: opened.parent,
            viewer,
            request: None,
        };
        self.model
            .open_image(opened.selection(), kind, &mut handoff);
        handoff.request
    }

    pub(crate) fn close(
        &mut self,
        opened: &Opened,
        viewer: &mut DynamicImageModal,
    ) -> Option<Dismissal> {
        if !self.model.close(opened.selection()) {
            return None;
        }
        Some(Dismissal {
            dismiss_image: viewer.unmount_parent(opened.parent),
        })
    }
}

struct ImageHandoff<'a> {
    parent: Parent,
    viewer: &'a mut DynamicImageModal,
    request: Option<OpenImage<String>>,
}

impl ImageViewer<String> for ImageHandoff<'_> {
    fn open(&mut self, item: ViewerItem<'_, String>) {
        let (width, height) = match item.dimensions {
            Dimensions::WidthAndHeight { width, height } => (width, Some(u32::from(height))),
            Dimensions::WidthOnly { width } => (width, None),
        };
        let Some(size) = RequestedSize::new(Some(u32::from(width)), height) else {
            return;
        };
        self.request = self.viewer.open(
            self.parent,
            ImageItem {
                source: item.asset.clone(),
                original: None,
                size,
            },
        );
    }
}

#[cfg(test)]
#[path = "server_info/tests.rs"]
mod tests;

#[cfg(all(test, target_arch = "x86_64"))]
#[path = "server_info/menu_contract.rs"]
mod menu_contract;
