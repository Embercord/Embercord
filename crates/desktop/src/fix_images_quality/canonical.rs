//! Verify ordinary chat stills against the canonical Store under its own
//! lease. A row projection identifies the attachment, not the URL or freeze
//! decision. Those must be supplied by the actual source resolver.

use super::{ChatAttachment, Handoff, Route, Surface, attachment};
use crate::{
    context_menu_official_locators::SelectedMessage,
    message_actions::official_store::{Lease, MessageState},
    message_logger_attachment_media::{Layout, StillMetadata},
    message_logger_attachment_snapshot as snapshot,
    reference_scan::ReferenceScan,
};
use embercord_features::message_logger::Attachment;

pub(super) struct Projection {
    reader: snapshot::Reader,
    layout: Layout,
    still: StillMetadata,
}

impl Projection {
    pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, message: &SelectedMessage) -> Option<Self> {
        Some(Self {
            reader: snapshot::prepare(scan, message)?,
            layout: snapshot::prepare_render_probe(scan, message).ok()?.media,
            still: snapshot::still_metadata(scan, message)?,
        })
    }

    /// # Safety
    /// The caller lends the current ordinary projection's immutable Message
    /// and derived row, and a live, independent Store read lease for that
    /// same render. No lookup is allowed after the projection ends.
    pub(super) unsafe fn copy_still(
        &self,
        lease: &Lease<'_>,
        row: ChatAttachment,
        message: *const u8,
        derived: *const u8,
    ) -> Option<ChatStill> {
        if message.is_null() || derived.is_null() {
            return None;
        }
        let key = row.message;
        // SAFETY: compare the Store's own live message with the projection
        // before reading either vector. Only the owned snapshot may leave.
        unsafe {
            lease.with_message(
                key.channel().get(),
                key.message().get(),
                |raw, canonical| {
                    if raw != message || canonical.state != MessageState::Sent {
                        return None;
                    }
                    let selected = self.layout.single_attachment(
                        raw as usize,
                        derived as usize,
                        Some(&self.still),
                    )?;
                    if selected != row.attachment {
                        return None;
                    }
                    let [only]: [Attachment; 1] = self.reader.copy(raw, key)?.try_into().ok()?;
                    matching_still(row, only)
                },
            )
        }
    }
}

// Keep the checked generation with the owned data. Do not retain it in
// the plugin or accept a new generation from a later lookup.
pub(super) struct ChatStill {
    row: ChatAttachment,
    snapshot: Attachment,
}

fn matching_still(row: ChatAttachment, only: Attachment) -> Option<ChatStill> {
    (only.id == row.attachment
        && !only.deleted
        && matches!(
            only.fields.get("content_type")?.as_str()?,
            "image/jpeg" | "image/png"
        ))
    .then_some(ChatStill {
        row,
        snapshot: only,
    })
}

impl Handoff {
    /// Called after the Store guard is released. The effective source and
    /// motion decision belong to this particular native lookup. Recheck
    /// the row generation immediately before the disconnected continuation.
    pub(super) fn record_chat_still(
        &self,
        verified: &ChatStill,
        src: &str,
        freeze: bool,
        original_in_chat: impl FnOnce() -> Option<bool>,
        current: impl FnOnce() -> Option<ChatAttachment>,
        record: impl FnOnce(&str),
    ) -> bool {
        let row = verified.row;
        let still = &verified.snapshot;
        let Some(input) = attachment::source(still, row.attachment, Surface::Chat, src, freeze)
        else {
            return false;
        };
        self.record_with(
            Route::Chat(row),
            input,
            original_in_chat,
            || current().map(Route::Chat),
            record,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        context_menu_official_locators as menus, message_logger_background::gateway_attachments,
    };
    use embercord_features::message_logger::MessageKey;
    use serde_json::json;
    use std::num::NonZeroU64;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn signed_projection_and_canonical_serializer() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let meta = menus::locate_scanned(&scan).unwrap();
        let (message, _) = menus::locate_action_scanned(&scan, &meta).unwrap();
        assert!(Projection::prepare(&scan, &message).is_some());
    }

    #[test]
    fn canonical_chat_still_follows_selected_proxy_and_refuses_replaced_rows() {
        let row = ChatAttachment {
            message: MessageKey::new(10, 21).unwrap(),
            attachment: NonZeroU64::new(20).unwrap(),
            generation: NonZeroU64::MIN,
        };
        let proxy = "https://proxy.example.invalid/attachments/10/20/still.png";
        let original = "https://cdn.discordapp.com/attachments/10/20/still.png";
        let fixture = |id: &str, mime: &str| {
            gateway_attachments(json!([{
                "id": id, "filename": "still.png", "url": original, "proxy_url": proxy,
                "content_type": mime, "width": 4000, "height": 2400
            }]))
            .unwrap()
            .pop()
            .unwrap()
        };
        assert!(matching_still(row, fixture("30", "image/png")).is_none());
        assert!(matching_still(row, fixture("20", "image/gif")).is_none());
        let still = matching_still(row, fixture("20", "image/png")).unwrap();
        let active = Handoff {
            enabled_at_startup: true,
        };
        let mut results = Vec::new();
        let mut run = |src: &str, current: ChatAttachment, enabled: bool| {
            active.record_chat_still(
                &still,
                src,
                true,
                || Some(enabled),
                || Some(current),
                |candidate| results.push(candidate.to_owned()),
            )
        };
        assert!(run(proxy, row, false));
        assert!(run(proxy, row, true));
        assert!(!run(
            original,
            ChatAttachment {
                generation: NonZeroU64::new(2).unwrap(),
                ..row
            },
            true
        ));
        assert!(!run(
            "https://proxy.example.invalid/attachments/10/20/other.png",
            row,
            true
        ));
        assert_eq!(
            results,
            [
                format!("{proxy}?animated=false&width=2000&height=1200"),
                format!("{original}?animated=false")
            ]
        );
    }
}
