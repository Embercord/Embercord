//! Borrow the ordinary tile's source variants together. Keep the primary
//! and motion choices in their native slots through the synchronous handoff.
use super::{
    ChatAttachment, Handoff, Surface, attachment, committed_original_in_chat,
    lookup::{MAX_SOURCE_BYTES, owned_source},
    variants::Variants,
};
use crate::native_layout_read::{read, word};
use embercord_features::{
    fix_images_quality::{Options, same_attachment, select_source},
    message_logger::Attachment,
};

/// The caller lends one canonical attachment and its derived record from the
/// same sent message while the ordinary tile is selecting its sources.
pub(super) struct ChatLookup<'a> {
    pub(super) site: usize,
    pub(super) row: ChatAttachment,
    pub(super) attachment: &'a Attachment,
    pub(super) record: usize,
    /// Present only on the later single-image constructor call, where the
    /// caller lends the exact string from the active native tile.
    pub(super) single_span: Option<&'a str>,
}

impl ChatLookup<'_> {
    fn original(&self) -> Option<&str> {
        let fields = self.attachment.fields.as_object()?;
        let source = match fields.get("proxy_url") {
            None | Some(serde_json::Value::Null) => fields.get("url")?.as_str()?,
            Some(value) => match value.as_str()? {
                "" => fields.get("url")?.as_str()?,
                src => src,
            },
        };
        (source.len() <= MAX_SOURCE_BYTES).then_some(source)
    }

    fn eligible(&self, layout: &Variants) -> bool {
        (self.site == layout.tile_select_call || Some(self.site) == layout.single_call)
            && self.record != 0
            && self.record.is_multiple_of(8)
            && word(self.record, 0) == Some(1)
            && word(self.record, 8) == Some(self.row.attachment.get())
            && read::<1>(self.record, 0x2d1) == Some([0xff])
    }

    // Decode the same branch as the native selector. On a paired record,
    // +0x20 can be a copy of the motion URL while the first tile is frozen.
    fn verify_sources(&self, layout: &Variants, src: &str) -> Option<(bool, bool)> {
        if !self.eligible(layout) {
            return None;
        }
        if word(self.record, layout.still)? == layout.absent {
            let primary = owned_source(self.record, layout.primary)?;
            // The inspected one-source constructor accepts a span and
            // geometry only. Vencord treats an omitted argument as unfrozen.
            // Neither pair absence nor an unknown call proves omission.
            return (Some(self.site) == layout.single_call
                && self.single_span == Some(primary.as_str())
                && same_attachment(src, &primary))
            .then_some((false, false));
        }
        if self.site != layout.tile_select_call
            || self.single_span.is_some()
            || read::<1>(self.record, layout.pair_tag)? != [layout.still_motion_tag]
        {
            return None;
        }
        let still = owned_source(self.record, layout.still)?;
        let motion = owned_source(self.record, layout.motion)?;
        let primary = owned_source(self.record, layout.primary)?;
        let chosen = match read::<1>(self.record, layout.primary_motion)?[0] {
            0 => &still,
            1 => &motion,
            _ => return None,
        };
        if &primary != chosen || !same_attachment(src, &still) || !same_attachment(src, &motion) {
            return None;
        }
        Some((true, true))
    }
}

impl Handoff {
    pub(super) fn with_chat_sources<T>(
        &self,
        layout: &Variants,
        input: &ChatLookup<'_>,
        current: impl FnOnce() -> Option<(ChatAttachment, usize)>,
        load: impl FnOnce(&str, Option<&str>) -> T,
    ) -> Option<T> {
        if !self.enabled_at_startup {
            return None;
        }
        self.chat_sources_with(layout, input, committed_original_in_chat()?, current, load)
    }

    fn chat_sources_with<T>(
        &self,
        layout: &Variants,
        input: &ChatLookup<'_>,
        original_images_in_chat: bool,
        current: impl FnOnce() -> Option<(ChatAttachment, usize)>,
        load: impl FnOnce(&str, Option<&str>) -> T,
    ) -> Option<T> {
        if !self.enabled_at_startup || current()? != (input.row, input.record) {
            return None;
        }
        let src = input.original()?;
        let (freeze, paired) = input.verify_sources(layout, src)?;
        let image = attachment::source(
            input.attachment,
            input.row.attachment,
            Surface::Chat,
            src,
            freeze,
        )?;
        let options = Options {
            enabled: self.enabled_at_startup,
            original_images_in_chat,
        };
        let first = select_source(image, options)?;
        let alternate = if paired {
            Some(select_source(
                embercord_features::fix_images_quality::ImageSource {
                    freeze: false,
                    ..image
                },
                options,
            )?)
        } else {
            None
        };
        Some(load(
            first.as_str(),
            alternate.as_ref().map(|url| url.as_str()),
        ))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::message_logger_background::gateway_attachments;
    use embercord_features::message_logger::MessageKey;
    use serde_json::json;
    use std::{cell::Cell, num::NonZeroU64};

    const SRC: &str = "https://media.discordapp.net/attachments/10/20/test.gif?ex=a&is=b&hm=c";
    const STILL: &str = "https://media.discordapp.net/attachments/10/20/test.gif?ex=a&is=b&hm=c&format=png&width=80";
    const MOTION: &str = "https://media.discordapp.net/attachments/10/20/test.gif?format=webp&ex=a&is=b&hm=c&animated=true";
    const ORIGINAL: &str = "https://cdn.discordapp.com/attachments/10/20/test.gif?ex=a&is=b&hm=c";

    fn string(record: &mut [u64], offset: usize, src: &'static str) {
        let at = offset / 8;
        record[at..at + 3].copy_from_slice(&[
            src.len() as u64,
            src.as_ptr() as u64,
            src.len() as u64,
        ]);
    }
    fn byte(record: &mut [u64], offset: usize, value: u8) {
        let mut bytes = record[offset / 8].to_le_bytes();
        bytes[offset % 8] = value;
        record[offset / 8] = u64::from_le_bytes(bytes);
    }

    pub(in crate::fix_images_quality) fn exercise(layout: &Variants) {
        let row = ChatAttachment {
            message: MessageKey::new(10, 11).unwrap(),
            attachment: NonZeroU64::new(20).unwrap(),
            generation: NonZeroU64::MIN,
        };
        let attachment = gateway_attachments(json!([{"id":"20","url":ORIGINAL,"proxy_url":SRC,
            "content_type":"image/gif","width":4000,"height":2400,"filename":"test.gif"
        }]))
        .unwrap()
        .pop()
        .unwrap();
        let mut record = [0u64; 0x2d8 / 8];
        record[0] = 1;
        record[1] = 20;
        byte(&mut record, 0x2d1, 0xff);
        byte(&mut record, layout.pair_tag, layout.still_motion_tag);
        string(&mut record, layout.still, STILL);
        string(&mut record, layout.motion, MOTION);
        string(&mut record, layout.primary, MOTION);
        byte(&mut record, layout.primary_motion, 1);
        let mut lookup = ChatLookup {
            site: layout.tile_select_call,
            row,
            attachment: &attachment,
            record: record.as_ptr() as usize,
            single_span: None,
        };
        let active = Handoff {
            enabled_at_startup: true,
        };
        let disabled = Handoff {
            enabled_at_startup: false,
        };
        let count = Cell::new(0);
        let base = lookup.record;
        let current = || Some((row, base));
        let capture = |first: &str, alternate: Option<&str>| {
            count.set(count.get() + 1);
            (first.to_owned(), alternate.map(str::to_owned))
        };
        let request = |input: &ChatLookup<'_>, original| {
            active.chat_sources_with(layout, input, original, current, capture)
        };
        assert!(
            disabled
                .with_chat_sources(layout, &lookup, || panic!(), capture)
                .is_none()
        );
        assert_eq!(
            request(&lookup, false),
            Some((
                format!("{SRC}&animated=false&format=webp&width=2000&height=1200"),
                Some(format!("{SRC}&animated=true&width=2000&height=1200"))
            ))
        );
        byte(&mut record, layout.primary_motion, 0);
        assert!(request(&lookup, false).is_none());
        string(&mut record, layout.primary, STILL);
        assert_eq!(
            request(&lookup, true),
            Some((
                format!("{ORIGINAL}&animated=false&format=webp"),
                Some(format!("{ORIGINAL}&animated=true"))
            ))
        );
        for value in [
            "https://media.discordapp.net/attachments/10/20/test.gif?ex=a&is=b&hm=d",
            "https://media.discordapp.net/attachments/10/21/test.gif?ex=a&is=b&hm=c",
            "https://proxy.example.invalid/attachments/10/20/test.gif?ex=a&is=b&hm=c",
        ] {
            string(&mut record, layout.motion, value);
            assert!(request(&lookup, false).is_none());
        }
        string(&mut record, layout.motion, MOTION);
        byte(&mut record, layout.pair_tag, 7);
        assert!(request(&lookup, false).is_none());
        record[layout.still / 8] = u64::MAX;
        assert!(request(&lookup, false).is_none());
        lookup.single_span = Some(STILL);
        assert!(request(&lookup, true).is_none());
        if let Some(single) = layout.single_call {
            lookup.site = single;
            lookup.single_span = Some(MOTION);
            assert!(request(&lookup, true).is_none());
            lookup.single_span = Some(STILL);
            assert_eq!(
                request(&lookup, true),
                Some((format!("{ORIGINAL}&animated=true"), None))
            );
        }
        let reopened = ChatAttachment {
            generation: NonZeroU64::new(2).unwrap(),
            ..row
        };
        assert!(
            active
                .chat_sources_with(layout, &lookup, false, || Some((reopened, base)), capture)
                .is_none()
        );
        record[1] = 21;
        assert!(request(&lookup, false).is_none());
        record[1] = 20;
        byte(&mut record, 0x2d1, 0);
        assert!(request(&lookup, false).is_none());
        assert_eq!(count.get(), 2 + usize::from(layout.single_call.is_some()));
    }

    #[test]
    fn current_tile_gets_the_still_and_motion_pair_together() {
        exercise(&Variants {
            primary: 0x20,
            still: 0x50,
            motion: 0x80,
            absent: u64::MAX,
            pair_tag: 0xb0,
            still_motion_tag: 2,
            primary_motion: 0x2cd,
            tile_select_call: 1,
            single_call: Some(2),
        });
    }
}
