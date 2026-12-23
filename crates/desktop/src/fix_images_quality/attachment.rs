//! Borrow the host's current image source after matching its attachment metadata.

use embercord_features::{
    fix_images_quality::{ImageSource, Surface},
    message_logger::Attachment,
};
use std::num::NonZeroU64;

/// The caller supplies the currently chosen source and freeze state from the
/// ordinary loader. A matching record establishes attachment facts for Handoff.
pub(super) fn source<'a>(
    row: &'a Attachment,
    expected: NonZeroU64,
    surface: Surface,
    src: &'a str,
    freeze: bool,
) -> Option<ImageSource<'a>> {
    if row.deleted || row.id != expected || src.is_empty() {
        return None;
    }
    let fields = row.fields.as_object()?;
    if fields.get("id")?.as_str()?.parse::<NonZeroU64>().ok()? != expected
        || !["url", "proxy_url"]
            .into_iter()
            .any(|key| fields.get(key).and_then(|value| value.as_str()) == Some(src))
    {
        return None;
    }

    // Use the canonical attachment's known concealment markers. A supplied
    // malformed flag is insufficient to establish ordinary visible media.
    let filename = fields.get("filename")?.as_str()?;
    if filename.is_empty()
        || filename.starts_with("SPOILER_")
        || fields
            .get("flags")
            .is_some_and(|value| value.as_u64() != Some(0))
        || fields
            .get("ephemeral")
            .is_some_and(|value| value.as_bool() != Some(false))
    {
        return None;
    }

    let content_type = fields.get("content_type")?.as_str()?;
    let subtype = content_type.strip_prefix("image/")?;
    if !subtype
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !subtype.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                )
        })
    {
        return None;
    }
    let dimension = |key| {
        let value = u32::try_from(fields.get(key)?.as_u64()?).ok()?;
        (value != 0).then_some(value)
    };
    Some(ImageSource {
        surface,
        src,
        width: dimension("width")?,
        height: dimension("height")?,
        content_type: Some(content_type),
        mosaic_style_alt: None,
        freeze,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message_logger_background::gateway_attachments;
    use serde_json::{Value, json};

    const ID: NonZeroU64 = NonZeroU64::MIN;
    const ORIGINAL: &str = "https://cdn.example.invalid/attachments/42/1/photo.gif?hm=synthetic";
    const PROXY: &str =
        "https://proxy.example.invalid/attachments/42/1/photo.gif?hm=synthetic&width=800";

    fn fields() -> Value {
        json!({
            "id": ID.to_string(),
            "filename": "photo.gif",
            "url": ORIGINAL,
            "proxy_url": PROXY,
            "width": 3000,
            "height": 1800,
            "content_type": "image/gif",
            "flags": 0,
            "ephemeral": false,
        })
    }

    fn decode(fields: Value) -> Attachment {
        gateway_attachments(Value::Array(vec![fields]))
            .unwrap()
            .pop()
            .unwrap()
    }

    #[test]
    fn exact_selected_source_preserves_metadata_and_loader_freeze() {
        let mut row = decode(fields());
        for (src, surface, freeze) in [
            (PROXY, Surface::Chat, false),
            (ORIGINAL, Surface::Viewer, true),
        ] {
            let input = source(&row, ID, surface, src, freeze).unwrap();
            assert!(std::ptr::eq(input.src, src));
            assert_eq!(input.surface, surface);
            assert_eq!(input.freeze, freeze);
            assert_eq!((input.width, input.height), (3000, 1800));
            assert_eq!(input.content_type, Some("image/gif"));
            assert!(input.mosaic_style_alt.is_none());
        }
        let same_path = "https://proxy.example.invalid/attachments/42/1/photo.gif?hm=different";
        assert!(source(&row, ID, Surface::Chat, same_path, false).is_none());
        assert!(source(&row, ID, Surface::Chat, "", false).is_none());
        assert!(
            source(
                &row,
                NonZeroU64::new(2).unwrap(),
                Surface::Chat,
                PROXY,
                false
            )
            .is_none()
        );
        row.fields["id"] = json!("2");
        assert!(source(&row, ID, Surface::Chat, PROXY, false).is_none());
        row.fields["id"] = json!("1");
        row.deleted = true;
        assert!(source(&row, ID, Surface::Chat, PROXY, false).is_none());
    }

    #[test]
    fn incomplete_or_concealed_attachment_does_not_supply_an_image_source() {
        for (key, value) in [
            ("filename", json!("SPOILER_photo.gif")),
            ("filename", json!("")),
            ("flags", json!(1)),
            ("flags", Value::Null),
            ("ephemeral", json!(true)),
            ("ephemeral", json!("false")),
            ("width", json!(0)),
            ("width", json!(-1)),
            ("height", json!(4_294_967_296u64)),
            ("height", json!(12.5)),
            ("content_type", Value::Null),
            ("content_type", json!("image/")),
            ("content_type", json!("image/*")),
            ("content_type", json!("image/gif,video/webm")),
            ("content_type", json!("video/webm")),
        ] {
            let mut fields = fields();
            fields[key] = value;
            let row = decode(fields);
            assert!(
                source(&row, ID, Surface::Viewer, ORIGINAL, true).is_none(),
                "{key}"
            );
        }

        for key in ["filename", "content_type", "width", "url"] {
            let mut fields = fields();
            fields.as_object_mut().unwrap().remove(key);
            let row = decode(fields);
            assert!(
                source(&row, ID, Surface::Viewer, ORIGINAL, true).is_none(),
                "{key}"
            );
        }
    }
}
