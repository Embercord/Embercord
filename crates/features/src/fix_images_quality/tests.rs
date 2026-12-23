use super::*;

const IMAGE: &str = "https://proxy.example.invalid/attachments/10/20/still.png";
const ENABLED: Options = Options {
    enabled: true,
    original_images_in_chat: false,
};

fn chat(src: &str) -> ImageSource<'_> {
    ImageSource {
        surface: Surface::Chat,
        src,
        width: 800,
        height: 600,
        content_type: Some("image/png"),
        mosaic_style_alt: None,
        freeze: false,
    }
}

#[test]
fn typed_viewer_uses_the_same_original_without_chat_geometry() {
    let source = "https://proxy.example.invalid/attachments/10/20/item.gif?width=97&hm=x&animated=false#item";
    for freeze in [false, true] {
        let viewer = ImageSource {
            surface: Surface::Viewer,
            width: u32::MAX,
            height: u32::MAX,
            content_type: Some("image/gif"),
            freeze,
            ..chat(source)
        };
        assert_eq!(
            select_viewer_still(source, freeze, true),
            select_source(viewer, ENABLED)
        );
    }
    assert!(select_viewer_still(source, false, false).is_none());
    assert!(select_viewer_still("https://proxy.example.invalid/avatars/10", false, true).is_none());
}

#[test]
fn selects_only_attachment_images_using_mosaic_for_missing_content_type() {
    for src in [
        "",
        "data:image/png;base64,synthetic",
        "/attachments/10/20/still.png",
        "https://proxy.example.invalid/other/attachments/still.png",
        "https://proxy.example.invalid/attachments",
    ] {
        assert!(select_source(chat(src), ENABLED).is_none());
    }
    for content_type in ["", "video/webm", "Image/png"] {
        let input = ImageSource {
            content_type: Some(content_type),
            mosaic_style_alt: Some(true),
            ..chat(IMAGE)
        };
        assert!(select_source(input, ENABLED).is_none());
    }
    let embed = ImageSource {
        content_type: None,
        ..chat(IMAGE)
    };
    assert!(select_source(embed, ENABLED).is_none());
    for hint in [false, true] {
        assert!(
            select_source(
                ImageSource {
                    mosaic_style_alt: Some(hint),
                    ..embed
                },
                ENABLED
            )
            .is_some()
        );
    }
}

#[test]
fn optimized_chat_caps_above_the_pixel_limit_and_preserves_query_order() {
    let source = "https://proxy.example.invalid/attachments/10/20/still.png?ex=test&width=80&k=a&width=90&height=60&k=b#photo";
    let at_limit = ImageSource {
        width: 2000,
        height: 1200,
        ..chat(source)
    };
    let url = select_source(at_limit, ENABLED).unwrap();
    assert_eq!(
        url.as_str(),
        "https://proxy.example.invalid/attachments/10/20/still.png?ex=test&width=80&k=a&width=90&height=60&k=b&animated=true#photo"
    );

    let oversized = ImageSource {
        width: 4000,
        height: 2400,
        ..at_limit
    };
    let url = select_source(oversized, ENABLED).unwrap();
    assert_eq!(
        url.as_str(),
        "https://proxy.example.invalid/attachments/10/20/still.png?ex=test&width=2000&k=a&height=1200&k=b&animated=true#photo"
    );

    let different_aspect = ImageSource {
        width: 4000,
        height: 1000,
        ..chat(IMAGE)
    };
    let url = select_source(different_aspect, ENABLED).unwrap();
    assert_eq!(url.query(), Some("animated=true&width=3098&height=775"));
}

#[test]
fn viewer_and_original_chat_use_cdn_hostname_and_keep_existing_parameters() {
    let source = "https://proxy.example.invalid:8443/attachments/10/20/still.png?hm=synthetic&width=80&height=60&format=jpg#photo";
    let chat_lookup = ImageSource {
        width: 4000,
        height: 2400,
        ..chat(source)
    };
    let viewer_lookup = ImageSource {
        surface: Surface::Viewer,
        ..chat_lookup
    };
    let original_chat = Options {
        original_images_in_chat: true,
        ..ENABLED
    };
    let expected = "https://cdn.discordapp.com:8443/attachments/10/20/still.png?hm=synthetic&width=80&height=60&format=jpg&animated=true#photo";
    assert_eq!(
        select_source(viewer_lookup, ENABLED).unwrap().as_str(),
        expected
    );
    assert_eq!(
        select_source(chat_lookup, original_chat).unwrap().as_str(),
        expected
    );
}

#[test]
fn freeze_updates_the_first_animated_key_and_reformats_lowercase_gif() {
    let gif = "https://proxy.example.invalid/attachments/10/20/image.gif?animated=old&hm=synthetic&animated=second&format=gif&format=jpg";
    let frozen = ImageSource {
        freeze: true,
        content_type: Some("image/gif"),
        ..chat(gif)
    };
    assert_eq!(
        select_source(frozen, ENABLED).unwrap().query(),
        Some("animated=false&hm=synthetic&format=webp")
    );
    let animated = ImageSource {
        freeze: false,
        ..frozen
    };
    assert_eq!(
        select_source(animated, ENABLED).unwrap().query(),
        Some("animated=true&hm=synthetic&format=gif&format=jpg")
    );
    let uppercase = "https://proxy.example.invalid/attachments/10/20/image.GIF?format=gif";
    assert_eq!(
        select_source(
            ImageSource {
                src: uppercase,
                ..frozen
            },
            ENABLED
        )
        .unwrap()
        .query(),
        Some("format=gif&animated=false")
    );
}

#[test]
fn disable_replacement_and_option_changes_are_observed_on_the_next_lookup() {
    let viewer = ImageSource {
        surface: Surface::Viewer,
        ..chat(IMAGE)
    };
    assert!(select_source(viewer, Options::default()).is_none());
    assert_eq!(
        select_source(viewer, ENABLED).unwrap().host_str(),
        Some(ORIGINAL_HOST)
    );

    let replaced = ImageSource {
        content_type: Some("video/webm"),
        ..viewer
    };
    assert!(select_source(replaced, ENABLED).is_none());
    let next = chat("https://proxy.example.invalid/attachments/10/20/next.png");
    let chat_original = Options {
        original_images_in_chat: true,
        ..ENABLED
    };
    let original = select_source(next, chat_original).unwrap();
    assert_eq!(original.host_str(), Some(ORIGINAL_HOST));
    assert_eq!(original.path(), "/attachments/10/20/next.png");
    assert_eq!(
        select_source(next, ENABLED).unwrap().host_str(),
        Some("proxy.example.invalid")
    );
    assert!(select_source(next, Options::default()).is_none());
}
