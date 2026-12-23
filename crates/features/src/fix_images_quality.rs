//! FixImagesQuality source selection from Vencord (2024 Vendicated and
//! contributors, GPL-3.0-or-later). Phoenix owns activation and resource loading.

use url::Url;

const ORIGINAL_HOST: &str = "cdn.discordapp.com";
const OPTIMIZED_MAX_PIXELS: f64 = 2000.0 * 1200.0;

#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Effective activation supplied by the host plugin lifecycle.
    pub enabled: bool,
    pub original_images_in_chat: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    Chat,
    Viewer,
}

#[derive(Clone, Copy)]
pub struct ImageSource<'a> {
    pub surface: Surface,
    pub src: &'a str,
    pub width: u32,
    pub height: u32,
    pub content_type: Option<&'a str>,
    pub mosaic_style_alt: Option<bool>,
    pub freeze: bool,
}

/// Choose an override for the current image lookup. None leaves the ordinary
/// source resolver in charge. The decision retains no media or previous choice.
pub fn select_source(input: ImageSource<'_>, options: Options) -> Option<Url> {
    let image = input
        .content_type
        .map_or(input.mosaic_style_alt.is_some(), |content_type| {
            content_type.starts_with("image/")
        });
    if !options.enabled || !image {
        return None;
    }
    let resize = (input.surface == Surface::Chat && !options.original_images_in_chat)
        .then_some((input.width, input.height));
    rewrite(input.src, input.freeze, resize)
}

/// The native viewer has already selected the ordinary image branch.
pub fn select_viewer_still(src: &str, freeze: bool, enabled: bool) -> Option<Url> {
    select_original(src, freeze, enabled)
}

/// For a verified image, the original-file route has no resize step.
/// Both the viewer and original-quality chat can omit dimensions.
pub fn select_original(src: &str, freeze: bool, enabled: bool) -> Option<Url> {
    if !enabled {
        return None;
    }
    rewrite(src, freeze, None)
}

fn rewrite(src: &str, freeze: bool, resize: Option<(u32, u32)>) -> Option<Url> {
    if src.is_empty() || src.starts_with("data:") {
        return None;
    }
    let mut url = Url::parse(src).ok()?;
    if !url.path().starts_with("/attachments/") {
        return None;
    }

    let mut query: Vec<_> = url.query_pairs().into_owned().collect();
    set_param(&mut query, "animated", (!freeze).to_string());
    if freeze && url.path().ends_with(".gif") {
        set_param(&mut query, "format", "webp".into());
    }

    if let Some((width, height)) = resize {
        let width = f64::from(width);
        let height = f64::from(height);
        let pixels = width * height;
        if pixels > OPTIMIZED_MAX_PIXELS {
            let scale = (pixels / OPTIMIZED_MAX_PIXELS).sqrt();
            set_param(&mut query, "width", (width / scale).round().to_string());
            set_param(&mut query, "height", (height / scale).round().to_string());
        }
    } else {
        // Like URL.hostname, preserve the other URL fields.
        let _ = url.set_host(Some(ORIGINAL_HOST));
    }

    url.query_pairs_mut().clear().extend_pairs(query);
    Some(url)
}

/// Phoenix may already have applied display size, animation and format to
/// a derived URL. A different attachment or renewal is a different lookup.
pub fn same_attachment(source: &str, derived: &str) -> bool {
    let (Ok(source), Ok(derived)) = (Url::parse(source), Url::parse(derived)) else {
        return false;
    };
    source.path().starts_with("/attachments/")
        && source.path() == derived.path()
        && source.origin() == derived.origin()
        && source.username() == derived.username()
        && source.password() == derived.password()
        && ["ex", "is", "hm"].iter().all(|key| {
            source
                .query_pairs()
                .filter(|(k, _)| k == key)
                .eq(derived.query_pairs().filter(|(k, _)| k == key))
        })
}

/// Original and proxy URLs may have different origins and signatures.
/// Their path must identify the same ordinary attachment on both hosts.
pub fn matches_attachment_path(original: &str, chosen: &Url, id: u64) -> bool {
    let Ok(url) = Url::parse(original) else {
        return false;
    };
    if url.path() != chosen.path() || id == 0 {
        return false;
    }
    let Some(mut parts) = url.path_segments() else {
        return false;
    };
    parts.next() == Some("attachments")
        && parts.next().is_some_and(|p| !p.is_empty())
        && parts.next().and_then(|p| p.parse::<u64>().ok()) == Some(id)
        && parts.next().is_some_and(|p| !p.is_empty())
        && parts.next().is_none()
}

fn set_param(query: &mut Vec<(String, String)>, key: &str, value: String) {
    // Match URLSearchParams.set, including duplicate removal and the first
    // occurrence's original position in the query.
    let mut value = Some(value);
    query.retain_mut(|(name, current)| {
        if name != key {
            true
        } else if let Some(replacement) = value.take() {
            *current = replacement;
            true
        } else {
            false
        }
    });
    if let Some(value) = value {
        query.push((key.into(), value));
    }
}

#[cfg(test)]
#[path = "fix_images_quality/tests.rs"]
mod tests;
