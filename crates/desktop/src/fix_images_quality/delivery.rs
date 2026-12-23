//! Synchronous source choice at the normal attachment constructors.
//! Stock owns both the new string and the metadata subsequently built from it.
use super::{
    ImageSource, Options, Surface,
    lookup::{MAX_SOURCE_BYTES, owned_source},
    owner,
};
use embercord_features::fix_images_quality::{
    matches_attachment_path, same_attachment, select_original, select_source,
};
use std::mem::MaybeUninit;

/// This is a host-owned UTF-8 string. Never create a Rust String from its
/// allocation, even on a failed handoff.
#[repr(C)]
pub(super) struct Text {
    capacity: usize,
    data: *mut u8,
    len: usize,
}

pub(super) type CopyText =
    unsafe extern "C" fn(*mut Text, *const u8, usize, *const u8, usize) -> *mut Text;
pub(super) type DropText = unsafe extern "C" fn(*mut Text);

#[derive(Clone, Copy)]
pub(super) struct Strings {
    pub(super) copy: CopyText,
    pub(super) release: DropText,
}

struct Owned {
    text: Text,
    release: DropText,
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: constructed and released once with the same host's pair.
        unsafe { (self.release)(&raw mut self.text) };
    }
}

impl Strings {
    fn create(self, url: &str) -> Option<Owned> {
        if !(1..=MAX_SOURCE_BYTES).contains(&url.len()) {
            return None;
        }
        let mut out = MaybeUninit::<Text>::uninit();
        let data = url.as_ptr();
        // SAFETY: the two spans are borrowed for the synchronous copy only.
        // The chooser takes the first nonempty span. Its output owns its bytes.
        let ptr = unsafe { (self.copy)(out.as_mut_ptr(), data, url.len(), data, url.len()) };
        if ptr != out.as_mut_ptr() {
            return None;
        }
        let result = Owned {
            // SAFETY: a successful host copy initialized all three words.
            text: unsafe { out.assume_init() },
            release: self.release,
        };
        (owned_source(&raw const result.text as usize, 0)?.as_str() == url).then_some(result)
    }
}

fn candidates(
    image: &owner::Attachment,
    original_images_in_chat: bool,
    primary: &str,
    alternate: Option<&str>,
) -> Option<(String, Option<String>)> {
    if image.chosen_url.len() > MAX_SOURCE_BYTES
        || !same_attachment(&image.chosen_url, primary)
        || alternate.is_some_and(|url| !same_attachment(&image.chosen_url, url))
    {
        return None;
    }
    let options = Options {
        enabled: true,
        original_images_in_chat,
    };
    let select = |freeze| {
        if original_images_in_chat {
            if !image.content_type.starts_with("image/") {
                return None;
            }
            return select_original(&image.chosen_url, freeze, options.enabled);
        }
        select_source(
            ImageSource {
                surface: Surface::Chat,
                src: &image.chosen_url,
                width: image.width?,
                height: image.height?,
                content_type: Some(&image.content_type),
                mosaic_style_alt: None,
                freeze,
            },
            options,
        )
    };
    let first = select(alternate.is_some())?;
    // The projected URL must name this exact attachment on both hosts.
    if !matches_attachment_path(&image.original_url, &first, image.id.get()) {
        return None;
    }
    let second = if alternate.is_some() {
        Some(String::from(select(false)?))
    } else {
        None
    };
    Some((first.into(), second))
}

/// The two arguments belong to this constructor exclusively. Build and verify
/// both replacements before either move. The existing constructor will derive
/// matching keys and consume its arguments in their original order.
pub(super) fn replace(
    host: Strings,
    image: &owner::Attachment,
    original: bool,
    first: &mut Text,
    other: Option<&mut Text>,
) -> Option<()> {
    let primary = owned_source(&raw const *first as usize, 0)?;
    let alternate = match other.as_ref() {
        Some(text) if text.data == first.data => return None,
        Some(text) => Some(owned_source(&raw const **text as usize, 0)?),
        None => None,
    };
    let (main, motion) = candidates(image, original, &primary, alternate.as_deref())?;
    if main == primary && motion == alternate {
        return None;
    }
    let mut updated = host.create(&main)?;
    let mut second = match (other, motion) {
        (Some(slot), Some(url)) => Some((slot, host.create(&url)?)),
        (None, None) => None,
        _ => return None,
    };
    std::mem::swap(first, &mut updated.text);
    if let Some((slot, value)) = &mut second {
        std::mem::swap(*slot, &mut value.text);
    }
    // The RAII owners now release only the displaced native strings.
    Some(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::{cell::Cell, num::NonZeroU64};

    const SOURCE: &str = "https://media.discordapp.net/attachments/10/20/file.gif?hm=synthetic";
    const CDN: &str = "https://cdn.discordapp.com/attachments/10/20/file.gif?hm=synthetic";
    thread_local! {
        static LIVE:Cell<i32>=const{Cell::new(0)};
        static FAIL_SECOND:Cell<bool>=const{Cell::new(false)};
    }
    unsafe extern "C" fn copy(
        out: *mut Text,
        data: *const u8,
        len: usize,
        _: *const u8,
        _: usize,
    ) -> *mut Text {
        if FAIL_SECOND.get() && LIVE.get() == 3 {
            return std::ptr::null_mut();
        }
        // SAFETY: the mock is called only with the live spans from create.
        let mut bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
        let text = Text {
            capacity: bytes.capacity(),
            data: bytes.as_mut_ptr(),
            len,
        };
        std::mem::forget(bytes);
        unsafe { out.write(text) };
        LIVE.set(LIVE.get() + 1);
        out
    }
    unsafe extern "C" fn release(text: *mut Text) {
        // SAFETY: only test-owned mock allocations enter this destructor.
        unsafe {
            drop(Vec::from_raw_parts(
                (*text).data,
                (*text).len,
                (*text).capacity,
            ))
        };
        LIVE.set(LIVE.get() - 1);
    }
    fn value(text: &Owned) -> String {
        owned_source(&raw const text.text as usize, 0).unwrap()
    }
    fn image() -> owner::Attachment {
        owner::Attachment {
            id: NonZeroU64::new(20).unwrap(),
            width: Some(4000),
            height: Some(2400),
            original_url: CDN.into(),
            chosen_url: SOURCE.into(),
            content_type: "image/gif".into(),
        }
    }

    pub(in crate::fix_images_quality) fn with_strings(f: impl FnOnce(Strings)) {
        f(Strings { copy, release });
        assert_eq!(LIVE.get(), 0);
    }

    #[test]
    fn pre_constructor_pair_swaps_both_or_neither_and_drops_each_allocation_once() {
        let host = Strings { copy, release };
        let image = image();
        let mut still = host.create(&format!("{SOURCE}&width=68")).unwrap();
        let mut motion = host.create(&format!("{SOURCE}&animated=true")).unwrap();
        let old = (still.text.data, motion.text.data);
        FAIL_SECOND.set(true);
        assert!(replace(host, &image, false, &mut still.text, Some(&mut motion.text)).is_none());
        FAIL_SECOND.set(false);
        assert_eq!((still.text.data, motion.text.data), old);
        assert_eq!(LIVE.get(), 2);
        replace(host, &image, false, &mut still.text, Some(&mut motion.text)).unwrap();
        assert_eq!(
            value(&still),
            format!("{SOURCE}&animated=false&format=webp&width=2000&height=1200")
        );
        assert_eq!(
            value(&motion),
            format!("{SOURCE}&animated=true&width=2000&height=1200")
        );
        assert_eq!(LIVE.get(), 2);
        replace(host, &image, true, &mut still.text, Some(&mut motion.text)).unwrap();
        assert_eq!(value(&still), format!("{CDN}&animated=false&format=webp"));
        assert_eq!(value(&motion), format!("{CDN}&animated=true"));
        drop((still, motion));
        assert_eq!(LIVE.get(), 0);
    }

    #[test]
    fn original_chat_skips_dimensions_but_still_checks_type_and_freeze() {
        let mut attachment = image();
        attachment.height = None;
        assert!(candidates(&attachment, false, SOURCE, None).is_none());
        assert_eq!(
            candidates(&attachment, true, SOURCE, Some(SOURCE)).unwrap(),
            (
                format!("{CDN}&animated=false&format=webp"),
                Some(format!("{CDN}&animated=true"))
            )
        );
        attachment.width = None;
        assert_eq!(
            candidates(&attachment, true, SOURCE, None).unwrap(),
            (format!("{CDN}&animated=true"), None)
        );
        attachment.content_type = "video/mp4".into();
        assert!(candidates(&attachment, true, SOURCE, None).is_none());
    }

    #[test]
    fn single_constructor_uses_current_owner_and_rejects_stale_alternates() {
        let host = Strings { copy, release };
        let mut image = image();
        let mut text = host.create(&format!("{SOURCE}&width=76")).unwrap();
        let mut stale = host.create(&SOURCE.replace("synthetic", "stale")).unwrap();
        let old = text.text.data;
        assert!(replace(host, &image, true, &mut text.text, Some(&mut stale.text)).is_none());
        image.original_url = CDN.replace("file.gif", "other.gif");
        assert!(replace(host, &image, true, &mut text.text, None).is_none());
        image.original_url = CDN.into();
        image.id = NonZeroU64::MIN;
        assert!(replace(host, &image, true, &mut text.text, None).is_none());
        assert_eq!(text.text.data, old);
        replace(host, &self::image(), true, &mut text.text, None).unwrap();
        assert_eq!(value(&text), format!("{CDN}&animated=true"));
        drop((text, stale));
        assert_eq!(LIVE.get(), 0);
    }
}
