//! Synchronous text and caret read for a verified current HeaderSearch editor.

use crate::{composer_insertion_locators::Metadata, native_entities::OwnedStrong};
use phoenix_hook::x86::read_memory;
use std::{ffi::c_void, ptr};

// Match the existing typed command editor's source-copy bound.
const MAX_TEXT: usize = 65_536;
type EntityRead = unsafe extern "C" fn(*const u8, *mut c_void) -> *const u8;

fn word(base: usize, offset: usize) -> Option<usize> {
    let at = base.checked_add(offset)?;
    at.checked_add(size_of::<usize>())?;
    Some(usize::from_le_bytes(
        read_memory(at, size_of::<usize>())?.try_into().ok()?,
    ))
}

/// # Safety
/// The caller owns the current verified HeaderSearch RichText Entity on the UI
/// thread and lends the App of that same callback. The reader and fields must
/// come from independently validated metadata for the live image. The model
/// remains live and immutable during this synchronous read.
pub(super) unsafe fn with_caret<R>(
    metadata: &Metadata,
    entity: &OwnedStrong,
    app: *mut c_void,
    consume: impl for<'a> FnOnce(&'a str, usize) -> R,
) -> Option<R> {
    let raw = entity.as_raw();
    let [anchor_field, head_field] = metadata.caret_fields;
    if app.is_null()
        || raw.lo == 0
        || raw.rest[0] == 0
        || raw.rest[0] == u64::MAX
        || raw.rest[1..] != metadata.model_type
        || metadata.seed.entity_read == 0
        || anchor_field == head_field
    {
        return None;
    }

    // SAFETY: this is the same typed RichText reader ABI used by composer_text.
    // The caller supplies the live Entity/App pair and current validated metadata.
    let read = unsafe { std::mem::transmute::<usize, EntityRead>(metadata.seed.entity_read) };
    let model = unsafe { read(ptr::from_ref(raw).cast(), app) } as usize;
    if model == 0 {
        return None;
    }
    let len = word(model, metadata.seed.text_length)?;
    let anchor = word(model, anchor_field)?;
    let head = word(model, head_field)?;
    if len > MAX_TEXT || anchor != head || head > len {
        return None;
    }
    if len == 0 {
        return Some(consume("", 0));
    }
    let start = word(model, metadata.seed.text_pointer)?;
    if start == 0 {
        return None;
    }
    start.checked_add(len)?;
    let bytes = read_memory(start, len).filter(|bytes| bytes.len() == len)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    text.is_char_boundary(head).then(|| consume(text, head))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{composer_insertion_locators::Seed, native_entities::RawEntity};

    const MODEL_TYPE: [u64; 2] = [7, 9];
    const ENTITY: RawEntity = RawEntity {
        lo: 1,
        hi: 2,
        rest: [3, 7, 9],
    };

    #[repr(C)]
    struct Model {
        text: *const u8,
        len: usize,
        anchor: usize,
        head: usize,
    }

    struct Fixture {
        model: Option<Model>,
    }

    unsafe extern "C" fn read_fixture(entity: *const u8, app: *mut c_void) -> *const u8 {
        if entity.is_null() || app.is_null() {
            return ptr::null();
        }
        // SAFETY: this test calls the reader with the test Entity and Fixture.
        let entity = unsafe { &*entity.cast::<RawEntity>() };
        let fixture = unsafe { &*app.cast::<Fixture>() };
        if *entity != ENTITY {
            return ptr::null();
        }
        fixture
            .model
            .as_ref()
            .map_or(ptr::null(), |model| ptr::from_ref(model).cast())
    }

    unsafe extern "C" fn drop_fixture(_: *mut RawEntity) {}

    fn metadata() -> Metadata {
        Metadata {
            seed: Seed {
                clear: 0,
                entity_read: read_fixture as *const () as usize,
                text_pointer: std::mem::offset_of!(Model, text),
                text_length: std::mem::offset_of!(Model, len),
            },
            replace_selection: 0,
            update: 0,
            weak_clone: 0,
            weak_drop: 0,
            weak_pointer: 0,
            model_type: MODEL_TYPE,
            blocked_fields: [0; 2],
            caret_fields: [
                std::mem::offset_of!(Model, anchor),
                std::mem::offset_of!(Model, head),
            ],
            range_bytes: 0,
            context_argument: 0,
            unused_fifth_argument: false,
            paste: 0,
            paste_text_get: 0,
            text_drop: 0,
            normalize: 0,
            clear_callback: 0,
            clear_setter: 0,
            notify: 0,
            typed_callers: [0; 2],
        }
    }

    #[test]
    fn search_editor_copies_current_utf8_only_at_a_collapsed_byte_caret() {
        let bytes = "a🙂b".as_bytes().to_vec();
        let mut fixture = Fixture {
            model: Some(Model {
                text: bytes.as_ptr(),
                len: bytes.len(),
                anchor: 5,
                head: 5,
            }),
        };
        // SAFETY: the isolated fake Entity and its matching drop belong only to this test.
        let entity = unsafe { OwnedStrong::from_raw(ENTITY, drop_fixture) }.unwrap();
        let metadata = metadata();
        let capture = |fixture: &mut Fixture| {
            // SAFETY: the fake reader borrows this Fixture and the owned fake Entity.
            unsafe {
                with_caret(
                    &metadata,
                    &entity,
                    ptr::from_mut(fixture).cast(),
                    |text, caret| (text.to_owned(), caret),
                )
            }
        };
        assert_eq!(capture(&mut fixture), Some(("a🙂b".into(), 5)));

        let model = fixture.model.as_mut().unwrap();
        model.anchor = 1;
        model.head = 5;
        assert!(capture(&mut fixture).is_none());
        let model = fixture.model.as_mut().unwrap();
        model.anchor = 2;
        model.head = 2;
        assert!(capture(&mut fixture).is_none());

        let model = fixture.model.as_mut().unwrap();
        model.anchor = 1;
        model.head = 1;
        assert_eq!(capture(&mut fixture), Some(("a🙂b".into(), 1)));
    }

    #[test]
    fn search_editor_rejects_missing_or_invalid_scoped_read() {
        let bytes = vec![0xff];
        let mut fixture = Fixture { model: None };
        // SAFETY: the isolated fake Entity and its matching drop belong only to this test.
        let entity = unsafe { OwnedStrong::from_raw(ENTITY, drop_fixture) }.unwrap();
        let metadata = metadata();
        let refuse = |fixture: &mut Fixture| {
            // SAFETY: the fake reader borrows this Fixture and the owned fake Entity.
            let result: Option<()> = unsafe {
                with_caret(&metadata, &entity, ptr::from_mut(fixture).cast(), |_, _| {
                    panic!("invalid snapshot reached the consumer")
                })
            };
            assert_eq!(result, None::<()>);
        };
        refuse(&mut fixture);
        for model in [
            Model {
                text: ptr::null(),
                len: 1,
                anchor: 0,
                head: 0,
            },
            Model {
                text: bytes.as_ptr(),
                len: 1,
                anchor: 0,
                head: 0,
            },
            Model {
                text: bytes.as_ptr(),
                len: MAX_TEXT + 1,
                anchor: 0,
                head: 0,
            },
            Model {
                text: bytes.as_ptr(),
                len: 1,
                anchor: 2,
                head: 2,
            },
        ] {
            fixture.model = Some(model);
            refuse(&mut fixture);
        }
    }
}
