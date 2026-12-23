//! Guarded live check on the retained ordinary editor. One exclusive UI
//! update starts and ends empty. Only the diagnostic verdict is retained.
use super::{EditorOperation, Metadata, Prepared, RawEntity, Replaced};
use crate::composer_lifecycle::typing_isolation;
use std::{cell::Cell, ffi::c_void};

#[derive(Default, Debug, Clone, Copy, serde::Serialize)]
pub(crate) struct Readback {
    empty_start: bool,
    seeded: bool,
    selected: bool,
    replaced: bool,
    caret: bool,
    pub(crate) empty_end: bool,
}

impl Readback {
    pub(crate) fn passed(self) -> bool {
        self.empty_start
            && self.seeded
            && self.selected
            && self.replaced
            && self.caret
            && self.empty_end
    }
}

impl Prepared {
    /// # Safety
    /// Same live UI lease as replace(), for the verified primary editor only.
    pub(crate) unsafe fn check_timestamp(
        &self,
        entity: &RawEntity,
        text: &str,
        window: *mut c_void,
        app: *mut c_void,
    ) -> Result<Readback, String> {
        if !typing_isolation::status().armed
            || typing_isolation::begin_trial(app, entity).is_err()
            || !valid_insertion(text)
        {
            return Err("Selection trial lost its original receiver or timestamp".into());
        }
        let proof = Cell::new(Readback::default());
        let result = unsafe {
            self.apply(
                entity,
                EditorOperation::Timestamp(text, &proof),
                window,
                app,
            )
        }?;
        if result == Replaced::Blocked && !proof.get().empty_start {
            return Err("Selection trial needs an empty, writable editor".into());
        }
        Ok(proof.get())
    }
}

fn valid_insertion(text: &str) -> bool {
    let Some(token) = text.strip_prefix("<t:").and_then(|s| s.strip_suffix("> ")) else {
        return false;
    };
    let (seconds, format) = token.split_once(':').unwrap_or((token, ""));
    seconds.parse::<i64>().is_ok()
        && text.len() <= 32
        && embercord_features::send_timestamps::Format::from_token(format).is_some()
}

/// # Safety
/// Synchronous exclusive typed update. The two validated byte offsets are
/// the native start and end used by this exact replace(None) implementation.
/// Writes are confined to ASCII fixture text, never an existing draft.
pub(super) unsafe fn exercise(
    meta: Metadata,
    model: *mut u8,
    insertion: &str,
    replace: &mut impl FnMut(&str),
) -> Readback {
    const SEED: &str = "before selected!";
    let expected = format!("before {insertion}!");
    let mut result = Readback::default();
    let [start, end] = meta.caret_fields;
    let word = |offset: usize| unsafe { model.add(offset).cast::<usize>().read_unaligned() };
    let len = || word(meta.seed.text_length);
    let at = |a, b| word(start) == a && word(end) == b;
    let matches = |s: &str| {
        if len() != s.len() {
            return false;
        }
        let ptr = word(meta.seed.text_pointer) as *const u8;
        !ptr.is_null() && unsafe { std::slice::from_raw_parts(ptr, s.len()) } == s.as_bytes()
    };
    let select = |a: usize, b: usize| unsafe {
        model.add(start).cast::<usize>().write_unaligned(a);
        model.add(end).cast::<usize>().write_unaligned(b);
    };
    // Empty composition discriminator, empty text, collapsed selection. Avoid
    // even inspecting pre-existing draft contents. No native pointer escapes.
    if len() != 0 || !at(0, 0) || unsafe { model.read() } != 0 || !valid_insertion(insertion) {
        return result;
    }
    result.empty_start = true;
    replace(SEED);
    result.seeded = matches(SEED) && at(SEED.len(), SEED.len());
    if result.seeded {
        select(7, 15);
        result.selected = at(7, 15);
        if result.selected {
            replace(insertion);
            result.replaced = matches(&expected);
            result.caret = at(7 + insertion.len(), 7 + insertion.len());
        }
    }
    // Always clear this synchronous synthetic value, also on an unexpected
    // readback. The editor was empty on entry and no other UI event can run.
    if len() != 0 {
        select(0, len());
        replace("");
    }
    result.empty_end = len() == 0 && at(0, 0);
    result
}

#[test]
fn one_update_proves_selection_and_cleans_even_when_readback_differs() {
    let meta = super::tests::prepared().metadata;
    for (initial, mismatch) in [("", false), ("", true), ("occupied", false)] {
        let mut memory = [0usize; 16];
        let model = memory.as_mut_ptr().cast::<u8>();
        let [a, b] = meta.caret_fields;
        let mut storage = initial.to_owned();
        let write = |offset: usize, value: usize| unsafe {
            model.add(offset).cast::<usize>().write_unaligned(value)
        };
        let read = |offset: usize| unsafe { model.add(offset).cast::<usize>().read_unaligned() };
        let publish = |storage: &str| {
            write(meta.seed.text_pointer, storage.as_ptr() as usize);
            write(meta.seed.text_length, storage.len());
        };
        publish(&storage);
        let mut writes = 0;
        let mut replace = |text: &str| {
            let start = read(a);
            let end = read(b);
            let text = if mismatch && writes == 1 {
                "wrong"
            } else {
                text
            };
            storage.replace_range(start..end, text);
            publish(&storage);
            write(a, start + text.len());
            write(b, start + text.len());
            writes += 1;
        };
        let proof = unsafe { exercise(meta, model, "<t:123:T> ", &mut replace) };
        assert_eq!(storage, initial);
        assert_eq!(proof.passed(), initial.is_empty() && !mismatch);
        assert_eq!(writes, if initial.is_empty() { 3 } else { 0 });
    }
}

#[test]
fn only_picker_markup_with_one_trailing_space_is_admitted() {
    for s in ["<t:0> ", "<t:11:T> ", "<t:-1:d> "] {
        assert!(valid_insertion(s), "{s:?}");
    }
    for s in ["", "<t:8>", "hello", "<t:8>  ", "<t:8:x> ", "<t:7:t>\n"] {
        assert!(!valid_insertion(s), "{s:?}");
    }
}
