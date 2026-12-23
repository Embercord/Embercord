//! Parser companion for the profile where registration inlined default
//! selection. The native image still owns both combo lists and all strings.
use super::*;

type Parse = unsafe extern "C" fn(*mut u8, *const u8, u8) -> *mut u8;
type Descriptor = [usize; 9];

struct View {
    original: usize,
    descriptor: Descriptor,
}

impl View {
    fn new(original: usize, primary: usize, mut descriptor: Descriptor) -> Option<Self> {
        if descriptor[3] != primary || descriptor[4] != 2 || descriptor[6] != 0 {
            return None;
        }
        descriptor[4] = 1;
        Some(Self {
            original,
            descriptor,
        })
    }
}

pub(super) struct Views([View; 2]);

impl Views {
    pub(super) fn new(image: &Image<'_>, found: &HelpDefaults) -> Result<Self, String> {
        let view = |at: usize, primary| {
            let mut words = [0; 9];
            for (index, word) in words.iter_mut().enumerate() {
                *word = image
                    .read_usize(at + index * 8)
                    .ok_or("NoF1 missing inline descriptor")?;
            }
            View::new(at, primary, words).ok_or("NoF1 inline Help slice changed")
        };
        let other = found.secondary.ok_or("NoF1 missing second registration")?;
        Ok(Self([
            view(found.descriptor, found.primary)?,
            view(other.descriptor, other.primary)?,
        ]))
    }

    fn select(&self, descriptor: *const u8) -> *const u8 {
        self.0
            .iter()
            .find(|view| view.original == descriptor as usize)
            .map_or(descriptor, |view| view.descriptor.as_ptr().cast())
    }
}

static PARSER: OnceLock<(Parse, Views)> = OnceLock::new();

pub(super) unsafe fn attach(
    image: &Image<'static>,
    parser: usize,
    views: Views,
) -> Result<(), String> {
    // SAFETY: the exact caller family establishes RCX Vec output, RDX borrowed
    // descriptor, R8B platform and RAX output. Pre-entry exclusion lasts through
    // publication. The parser never receives an owned descriptor.
    let original = unsafe {
        image.hook_entry_unwind_checked(
            parser,
            no_f1_locators::PARSER_PROLOGUE,
            no_f1_locators::PARSER_PROLOGUE_BYTES,
            parse as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    // SAFETY: the checked trampoline has the original three-argument ABI.
    let original = unsafe { std::mem::transmute::<usize, Parse>(original) };
    PARSER
        .set((original, views))
        .map_err(|_| "NoF1 parser already installed".into())
}

unsafe extern "C" fn parse(out: *mut u8, descriptor: *const u8, platform: u8) -> *mut u8 {
    let (original, views) = PARSER
        .get()
        .expect("NoF1 parser published before native entry");
    let descriptor = if available() {
        views.select(descriptor)
    } else {
        descriptor
    };
    // SAFETY: both immutable views outlive the native parser. Its borrowed
    // inputs retain all native pointers and the unmodified platform selector.
    unsafe { original(out, descriptor, platform) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_selection_preserves_every_word_except_the_two_help_lengths() {
        let first = [1, 11, 3, 11, 2, 8, 0, 9, 9];
        let second = [2, 11, 4, 22, 2, 8, 0, 10, 9];
        let views = Views([
            View::new(first.as_ptr() as usize, 11, first).unwrap(),
            View::new(second.as_ptr() as usize, 22, second).unwrap(),
        ]);
        for (i, input) in [&first, &second].into_iter().enumerate() {
            assert_eq!(
                views.select(input.as_ptr().cast()),
                views.0[i].descriptor.as_ptr().cast()
            );
            let mut expected = *input;
            expected[4] = 1;
            assert_eq!(views.0[i].descriptor, expected);
            assert_eq!(input[4], 2);
        }
        let unrelated = first;
        let other = unrelated.as_ptr().cast();
        assert_eq!(views.select(other), other);
        assert!(View::new(1, 22, first).is_none());
        for (index, value) in [(4, 3), (6, 1)] {
            let mut changed = first;
            changed[index] = value;
            assert!(View::new(1, 11, changed).is_none());
        }
    }
}
