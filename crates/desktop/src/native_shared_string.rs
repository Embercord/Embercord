//! Borrow only initialized active fields of a native 24-byte SharedString.
//! Native padding and inactive union storage are never a Rust SharedString value/reference.
use std::{ptr, slice};

pub(crate) struct Active<'a> {
    bytes: &'a [u8],
    pub(crate) arc: Option<ArcFields>,
}
/// Borrowed Arc metadata only. This reader neither retains nor releases ownership.
/// `slot` points at the ORIGINAL initialized pointer+length pair for native slow drop.
pub(crate) struct ArcFields {
    pub(crate) pointer: *const u8,
    pub(crate) slot: *const *const u8,
}
impl Active<'_> {
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes
    }

    pub(crate) fn copy_text(&self) -> String {
        String::from_utf8_lossy(self.bytes).into_owned()
    }
}
/// # Safety
/// `value` must identify live 24-byte native storage whose tag and active variant fields/bytes
/// are initialized. Static/Arc active pointers must cover their length (plus Arc's16-byte
/// header), and stay alive/unmutated for the returned view. Inactive storage may be uninitialized.
/// Stop using the view before native code releases/moves the underlying value.
pub(crate) unsafe fn read<'a>(value: *const u8) -> Option<Active<'a>> {
    if value.is_null() {
        return None;
    }
    // SAFETY: caller provides an initialized native variant tag.
    let tag = unsafe { value.read() };
    match tag {
        0..=0x17 => {
            // SAFETY: only tag bytes of inline storage are active/initialized, including len0.
            let bytes = unsafe { slice::from_raw_parts(value.add(1), usize::from(tag)) };
            Some(Active { bytes, arc: None })
        }
        0x18 | 0x19 => {
            // SAFETY: pointer and length are active for these variants; padding is not read.
            let slot = unsafe { value.add(8).cast::<*const u8>() };
            let pointer = unsafe { ptr::read_unaligned(slot) };
            let length = unsafe { ptr::read_unaligned(value.add(16).cast::<usize>()) };
            if pointer.is_null() || length > isize::MAX as usize {
                return None;
            }
            let data = if tag == 0x19 {
                // The native Arc representation includes two counts preceding its text bytes.
                if length.checked_add(16)? > isize::MAX as usize {
                    return None;
                }
                unsafe { pointer.add(16) }
            } else {
                pointer
            };
            // SAFETY: caller guarantees active data storage; above checks preserve slice bounds.
            let bytes = unsafe { slice::from_raw_parts(data, length) };
            Some(Active {
                bytes,
                arc: (tag == 0x19).then_some(ArcFields { pointer, slot }),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        mem::MaybeUninit,
        sync::atomic::{AtomicUsize, Ordering},
    };
    #[test]
    fn active_variants_leave_padding_inactive_words_and_ownership_untouched() {
        // These are NOT initialized SharedString values. Each fixture writes only native-active
        // bytes, leaving explicit padding and inactive pointer/length words truly uninitialized.
        unsafe {
            let mut inline = MaybeUninit::<[u8; 24]>::uninit();
            let raw = inline.as_mut_ptr().cast::<u8>();
            raw.write(3);
            ptr::copy_nonoverlapping(b"a\xffb".as_ptr(), raw.add(1), 3);
            let view = read(raw).unwrap();
            assert_eq!(view.copy_text(), "a\u{fffd}b");
            assert!(view.arc.is_none());
            let mut empty = MaybeUninit::<[u8; 24]>::uninit();
            let raw = empty.as_mut_ptr().cast::<u8>();
            raw.write(0);
            assert_eq!(read(raw).unwrap().copy_text(), "");
            let mut stat = MaybeUninit::<[u8; 24]>::uninit();
            let raw = stat.as_mut_ptr().cast::<u8>();
            raw.write(0x18);
            ptr::write_unaligned(raw.add(8).cast::<*const u8>(), "hé".as_ptr());
            ptr::write_unaligned(raw.add(16).cast::<usize>(), 3);
            let view = read(raw).unwrap();
            assert_eq!(view.copy_text(), "hé");
            assert!(view.arc.is_none());
            #[repr(C)]
            struct ArcBlock {
                strong: AtomicUsize,
                weak: usize,
                bytes: [u8; 3],
            }
            let owner = ArcBlock {
                strong: AtomicUsize::new(1),
                weak: 1,
                bytes: *b"arc",
            };
            let pointer = ptr::from_ref(&owner).cast::<u8>();
            let mut arc = MaybeUninit::<[u8; 24]>::uninit();
            let raw = arc.as_mut_ptr().cast::<u8>();
            raw.write(0x19);
            ptr::write_unaligned(raw.add(8).cast::<*const u8>(), pointer);
            ptr::write_unaligned(raw.add(16).cast::<usize>(), 3);
            let view = read(raw).unwrap();
            assert_eq!(view.copy_text(), "arc");
            let fields = view.arc.unwrap();
            assert_eq!(fields.pointer, pointer);
            assert_eq!(fields.slot, raw.add(8).cast::<*const u8>());
            assert_eq!(ptr::read_unaligned(fields.slot), pointer);
            // Native slow drop receives both words in their original slot, not a local thin ptr.
            assert_eq!(
                ptr::read_unaligned(fields.slot.byte_add(8).cast::<usize>()),
                3
            );
            assert_eq!(owner.strong.load(Ordering::Relaxed), 1);
            assert_eq!(owner.weak, 1);
            let mut none = MaybeUninit::<[u8; 24]>::uninit();
            let raw = none.as_mut_ptr().cast::<u8>();
            raw.write(0xff);
            assert!(read(raw).is_none());
            assert!(read(ptr::null()).is_none());
        }
    }
}
