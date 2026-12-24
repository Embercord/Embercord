//! Phoenix's native searchable multi-select. All moved values use the host allocator.
use serde::{Deserialize, Serialize};
use crate::gpui::{self, RawAnyElement, RcFnVtbl, Scratch, SharedString};
use std::{ffi::c_void, mem::MaybeUninit, ptr, sync::OnceLock};
#[path = "searchable_select_locators.rs"]
mod locators;
type Widget = Scratch<0x800>;
#[repr(C)]
struct NativeVec {
    capacity: usize,
    pointer: *mut c_void,
    length: usize,
}
impl NativeVec {
    fn empty() -> Self {
        Self {
            capacity: 0,
            pointer: 8usize as *mut c_void,
            length: 0,
        }
    }
}
#[repr(C)]
struct SourceChoice {
    value: *const u8,
    value_len: usize,
    label: *const u8,
    label_len: usize,
    unused: usize,
}
type New = unsafe extern "C" fn(*mut Widget, *const SharedString) -> *mut Widget;
type Into = unsafe extern "C" fn(*mut RawAnyElement, *mut Widget) -> *mut RawAnyElement;
type Extend = unsafe extern "C" fn(*mut NativeVec, *const SourceChoice, *const SourceChoice);
type DropValues = unsafe extern "C" fn(*mut NativeVec);
struct Symbols {
    layout: locators::SearchableSelect,
    new: New,
    into: Into,
    extend: Extend,
    drop_values: DropValues,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    layout: locators::SearchableSelect,
}
pub(super) fn preflight(
    image: &crate::reference_scan::ReferenceScan<'_, '_>,
    select: Option<crate::native_control_locators::Select>,
) -> Result<Prepared, String> {
    let layout = locators::locate_scanned(image, select)?;
    if layout.size > size_of::<Widget>() {
        return Err("native searchable select exceeds scratch capacity".into());
    }
    Ok(Prepared { layout })
}
pub(super) fn install_preflighted(prepared: Prepared) -> Result<(), String> {
    let Prepared { layout } = prepared;
    // SAFETY: the locator checks ownership, argument shapes and each accessed field.
    let symbols = unsafe {
        Symbols {
            new: std::mem::transmute::<usize, New>(layout.new),
            into: std::mem::transmute::<usize, Into>(layout.into_any),
            extend: std::mem::transmute::<usize, Extend>(layout.extend_choices),
            drop_values: std::mem::transmute::<usize, DropValues>(layout.drop_values),
            layout,
        }
    };
    let _ = SYMBOLS.set(symbols);
    Ok(())
}
#[repr(C)]
struct Callback {
    token: u64,
    callback: fn(u64, &[String]),
}
#[repr(C)]
struct CallbackRc {
    strong: usize,
    weak: usize,
    data: Callback,
}
static CHANGE: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Callback>(),
    align: align_of::<Callback>(),
    call_once: changed as *const c_void,
    call_mut: changed as *const c_void,
    call: changed as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn changed(
    data: *const Callback,
    values: *mut NativeVec,
    window: *mut c_void,
    app: *mut c_void,
) {
    let Some(symbols) = SYMBOLS.get() else {
        return;
    };
    if values.is_null() {
        return;
    }
    let copied = std::panic::catch_unwind(|| {
        // Read header words individually: the existing None-capacity refusal does not require
        // initialized inactive pointer/length words, nor any &[SharedString] reference.
        let capacity = unsafe { ptr::addr_of!((*values).capacity).read() };
        if capacity == usize::MAX {
            return None;
        }
        let length = unsafe { ptr::addr_of!((*values).length).read() };
        if length > capacity || length > 4096 {
            return None;
        }
        let pointer = unsafe { ptr::addr_of!((*values).pointer).read() };
        if pointer.is_null() {
            return None;
        }
        (0..length)
            .map(|index| {
                // SAFETY: owned native vector has initialized active variants at 24-byte stride;
                // explicit padding and inactive words of each entry may remain uninitialized.
                unsafe {
                    crate::native_shared_string::read(
                        pointer.cast::<u8>().add(index * size_of::<SharedString>()),
                    )
                }
                .map(|view| view.copy_text())
            })
            .collect::<Option<Vec<_>>>()
    })
    .ok()
    .flatten();
    // The callback owns this vector, including all native SharedString elements.
    // On 2.0.102170 drop_values is the plain vector drop (that build checks the
    // None niche inline), so never pass it the None capacity.
    if unsafe { ptr::addr_of!((*values).capacity).read() } != usize::MAX {
        unsafe { (symbols.drop_values)(values) };
    }
    if !data.is_null() {
        if let Some(copied) = copied {
            let _ = std::panic::catch_unwind(|| {
                let data = unsafe { &*data };
                (data.callback)(data.token, &copied);
            });
            // The owner view is cached: notify it so the new choice shows without another input.
            let _ = std::panic::catch_unwind(|| crate::modal::notify_input(window, app));
        }
    }
}
pub fn searchable_select(
    id: &str,
    choices: &[(String, String)],
    current: &[String],
    placeholder: &str,
    token: u64,
    callback: fn(u64, &[String]),
) -> Option<RawAnyElement> {
    let symbols = SYMBOLS.get()?;
    if choices.is_empty()
        || current
            .iter()
            .any(|value| !choices.iter().any(|choice| &choice.0 == value))
    {
        return None;
    }
    let id = SharedString::from_static(gpui::intern_str(id));
    let placeholder = SharedString::from_static(gpui::intern_str(placeholder));
    let choices = choices
        .iter()
        .map(|(value, label)| {
            let value = gpui::intern_str(value);
            let label = gpui::intern_str(label);
            SourceChoice {
                value: value.as_ptr(),
                value_len: value.len(),
                label: label.as_ptr(),
                label_len: label.len(),
                unused: 0,
            }
        })
        .collect::<Vec<_>>();
    let mut values = NativeVec::empty();
    if !current.is_empty() {
        let pointer = gpui::alloc_bytes(
            align_of::<SharedString>(),
            size_of::<SharedString>().checked_mul(current.len())?,
        )?
        .cast::<SharedString>();
        for (index, value) in current.iter().enumerate() {
            unsafe {
                pointer
                    .add(index)
                    .write(SharedString::from_static(gpui::intern_str(value)))
            };
        }
        values = NativeVec {
            capacity: current.len(),
            pointer: pointer.cast(),
            length: current.len(),
        };
    }
    let capture =
        gpui::alloc_bytes(align_of::<CallbackRc>(), size_of::<CallbackRc>())?.cast::<CallbackRc>();
    let mut widget = Widget::zeroed();
    let mut result = MaybeUninit::<RawAnyElement>::uninit();
    unsafe {
        capture.write(CallbackRc {
            strong: 1,
            weak: 1,
            data: Callback { token, callback },
        });
        (symbols.new)(&raw mut widget, &raw const id);
        let layout = symbols.layout;
        // Constructor leaves these vectors empty, placeholder=None and callback=None;
        // the equivalent native builders move owned values into these decoded fields.
        (symbols.extend)(
            widget.as_mut_ptr().add(layout.choices_offset).cast(),
            choices.as_ptr(),
            choices.as_ptr().add(choices.len()),
        );
        widget.put(layout.values_offset, values);
        widget.put(layout.placeholder_offset, placeholder);
        widget.put(layout.multi_offset, 1u8);
        widget.put(layout.close_offset, 0u8);
        widget.put(layout.callback_offset, capture);
        widget.put(layout.callback_offset + 8, &CHANGE as *const RcFnVtbl);
        (symbols.into)(result.as_mut_ptr(), &raw mut widget);
        Some(result.assume_init())
    }
}

