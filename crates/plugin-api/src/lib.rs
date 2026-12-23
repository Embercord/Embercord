//! Stable native boundary: no Rust String, Vec, trait object or allocator crosses a DLL boundary.
use std::ffi::c_void;
pub mod privacy;
pub const ABI_VERSION: u32 = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bytes {
    pub data: *const u8,
    pub len: usize,
}
#[repr(C)]
pub struct HostV1 {
    pub struct_size: u32,
    pub api_version: u32,
    pub context: *mut c_void,
    /// Returns the JSON byte length without a NUL; copies only to a non-null buffer
    /// large enough for the complete snapshot. The caller owns that buffer. It must
    /// be writable for `capacity` bytes and must not overlap the host's storage.
    pub settings_json: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> usize,
}
impl HostV1 {
    /// Checks the ABI header before borrowing the complete host value.
    ///
    /// # Safety
    /// A non-null, aligned pointer must permit reading an initialized `u32` size.
    /// If that size is at least eight, the version word must also be readable and
    /// initialized. If the header declares ABI 1 and at least `size_of::<HostV1>()`
    /// bytes, the complete value must be readable, initialized and valid, including
    /// its function pointer. It must remain immutable and live for the returned
    /// borrow's lifetime. This checks declarations, not arbitrary memory readability.
    pub unsafe fn from_raw<'a>(pointer: *const Self) -> Option<&'a Self> {
        // SAFETY: the caller supplies the initialized prefix described above.
        if !unsafe { compatible_header(pointer) } {
            return None;
        }
        // SAFETY: only a compatible full-size declaration reaches this reference;
        // complete validity and the returned lifetime are the caller's obligations.
        Some(unsafe { &*pointer })
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PluginV1 {
    pub struct_size: u32,
    pub api_version: u32,
    /// Zero means success. The plugin must contain any panic within its own DLL.
    pub initialize: Option<unsafe extern "C" fn(*const HostV1) -> i32>,
    pub settings_changed: Option<unsafe extern "C" fn()>,
    pub shutdown: Option<unsafe extern "C" fn()>,
}
impl PluginV1 {
    /// Checks the ABI header before borrowing the complete immutable descriptor.
    /// Required lifecycle callback presence must still be checked by the host.
    ///
    /// # Safety
    /// A non-null, aligned pointer must permit reading an initialized `u32` size.
    /// If that size is at least eight, the version word must also be readable and
    /// initialized. If the header declares ABI 1 and at least `size_of::<PluginV1>()`
    /// bytes, the complete value must be readable, initialized and valid, including
    /// every optional function pointer. It must remain immutable and live for the
    /// returned borrow's lifetime; callback code must remain mapped when invoked.
    /// This checks declarations, not arbitrary memory readability.
    pub unsafe fn from_raw<'a>(pointer: *const Self) -> Option<&'a Self> {
        // SAFETY: the caller supplies the initialized prefix described above.
        if !unsafe { compatible_header(pointer) } {
            return None;
        }
        // SAFETY: complete validity and the returned lifetime are promised by the
        // caller only after the compatible full-size header has been established.
        Some(unsafe { &*pointer })
    }
}
unsafe fn compatible_header<T>(pointer: *const T) -> bool {
    if pointer.is_null() || !(pointer as usize).is_multiple_of(std::mem::align_of::<T>()) {
        return false;
    }
    // Read individual initialized words, never a full struct or a header reference
    // over a potentially short declaration. Even the version may be unavailable.
    let size = unsafe { pointer.cast::<u32>().read() } as usize;
    if size < 2 * std::mem::size_of::<u32>() {
        return false;
    }
    let version = unsafe { pointer.cast::<u32>().add(1).read() };
    version == ABI_VERSION && size >= std::mem::size_of::<T>()
}
// Plugin descriptors contain only immutable function pointers and POD values.
unsafe impl Sync for PluginV1 {}
pub type EntryV1 = unsafe extern "C" fn() -> *const PluginV1;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{MaybeUninit, align_of, offset_of, size_of};

    #[test]
    fn abi1_headers_reject_short_unknown_null_and_misaligned_values() {
        assert_eq!(offset_of!(HostV1, struct_size), 0);
        assert_eq!(offset_of!(HostV1, api_version), 4);
        assert_eq!(offset_of!(PluginV1, struct_size), 0);
        assert_eq!(offset_of!(PluginV1, api_version), 4);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!((size_of::<HostV1>(), align_of::<HostV1>()), (24, 8));
            assert_eq!((size_of::<PluginV1>(), align_of::<PluginV1>()), (32, 8));
            assert_eq!(offset_of!(PluginV1, settings_changed), 16);
        }
        unsafe {
            assert!(HostV1::from_raw(std::ptr::null()).is_none());
            assert!(PluginV1::from_raw(std::ptr::null()).is_none());
            assert!(HostV1::from_raw(1usize as *const HostV1).is_none());
            assert!(PluginV1::from_raw(1usize as *const PluginV1).is_none());
            // Only the declared prefix is initialized. Reading a complete value
            // (or the absent version after a four-byte declaration) is invalid.
            for size in [0, 4, 8, size_of::<HostV1>() as u32 - 1] {
                let mut host = MaybeUninit::<HostV1>::uninit();
                host.as_mut_ptr().cast::<u32>().write(size);
                if size >= 8 {
                    host.as_mut_ptr().cast::<u32>().add(1).write(ABI_VERSION);
                }
                assert!(HostV1::from_raw(host.as_ptr()).is_none());
            }
            for size in [0, 4, 8, size_of::<PluginV1>() as u32 - 1] {
                let mut plugin = MaybeUninit::<PluginV1>::uninit();
                plugin.as_mut_ptr().cast::<u32>().write(size);
                if size >= 8 {
                    plugin.as_mut_ptr().cast::<u32>().add(1).write(ABI_VERSION);
                }
                assert!(PluginV1::from_raw(plugin.as_ptr()).is_none());
            }
            let mut host = MaybeUninit::<HostV1>::uninit();
            host.as_mut_ptr()
                .cast::<u32>()
                .write(size_of::<HostV1>() as u32);
            host.as_mut_ptr()
                .cast::<u32>()
                .add(1)
                .write(ABI_VERSION + 1);
            assert!(HostV1::from_raw(host.as_ptr()).is_none());
            let mut plugin = MaybeUninit::<PluginV1>::uninit();
            plugin
                .as_mut_ptr()
                .cast::<u32>()
                .write(size_of::<PluginV1>() as u32);
            plugin
                .as_mut_ptr()
                .cast::<u32>()
                .add(1)
                .write(ABI_VERSION + 1);
            assert!(PluginV1::from_raw(plugin.as_ptr()).is_none());
        }
    }

    #[test]
    fn valid_abi1_callbacks_borrow_descriptors_and_copy_into_caller_owned_storage() {
        unsafe extern "C" fn settings(
            context: *mut c_void,
            out: *mut u8,
            capacity: usize,
        ) -> usize {
            let bytes = unsafe { &*context.cast::<Vec<u8>>() };
            if !out.is_null() && capacity >= bytes.len() {
                unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
            }
            bytes.len()
        }
        unsafe extern "C" fn initialize(_: *const HostV1) -> i32 {
            0
        }
        unsafe extern "C" fn shutdown() {}
        let mut bytes = br#"{"greeting":"first"}"#.to_vec();
        let host = HostV1 {
            struct_size: size_of::<HostV1>() as u32,
            api_version: ABI_VERSION,
            context: (&raw mut bytes).cast(),
            settings_json: settings,
        };
        let descriptor = PluginV1 {
            struct_size: size_of::<PluginV1>() as u32,
            api_version: ABI_VERSION,
            initialize: Some(initialize),
            settings_changed: None,
            shutdown: Some(shutdown),
        };
        let host_ref = unsafe { HostV1::from_raw(&host) }.unwrap();
        let plugin_ref = unsafe { PluginV1::from_raw(&descriptor) }.unwrap();
        assert!(std::ptr::eq(host_ref, &host));
        assert!(std::ptr::eq(plugin_ref, &descriptor));
        assert!(plugin_ref.settings_changed.is_none());
        assert_eq!(unsafe { plugin_ref.initialize.unwrap()(host_ref) }, 0);
        let required =
            unsafe { (host_ref.settings_json)(host_ref.context, std::ptr::null_mut(), 0) };
        let mut short = [0xAA];
        assert_eq!(
            unsafe { (host_ref.settings_json)(host_ref.context, short.as_mut_ptr(), short.len()) },
            required
        );
        assert_eq!(short, [0xAA]);
        let mut owned = vec![0xAA; required + 1];
        assert_eq!(
            unsafe { (host_ref.settings_json)(host_ref.context, owned.as_mut_ptr(), required) },
            required
        );
        assert_eq!(&owned[..required], bytes);
        assert_eq!(owned[required], 0xAA);
        bytes.clear();
        assert_eq!(&owned[..required], br#"{"greeting":"first"}"#);
        unsafe { plugin_ref.shutdown.unwrap()() };
    }
}
