//! One private event capability, allowlisted for exactly one child process creation.

use std::{io, mem::size_of, ptr};
use windows_sys::Win32::{
    Foundation::{CloseHandle, DuplicateHandle, HANDLE},
    System::Threading::{
        CreateEventW, DeleteProcThreadAttributeList, EVENT_MODIFY_STATE, GetCurrentProcess,
        InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, UpdateProcThreadAttribute,
    },
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: every Handle owns one successfully created or duplicated real handle.
        unsafe { CloseHandle(self.0) };
    }
}

struct Attributes {
    _storage: Vec<usize>,
    pointer: LPPROC_THREAD_ATTRIBUTE_LIST,
}
impl Attributes {
    fn new(handles: &[HANDLE]) -> io::Result<Self> {
        let mut bytes = 0usize;
        // SAFETY: first call obtains the storage size without dereferencing a list.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &raw mut bytes) };
        if bytes == 0 || bytes > 64 * 1024 {
            return Err(io::Error::other("invalid process attribute storage size"));
        }
        // Native pointer alignment; Vec's allocation remains stable while the list is installed.
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        let pointer = storage.as_mut_ptr().cast();
        // SAFETY: the live aligned allocation contains at least the requested size.
        if unsafe { InitializeProcThreadAttributeList(pointer, 1, 0, &raw mut bytes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let attributes = Self {
            _storage: storage,
            pointer,
        };
        // SAFETY: handles are boxed by ChildHealth and remain live through CreateProcessW.
        if unsafe {
            UpdateProcThreadAttribute(
                pointer,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                std::mem::size_of_val(handles),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(attributes)
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: pointer identifies this successfully initialized, still allocated list.
        unsafe { DeleteProcThreadAttributeList(self.pointer) };
    }
}

pub struct ChildHealth {
    attributes: Option<Attributes>,
    inherited: Option<Handle>,
    event: Handle,
    _handles: Box<[HANDLE; 1]>,
}
impl ChildHealth {
    pub fn new() -> io::Result<Self> {
        // SAFETY: create one unnamed, unsignalled manual-reset event, not itself inheritable.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let event = Handle(event);
        let mut inherited = ptr::null_mut();
        // SAFETY: duplicate only this event into our process, with signalling-only access.
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                event.0,
                GetCurrentProcess(),
                &raw mut inherited,
                EVENT_MODIFY_STATE,
                1,
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let inherited = Handle(inherited);
        let handles = Box::new([inherited.0]);
        let attributes = Attributes::new(handles.as_slice())?;
        Ok(Self {
            event,
            inherited: Some(inherited),
            attributes: Some(attributes),
            _handles: handles,
        })
    }
    pub fn descriptor_handle(&self) -> usize {
        self._handles[0] as usize
    }
    pub fn attributes(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.attributes
            .as_ref()
            .map_or(ptr::null_mut(), |list| list.pointer)
    }
    pub fn wait_handle(&self) -> HANDLE {
        self.event.0
    }
    /// Call immediately after successful process creation; the child now owns its inherited copy.
    pub fn created(&mut self) {
        self.attributes.take();
        self.inherited.take();
    }
}
