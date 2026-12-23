//! Client-local bot replies with a native owned Store lease. No message-send delegate exists here.
use crate::{
    commands::{NativeFormatString, NativeString},
    local_bot_locators::BotSurfaces,
};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::{cell::Cell, ffi::c_void};
static SURFACES: OnceLock<BotSurfaces> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);
pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}
/// Install one shared scoped-author formatting adapter. This exposes no command or public send.
/// # Safety
/// Same suspended pre-entry startup invariant as command_runtime::install. All target code and this
/// DLL remain loaded for the process lifetime; no host thread can execute this call while patched.
/// `found` was fully validated against this exact image before any hook mutation; its scoped
/// reference index has already been dropped. This function retains only validated native addresses.
pub unsafe fn install(
    image: &phoenix_hook::image::Image<'static>,
    found: BotSurfaces,
) -> Result<(), String> {
    if SURFACES.get().is_some() {
        return Err("native local bot install was already attempted".into());
    }
    SURFACES
        .set(found)
        .map_err(|_| "native local bot state already initialized")?;
    let found = SURFACES.get().expect("just initialized native bot state");
    let original =
        unsafe { image.hook_call(found.format_call, &[], author_format as *const () as usize) }
            .map_err(|error| error.to_string())?;
    if original != found.format_original {
        return Err("native local bot formatter target changed".into());
    }
    READY.store(true, Ordering::Release);
    Ok(())
}
unsafe extern "C" fn author_format(
    out: *mut NativeString,
    template: usize,
    arguments: usize,
) -> *mut NativeString {
    let found = SURFACES
        .get()
        .expect("native bot startup state exists before host resumes");
    let original =
        unsafe { std::mem::transmute::<usize, NativeFormatString>(found.format_original) };
    unsafe {
        format_json(
            FormatHost {
                original,
                template: found.format_template,
                author_display: found.author_display,
            },
            out,
            template,
            arguments,
        )
    }
}
/// Present a command failure in the current composer's own channel. No text/network delegate is
/// called on failure. A synchronous lease releases all native references before this frame ends.
/// # Safety
/// The original common composer callback supplies live object/Window/Context on the UI thread.
/// No Embercord App/registry mutex or native Store mutation lock may be held by the caller.
pub unsafe fn error_from_composer(
    composer: *const u8,
    window: usize,
    context: *mut c_void,
    command: &str,
    reason: &str,
) -> Result<(), String> {
    if !ready() {
        return Err("native local bot response is unavailable".into());
    }
    let found = SURFACES
        .get()
        .ok_or("native local bot state is unavailable")?;
    let channel = phoenix_hook::x86::read_memory(composer as usize, 16)
        .filter(|bytes| bytes.len() == 16)
        .ok_or("native response channel context unreadable")?;
    if channel[0] != 1 {
        return Err("native response has no current channel".into());
    }
    let channel = u64::from_le_bytes(channel[8..16].try_into().unwrap());
    let app = phoenix_hook::x86::read_memory(context as usize, 8)
        .filter(|bytes| bytes.len() == 8)
        .ok_or("native response App context unreadable")?;
    let app = usize::from_le_bytes(app.try_into().unwrap());
    let content = execution_error(command, reason);
    if content.len() > 65536 {
        return Err("native local command error exceeds validated bounds".into());
    }
    let mut lease = unsafe { StoreLease::acquire(found.lease_host(), window, app as *mut c_void) }?;
    let (result, used) = with_author("Vencord", || unsafe {
        lease.with_store(|store| Ok(call_bot(found.entry, store, channel, &content)))
    })?;
    let result = result?;
    if result.delivered != 1 {
        return Err("native local bot reply was not accepted".into());
    }
    if !used {
        return Err("native local bot reply did not apply the expected author".into());
    }
    Ok(())
}

pub fn execution_error(command: &str, reason: &str) -> String {
    format!(
        "An Error occurred while executing command \"{command}\":\n```\n{}\n```",
        reason.replace("```", "\\`\\`\\`")
    )
}
#[repr(C, align(8))]
pub struct NativeContext {
    pub words: [usize; 6],
}
#[derive(Clone, Copy)]
pub struct LeaseHost {
    pub window_context: unsafe extern "C" fn(usize, *mut c_void) -> *const NativeContext,
    pub clone_context:
        unsafe extern "C" fn(*mut NativeContext, *const NativeContext) -> *mut NativeContext,
    pub store_ref: unsafe extern "C" fn(*mut NativeContext) -> *mut c_void,
    pub drop_context: unsafe extern "C" fn(*mut NativeContext),
}
/// A clone owns both native reference counts. Its Store field is borrowed only synchronously.
pub struct StoreLease {
    context: Box<NativeContext>,
    host: LeaseHost,
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}
impl StoreLease {
    /// # Safety
    /// All callbacks are from one validated image. Window/App belong to this live UI-thread frame;
    /// cloning and dropping use the native allocator/reference-count implementation.
    pub unsafe fn acquire(
        host: LeaseHost,
        window: usize,
        app: *mut c_void,
    ) -> Result<Self, String> {
        if window == 0 || app.is_null() {
            return Err("native local response Window/App unavailable".into());
        }
        let source = unsafe { (host.window_context)(window, app) };
        if source.is_null() {
            return Err("native command context unavailable".into());
        }
        let mut context = Box::new(NativeContext { words: [0; 6] });
        let returned = unsafe { (host.clone_context)(&raw mut *context, source) };
        let lease = Self {
            context,
            host,
            _thread: std::marker::PhantomData,
        };
        if !std::ptr::eq(returned, &raw const *lease.context) {
            return Err("native command context clone return changed".into());
        }
        Ok(lease)
    }
    /// # Safety
    /// Call only during the same synchronous UI callback as acquisition. The operation must not
    /// retain the borrowed Store pointer or enter a competing Store/UI lock held by the caller.
    pub unsafe fn with_store<T>(
        &mut self,
        action: impl FnOnce(*mut c_void) -> Result<T, String>,
    ) -> Result<T, String> {
        let store = unsafe { (self.host.store_ref)(&raw mut *self.context) };
        if store.is_null() {
            return Err("native local response Store unavailable".into());
        }
        action(store)
    }
}
impl Drop for StoreLease {
    fn drop(&mut self) {
        unsafe { (self.host.drop_context)(&raw mut *self.context) };
    }
}

/// Whether the existing validated native command context exposes this exact StoreArcRef accessor.
/// Callers must compare the function identity, rather than cast an unrelated Store representation.
pub fn store_available(expected_accessor: usize) -> bool {
    SURFACES
        .get()
        .is_some_and(|s| s.store_ref == expected_accessor)
}
/// Borrow the existing native StoreArcRef inside one cloned UI command-context lease.
/// # Safety
/// This is a synchronous native UI callback with live Window/App. `expected_accessor` comes from
/// the consumer's independent native StoreArcRef forwarding witness. The closure must not retain
/// or return any native pointer/reference, and no competing Store lock may be held by the caller.
pub unsafe fn with_store<T>(
    expected_accessor: usize,
    window: usize,
    app: *mut c_void,
    action: impl FnOnce(*mut c_void) -> Result<T, String>,
) -> Result<T, String> {
    let found = SURFACES
        .get()
        .filter(|s| s.store_ref == expected_accessor)
        .ok_or("Native Store representation is unavailable")?;
    // SAFETY: caller owns current UI borrows; both acquisition and drop reuse the validated pair.
    let mut lease = unsafe { StoreLease::acquire(found.lease_host(), window, app) }?;
    // SAFETY: the borrowed StoreArcRef remains owned by this lease throughout the closure.
    unsafe { lease.with_store(action) }
}

#[derive(Clone, Copy)]
struct AuthorRoute {
    pointer: usize,
    length: usize,
    used: bool,
}
thread_local! { static AUTHOR: Cell<Option<AuthorRoute>> = const { Cell::new(None) }; }
struct AuthorScope;
impl Drop for AuthorScope {
    fn drop(&mut self) {
        AUTHOR.with(|slot| slot.set(None));
    }
}
/// Scope applies once to the native constructor's one author field, never global Clyde identity.
pub fn with_author<T>(author: &str, action: impl FnOnce() -> T) -> Result<(T, bool), String> {
    if author.is_empty()
        || author.len() > 128
        || author
            .chars()
            .any(|character| character.is_control() || matches!(character, '"' | '\\'))
    {
        return Err("local bot author is invalid".into());
    }
    let available = AUTHOR.with(|slot| {
        if slot.get().is_some() {
            false
        } else {
            slot.set(Some(AuthorRoute {
                pointer: author.as_ptr() as usize,
                length: author.len(),
                used: false,
            }));
            true
        }
    });
    if !available {
        return Err("native local response already active on this thread".into());
    }
    let scope = AuthorScope;
    let result = action();
    let used = AUTHOR.with(|slot| slot.get().is_some_and(|route| route.used));
    drop(scope);
    Ok((result, used))
}
#[derive(Clone, Copy)]
pub struct FormatHost {
    pub original: NativeFormatString,
    pub template: usize,
    pub author_display: usize,
}
/// # Safety
/// Called only at the validated native bot JSON constructor's format call. Native fmt arguments
/// contain five borrowed (data, display-function) pairs and out is its unique String storage.
/// The original constructor consumes these borrows synchronously and returns an owned String.
pub unsafe fn format_json(
    host: FormatHost,
    out: *mut NativeString,
    template: usize,
    arguments: usize,
) -> *mut NativeString {
    let route = AUTHOR.with(Cell::get);
    if template != host.template
        || arguments == 0
        || arguments & 7 != 0
        || route.is_none_or(|route| route.used)
    {
        return unsafe { (host.original)(out, template, arguments) };
    }
    let mut pairs = unsafe { (arguments as *const [usize; 10]).read() };
    if pairs[7] != host.author_display || pairs[6] == 0 {
        return unsafe { (host.original)(out, template, arguments) };
    }
    let source = unsafe { (pairs[6] as *const [usize; 2]).read() };
    if source[1] != 5
        || phoenix_hook::x86::read_memory(source[0], source[1]).as_deref() != Some(b"Clyde")
    {
        return unsafe { (host.original)(out, template, arguments) };
    }
    let mut route = route.expect("checked active author scope");
    route.used = true;
    AUTHOR.with(|slot| slot.set(Some(route)));
    let borrowed = [route.pointer, route.length];
    pairs[6] = borrowed.as_ptr() as usize;
    unsafe { (host.original)(out, template, pairs.as_ptr() as usize) }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BotResult {
    pub delivered: usize,
    pub message: usize,
}
/// Native Rust returns its result in RAX/RDX. A Windows C struct return would insert an sret.
/// # Safety
/// Entry is the validated four-argument bot wrapper. Store is a live borrowed native Store from an
/// owned lease and this operation executes synchronously on the UI thread without a service lock.
#[cfg(all(target_arch = "x86_64", target_os = "windows"))]
pub unsafe fn call_bot(entry: usize, store: *mut c_void, channel: u64, content: &str) -> BotResult {
    let delivered: usize;
    let message: usize;
    unsafe {
        std::arch::asm!("sub rsp, 32", "call r11", "add rsp, 32", in("r11") entry, in("rcx") store, inlateout("rdx") channel as usize => message, in("r8") content.as_ptr(), in("r9") content.len(), lateout("rax") delivered, clobber_abi("C"));
    }
    BotResult { delivered, message }
}
impl BotSurfaces {
    /// # Safety
    /// These addresses were validated against the loaded executable for its full process lifetime.
    pub unsafe fn lease_host(&self) -> LeaseHost {
        unsafe {
            LeaseHost {
                window_context: std::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(usize, *mut c_void) -> *const NativeContext,
                >(self.window_context),
                clone_context: std::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(
                        *mut NativeContext,
                        *const NativeContext,
                    ) -> *mut NativeContext,
                >(self.clone_context),
                store_ref: std::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(*mut NativeContext) -> *mut c_void,
                >(self.store_ref),
                drop_context: std::mem::transmute::<usize, unsafe extern "C" fn(*mut NativeContext)>(
                    self.drop_context,
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    thread_local! { static COUNTS: Cell<(usize,usize)> = const { Cell::new((0,0)) }; static AUTHORS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) }; }
    unsafe extern "C" fn context(window: usize, app: *mut c_void) -> *const NativeContext {
        assert_eq!(window, 0x55);
        app.cast()
    }
    unsafe extern "C" fn clone_context(
        out: *mut NativeContext,
        source: *const NativeContext,
    ) -> *mut NativeContext {
        unsafe {
            out.write(NativeContext {
                words: (*source).words,
            })
        };
        COUNTS.with(|count| {
            let (retains, drops) = count.get();
            count.set((retains + 2, drops));
        });
        out
    }
    unsafe extern "C" fn clone_wrong_return(
        out: *mut NativeContext,
        source: *const NativeContext,
    ) -> *mut NativeContext {
        unsafe { clone_context(out, source) };
        std::ptr::null_mut()
    }
    unsafe extern "C" fn store(out: *mut NativeContext) -> *mut c_void {
        unsafe { (&raw mut (*out).words).cast::<usize>().add(4).cast() }
    }
    unsafe extern "C" fn drop_context(_: *mut NativeContext) {
        COUNTS.with(|count| {
            let (retains, drops) = count.get();
            count.set((retains, drops + 2));
        });
    }
    #[test]
    fn store_lease_owns_both_native_retains_and_releases_on_error_and_unwind() {
        COUNTS.with(|count| count.set((0, 0)));
        let mut source = NativeContext {
            words: [1, 2, 3, 4, 5, 6],
        };
        let host = LeaseHost {
            window_context: context,
            clone_context,
            store_ref: store,
            drop_context,
        };
        let mut lease =
            unsafe { StoreLease::acquire(host, 0x55, (&raw mut source).cast()) }.unwrap();
        assert_eq!(COUNTS.with(Cell::get), (2, 0));
        let value = unsafe { lease.with_store(|store| Ok(store.cast::<usize>().read())) }.unwrap();
        assert_eq!(value, 5);
        assert!(unsafe { lease.with_store::<()>(|_| Err("synthetic failure".into())) }.is_err());
        drop(lease);
        assert_eq!(COUNTS.with(Cell::get), (2, 2));
        assert!(
            unsafe {
                StoreLease::acquire(
                    LeaseHost {
                        clone_context: clone_wrong_return,
                        ..host
                    },
                    0x55,
                    (&raw mut source).cast(),
                )
            }
            .is_err()
        );
        assert_eq!(COUNTS.with(Cell::get), (4, 4));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _lease =
                    unsafe { StoreLease::acquire(host, 0x55, (&raw mut source).cast()) }.unwrap();
                panic!("fixture unwind");
            }))
            .is_err()
        );
        assert_eq!(COUNTS.with(Cell::get), (6, 6));
        assert!(unsafe { StoreLease::acquire(host, 0, (&raw mut source).cast()) }.is_err());
        assert_eq!(COUNTS.with(Cell::get), (6, 6));
    }
    unsafe extern "C" fn format(
        out: *mut NativeString,
        _: usize,
        arguments: usize,
    ) -> *mut NativeString {
        let pairs = unsafe { &*(arguments as *const [usize; 10]) };
        let author = unsafe { &*(pairs[6] as *const [usize; 2]) };
        let text = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                author[0] as *const u8,
                author[1],
            ))
            .unwrap()
        };
        AUTHORS.with(|authors| authors.borrow_mut().push(text.into()));
        out
    }
    #[test]
    fn author_override_is_scoped_once_and_does_not_mutate_native_arguments() {
        AUTHORS.with(|authors| authors.borrow_mut().clear());
        let author = [b"Clyde".as_ptr() as usize, 5];
        let arguments = [
            11,
            12,
            21,
            22,
            31,
            32,
            author.as_ptr() as usize,
            0x1000,
            41,
            42,
        ];
        let original = arguments;
        let host = FormatHost {
            original: format,
            template: 0x2000,
            author_display: 0x1000,
        };
        let mut output = std::mem::MaybeUninit::<NativeString>::uninit();
        let (_, used) = with_author("Vencord", || {
            assert!(with_author("nested", || ()).is_err());
            for _ in 0..2 {
                unsafe {
                    format_json(
                        host,
                        output.as_mut_ptr(),
                        0x2000,
                        arguments.as_ptr() as usize,
                    )
                };
            }
        })
        .unwrap();
        assert!(used);
        assert_eq!(arguments, original);
        AUTHORS.with(|authors| assert_eq!(*authors.borrow(), ["Vencord", "Clyde"]));
        assert!(
            std::panic::catch_unwind(|| {
                let _ = with_author("Vencord", || panic!("fixture"));
            })
            .is_err()
        );
        assert!(with_author("Vencord", || ()).is_ok());
    }
    #[test]
    fn error_content_matches_source_codeblock_rules() {
        assert_eq!(
            execution_error("link-inspector", "failure ``` details"),
            "An Error occurred while executing command \"link-inspector\":\n```\nfailure \\`\\`\\` details\n```"
        );
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    unsafe extern "C" fn bot_bridge(
        out: *mut BotResult,
        store: usize,
        channel: usize,
        content: *const u8,
        length: usize,
    ) {
        assert_eq!(store, 0x1234);
        assert_eq!(channel, 0x5678);
        assert_eq!(
            unsafe { std::slice::from_raw_parts(content, length) },
            b"local only"
        );
        unsafe {
            out.write(BotResult {
                delivered: 1,
                message: 0xabcdef,
            })
        };
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    #[unsafe(naked)]
    unsafe extern "C" fn synthetic_bot(_: usize, _: usize, _: usize, _: usize) -> usize {
        std::arch::naked_asm!("sub rsp, 0x58", "mov [rsp+0x20], r9", "mov r9, r8", "mov r8, rdx", "mov rdx, rcx", "lea rcx, [rsp+0x30]", "call {}", "mov rax, [rsp+0x30]", "mov rdx, [rsp+0x38]", "add rsp, 0x58", "ret", sym bot_bridge);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    #[test]
    fn bot_wrapper_keeps_four_inputs_and_rust_pair_return_registers() {
        assert_eq!(
            unsafe {
                call_bot(
                    synthetic_bot as *const () as usize,
                    0x1234 as *mut c_void,
                    0x5678,
                    "local only",
                )
            },
            BotResult {
                delivered: 1,
                message: 0xabcdef
            }
        );
    }
}
