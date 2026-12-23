//! Non-inherited parent event. This signals ordering only after the store writer is released.

use embercord_core::{launch_commit, release_store::PendingHealthToken};
use std::{io, ptr};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE},
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    System::Threading::{CreateEventW, SetEvent},
};

pub struct ChildCommit {
    event: HANDLE,
    encoded: String,
}
impl ChildCommit {
    pub fn new(token: &PendingHealthToken) -> io::Result<Self> {
        let mut nonce = [0u8; 32];
        // SAFETY: system RNG writes exactly this owned buffer, without a provider handle.
        let status = unsafe {
            BCryptGenRandom(
                ptr::null_mut(),
                nonce.as_mut_ptr(),
                nonce.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 || nonce.iter().all(|&byte| byte == 0) {
            return Err(io::Error::other("could not prepare launch commit event"));
        }
        let nonce: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        let encoded = launch_commit::encode(
            &nonce,
            &token.release().metadata.release_id,
            token.generation(),
            token.attempt_id(),
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let descriptor = launch_commit::decode(&encoded)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let name: Vec<u16> = descriptor
            .event_name()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // SAFETY: create a named, initially unsignalled manual-reset event, never inheritable.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, name.as_ptr()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: read immediately after CreateEventW, before another native call changes it.
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let result = Self { event, encoded };
        if existed {
            return Err(io::Error::other(
                "launch commit event name was already occupied",
            ));
        }
        Ok(result)
    }
    pub fn encoded(&self) -> &str {
        &self.encoded
    }
    /// Caller must first successfully acknowledge health and drop the ReleaseStore writer.
    pub fn signal(&self) -> io::Result<()> {
        // SAFETY: this guard owns the fresh event for this exact pending launch.
        if unsafe { SetEvent(self.event) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
impl Drop for ChildCommit {
    fn drop(&mut self) {
        // SAFETY: one successful CreateEventW result is closed once, including collision failure.
        unsafe { CloseHandle(self.event) };
    }
}
