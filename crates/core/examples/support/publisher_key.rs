//! Offline producer input. Never link the private key loader into the client.
use std::{fs::File, io::Read, path::Path};
use zeroize::Zeroizing;

pub fn load(file: &mut File, path: &Path) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let protected = path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("dpapi"));
    let len = file
        .metadata()
        .map_err(|_| "Cannot inspect signing input.")?
        .len();
    if protected && !(64..=4096).contains(&len) {
        return Err("Invalid DPAPI key file.");
    }
    if !protected && len != 32 {
        return Err("Seed must contain exactly 32 raw bytes.");
    }
    let mut bytes = Zeroizing::new(vec![0u8; len as usize]);
    file.read_exact(&mut bytes)
        .map_err(|_| "Could not read signing input.")?;
    let mut extra = Zeroizing::new([0u8; 1]);
    if file
        .read(&mut *extra)
        .map_err(|_| "Could not finish signing input.")?
        != 0
    {
        return Err("Signing input changed while reading.");
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    if !protected {
        seed.copy_from_slice(&bytes);
        return Ok(seed);
    }
    #[cfg(not(windows))]
    return Err("DPAPI requires the publisher's Windows account.");
    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::Cryptography::{
                CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
            },
        };
        use zeroize::Zeroize;
        let input = CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_mut_ptr(),
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: input lives for the call. On success DPAPI owns a LocalAlloc
        // buffer with cbData initialized bytes. Clear and free it on both paths.
        unsafe {
            if CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            ) == 0
                || output.pbData.is_null()
            {
                return Err("Cannot unlock this key under the current Windows account.");
            }
            let raw = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
            let valid = raw.len() == seed.len();
            if valid {
                seed.copy_from_slice(raw);
            }
            raw.zeroize();
            LocalFree(output.pbData.cast());
            if !valid {
                return Err("Unexpected signing key size.");
            }
        }
        Ok(seed)
    }
}
