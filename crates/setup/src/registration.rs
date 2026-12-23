//! Fixed Windows Apps registration; edited/foreign registrations survive uninstall.
use std::{ffi::OsStr, os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS},
    System::Registry::*,
};

pub const PATH: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Embercord";

pub fn values(root: &Path, version: &str) -> [(&'static str, String); 5] {
    [
        ("DisplayName", "Embercord".into()),
        ("DisplayVersion", version.into()),
        ("InstallLocation", root.to_string_lossy().into_owned()),
        (
            "UninstallString",
            format!(
                "\"{}\" --uninstall",
                root.join("EmbercordSetup.exe").display()
            ),
        ),
        (
            "ModifyPath",
            format!("\"{}\"", root.join("EmbercordSetup.exe").display()),
        ),
    ]
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Removal {
    Absent,
    Removed,
    Retained,
}

pub fn remove_owned(root: &Path, version: &str) -> Result<Removal, String> {
    remove_at(PATH, &values(root, version))
}

fn remove_at(path: &str, expected: &[(&str, String)]) -> Result<Removal, String> {
    let mut raw = ptr::null_mut();
    let result = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide(path).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS,
            &raw mut raw,
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(Removal::Absent);
    }
    if result != ERROR_SUCCESS {
        return Err(format!(
            "Could not inspect the Embercord app registration ({result})."
        ));
    }
    let key = Key(raw);
    let shape = || -> Result<bool, String> {
        let (mut subkeys, mut count) = (0, 0);
        let result = unsafe {
            RegQueryInfoKeyW(
                key.0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
                &raw mut subkeys,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut count,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if result != ERROR_SUCCESS {
            return Err(format!(
                "Could not inspect the Embercord app registration ({result})."
            ));
        }
        Ok(subkeys == 0 && count as usize == expected.len())
    };
    if !shape()? {
        return Ok(Removal::Retained);
    }
    for (name, value) in expected {
        let expected = wide(value);
        // Query into exactly the expected bounded buffer. A longer/changed value is retained.
        let mut actual = vec![0u16; expected.len()];
        let mut length = (actual.len() * 2) as u32;
        let mut kind = 0;
        let result = unsafe {
            RegQueryValueExW(
                key.0,
                wide(name).as_ptr(),
                ptr::null(),
                &raw mut kind,
                actual.as_mut_ptr().cast(),
                &raw mut length,
            )
        };
        if matches!(result, ERROR_FILE_NOT_FOUND | ERROR_MORE_DATA) {
            return Ok(Removal::Retained);
        }
        if result != ERROR_SUCCESS {
            return Err(format!(
                "Could not inspect the Embercord app registration ({result})."
            ));
        }
        if kind != REG_SZ || length as usize != expected.len() * 2 || actual != expected {
            return Ok(Removal::Retained);
        }
    }
    if !shape()? {
        return Ok(Removal::Retained);
    }
    // Non-recursive deletion: an added child key must never be removed with its parent.
    // Registry ownership checks are cooperative, not protection from concurrent external edits.
    let result = unsafe { RegDeleteKeyExW(HKEY_CURRENT_USER, wide(path).as_ptr(), 0, 0) };
    match result {
        ERROR_SUCCESS => Ok(Removal::Removed),
        ERROR_FILE_NOT_FOUND => Ok(Removal::Absent),
        _ => Err(format!(
            "Could not remove the unchanged Embercord app registration ({result})."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owned_registration_is_removed_and_later_edits_are_retained() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = format!(
            "Software\\Embercord-InstallerTest-{}-{nonce}",
            std::process::id()
        );
        let mut raw = ptr::null_mut();
        let mut disposition = 0;
        assert_eq!(
            unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    wide(&path).as_ptr(),
                    0,
                    ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE,
                    ptr::null(),
                    &raw mut raw,
                    &raw mut disposition,
                )
            },
            ERROR_SUCCESS
        );
        let key = Key(raw);
        assert_eq!(
            disposition, REG_CREATED_NEW_KEY,
            "fixture must own a new unique key"
        );
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                unsafe {
                    RegDeleteKeyExW(HKEY_CURRENT_USER, wide(&self.0).as_ptr(), 0, 0);
                }
            }
        }
        let _cleanup = Cleanup(path.clone());
        let expected = values(Path::new("C:\\EmbercordTest\\Embercord"), "0.1.0");
        let write = |name: &str, value: &str| {
            let data = wide(value);
            assert_eq!(
                unsafe {
                    RegSetValueExW(
                        key.0,
                        wide(name).as_ptr(),
                        0,
                        REG_SZ,
                        data.as_ptr().cast(),
                        (data.len() * 2) as u32,
                    )
                },
                ERROR_SUCCESS
            );
        };
        for (name, value) in &expected {
            write(name, value);
        }
        write("UninstallString", "user replacement");
        assert_eq!(remove_at(&path, &expected).unwrap(), Removal::Retained);
        // The retained key remains usable and its exact expected registration can be restored.
        write(expected[3].0, &expected[3].1);
        drop(key);
        assert_eq!(remove_at(&path, &expected).unwrap(), Removal::Removed);
        assert_eq!(remove_at(&path, &expected).unwrap(), Removal::Absent);
    }
}
