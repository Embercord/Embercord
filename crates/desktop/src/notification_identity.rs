//! Fresh local notification-log identities. No identifier is retained, transmitted or shared.
//! The caller invokes this source inside notification_log's existing atomic storage callback.
use crate::notification_log::{Failure, IdentitySource};
use embercord_features::notifications::LogIdentity;
use std::time::{SystemTime, UNIX_EPOCH};

/// Stateless Windows OS-random/time source. Failure never selects a predictable fallback.
pub(crate) struct WindowsIdentity;

impl IdentitySource for WindowsIdentity {
    fn issue(&mut self) -> Result<LogIdentity, Failure> {
        issue_with(random_bytes, || epoch_milliseconds(SystemTime::now()))
    }
}

fn epoch_milliseconds(time: SystemTime) -> Result<u128, ()> {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .map_err(|_| ())
}

pub(crate) fn random_bytes(bytes: &mut [u8; 16]) -> Result<(), ()> {
    #[cfg(windows)]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x00000002;
        // SAFETY: the OS writes exactly this writable sixteen-byte buffer and retains neither
        // its address nor a provider handle. A failed NTSTATUS discards even partially written data.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 { Err(()) } else { Ok(()) }
    }
    #[cfg(not(windows))]
    {
        let _ = bytes;
        Err(())
    }
}

fn issue_with(
    entropy: impl FnOnce(&mut [u8; 16]) -> Result<(), ()>,
    clock: impl FnOnce() -> Result<u128, ()>,
) -> Result<LogIdentity, Failure> {
    let mut bytes = [0u8; 16];
    entropy(&mut bytes).map_err(|_| Failure::Identity)?;
    let milliseconds = clock().map_err(|_| Failure::Identity)?;
    let timestamp_ms = i64::try_from(milliseconds).map_err(|_| Failure::Identity)?;
    Ok(LogIdentity {
        timestamp_ms,
        id: uuid_v4(bytes),
    })
}

/// Independent private category IDs use the same OS entropy and UUID layout.
pub(crate) fn fresh_uuid_v4() -> Option<String> {
    let mut bytes = [0; 16];
    random_bytes(&mut bytes).ok()?;
    Some(uuid_v4(bytes))
}

fn uuid_v4(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = String::with_capacity(36);
    for (index, byte) in bytes.into_iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        id.push(HEX[(byte >> 4) as usize] as char);
        id.push(HEX[(byte & 0x0f) as usize] as char);
    }
    id
}

#[cfg(windows)]
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        algorithm: *mut std::ffi::c_void,
        buffer: *mut u8,
        length: u32,
        flags: u32,
    ) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn synthetic_entropy_formats_uuid4_without_changing_other_bits_or_epoch_milliseconds() {
        let entropy = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let identity = issue_with(
            |bytes| {
                *bytes = entropy;
                Ok(())
            },
            || Ok(1_797_000_123_456),
        )
        .unwrap();
        assert_eq!(identity.id, "00112233-4455-4677-8899-aabbccddeeff");
        assert_eq!(identity.timestamp_ms, 1_797_000_123_456);
        assert_eq!(uuid_v4([0xff; 16]), "ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert_eq!(uuid_v4([0; 16]), "00000000-0000-4000-8000-000000000000");
        assert_eq!(issue_with(|_| Ok(()), || Ok(0)).unwrap().timestamp_ms, 0);
        assert_eq!(
            issue_with(|_| Ok(()), || Ok(i64::MAX as u128))
                .unwrap()
                .timestamp_ms,
            i64::MAX
        );
    }

    #[test]
    fn entropy_clock_and_epoch_overflow_fail_without_an_identity_or_fallback() {
        assert_eq!(
            issue_with(
                |bytes| {
                    bytes[..4].copy_from_slice(b"part");
                    Err(())
                },
                || panic!("failed entropy must not issue an identity")
            ),
            Err(Failure::Identity)
        );
        assert_eq!(issue_with(|_| Ok(()), || Err(())), Err(Failure::Identity));
        assert_eq!(
            issue_with(|_| Ok(()), || Ok(i64::MAX as u128 + 1)),
            Err(Failure::Identity)
        );
        let before_epoch = UNIX_EPOCH.checked_sub(Duration::from_millis(1)).unwrap();
        assert_eq!(
            issue_with(|_| Ok(()), || epoch_milliseconds(before_epoch)),
            Err(Failure::Identity)
        );
        let fractional = UNIX_EPOCH
            .checked_add(Duration::from_nanos(1_999_999))
            .unwrap();
        assert_eq!(epoch_milliseconds(fractional), Ok(1));
    }
}
