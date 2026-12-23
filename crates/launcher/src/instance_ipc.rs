//! Phoenix's existing native single-instance handoff. Never starts another process or retries.
//! Public on-disk sender/receiver evidence: docs/LAUNCHER_INSTANCES.md. No live token logging.
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    mem::{offset_of, size_of},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    },
    Networking::WinSock::AF_INET,
};
use zeroize::Zeroizing;

// Deliberately narrow: unknown native protocol builds may still focus, but cannot receive args.
// No fixed-address invocation/hook is performed. Updating this gate requires fresh protocol proof.
const LEGACY_LENGTH: u64 = 518_388_664;
const LEGACY_SHA256: &str = "f4186cf28cb5289c0e6764de11eef8f91cb205b72284050582aa29b3c0e5ca33";
const OFFICIAL_LENGTH: u64 = 502_441_400;
const OFFICIAL_SHA256: &str = "fac6bd3e5632a0a7f4cd810a9b1db23590eda81123a78bdd0446c4794746d1bc";

#[derive(Debug, PartialEq, Eq)]
enum ProtocolProfile {
    LegacyPhoenix,
    OfficialPhoenix,
}

fn protocol_profile(length: u64, sha256: &str) -> Option<ProtocolProfile> {
    // Both native receivers accept this sender's UTF-8 string-array subset. Official Phoenix
    // additionally accepts non-UTF-8 argument objects; those remain unsupported by this sender.
    // Its data root comes from Installation, matching the native pre-main boot-state override.
    match (length, sha256) {
        (LEGACY_LENGTH, LEGACY_SHA256) => Some(ProtocolProfile::LegacyPhoenix),
        (OFFICIAL_LENGTH, OFFICIAL_SHA256) => Some(ProtocolProfile::OfficialPhoenix),
        _ => None,
    }
}
const LOOPBACK: u32 = u32::from_ne_bytes([127, 0, 0, 1]);
const IO_BUDGET: Duration = Duration::from_secs(3);
const TABLE_LIMIT: u32 = 4 * 1024 * 1024;

fn plain(path: &Path) -> Result<(), String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|p| matches!(p, Component::ParentDir | Component::CurDir))
        || !matches!(path.components().next(), Some(Component::Prefix(p))
            if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err(
            "Native handoff requires a verified local path; arguments were not forwarded.".into(),
        );
    }
    for ancestor in path.ancestors() {
        let metadata =
            fs::symlink_metadata(ancestor).map_err(|_| "Could not verify native handoff path.")?;
        if metadata.file_attributes() & 0x400 != 0 || metadata.is_symlink() {
            return Err(
                "Native handoff reparse paths are unavailable; arguments were not forwarded."
                    .into(),
            );
        }
    }
    Ok(())
}
fn binary_guard(path: &Path) -> Result<File, String> {
    plain(path)?;
    let mut file = File::options()
        .read(true)
        .share_mode(1)
        .open(path)
        .map_err(|_| "Could not verify Phoenix's native handoff build.")?;
    let metadata = file
        .metadata()
        .map_err(|_| "Could not inspect Phoenix's native handoff build.")?;
    let length = metadata.len();
    if !metadata.is_file() || !matches!(length, LEGACY_LENGTH | OFFICIAL_LENGTH) {
        return Err("This Phoenix build's native argument handoff is not verified. Phoenix was activated; arguments were not forwarded.".into());
    }
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_| "Could not read Phoenix's native handoff build.")?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > length {
            return Err("Phoenix's executable changed during handoff verification.".into());
        }
        hash.update(&buffer[..read]);
    }
    if total != length || protocol_profile(total, &format!("{:x}", hash.finalize())).is_none() {
        return Err("This Phoenix build's native argument handoff is not verified. Phoenix was activated; arguments were not forwarded.".into());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_identity_requires_its_exact_length_and_hash() {
        assert_eq!(
            protocol_profile(LEGACY_LENGTH, LEGACY_SHA256),
            Some(ProtocolProfile::LegacyPhoenix)
        );
        assert_eq!(
            protocol_profile(OFFICIAL_LENGTH, OFFICIAL_SHA256),
            Some(ProtocolProfile::OfficialPhoenix)
        );
        assert_eq!(protocol_profile(LEGACY_LENGTH, OFFICIAL_SHA256), None);
        assert_eq!(protocol_profile(OFFICIAL_LENGTH, LEGACY_SHA256), None);
        assert_eq!(protocol_profile(OFFICIAL_LENGTH + 1, OFFICIAL_SHA256), None);
        let mut changed = OFFICIAL_SHA256.to_owned();
        changed.replace_range(..1, "0");
        assert_eq!(protocol_profile(OFFICIAL_LENGTH, &changed), None);
    }

    #[test]
    fn synthetic_loopback_preserves_argv_and_refuses_unconfirmed_reply_without_retry() {
        use std::{io::ErrorKind, net::TcpListener, thread};

        // This fixture never calls forward, reads app.port, inspects Discord or uses real tokens.
        // It tests our sender; native receiver authentication/dispatch remains a separate proof.
        const TOKEN: &str = "public-synthetic-ipc-fixture-token";
        const JSON: &str = r#"["café 🦀","line\n\"quote\"\\slash",""]"#;
        let arguments = ["café 🦀", "line\n\"quote\"\\slash", ""].map(OsString::from);
        let json = encode_arguments(&arguments).unwrap();
        assert_eq!(&*json, JSON.as_bytes());

        for confirmed in [true, false] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let endpoint = listener.local_addr().unwrap();
            let metadata = Zeroizing::new(format!("{} {TOKEN}\n", endpoint.port()).into_bytes());
            let (number, token) = parse_metadata(&metadata).unwrap();
            assert_eq!(number, endpoint.port());
            let server = thread::spawn(move || {
                let deadline = Instant::now() + IO_BUDGET;
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "fixture accept timed out");
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(error) => panic!("fixture accept failed: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(IO_BUDGET)).unwrap();
                stream.set_write_timeout(Some(IO_BUDGET)).unwrap();
                let expected = format!("{TOKEN}\n{JSON}\n").into_bytes();
                let mut request = vec![0; expected.len()];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(request, expected);
                if confirmed {
                    for part in [b" o".as_slice(), b"k \r", b"\n"] {
                        stream.write_all(part).unwrap();
                    }
                } else {
                    stream.write_all(b"unconfirmed\n").unwrap();
                }
                // Caller closes after the single exchange; neither payload replay nor a new
                // connection is accepted after an ambiguous confirmation.
                assert_eq!(stream.read(&mut [0]).unwrap(), 0);
                assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
            });
            let mut stream = TcpStream::connect_timeout(&endpoint, IO_BUDGET).unwrap();
            let result = exchange(&mut stream, token, &json);
            drop(stream);
            server.join().unwrap();
            if confirmed {
                result.unwrap();
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    "Phoenix did not confirm native argument handoff. It was not retried."
                );
            }
        }
    }
}
fn rows() -> Result<Vec<MIB_TCPROW_OWNER_PID>, String> {
    let mut size = 0;
    let result = unsafe {
        GetExtendedTcpTable(
            ptr::null_mut(),
            &raw mut size,
            0,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if result != ERROR_INSUFFICIENT_BUFFER || !(4..=TABLE_LIMIT).contains(&size) {
        return Err("Could not verify Phoenix's native IPC ownership.".into());
    }
    // DWORD-aligned backing storage; row reads remain unaligned/bounds checked explicitly.
    let mut storage = vec![0u32; (size as usize).div_ceil(4)];
    let capacity = storage.len() * size_of::<u32>();
    let result = unsafe {
        GetExtendedTcpTable(
            storage.as_mut_ptr().cast(),
            &raw mut size,
            0,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if result != NO_ERROR || size as usize > capacity || size < 4 {
        return Err("Native IPC ownership changed during inspection; no handoff was sent.".into());
    }
    let count = storage[0] as usize;
    let offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let end = count
        .checked_mul(size_of::<MIB_TCPROW_OWNER_PID>())
        .and_then(|n| n.checked_add(offset));
    if end.is_none_or(|end| end > size as usize) {
        return Err("Native IPC ownership table was incomplete.".into());
    }
    let start = storage.as_ptr().cast::<u8>();
    Ok((0..count)
        .map(|i| unsafe {
            ptr::read_unaligned(
                start
                    .add(offset + i * size_of::<MIB_TCPROW_OWNER_PID>())
                    .cast(),
            )
        })
        .collect())
}
fn port(value: u32) -> u16 {
    u16::from_be(value as u16)
}
fn listener(pid: u32, number: u16) -> Result<(), String> {
    let rows = rows()?;
    let mut matching = rows.iter().filter(|r| {
        r.dwState == MIB_TCP_STATE_LISTEN as u32
            && r.dwLocalAddr == LOOPBACK
            && port(r.dwLocalPort) == number
    });
    if matching.next().is_none_or(|r| r.dwOwningPid != pid) || matching.next().is_some() {
        return Err(
            "Phoenix does not own the expected native IPC listener; no handoff was sent.".into(),
        );
    }
    Ok(())
}
fn connection(pid: u32, server: u16, client: u16) -> Result<(), String> {
    let rows = rows()?;
    let mut matching = rows.iter().filter(|r| {
        r.dwState == MIB_TCP_STATE_ESTAB as u32
            && r.dwLocalAddr == LOOPBACK
            && r.dwRemoteAddr == LOOPBACK
            && port(r.dwLocalPort) == server
            && port(r.dwRemotePort) == client
    });
    if matching.next().is_none_or(|r| r.dwOwningPid != pid) || matching.next().is_some() {
        return Err(
            "The connected native IPC endpoint does not belong to Phoenix; no handoff was sent."
                .into(),
        );
    }
    Ok(())
}
fn remaining(deadline: Instant) -> Result<Duration, String> {
    deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
        .ok_or_else(|| "Native handoff timed out. It was not retried; do not assume the arguments were handled.".into())
}

fn encode_arguments(arguments: &[OsString]) -> Result<Zeroizing<Vec<u8>>, String> {
    if arguments.is_empty() || arguments.len() > 1024 {
        return Err("Native handoff argument count is unavailable.".into());
    }
    let mut args = Zeroizing::new(Vec::<String>::new());
    let mut units = 0usize;
    for arg in arguments {
        let text = arg
            .to_str()
            .filter(|s| !s.contains('\0'))
            .ok_or("Native arguments could not be encoded safely.")?;
        units = units
            .checked_add(text.encode_utf16().count() + 1)
            .ok_or("Native arguments exceed their limit.")?;
        if units > 32767 {
            return Err("Native arguments exceed the Windows command-line limit.".into());
        }
        args.push(text.to_owned());
    }
    let json = Zeroizing::new(
        serde_json::to_vec(&*args).map_err(|_| "Could not encode native arguments.")?,
    );
    if json.len() > 256 * 1024 {
        return Err("Native handoff payload exceeds its limit.".into());
    }
    Ok(json)
}

fn parse_metadata(bytes: &[u8]) -> Result<(u16, &str), String> {
    if bytes.len() > 4096 {
        return Err("Native handoff metadata changed beyond its limit.".into());
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| "Invalid native handoff metadata encoding.")?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let (number, token) = text
        .split_once(' ')
        .ok_or("Invalid native handoff metadata fields.")?;
    let number: u16 = number.parse().map_err(|_| "Invalid native handoff port.")?;
    if number == 0
        || token.is_empty()
        || token.len() > 256
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("Invalid native handoff identity; arguments were not forwarded.".into());
    }
    Ok((number, token))
}

pub(super) fn forward(
    target: &Path,
    data_root: &Path,
    pid: u32,
    arguments: &[OsString],
    revalidate: impl Fn() -> bool,
) -> Result<(), String> {
    // Root's live smoke uses the empty-argument focus path and never enters this function.
    let _binary = binary_guard(target)?;
    if !revalidate() {
        return Err("Phoenix's existing instance changed; arguments were not forwarded.".into());
    }
    // Overrides can belong to a different process environment; do not guess a private directory.
    if std::env::var_os("LIBDISCORD_DATA_DIR").is_some() {
        return Err("Native argument handoff with a data-directory override is not verified; arguments were not forwarded.".into());
    }
    let json = encode_arguments(arguments)?;
    let metadata_path = data_root.join("app.port");
    plain(&metadata_path)?;
    // Ephemeral native metadata remains shareable so inspection cannot obstruct native shutdown.
    let mut file = File::options()
        .read(true)
        .share_mode(7)
        .open(metadata_path)
        .map_err(
            |_| "Phoenix's native handoff metadata is not ready; arguments were not forwarded.",
        )?;
    let metadata = file
        .metadata()
        .map_err(|_| "Could not inspect native handoff metadata.")?;
    if !metadata.is_file() || !(1..=4096).contains(&metadata.len()) {
        return Err("Invalid native handoff metadata; arguments were not forwarded.".into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|_| "Could not read native handoff metadata.")?;
    let (number, token) = parse_metadata(&bytes)?;
    listener(pid, number)?;
    if !revalidate() {
        return Err("Phoenix is no longer ready; arguments were not forwarded.".into());
    }
    let endpoint = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, number));
    let mut stream = TcpStream::connect_timeout(&endpoint, IO_BUDGET)
        .map_err(|_| "Could not connect to Phoenix's native IPC; no handoff was sent.")?;
    let local = stream
        .local_addr()
        .map_err(|_| "Could not inspect native IPC connection.")?;
    if local.ip() != Ipv4Addr::LOCALHOST || stream.peer_addr().ok() != Some(endpoint) {
        return Err("Native IPC connection identity is unavailable; no handoff was sent.".into());
    }
    connection(pid, number, local.port())?;
    if !revalidate() {
        return Err("Phoenix changed before native handoff; no handoff was sent.".into());
    }
    exchange(&mut stream, token, &json)
}

// Operates only on an already connected, owner-verified stream. No reconnect/retry path.
fn exchange(stream: &mut TcpStream, token: &str, json: &[u8]) -> Result<(), String> {
    let mut request = Zeroizing::new(Vec::with_capacity(token.len() + json.len() + 2));
    request.extend_from_slice(token.as_bytes());
    request.push(b'\n');
    request.extend_from_slice(json);
    request.push(b'\n');
    // A partial write is continued, never replayed. Any ambiguous error returns without retry.
    let deadline = Instant::now() + IO_BUDGET;
    let mut sent = 0;
    while sent < request.len() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| "Could not bound native handoff write.")?;
        let n = stream.write(&request[sent..]).map_err(|_| "Native handoff was not confirmed and was not retried; do not assume the arguments were handled.")?;
        if n == 0 {
            return Err("Native IPC closed during handoff; it was not retried.".into());
        }
        sent += n;
    }
    let mut reply = [0u8; 32];
    let mut length = 0;
    while length < reply.len() {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| "Could not bound native handoff response.")?;
        let n = stream
            .read(&mut reply[length..length + 1])
            .map_err(|_| "Native handoff response was not confirmed and was not retried.")?;
        if n == 0 || reply[length] == b'\n' {
            break;
        }
        length += n;
    }
    match std::str::from_utf8(&reply[..length]).map(str::trim) {
        Ok("ok") => Ok(()),
        Ok("quitting") => Err(
            "Phoenix is quitting; the arguments were not accepted. No second client was started."
                .into(),
        ),
        Ok("updating") => Err(
            "Phoenix is updating; the arguments were not accepted. No second client was started."
                .into(),
        ),
        _ => Err("Phoenix did not confirm native argument handoff. It was not retried.".into()),
    }
}
