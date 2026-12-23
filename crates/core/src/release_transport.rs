//! Bounded, one-shot HTTPS artifact transport for Windows.
//!
//! This module only moves response bytes to a caller-owned writer. It does not authenticate a
//! release, check artifact hashes, stage files, select a runtime, or configure an update feed.
//! WinHTTP's default server certificate validation stays enabled; cookies and automatic
//! authentication are disabled for each request. Redirects are followed manually: at most
//! `MAX_REDIRECTS` hops, HTTPS -> HTTPS on port 443 only (never a downgrade), sharing the same
//! total deadline and byte limit, and the final response must be `200 OK`. The signed release
//! pipeline still verifies size, SHA-256 and signature of whatever bytes arrive.
//! The sink may contain partial bytes on error; callers should use a temporary sink and publish
//! it only after this function returns `Ok` and the signed release pipeline accepts the bytes.
//! Cancellation and the total deadline are checked between native calls and sink write attempts.
//! A native call may run until its finite phase timeout; one sink write may block independently.

use crate::release_manifest::parse_https_artifact_url;
use std::{
    io::{self, Write},
    sync::atomic::AtomicBool,
    time::Duration,
};
use url::{Host, Url};

#[derive(Debug)]
pub enum Error {
    InvalidUrl,
    InvalidLimits,
    Cancelled,
    DeadlineExceeded,
    Network,
    HttpStatus(u32),
    Redirect,
    TooLarge,
    InvalidContentLength,
    LengthMismatch,
    Sink(io::Error),
    UnsupportedPlatform,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidUrl => "invalid HTTPS artifact URL",
            Self::InvalidLimits => "invalid download size or deadline limit",
            Self::Cancelled => "download cancelled",
            Self::DeadlineExceeded => "download deadline exceeded",
            Self::Network => "HTTPS transfer failed",
            Self::HttpStatus(_) => "HTTPS server returned an unexpected status",
            Self::Redirect => "HTTPS redirect was refused",
            Self::TooLarge => "download exceeds the size limit",
            Self::InvalidContentLength => "invalid response content length",
            Self::LengthMismatch => "download length does not match the response header",
            Self::Sink(_) => "writing downloaded bytes failed",
            Self::UnsupportedPlatform => "WinHTTP transport is available only on Windows",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownloadInfo {
    pub bytes_written: u64,
    pub declared_length: Option<u64>,
}

/// Synchronous transport boundary for controlled fixtures and the native WinHTTP implementation.
/// Callers must independently enforce signed sizes/hashes before publishing downloaded bytes.
pub trait Transport {
    fn download(
        &mut self,
        url: &str,
        sink: &mut dyn Write,
        max_bytes: u64,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> Result<DownloadInfo, Error>;
}

pub struct WinHttp;
impl Transport for WinHttp {
    fn download(
        &mut self,
        url: &str,
        sink: &mut dyn Write,
        max_bytes: u64,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> Result<DownloadInfo, Error> {
        download_to(url, sink, max_bytes, timeout, cancelled)
    }
}

/// Apply the shared release URL constraints: HTTPS on the standard port, dotted DNS host, and no
/// credentials, query, fragment, escaped path, whitespace/control, or path traversal.
pub fn validate_https_url(value: &str) -> Result<Url, Error> {
    parse_https_artifact_url(value).ok_or(Error::InvalidUrl)
}

/// Redirect hops followed before a download fails with [`Error::Redirect`].
pub const MAX_REDIRECTS: usize = 5;
/// Signed object-store URLs carry long queries; anything longer than this is refused.
const MAX_REDIRECT_URL_BYTES: usize = 8 * 1024;

/// HTTP statuses treated as redirects. Every hop is re-issued as a plain GET.
fn is_redirect_status(status: u32) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Decide whether a redirect from `current` to `location` may be followed, given that `hops`
/// redirects were already followed. Only HTTPS on port 443 to a dotted DNS host without
/// credentials is allowed; a query is allowed (signed object-store URLs need one), the fragment
/// is dropped. HTTP, other schemes or ports, IP literals and the hop limit are refused.
fn redirect_target(current: &Url, location: &str, hops: usize) -> Result<Url, Error> {
    if hops >= MAX_REDIRECTS
        || location.is_empty()
        || location.len() > MAX_REDIRECT_URL_BYTES
        || location.contains('\\')
        || location
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(Error::Redirect);
    }
    let mut next = current.join(location).map_err(|_| Error::Redirect)?;
    next.set_fragment(None);
    let domain = matches!(next.host(), Some(Host::Domain(host)) if host.contains('.') && !host.ends_with('.'));
    if next.scheme() != "https"
        || !domain
        || !next.username().is_empty()
        || next.password().is_some()
        || next.port_or_known_default() != Some(443)
        || next.as_str().len() > MAX_REDIRECT_URL_BYTES
    {
        return Err(Error::Redirect);
    }
    Ok(next)
}

#[cfg(windows)]
mod windows {
    use super::{DownloadInfo, Error, Url};
    use std::{
        ffi::c_void,
        io::{self, Write},
        ptr::{self, NonNull},
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::GetLastError,
        Networking::WinHttp::{
            ERROR_WINHTTP_HEADER_NOT_FOUND, HTTP_STATUS_OK, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH, WINHTTP_DISABLE_AUTHENTICATION,
            WINHTTP_DISABLE_COOKIES, WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE,
            WINHTTP_OPTION_AUTOLOGON_POLICY, WINHTTP_OPTION_DISABLE_FEATURE,
            WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_LOCATION,
            WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
            WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
            WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
        },
    };

    const BUFFER_BYTES: usize = 64 * 1024;
    const MAX_PHASE_TIMEOUT: Duration = Duration::from_secs(10);

    struct Handle(NonNull<c_void>);
    impl Handle {
        fn new(raw: *mut c_void) -> Result<Self, Error> {
            NonNull::new(raw).map(Self).ok_or(Error::Network)
        }
        fn as_ptr(&self) -> *mut c_void {
            self.0.as_ptr()
        }
    }
    impl Drop for Handle {
        fn drop(&mut self) {
            // WinHttpCloseHandle is safe for every handle returned by WinHTTP and called once here.
            unsafe { WinHttpCloseHandle(self.as_ptr()) };
        }
    }

    fn check(deadline: Instant, cancelled: &AtomicBool) -> Result<(), Error> {
        if cancelled.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(Error::DeadlineExceeded);
        }
        Ok(())
    }

    fn write_checked<W: Write + ?Sized>(
        sink: &mut W,
        mut bytes: &[u8],
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<(), Error> {
        // Write::write_all retries Interrupted and short writes internally. Check between those
        // attempts too, so a repeatedly interrupted temporary file cannot defeat cancellation or
        // the total deadline. A single blocking sink call remains outside our control.
        while !bytes.is_empty() {
            check(deadline, cancelled)?;
            match sink.write(bytes) {
                Ok(0) => return Err(Error::Sink(io::ErrorKind::WriteZero.into())),
                Ok(written) => bytes = &bytes[written..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(Error::Sink(error)),
            }
        }
        check(deadline, cancelled)
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    fn set_option(handle: &Handle, option: u32, value: &u32) -> Result<(), Error> {
        let ok = unsafe {
            WinHttpSetOption(
                handle.as_ptr(),
                option,
                (value as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        if ok == 0 { Err(Error::Network) } else { Ok(()) }
    }

    /// Stream one HTTPS GET into `sink`. Cancellation/deadline checks are cooperative: a WinHTTP
    /// call runs to its finite phase timeout, while a caller's blocking `Write` may run longer.
    pub(super) fn download_validated<W: Write + ?Sized>(
        url: Url,
        sink: &mut W,
        max_bytes: u64,
        total_timeout: Duration,
        cancelled: &AtomicBool,
    ) -> Result<DownloadInfo, Error> {
        if total_timeout.is_zero() || max_bytes > usize::MAX as u64 {
            return Err(Error::InvalidLimits);
        }
        let started = Instant::now();
        let deadline = started
            .checked_add(total_timeout)
            .ok_or(Error::InvalidLimits)?;
        check(deadline, cancelled)?;

        let timeout = total_timeout.min(MAX_PHASE_TIMEOUT).as_millis().max(1);
        let timeout_ms = i32::try_from(timeout).unwrap_or(i32::MAX);
        let agent = wide("Embercord");
        let session = Handle::new(unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            )
        })?;
        check(deadline, cancelled)?;
        if unsafe {
            WinHttpSetTimeouts(
                session.as_ptr(),
                timeout_ms,
                timeout_ms,
                timeout_ms,
                timeout_ms,
            )
        } == 0
        {
            return Err(Error::Network);
        }
        check(deadline, cancelled)?;

        // Redirects stay disabled inside WinHTTP and are followed here, so every hop passes
        // `redirect_target` (HTTPS only, hop limit) and shares the same deadline and limits.
        let mut url = url;
        let mut hops = 0;
        let response = loop {
            let (response, status) = send_get(&session, &url, deadline, cancelled)?;
            if status == HTTP_STATUS_OK {
                break response;
            }
            if !super::is_redirect_status(status) {
                return Err(Error::HttpStatus(status));
            }
            let location = location(&response.request)?;
            check(deadline, cancelled)?;
            url = super::redirect_target(&url, &location, hops)?;
            hops += 1;
            drop(response);
            check(deadline, cancelled)?;
        };
        let request = &response.request;

        let declared_length = content_length(request)?;
        check(deadline, cancelled)?;
        if let Some(length) = declared_length
            && length > max_bytes
        {
            return Err(Error::TooLarge);
        }

        let mut buffer = vec![0u8; BUFFER_BYTES];
        let mut written = 0u64;
        loop {
            check(deadline, cancelled)?;
            let mut read = 0u32;
            let ok = unsafe {
                WinHttpReadData(
                    request.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                    &mut read,
                )
            };
            check(deadline, cancelled)?;
            if ok == 0 {
                return Err(Error::Network);
            }
            if read == 0 {
                break;
            }
            let next = written
                .checked_add(u64::from(read))
                .ok_or(Error::TooLarge)?;
            if next > max_bytes {
                return Err(Error::TooLarge);
            }
            if declared_length.is_some_and(|length| next > length) {
                return Err(Error::LengthMismatch);
            }
            write_checked(sink, &buffer[..read as usize], deadline, cancelled)?;
            written = next;
            check(deadline, cancelled)?;
        }
        if declared_length.is_some_and(|length| written != length) {
            return Err(Error::LengthMismatch);
        }
        Ok(DownloadInfo {
            bytes_written: written,
            declared_length,
        })
    }

    /// A request whose response headers have arrived. Fields drop in order: request, connection.
    struct Response {
        request: Handle,
        _connection: Handle,
    }

    /// Send one GET for `url` on `session` and return the response with its numeric status.
    fn send_get(
        session: &Handle,
        url: &Url,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<(Response, u32), Error> {
        let host = url.host_str().ok_or(Error::InvalidUrl)?;
        let connection =
            Handle::new(unsafe { WinHttpConnect(session.as_ptr(), wide(host).as_ptr(), 443, 0) })?;
        check(deadline, cancelled)?;
        let mut path = url.path().to_owned();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        let request_path = wide(&path);
        let method = wide("GET");
        let request = Handle::new(unsafe {
            WinHttpOpenRequest(
                connection.as_ptr(),
                method.as_ptr(),
                request_path.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        })?;
        check(deadline, cancelled)?;

        let disabled =
            WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS;
        set_option(&request, WINHTTP_OPTION_DISABLE_FEATURE, &disabled)?;
        check(deadline, cancelled)?;
        set_option(
            &request,
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            &WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
        )?;
        check(deadline, cancelled)?;

        let sent =
            unsafe { WinHttpSendRequest(request.as_ptr(), ptr::null(), 0, ptr::null(), 0, 0, 0) };
        check(deadline, cancelled)?;
        if sent == 0 {
            return Err(Error::Network);
        }
        let received = unsafe { WinHttpReceiveResponse(request.as_ptr(), ptr::null_mut()) };
        check(deadline, cancelled)?;
        if received == 0 {
            return Err(Error::Network);
        }

        let mut status = 0u32;
        let mut status_bytes = std::mem::size_of::<u32>() as u32;
        if unsafe {
            WinHttpQueryHeaders(
                request.as_ptr(),
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                (&mut status as *mut u32).cast(),
                &mut status_bytes,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(Error::Network);
        }
        check(deadline, cancelled)?;
        Ok((
            Response {
                request,
                _connection: connection,
            },
            status,
        ))
    }

    /// Read a redirect's `Location` header. Missing, oversized or non-UTF-16 values are refused.
    fn location(request: &Handle) -> Result<String, Error> {
        let mut buffer = vec![0u16; super::MAX_REDIRECT_URL_BYTES + 1];
        let mut bytes = (buffer.len() * std::mem::size_of::<u16>()) as u32;
        let ok = unsafe {
            WinHttpQueryHeaders(
                request.as_ptr(),
                WINHTTP_QUERY_LOCATION,
                ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut bytes,
                ptr::null_mut(),
            )
        };
        if ok == 0 || bytes as usize > buffer.len() * 2 || bytes % 2 != 0 {
            return Err(Error::Redirect);
        }
        let text =
            String::from_utf16(&buffer[..bytes as usize / 2]).map_err(|_| Error::Redirect)?;
        Ok(text.trim_matches('\0').trim().to_owned())
    }

    fn content_length(request: &Handle) -> Result<Option<u64>, Error> {
        // Numeric query mode is 32-bit. Read the decimal header string to retain the full bound.
        let mut buffer = [0u16; 32];
        let mut bytes = (buffer.len() * std::mem::size_of::<u16>()) as u32;
        let ok = unsafe {
            WinHttpQueryHeaders(
                request.as_ptr(),
                WINHTTP_QUERY_CONTENT_LENGTH,
                ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut bytes,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return if unsafe { GetLastError() } == ERROR_WINHTTP_HEADER_NOT_FOUND {
                Ok(None)
            } else {
                Err(Error::Network)
            };
        }
        if bytes as usize > std::mem::size_of_val(&buffer) || bytes % 2 != 0 {
            return Err(Error::InvalidContentLength);
        }
        let text = String::from_utf16(&buffer[..bytes as usize / 2])
            .map_err(|_| Error::InvalidContentLength)?;
        let text = text.trim_matches('\0').trim();
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidContentLength);
        }
        text.parse()
            .map(Some)
            .map_err(|_| Error::InvalidContentLength)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn temporary_sink_cancellation_stops_interrupted_and_short_write_retries() {
            struct CancellingFile<'a> {
                file: std::fs::File,
                cancelled: &'a AtomicBool,
                interrupt: bool,
                calls: usize,
            }
            impl Write for CancellingFile<'_> {
                fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                    self.calls += 1;
                    assert_eq!(self.calls, 1, "no sink retry after cancellation");
                    let result = if self.interrupt {
                        Err(io::ErrorKind::Interrupted.into())
                    } else {
                        self.file.write(&bytes[..2])
                    };
                    self.cancelled.store(true, Ordering::Release);
                    result
                }
                fn flush(&mut self) -> io::Result<()> {
                    self.file.flush()
                }
            }

            for interrupt in [false, true] {
                let path = std::env::temp_dir().join(format!(
                    "embercord-transport-write-{}-{}-{interrupt}.tmp",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_nanos()
                ));
                let cancelled = AtomicBool::new(false);
                let mut sink = CancellingFile {
                    file: std::fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&path)
                        .unwrap(),
                    cancelled: &cancelled,
                    interrupt,
                    calls: 0,
                };
                assert!(matches!(
                    write_checked(
                        &mut sink,
                        b"fixture",
                        Instant::now() + Duration::from_secs(10),
                        &cancelled
                    ),
                    Err(Error::Cancelled)
                ));
                assert_eq!(sink.calls, 1);
                drop(sink);
                assert_eq!(
                    std::fs::read(&path).unwrap(),
                    if interrupt { &b""[..] } else { &b"fi"[..] }
                );
                std::fs::remove_file(path).unwrap();
            }
        }
    }
}

#[cfg(windows)]
use windows::download_validated;

pub fn download_to<W: Write + ?Sized>(
    value: &str,
    sink: &mut W,
    max_bytes: u64,
    total_timeout: Duration,
    cancelled: &AtomicBool,
) -> Result<DownloadInfo, Error> {
    download_validated(
        validate_https_url(value)?,
        sink,
        max_bytes,
        total_timeout,
        cancelled,
    )
}

fn discord_image(value: &str) -> Result<Url, Error> {
    let (base, size) = value.split_once('?').ok_or(Error::InvalidUrl)?;
    let mut url = validate_https_url(base)?;
    if url.host_str() != Some("cdn.discordapp.com") || !matches!(size, "size=512" | "size=1024") {
        return Err(Error::InvalidUrl);
    }
    url.set_query(Some(size));
    Ok(url)
}

/// Public artwork uses a fixed CDN and two raster sizes. Release URLs are always query-free.
pub fn download_discord_image_to<W: Write + ?Sized>(
    value: &str,
    sink: &mut W,
    max_bytes: u64,
    total_timeout: Duration,
    cancelled: &AtomicBool,
) -> Result<DownloadInfo, Error> {
    download_validated(
        discord_image(value)?,
        sink,
        max_bytes,
        total_timeout,
        cancelled,
    )
}

#[cfg(not(windows))]
fn download_validated<W: Write + ?Sized>(
    url: Url,
    sink: &mut W,
    max_bytes: u64,
    total_timeout: Duration,
    cancelled: &AtomicBool,
) -> Result<DownloadInfo, Error> {
    let _ = (url, sink, max_bytes, total_timeout, cancelled);
    Err(Error::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::{Error, validate_https_url};

    #[test]
    fn only_discord_images_take_a_canonical_size_query() {
        for size in [512, 1024] {
            let value = format!("https://cdn.discordapp.com/icons/1/test.png?size={size}");
            assert!(validate_https_url(&value).is_err());
            assert_eq!(super::discord_image(&value).unwrap().as_str(), value);
        }
        for value in [
            "https://example.com/icon?size=512",
            "http://cdn.discordapp.com/icon?size=1024",
            "https://cdn.discordapp.com/icon?size=256",
            "https://cdn.discordapp.com/icon?size=512&other=1",
            "https://cdn.discordapp.com/icon?size=512#fragment",
            "https://cdn.discordapp.com/../icon?size=512",
            "https://cdn.discordapp.com/icon",
        ] {
            assert!(super::discord_image(value).is_err());
        }
    }

    /// Explicit public-network check, separate from the offline default suite and release trust.
    #[cfg(windows)]
    #[test]
    #[ignore = "makes one bounded public HTTPS GET to example.com"]
    fn winhttp_public_https_smoke() {
        let mut bytes = Vec::new();
        let info = super::download_to(
            "https://example.com/",
            &mut bytes,
            64 * 1024,
            std::time::Duration::from_secs(20),
            &std::sync::atomic::AtomicBool::new(false),
        )
        .expect("native WinHTTP public HTTPS request");
        assert!(!bytes.is_empty());
        assert_eq!(info.bytes_written, bytes.len() as u64);
    }

    /// Real redirect chain: github.com -> objects/release-assets.githubusercontent.com (signed
    /// query URL). Read-only, bounded, and outside the offline default suite.
    #[cfg(windows)]
    #[test]
    #[ignore = "makes bounded public HTTPS GETs through GitHub release redirects"]
    fn winhttp_public_https_redirect_smoke() {
        let mut bytes = Vec::new();
        let info = super::download_to(
            "https://github.com/BurntSushi/ripgrep/releases/download/14.1.1/ripgrep-14.1.1-x86_64-pc-windows-msvc.zip.sha256",
            &mut bytes,
            64 * 1024,
            std::time::Duration::from_secs(30),
            &std::sync::atomic::AtomicBool::new(false),
        )
        .expect("redirected public HTTPS request");
        assert_eq!(info.bytes_written, bytes.len() as u64);
        let text = String::from_utf8(bytes).expect("UTF-8 checksum file");
        assert!(
            text.contains("ripgrep-14.1.1-x86_64-pc-windows-msvc.zip"),
            "{text}"
        );
    }

    #[test]
    fn redirect_policy_follows_only_https_within_the_hop_limit() {
        use super::{MAX_REDIRECTS, is_redirect_status, redirect_target};
        let start = url::Url::parse("https://embercord.dev/releases/r1/payload.zip").unwrap();
        for status in [301, 302, 303, 307, 308] {
            assert!(is_redirect_status(status));
        }
        for status in [200, 204, 300, 304, 305, 306, 400, 404, 500] {
            assert!(!is_redirect_status(status), "{status}");
        }

        let signed = "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?X-Amz-Signature=ab%2Fcd&response-content-disposition=attachment";
        assert_eq!(redirect_target(&start, signed, 0).unwrap().as_str(), signed);
        assert_eq!(
            redirect_target(&start, "/releases/r1/other.zip", 0)
                .unwrap()
                .as_str(),
            "https://embercord.dev/releases/r1/other.zip"
        );
        assert_eq!(
            redirect_target(&start, "//objects.githubusercontent.com/a", 1)
                .unwrap()
                .as_str(),
            "https://objects.githubusercontent.com/a"
        );
        assert_eq!(
            redirect_target(&start, "https://github.com/x#frag", 2)
                .unwrap()
                .as_str(),
            "https://github.com/x"
        );
        assert!(redirect_target(&start, "https://github.com/x", MAX_REDIRECTS - 1).is_ok());

        for (location, hops) in [
            ("https://github.com/x", MAX_REDIRECTS),
            ("https://github.com/x", MAX_REDIRECTS + 1),
            ("http://github.com/x", 0),
            ("HTTP://github.com/x", 0),
            ("//github.com:80/x", 0),
            ("https://github.com:8443/x", 0),
            ("ftp://github.com/x", 0),
            ("file:///C:/Windows/win.ini", 0),
            ("data:text/plain,hi", 0),
            ("https://user:pass@github.com/x", 0),
            ("https://user@github.com/x", 0),
            ("https://127.0.0.1/x", 0),
            ("https://[::1]/x", 0),
            ("https://localhost/x", 0),
            ("https://github.com./x", 0),
            ("https://github.com\\evil.invalid/x", 0),
            ("https://github.com/a b", 0),
            ("https://github.com/a\r\nSet-Cookie: x", 0),
            ("", 0),
        ] {
            assert!(
                matches!(
                    redirect_target(&start, location, hops),
                    Err(Error::Redirect)
                ),
                "{location} after {hops} hops"
            );
        }
        let long = format!("https://github.com/{}", "a".repeat(8 * 1024));
        assert!(matches!(
            redirect_target(&start, &long, 0),
            Err(Error::Redirect)
        ));
    }

    #[test]
    fn release_url_policy_accepts_only_strict_https_artifact_urls() {
        assert_eq!(
            validate_https_url("https://updates.example.invalid/releases/abc/file.zip")
                .unwrap()
                .scheme(),
            "https"
        );
        for url in [
            "http://updates.example.invalid/file.zip",
            "https://user@updates.example.invalid/file.zip",
            "https://user:pass@updates.example.invalid/file.zip",
            "https://updates.example.invalid/file.zip#fragment",
            "https://updates.example.invalid/file.zip?token=x",
            "https://updates.example.invalid:8443/file.zip",
            "https://localhost/file.zip",
            "https://updates.example.invalid/a/../file.zip",
            "https://updates.example.invalid/a%2fb.zip",
            "https://updates.example.invalid\\evil.invalid/file.zip",
            "https://updates.example.invalid/a b.zip",
            "https://updates.example.invalid/a\tb.zip",
            "https://updates.example.invalid/a\nfile.zip",
        ] {
            assert!(
                matches!(validate_https_url(url), Err(Error::InvalidUrl)),
                "{url}"
            );
        }
    }
}
