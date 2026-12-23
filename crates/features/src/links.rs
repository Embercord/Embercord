//! Native port of the local Vencord LinkInspector (GPL-3.0-or-later).
//! URL parsing follows WHATWG through `url`; no network requests are made.

use std::collections::HashSet;
use url::Url;

const TRACKERS: [&str; 12] = [
    "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid", "igshid", "ref", "ref_src",
    "ref_url", "source", "campaign",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub strip_tracking: bool,
    pub extra_tracking_parameters: String,
    pub warn_http: bool,
    pub warn_punycode: bool,
    pub warn_ip_address: bool,
    pub warn_executable: bool,
    pub show_open_button: bool,
    pub show_message_menu: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            strip_tracking: true,
            extra_tracking_parameters: String::new(),
            warn_http: true,
            warn_punycode: true,
            warn_ip_address: true,
            warn_executable: true,
            show_open_button: true,
            show_message_menu: true,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspection {
    pub raw: String,
    pub clean: String,
    pub hostname: String,
    pub protocol: String,
    pub warnings: Vec<&'static str>,
    /// Decoded query keys, preserving original case, order and duplicates.
    pub removed: Vec<String>,
}
pub struct Inspector {
    options: Options,
    extra: HashSet<String>,
}
impl Inspector {
    #[must_use]
    pub fn new(mut options: Options, extra: &str) -> Self {
        if !extra.is_empty() {
            options.extra_tracking_parameters = extra.to_owned();
        }
        let extra = options
            .extra_tracking_parameters
            .split(|c| js_whitespace(c) || c == ',')
            .filter(|key| !key.is_empty())
            .map(str::to_lowercase)
            .collect();
        Self { options, extra }
    }
    fn is_tracking(&self, key: &str) -> bool {
        let key = key.to_lowercase();
        key.starts_with("utm_") || TRACKERS.contains(&key.as_str()) || self.extra.contains(&key)
    }
    #[must_use]
    pub fn inspect(&self, raw: &str) -> Inspection {
        let Ok(mut url) = Url::parse(raw) else {
            return Inspection {
                raw: raw.to_owned(),
                clean: raw.to_owned(),
                hostname: "Invalid URL".into(),
                protocol: "unknown".into(),
                warnings: vec!["This URL could not be parsed."],
                removed: Vec::new(),
            };
        };
        let hostname = url.host_str().unwrap_or_default().to_owned();
        let protocol = format!("{}:", url.scheme());
        let mut warnings = Vec::new();
        if self.options.warn_http && url.scheme() != "https" {
            warnings.push("Connection is not encrypted (HTTP).");
        }
        if !url.username().is_empty() || url.password().is_some_and(|value| !value.is_empty()) {
            warnings.push("URL contains embedded credentials.");
        }
        if self.options.warn_punycode && hostname.contains("xn--") {
            warnings
                .push("Domain contains Punycode; verify it carefully for lookalike characters.");
        }
        if self.options.warn_ip_address && ipv4_pattern(&hostname) {
            warnings.push("Destination uses a raw IP address.");
        }
        if self.options.warn_executable && executable_path(url.path()) {
            warnings.push("Link points to an executable or script file.");
        }
        let removed = if self.options.strip_tracking {
            url.query_pairs()
                .filter(|(key, _)| self.is_tracking(key))
                .map(|(key, _)| key.into_owned())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let clean = if self.options.strip_tracking {
            // URLSearchParams.delete serializes *all* remaining pairs with form encoding,
            // but only mutates the query when a matching key exists.
            if !removed.is_empty() {
                let kept = url
                    .query_pairs()
                    .filter(|(key, _)| !self.is_tracking(key))
                    .map(|(key, value)| (key.into_owned(), value.into_owned()))
                    .collect::<Vec<_>>();
                if kept.is_empty() {
                    url.set_query(None);
                } else {
                    url.query_pairs_mut().clear().extend_pairs(kept);
                }
            }
            url.to_string()
        } else {
            raw.to_owned()
        };
        Inspection {
            raw: raw.to_owned(),
            clean,
            hostname,
            protocol,
            warnings,
            removed,
        }
    }
}
fn ipv4_pattern(host: &str) -> bool {
    let mut parts = host.split('.');
    (0..4).all(|_| {
        parts.next().is_some_and(|part| {
            (1..=3).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
        })
    }) && parts.next().is_none()
}
fn executable_path(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, extension)| {
        [
            "exe", "msi", "scr", "bat", "cmd", "com", "ps1", "jar", "vbs",
        ]
        .iter()
        .any(|candidate| extension.eq_ignore_ascii_case(candidate))
    })
}
/// ECMAScript `\s`, including BOM but excluding Unicode NEXT LINE.
fn js_whitespace(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}'
        | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}
/// Exactly `/https?:\/\/[^\s<>()]+/gi`, punctuation removal, then an ordered Set.
#[must_use]
pub fn extract(content: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut cursor = 0;
    while cursor < content.len() {
        let Some(relative) = content[cursor..].find(['h', 'H']) else {
            break;
        };
        let start = cursor + relative;
        let tail = &content[start..];
        let prefix = if tail
            .as_bytes()
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"http://"))
        {
            7
        } else if tail
            .as_bytes()
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"https://"))
        {
            8
        } else {
            cursor = start + 1;
            continue;
        };
        let end = tail
            .find(|c| js_whitespace(c) || matches!(c, '<' | '>' | '(' | ')'))
            .unwrap_or(tail.len());
        if end > prefix {
            let token =
                tail[..end].trim_end_matches([')', ',', '.', '!', '?', ';', ':', '\'', '"']);
            if seen.insert(token) {
                found.push(token);
            }
        }
        cursor = start + end.max(1);
    }
    found
}
#[must_use]
pub fn message_menu_label(count: usize) -> Option<String> {
    (count > 0).then(|| {
        format!(
            "Inspect Link{} ({count})",
            if count == 1 { "" } else { "s" }
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn inspect(raw: &str) -> Inspection {
        Inspector::new(Options::default(), "").inspect(raw)
    }
    #[test]
    fn tracking_report_and_serialization() {
        let info = inspect("https://EXAMPLE.com?REF=x&source=y&utm_A=1&utm_A=2&keep=~%20z#f");
        assert_eq!(info.removed, ["REF", "source", "utm_A", "utm_A"]);
        assert_eq!(info.clean, "https://example.com/?keep=%7E+z#f");
    }
    #[test]
    fn normalization_without_removal() {
        assert_eq!(
            inspect("HTTPS://EXAMPLE.COM:443/a/../b?keep=~%20").clean,
            "https://example.com/b?keep=~%20"
        );
        assert_eq!(inspect("https://example.com").clean, "https://example.com/");
    }
    #[test]
    fn strip_disabled_preserves_raw() {
        let raw = "HTTP://0x7f000001/a.exe?ref=x";
        let info = Inspector::new(
            Options {
                strip_tracking: false,
                ..Options::default()
            },
            "",
        )
        .inspect(raw);
        assert_eq!(info.clean, raw);
        assert_eq!(info.hostname, "127.0.0.1");
        assert!(info.removed.is_empty());
        assert_eq!(
            info.warnings,
            [
                "Connection is not encrypted (HTTP).",
                "Destination uses a raw IP address.",
                "Link points to an executable or script file."
            ]
        );
    }
    #[test]
    fn warning_order_and_encoded_path() {
        assert_eq!(
            inspect("http://name:pass@xn--xample-9ua.com/a.exe").warnings,
            [
                "Connection is not encrypted (HTTP).",
                "URL contains embedded credentials.",
                "Domain contains Punycode; verify it carefully for lookalike characters.",
                "Link points to an executable or script file."
            ]
        );
        assert!(inspect("https://example.com/a%2Eexe").warnings.is_empty());
        assert!(inspect("https://[::1]/a.exe/").warnings.is_empty());
    }
    #[test]
    fn idna() {
        assert_eq!(
            inspect("https://éxample.com").hostname,
            "xn--xample-9ua.com"
        );
        assert_eq!(inspect("https://éxample.com").warnings.len(), 1);
    }
    #[test]
    fn credentials_warning_is_unconditional() {
        let options = Options {
            warn_http: false,
            warn_punycode: false,
            warn_ip_address: false,
            warn_executable: false,
            ..Options::default()
        };
        assert_eq!(
            Inspector::new(options, "")
                .inspect("http://user@127.0.0.1/a.exe")
                .warnings,
            ["URL contains embedded credentials."]
        );
        assert!(inspect("https://@example.com/").warnings.is_empty());
    }
    #[test]
    fn extras_use_js_whitespace_and_case_folding() {
        let info = Inspector::new(Options::default(), "X,\nY\u{feff}Z")
            .inspect("https://a/?x=1&Y=2&z=3&keep=4");
        assert_eq!(info.removed, ["x", "Y", "z"]);
        assert_eq!(info.clean, "https://a/?keep=4");
    }
    #[test]
    fn query_decoding_matches_search_params() {
        let info = inspect("https://a/?%75tm_source=1&keep=a%20b&keep=%FF&flag&ref=2");
        assert_eq!(info.removed, ["utm_source", "ref"]);
        assert_eq!(info.clean, "https://a/?keep=a+b&keep=%EF%BF%BD&flag=");
        assert_eq!(inspect("https://a/?ref=1#frag").clean, "https://a/#frag");
    }
    #[test]
    fn invalid_is_displayable() {
        let info = inspect("https://[");
        assert_eq!(info.hostname, "Invalid URL");
        assert_eq!(info.protocol, "unknown");
        assert_eq!(info.clean, "https://[");
        assert_eq!(info.warnings, ["This URL could not be parsed."]);
    }
    #[test]
    fn extraction_exact_quirks() {
        assert_eq!(
            extract(
                "x HTTPS://a/x(y) https://b/\u{feff} https://c/` https://a/] https://d/?ref=x!!! HTTPS://a/x"
            ),
            [
                "HTTPS://a/x",
                "https://b/",
                "https://c/`",
                "https://a/]",
                "https://d/?ref=x"
            ]
        );
        assert_eq!(
            extract("https:// https://. https://a\u{0085}b"),
            ["https://", "https://a\u{0085}b"]
        );
    }
    #[test]
    fn no_arbitrary_caps() {
        let text = (0..100)
            .map(|i| format!("https://a/{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(extract(&text).len(), 100);
        assert_eq!(
            inspect(&format!("https://a/?{}", vec!["ref=x"; 1000].join("&")))
                .removed
                .len(),
            1000
        );
    }
    #[test]
    fn menu_labels() {
        assert_eq!(message_menu_label(0), None);
        assert_eq!(message_menu_label(1).as_deref(), Some("Inspect Link (1)"));
        assert_eq!(message_menu_label(2).as_deref(), Some("Inspect Links (2)"));
    }
}
