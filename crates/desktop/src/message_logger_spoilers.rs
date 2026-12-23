//! Native reveal controls for retained bodies, prior edits and the revision panel.
//! Hidden text never reaches a native label, including color emoji. Reveals
//! are local to the current view and own neither content nor host objects.
use crate::{
    gpui::{self, RcFnVtbl, W_FULL, gpui_px},
    input,
    message_logger_ui::{self as ui, Scope},
    modal, native_controls,
    native_div_owner::{OwnedDiv, Prepared},
};
use embercord_features::message_logger::{MessageKey, spoilers::ranges};
use std::{
    cell::RefCell,
    collections::VecDeque,
    ffi::c_void,
    hash::{BuildHasher, RandomState},
    num::NonZeroU64,
    ops::Range,
    ptr,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum View {
    Body,
    Inline {
        index: usize,
        latest: bool,
        deleted: bool,
    },
    Panel {
        id: u64,
        index: usize,
    },
}

impl View {
    fn panel(self) -> Option<u64> {
        match self {
            Self::Panel { id, .. } => Some(id),
            _ => None,
        }
    }

    fn deleted(self) -> bool {
        matches!(self, Self::Body | Self::Inline { deleted: true, .. })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Span {
    scope: Scope,
    key: MessageKey,
    #[cfg(feature = "native-development-hooks")]
    entry: Option<crate::message_logger_background::MenuEntry>,
    view: View,
    revision: u64,
    start: usize,
}

#[derive(Default)]
struct Reveals {
    scope: Option<Scope>,
    open: VecDeque<Span>,
}

impl Reveals {
    fn observe(&mut self, current: Option<Scope>) {
        if self.scope != current {
            self.open.clear();
            self.scope = current;
        }
    }

    fn replace_revision(&mut self, scope: Scope, key: MessageKey, view: View, revision: u64) {
        self.open.retain(|span| {
            span.scope != scope || span.key != key || span.view != view || span.revision == revision
        });
    }

    fn reveal(&mut self, span: Span) -> bool {
        if self.scope != Some(span.scope)
            || span.scope.channel != span.key.channel()
            || self.open.contains(&span)
        {
            return false;
        }
        if self.open.len() >= 128 {
            self.open.pop_front();
        }
        self.open.push_back(span);
        true
    }
}

thread_local! {
    static OPEN: RefCell<Reveals> = RefCell::default();
    static HASH: RandomState = RandomState::new();
}

pub(super) fn observe(scope: Option<Scope>) {
    OPEN.with_borrow_mut(|state| state.observe(scope));
}

pub(super) fn forget(account: NonZeroU64, key: MessageKey) {
    OPEN.with_borrow_mut(|state| {
        state
            .open
            .retain(|span| span.scope.account != account || span.key != key)
    });
}

pub(crate) fn close_panel() {
    OPEN.with_borrow_mut(|state| state.open.retain(|span| span.view.panel().is_none()));
}

fn revision(text: &str) -> u64 {
    HASH.with(|hash| hash.hash_one(text))
}

/// Retire reveals for a displayed revision when the same view advances in place.
/// A panel showing the newest version can observe new text at the same index.
pub(crate) fn observe_revision(scope: Scope, key: MessageKey, view: View, text: &str) -> u64 {
    let revision = revision(text);
    OPEN.with_borrow_mut(|state| state.replace_revision(scope, key, view, revision));
    revision
}

impl Span {
    fn element_id(self, line: Option<usize>) -> String {
        let start = self.start;
        match self.view {
            // Each fragment has its own native target. Its callback still
            // names the same absolute spoiler in the whole revision.
            View::Panel { id, index } => match line {
                Some(line) => format!("ml-panel-mask-{id}-{index}-{start}-line-{line}"),
                None => format!("ml-panel-mask-{id}-{index}-{start}"),
            },
            View::Body => format!("ml-spoiler-{}-0-{start}", self.key.message()),
            View::Inline { index, .. } => {
                format!("ml-spoiler-{}-{}-{start}", self.key.message(), index + 1)
            }
        }
    }

    fn current(self) -> bool {
        #[cfg(feature = "native-development-hooks")]
        if self.view.deleted()
            && (self.entry.is_none() || self.scope.retained_entry(self.key) != self.entry)
        {
            return false;
        }
        if ui::retained_scope_for_current_session() != Some(self.scope)
            || self.view.panel() != modal::active_id()
            || self.key.channel() != self.scope.channel
        {
            return false;
        }
        let text = match self.view {
            View::Body | View::Inline { latest: true, .. } => self.scope.retained_body(self.key),
            View::Inline { index, deleted, .. } => {
                ui::spoiler_revision(self.scope, self.key, None, index, Some(deleted))
            }
            View::Panel { id, index } => {
                ui::spoiler_revision(self.scope, self.key, Some(id), index, None)
            }
        };
        text.is_some_and(|s| revision(&s) == self.revision)
    }
}

static REVEAL: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Span>(),
    align: align_of::<Span>(),
    call_once: reveal as *const c_void,
    call_mut: reveal as *const c_void,
    call: reveal as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn reveal(
    data: *const Span,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if data.is_null() || window.is_null() || app.is_null() {
        return;
    }
    // SAFETY: Completed native primary clicks lend the live Window and App.
    // The payload is a scalar copy owned by the native Rc for this call.
    let _ = std::panic::catch_unwind(|| unsafe {
        if input::completed_click(event).is_none() {
            return;
        }
        input::stop_propagation(app);
        input::prevent_default(window);
        let span = data.read();
        let scope = span.scope;
        if !span.current()
            || !ui::authenticate_row(window, app, scope.workspace, scope.account, scope.channel)
        {
            return;
        }
        #[cfg(feature = "native-development-hooks")]
        if span.view.deleted() && crate::message_click_runtime::retained_delete_requested() {
            if let Some(entry) = span.entry {
                ui::apply_retained_shortcut(window, app, scope, span.key, entry);
            }
            return;
        }
        if OPEN.with_borrow_mut(|state| state.reveal(span)) {
            crate::refresh::redraw();
        }
    });
}

// A mask cannot rely on text color alone. Color emoji can paint through it.
// Use only nonbreaking spacing glyphs, with line breaks left in place.
fn mask(text: &str) -> String {
    text.chars()
        .map(|ch| match ch {
            '\n' | '\r' => ch,
            '\u{200d}' | '\u{fe0f}' => '\u{200b}',
            c if c >= '\u{2e80}' => '\u{2003}',
            _ => '\u{2002}',
        })
        .collect()
}

// A revealed short span can be narrower than its mask. Keep the mask as a
// width floor, never a ceiling. Longer spans must be free to reflow.
fn short_width_mask(text: &str) -> Option<String> {
    (text.len() <= 8
        && !text.trim().is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b' '))
    .then(|| mask(text))
}

fn spoiler_part<'a>(
    owner: &'a Prepared,
    content: &str,
    span: Span,
    line: Option<usize>,
    wraps: bool,
    label: &impl Fn(&str) -> Option<OwnedDiv<'a>>,
) -> Option<OwnedDiv<'a>> {
    let open = OPEN.with_borrow(|state| state.open.contains(&span));
    let mut part = if open {
        label(content)?
    } else {
        label(&mask(content))?
    };
    gpui::style_div(unsafe { part.as_mut() }, |style| {
        style.lengths(&style.at.corner_radii, gpui_px(3.0));
        style.solid_background(if open {
            [0.62, 0.06, 0.5, 0.16]
        } else {
            [0.62, 0.08, 0.30, 1.0]
        });
    });
    if !open {
        // Bind only a completed primary click. Secondary input bubbles
        // to the same retained menu as the surrounding body. A failed
        // binding leaves the mask in place.
        crate::message_logger_click::bind_retained_click(
            unsafe { part.as_mut() },
            &span.element_id(line),
            &REVEAL,
            span,
        );
    } else if wraps
        && let Some(mut spacer) = short_width_mask(content).and_then(|spacing| label(&spacing))
        && let Some(stack) = gpui::v_stack(0.0)
    {
        // Let the native column consider both intrinsic widths. The neutral
        // spacer requests zero height and has no click handler. The real text
        // keeps its normal wrapping and has no fixed width or height.
        gpui::style_div(unsafe { spacer.as_mut() }, |style| {
            style.length(style.at.size[1], gpui_px(0.0));
            style.length(style.at.min_size[1], gpui_px(0.0));
        });
        let mut stack = unsafe { owner.from_constructed(stack) };
        gpui::style_div(unsafe { stack.as_mut() }, |style| {
            style.length(style.at.min_size[0], gpui_px(0.0));
        });
        part = unsafe {
            let stack = gpui::push_div(stack.into_raw(), part.into_raw());
            owner.from_constructed(gpui::push_div(stack, spacer.into_raw()))
        };
    }
    Some(part)
}

fn physical_lines(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut next = Some(0);
    std::iter::from_fn(move || {
        let start = next?;
        let rest = &text[start..];
        if let Some(offset) = rest.find(['\r', '\n']) {
            let end = start + offset;
            let crlf = rest.as_bytes()[offset..].starts_with(b"\r\n");
            next = Some(end + 1 + usize::from(crlf));
            Some(start..end)
        } else {
            next = None;
            Some(start..text.len())
        }
    })
}

/// Use whole-revision spoiler ranges, including delimiters, to find affected lines.
fn panel_lines<'a>(
    text: &'a str,
    mut hidden: &'a [Range<usize>],
) -> impl Iterator<Item = (Range<usize>, &'a [Range<usize>])> + 'a {
    physical_lines(text).map(move |line| {
        while hidden.first().is_some_and(|span| span.end <= line.start) {
            hidden = &hidden[1..];
        }
        let count = if line.is_empty() {
            0
        } else {
            hidden
                .iter()
                .take_while(|span| span.start < line.end)
                .count()
        };
        (line, &hidden[..count])
    })
}

fn panel_fragments<'a>(
    text: &'a str,
    line: Range<usize>,
    hidden: &[Range<usize>],
) -> Vec<(Option<usize>, &'a str)> {
    let mut fragments = Vec::new();
    let mut next = line.start;
    for span in hidden {
        if next < span.start {
            fragments.push((None, &text[next..span.start]));
        }
        let start = (span.start + 2).max(line.start);
        let end = (span.end - 2).min(line.end);
        if start < end {
            fragments.push((Some(span.start), &text[start..end]));
        }
        next = span.end.min(line.end);
    }
    if next < line.end {
        fragments.push((None, &text[next..line.end]));
    }
    fragments
}

fn panel_line_text(text: &str) -> &str {
    // An empty native label can collapse. A nonbreaking space keeps one line.
    if text.is_empty() { "\u{a0}" } else { text }
}

fn multiline_panel<'a>(
    owner: &'a Prepared,
    text: &str,
    hidden: &[Range<usize>],
    span: Span,
    scroll_id: &str,
    label: &impl Fn(&str) -> Option<OwnedDiv<'a>>,
) -> Option<OwnedDiv<'a>> {
    let owned = |div| unsafe { owner.from_constructed(div) };
    let mut column = owned(gpui::v_stack(0.0)?);
    if !input::identify_div_in_place(unsafe { column.as_mut() }, scroll_id) {
        return None;
    }
    let mut scrolls = false;
    gpui::style_div(unsafe { column.as_mut() }, |style| {
        style.length(style.at.size[0], W_FULL);
        style.length(style.at.min_size[0], gpui_px(0.0));
        scrolls = native_controls::preformatted_scroll(style, 320.0);
    });
    if !scrolls {
        return None;
    }

    let mut lines = panel_lines(text, hidden).enumerate().peekable();
    while let Some((line_number, (line, masks))) = lines.next() {
        let mut child = if masks.is_empty() {
            let mut plain = String::from(panel_line_text(&text[line]));
            while let Some((_, (line, _))) = lines.next_if(|(_, (_, masks))| masks.is_empty()) {
                plain.push('\n');
                plain.push_str(panel_line_text(&text[line]));
            }
            label(&plain)?
        } else {
            let parts = panel_fragments(text, line, masks);
            if parts.is_empty() {
                // A line with only an opening or closing marker still has height.
                label(panel_line_text(""))?
            } else {
                let mut row = owned(gpui::h_row(0.0, false)?);
                let mut wraps = false;
                gpui::style_div(unsafe { row.as_mut() }, |style| {
                    style.length(style.at.min_size[0], gpui_px(0.0));
                    wraps = native_controls::wrap_row(style);
                });
                if !wraps {
                    return None;
                }
                for (start, content) in parts {
                    let child = if let Some(start) = start {
                        spoiler_part(
                            owner,
                            content,
                            Span { start, ..span },
                            Some(line_number),
                            wraps,
                            label,
                        )?
                    } else {
                        label(content)?
                    };
                    row = owned(gpui::push_div(row.into_raw(), child.into_raw()));
                }
                row
            }
        };
        gpui::style_div(unsafe { child.as_mut() }, |style| {
            style.length(style.at.size[0], W_FULL);
            // Option<f32>::Some(0.0) preserves each child's height in the scroll column.
            style.length(style.at.flex_shrink, 1);
        });
        column = owned(gpui::push_div(column.into_raw(), child.into_raw()));
    }
    Some(column)
}

pub(crate) fn body<'a>(
    owner: &'a Prepared,
    scope: Scope,
    key: MessageKey,
    view: View,
    text: &str,
    color: impl Fn(&gpui::Style),
) -> Option<OwnedDiv<'a>> {
    let panel = view.panel().is_some();
    let pixels = if panel { 14.0 } else { 16.0 };
    let label = |value: &str| {
        let mut label = unsafe { owner.from_constructed(gpui::private_label(value, pixels)?) };
        gpui::style_div(unsafe { label.as_mut() }, |style| {
            style.length(style.at.min_size[0], gpui_px(0.0));
            if view == View::Body {
                style.length(style.at.line_height, gpui_px(20.0));
            }
            color(style);
            if !panel {
                native_controls::wrap_text(style, false);
            }
        });
        Some(label)
    };
    let revision = observe_revision(scope, key, view, text);
    let hidden = ranges(text);
    let span = Span {
        scope,
        key,
        #[cfg(feature = "native-development-hooks")]
        entry: if view.deleted() && !hidden.is_empty() {
            Some(scope.retained_entry(key)?)
        } else {
            None
        },
        view,
        revision,
        start: 0,
    };
    if let View::Panel { id, index } = view
        && !hidden.is_empty()
        && text.contains(['\r', '\n'])
    {
        return multiline_panel(
            owner,
            text,
            &hidden,
            span,
            &panel_scroll_id(id, index),
            &label,
        );
    }
    if hidden.is_empty() && !panel {
        let mut plain = label(text)?;
        if view == View::Body {
            gpui::style_div(unsafe { plain.as_mut() }, |style| {
                style.length(style.at.size[0], W_FULL)
            });
        }
        return Some(plain);
    }
    let mut row = unsafe { owner.from_constructed(gpui::h_row(0.0, false)?) };
    if let View::Panel { id, index } = view
        && !input::identify_div_in_place(unsafe { row.as_mut() }, &panel_scroll_id(id, index))
    {
        return None;
    }
    let mut wraps = false;
    gpui::style_div(unsafe { row.as_mut() }, |style| {
        style.length(style.at.min_size[0], gpui_px(0.0));
        wraps = native_controls::wrap_row(style);
        if panel || view == View::Body {
            style.length(style.at.size[0], W_FULL);
        }
        if panel {
            native_controls::preformatted_scroll(style, 320.0);
        }
    });
    let mut next = 0;
    for range in hidden {
        if next < range.start {
            let prefix = label(&text[next..range.start])?;
            row = unsafe {
                owner.from_constructed(gpui::push_div(row.into_raw(), prefix.into_raw()))
            };
        }
        let span = Span {
            start: range.start,
            ..span
        };
        let content = &text[range.start + 2..range.end - 2];
        let part = spoiler_part(owner, content, span, None, wraps, &label)?;
        row = unsafe { owner.from_constructed(gpui::push_div(row.into_raw(), part.into_raw())) };
        next = range.end;
    }
    if next < text.len() {
        let suffix = label(&text[next..])?;
        row = unsafe { owner.from_constructed(gpui::push_div(row.into_raw(), suffix.into_raw())) };
    }
    Some(row)
}

/// The panel owns its scroll state per version. Both plain text and masked
/// text use owned ElementIds and retain no content or message identifiers.
pub(crate) fn panel_scroll_id(id: u64, index: usize) -> String {
    format!("ml-revision-{id}-{index}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span() -> Span {
        Span {
            scope: Scope::for_marker_test(NonZeroU64::MIN, 1),
            key: MessageKey::new(1, 5).unwrap(),
            #[cfg(feature = "native-development-hooks")]
            entry: None,
            view: View::Body,
            revision: revision("||one||||two||"),
            start: 0,
        }
    }

    #[test]
    fn panel_scroll_and_mask_controls_belong_to_one_opening_and_version() {
        let element = |id, index, start| {
            Span {
                view: View::Panel { id, index },
                start,
                ..span()
            }
            .element_id(None)
        };
        let first = element(71, 4, 17);
        assert_eq!(first, element(71, 4, 17));
        assert_ne!(first, element(71, 4, 21));
        assert_ne!(first, element(71, 5, 17));
        assert_ne!(first, element(72, 4, 17));
        assert_ne!(panel_scroll_id(71, 4), panel_scroll_id(71, 5));
        assert_ne!(panel_scroll_id(71, 4), panel_scroll_id(72, 4));
    }

    #[test]
    fn multiline_panel_places_a_trailing_mask_on_line_twenty_eight() {
        let text = format!("{}End ||blue sky||", "Ordinary line\r\n".repeat(27));
        let hidden = ranges(&text);
        let mut lines = panel_lines(&text, &hidden);
        for _ in 0..27 {
            let (line, masks) = lines.next().unwrap();
            assert_eq!(&text[line], "Ordinary line");
            assert!(masks.is_empty());
        }
        let (last, masks) = lines.next().unwrap();
        assert_eq!(
            panel_fragments(&text, last, masks),
            [(None, "End "), (Some(hidden[0].start), "blue sky")]
        );
        assert!(lines.next().is_none());
    }

    #[test]
    fn multiline_panel_shares_a_reveal_across_distinct_physical_line_targets() {
        let text = "é\r\n```rs\r||literal||\n```\r\nA ||🌙\r\n\r秘密|| B ||g||\r";
        let hidden = ranges(text);
        let lines: Vec<_> = panel_lines(text, &hidden).collect();
        assert_eq!(hidden.len(), 2);
        assert_eq!(lines.len(), 8);
        assert_eq!(&text[lines[2].0.clone()], "||literal||");
        assert!(lines[..4].iter().all(|(_, masks)| masks.is_empty()));
        assert!(lines[5].0.is_empty() && lines[7].0.is_empty());

        let first = panel_fragments(text, lines[4].0.clone(), lines[4].1);
        let continued = panel_fragments(text, lines[6].0.clone(), lines[6].1);
        let start = hidden[0].start;
        assert_eq!(first, [(None, "A "), (Some(start), "🌙")]);
        assert_eq!(
            continued,
            [
                (Some(start), "秘密"),
                (None, " B "),
                (Some(hidden[1].start), "g")
            ]
        );
        let span = Span {
            view: View::Panel { id: 71, index: 4 },
            start,
            ..span()
        };
        assert_ne!(span.element_id(Some(4)), span.element_id(Some(6)));
    }

    #[test]
    fn multiline_panel_preserves_blank_lines_and_omits_delimiter_only_fragments() {
        let text = "||\r\n\rkey\n||\n";
        let hidden = ranges(text);
        let lines: Vec<_> = panel_lines(text, &hidden).collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[1].0.is_empty() && lines[4].0.is_empty());
        assert_eq!(panel_line_text(&text[lines[4].0.clone()]), "\u{a0}");
        for index in [0, 3] {
            let (line, masks) = &lines[index];
            assert_eq!(&text[line.clone()], "||");
            assert_eq!(masks.len(), 1);
            assert!(panel_fragments(text, line.clone(), masks).is_empty());
        }
        assert_eq!(
            panel_fragments(text, lines[2].0.clone(), lines[2].1),
            [(Some(0), "key")]
        );
    }

    #[test]
    fn spacing_never_exposes_text_or_color_glyphs() {
        let hidden = mask("abc\r\n🌙🕵️‍♂️");
        assert!(hidden.starts_with("\u{2002}\u{2002}\u{2002}\r\n\u{2003}"));
        assert!(
            hidden
                .chars()
                .all(|c| matches!(c, '\r' | '\n' | '\u{2002}' | '\u{2003}' | '\u{200b}'))
        );
    }

    #[test]
    fn body_and_revision_width_floors_reuse_only_neutral_spacing() {
        for text in ["blue sky", "before", "latest", "x", "01234567"] {
            assert_eq!(short_width_mask(text), Some("\u{2002}".repeat(text.len())));
        }
        for text in ["", "  ", "longer text", "one\ntwo", "🌙 night", "é", "a–b"] {
            assert!(short_width_mask(text).is_none());
        }
    }

    #[test]
    fn one_reveal_cannot_cross_versions_views_or_sessions() {
        let first = span();
        let mut state = Reveals::default();
        assert!(!state.reveal(first));
        state.observe(Some(first.scope));
        assert!(state.reveal(first));
        assert!(!state.reveal(first));
        state.observe(Some(first.scope));
        assert!(state.open.contains(&first));
        for other in [
            Span { start: 7, ..first },
            Span {
                key: MessageKey::new(1, 6).unwrap(),
                ..first
            },
            Span {
                revision: revision("||new||||two||"),
                ..first
            },
            Span {
                view: View::Inline {
                    index: 0,
                    latest: false,
                    deleted: true,
                },
                ..first
            },
            Span {
                view: View::Panel { id: 1, index: 0 },
                ..first
            },
        ] {
            assert!(!state.open.contains(&other));
        }
        assert!(!state.reveal(Span {
            key: MessageKey::new(2, 5).unwrap(),
            ..first
        }));
        state.observe(Some(Scope::for_marker_test(first.scope.channel, 2)));
        assert!(!state.reveal(first));
        assert!(state.open.is_empty());
    }

    #[test]
    fn replacement_at_the_same_panel_index_drops_old_reveals_when_text_returns() {
        let first = Span {
            view: View::Panel { id: 7, index: 1 },
            ..span()
        };
        let other_tab = Span {
            view: View::Panel { id: 7, index: 0 },
            ..first
        };
        let mut state = Reveals::default();
        state.observe(Some(first.scope));
        assert!(state.reveal(first));
        assert!(state.reveal(other_tab));

        state.replace_revision(first.scope, first.key, first.view, first.revision);
        assert!(state.open.contains(&first));

        state.replace_revision(
            first.scope,
            first.key,
            first.view,
            revision("No spoiler here"),
        );
        state.replace_revision(first.scope, first.key, first.view, first.revision);
        assert!(!state.open.contains(&first));
        assert!(state.open.contains(&other_tab));
        assert!(state.reveal(first));
    }

    #[test]
    fn panel_close_clear_and_navigation_forget_only_their_own_reveals() {
        let first = span();
        let second = Span {
            key: MessageKey::new(1, 6).unwrap(),
            ..first
        };
        let panel = Span {
            view: View::Panel { id: 7, index: 0 },
            ..first
        };
        observe(Some(first.scope));
        for span in [first, second, panel] {
            assert!(OPEN.with_borrow_mut(|state| state.reveal(span)));
        }
        close_panel();
        assert!(OPEN.with_borrow(|state| state.open == [first, second]));
        forget(first.scope.account, first.key);
        assert!(OPEN.with_borrow(|state| state.open == [second]));
        observe(None);
        assert!(OPEN.with_borrow(|state| state.open.is_empty()));
    }
}
