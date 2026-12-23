//! Owned queue presentation for the existing verified Workspace/Settings overlay composition.
//! No hook, startup publication, native availability, timer, profile read or retained Window/App.
//! The Workspace consumer supplies the validated Div owner and the matching Close callback.
use crate::notification_queue::{Frame, Id, Queue};
use embercord_features::notifications::{DisplayData, Position};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, PoisonError},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Stale,
    AnotherVisible,
    UnsupportedRichBody,
    UnsupportedMedia,
    UnsupportedColor,
    UnsupportedProgress,
    UnsupportedGeometry,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    Click,
    Close,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub id: Id,
    pub kind: EventKind,
}
type Mailbox = Arc<Mutex<VecDeque<Event>>>;

/// Copy the source data while the queue is borrowed, then end that borrow before GPUI. Body text
/// uses explicit UTF-16 replacement for display, as a Unicode renderer does for lone surrogates;
/// the queue and log retain the exact original UTF-16 data. No callback/action is copied here.
#[derive(Clone, Debug)]
pub struct Card {
    pub frame: Frame,
    pub data: DisplayData,
    pub body_text: String,
    pub permanent: bool,
    pub no_persist: bool,
    pub dismiss_on_click: bool,
}
/// Fresh logical pixels from the validated overlay owner; no Window bytes are read here.
#[derive(Clone, Copy, Debug)]
pub struct Metrics {
    pub viewport_width: f32,
    pub viewport_height: f32,
    pub rem: f32,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Geometry {
    pub width: f32,
    pub min_height: f32,
    pub right: f32,
    pub top: Option<f32>,
    pub bottom: Option<f32>,
    pub padding: f32,
}
impl Card {
    pub fn from_queue<Action, Rich>(
        queue: &Queue<Action, Rich>,
        frame: Frame,
    ) -> Result<Self, Error> {
        let view = queue.view(&frame.id).ok_or(Error::Stale)?;
        if view.rich_body.is_some() {
            return Err(Error::UnsupportedRichBody);
        }
        // The source puts a decorative icon beside independent title and body content. Use the
        // iconless layout when pixels are unavailable and keep the original icon on the
        // snapshot. A full-width image has a separate layout and requires native support.
        if view.data.image.as_ref().is_some_and(|s| !s.is_empty()) {
            return Err(Error::UnsupportedMedia);
        }
        if view
            .data
            .color
            .as_ref()
            .is_some_and(|color| !color.is_empty())
        {
            return Err(Error::UnsupportedColor);
        }
        if frame.show_progress && !(frame.remaining_fraction as f32).is_finite() {
            return Err(Error::UnsupportedProgress);
        }
        Ok(Self {
            frame,
            data: view.data.clone(),
            body_text: String::from_utf16_lossy(&view.data.body),
            permanent: view.permanent,
            no_persist: view.no_persist,
            dismiss_on_click: view.dismiss_on_click,
        })
    }
    pub fn geometry(&self, metrics: Metrics) -> Result<Geometry, Error> {
        if [metrics.viewport_width, metrics.viewport_height, metrics.rem]
            .iter()
            .any(|value| !value.is_finite() || *value <= 0.0)
        {
            return Err(Error::UnsupportedGeometry);
        }
        let (top, bottom) = match self.frame.position {
            Position::TopRight => (Some(3.0 * metrics.rem), None),
            Position::BottomRight => (None, Some(metrics.rem)),
        };
        // Source styles.css: width:min(25vw,400px), min-height:10vh, right:1rem;
        // NotificationComponent selects top:3rem or bottom:1rem. No viewport is guessed.
        Ok(Geometry {
            width: (0.25 * metrics.viewport_width).min(400.0),
            min_height: 0.1 * metrics.viewport_height,
            right: metrics.rem,
            top,
            bottom,
            padding: 1.25 * metrics.rem,
        })
    }
}
#[derive(Default)]
pub struct Renderer {
    card: Option<Card>,
    mailbox: Mailbox,
}
impl Renderer {
    pub fn present(&mut self, card: Card) -> Result<(), Error> {
        if self
            .card
            .as_ref()
            .is_some_and(|held| held.frame.id != card.frame.id)
        {
            return Err(Error::AnotherVisible);
        }
        self.card = Some(card);
        Ok(())
    }
    pub fn card(&self) -> Option<&Card> {
        self.card.as_ref()
    }
    /// Progress cannot replace the payload, revive a dismissed card or
    /// transfer the previous item's clock to a different visible item.
    pub(crate) fn update_frame(&mut self, frame: Frame) -> Result<(), Error> {
        let current = self
            .card
            .as_mut()
            .filter(|card| card.frame.id == frame.id)
            .ok_or(Error::Stale)?;
        current.frame = frame;
        Ok(())
    }
    pub fn dismiss(&mut self, id: &Id) -> Result<(), Error> {
        if !self.card.as_ref().is_some_and(|card| card.frame.id == *id) {
            return Err(Error::Stale);
        }
        self.card = None;
        Ok(())
    }
    /// Also used by a validated owner's context-menu/timeout/error action. This records one
    /// explicit event; there is no dedupe, automatic retry or per-plugin queue.
    pub fn request(&self, event: Event) {
        self.mailbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(event);
    }
    pub fn take_event(&self) -> Option<Event> {
        self.mailbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
    }
}

// This Workspace includes the signed client's 32px title bar and 48px
// Friends or conversation header. Leave an 8px gap below both.
#[cfg(target_arch = "x86_64")]
pub(crate) const WORKSPACE_TOP: f32 = 32.0 + 48.0 + 8.0;

#[cfg(target_arch = "x86_64")]
impl Card {
    /// Return the visible share of the card. A zero share needs no native child.
    fn plain_progress(&self) -> Option<f32> {
        if self.data.image.is_some() || self.data.color.is_some() {
            return None;
        }
        let frame = &self.frame;
        if self.permanent {
            return (!frame.show_progress).then_some(0.0);
        }
        if !frame.show_progress {
            // At zero timeout the card stays visible and the NaN fraction is unused.
            return (frame.timeout_ms == 0.0 && frame.elapsed_ms == 0.0).then_some(0.0);
        }
        if !frame.timeout_ms.is_finite()
            || frame.timeout_ms <= 0.0
            || !frame.elapsed_ms.is_finite()
            || frame.elapsed_ms >= frame.timeout_ms
            || !frame.remaining_fraction.is_finite()
            || frame.remaining_fraction < 0.0
        {
            return None;
        }
        // The source clips a strip that exceeds the card after a clock reversal.
        Some(frame.remaining_fraction.min(1.0) as f32)
    }

    pub(crate) fn render_plain(
        &self,
        divs: &crate::native_div_owner::Prepared,
        close: &'static crate::gpui::RcFnVtbl,
        token: u64,
        bind_pointer: impl FnOnce(&mut crate::gpui::RawDiv, Option<&mut crate::gpui::RawDiv>) -> bool,
    ) -> Option<crate::gpui::RawDiv> {
        PlainCard {
            id_prefix: "embercord-alert",
            title: &self.data.title,
            body: &self.body_text,
            position: self.frame.position,
            progress: self.plain_progress()?,
            clickable_body: self.dismiss_on_click,
            action: None,
        }
        .render(divs, close, token, bind_pointer)
    }
}

/// Shared visual surface for Relationship Notifier alerts and updater notices.
#[cfg(target_arch = "x86_64")]
pub(crate) struct PlainCard<'a> {
    pub id_prefix: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub position: Position,
    pub progress: f32,
    pub clickable_body: bool,
    pub action: Option<(&'a str, &'static crate::gpui::RcFnVtbl)>,
}

#[cfg(target_arch = "x86_64")]
impl PlainCard<'_> {
    /// Only complete trees produced by the current GPUI constructors may
    /// enter the guard. The Workspace consumes the result via write_any.
    pub(crate) fn render(
        &self,
        divs: &crate::native_div_owner::Prepared,
        close: &'static crate::gpui::RcFnVtbl,
        token: u64,
        bind_pointer: impl FnOnce(&mut crate::gpui::RawDiv, Option<&mut crate::gpui::RawDiv>) -> bool,
    ) -> Option<crate::gpui::RawDiv> {
        use crate::{
            gpui::{self, BtnSize, BtnVariant, gpui_fraction, gpui_px},
            native_controls,
        };
        if token == 0 {
            return None;
        }
        let progress = self.progress;
        // SAFETY: constructor and consuming-mover returns only. All
        // fallible operations below retain armed trees until transfer.
        let owned = |div| unsafe { divs.from_constructed(div) };
        // Use the logical gutters already verified for this Workspace surface.
        let mut card = owned(gpui::card(8.0, 20.0, 6.0, 0.6)?);
        let mut sized = false;
        // SAFETY: in-place styling preserves this complete Div.
        gpui::style_div(unsafe { card.as_mut() }, |s| {
            s.set(s.at.position, 1);
            s.length(s.at.size[0], gpui_fraction(0.25));
            s.length(s.at.min_size[1], gpui_fraction(0.1));
            sized = native_controls::max_width(s, 400.0)
                && (progress == 0.0 || native_controls::wrap_text(s, true));
            s.length(s.at.inset[1], gpui_px(16.0));
            match self.position {
                Position::TopRight => s.length(s.at.inset[0], gpui_px(WORKSPACE_TOP)),
                Position::BottomRight => s.length(s.at.inset[2], gpui_px(16.0)),
            }
            s.solid_background([0.63, 0.12, 0.14, 1.0]);
        });
        if !sized {
            return None;
        }
        let strip = if progress > 0.0 {
            // An absolute, passive child leaves the card and text layout intact.
            let mut strip = owned(gpui::raw_div()?);
            let mut styled = false;
            gpui::style_div(unsafe { strip.as_mut() }, |s| {
                s.set(s.at.position, 1);
                s.length(s.at.inset[2], gpui_px(0.0));
                s.length(s.at.inset[3], gpui_px(0.0));
                s.length(s.at.size[0], gpui_fraction(progress));
                // 0.25rem on the same logical scale as the preview's gutters.
                s.length(s.at.size[1], gpui_px(4.0));
                s.lengths(&s.at.corner_radii, gpui_px(5.0));
                // Preview equivalent of the source's default brand color (#5865F2).
                s.solid_background([0.653, 0.856, 0.647, 1.0]);
                styled = true;
            });
            if !styled {
                return None;
            }
            Some(strip)
        } else {
            None
        };
        let mut header = owned(gpui::h_row(8.0, true)?);
        let mut title = owned(gpui::label(&self.title.to_uppercase(), 16.0)?);
        let mut body = owned(gpui::label(self.body, 14.0)?);
        for (text, heading) in [(&mut title, true), (&mut body, false)] {
            let mut wrap = false;
            // SAFETY: styling only, no transfer.
            gpui::style_div(unsafe { text.as_mut() }, |s| {
                s.length(s.at.min_size[0], gpui_px(0.0));
                if heading {
                    s.font_weight(600.0);
                }
                s.hsla(
                    s.at.text_color,
                    [0.0, 0.0, if heading { 1.0 } else { 0.9 }, 1.0],
                );
                wrap = native_controls::wrap_text(s, false);
            });
            if !wrap {
                return None;
            }
        }
        // SAFETY: the binders only mutate complete owned Divs in place. A refusal
        // drops these trees and any successfully bound listener before publication.
        let click_body = if self.clickable_body {
            Some(unsafe { body.as_mut() })
        } else {
            None
        };
        if !bind_pointer(unsafe { card.as_mut() }, click_body) {
            return None;
        }
        header = owned(gpui::push_div(header.into_raw(), title.into_raw()));
        let button = gpui::build_raw_button(
            &format!("{}-close-{token}", self.id_prefix),
            "Close",
            BtnVariant::Secondary,
            BtnSize::Small,
            close,
            token,
        )?;
        header = owned(gpui::push_raw_button(header.into_raw(), button));
        card = owned(gpui::push_div(card.into_raw(), header.into_raw()));
        card = owned(gpui::push_div(card.into_raw(), body.into_raw()));
        if let Some((label, callback)) = self.action {
            let mut action = owned(gpui::h_row(8.0, false)?);
            let button = gpui::build_raw_button(
                &format!("{}-action-{token}", self.id_prefix),
                label,
                BtnVariant::Primary,
                BtnSize::Small,
                callback,
                token,
            )?;
            action = owned(gpui::push_raw_button(action.into_raw(), button));
            card = owned(gpui::push_div(card.into_raw(), action.into_raw()));
        }
        if let Some(strip) = strip {
            return Some(gpui::push_div(card.into_raw(), strip.into_raw()));
        }
        Some(card.into_raw())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_features::notifications::{self, Notification, Provider, Settings};
    #[test]
    fn owned_render_snapshot_and_event_extraction_do_not_borrow_queue_for_effects() {
        let mut service = crate::notification_service::Service::default();
        let mut notification = Notification::<crate::notification_service::SharedAction>::plain(
            "Owned title".into(),
            vec![0xd83d],
        );
        notification.no_persist = true;
        <crate::notification_service::Service as Provider<
            crate::notification_service::SharedAction,
        >>::enqueue(&mut service, notification)
        .unwrap();
        let frame = service
            .queue_mut()
            .display_next(Settings::default(), true, 0.0)
            .unwrap();
        let card = Card::from_queue(service.queue(), frame.clone()).unwrap();
        assert_eq!(card.body_text, "\u{fffd}");
        assert_eq!(card.data.body, [0xd83d]);
        assert!(card.no_persist);
        let geometry = card
            .geometry(Metrics {
                viewport_width: 800.0,
                viewport_height: 600.0,
                rem: 16.0,
            })
            .unwrap();
        assert_eq!(geometry.width, 200.0);
        assert_eq!(geometry.min_height, 60.0);
        assert_eq!((geometry.top, geometry.bottom), (None, Some(16.0)));
        let mut renderer = Renderer::default();
        renderer.present(card).unwrap();
        renderer.request(Event {
            id: frame.id.clone(),
            kind: EventKind::Close,
        });
        let event = renderer.take_event().unwrap();
        assert_eq!(
            event,
            Event {
                id: frame.id.clone(),
                kind: EventKind::Close
            }
        );
        assert!(renderer.take_event().is_none());
        // Event extraction owns its Id and holds neither Queue nor Renderer borrow. Native effects
        // require the shared queue's separate owned interaction/ack protocol, not a closure here.
        assert!(service.queue().view(&event.id).is_some());
        assert!(renderer.card().is_some());
        renderer.dismiss(&event.id).unwrap();
        assert!(service.queue().view(&event.id).is_some());
        assert!(renderer.card().is_none());
        assert_eq!(renderer.dismiss(&event.id), Err(Error::Stale));
    }
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn plain_card_allows_persisted_data_and_refuses_unsupported_display_fields() {
        let mut queue = Queue::<()>::default();
        queue.enqueue(Notification::plain("Owned".into(), vec![]));
        let frame = queue.display_next(Settings::default(), true, 0.0).unwrap();
        let mut renderer = Renderer::default();
        renderer
            .present(Card::from_queue(&queue, frame.clone()).unwrap())
            .unwrap();
        let mut card = renderer.card().unwrap().clone();
        assert_eq!(card.plain_progress(), Some(1.0));
        card.permanent = true;
        card.frame.show_progress = false;
        card.no_persist = true;
        assert_eq!(card.plain_progress(), Some(0.0));
        card.dismiss_on_click = false;
        assert_eq!(card.plain_progress(), Some(0.0));
        card.data.image = Some("unavailable".into());
        assert_eq!(card.plain_progress(), None);
        card.data.image = None;
        card.data.color = Some("red".into());
        assert_eq!(card.plain_progress(), None);
        assert_eq!(crate::gpui::gpui_fraction(1.0), crate::gpui::W_FULL);
        assert!(queue.view(&frame.id).is_some());
        assert!(renderer.card().is_some());
    }
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn plain_progress_uses_remaining_width_and_omits_permanent_strip() {
        use crate::notification_queue::Update;

        let mut queue = Queue::<()>::default();
        let body = "You were removed from the group Fixture.";
        let mut timed = Notification::plain(
            "Relationship Notifier".into(),
            body.encode_utf16().collect(),
        );
        timed.data.icon = Some("https://example.invalid/icon".into());
        timed.no_persist = true;
        let expected = timed.data.clone();
        let id = queue.enqueue(timed);
        let settings = Settings {
            timeout_ms: 2000.0,
            ..Settings::default()
        };
        queue.display_next(settings, true, 1000.0).unwrap();
        let Some(Update::Present(half)) = queue.update(&id, settings, false, true, 2000.0) else {
            panic!("expected a timed present frame");
        };
        let card = Card::from_queue(&queue, half).unwrap();
        assert_eq!(card.body_text, body);
        assert_eq!(card.data, expected);
        assert_eq!(queue.view(&id).unwrap().data, &expected);
        assert_eq!(card.plain_progress(), Some(0.5));

        let Some(Update::Present(reversed)) = queue.update(&id, settings, false, true, 500.0)
        else {
            panic!("expected a present frame after the clock moved backwards");
        };
        assert!(reversed.remaining_fraction > 1.0);
        let reversed = Card::from_queue(&queue, reversed).unwrap();
        assert_eq!(reversed.plain_progress(), Some(1.0));

        let mut invalid = card.clone();
        for elapsed_ms in [settings.timeout_ms, f64::INFINITY, f64::NAN] {
            invalid.frame.elapsed_ms = elapsed_ms;
            assert_eq!(invalid.plain_progress(), None);
        }
        invalid.frame.elapsed_ms = card.frame.elapsed_ms;
        for timeout_ms in [0.0, -1.0, f64::INFINITY, f64::NAN] {
            invalid.frame.timeout_ms = timeout_ms;
            assert_eq!(invalid.plain_progress(), None);
        }
        invalid.frame.timeout_ms = settings.timeout_ms;
        for remaining in [-0.5, f64::INFINITY, f64::NAN] {
            invalid.frame.remaining_fraction = remaining;
            assert_eq!(invalid.plain_progress(), None);
        }

        let mut queue = Queue::<()>::default();
        let mut permanent = Notification::plain("Permanent".into(), vec![]);
        permanent.permanent = true;
        permanent.no_persist = true;
        queue.enqueue(permanent);
        let frame = queue.display_next(settings, true, 0.0).unwrap();
        let mut card = Card::from_queue(&queue, frame).unwrap();
        assert_eq!(card.plain_progress(), Some(0.0));
        card.frame.show_progress = true;
        assert_eq!(card.plain_progress(), None);
    }
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn zero_timeout_keeps_the_same_plain_card_visible_through_timeout_changes() {
        use crate::notification_queue::Update;

        let mut queue = Queue::<()>::default();
        let mut notification = Notification::plain("Keep visible".into(), vec![]);
        notification.no_persist = true;
        let id = queue.enqueue(notification);
        let untimed = Settings {
            timeout_ms: 0.0,
            ..Settings::default()
        };
        let timed = Settings {
            timeout_ms: 2_000.0,
            ..untimed
        };
        let first = queue.display_next(untimed, true, 0.0).unwrap();
        assert_eq!(first.id, id);
        assert!(first.remaining_fraction.is_nan());
        let mut renderer = Renderer::default();
        renderer
            .present(Card::from_queue(&queue, first).unwrap())
            .unwrap();
        assert_eq!(renderer.card().unwrap().plain_progress(), Some(0.0));

        for (settings, now, width) in [
            (untimed, 10_000.0, 0.0),
            (timed, 20_000.0, 1.0),
            (timed, 21_000.0, 0.5),
            (untimed, 21_500.0, 0.0),
            (untimed, 100_000.0, 0.0),
        ] {
            let Some(Update::Present(frame)) = queue.update(&id, settings, false, true, now) else {
                panic!("expected the same queue item to remain visible");
            };
            assert_eq!(frame.show_progress, settings.timeout_ms > 0.0);
            if !frame.show_progress {
                assert_eq!(frame.elapsed_ms, 0.0);
                assert!(frame.remaining_fraction.is_nan());
            }
            renderer.update_frame(frame).unwrap();
            let card = renderer.card().unwrap();
            assert_eq!(card.frame.id, id);
            assert_eq!(card.data.title, "Keep visible");
            assert!(!card.permanent);
            assert_eq!(card.plain_progress(), Some(width));
        }

        let zero = renderer.card().unwrap().frame.clone();
        for inconsistent in [
            Frame {
                show_progress: true,
                remaining_fraction: 1.0,
                ..zero.clone()
            },
            Frame {
                elapsed_ms: 1.0,
                ..zero.clone()
            },
            Frame {
                timeout_ms: timed.timeout_ms,
                ..zero
            },
        ] {
            renderer.update_frame(inconsistent).unwrap();
            assert_eq!(renderer.card().unwrap().plain_progress(), None);
        }
    }

    #[test]
    fn unsupported_display_fields_fail_before_native_building_and_keep_queue_owned() {
        let mut queue = Queue::<(), &str>::default();
        let mut notification = Notification::plain("Rich".into(), vec![]);
        notification.rich_body = Some("owned rich token");
        queue.enqueue(notification);
        let frame = queue.display_next(Settings::default(), true, 0.0).unwrap();
        assert!(matches!(
            Card::from_queue(&queue, frame.clone()),
            Err(Error::UnsupportedRichBody)
        ));
        assert!(queue.view(&frame.id).is_some());
        let mut queue = Queue::<()>::default();
        let mut notification = Notification::plain("Media".into(), vec![]);
        notification.data.image = Some("https://example.invalid/full-image".into());
        queue.enqueue(notification);
        let frame = queue
            .display_next(
                Settings {
                    position: Position::TopRight,
                    ..Settings::default()
                },
                true,
                0.0,
            )
            .unwrap();
        assert!(matches!(
            Card::from_queue(&queue, frame.clone()),
            Err(Error::UnsupportedMedia)
        ));
        assert!(queue.view(&frame.id).is_some());
        assert_eq!(notifications::Position::TopRight, frame.position);
    }
}
