//! MessageLogger's 150 ms CSS grayscale transition for disclosed deleted media.
//! A concealed attachment must stay with the host's spoiler renderer.
use std::time::{Duration, Instant};

const TRANSITION: Duration = Duration::from_millis(150);

#[derive(Clone, Copy, Default)]
pub struct Hover {
    entered: bool,
    change: Option<(Instant, f32)>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Frame {
    pub color: f32,
    pub animating: bool,
}

impl Hover {
    pub fn entered(&self) -> bool {
        self.entered
    }

    pub fn set(&mut self, entered: bool, now: Instant) -> bool {
        if self.entered == entered {
            return false;
        }
        let from = self.sample(now).color;
        self.entered = entered;
        self.change = Some((now, from));
        true
    }

    pub fn visible_frame(self, concealed: bool, now: Instant) -> Option<Frame> {
        (!concealed).then(|| self.sample(now))
    }

    fn sample(self, now: Instant) -> Frame {
        let end = if self.entered { 1.0 } else { 0.0 };
        let settled = Frame {
            color: end,
            animating: false,
        };
        let Some((start, from)) = self.change else {
            return settled;
        };
        // A reversal starts at the displayed value and only traverses the remaining range.
        let duration = TRANSITION.mul_f64(f64::from((end - from).abs()));
        let elapsed = now.saturating_duration_since(start);
        if elapsed >= duration {
            return settled;
        }
        let progress = elapsed.as_secs_f32() / duration.as_secs_f32();
        Frame {
            color: from + (end - from) * ease_in_out(progress),
            animating: true,
        }
    }
}

// CSS ease-in-out has control points (0.42, 0) and (0.58, 1).
fn ease_in_out(x: f32) -> f32 {
    if x == 0.0 || x == 1.0 {
        return x;
    }
    let (mut lo, mut hi) = (0.0, 1.0);
    for _ in 0..15 {
        let t = (lo + hi) * 0.5;
        let u = 1.0 - t;
        let at = 3.0 * u * t * (u * 0.42 + t * 0.58) + t * t * t;
        if at < x { lo = t } else { hi = t }
    }
    let t = (lo + hi) * 0.5;
    t * t * (3.0 - 2.0 * t)
}

impl Frame {
    /// Apply the CSS grayscale matrix in sRGB, retaining each pixel's alpha.
    pub fn rgba(self, [r, g, b, a]: [u8; 4]) -> [u8; 4] {
        let gray = 0.2126 * r as f32 + 0.7152 * g as f32 + 0.0722 * b as f32;
        let channel = |x: u8| (gray + (x as f32 - gray) * self.color).round() as u8;
        [channel(r), channel(g), channel(b), a]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_visible_media_changes_and_ends_on_exact_original_bytes() {
        let now = Instant::now();
        let mut hover = Hover::default();
        let red = [255, 0, 0, 91];
        assert_eq!(hover.sample(now).rgba(red), [54, 54, 54, 91]);
        assert!(hover.set(true, now));
        assert!(!hover.set(true, now + Duration::from_millis(70)));
        assert!(hover.visible_frame(true, now + TRANSITION).is_none());
        let done = hover.visible_frame(false, now + TRANSITION).unwrap();
        assert!(!done.animating);
        assert_eq!(done.rgba(red), red);
        assert!(hover.set(false, now + TRANSITION));
        let gone = hover.sample(now + TRANSITION * 2);
        assert!(!gone.animating);
        assert_eq!(gone.rgba(red), [54, 54, 54, 91]);
    }

    #[test]
    fn easing_and_reversal_are_continuous_and_do_not_restart_on_motion() {
        let now = Instant::now();
        let mut hover = Hover::default();
        hover.set(true, now);
        assert!(hover.sample(now + TRANSITION / 4).color < 0.2);
        let middle = now + TRANSITION / 2;
        let displayed = hover.sample(middle);
        assert!((displayed.color - 0.5).abs() < 0.0001);
        assert!(hover.set(false, middle));
        assert_eq!(hover.sample(middle), displayed);
        assert!(!hover.set(false, middle + Duration::from_millis(15)));
        assert_eq!(hover.sample(now + TRANSITION).color, 0.0);
        assert!(!hover.sample(now + TRANSITION).animating);
    }
}
