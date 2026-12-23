//! Ownership across one synchronous draw. Only the current-frame witness
//! may publish geometry or continue an existing hold.
pub(super) struct Current<T, H> {
    target: Option<T>,
    held: Option<H>,
    drawing: bool,
}

impl<T, H> Default for Current<T, H> {
    fn default() -> Self {
        Self {
            target: None,
            held: None,
            drawing: false,
        }
    }
}

impl<T: Copy, H> Current<T, H> {
    pub(super) fn begin(&mut self, outer: bool) {
        if !outer || self.drawing {
            self.retire();
            return;
        }
        self.drawing = true;
    }

    pub(super) fn input_target(&self) -> Option<T> {
        (!self.drawing).then_some(self.target).flatten()
    }

    /// The prior frame is available only as a comparison during this draw.
    pub(super) fn prior(&self) -> Option<T> {
        self.drawing.then_some(self.target).flatten()
    }

    pub(super) fn publish(&mut self, target: T, continuous: impl FnOnce(T) -> bool) {
        if !self.drawing {
            return;
        }
        if !self.target.is_some_and(continuous) {
            self.held = None;
        }
        self.target = Some(target);
        self.drawing = false;
    }

    pub(super) fn hold(&mut self, held: H) {
        if self.input_target().is_some() {
            self.held = Some(held);
        }
    }

    pub(super) fn holding(&self) -> bool {
        self.held.is_some()
    }

    /// Only for comparing a still-held image with a new, borrowed paint.
    /// No new input or visible publication is permitted until publish().
    pub(super) fn drawing_hold(&self) -> Option<&H> {
        self.prior()?;
        self.held.as_ref()
    }

    pub(super) fn held(&self) -> Option<&H> {
        self.input_target()?;
        self.held.as_ref()
    }

    pub(super) fn held_mut(&mut self) -> Option<&mut H> {
        self.input_target()?;
        self.held.as_mut()
    }

    pub(super) fn release(&mut self) -> Option<H> {
        self.held.take()
    }

    /// Invalidation also ends the in-progress draw. A paint from that draw
    /// cannot revive it after a cancellation or nested draw.
    pub(super) fn retire(&mut self) -> bool {
        self.held = None;
        self.drawing = false;
        self.target.take().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::Current;

    #[test]
    fn retained_membership_blocks_input_during_draw_but_keeps_the_hold() {
        let mut current = Current::default();
        current.begin(true);
        current.publish(7, |_| false);
        current.hold("inside press");
        current.begin(true);
        assert_eq!(current.input_target(), None);
        assert_eq!(current.prior(), Some(7));
        assert_eq!(current.drawing_hold(), Some(&"inside press"));
        current.publish(7, |prior| prior == 7);
        assert_eq!(current.drawing_hold(), None);
        assert_eq!(current.input_target(), Some(7));
        assert_eq!(current.release(), Some("inside press"));
        assert_eq!(current.release(), None);
    }

    #[test]
    fn replacement_nested_draw_and_cancellation_reject_stale_holds() {
        let mut current = Current::default();
        current.begin(true);
        current.publish(7, |_| false);
        current.hold("first press");
        current.begin(true);
        current.publish(8, |prior| prior == 8);
        assert_eq!(current.release(), None);

        current.hold("second press");
        current.begin(true);
        assert!(current.retire());
        current.publish(8, |_| true);
        assert_eq!(current.input_target(), None);
        assert_eq!(current.release(), None);

        current.begin(true);
        current.publish(9, |_| false);
        current.hold("third press");
        current.begin(true);
        current.begin(false);
        current.publish(9, |_| true);
        assert_eq!(current.input_target(), None);
        assert_eq!(current.release(), None);
    }
}
