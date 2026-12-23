//! Keep navigation synchronized with the currently projected private sidebar.

mod keyboard;
mod scroll;
mod unread;

pub(crate) use keyboard::{Keyboard, NavigationRequest};
pub(crate) use scroll::{Scroll, ScrollRequest, ScrollRow};
