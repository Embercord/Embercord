use super::{
    header,
    menu::{self, MenuRoute},
    trial,
};
use crate::native_div_owner::{OwnedDiv, Prepared};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    ffi::c_void,
    rc::{Rc, Weak},
};

const MAX_WINDOWS: usize = 8;
const MAX_HEADERS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
struct ListKey {
    window: u64,
    generation: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FrameKey {
    list: ListKey,
    generation: u64,
    route: MenuRoute,
}

struct Window<T> {
    list: ListKey,
    live: Weak<()>,
    frame: Option<FrameKey>,
    rows: Vec<(u64, T)>,
}

struct Handles<T> {
    serial: u64,
    windows: BTreeMap<u64, Window<T>>,
}

impl<T> Handles<T> {
    const fn new() -> Self {
        Self {
            serial: 0,
            windows: BTreeMap::new(),
        }
    }

    fn next(&mut self) -> Option<u64> {
        self.serial = self.serial.checked_add(1)?;
        Some(self.serial)
    }

    fn open(&mut self, window: u64, live: &Rc<()>) -> Option<ListKey> {
        self.windows.retain(|_, slot| slot.live.strong_count() != 0);
        if !self.windows.contains_key(&window) && self.windows.len() >= MAX_WINDOWS {
            return None;
        }
        let list = ListKey {
            window,
            generation: self.next()?,
        };
        self.windows.insert(
            window,
            Window {
                list,
                live: Rc::downgrade(live),
                frame: None,
                rows: Vec::new(),
            },
        );
        Some(list)
    }

    fn clear(&mut self, list: ListKey) {
        if let Some(slot) = self
            .windows
            .get_mut(&list.window)
            .filter(|slot| slot.list == list)
        {
            slot.frame = None;
            slot.rows.clear();
        }
    }

    fn retire(&mut self, list: ListKey) {
        if self
            .windows
            .get(&list.window)
            .is_some_and(|slot| slot.list == list)
        {
            self.windows.remove(&list.window);
        }
    }

    fn begin(&mut self, list: ListKey, route: MenuRoute) -> Option<FrameKey> {
        let frame = FrameKey {
            list,
            generation: self.next()?,
            route,
        };
        let slot = self
            .windows
            .get_mut(&list.window)
            .filter(|slot| slot.list == list)?;
        slot.frame = Some(frame);
        slot.rows.clear();
        Some(frame)
    }

    fn issue(&mut self, frame: FrameKey) -> Option<u64> {
        let slot = self.windows.get(&frame.list.window)?;
        (slot.frame == Some(frame) && slot.live.strong_count() != 0).then_some(())?;
        self.next()
    }

    fn publish(&mut self, frame: FrameKey, rows: Vec<(u64, T)>) -> bool {
        let Some(slot) = self
            .windows
            .get_mut(&frame.list.window)
            .filter(|slot| slot.frame == Some(frame) && slot.live.strong_count() != 0)
        else {
            return false;
        };
        slot.rows = rows;
        true
    }

    fn target(&self, window: u64, route: MenuRoute, key: u64) -> Option<&T> {
        let slot = self.windows.get(&window)?;
        // The window's current published frame belongs to its exact list. A
        // dropped List also revokes access if TLS cleanup cannot run its Drop.
        (slot.frame?.route == route && slot.live.strong_count() != 0).then_some(())?;
        slot.rows
            .iter()
            .find(|(issued, _)| *issued == key)
            .map(|(_, row)| row)
    }
}

#[derive(Clone)]
struct Target {
    slot: usize,
    header: trial::Header,
    collapsed: bool,
}

thread_local! {
    static HANDLES: RefCell<Handles<Target>> = const { RefCell::new(Handles::new()) };
}

/// Keep one owner for the lifetime of the verified private list. A replacement
/// list creates a new owner even when it renders in the same Window and route.
pub(crate) struct List {
    key: ListKey,
    _live: Rc<()>,
}

impl List {
    pub(crate) fn new(window: *mut c_void) -> Option<Self> {
        let window = menu::window_key(window)?;
        let live = Rc::new(());
        let key = HANDLES.with_borrow_mut(|handles| handles.open(window, &live))?;
        Some(Self { key, _live: live })
    }

    pub(crate) fn clear(&self) {
        HANDLES.with_borrow_mut(|handles| handles.clear(self.key));
    }

    /// Retire the previous frame before issuing any new callbacks.
    pub(crate) fn begin(&self, window: *mut c_void) -> Option<Frame<'_>> {
        (menu::window_key(window)? == self.key.window).then_some(())?;
        let Some(route) = current_route(window) else {
            self.clear();
            return None;
        };
        let key = HANDLES.with_borrow_mut(|handles| handles.begin(self.key, route))?;
        Some(Frame { key, _owner: self })
    }
}

impl Drop for List {
    fn drop(&mut self) {
        let _ = HANDLES.try_with(|handles| {
            if let Ok(mut handles) = handles.try_borrow_mut() {
                handles.retire(self.key);
            }
        });
    }
}

// Phoenix realizes individual rows lazily. Issue a new token only for the
// realized slot, retaining the other headers mounted by this layout.
impl List {
    pub(super) unsafe fn render_slot<'a>(
        &self,
        window: *mut c_void,
        divs: &'a Prepared,
        slot: usize,
        header: trial::Header,
    ) -> Option<OwnedDiv<'a>> {
        if slot >= MAX_HEADERS || menu::window_key(window)? != self.key.window {
            return None;
        }
        let route = current_route(window)?;
        let frame = HANDLES
            .with_borrow(|h| h.windows.get(&self.key.window)?.frame)
            .filter(|f| f.list == self.key && f.route == route)
            .or_else(|| self.begin(window).map(|frame| frame.key))?;
        let display = header.display()?;
        let key = HANDLES.with_borrow_mut(|handles| handles.issue(frame))?;
        // Never intern a private category name or ID as a GPUI element key.
        let row_id = format!("embercord-pin-header-{slot}");
        let rendered = unsafe {
            header::render(
                divs,
                header::Header {
                    name: &display.name,
                    color: display.color,
                    collapsed: display.collapsed,
                    element_id: &row_id,
                },
                key,
                primary,
            )
        }?;
        if current_route(window)? != route {
            return None;
        }
        HANDLES.with_borrow_mut(|h| {
            let state = h.windows.get_mut(&self.key.window)?;
            if state.frame != Some(frame) {
                return None;
            }
            state.rows.retain(|(_, target)| target.slot != slot);
            state.rows.push((
                key,
                Target {
                    slot,
                    header,
                    collapsed: display.collapsed,
                },
            ));
            Some(rendered)
        })
    }
}

pub(crate) struct Frame<'a> {
    key: FrameKey,
    _owner: &'a List,
}

fn current_route(window: *mut c_void) -> Option<MenuRoute> {
    let route = menu::workspace_route_for_window(window)?;
    (menu::workspace_route() == Some(route)).then_some(route)
}

fn current_target(key: u64, window: *mut c_void, app: *mut c_void) -> Option<Target> {
    if app.is_null() {
        return None;
    }
    let identity = menu::window_key(window)?;
    let route = current_route(window)?;
    let target = HANDLES.with_borrow(|handles| handles.target(identity, route, key).cloned())?;
    // Header::display checks the current saved publication, category and
    // session generation. Never keep the table borrowed across those reads.
    (target.header.display()?.collapsed == target.collapsed).then_some(target)
}

pub(super) fn primary(key: u64, window: *mut c_void, app: *mut c_void) {
    if let Some(target) = current_target(key, window, app) {
        if target.header.set_collapsed(!target.collapsed)
            && let Some(route) = current_route(window)
        {
            menu::finish_input(window, app);
            crate::modal::notify_owner(window, app, route.owner.workspace);
            crate::refresh::redraw();
        }
    }
}

/// # Safety
/// The header's original native secondary listener lends this Window, App and point.
pub(super) unsafe fn secondary(
    key: u64,
    window: *mut c_void,
    app: *mut c_void,
    point: [f32; 2],
) -> bool {
    let Some(target) = current_target(key, window, app) else {
        return false;
    };
    unsafe { super::popup::open(window, app, point, target.header) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;

    #[test]
    fn pin_dms_header_frame_keys_cannot_revive_after_slot_or_list_replacement() {
        let mut handles = Handles::new();
        let route = MenuRoute::for_test(NonZeroU64::new(7), 1);
        let live = Rc::new(());
        let original = handles.open(4, &live).unwrap();
        let first = handles.begin(original, route).unwrap();
        let old_key = handles.issue(first).unwrap();
        assert_eq!(handles.target(4, route, old_key), None);
        assert!(handles.publish(first, vec![(old_key, 1)]));
        assert_eq!(handles.target(4, route, old_key), Some(&1));

        let redraw = handles.begin(original, route).unwrap();
        let redraw_key = handles.issue(redraw).unwrap();
        assert_ne!(old_key, redraw_key);
        assert_eq!(handles.target(4, route, old_key), None);
        assert!(handles.issue(first).is_none());
        assert!(!handles.publish(first, vec![(old_key, 1)]));
        assert!(handles.publish(redraw, vec![(redraw_key, 2)]));
        assert_eq!(handles.target(4, route, redraw_key), Some(&2));

        let replaced_live = Rc::new(());
        let replacement = handles.open(4, &replaced_live).unwrap();
        let frame = handles.begin(replacement, route).unwrap();
        let key = handles.issue(frame).unwrap();
        assert!(handles.publish(frame, vec![(key, 3)]));
        handles.clear(original);
        handles.retire(original);
        assert_eq!(handles.target(4, route, redraw_key), None);
        assert_eq!(handles.target(4, route, key), Some(&3));
        assert!(handles.begin(original, route).is_none());
    }

    #[test]
    fn pin_dms_header_keys_require_the_current_route_window_and_live_list() {
        let mut handles = Handles::new();
        let route = MenuRoute::for_test(NonZeroU64::new(7), 1);
        let changed_route = MenuRoute::for_test(NonZeroU64::new(7), 2);
        let switched_channel = MenuRoute::for_test(NonZeroU64::new(8), 1);
        let live = Rc::new(());
        let list = handles.open(4, &live).unwrap();
        let frame = handles.begin(list, route).unwrap();
        let key = handles.issue(frame).unwrap();
        assert!(handles.publish(frame, vec![(key, 1)]));
        assert_eq!(handles.target(5, route, key), None);
        assert_eq!(handles.target(4, changed_route, key), None);
        assert_eq!(handles.target(4, switched_channel, key), None);
        assert_eq!(handles.target(4, route, key), Some(&1));

        handles.clear(list);
        assert_eq!(handles.target(4, route, key), None);
        assert!(!handles.publish(frame, vec![(key, 1)]));
        let next = handles.begin(list, route).unwrap();
        let next_key = handles.issue(next).unwrap();
        assert!(handles.publish(next, vec![(next_key, 2)]));
        drop(live);
        assert_eq!(handles.target(4, route, next_key), None);
        assert!(handles.issue(next).is_none());
    }
}
