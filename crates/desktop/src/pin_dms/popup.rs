//! Category-specific routing for the shared native Workspace popup.
use super::{menu, trial};
use std::ffi::c_void;

const MENU_ID: &[u8] = b"embercord-pin-dms-category-menu";
const MENU_TITLE: &str = "Pin DMs Category Menu";

/// # Safety
/// The header lends its live Window, App and pointer position.
pub(super) unsafe fn open(
    window: *mut c_void,
    app: *mut c_void,
    position: [f32; 2],
    header: trial::Header,
) -> bool {
    let Some(route) = menu::workspace_route_for_window(window) else {
        return false;
    };
    if menu::workspace_route() != Some(route) {
        return false;
    }
    unsafe {
        crate::context_menu::popup::open(
            window,
            app,
            route.owner.workspace,
            position,
            crate::context_menu::popup::Menu {
                id: MENU_ID,
                title: MENU_TITLE,
                fill: crate::context_menu::official::pin_dm_submenu_children,
            },
            trial::header_contributions(&header),
        )
    }
}
