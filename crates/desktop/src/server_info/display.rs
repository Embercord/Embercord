//! Server Info body. All text originating in a guild or member belongs
//! to its element and is released on drop. Element IDs contain no user data.
use super::{
    ImageKind, Tab,
    art::{self, Pixels, Shape},
    native,
    panel::*,
};
use crate::{
    gpui::{
        self, RawDiv, RcFnVtbl, W_FULL, gpui_fraction, gpui_px, push_div as add, style_div as style,
    },
    input, native_ready_image,
};
use std::{
    cell::RefCell,
    ffi::c_void,
    ptr,
    rc::Rc,
    sync::{Arc, Weak},
};

type Frame = (Weak<Pixels>, Rc<native_ready_image::CachedImage>);
thread_local! {
    static IMAGES: RefCell<Vec<Frame>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn clear_images() {
    IMAGES.with_borrow_mut(Vec::clear);
}

// Allocation identity distinguishes frames, sizes and server changes without
// retaining private URLs. Weak keeps the key unique until the cache is cleared.
// The panel's decoded-art budget also bounds this set of native pixel copies.
fn frame(image: &Arc<Pixels>) -> Option<Rc<native_ready_image::CachedImage>> {
    let key = Arc::downgrade(image);
    let hit = IMAGES.with_borrow(|frames| {
        frames
            .iter()
            .find(|(k, _)| k.ptr_eq(&key))
            .map(|(_, value)| value.clone())
    });
    if hit.is_some() {
        return hit;
    }
    // SAFETY: only called from the UI render path for an owned decoder frame.
    let value = Rc::new(unsafe {
        native_ready_image::CachedImage::new(image.width, image.height, &image.bgra)?
    });
    IMAGES.with_borrow_mut(|frames| {
        frames.retain(|(k, _)| k.strong_count() != 0);
        frames.push((key, value.clone()));
    });
    Some(value)
}

static CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn clicked(
    key: *const u64,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: bind_click supplies a live u64 payload and scoped completed event.
        if key.is_null()
            || app.is_null()
            || window.is_null()
            || unsafe { input::completed_click(event) }.is_none()
        {
            return;
        }
        unsafe { input::stop_propagation(app) };
        native::fire(unsafe { key.read_unaligned() }, window, app);
    });
}
fn click(div: RawDiv, id: &str, key: u64) -> Option<RawDiv> {
    // Give each listener a fresh native Div. Child controls may already
    // own an ElementId and must retain it across the transfer.
    let wrapper = add(gpui::h_row(0.0, false)?, div);
    input::bind_click(wrapper, id, key, &CLICK)
}

fn text(label: &str, px: f32, weight: f32, lines: usize) -> Option<RawDiv> {
    let mut div = gpui::private_label(label, px)?;
    style(&mut div, |s| {
        s.font_weight(weight);
        s.line_clamp(lines);
        // The native TextBlock includes an empty subtitle for a short label.
        if lines == 1 || (label.len() < 28 && !label.contains('\n')) {
            s.length(s.at.size[1], gpui_px(23.0));
        }
    });
    Some(div)
}

pub(super) fn picture(image: &Arc<Pixels>) -> Option<RawDiv> {
    let mut div = gpui::h_row(0.0, false)?;
    style(&mut div, |s| {
        s.length(s.at.size[0], gpui_px(image.width as f32));
        s.length(s.at.size[1], gpui_px(image.height as f32));
        s.set(s.at.justify_content, 4);
    });
    // SAFETY: fresh unconsumed parent and an owned tightly packed BGRA frame.
    let ready = frame(image)?;
    unsafe { ready.append(&mut div) }.then_some(div)
}

pub(super) fn preview(image: &Arc<Pixels>) -> Option<RawDiv> {
    let mut row = gpui::h_row(0.0, false)?;
    style(&mut row, |s| {
        s.length(s.at.size[0], W_FULL);
        s.set(s.at.justify_content, 4);
    });
    Some(add(row, picture(image)?))
}

fn avatar(id: u64, url: Option<&str>, fallback: &str, side: usize) -> Option<RawDiv> {
    if let Some(image) = url.and_then(|url| art::pixels(id, url, Shape::Circle(side)))
        && let Some(div) = picture(&image)
    {
        return Some(div);
    }
    let mut frame = gpui::h_row(0.0, false)?;
    style(&mut frame, |s| {
        s.lengths(&s.at.size, gpui_px(side as f32));
        s.set(s.at.justify_content, 4);
        s.solid_background([0.63, 0.22, 0.49, 0.23]);
    });
    if fallback.is_empty() {
        return Some(frame);
    }
    Some(add(
        frame,
        text(fallback, if side >= 40 { 14.0 } else { 10.0 }, 600.0, 1)?,
    ))
}
fn header(id: u64, v: &View, token: &mut impl FnMut(ActionKind) -> u64) -> Option<RawDiv> {
    let mut icon = avatar(id, v.icon.as_deref(), &v.acronym, 48)?;
    if v.icon.is_some() {
        icon = click(
            icon,
            "ec-si-icon",
            token(ActionKind::Image(ImageKind::GuildIcon)),
        )?
    }
    let mut name = add(gpui::v_stack(3.0)?, text(&v.name, 20.0, 650.0, 2)?);
    if let Some(d) = &v.description {
        name = add(name, text(d, 14.0, 400.0, 3)?)
    }
    style(&mut name, |s| s.length(s.at.size[0], gpui_fraction(0.88)));
    Some(add(add(gpui::h_row(12.0, false)?, icon), name))
}

fn tabs(v: &View, token: &mut impl FnMut(ActionKind) -> u64) -> Option<RawDiv> {
    let mut bar = gpui::h_row(40.0, false)?;
    style(&mut bar, |s| {
        s.length(s.at.border_widths[2], gpui_px(1.0));
        s.hsla(s.at.border_color, [0.62, 0.05, 0.55, 0.24]);
    });
    for (index, tab) in Tab::ORDER.into_iter().enumerate() {
        let selected = tab == v.selected;
        let mut item = text(
            &v.labels[index],
            14.0,
            if selected { 650.0 } else { 500.0 },
            1,
        )?;
        style(&mut item, |s| {
            s.length(s.at.size[1], gpui_px(37.0));
            s.length(s.at.padding[0], gpui_px(5.0));
            s.length(s.at.padding[2], gpui_px(10.0));
            s.length(s.at.border_widths[2], gpui_px(2.0));
            s.hsla(
                s.at.border_color,
                [0.63, 0.91, 0.70, if selected { 1.0 } else { 0.0 }],
            );
        });
        if !selected {
            item = click(
                item,
                [
                    "ec-si-info",
                    "ec-si-friends",
                    "ec-si-blocked",
                    "ec-si-ignored",
                ][index],
                token(ActionKind::Tab(tab)),
            )?;
        }
        bar = add(bar, item);
    }
    Some(bar)
}

fn details(id: u64, info: &Info, token: &mut impl FnMut(ActionKind) -> u64) -> Option<RawDiv> {
    let mut grid = gpui::v_stack(16.0)?;
    for (r, fields) in info.fields.chunks(3).enumerate() {
        let mut row = gpui::h_row(16.0, false)?;
        for (c, (name, value)) in fields.iter().enumerate() {
            let mut field = gpui::v_stack(4.0)?;
            style(&mut field, |s| s.length(s.at.size[0], gpui_fraction(0.313)));
            field = add(field, text(name, 14.0, 650.0, 1)?);
            let mut val = text(value, 14.0, 400.0, 2)?;
            if r == 0
                && c == 0
                && let Some(user) = info.owner
            {
                let mut owner = gpui::h_row(6.0, false)?;
                if info.avatar.is_some() {
                    let icon = avatar(id, info.avatar.as_deref(), "", 20)?;
                    owner = add(
                        owner,
                        click(
                            icon,
                            "ec-si-avatar",
                            token(ActionKind::Image(ImageKind::OwnerAvatar)),
                        )?,
                    );
                }
                owner = add(
                    owner,
                    click(val, "ec-si-owner", token(ActionKind::Profile(user)))?,
                );
                val = owner;
            }
            row = add(row, add(field, val));
        }
        grid = add(grid, row);
    }
    Some(grid)
}

fn status_text(raw: &str) -> &str {
    match raw {
        "dnd" => "Do Not Disturb",
        "online" => "Online",
        "idle" => "Idle",
        "offline" => "Offline",
        _ => raw,
    }
}

fn relationships(
    id: u64,
    page: &Page,
    token: &mut impl FnMut(ActionKind) -> u64,
) -> Option<RawDiv> {
    let mut list = gpui::v_stack(10.0)?;
    const NAMES: [&str; PAGE] = [
        "ec-si-0", "ec-si-1", "ec-si-2", "ec-si-3", "ec-si-4", "ec-si-5", "ec-si-6", "ec-si-7",
    ];
    if page.total == 0 {
        return gpui::label("No matching members in this server.", 14.0);
    }
    for (index, user) in page.rows.iter().enumerate() {
        let mut row = gpui::h_row(10.0, true)?;
        let icon = avatar(id, user.avatar.as_deref(), "", 32)?;
        let mut identity = match &user.username {
            Some(handle) => gpui::private_text_block(&user.name, &format!("@{handle}"))?,
            None => text(&user.name, 14.0, 550.0, 1)?,
        };
        style(&mut identity, |s| {
            s.length(s.at.min_size[0], gpui_px(0.0));
            s.length(s.at.size[1], gpui_px(42.0));
            crate::native_controls::wrap_text(s, true);
        });
        let mut left = add(add(gpui::h_row(10.0, false)?, icon), identity);
        style(&mut left, |s| {
            s.length(s.at.min_size[0], gpui_px(0.0));
            s.length(s.at.size[0], gpui_fraction(0.78));
        });
        row = add(
            add(row, left),
            text(status_text(&user.status), 13.0, 450.0, 1)?,
        );
        style(&mut row, |s| s.length(s.at.size[0], W_FULL));
        let mut target = click(row, NAMES[index], token(ActionKind::Profile(user.id)))?;
        style(&mut target, |s| s.length(s.at.size[0], W_FULL));
        list = add(list, target);
    }
    if page.total > PAGE {
        let mut controls = gpui::h_row(16.0, true)?;
        if page.first > 0 {
            controls = add(
                controls,
                click(
                    gpui::label("Previous", 14.0)?,
                    "ec-si-prev",
                    token(ActionKind::Previous),
                )?,
            )
        }
        controls = add(
            controls,
            text(
                &format!(
                    "{}–{} of {}",
                    page.first + 1,
                    page.first + page.rows.len(),
                    page.total
                ),
                13.0,
                500.0,
                1,
            )?,
        );
        if page.first + PAGE < page.total {
            controls = add(
                controls,
                click(
                    gpui::label("Next", 14.0)?,
                    "ec-si-next",
                    token(ActionKind::Next),
                )?,
            )
        }
        list = add(list, controls);
    }
    Some(list)
}
pub(super) fn body(id: u64, v: &View, mut token: impl FnMut(ActionKind) -> u64) -> Option<RawDiv> {
    let mut body = gpui::v_stack(16.0)?;
    style(&mut body, |s| s.length(s.at.size[0], W_FULL));
    body = add(body, header(id, v, &mut token)?);
    if let Some(pixels) = v
        .info
        .as_ref()
        .and_then(|info| info.banner.as_ref())
        .map(String::as_str)
        .and_then(|url| art::pixels(id, url, Shape::Cover(904, 334)))
        && let Some(banner) = picture(&pixels)
    {
        body = add(
            body,
            click(
                banner,
                "ec-si-banner",
                token(ActionKind::Image(ImageKind::Banner)),
            )?,
        );
    }
    body = add(body, tabs(v, &mut token)?);
    let content = if let Some(info) = &v.info {
        details(id, info, &mut token)?
    } else if let Some(page) = &v.page {
        relationships(id, page, &mut token)?
    } else {
        gpui::label("Member list unavailable.", 14.0)?
    };
    Some(add(body, content))
}

pub(super) fn member(id: u64, person: &Member) -> Option<RawDiv> {
    let mut body = gpui::v_stack(12.0)?;
    let icon = avatar(id, person.avatar.as_deref(), "", 80)?;
    body = add(body, icon);
    body = add(body, text(&person.name, 20.0, 650.0, 2)?);
    if let Some(handle) = &person.username {
        body = add(body, text(&format!("@{handle}"), 14.0, 450.0, 1)?);
    }
    body = add(body, text(&person.guild, 14.0, 500.0, 2)?);
    Some(add(
        body,
        text(status_text(&person.detail), 14.0, 400.0, 1)?,
    ))
}
