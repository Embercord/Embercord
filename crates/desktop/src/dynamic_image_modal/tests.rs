use super::*;

const SERVER_INFO: Parent = Parent {
    window: 10,
    generation: 1,
};
const REPLACEMENT_PARENT: Parent = Parent {
    window: 10,
    generation: 2,
};

#[derive(Default)]
struct ViewerStandIn {
    current: Option<OpenImage<String>>,
    displayed: Option<Dimensions>,
    returned_to: Vec<Parent>,
}

impl ViewerStandIn {
    fn open_owned(&mut self, open: OpenImage<String>) {
        assert_eq!(
            open.replaces.as_ref(),
            self.current.as_ref().map(|viewer| &viewer.ticket)
        );
        self.displayed = match open.image.size {
            RequestedSize::Exact(size) => Some(size),
            RequestedSize::Width(_) | RequestedSize::Height(_) => None,
        };
        self.current = Some(open);
    }

    fn image_ready(
        &mut self,
        service: &mut DynamicImageModal,
        ticket: &Ticket,
        intrinsic: Dimensions,
    ) {
        if let Some(size) = service.image_ready(ticket, intrinsic) {
            assert!(
                self.current
                    .as_ref()
                    .is_some_and(|viewer| &viewer.ticket == ticket)
            );
            self.displayed = Some(size);
        }
    }

    fn close(&mut self, service: &mut DynamicImageModal, ticket: &Ticket) {
        if let Some(parent) = service.image_closed(ticket) {
            assert!(
                self.current
                    .as_ref()
                    .is_some_and(|viewer| &viewer.ticket == ticket)
            );
            self.current = None;
            self.displayed = None;
            self.returned_to.push(parent);
        }
    }
}

fn size(width: u32, height: u32) -> Dimensions {
    Dimensions::new(width, height).unwrap()
}

fn banner() -> ImageItem<String> {
    ImageItem {
        source: String::from("fixture-banner"),
        original: None,
        size: RequestedSize::new(Some(1024), None).unwrap(),
    }
}

fn square_image(source: &str, original: Option<&str>) -> ImageItem<String> {
    ImageItem {
        source: String::from(source),
        original: original.map(String::from),
        size: RequestedSize::new(Some(512), Some(512)).unwrap(),
    }
}

#[test]
fn server_info_banner_waits_for_intrinsic_aspect_and_returns_to_its_opener() {
    let mut service = DynamicImageModal::default();
    let mut viewer = ViewerStandIn::default();
    assert!(service.open(SERVER_INFO, banner()).is_none());

    assert_eq!(service.mount_parent(SERVER_INFO), None);
    let open = service.open(SERVER_INFO, banner()).unwrap();
    let ticket = open.ticket.clone();
    viewer.open_owned(open);
    let open = viewer.current.as_ref().unwrap();
    assert_eq!(open.image.original_source(), "fixture-banner");
    assert_eq!(viewer.displayed, None);

    viewer.image_ready(&mut service, &ticket, size(2400, 600));
    assert_eq!(viewer.displayed, Some(size(1024, 256)));
    viewer.image_ready(&mut service, &ticket, size(640, 480));
    assert_eq!(viewer.displayed, Some(size(1024, 256)));
    viewer.close(&mut service, &ticket);
    viewer.close(&mut service, &ticket);
    assert_eq!(viewer.returned_to, [SERVER_INFO]);
    assert!(viewer.current.is_none());
}

#[test]
fn server_info_icon_and_owner_avatar_keep_their_explicit_dimensions() {
    let mut service = DynamicImageModal::default();
    let mut viewer = ViewerStandIn::default();
    service.mount_parent(SERVER_INFO);

    for source in ["fixture-icon", "fixture-owner-avatar"] {
        let open = service
            .open(SERVER_INFO, square_image(source, Some("fixture-original")))
            .unwrap();
        let ticket = open.ticket.clone();
        assert_eq!(open.image.source, source);
        assert_eq!(open.image.original_source(), "fixture-original");
        viewer.open_owned(open);
        assert_eq!(viewer.displayed, Some(size(512, 512)));
        viewer.image_ready(&mut service, &ticket, size(32, 16));
        assert_eq!(viewer.displayed, Some(size(512, 512)));
        viewer.close(&mut service, &ticket);
    }
    assert_eq!(viewer.returned_to, [SERVER_INFO, SERVER_INFO]);
}

#[test]
fn a_new_child_ignores_close_and_size_events_for_the_previous_child() {
    let mut service = DynamicImageModal::default();
    let mut viewer = ViewerStandIn::default();
    service.mount_parent(SERVER_INFO);
    let first = service.open(SERVER_INFO, banner()).unwrap();
    let previous = first.ticket.clone();
    viewer.open_owned(first);

    let second = service.open(SERVER_INFO, banner()).unwrap();
    let current = second.ticket.clone();
    assert_ne!(current, previous);
    viewer.open_owned(second);
    viewer.image_ready(&mut service, &previous, size(512, 512));
    viewer.close(&mut service, &previous);
    assert_eq!(viewer.displayed, None);
    assert!(viewer.returned_to.is_empty());

    viewer.image_ready(&mut service, &current, size(1000, 400));
    assert_eq!(viewer.displayed, Some(size(1024, 410)));
    viewer.close(&mut service, &current);
    assert_eq!(viewer.returned_to, [SERVER_INFO]);
}

#[test]
fn a_restarted_service_with_the_same_parent_rejects_late_size_and_close() {
    let old = {
        let mut service = DynamicImageModal::default();
        service.mount_parent(SERVER_INFO);
        service.open(SERVER_INFO, banner()).unwrap().ticket
    };
    let mut service = DynamicImageModal::default();
    let mut viewer = ViewerStandIn::default();
    assert!(service.can_mount_parent(SERVER_INFO));
    service.mount_parent(SERVER_INFO);
    let open = service.open(SERVER_INFO, banner()).unwrap();
    let current = open.ticket.clone();
    viewer.open_owned(open);
    assert_ne!(old, current);

    viewer.image_ready(&mut service, &old, size(512, 512));
    viewer.close(&mut service, &old);
    assert_eq!(viewer.displayed, None);
    assert!(viewer.returned_to.is_empty());
    assert_eq!(
        viewer.current.as_ref().map(|viewer| &viewer.ticket),
        Some(&current)
    );

    viewer.image_ready(&mut service, &current, size(2048, 512));
    assert_eq!(viewer.displayed, Some(size(1024, 256)));
    viewer.close(&mut service, &current);
    assert_eq!(viewer.returned_to, [SERVER_INFO]);
}

#[test]
fn parent_replacement_and_stale_unmount_preserve_the_current_opener() {
    let mut service = DynamicImageModal::default();
    service.mount_parent(SERVER_INFO);
    let old = service.open(SERVER_INFO, banner()).unwrap().ticket;
    assert_eq!(service.mount_parent(REPLACEMENT_PARENT), Some(old.clone()));
    for invalid in [
        SERVER_INFO,
        Parent {
            window: 0,
            ..REPLACEMENT_PARENT
        },
        Parent {
            generation: 0,
            ..REPLACEMENT_PARENT
        },
    ] {
        assert!(!service.can_mount_parent(invalid));
        assert_eq!(service.mount_parent(invalid), None);
        assert!(service.open(invalid, banner()).is_none());
    }
    assert_eq!(service.unmount_parent(SERVER_INFO), None);
    assert!(service.open(SERVER_INFO, banner()).is_none());
    assert_eq!(service.image_ready(&old, size(1280, 720)), None);
    assert_eq!(service.image_closed(&old), None);

    let open = service.open(REPLACEMENT_PARENT, banner()).unwrap();
    assert_eq!(open.replaces, None);
    assert_eq!(service.image_closed(&open.ticket), Some(REPLACEMENT_PARENT));
    let open = service.open(REPLACEMENT_PARENT, banner()).unwrap();
    assert_eq!(
        service.unmount_parent(REPLACEMENT_PARENT),
        Some(open.ticket.clone())
    );
    assert_eq!(service.image_closed(&open.ticket), None);
    assert!(service.open(REPLACEMENT_PARENT, banner()).is_none());
    assert!(!service.can_mount_parent(REPLACEMENT_PARENT));
    assert_eq!(service.mount_parent(REPLACEMENT_PARENT), None);
    assert!(service.open(REPLACEMENT_PARENT, banner()).is_none());
}

#[test]
fn height_only_zero_and_out_of_range_sizes_are_handled() {
    let mut service = DynamicImageModal::default();
    service.mount_parent(SERVER_INFO);
    assert_eq!(RequestedSize::new(None, Some(0)), None);
    assert_eq!(Dimensions::new(0, 200), None);
    let mut image = banner();
    image.size = RequestedSize::new(Some(0), Some(200)).unwrap();
    let open = service.open(SERVER_INFO, image).unwrap();
    assert_eq!(
        open.image.size,
        RequestedSize::Height(NonZeroU32::new(200).unwrap())
    );
    assert_eq!(service.image_ready(&open.ticket, size(u32::MAX, 1)), None);
    assert_eq!(
        service.image_ready(&open.ticket, size(1440, 1080)),
        Some(size(267, 200))
    );

    let open = service.open(SERVER_INFO, banner()).unwrap();
    assert_eq!(
        service.image_ready(&open.ticket, size(u32::MAX, 1)),
        Some(size(1024, 1))
    );
}

#[test]
fn a_ticket_from_another_window_cannot_resize_or_close_this_child() {
    let mut service = DynamicImageModal::default();
    let mut other_service = DynamicImageModal::default();
    let other_parent = Parent {
        window: 20,
        generation: SERVER_INFO.generation,
    };
    service.mount_parent(SERVER_INFO);
    other_service.mount_parent(other_parent);
    let open = service.open(SERVER_INFO, banner()).unwrap();
    let unrelated = other_service.open(other_parent, banner()).unwrap();
    assert_eq!(
        service.image_ready(&unrelated.ticket, size(1024, 200)),
        None
    );
    assert_eq!(service.image_closed(&unrelated.ticket), None);
    assert_eq!(
        service.image_ready(&open.ticket, size(1024, 200)),
        Some(size(1024, 200))
    );
    assert_eq!(service.image_closed(&open.ticket), Some(SERVER_INFO));
}
