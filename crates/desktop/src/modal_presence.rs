//! Diagnostic composition only. Current native Layers and Window scope do not prove source-global
//! modal-store coverage or provider priority, and this module publishes no insertion capability.
use crate::{
    message_actions::ComposerFacts, modal_layers, modal_workspace, reference_scan::ReferenceScan,
    window_scope, workspace_route,
};
use std::ffi::c_void;

pub(crate) struct Prepared {
    layers: Result<modal_layers::Prepared, String>,
    workspace: Result<modal_workspace::Prepared, String>,
    window: Result<window_scope::Prepared, String>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Snapshot {
    pub local: Option<modal_layers::Snapshot>,
    pub window: Option<window_scope::Snapshot>,
    pub workspace_read_ok: bool,
    pub workspace_owner_count: Option<usize>,
    pub workspace_owners_match: Option<bool>,
    pub pending_count: Option<usize>,
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    entities: ComposerFacts,
    window_id: usize,
) -> Prepared {
    let layers = modal_layers::prepare(scan, entities);
    let workspace = layers
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|p| modal_workspace::prepare(scan, p.metadata(), entities));
    let window = window_scope::prepare(scan, window_id);
    Prepared {
        layers,
        workspace,
        window,
    }
}
pub(crate) fn capabilities(s: &Prepared) -> serde_json::Value {
    serde_json::json!({
        "local_layers_available":s.layers.is_ok(),
        "local_layers_error":s.layers.as_ref().err(),
        "workspace_layers_available":s.workspace.is_ok(),
        "workspace_layers_error":s.workspace.as_ref().err(),
        "window_scope_available":s.window.is_ok(),
        "window_scope_error":s.window.as_ref().err(),
        "source_global_modal_coverage":false,
    })
}
pub(crate) fn layers_metadata(s: &Prepared) -> Option<&crate::modal_layers_locators::Metadata> {
    s.layers.as_ref().ok().map(|layers| layers.metadata())
}
pub(crate) fn window_metadata(s: &Prepared) -> Option<window_scope::Prepared> {
    s.window.as_ref().ok().copied()
}
/// # Safety
/// Same UI-thread current Window/App and native map-scope requirements as the shared projections.
/// All independently retained owners drop before returning capability scalars; no identity is saved.
pub(crate) unsafe fn observe(s: &Prepared, window: *mut c_void, app: *mut c_void) -> Snapshot {
    let mut snapshot = Snapshot {
        local: None,
        window: s
            .window
            .as_ref()
            .ok()
            .and_then(|p| unsafe { window_scope::observe(p, window, app).ok() }),
        workspace_read_ok: false,
        workspace_owner_count: None,
        workspace_owners_match: None,
        pending_count: None,
    };
    let Some(prepared) = s.layers.as_ref().ok() else {
        return snapshot;
    };
    let Ok(local) = (unsafe { modal_layers::project(prepared, window, app) }) else {
        return snapshot;
    };
    snapshot.local = Some(local.snapshot);
    if let Ok(workspace) = &s.workspace
        && let Ok(workspace) = unsafe { modal_workspace::project(workspace, window, app) }
    {
        snapshot.workspace_read_ok = true;
        snapshot.workspace_owner_count = Some(workspace.owners.len());
        snapshot.pending_count = Some(workspace.pending_count);
        let mut matches = true;
        for owner in &workspace.owners {
            if unsafe {
                workspace_route::with_typed_entity(
                    owner,
                    app,
                    prepared.metadata().layers_type,
                    |_, _| Ok(()),
                )
            }
            .is_err()
            {
                snapshot.workspace_read_ok = false;
                return snapshot;
            }
            matches &= local.owner.as_ref().is_some_and(|canonical| {
                let a = canonical.as_raw();
                let b = owner.as_raw();
                a.lo == b.lo && a.hi == b.hi && a.rest == b.rest
            });
        }
        snapshot.workspace_owners_match = Some(matches);
    }
    snapshot
}

/// Read-only census for a future verified quiescent-effect callback. No runtime caller is attached.
/// Every registered Window must be owned/readable, and all its current routing owners must match
/// its unique Root Layers. Source-global coverage is still unproved; this is never an inserter.
/// # Safety
/// Same exclusive current App/quiescent-boundary requirements as with_registered_windows().
pub(crate) unsafe fn collect_quiescent(
    s: &Prepared,
    app: *mut c_void,
) -> Result<Vec<Snapshot>, String> {
    let window = s
        .window
        .as_ref()
        .map_err(|_| "Native modal census Window metadata unavailable")?;
    unsafe {
        window_scope::with_registered_windows(window, app, |window| {
            let snapshot = observe(s, window, app);
            if snapshot.local.is_none() {
                return Err("Native modal census local Layers read unavailable".into());
            }
            if snapshot.local.is_some_and(|local| !local.layers_present) {
                return Err("Native modal census Root Layers absent".into());
            }
            if snapshot.window.is_none() {
                return Err("Native modal census Window scope unavailable".into());
            }
            if !snapshot.workspace_read_ok {
                return Err("Native modal census Workspace read unavailable".into());
            }
            if snapshot.workspace_owners_match != Some(true) {
                return Err("Native modal census routing owners differ from Root".into());
            }
            if snapshot.pending_count != Some(0) {
                return Err("Native modal census pending opens unavailable".into());
            }
            Ok(snapshot)
        })
    }
}
