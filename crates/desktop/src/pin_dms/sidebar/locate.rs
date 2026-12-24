//! Resolve the private list's existing layout pass, including the comparison
//! that precedes it. None of these sites is shared with the message list.
use serde::{Deserialize, Serialize};
use crate::{
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Site {
    addr: usize,
    pub target: usize,
    bytes: [u8; 5],
}

impl Site {
    fn new(s: &ReferenceScan<'_, '_>, f: usize, delta: usize) -> Option<Self> {
        let addr = f.checked_add(delta)?;
        Some(Self {
            addr,
            target: call(s, f, delta)?,
            bytes: s.read(addr, 5)?.try_into().ok()?,
        })
    }

    pub(super) fn attach(self, image: &Image<'static>, handler: usize) -> Result<(), String> {
        if image.read(self.addr, 5) != Some(&self.bytes[..])
            || crate::native_layout_read::call_at(image, self.addr) != Some(self.target)
        {
            return Err("Private list changed before attachment".into());
        }
        // SAFETY: startup holds the client suspended. The original targets are
        // published before any call is redirected, with the exact native ABI.
        if unsafe { image.hook_call(self.addr, &[], handler) }.map_err(|e| e.to_string())?
            != self.target
        {
            return Err("Unexpected private list owner".into());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sites {
    pub compare: Site,
    pub update: Site,
    pub append: Site,
    pub measure: Site,
    pub height: usize,
}

/// Exact bodies per Phoenix build. 2.0.102170 keeps every 101989 size and
/// call offset. Only relocated call and data displacements change these digests.
struct Profile {
    update: &'static str,
    order: &'static str,
    append: &'static str,
    make: &'static str,
    collect: &'static str,
    height: &'static str,
    height_leaf: &'static str,
    tail: &'static str,
    outer: &'static str,
    probe: &'static str,
}

const BUILDS: [Profile; 2] = [
    // 2.0.101989
    Profile {
        update: "09cd99f87f58fc3a66cf7a6e0f6fb489739e3767c61f1c4ed710e85d82595276",
        order: "3f838d41d7deabd3a23b50019e994cbeadb3f973051a6a04f8cefc9f5b60f6a9",
        append: "d3872706190b7a4fa90df48b4eb640e356e757148a69621d8ffdfa1ccd603ae4",
        make: "e94a1353ccbb643674433434903711b08314263972eff24d5abdb9a41890371a",
        collect: "4043101d1d35eef1bd59264b1748c6afe1bead61fb08360bee0ed45be0663f7c",
        height: "3aea2644ded3ea17d5288114c6d307c0e912e5441abf9113d43f36ee35893876",
        height_leaf: "6d07ef5a514df58b29c215a2a18825c69dc9623047a6a0d956c9f93c520054bf",
        tail: "f8db0ca65b871926251271ac5d5d366cd5707ff7dc98e36f72d152e7b8ddbb2a",
        outer: "1e56d9712870b06a07f7b2f0ec2e7644623801e3e9082ea6d0b1ad19a6e21081",
        probe: "7109a3cec84a3adf61e34cea4036d8884fd0e84e00d65eb8850b260d83a8f580",
    },
    // 2.0.102170
    Profile {
        update: "9c8ed4c227406fb26c1df3701c3a2a50bc72f50ad34935d45404aaf3140daebf",
        order: "e2545e3f412c8de4a41f2ec6570a9c8cf2e8c5a6240ef8132aacf0f05476dbbf",
        append: "493f014210a501353af1a19909fa15863994fb88d677fe8ea3ac12601a81ce81",
        make: "da0bdc5abfe8531545c654e51f60668de6e46ad3c470f3850fdad634b05dfce3",
        collect: "4b049cef719c0bb420807019660d318b96a731c6875d90f42fac8999613b59a8",
        height: "45a239037c3aa134fabb13c0a9c526ac74229c5150a6d2030e15e53616195018",
        height_leaf: "3366ff784eb3055ffdc78297ec8630482adf76c2fa2d3104c8b76de082c6d601",
        tail: "3014f552f0bdc65c87f461b5769a2ffe9ca254f1a9f0f964cdf911c4d766d559",
        outer: "bae5178289311fec00669d7dd7cd6177cacf73b6c12e2f7ba6bdec8a5124a3b9",
        probe: "ace110278f09617c2d4d461ee9e54b1211fc6ce62827342425772700c768401b",
    },
];

pub(super) fn find(s: &ReferenceScan<'_, '_>) -> Option<Sites> {
    let mut found = None;
    for label in s.find_bytes_iter(b"dm-spacer") {
        for r in s.code_refs(label..label.checked_add(1)?) {
            let f = r.function;
            if r.line.addr.checked_sub(f) != Some(0x4d4) {
                continue;
            }
            // The update body selects the build. Later bodies use the same profile.
            let profile = BUILDS
                .iter()
                .find(|profile| pinned(s, f, 0xbc5, profile.update).is_some())?;
            // The same selector supplies both the stock DM key batch and
            // the visible-row cache. Only the former gets a projected order.
            let order = pinned_call(
                s,
                f,
                0x374,
                0xbf,
                profile.order,
            )?;
            if call(s, f, 0x3b4)? != order || call(s, f, 0x5bd)? != order {
                return None;
            }
            pinned_call(
                s,
                f,
                0x388,
                0x8f,
                profile.append,
            )?;
            let make = pinned_call(
                s,
                f,
                0xa47,
                0x96,
                profile.make,
            )?;
            let collect = pinned_call(
                s,
                make,
                0x6a,
                0x15f,
                profile.collect,
            )?;
            let height = pinned_call(
                s,
                collect,
                0xcc,
                0x45,
                profile.height,
            )?;
            pinned_call(
                s,
                height,
                0x33,
                0x24,
                profile.height_leaf,
            )?;
            pinned_call(
                s,
                f,
                0xa86,
                0x29f,
                profile.tail,
            )?;
            for caller in s.code_refs(f..f.checked_add(1)?) {
                let outer = caller.function;
                if caller.line.addr.checked_sub(outer) != Some(0x117) || call(s, outer, 0x117)? != f
                {
                    continue;
                }
                pinned(
                    s,
                    outer,
                    0x31e,
                    profile.outer,
                )?;
                let probe = pinned_call(
                    s,
                    outer,
                    0xb7,
                    0x107,
                    profile.probe,
                )?;
                if call(s, outer, 0x12a)? != probe || found.is_some() {
                    return None;
                }
                found = Some(Sites {
                    compare: Site::new(s, outer, 0xb7)?,
                    update: Site::new(s, outer, 0x117)?,
                    append: Site::new(s, f, 0x388)?,
                    measure: Site::new(s, f, 0xa47)?,
                    height,
                });
            }
        }
    }
    found
}

