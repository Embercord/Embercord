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

pub(super) fn find(s: &ReferenceScan<'_, '_>) -> Option<Sites> {
    let mut found = None;
    for label in s.find_bytes_iter(b"dm-spacer") {
        for r in s.code_refs(label..label.checked_add(1)?) {
            let f = r.function;
            if r.line.addr.checked_sub(f) != Some(0x4d4) {
                continue;
            }
            pinned(
                s,
                f,
                0xbc5,
                "09cd99f87f58fc3a66cf7a6e0f6fb489739e3767c61f1c4ed710e85d82595276",
            )?;
            // The same selector supplies both the stock DM key batch and
            // the visible-row cache. Only the former gets a projected order.
            let order = pinned_call(
                s,
                f,
                0x374,
                0xbf,
                "3f838d41d7deabd3a23b50019e994cbeadb3f973051a6a04f8cefc9f5b60f6a9",
            )?;
            if call(s, f, 0x3b4)? != order || call(s, f, 0x5bd)? != order {
                return None;
            }
            pinned_call(
                s,
                f,
                0x388,
                0x8f,
                "d3872706190b7a4fa90df48b4eb640e356e757148a69621d8ffdfa1ccd603ae4",
            )?;
            let make = pinned_call(
                s,
                f,
                0xa47,
                0x96,
                "e94a1353ccbb643674433434903711b08314263972eff24d5abdb9a41890371a",
            )?;
            let collect = pinned_call(
                s,
                make,
                0x6a,
                0x15f,
                "4043101d1d35eef1bd59264b1748c6afe1bead61fb08360bee0ed45be0663f7c",
            )?;
            let height = pinned_call(
                s,
                collect,
                0xcc,
                0x45,
                "3aea2644ded3ea17d5288114c6d307c0e912e5441abf9113d43f36ee35893876",
            )?;
            pinned_call(
                s,
                height,
                0x33,
                0x24,
                "6d07ef5a514df58b29c215a2a18825c69dc9623047a6a0d956c9f93c520054bf",
            )?;
            pinned_call(
                s,
                f,
                0xa86,
                0x29f,
                "f8db0ca65b871926251271ac5d5d366cd5707ff7dc98e36f72d152e7b8ddbb2a",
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
                    "1e56d9712870b06a07f7b2f0ec2e7644623801e3e9082ea6d0b1ad19a6e21081",
                )?;
                let probe = pinned_call(
                    s,
                    outer,
                    0xb7,
                    0x107,
                    "7109a3cec84a3adf61e34cea4036d8884fd0e84e00d65eb8850b260d83a8f580",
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

