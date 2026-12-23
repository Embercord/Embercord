//! Read-only live message membership and delivery proof. No hooks or account actions.
use phoenix_hook::{
    image::Image,
    pattern::Pattern,
    x86::{self, Line},
};

#[derive(Debug)]
pub struct Symbols {
    pub lookup: usize,
    pub status: usize,
    pub message_id: usize,
    pub channel_id: usize,
    pub evidence: Evidence,
}
#[derive(Debug)]
pub struct Evidence {
    pub table: usize,
    pub create: usize,
    pub delete: usize,
    pub create_core: usize,
    pub delete_core: usize,
    pub ring_remove: usize,
    pub pending_mapper: usize,
    pub error_writer: usize,
    pub restore: usize,
    pub action_state: usize,
    pub status_scan: usize,
    pub error_wrapper: usize,
}
fn body(image: &Image<'_>, f: usize) -> Option<Vec<Line>> {
    if let Some((a, b)) = image.function_bounds(f) {
        return Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX));
    }
    // Rust omits unwind entries for this bounded leaf tuple scan. Only an already decoded direct
    // call target may reach this path; stop at its first return, then validate its full data flow.
    let mut lines = x86::disasm(image.read(f, 0x100)?, f, usize::MAX);
    let end = lines.iter().position(|l| l.text == "ret")?;
    lines.truncate(end + 1);
    Some(lines)
}
fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|l| l.text == text)
}
fn immutable_lookup(lines: &[Line]) -> bool {
    // This verified native getter homes arguments only on RSP; RBP is reused as a hash index.
    // Reject any other explicit memory write, including a swapped mutable/cache-touch accessor.
    !lines.iter().any(|l| {
        let Some((op, args)) = l.text.split_once(' ') else {
            return false;
        };
        let destination = args.split(',').next().unwrap_or_default();
        (op.starts_with("mov")
            || op.starts_with("set")
            || matches!(
                op,
                "inc" | "dec" | "add" | "sub" | "and" | "or" | "xor" | "xchg" | "cmpxchg"
            ))
            && destination.contains('[')
            && !destination.contains("[rsp")
    })
}
fn calls(image: &Image<'_>, lines: &[Line]) -> Vec<usize> {
    let mut v = lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .filter(|&f| image.is_code(f))
        .collect::<Vec<_>>();
    v.sort_unstable();
    v.dedup();
    v
}
fn disp(text: &str, base: &str) -> Option<usize> {
    usize::from_str_radix(
        text.split_once(&format!("[{base}+"))?
            .1
            .split(']')
            .next()?
            .trim_end_matches('h'),
        16,
    )
    .ok()
}
fn one(values: Vec<usize>, name: &str) -> Result<usize, String> {
    let mut values = values;
    values.sort_unstable();
    values.dedup();
    if let [f] = values.as_slice() {
        Ok(*f)
    } else {
        Err(format!(
            "live message {name} has {} candidates",
            values.len()
        ))
    }
}
fn event_table(image: &Image<'_>) -> Result<(usize, usize, usize), String> {
    const NAMES: &[u8] = b"MESSAGE_CREATEMESSAGE_DELETEMESSAGE_DELETE_BULKMESSAGE_UPDATE";
    let mut found = Vec::new();
    for names in image.find_bytes(NAMES) {
        for at in image.find_bytes(&names.to_le_bytes()) {
            let expected = [
                (names, 14),
                (names + 14, 14),
                (names + 28, 19),
                (names + 47, 14),
            ];
            if expected.iter().enumerate().all(|(i, (s, n))| {
                image.read_usize(at + i * 24) == Some(*s)
                    && image.read_usize(at + i * 24 + 8) == Some(*n)
            }) {
                let f = (0..4)
                    .map(|i| image.read_usize(at + i * 24 + 16))
                    .collect::<Option<Vec<_>>>();
                if let Some(f) = f
                    && f.iter().all(|&p| image.is_function(p))
                    && f[1] == f[2]
                    && f[0] != f[1]
                    && f[3] != f[1]
                {
                    found.push((at, f[0], f[1]));
                } else {
                    return Err("native messages event handlers are invalid".into());
                }
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    let Some(f) = found.first() else {
        return Err("native messages event table is ambiguous".into());
    };
    if found.iter().any(|x| x.1 != f.1 || x.2 != f.2) {
        return Err("native messages event table copies disagree".into());
    }
    Ok(*f)
}
fn native_clone(image: &Image<'_>, fresh: usize) -> Result<usize, String> {
    let f = body(image, fresh).ok_or("rendered snapshot getter unavailable")?;
    let inner = f
        .iter()
        .rev()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or("snapshot getter forwarding missing")?;
    let b = body(image, inner).ok_or("snapshot getter body unavailable")?;
    if !has(&b, "mov qword ptr [rsi],2") || !has(&b, "add rdx,10h") {
        return Err("snapshot Message clone ABI changed".into());
    }
    b.iter()
        .rev()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or("native Message clone unavailable".into())
}
fn source_location(image: &Image<'_>, lines: &[Line], suffix: &[u8]) -> bool {
    lines.iter().filter_map(|l| l.target).any(|at| {
        let (Some(path), Some(len)) = (image.read_usize(at), image.read_usize(at + 8)) else {
            return false;
        };
        len < 512 && image.read(path, len).is_some_and(|s| s.ends_with(suffix))
    })
}
pub fn locate(image: &Image<'_>, flags: usize, fresh: usize) -> Result<Symbols, String> {
    locate_scanned(
        &crate::reference_scan::ReferenceScan::legacy(image),
        flags,
        fresh,
    )
}
pub fn locate_scanned(
    image: &crate::reference_scan::ReferenceScan<'_, '_>,
    flags: usize,
    fresh: usize,
) -> Result<Symbols, String> {
    let (table, create, delete) = event_table(image)?;
    let c = body(image, create).ok_or("message create body missing")?;
    let lookup = one(
        calls(image, &c)
            .into_iter()
            .filter(|&f| {
                body(image, f).is_some_and(|l| {
                    has(&l, "mov rsi,r8")
                        && has(&l, "add rcx,10h")
                        && has(&l, "mov rax,rcx")
                        && has(&l, "xor ecx,ecx")
                        && l.iter()
                            .any(|l| l.text.starts_with("cmp [rcx+") && l.text.ends_with("],rsi"))
                        && immutable_lookup(&l)
                        && calls(image, &l).len() == 3
                        && !l.iter().any(|l| {
                            l.text.starts_with("mov byte ptr [rdi-") || l.text.starts_with("lock ")
                        })
                })
            })
            .collect(),
        "immutable lookup",
    )?;
    let l = body(image, lookup).unwrap();
    let arc_id = l
        .iter()
        .find(|l| l.text.starts_with("cmp [rcx+") && l.text.ends_with("],rsi"))
        .and_then(|l| disp(&l.text, "rcx"))
        .ok_or("live Message ID missing")?;
    let message_id = arc_id
        .checked_sub(16)
        .ok_or("live Message Arc header invalid")?;
    let p = body(image, flags).ok_or("message policy body missing")?;
    let status = one(
        calls(image, &p)
            .into_iter()
            .filter(|&f| {
                body(image, f).is_some_and(|l| {
                    has(&l, "mov al,[rax+8]")
                        && has(&l, "xor eax,eax")
                        && has(&l, "mov rsi,rdx")
                        && l.iter().any(|l| l.text.starts_with("lea rbx,[rdx+"))
                })
            })
            .collect(),
        "delivery getter",
    )?;
    let s = body(image, status).unwrap();
    let channel_id = s
        .iter()
        .find(|l| l.text.starts_with("lea rbx,[rdx+"))
        .and_then(|l| disp(&l.text, "rdx"))
        .ok_or("delivery Message channel ID missing")?;
    if channel_id != message_id + 8 {
        return Err("delivery/live Message identity disagrees".into());
    }
    let map = l
        .iter()
        .find(|l| l.text.starts_with("mov rbx,[r14+"))
        .and_then(|l| disp(&l.text, "r14"))
        .ok_or("live channel map missing")?;
    if !has(&s, &format!("mov r12,[rdi+0{map:X}h]")) {
        return Err("delivery/live channel maps disagree".into());
    }
    let find = *calls(image, &s)
        .iter()
        .find(|&&f| {
            body(image, f).is_some_and(|v| {
                has(&v, "add rcx,10h")
                    && has(&v, "mov [rax],rdx")
                    && has(&v, "mov rsi,rcx")
                    && v.iter().any(|l| l.text.starts_with("test rax,rax"))
                    && v.iter().filter(|l| l.text.starts_with("call ")).count() == 2
            })
        })
        .ok_or("delivery pair lookup missing")?;
    let find_body = body(image, find).unwrap();
    let scan = *calls(image, &find_body)
        .first()
        .ok_or("delivery pair scan missing")?;
    let scan_body = body(image, scan).ok_or("delivery pair scan unavailable")?;
    if !has(&scan_body, &format!("mov r10,[r10+{arc_id:X}h]"))
        || !has(&scan_body, &format!("cmp r10,[rdx+{message_id:X}h]"))
        || !has(&scan_body, "add r8,0FFFFFFFFFFFFFFF0h")
    {
        return Err("delivery/live ring identity or stride disagrees".into());
    }
    let d = body(image, delete).ok_or("message delete body missing")?;
    let delete_core = one(
        calls(image, &d)
            .into_iter()
            .filter(|&f| {
                body(image, f).is_some_and(|v| {
                    v.iter().any(|l| {
                        l.text.starts_with("mov qword ptr [rbp+") && l.text.ends_with(",5")
                    }) && has(&v, &format!("cmp [r10+{arc_id:X}h],rsi"))
                        && has(&v, &format!("cmp [rdx+{arc_id:X}h],rsi"))
                })
            })
            .collect(),
        "delete core",
    )?;
    let dc = body(image, delete_core).unwrap();
    let ring_remove = one(
        calls(image, &dc)
            .into_iter()
            .filter(|&f| {
                body(image, f).is_some_and(|v| {
                    has(&v, "lock dec qword ptr [rdi]")
                        && has(&v, "dec rbx")
                        && has(&v, "mov [rsi+240h],rbx")
                        && has(&v, &format!("cmp [r10+{arc_id:X}h],rdi"))
                })
            })
            .collect(),
        "delete ring removal",
    )?;
    let create_core = one(
        calls(image, &c)
            .into_iter()
            .filter(|&f| {
                body(image, f).is_some_and(|v| {
                    v.iter()
                        .filter(|l| l.text == "mov byte ptr [rbp+248h],0")
                        .count()
                        == 2
                        && has(&v, "mov [rdx+8],cl")
                        && has(&v, "movzx ecx,byte ptr [rbp+248h]")
                        && has(&v, &format!("cmp [r9+{arc_id:X}h],r15"))
                })
            })
            .collect(),
        "sent insertion",
    )?;
    let clone = native_clone(image, fresh)?;
    let pattern = Pattern::new("80 B8 ?? ?? ?? ?? 02 0F 94 C3 FE C3");
    let pending_mapper = one(
        image
            .scan(pattern)
            .into_iter()
            .filter_map(|a| image.function_bounds(a).map(|b| b.0))
            .filter(|&f| {
                body(image, f).is_some_and(|v| {
                    calls(image, &v).contains(&clone)
                        && has(&v, "mov [rbp+4F0h],bl")
                        && has(&v, "mov qword ptr [rsp+20h],2A8h")
                })
            })
            .collect(),
        "pending delivery mapper",
    )?;
    let m = body(image, pending_mapper).unwrap();
    let state_at = m
        .iter()
        .position(|l| l.text.starts_with("cmp byte ptr [rax+") && l.text.ends_with(",2"))
        .ok_or("pending state comparison missing")?;
    let action_state =
        disp(&m[state_at].text, "rax").ok_or("pending action state field missing")?;
    if m.get(state_at + 1).is_none_or(|l| l.text != "sete bl")
        || m.get(state_at + 2).is_none_or(|l| l.text != "inc bl")
    {
        return Err("pending delivery discriminants changed".into());
    }
    let bytes = (action_state as u32)
        .to_le_bytes()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let pattern = Pattern::new(Box::leak(
        format!("41 C6 84 24 {bytes} 02").into_boxed_str(),
    ));
    let writers = image
        .scan(pattern)
        .into_iter()
        .filter_map(|a| image.function_bounds(a).map(|b| b.0))
        .collect::<std::collections::BTreeSet<_>>();
    let mut errors = Vec::new();
    for error_writer in writers {
        let w = body(image, error_writer).unwrap();
        if !has(&w, &format!("mov byte ptr [r12+{action_state:X}h],2")) {
            continue;
        }
        for restore in calls(image, &w) {
            let Some(r) = body(image, restore) else {
                continue;
            };
            if !calls(image, &r).contains(&pending_mapper)
                || !has(&r, "movzx r8d,byte ptr [rsi+2A0h]")
            {
                continue;
            }
            for error_wrapper in image
                .code_refs(error_writer..error_writer + 1)
                .iter()
                .filter(|r| {
                    body(image, r.function).is_some_and(|v| {
                        source_location(image, &v, b"client/src\\ops\\outbox.rs")
                            && has(&v, "mov qword ptr [rbp-38h],60000020h")
                    })
                })
                .map(|r| r.function)
            {
                errors.push((error_writer, restore, error_wrapper));
            }
        }
    }
    errors.sort_unstable();
    errors.dedup();
    let [(error_writer, restore, error_wrapper)] = errors.as_slice() else {
        return Err("pending failed-state outbox chain is ambiguous".into());
    };
    Ok(Symbols {
        lookup,
        status,
        message_id,
        channel_id,
        evidence: Evidence {
            table,
            create,
            delete,
            create_core,
            delete_core,
            ring_remove,
            pending_mapper,
            error_writer: *error_writer,
            restore: *restore,
            action_state,
            status_scan: scan,
            error_wrapper: *error_wrapper,
        },
    })
}
