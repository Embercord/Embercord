#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
// Read-only timing of locator passes. No client launch, hooks, native calls or image mutations.
#[allow(dead_code)]
#[path = "../../desktop/src/command_locators.rs"]
mod command_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/local_bot_locators.rs"]
mod local_bot_locators;
use phoenix_hook::{image::Image, x86};
use phoenix_sigs::file::BinaryFile;
use std::{hint::black_box, time::Instant};

fn timed<T>(label: &str, operation: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = operation();
    println!("{label}: {:.3} ms", start.elapsed().as_secs_f64() * 1000.0);
    result
}
fn refs(image: &Image<'_>, label: &str, target: usize) {
    for iteration in 0..2 {
        let found = timed(&format!("code_refs {label} repeat{iteration}"), || {
            x86::code_refs(image, target..target + 1)
        });
        println!("  validated refs {}", found.len());
        black_box(found);
    }
}
fn main() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: scan-cost Discord.exe")?;
    let bytes = timed("file read", || std::fs::read(&path)).map_err(|e| e.to_string())?;
    let binary =
        timed("PE parse/map", || BinaryFile::parse(&path, &bytes)).map_err(|e| e.to_string())?;
    let image = binary.image();
    let text: usize = image
        .segments
        .iter()
        .filter(|s| s.executable)
        .map(|s| s.bytes.len())
        .sum();
    println!("file bytes {}, mapped executable bytes {text}", bytes.len());
    let quick = std::env::args().any(|a| a == "--quick");
    if !quick {
        for (label, needle) in [
            ("command error", b"unknown command /".as_slice()),
            ("bot error", b"bot message didn't parse".as_slice()),
        ] {
            let anchors = timed(&format!("find_bytes {label}"), || image.find_bytes(needle));
            println!("  anchor count {}", anchors.len());
            if let Some(&at) = anchors.first() {
                let raw = timed(&format!("rip_refs {label}"), || {
                    image.rip_refs(at.saturating_sub(512)..at + 1)
                });
                println!("  raw refs {}", raw.len());
                let loads = timed(&format!("literal_loads {label}"), || {
                    x86::literal_loads(image, at)
                });
                println!("  literal refs {}", loads.len());
            }
        }
    }
    let legacy = std::env::args().any(|v| v == "--legacy");
    let scan = timed("INDEX build", || {
        if legacy {
            reference_scan::ReferenceScan::legacy(image)
        } else {
            reference_scan::ReferenceScan::new(image)
        }
    });
    println!("Index stats {:?}", scan.stats());
    let command_start = Instant::now();
    let commands = timed("ALL command locators", || {
        command_locators::locate_scanned(&scan)
    })?;
    let bot = timed("ALL local bot locators", || {
        local_bot_locators::locate_scanned(&scan, &commands)
    })?;
    println!(
        "TOTAL command+bot+index: {:.3} ms",
        command_start.elapsed().as_secs_f64() * 1000.0 + scan.stats().build_micros as f64 / 1000.0
    );
    if std::env::args().any(|a| a == "--compare") {
        let original = reference_scan::ReferenceScan::legacy(image);
        let old_commands = timed("ORIGINAL ALL command locators", || {
            command_locators::locate_scanned(&original)
        })?;
        let old_bot = timed("ORIGINAL ALL bot locators", || {
            local_bot_locators::locate_scanned(&original, &old_commands)
        })?;
        if format!("{commands:?}") != format!("{old_commands:?}")
            || format!("{bot:?}") != format!("{old_bot:?}")
        {
            return Err("full original/indexed locator surfaces differ".into());
        }
        println!("ALL original/indexed command and bot surfaces identical");
    }
    if quick {
        drop(scan);
        println!("Scoped index dropped; no hooks or client calls.");
        return Ok(());
    }
    for (label, target) in [
        ("executor", commands.executor),
        ("preparser", commands.preparser),
        ("builder", commands.descriptor_builder.entry),
        ("bot operation", bot.operation),
    ] {
        let indexed = timed(&format!("INDEX query {label}"), || {
            scan.code_refs(target..target + 1)
        });
        let original = timed(&format!("ORIGINAL query {label}"), || {
            x86::code_refs(image, target..target + 1)
        });
        let tuple = |v: Vec<x86::CodeRef>| {
            v.into_iter()
                .map(|r| {
                    (
                        r.function,
                        r.line.addr,
                        r.line.len,
                        r.line.text,
                        r.line.target,
                    )
                })
                .collect::<Vec<_>>()
        };
        if tuple(indexed) != tuple(original) {
            return Err(format!("query mismatch {label}"));
        }
        println!("  identical {label} references");
    }
    refs(image, "executor", commands.executor);
    refs(image, "preparser", commands.preparser);
    refs(image, "builder", commands.descriptor_builder.entry);
    refs(image, "bot operation", bot.operation);
    let mut hits = 0usize;
    timed("100000 function_bounds queries", || {
        for _ in 0..100000 {
            hits += usize::from(image.function_bounds(commands.executor).is_some());
        }
    });
    println!("  bounds hits {hits}; read-only benchmark complete");
    Ok(())
}
