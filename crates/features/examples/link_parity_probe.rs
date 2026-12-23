//! Development-only synthetic oracle runner. No network/client/clipboard access.
use embercord_features::links::{Inspector, Options};
use std::io::{self, Read};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let cases: Vec<serde_json::Value> = serde_json::from_str(&input)?;
    let mut failures = Vec::new();
    for case in &cases {
        if let Some(content) = case.get("content").and_then(serde_json::Value::as_str) {
            let actual = serde_json::json!(embercord_features::links::extract(content));
            if actual != case["expected"] {
                failures.push(serde_json::json!({"content":content,"expected":case["expected"],"actual":actual}));
            }
            continue;
        }
        let raw = case["raw"].as_str().ok_or("missing raw")?;
        let inspector = Inspector::new(
            Options::default(),
            case.get("extra")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default(),
        );
        let actual = inspector.inspect(raw);
        let actual = serde_json::json!({"raw":actual.raw,"clean":actual.clean,"hostname":actual.hostname,"protocol":actual.protocol,"warnings":actual.warnings,"removed":actual.removed});
        if actual != case["expected"] {
            failures
                .push(serde_json::json!({"raw":raw,"expected":case["expected"],"actual":actual}))
        }
    }
    println!(
        "{}",
        serde_json::json!({"cases":cases.len(),"failures":failures})
    );
    Ok(())
}
