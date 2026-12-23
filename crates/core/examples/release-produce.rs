//! Offline development publisher. Explicit inputs only; no key generation, transport or activation.
use embercord_core::{release_auth, release_manifest};
#[path = "support/release_producer.rs"]
mod producer;

fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() == 2 && args[0] == "public-trust" {
        match producer::public_trust(std::path::Path::new(&args[1])) {
            Ok(trust) => println!("{trust}"),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    match producer::run(&args) {
        Ok(id) => println!("key_id={id}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
