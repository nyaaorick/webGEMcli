use std::fs;
use std::io::{self, Write};
use std::time::Duration;

// Native child used only for testing process lifecycle/output. No shell, no
// networking, and no claim that this is a real compiler verification.
fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("slow") => {
            fs::write("started", std::process::id().to_string()).unwrap();
            std::thread::sleep(Duration::from_millis(1200));
            fs::write("survived", "child was not killed").unwrap();
        }
        Some("output") => {
            println!("stdout-marker");
            eprintln!("stderr-marker");
        }
        Some("flood") => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(b"HEAD-MARKER\n").unwrap();
            stdout.write_all(&vec![b'A'; 60_000]).unwrap();
            // Keep the truncation fixture on one ordered stream. Independent
            // stdout/stderr pipes do not define a total byte ordering; their
            // combination is tested separately by the "output" mode.
            stdout.write_all(&vec![b'Z'; 20_000]).unwrap();
            stdout.write_all(b"\nTAIL-MARKER\n").unwrap();
            stdout.flush().unwrap();
        }
        Some("fail") => {
            eprintln!("deliberate native fixture failure");
            std::process::exit(7);
        }
        _ => std::process::exit(2),
    }
}
