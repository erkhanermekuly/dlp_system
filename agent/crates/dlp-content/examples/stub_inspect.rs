//! A stand-in for the content module (`dlp-inspect.exe`) in the tests of `dlp-content`: it is called the same way,
//! `stub_inspect <file>`, and does what the first line of the file says, so that the tests can see how the agent
//! treats a module that answers, fails, hangs, floods, eats memory or starts programs of its own.
//!
//!     print                 the rest of the file is the answer
//!     exit <code>           the rest of the file is written, then the module ends with the code
//!     sleep                 never answers
//!     flood                 writes without end
//!     spin                  computes without end
//!     memory <MiB>          takes and touches that much memory, then answers «inspected»
//!     priority <ms>         waits, then answers with its priority class as the text
//!     environment           answers with its environment as the text, a line for a variable
//!     tree                  starts itself on the file named by the second line, writes its own process id and
//!                           that of the program started into the file named by the third line, never answers

use std::io::Write;
use std::process::{exit, Command};
use std::thread::sleep;
use std::time::Duration;

use serde_json::json;

fn answer(text: &str) {
    println!("{}", json!({"status": "inspected", "format": "text", "text": text}));
}

#[cfg(windows)]
fn priority_class() -> u32 {
    use windows::Win32::System::Threading::{GetCurrentProcess, GetPriorityClass};
    // SAFETY: the pseudo-handle of the current process is always valid.
    unsafe { GetPriorityClass(GetCurrentProcess()) }
}

#[cfg(not(windows))]
fn priority_class() -> u32 {
    0
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.len() != 2 {
        eprintln!("usage: stub_inspect <file>");
        exit(2);
    }
    let script = std::fs::read_to_string(&arguments[1]).unwrap_or_default();
    let mut lines = script.splitn(2, '\n');
    let command = lines.next().unwrap_or_default().trim().to_string();
    let rest = lines.next().unwrap_or_default();
    let mut words = command.split_whitespace();
    let number = |word: Option<&str>| word.and_then(|word| word.parse::<u64>().ok()).unwrap_or(0);
    match words.next().unwrap_or_default() {
        "print" => print!("{rest}"),
        "exit" => {
            print!("{rest}");
            let _ = std::io::stdout().flush();
            exit(number(words.next()) as i32);
        }
        "sleep" => sleep(Duration::from_secs(120)),
        "flood" => {
            let block = [b'x'; 64 * 1024];
            let mut output = std::io::stdout().lock();
            while output.write_all(&block).is_ok() {}
        }
        "spin" => {
            let mut sum = 0u64;
            loop {
                sum = std::hint::black_box(sum.wrapping_mul(31).wrapping_add(7));
            }
        }
        "memory" => {
            let size = (number(words.next()) as usize) << 20;
            let mut taken = Vec::new();
            // Let the memory limit test observe allocation failure without involving crash reporting.
            if taken.try_reserve_exact(size).is_err() {
                exit(1);
            }
            taken.resize(size, 0u8);
            // A page that is never written to is never really taken.
            for page in taken.chunks_mut(4096) {
                page[0] = 1;
            }
            answer(&std::hint::black_box(&taken).len().to_string());
        }
        "priority" => {
            sleep(Duration::from_millis(number(words.next())));
            answer(&priority_class().to_string());
        }
        "environment" => {
            let mut variables: Vec<String> = std::env::vars_os().map(|(name, value)| format!("{}={}", name.to_string_lossy(), value.to_string_lossy())).collect();
            variables.sort();
            answer(&variables.join("\n"));
        }
        "tree" => {
            let mut named = rest.lines();
            let (idle, noted) = (named.next().unwrap_or_default(), named.next().unwrap_or_default());
            let started = std::env::current_exe().and_then(|program| Command::new(program).arg(idle).spawn());
            if let Ok(started) = started {
                let _ = std::fs::write(noted, format!("{} {}", std::process::id(), started.id()));
            }
            sleep(Duration::from_secs(120));
        }
        _ => exit(2),
    }
}
