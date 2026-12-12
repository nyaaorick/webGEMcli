#[cfg(not(unix))]
compile_error!("webgemcli supports macOS and Linux only");

pub mod budgets;
pub mod cdp;
pub mod clock;
pub mod delegate;
pub mod exec;
pub mod gemini_dom;
pub mod git_diff;
pub mod guard;
pub mod install_rule;
pub mod local_http;
pub mod process;
mod read_output;
pub mod redact;
pub mod runtime_state;
pub mod sandbox;
pub mod shell;
pub mod snapshot;
pub mod state;
mod symbols;
pub mod task_bus;
pub mod tools;
pub mod write_fence;
