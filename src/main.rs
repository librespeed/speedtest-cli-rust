//! librespeed-cli — test your Internet speed with LibreSpeed.

use clap::Parser;

use librespeed_cli::cli::{self, Cli};
use librespeed_cli::{output, speedtest};

#[tokio::main]
async fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // The usual mistakes are reported the way the Go client reports
            // them, in one line on stderr, which a wrapping script shows.
            if let Some(message) = cli::go_usage_error(&e) {
                output::fatal(format!("Terminated due to error: {message}"));
            }
            let printed = e.print();
            // A real usage error exits 1, where clap would exit 2: every
            // failure in the Go client exits 1, and an init script branching
            // on the status has to see the same number from both.
            if e.use_stderr() {
                if let Err(e) = printed {
                    output::end_on_closed_pipe(&e);
                }
                std::process::exit(1);
            }
            // --help is not a failure.
            output::keep_out_error(printed);
            finish();
        }
    };

    if let Err(e) = speedtest::run(&cli.without_empty_values()).await {
        // The whole chain, so the underlying cause (DNS failure, refused
        // connection, ...) is visible, after the Go client's prefix.
        output::fatal(format!(
            "Terminated due to error: {}",
            output::error_text(&e)
        ));
    }

    finish();
}

/// Ends a run that did what it was asked to, as a failure if its output could
/// not be written.
///
/// Exits rather than returning, so the process does not depend on the tokio
/// runtime winding down. Returning from main drops the runtime, which joins
/// its worker threads, and on 32-bit PowerPC musl (Turris 1.x) that never
/// completes: every successful run hung after printing its output, while
/// error paths exited fine because they go through output::fatal, which
/// already calls process::exit. All output is flushed as it is written.
fn finish() -> ! {
    if let Some(e) = output::out_error() {
        output::fatal(format!(
            "Terminated due to error: cannot write the output: {e}"
        ));
    }
    std::process::exit(0);
}
