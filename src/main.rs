use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    version,
    about = "Extract one validated fz-wifi PCAP stream from a PuTTY log (offline)"
)]
struct Args {
    /// PuTTY session log containing PCAP BEGIN/DATA/END records.
    input: PathBuf,
    /// New capture filename. PCAPNG embeds metadata; classic PCAP adds a JSON sidecar.
    #[arg(short, long)]
    output: PathBuf,
    /// Output container; otherwise inferred from .pcap or .pcapng extension.
    #[arg(long, value_parser = ["pcap", "pcapng"])]
    format: Option<String>,
    /// Convert an existing board/Flipper PCAP instead of a terminal log.
    #[arg(long)]
    input_pcap: bool,
    /// Original PCAP JSON metadata to embed (requires --input-pcap).
    #[arg(long, requires = "input_pcap")]
    metadata: Option<PathBuf>,
    /// One-based stream occurrence, not the board's capture ID.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    capture_index: u32,
    /// Print versioned metadata JSON to stdout (errors are JSON on stderr).
    #[arg(long)]
    json: bool,
}
fn main() -> ExitCode {
    let args = Args::parse();
    let extension = args
        .output
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let format = args.format.as_deref().unwrap_or(if extension == "pcap" {
        "pcap"
    } else {
        "pcapng"
    });
    let result = if format == "pcapng" {
        putty_log2pcap::ng::export(
            &args.input,
            &args.output,
            args.capture_index,
            args.input_pcap,
            args.metadata.as_deref(),
        )
    } else if args.input_pcap {
        Err(putty_log2pcap::Error {
            kind: putty_log2pcap::ErrorKind::InvalidLog,
            message: "--input-pcap requires PCAPNG output".into(),
        })
    } else {
        putty_log2pcap::export_log(&args.input, &args.output, args.capture_index)
            .map(|m| serde_json::to_value(m).expect("metadata JSON"))
    };
    match result {
        Ok(metadata) => {
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string(&metadata).expect("metadata JSON")
                );
            } else {
                println!(
                    "Saved {} packets, {} bytes to {}",
                    metadata["records"],
                    metadata["bytes"],
                    args.output.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            if args.json {
                eprintln!("{}", serde_json::to_string(&error).expect("error JSON"));
            } else {
                eprintln!("error: {error}");
            }
            ExitCode::from(1)
        }
    }
}
