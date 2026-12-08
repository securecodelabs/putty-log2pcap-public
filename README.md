# putty-log2pcap

Standalone Rust CLI and library for extracting **PCAPNG or classic PCAP with Radiotap** from the `PCAP BEGIN/DATA/END` stream emitted by fz-wifi in a PuTTY log. It runs offline and never opens a COM port. It does not convert packets to Hashcat format or validate authentication exchanges.

This source snapshot is prepared locally for public review, without private Git
history or real recordings. Related repository URLs describe intended public
locations; this preparation has not published them.

## PCAPNG output (0.2)

Use a `.pcapng` output filename for the default new container; an explicit `.pcap`
filename retains the original exporter and JSON sidecar. `--format pcapng|pcap`
overrides inference. Output paths without a recognized extension default to
PCAPNG, so use `.pcapng` for directory discovery. PCAPNG embeds original recorder
metadata in one file and creates no JSON sidecar. `--json` reports the output
file's byte count/hash plus `source_bytes`; embedded counts/hashes describe the
source PCAP stream. Packet payloads, lengths, order and timestamps are unchanged.

```powershell
.\target\release\putty-log2pcap.exe putty.log --output capture.pcapng
.\target\release\putty-log2pcap.exe old.pcap --input-pcap --metadata old.pcap.json --output converted.pcapng
```

`--input-pcap` accepts this system's classic Radiotap profile, up to three capture
attempts (3 MiB + 24 bytes). `--metadata` is optional and is never inferred from
the filename. When supplied, its record/byte counts and SHA256 are checked if
present. JSON is bounded to 16 KiB; the final embedded envelope must fit 16 KiB.
Log extraction keeps the existing 1 MiB capture bound. PCAPNG conversion validates
input before creating output; an incomplete log remains available as the original
source. I/O/publication failures retain `.partial` output where one was created.
Existing final/partial/sidecar paths are refused. No source is modified.

The [metadata contract](https://github.com/securecodelabs/fz-wifi-public/blob/main/docs/pcapng.md)
uses a standard comment in a final Interface Statistics Block. Metadata is
provenance, not proof of a valid handshake or UTC clock. Ordinary packet readers
can ignore it. Rewriting captures with other tools may discard comments.

## Build and run on Windows

Rust 1.85 or newer and its Windows linker/build tools are required. From this directory:

```powershell
cargo build --release --locked
.\target\release\putty-log2pcap.exe "C:\path\putty.log" --capture-index 2 --output ".\captures\capture-2.pcap"
```

If an existing shell cannot find Cargo after installing Rust, use `& "$env:USERPROFILE\.cargo\bin\cargo.exe"` instead of `cargo`.

`--capture-index` defaults to 1. It selects the **occurrence in the log**, not the capture ID (IDs may repeat after board resets). The tool stops at the selected stream's complete END marker; later captures are not inspected. Nonselected streams are skipped, subject to the line-size limit. The output parent directory is created if needed.

Classic `.pcap` outputs:

- `capture-2.pcap`: reconstructed packet bytes, unchanged.
- `capture-2.pcap.json`: versioned metadata, selected BSSID/channel/epoch, capture ID/index, packet/byte/drop counts, termination reason and SHA-256 of the PCAP.
- On an incomplete or invalid selected capture, `capture-2.pcap.partial` retains the successfully written prefix for diagnosis. It is not a successful export.

Existing output, partial or metadata paths (including directories/symlinks) are refused. Final paths use no-replace publication. The two-file publication is not a transaction: a final publication error or power loss can leave a JSON sidecar alongside a partial. A successful exit is required before treating the pair as complete; retry with a new basename after a failure. Input logs are never modified.

## Validation and limits

The parser checks strict marker fields, nonzero unicast BSSID, channel 1Ã¢â‚¬â€œ14, epoch range, capture identity, contiguous chunk sequence, 1Ã¢â‚¬â€œ256 byte chunk sizes, hex data, CRC32, END counts and allowed termination reasons. It verifies the board's little-endian PCAP 2.4 / Radiotap profile (link type 127, snap length 2319), record bounds, microsecond fractions, and the 15-byte Radiotap layout. Framing checks do **not** prove EAPOL completeness or Hashcat suitability.

Input is streamed with a maximum line length of 2047 bytes including line endings. Captures are bounded to 1 MiB plus the 24-byte PCAP header. The selected capture is buffered within that bound for framing validation/hash calculation; the entire log is never loaded into memory. CRLF/LF and an unterminated final line are supported. PuTTY preambles, command echoes, prompts and ordinary status lines are ignored; interleaved or damaged PCAP markers inside the selected stream fail validation.

SSID, security information and addresses remain in captured 802.11 frames, when present. Channel and per-packet RSSI remain in Radiotap. Console-only scan rows are not invented as packet data. An epoch of zero remains without a real-time anchor. PCAPNG retains the same packet evidence and embeds the available source metadata.

## Machine interface

Add `--json` for a metadata object on stdout on success. For classic output it matches the `.pcap.json` sidecar and includes `schema_version: 1` and an exporter version. Errors from extraction/filesystem handling are objects on stderr with `kind` (`invalid_log`, `already_exists`, or `io`) and `message`. Clap usage errors remain human-readable.

Exit codes: 0 success, 1 export/I/O failure, 2 invalid CLI arguments. Human mode prints `Saved N packets, B bytes to PATH` on success.

The Rust library exposes `extract_log`, `validate_pcap`, and `export_log`. The extraction function accepts a buffered reader and a sink factory, creating the sink only after the selected BEGIN validates.

## fz-wifi integration

Keep this standalone Cargo project beside `fz-wifi-public` at `../putty-log2pcap-public/`. The `fz-wifi` setup script finds the sibling project automatically:

```powershell
# From the fz-wifi-public directory:
.\scripts\setup-log-exporter.ps1 -RunTests
.\scripts\wifi.ps1 export-log "C:\path\putty.log" --capture-index 2 --output captures\capture-2.pcap
```

The setup script builds a release executable into fz-wifi's ignored `.tools` directory. Its Python adapter delegates all conversion and validation to this executable; there is no Python conversion fallback. Setup's `-SourcePath <directory>` option supports alternate source checkouts; `FZWIFI_LOG_EXPORTER` can select another prebuilt executable. Re-run setup after changing Rust sources. This directory retains its own Cargo manifest, lockfile and tests, so the CLI can also be built and run independently of Python and fz-wifi.

## Choose the correct capture path

| Source | Next step |
| --- | --- |
| PuTTY log containing complete `PCAP BEGIN/DATA/END` records from `capture stream` | Use this exporter to produce PCAP and metadata |
| `.pcap` saved by [fz-wifi-companion](https://github.com/securecodelabs/fz-wifi-companion-public) using `sd capture` | Copy the PCAP from Flipper SD; no log extraction is needed |
| Companion's optional readable SD session log | Keep for diagnostics; managed SD recording stores packet bytes separately |

For conversion to Hashcat 22000, pass the resulting binary PCAP to [wifi-cap2hashcat](https://github.com/securecodelabs/wifi-cap2hashcat-public). Neither log extraction nor packet-format checks prove a complete or cryptographically valid authentication exchange.

## Tests

```powershell
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Tests use synthetic logs produced by fz-wifi's C host tests, plus malformed input, truncation, bounded input, I/O errors, output protection, repeated capture IDs and CLI/JSON cases. The fixture files contain synthetic addresses only. Real captures stay outside this source project.

## Continuous integration

The workflows in `.github/workflows/` run host checks and security audits on
GitHub-hosted Linux and Windows runners. No private suite checkout or personal runner is required. CI does not validate physical hardware. Actions logs and artifacts may be public.

Release workflows are retained for a future, explicitly authorized release.
Preparing this source tree does not create a tag, release, remote repository or
hosted workflow run. See [SECURITY.md](SECURITY.md) and
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

Original project code is licensed under [Apache-2.0](LICENSE). Dependencies and
upstream-derived material retain their own terms; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
