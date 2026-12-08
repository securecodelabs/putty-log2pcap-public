use putty_log2pcap::{ErrorKind, MAX_CAPTURE_BYTES, export_log, extract_log, validate_pcap};
use std::fs;
use std::io::{self, Cursor, Write};
use std::process::Command;

const LOG: &str = include_str!("fixtures/terminal.log");
const PROMPT: &str = include_str!("fixtures/prompt.log");

fn decode(text: &str, index: u32) -> putty_log2pcap::Result<(putty_log2pcap::Metadata, Vec<u8>)> {
    extract_log(Cursor::new(text.as_bytes()), index, || Ok(Vec::new()))
}
fn invalid(text: &str) {
    let error = decode(text, 1).unwrap_err();
    assert_eq!(error.kind, ErrorKind::InvalidLog, "{error}");
}
fn framed(bytes: &[u8], records: u32) -> String {
    let mut log =
        String::from("PCAP BEGIN id=1 bssid=02:00:00:00:00:01 channel=6 epoch=1700000000\n");
    let mut sequence = 0;
    for chunk in bytes.chunks(256) {
        log.push_str(&format!(
            "PCAP DATA 1 {sequence} {} {:08x} {}\n",
            chunk.len(),
            crc32fast::hash(chunk),
            hex::encode(chunk)
        ));
        sequence += 1;
    }
    log.push_str(&format!(
        "PCAP END id=1 sequence={sequence} records={records} bytes={} dropped=0 reason=timeout\n",
        bytes.len()
    ));
    log
}

#[test]
fn actual_c_firmware_fixture() {
    let (metadata, bytes) = decode(LOG, 1).unwrap();
    assert_eq!(metadata.records, 1);
    assert_eq!(metadata.bytes, 655);
    assert_eq!(metadata.epoch, 1700000000);
    assert_eq!(metadata.bssid, "02:00:00:00:00:01");
    assert_eq!(validate_pcap(&bytes).unwrap(), 1);
    assert_eq!(metadata.sha256.len(), 64);
    assert_eq!(metadata.schema_version, 1);
}
#[test]
fn prompt_and_zero_packet_capture() {
    let (metadata, bytes) = decode(PROMPT, 1).unwrap();
    assert_eq!((metadata.records, bytes.len()), (0, 24));
}
#[test]
fn ignores_preamble_echo_guidance_and_non_ascii_console_text() {
    let text = format!(
        "PuTTY log\nshow\nSSID=Žalias\n{}",
        LOG.replace(
            "PCAP DATA 1 1",
            "deauth status\nDEAUTH state=idle\nPCAP DATA 1 1"
        )
    );
    assert_eq!(decode(&text, 1).unwrap().1, decode(LOG, 1).unwrap().1);
}
#[test]
fn crlf_lf_and_no_final_newline() {
    let lf = LOG.replace("\r\n", "\n");
    assert_eq!(
        decode(&lf, 1).unwrap().1,
        decode(&lf.replace('\n', "\r\n"), 1).unwrap().1
    );
    assert!(decode(lf.trim_end(), 1).is_ok());
}
#[test]
fn selects_occurrence_not_repeated_capture_id() {
    let text = format!("{LOG}reset\n{LOG}");
    assert_eq!(decode(&text, 2).unwrap().0.capture_index, 2);
    assert!(decode(&text, 3).is_err());
}
#[test]
fn invalid_selection_and_missing_begin() {
    assert!(decode(LOG, 0).is_err());
    invalid(
        &LOG.lines()
            .filter(|l| !l.starts_with("PCAP BEGIN"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
}
#[test]
fn invalid_begin_identity() {
    for (from, to) in [
        ("id=1 bssid", "id=0 bssid"),
        ("channel=6", "channel=15"),
        ("epoch=1700000000", "epoch=4102444801"),
        ("bssid=02:", "bssid=03:"),
        ("02:00:00:00:00:01", "00:00:00:00:00:00"),
        ("id=1 bssid", "id=4294967296 bssid"),
        ("id=1 bssid", "id=+1 bssid"),
        ("02:00:00:00:00:01", "2:00:00:00:00:01"),
        ("PCAP BEGIN", "PCAP BEGINX"),
        ("channel=6", "channel=06 extra=1"),
    ] {
        invalid(&LOG.replace(from, to));
    }
}
#[test]
fn incomplete_and_interrupted_streams() {
    let prefix = LOG.split("PCAP END").next().unwrap();
    invalid(prefix);
    invalid(&format!("{prefix}{LOG}"));
}
#[test]
fn every_truncation_before_end_marker_fails_without_panic() {
    let end = LOG.find("PCAP END").unwrap();
    for pos in 0..end {
        assert!(decode(&LOG[..pos], 1).is_err(), "prefix {pos}");
    }
}
#[test]
fn wrong_crc_length_hex_session_and_sequence() {
    for (from, to) in [
        ("62841be7", "62841be6"),
        ("62841be7", "+2841be7"),
        ("d4c3b2a1", "z4c3b2a1"),
        ("DATA 1 0 24", "DATA 2 0 24"),
        ("DATA 1 0 24", "DATA 1 1 24"),
        ("DATA 1 0 24", "DATA 1 0 23"),
        ("DATA 1 0 24", "DATA 1 0 0"),
        ("DATA 1 1 256", "DATA 1 1 257"),
    ] {
        invalid(&LOG.replace(from, to));
    }
}
#[test]
fn missing_duplicate_and_reordered_chunks() {
    let lines: Vec<_> = LOG.lines().collect();
    let i = lines
        .iter()
        .position(|l| l.starts_with("PCAP DATA 1 1 "))
        .unwrap();
    let mut removed = lines.clone();
    removed.remove(i);
    invalid(&removed.join("\n"));
    let mut duplicated = lines.clone();
    duplicated.insert(i, lines[i]);
    invalid(&duplicated.join("\n"));
    let mut swapped = lines;
    swapped.swap(i, i + 1);
    invalid(&swapped.join("\n"));
}
#[test]
fn corrupted_marker_and_interleaved_prompt() {
    for value in ["typedPCAP DATA", "> PCAP DATA", "PCAP DAXA", "PCAP DATAx"] {
        invalid(&LOG.replacen("PCAP DATA", value, 1));
    }
}
#[test]
fn end_fields_must_match() {
    for (from, to) in [
        ("bytes=655", "bytes=654"),
        ("sequence=4", "sequence=5"),
        ("END id=1", "END id=2"),
        ("records=1", "records=2"),
        ("reason=timeout", "reason=running"),
        ("dropped=0", "dropped=4294967296"),
        ("PCAP END", "PCAP ENDX"),
    ] {
        invalid(&LOG.replace(from, to));
    }
}
#[test]
fn stopped_and_byte_limit_captures_and_drop_counts_are_preserved() {
    for reason in ["stopped", "byte_limit"] {
        let (m, _) = decode(
            &LOG.replace("reason=timeout", &format!("reason={reason}"))
                .replace("dropped=0", "dropped=12"),
            1,
        )
        .unwrap();
        assert_eq!(m.reason, reason);
        assert_eq!(m.dropped, 12);
    }
}
#[test]
fn oversized_line_is_bounded_even_without_newline() {
    invalid(&format!("{}\n{LOG}", "x".repeat(2048)));
    invalid(&"x".repeat(100000));
    assert!(decode(&format!("{}\n{LOG}", "x".repeat(2046)), 1).is_ok());
}
#[test]
fn capture_byte_limit_is_enforced() {
    invalid(&framed(&vec![0; MAX_CAPTURE_BYTES + 1], 0));
}
#[test]
fn pcap_header_errors_with_correct_transport_crc() {
    let original = decode(LOG, 1).unwrap().1;
    for (offset, value) in [(0, 0), (4, 3), (6, 5), (16, 1), (20, 1)] {
        let mut bytes = original.clone();
        bytes[offset] = value;
        invalid(&framed(&bytes, 1));
    }
}
#[test]
fn truncated_pcap_header_record_and_packet() {
    let bytes = decode(LOG, 1).unwrap().1;
    for size in [0, 23, 25, 39, 40, bytes.len() - 1] {
        invalid(&framed(&bytes[..size], 1));
    }
}
#[test]
fn invalid_record_fields_with_correct_crc() {
    let original = decode(LOG, 1).unwrap().1;
    for (offset, value) in [(28, 1000000u32), (32, 14), (32, 2320), (36, 630)] {
        let mut bytes = original.clone();
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        invalid(&framed(&bytes, 1));
    }
}
#[test]
fn invalid_radiotap_fields_with_correct_crc() {
    let original = decode(LOG, 1).unwrap().1;
    for (offset, value) in [(40, 1), (41, 1), (42, 14), (44, 0)] {
        let mut bytes = original.clone();
        bytes[offset] = value;
        invalid(&framed(&bytes, 1));
    }
}
#[test]
fn short_io_write_is_an_error() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Ok(0)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let result = extract_log(Cursor::new(LOG), 1, || Ok(Broken));
    assert!(matches!(result, Err(e) if e.kind == ErrorKind::Io));
}
#[test]
fn sink_is_not_created_for_missing_or_invalid_begin() {
    for text in ["no stream", "PCAP BEGIN invalid\n"] {
        let result = extract_log(
            Cursor::new(text),
            1,
            || -> putty_log2pcap::Result<Vec<u8>> { panic!("must not create") },
        );
        assert!(result.is_err());
    }
}
#[test]
fn creates_metadata_and_nested_output_paths_with_spaces() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("putty log.txt");
    fs::write(&source, LOG).unwrap();
    let output = dir.path().join("nested folder/capture.pcap");
    let metadata = export_log(&source, &output, 1).unwrap();
    assert_eq!(fs::read(&output).unwrap(), decode(LOG, 1).unwrap().1);
    let json: serde_json::Value =
        serde_json::from_slice(&fs::read(output.with_extension("pcap.json")).unwrap()).unwrap();
    assert_eq!(json["sha256"], metadata.sha256);
    assert!(!output.with_extension("pcap.partial").exists());
}
#[test]
fn incomplete_capture_keeps_partial_without_final_files() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("log.txt");
    fs::write(&source, LOG.split("PCAP END").next().unwrap()).unwrap();
    let output = dir.path().join("out.pcap");
    assert!(export_log(&source, &output, 1).is_err());
    assert!(output.with_extension("pcap.partial").exists());
    assert!(!output.exists());
    assert!(!output.with_extension("pcap.json").exists());
}
#[test]
fn preexisting_outputs_partial_metadata_and_directories_are_untouched() {
    for suffix in ["", ".partial", ".json"] {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("log.txt");
        fs::write(&source, LOG).unwrap();
        let output = dir.path().join("out.pcap");
        let occupied = dir.path().join(format!("out.pcap{suffix}"));
        fs::write(&occupied, b"preserve").unwrap();
        assert_eq!(
            export_log(&source, &output, 1).unwrap_err().kind,
            ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&occupied).unwrap(), b"preserve");
        fs::remove_file(&occupied).unwrap();
        fs::create_dir(&occupied).unwrap();
        assert_eq!(
            export_log(&source, &output, 1).unwrap_err().kind,
            ErrorKind::AlreadyExists
        );
    }
}
#[test]
fn refuses_input_overwrite_and_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("log.txt");
    fs::write(&source, LOG).unwrap();
    assert_eq!(
        export_log(&source, &source, 1).unwrap_err().kind,
        ErrorKind::AlreadyExists
    );
    let alias = dir.path().join("alias.pcap");
    fs::hard_link(&source, &alias).unwrap();
    assert_eq!(
        export_log(&source, &alias, 1).unwrap_err().kind,
        ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read_to_string(&source).unwrap(), LOG);
}
#[test]
fn cli_json_stdout_and_sidecar_agree() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input with spaces.log");
    fs::write(&source, format!("{LOG}{LOG}")).unwrap();
    let output = dir.path().join("output.pcap");
    let result = Command::new(env!("CARGO_BIN_EXE_putty-log2pcap"))
        .arg(&source)
        .arg("--output")
        .arg(&output)
        .args(["--capture-index", "2", "--json"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stderr.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let sidecar: serde_json::Value =
        serde_json::from_slice(&fs::read(output.with_extension("pcap.json")).unwrap()).unwrap();
    assert_eq!(value, sidecar);
    assert_eq!(value["capture_index"], 2);
}
#[test]
fn cli_invalid_data_has_structured_error_and_no_final_output() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input.log");
    fs::write(&source, "no stream\n").unwrap();
    let output = dir.path().join("output.pcap");
    let result = Command::new(env!("CARGO_BIN_EXE_putty-log2pcap"))
        .arg(source)
        .arg("--output")
        .arg(&output)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&result.stderr).unwrap();
    assert_eq!(value["kind"], "invalid_log");
    assert!(!output.exists());
}
#[test]
fn cli_zero_index_rejected_before_io() {
    let result = Command::new(env!("CARGO_BIN_EXE_putty-log2pcap"))
        .args(["missing.log", "-o", "unused.pcap", "--capture-index", "0"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
}
