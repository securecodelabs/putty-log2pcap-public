use putty_log2pcap::{extract_log, ng};
use serde_json::json;
use std::fs;
use std::io::Cursor;
use std::process::Command;
fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}
fn fixture() -> Vec<u8> {
    extract_log(
        Cursor::new(include_bytes!("fixtures/terminal.log")),
        1,
        || Ok(Vec::new()),
    )
    .unwrap()
    .1
}
#[test]
fn packet_bytes_timestamps_and_metadata_are_preserved() {
    let pcap = fixture();
    let ng = ng::encode(
        &pcap,
        json!({"epoch": 1700000000, "records": 1, "bytes": pcap.len()}),
    )
    .unwrap();
    let mut pos = 0;
    let mut kinds = Vec::new();
    while pos < ng.len() {
        let kind = u32le(&ng[pos..]);
        let n = u32le(&ng[pos + 4..]) as usize;
        assert_eq!(n % 4, 0);
        assert_eq!(u32le(&ng[pos + n - 4..]), n as u32);
        if kind == 6 {
            let len = u32le(&ng[pos + 20..]) as usize;
            assert_eq!(&ng[pos + 28..pos + 28 + len], &pcap[40..]);
            let ticks =
                (u64::from(u32le(&ng[pos + 12..])) << 32) | u64::from(u32le(&ng[pos + 16..]));
            assert_eq!(
                ticks,
                u64::from(u32le(&pcap[24..])) * 1000000 + u64::from(u32le(&pcap[28..]))
            );
        }
        if kind == 5 {
            let len = u16::from_le_bytes(ng[pos + 22..pos + 24].try_into().unwrap()) as usize;
            let comment = &ng[pos + 24..pos + 24 + len];
            assert!(comment.starts_with(ng::MARKER.as_bytes()));
            let value: serde_json::Value =
                serde_json::from_slice(&comment[ng::MARKER.len()..]).unwrap();
            assert_eq!(value["capture"]["epoch"], 1700000000);
            assert_eq!(value["source_records"], 1);
            assert_eq!(value["source_bytes"], pcap.len());
        }
        kinds.push(kind);
        pos += n;
    }
    assert_eq!(kinds, [0x0a0d0d0a, 1, 6, 5]);
}
#[test]
fn empty_and_all_packet_padding_lengths() {
    let mut pcap = fixture();
    pcap.truncate(24);
    assert!(ng::encode(&pcap, json!({})).is_ok());
    for n in [15usize, 16, 17, 18, 2319] {
        let mut p = pcap.clone();
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(&(n as u32).to_le_bytes());
        p.extend_from_slice(&(n as u32).to_le_bytes());
        let mut packet = vec![0; n];
        packet[2] = 15;
        packet[4] = 0x2a;
        p.extend_from_slice(&packet);
        let data = ng::encode(&p, json!({"epoch": 0})).unwrap();
        let start = 60; // 28-byte SHB + 32-byte IDB.
        assert_eq!(u32le(&data[start..]), 6);
        let size = u32le(&data[start + 4..]) as usize;
        assert_eq!(size, 32 + ((n + 3) & !3));
        assert_eq!(&data[start + 28..start + 28 + n], &packet);
        assert!(
            data[start + 28 + n..start + size - 4]
                .iter()
                .all(|b| *b == 0)
        );
    }
}
#[test]
fn malformed_packets_and_inconsistent_metadata_are_rejected() {
    let pcap = fixture();
    for value in [
        json!([]),
        json!({"records": 2}),
        json!({"bytes": 0}),
        json!({"sha256": "wrong"}),
        json!({"big": "x".repeat(16384)}),
    ] {
        assert!(ng::encode(&pcap, value).is_err());
    }
    assert!(ng::encode(&pcap[..pcap.len() - 1], json!({})).is_err());
}
#[test]
fn cli_exports_both_inputs_without_overwriting() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("terminal.log");
    fs::write(&log, include_bytes!("fixtures/terminal.log")).unwrap();
    let out = dir.path().join("capture.pcapng");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_putty-log2pcap"))
            .arg(&log)
            .args(["--output"])
            .arg(&out)
            .arg("--json")
            .output()
            .unwrap()
    };
    assert!(run().status.success());
    let original = fs::read(&out).unwrap();
    assert!(!run().status.success());
    assert_eq!(original, fs::read(&out).unwrap());
    assert!(!out.with_extension("pcapng.json").exists());
    let input = dir.path().join("source.pcap");
    fs::write(&input, fixture()).unwrap();
    let second = dir.path().join("second.pcapng");
    let result = Command::new(env!("CARGO_BIN_EXE_putty-log2pcap"))
        .arg(&input)
        .arg("--input-pcap")
        .arg("--output")
        .arg(&second)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(input).unwrap(), fixture());
}

#[test]
fn exact_metadata_limit_preserves_unicode_and_control_characters() {
    let pcap = fixture();
    let mut metadata = json!({"label":"Žąsis\"\\\n", "padding":""});
    let encoded = ng::encode(&pcap, metadata.clone()).unwrap();
    let marker = encoded
        .windows(ng::MARKER.len())
        .position(|part| part == ng::MARKER.as_bytes())
        .unwrap();
    let used = u16::from_le_bytes(encoded[marker - 2..marker].try_into().unwrap()) as usize;
    metadata["padding"] = json!("x".repeat(ng::MAX_METADATA - used));
    let exact = ng::encode(&pcap, metadata.clone()).unwrap();
    let marker = exact
        .windows(ng::MARKER.len())
        .position(|part| part == ng::MARKER.as_bytes())
        .unwrap();
    assert_eq!(
        u16::from_le_bytes(exact[marker - 2..marker].try_into().unwrap()) as usize,
        ng::MAX_METADATA
    );
    let value: serde_json::Value =
        serde_json::from_slice(&exact[marker + ng::MARKER.len()..marker + ng::MAX_METADATA])
            .unwrap();
    assert_eq!(value["capture"], metadata);
    metadata["padding"] = json!("x".repeat(ng::MAX_METADATA - used + 1));
    assert!(ng::encode(&pcap, metadata).is_err());
}

#[test]
fn explicit_format_and_reserved_destination_paths_are_respected() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("source.log");
    fs::write(&log, include_bytes!("fixtures/terminal.log")).unwrap();
    let out = dir.path().join("explicit.pcap");
    let result = Command::new(env!("CARGO_BIN_EXE_putty-log2pcap"))
        .arg(&log)
        .arg("--output")
        .arg(&out)
        .args(["--format", "pcapng"])
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(
        fs::read(&out)
            .unwrap()
            .starts_with(&[0x0a, 0x0d, 0x0d, 0x0a])
    );
    for extension in ["", ".partial", ".json"] {
        let target = dir
            .path()
            .join(format!("collision{}.pcapng", extension.len()));
        let occupied = dir.path().join(format!(
            "{}{}",
            target.file_name().unwrap().to_str().unwrap(),
            extension
        ));
        fs::write(&occupied, b"keep existing data").unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_putty-log2pcap"))
            .arg(&log)
            .arg("--output")
            .arg(&target)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert_eq!(fs::read(&occupied).unwrap(), b"keep existing data");
        if !extension.is_empty() {
            assert!(!target.exists());
        }
    }
    let original = fs::read(&log).unwrap();
    assert!(
        !Command::new(env!("CARGO_BIN_EXE_putty-log2pcap"))
            .arg(&log)
            .arg("--output")
            .arg(&log)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(&log).unwrap(), original);
}
