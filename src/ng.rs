//! System PCAPNG writer. The wire profile stays classic PCAP with Radiotap.
use crate::{Error, Result, require, u32le, validate_pcap};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

pub const MARKER: &str = "FZWIFI_META_V1\n";
pub const MAX_METADATA: usize = 16384;
pub const MAX_SOURCE: usize = 3 * 1024 * 1024 + 24;

fn block(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
    let length = (12 + body.len()) as u32;
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&length.to_le_bytes());
}

/// Preserve every packet byte and timestamp; embed source metadata as provenance.
pub fn encode(pcap: &[u8], metadata: Value) -> Result<Vec<u8>> {
    require(
        pcap.len() <= MAX_SOURCE,
        "PCAP exceeds the three-attempt size limit",
    )?;
    let records = validate_pcap(pcap)?;
    require(
        metadata.is_object(),
        "Capture metadata must be a JSON object",
    )?;
    for (key, expected) in [
        ("records", u64::from(records)),
        ("bytes", pcap.len() as u64),
    ] {
        if let Some(value) = metadata.get(key) {
            require(
                value.as_u64() == Some(expected),
                "Metadata count does not match PCAP",
            )?;
        }
    }
    if let Some(digest) = metadata.get("sha256") {
        require(
            digest.as_str() == Some(hex::encode(Sha256::digest(pcap)).as_str()),
            "Metadata SHA256 does not match PCAP",
        )?;
    }
    let mut comment = MARKER.as_bytes().to_vec();
    comment.extend(
        serde_json::to_vec(&json!({
            "schema": "fz-wifi.capture", "version": 1, "source_format": "pcap-radiotap",
            "source_records": records, "source_bytes": pcap.len(), "capture": metadata,
        }))
        .map_err(std::io::Error::other)?,
    );
    require(
        comment.len() <= MAX_METADATA,
        "Embedded metadata exceeds 16 KiB",
    )?;
    let mut out = Vec::with_capacity(pcap.len() + records as usize * 20 + comment.len() + 128);
    let mut section = Vec::from(0x1a2b3c4du32.to_le_bytes());
    section.extend_from_slice(&[1, 0, 0, 0]);
    section.extend_from_slice(&(-1i64).to_le_bytes());
    block(&mut out, 0x0a0d0d0a, &section);
    let mut interface = vec![127, 0, 0, 0];
    interface.extend_from_slice(&2319u32.to_le_bytes());
    interface.extend_from_slice(&[9, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0]);
    block(&mut out, 1, &interface);
    let mut pos = 24;
    let mut timestamp = 0u64;
    while pos < pcap.len() {
        let header = &pcap[pos..pos + 16];
        let size = u32le(&header[8..]) as usize;
        timestamp = u64::from(u32le(header)) * 1_000_000 + u64::from(u32le(&header[4..]));
        let mut body = Vec::from(0u32.to_le_bytes());
        body.extend_from_slice(&((timestamp >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&(timestamp as u32).to_le_bytes());
        body.extend_from_slice(&header[8..16]);
        body.extend_from_slice(&pcap[pos + 16..pos + 16 + size]);
        body.resize((body.len() + 3) & !3, 0);
        block(&mut out, 6, &body);
        pos += 16 + size;
    }
    let mut summary = Vec::from(0u32.to_le_bytes());
    summary.extend_from_slice(&((timestamp >> 32) as u32).to_le_bytes());
    summary.extend_from_slice(&(timestamp as u32).to_le_bytes());
    summary.extend_from_slice(&1u16.to_le_bytes());
    summary.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    summary.extend_from_slice(&comment);
    summary.resize((summary.len() + 3) & !3, 0);
    summary.extend_from_slice(&[0; 4]);
    block(&mut out, 5, &summary);
    Ok(out)
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    require(
        fs::symlink_metadata(path)?.file_type().is_file(),
        "Input must be a regular file",
    )?;
    let file = File::open(path)?;
    let mut data = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut data)?;
    require(data.len() <= limit, "Input exceeds size limit")?;
    Ok(data)
}

pub fn export(
    source: &Path,
    output: &Path,
    index: u32,
    input_pcap: bool,
    metadata_path: Option<&Path>,
) -> Result<Value> {
    let partial = crate::suffixed(output, ".partial");
    for path in [output, &partial, &crate::suffixed(output, ".json")] {
        crate::vacant(path)?;
    }
    let (pcap, metadata) = if input_pcap {
        let pcap = read_bounded(source, MAX_SOURCE)?;
        let metadata = if let Some(path) = metadata_path {
            let bytes = read_bounded(path, MAX_METADATA)?;
            serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
                .map_err(|e| Error::invalid(format!("Invalid metadata JSON: {e}")))?
        } else {
            json!({})
        };
        (pcap, metadata)
    } else {
        let file = File::open(source)?;
        require(
            file.metadata()?.is_file(),
            "Input must be a regular log file",
        )?;
        let (metadata, pcap) =
            crate::extract_log(std::io::BufReader::new(file), index, || Ok(Vec::new()))?;
        (
            pcap,
            serde_json::to_value(metadata).map_err(std::io::Error::other)?,
        )
    };
    let data = encode(&pcap, metadata.clone())?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)?;
    file.write_all(&data)?;
    file.sync_all()?;
    drop(file);
    let temp = tempfile::TempPath::try_from_path(&partial)?;
    if let Err(error) = temp.persist_noclobber(output) {
        let io_error = error.error;
        let _ = error.path.keep();
        return Err(io_error.into());
    }
    let mut report = metadata;
    report["schema_version"] = json!(1);
    report["format"] = json!("pcapng-radiotap");
    report["records"] = json!(validate_pcap(&pcap)?);
    report["source_bytes"] = json!(pcap.len());
    report["bytes"] = json!(data.len());
    report["sha256"] = json!(hex::encode(Sha256::digest(&data)));
    Ok(report)
}
