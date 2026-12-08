//! Offline extraction of the framed, hex-encoded PCAP stream emitted by fz-wifi.
//! Unrelated console text is ignored; selected stream markers are strictly checked.
pub mod ng;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

pub const MAX_LINE_BYTES: usize = 2048;
pub const MAX_CAPTURE_BYTES: usize = 1024 * 1024 + 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    InvalidLog,
    AlreadyExists,
    Io,
}

#[derive(Debug, Serialize)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}
impl Error {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::InvalidLog,
            message: message.into(),
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self {
            kind: if error.kind() == io::ErrorKind::AlreadyExists {
                ErrorKind::AlreadyExists
            } else {
                ErrorKind::Io
            },
            message: error.to_string(),
        }
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Serialize)]
pub struct Metadata {
    pub schema_version: u32,
    pub exporter: &'static str,
    pub bssid: String,
    pub channel: u32,
    pub epoch: u32,
    pub capture_id: u32,
    pub capture_index: u32,
    pub transport: &'static str,
    pub exchange_validation: &'static str,
    pub records: u32,
    pub bytes: u32,
    pub dropped: u32,
    pub reason: String,
    pub sha256: String,
}

fn require(ok: bool, message: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::invalid(message))
    }
}
fn number(value: &str) -> Result<u32> {
    require(
        !value.is_empty() && value.len() <= 10 && value.bytes().all(|b| b.is_ascii_digit()),
        "Invalid decimal field",
    )?;
    value
        .parse()
        .map_err(|_| Error::invalid("Decimal field exceeds uint32"))
}
fn field<'a>(value: &'a str, name: &str) -> Result<&'a str> {
    value
        .strip_prefix(name)
        .ok_or_else(|| Error::invalid(format!("Missing {name} field")))
}
fn fields(line: &str, count: usize) -> Result<Vec<&str>> {
    let parts: Vec<_> = line.split(' ').collect();
    require(
        parts.len() == count && parts.iter().all(|p| !p.is_empty()),
        "Malformed capture marker",
    )?;
    Ok(parts)
}
fn begin(line: &str, index: u32) -> Result<Metadata> {
    let p = fields(line, 6)?;
    require(p[..2] == ["PCAP", "BEGIN"], "Malformed PCAP begin marker")?;
    let id = number(field(p[2], "id=")?)?;
    let bssid = field(p[3], "bssid=")?;
    let mac_parts: Vec<_> = bssid.split(':').collect();
    require(
        mac_parts.len() == 6 && mac_parts.iter().all(|p| p.len() == 2),
        "Malformed BSSID",
    )?;
    let mac = hex::decode(mac_parts.concat()).map_err(|_| Error::invalid("Invalid BSSID hex"))?;
    require(
        mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0),
        "BSSID must be nonzero unicast",
    )?;
    let channel = number(field(p[4], "channel=")?)?;
    let epoch = number(field(p[5], "epoch=")?)?;
    require(
        id > 0 && (1..=14).contains(&channel) && epoch <= 4102444800,
        "Invalid PCAP stream identity",
    )?;
    Ok(Metadata {
        schema_version: 1,
        exporter: concat!("putty-log2pcap ", env!("CARGO_PKG_VERSION")),
        bssid: bssid.to_owned(),
        channel,
        epoch,
        capture_id: id,
        capture_index: index,
        transport: "terminal-log",
        exchange_validation: "not performed; framing checks only",
        records: 0,
        bytes: 0,
        dropped: 0,
        reason: String::new(),
        sha256: String::new(),
    })
}
fn chunk(line: &str, id: u32, sequence: u32) -> Result<Vec<u8>> {
    let p = fields(line, 7)?;
    require(p[..2] == ["PCAP", "DATA"], "Malformed PCAP data marker")?;
    require(
        number(p[2])? == id && number(p[3])? == sequence,
        "Unexpected session or sequence",
    )?;
    let size = number(p[4])? as usize;
    require(
        (1..=256).contains(&size) && p[6].len() == size * 2,
        "Invalid DATA length",
    )?;
    require(
        p[5].len() == 8 && p[5].bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid DATA CRC encoding",
    )?;
    let crc = u32::from_str_radix(p[5], 16).map_err(|_| Error::invalid("Invalid CRC"))?;
    let data = hex::decode(p[6]).map_err(|_| Error::invalid("Invalid DATA hex"))?;
    require(crc32fast::hash(&data) == crc, "DATA checksum mismatch")?;
    Ok(data)
}
fn u16le(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}
fn u32le(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

/// Validate the specific classic-PCAP/Radiotap profile emitted by the board.
/// This does not validate EAPOL exchanges or assert Hashcat suitability.
pub fn validate_pcap(bytes: &[u8]) -> Result<u32> {
    require(bytes.len() >= 24, "Missing PCAP header")?;
    require(
        u32le(bytes) == 0xa1b2c3d4
            && u16le(&bytes[4..]) == 2
            && u16le(&bytes[6..]) == 4
            && u32le(&bytes[16..]) == 2319
            && u32le(&bytes[20..]) == 127,
        "Unexpected PCAP format",
    )?;
    let mut pos = 24;
    let mut records = 0;
    while pos < bytes.len() {
        let header = bytes
            .get(pos..pos + 16)
            .ok_or_else(|| Error::invalid("Truncated PCAP record header"))?;
        let size = u32le(&header[8..]) as usize;
        require(
            u32le(&header[4..]) < 1000000
                && (15..=2319).contains(&size)
                && size == u32le(&header[12..]) as usize,
            "Invalid PCAP record fields",
        )?;
        pos += 16;
        let packet = bytes
            .get(pos..pos + size)
            .ok_or_else(|| Error::invalid("Truncated PCAP packet"))?;
        require(
            packet[0] == 0
                && packet[1] == 0
                && u16le(&packet[2..]) == 15
                && u32le(&packet[4..]) == 0x2a,
            "Unexpected radiotap metadata",
        )?;
        records += 1;
        pos += size;
    }
    Ok(records)
}

// Bound each allocation even when the input has an unterminated or malicious line.
fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> Result<bool> {
    line.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(!line.is_empty());
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let take = newline.map_or(available.len(), |n| n + 1);
        require(
            line.len() + take < MAX_LINE_BYTES,
            "Oversized terminal log line; use unwrapped session output",
        )?;
        line.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(true);
        }
    }
}

/// Extract one 1-based stream occurrence. Capture IDs can repeat after a reboot.
/// The sink is created only after a valid selected BEGIN; failures keep written bytes.
/// Memory is bounded by one log line plus the firmware's 1 MiB capture limit.
pub fn extract_log<R: BufRead, W: Write>(
    mut reader: R,
    index: u32,
    create_sink: impl FnOnce() -> Result<W>,
) -> Result<(Metadata, W)> {
    require(index > 0, "Capture index must be positive")?;
    let mut create_sink = Some(create_sink);
    let mut sink: Option<W> = None;
    let mut metadata = None;
    let mut raw = Vec::new();
    let mut payload = Vec::new();
    let mut occurrence: u64 = 0;
    let mut sequence = 0;
    while read_line(&mut reader, &mut raw)? {
        while matches!(raw.last(), Some(b'\r' | b'\n')) {
            raw.pop();
        }
        let line = String::from_utf8_lossy(&raw);
        if line.starts_with("PCAP BEGIN") {
            require(sink.is_none(), "Capture interrupted before its end marker")?;
            occurrence += 1;
            if occurrence != u64::from(index) {
                continue;
            }
            metadata = Some(begin(&line, index)?);
            sink = Some(create_sink.take().expect("selected BEGIN occurs once")()?);
            payload = Vec::with_capacity(MAX_CAPTURE_BYTES);
        } else if let (Some(meta), Some(writer)) = (&mut metadata, &mut sink) {
            if line.starts_with("PCAP DATA") {
                let data = chunk(&line, meta.capture_id, sequence)?;
                require(
                    payload.len() + data.len() <= MAX_CAPTURE_BYTES,
                    "Terminal capture exceeds firmware byte limit",
                )?;
                writer.write_all(&data)?;
                payload.extend_from_slice(&data);
                sequence += 1;
            } else if line.starts_with("PCAP END") {
                let p = fields(&line, 8)?;
                require(p[..2] == ["PCAP", "END"], "Malformed PCAP end marker")?;
                let id = number(field(p[2], "id=")?)?;
                let end_sequence = number(field(p[3], "sequence=")?)?;
                meta.records = number(field(p[4], "records=")?)?;
                meta.bytes = number(field(p[5], "bytes=")?)?;
                meta.dropped = number(field(p[6], "dropped=")?)?;
                meta.reason = field(p[7], "reason=")?.to_owned();
                require(
                    id == meta.capture_id
                        && end_sequence == sequence
                        && sequence > 0
                        && meta.bytes as usize == payload.len()
                        && matches!(meta.reason.as_str(), "timeout" | "stopped" | "byte_limit"),
                    "Incomplete or inconsistent terminal capture",
                )?;
                require(
                    validate_pcap(&payload)? == meta.records,
                    "PCAP record count does not match stream end",
                )?;
                meta.sha256 = hex::encode(Sha256::digest(&payload));
                writer.flush()?;
                return Ok((
                    metadata.take().expect("selected metadata"),
                    sink.take().expect("selected sink"),
                ));
            } else if line.contains("PCAP ") {
                return Err(Error::invalid("Corrupted or interleaved PCAP log line"));
            }
        }
    }
    Err(Error::invalid(
        "No complete selected capture in log; a BEGIN and END with all data are required",
    ))
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}
fn vacant(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(Error {
            kind: ErrorKind::AlreadyExists,
            message: format!("Refusing to overwrite {}", path.display()),
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Write a PCAP and JSON sidecar without replacing existing paths (including symlinks).
/// On invalid/incomplete captures, the .partial file remains for diagnosis.
pub fn export_log(source: &Path, output: &Path, index: u32) -> Result<Metadata> {
    require(index > 0, "Capture index must be positive")?;
    let partial = suffixed(output, ".partial");
    let sidecar = suffixed(output, ".json");
    for path in [output, &partial, &sidecar] {
        vacant(path)?;
    }
    let source = File::open(source)?;
    require(
        source.metadata()?.is_file(),
        "Input must be a regular log file",
    )?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let (metadata, file) = extract_log(BufReader::new(source), index, || {
        Ok(OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial)?)
    })?;
    file.sync_all()?;
    drop(file);
    let mut report = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(&mut report, &metadata).map_err(io::Error::other)?;
    report.write_all(b"\n")?;
    report.as_file().sync_all()?;
    report
        .persist_noclobber(&sidecar)
        .map_err(|e| Error::from(e.error))?;
    // TempPath provides portable no-replace publication; retain the partial on failure.
    let temp = tempfile::TempPath::try_from_path(&partial)?;
    if let Err(error) = temp.persist_noclobber(output) {
        let io_error = error.error;
        let _ = error.path.keep();
        return Err(io_error.into());
    }
    Ok(metadata)
}
