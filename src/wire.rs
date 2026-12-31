use anyhow::{Context, Result, bail, ensure};
use iroh::endpoint::{RecvStream, SendStream};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub(crate) const ALPN: &[u8] = b"spoj/tmsg/2";
pub(crate) const PROTOCOL_VERSION: u8 = 2;
const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RequestKind {
    Ping,
    Msg,
    Req,
    // Older servers ignore unknown header fields. A distinct kind prevents
    // a tagged call from ever invoking a legacy untagged handler.
    TaggedReq,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestHeader {
    pub(crate) v: u8,
    pub id: String,
    pub kind: RequestKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseHeader {
    pub(crate) v: u8,
    pub id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RequestHeader {
    pub fn new(
        kind: RequestKind,
        content_type: Option<String>,
        filename: Option<String>,
    ) -> Result<Self> {
        Ok(Self {
            v: PROTOCOL_VERSION,
            id: random_id()?,
            kind,
            tag: None,
            content_type,
            filename,
        })
    }
}

impl ResponseHeader {
    pub fn ok(id: String) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            ok: true,
            status: Some(0),
            content_type: None,
            filename: None,
            error: None,
        }
    }

    pub fn err(id: String, msg: impl Into<String>) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            ok: false,
            status: Some(1),
            content_type: None,
            filename: None,
            error: Some(msg.into()),
        }
    }

    pub fn with_status(
        id: String,
        ok: bool,
        status: i32,
        content_type: Option<String>,
        error: Option<String>,
    ) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            ok,
            status: Some(status),
            content_type,
            filename: None,
            error,
        }
    }
}

fn random_id() -> Result<String> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).context("generate message id")?;
    Ok(hex::encode(buf))
}

pub(crate) async fn write_frame<T: Serialize>(
    send: &mut SendStream,
    header: &T,
    body: &[u8],
) -> Result<()> {
    let hdr_bytes = serde_json::to_vec(header)?;
    ensure!(
        !hdr_bytes.is_empty() && hdr_bytes.len() <= MAX_HEADER_BYTES,
        "header size {} exceeds limit {}",
        hdr_bytes.len(),
        MAX_HEADER_BYTES
    );
    let len_prefix = (hdr_bytes.len() as u32).to_be_bytes();
    send.write_all(&len_prefix).await?;
    send.write_all(&hdr_bytes).await?;
    if !body.is_empty() {
        send.write_all(body).await?;
    }
    send.finish()?;
    Ok(())
}

pub(crate) async fn read_frame<T: for<'de> Deserialize<'de>>(
    recv: &mut RecvStream,
    max_body: usize,
) -> Result<(T, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .context("read frame header length")?;
    let hdr_len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        hdr_len > 0 && hdr_len <= MAX_HEADER_BYTES,
        "invalid frame header length {hdr_len}"
    );
    let mut hdr_bytes = vec![0u8; hdr_len];
    recv.read_exact(&mut hdr_bytes)
        .await
        .context("read frame header")?;
    let header: T = serde_json::from_slice(&hdr_bytes).context("parse frame header JSON")?;

    let body = recv
        .read_to_end(max_body.saturating_add(1))
        .await
        .context("read frame body")?;
    if body.len() > max_body {
        bail!("message body exceeds limit of {max_body} bytes");
    }
    Ok((header, body))
}

pub fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("attachment")
        .trim();
    let mut clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while clean.starts_with('.') {
        clean.remove(0);
    }
    if clean.is_empty() {
        clean = "attachment.bin".to_string();
    }
    if clean.len() > 120 {
        clean.truncate(120);
    }
    let stem_upper = clean
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    let reserved = matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved {
        clean.insert_str(0, "file_");
    }
    clean
}

pub fn save_attachment(
    save_dir: &Path,
    msg_id: &str,
    remote_filename: Option<&str>,
    body: &[u8],
) -> Result<PathBuf> {
    fs::create_dir_all(save_dir)
        .with_context(|| format!("create save directory {}", save_dir.display()))?;
    let short_id = &msg_id[..msg_id.len().min(12)];
    let clean_name = sanitize_filename(remote_filename.unwrap_or("payload.bin"));
    let mut candidate = save_dir.join(format!("{short_id}-{clean_name}"));
    for attempt in 0u32..100 {
        if attempt > 0 {
            candidate = save_dir.join(format!("{short_id}-{attempt}-{clean_name}"));
        }
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut f) => {
                f.write_all(body)?;
                f.sync_all()?;
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("write {}", candidate.display())),
        }
    }
    bail!(
        "could not allocate unique filename in {}",
        save_dir.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_sanitization_blocks_traversal_and_reserved() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename(r"C:\Windows\System32\cmd.exe"), "cmd.exe");
        assert_eq!(sanitize_filename("...hidden"), "hidden");
        assert_eq!(sanitize_filename("CON.txt"), "file_CON.txt");
        assert_eq!(sanitize_filename("///"), "attachment.bin");
    }
}
