//! The Tiny Messages v1 plaintext envelope and native hybrid age transport.

use std::{fmt, io::Read, iter, marker::PhantomData};

use age::{DecryptError, Decryptor, armor::ArmoredReader, pq, secrecy::ExposeSecret};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Deserializer, Serialize, de};
use sha2::{Digest, Sha256};

pub const MAX_TEXT: usize = 65_536;
pub const MAX_FILE: usize = 4 * 1024 * 1024;
pub const MAX_FILE_CIPHER: usize = 5 * 1024 * 1024;
const MAX_ARMOR: usize = 128 * 1024;
const MAX_HEADER: usize = 2048;
const MAX_AGE_HEADER: usize = 8 * 1024;
const VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileInfo {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Message {
    pub from: String,
    pub to: String,
    pub reply: Option<String>,
    pub text: String,
    pub file: Option<FileInfo>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    v: u8,
    repo: String,
    from: String,
    to: String,
    #[serde(deserialize_with = "Deserialize::deserialize")] // Required, but nullable.
    reply: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "file_present"
    )]
    file: Option<FileInfo>,
}

// Serde's derived struct visitor also accepts a sequence. The wire format requires
// objects, with duplicate and unknown field checks preserved by the struct visitor.
fn object<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    struct MapOnly<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for MapOnly<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(MapOnly(PhantomData))
}

fn file_present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<FileInfo>, D::Error> {
    object(d).map(Some)
}

pub fn generate() -> (String, String) {
    let id = pq::Identity::generate();
    (
        id.to_string().expose_secret().to_owned(),
        id.to_public().to_string(),
    )
}

fn identity(secret: &str) -> Result<pq::Identity> {
    ensure!(secret.len() <= 128, "invalid native age PQ identity");
    let id: pq::Identity = secret
        .parse()
        .map_err(|_| anyhow!("invalid native age PQ identity"))?;
    ensure!(
        id.to_string().expose_secret() == secret,
        "noncanonical native age PQ identity"
    );
    Ok(id)
}

pub fn public(secret: &str) -> Result<String> {
    Ok(identity(secret)?.to_public().to_string())
}

fn parse_recipient(key: &str) -> Result<pq::Recipient> {
    ensure!(key.len() <= 2048, "invalid native age PQ recipient");
    let recipient: pq::Recipient = key
        .parse()
        .map_err(|_| anyhow!("invalid native age PQ recipient"))?;
    ensure!(
        recipient.to_string() == key,
        "noncanonical native age PQ recipient"
    );
    Ok(recipient)
}

pub fn validate_recipient(recipient: &str) -> Result<()> {
    parse_recipient(recipient).map(|_| ())
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_addresses(genesis: &str, from: &str, to: &str) -> Result<()> {
    ensure!(lower_hex(genesis, 40), "invalid genesis commit ID");
    ensure!(
        lower_hex(from, 64) && lower_hex(to, 64),
        "invalid signing key digest"
    );
    Ok(())
}

fn validate_file_info(info: &FileInfo) -> Result<()> {
    let name = &info.name;
    ensure!(
        !name.is_empty()
            && name.len() <= MAX_HEADER
            && !matches!(name.as_str(), "." | "..")
            && !name.contains(['/', '\\'])
            && !name.chars().any(char::is_control),
        "invalid attachment display name"
    );
    ensure!(info.bytes <= MAX_FILE as u64, "attachment exceeds 4 MiB");
    ensure!(lower_hex(&info.sha256, 64), "invalid attachment digest");
    Ok(())
}

fn validate_content(msg: &Message) -> Result<()> {
    ensure!(
        msg.reply.as_deref().is_none_or(|id| lower_hex(id, 40)),
        "invalid reply commit ID"
    );
    ensure!(msg.text.len() <= MAX_TEXT, "message text exceeds 64 KiB");
    ensure!(
        !msg.text.is_empty() || msg.file.is_some(),
        "message is empty"
    );
    if let Some(file) = &msg.file {
        validate_file_info(file)?;
    }
    Ok(())
}

pub fn seal(recipient: &str, genesis: &str, msg: &Message) -> Result<Vec<u8>> {
    validate_addresses(genesis, &msg.from, &msg.to)?;
    validate_content(msg)?;
    let header = Header {
        v: VERSION,
        repo: genesis.to_owned(),
        from: msg.from.clone(),
        to: msg.to.clone(),
        reply: msg.reply.clone(),
        file: msg.file.clone(),
    };
    let mut plaintext =
        serde_json::to_vec(&header).map_err(|_| anyhow!("cannot encode message header"))?;
    ensure!(
        plaintext.len() <= MAX_HEADER,
        "message header exceeds 2 KiB"
    );
    plaintext.push(b'\n');
    plaintext.extend_from_slice(msg.text.as_bytes());
    let mut armor = age::encrypt_and_armor(&parse_recipient(recipient)?, &plaintext)
        .map_err(|_| anyhow!("cannot encrypt message"))?
        .into_bytes();
    // age writes native line endings, but the Git wire format is independent of the OS.
    if cfg!(windows) {
        armor.retain(|&b| b != b'\r');
    }
    Ok(armor)
}

pub fn open(
    secret: &str,
    genesis: &str,
    sender: &str,
    own: &str,
    data: &[u8],
) -> Result<Option<Message>> {
    validate_addresses(genesis, sender, own)?;
    ensure!(data.len() <= MAX_ARMOR, "armored message exceeds 128 KiB");
    let end = data
        .strip_suffix(b"\r\n")
        .or_else(|| data.strip_suffix(b"\n"))
        .unwrap_or(data);
    ensure!(
        data.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
            && end.ends_with(b"\n-----END AGE ENCRYPTED FILE-----"),
        "expected exactly one armored age message"
    );
    // Validate the entire public armor, even for mail we cannot decrypt.
    let mut ciphertext = Vec::new();
    ArmoredReader::new(data)
        .read_to_end(&mut ciphertext)
        .map_err(|_| anyhow!("invalid age armor"))?;
    let Some(plaintext) = decrypt(secret, &ciphertext, MAX_HEADER + 1 + MAX_TEXT)? else {
        return Ok(None);
    };
    let lf = plaintext
        .iter()
        .take(MAX_HEADER + 1)
        .position(|&b| b == b'\n')
        .context("missing or oversized message header")?;
    let header_bytes = &plaintext[..lf];
    ensure!(
        !header_bytes.contains(&b'\r'),
        "invalid message header line"
    );
    // Serde's parse errors may contain fragments of the plaintext.
    let mut json = serde_json::Deserializer::from_slice(header_bytes);
    let header: Header = object(&mut json)
        .and_then(|header| json.end().map(|()| header))
        .map_err(|_| anyhow!("invalid message header JSON"))?;
    ensure!(header.v == VERSION, "unsupported message version");
    ensure!(
        header.repo == genesis && header.from == sender && header.to == own,
        "message does not match repository, verified sender, or local recipient"
    );
    let text = std::str::from_utf8(&plaintext[lf + 1..])
        .map_err(|_| anyhow!("message text is not UTF-8"))?;
    let msg = Message {
        from: header.from,
        to: header.to,
        reply: header.reply,
        text: text.to_owned(),
        file: header.file,
    };
    validate_content(&msg)?;
    Ok(Some(msg))
}

pub fn seal_file(recipient: &str, name: &str, bytes: &[u8]) -> Result<(FileInfo, Vec<u8>)> {
    ensure!(bytes.len() <= MAX_FILE, "attachment exceeds 4 MiB");
    ensure!(name.len() <= MAX_HEADER, "invalid attachment display name");
    let info = FileInfo {
        name: name.to_owned(),
        bytes: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(bytes)),
    };
    validate_file_info(&info)?;
    let cipher = age::encrypt(&parse_recipient(recipient)?, bytes)
        .map_err(|_| anyhow!("cannot encrypt attachment"))?;
    Ok((info, cipher))
}

pub fn open_file(secret: &str, info: &FileInfo, data: &[u8]) -> Result<Vec<u8>> {
    validate_file_info(info)?;
    ensure!(
        data.len() <= MAX_FILE_CIPHER,
        "encrypted attachment exceeds 5 MiB"
    );
    let plaintext = decrypt(secret, data, info.bytes as usize)?
        .context("attachment is not encrypted to this device")?;
    ensure!(
        plaintext.len() as u64 == info.bytes,
        "attachment length mismatch"
    );
    ensure!(
        hex::encode(Sha256::digest(&plaintext)) == info.sha256,
        "attachment digest mismatch"
    );
    Ok(plaintext)
}

fn check_age_profile(data: &[u8]) -> Result<()> {
    // Bound the work of age's header parser and restrict its input to the one-recipient
    // profile. age still parses and authenticates the header itself. Rust age adds a
    // random, ignorable "-grease" stanza; Go age does not require it.
    let bounded = &data[..data.len().min(MAX_AGE_HEADER)];
    let lines = bounded
        .strip_prefix(b"age-encryption.org/v1\n")
        .context("expected binary age v1 ciphertext")?;
    let mut offset = bounded.len() - lines.len();
    let mut recipients = 0;
    for line in lines.split_inclusive(|&b| b == b'\n') {
        offset += line.len();
        if let Some(stanza) = line.strip_prefix(b"-> ") {
            let tag = stanza
                .split(|&b| b == b' ' || b == b'\n')
                .next()
                .unwrap_or_default();
            if tag == b"mlkem768x25519" {
                recipients += 1;
            } else {
                ensure!(tag.ends_with(b"-grease"), "unsupported age recipient type");
            }
        } else if line.starts_with(b"--- ") {
            // After the header, age has a 16-byte nonce and at least a 16-byte AEAD tag.
            ensure!(
                line.ends_with(b"\n") && data.len() - offset >= 32,
                "truncated age ciphertext"
            );
            ensure!(recipients == 1, "expected one native age PQ recipient");
            return Ok(());
        }
    }
    bail!("missing or oversized age header")
}

fn decrypt(secret: &str, ciphertext: &[u8], limit: usize) -> Result<Option<Vec<u8>>> {
    let identity = identity(secret)?;
    check_age_profile(ciphertext)?;
    let decryptor =
        Decryptor::new_buffered(ciphertext).map_err(|_| anyhow!("invalid age header"))?;
    let reader = match decryptor.decrypt(iter::once(&identity as &dyn age::Identity)) {
        Ok(reader) => reader,
        // For an anonymous recipient, a failed key unwrap cannot distinguish a key
        // miss from damage to the wrapped key. Payload integrity needs a matching key.
        Err(DecryptError::NoMatchingKeys) => return Ok(None),
        Err(_) => bail!("cannot authenticate age header"),
    };
    let mut plaintext = Vec::with_capacity((limit + 1).min(ciphertext.len()));
    // A successful bounded read must hit age's authenticated EOF, not Take's limit.
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut plaintext)
        .map_err(|_| anyhow!("cannot authenticate age payload through EOF"))?;
    ensure!(
        plaintext.len() <= limit,
        "age plaintext exceeds its size limit"
    );
    Ok(Some(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const REPO: &str = "0000000000000000000000000000000000000001";
    const FROM: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TO: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn message(text: &str) -> Message {
        Message {
            from: FROM.into(),
            to: TO.into(),
            reply: None,
            text: text.into(),
            file: None,
        }
    }

    fn header() -> String {
        format!(r#"{{"v":1,"repo":"{REPO}","from":"{FROM}","to":"{TO}","reply":null}}"#)
    }

    #[test]
    fn native_pq_keys_are_canonical() -> Result<()> {
        let (secret, recipient) = generate();
        assert!(secret.starts_with("AGE-SECRET-KEY-PQ-1"));
        assert!(recipient.starts_with("age1pq1"));
        assert_eq!(public(&secret)?, recipient);
        validate_recipient(&recipient)?;
        assert!(public(&format!("{secret}\n")).is_err());
        assert!(public(&secret.to_lowercase()).is_err());
        assert!(validate_recipient(&recipient.to_uppercase()).is_err());
        assert!(validate_recipient("ssh-ed25519 AAAA").is_err());
        Ok(())
    }

    #[test]
    fn message_binding_and_size() -> Result<()> {
        let (secret, key) = generate();
        let (other, _) = generate();
        let mut msg = message(&format!("\r\n{}\0\n", "é".repeat(MAX_TEXT / 2 - 2)));
        msg.reply = Some(REPO.into());
        assert_eq!(msg.text.len(), MAX_TEXT);
        let wire = seal(&key, REPO, &msg)?;
        assert!(!wire.contains(&b'\r'));
        assert_eq!(open(&secret, REPO, FROM, TO, &wire)?, Some(msg.clone()));
        assert!(open(&other, REPO, FROM, TO, &wire)?.is_none());
        assert!(open("not a secret", REPO, FROM, TO, &wire).is_err());
        assert!(open(&secret, REPO, TO, TO, &wire).is_err());
        assert!(open(&secret, REPO, FROM, FROM, &wire).is_err());
        assert!(open(&secret, &"2".repeat(40), FROM, TO, &wire).is_err());
        assert!(open(&secret, REPO, &FROM.to_uppercase(), TO, &wire).is_err());
        msg.text.push('!');
        assert!(seal(&key, REPO, &msg).is_err());
        assert!(seal(&key, REPO, &message("")).is_err());
        Ok(())
    }

    #[test]
    fn rejects_malformed_plaintext() -> Result<()> {
        let (secret, key) = generate();
        let recipient = parse_recipient(&key)?;
        let header = header();
        let reject = |plaintext: &[u8]| -> Result<()> {
            let wire = age::encrypt_and_armor(&recipient, plaintext)?;
            assert!(open(&secret, REPO, FROM, TO, wire.as_bytes()).is_err());
            Ok(())
        };
        for json in [
            header.replace(r#","reply":null"#, ""),
            header.replace("null", r#"null,"reply":null"#),
            header.replace("null", r#"null,"file":null"#),
            header.replace(
                "null",
                &format!(r#"null,"file":{{"name":"a","bytes":0,"bytes":0,"sha256":"{TO}"}}"#),
            ),
            header.replace("null", &format!(r#"null,"file":["a",0,"{TO}"]"#)),
            format!(
                r#"[1,"{REPO}","{FROM}","{TO}",null,{{"name":"a","bytes":0,"sha256":"{TO}"}}]"#
            ),
            header.replace("null", r#"null,"extra":"not supported""#),
            header.replace(r#""v":1"#, r#""v":2"#),
            header.replace("null", r#""1234""#),
            format!("{header}{}", " ".repeat(MAX_HEADER + 1 - header.len())),
        ] {
            reject(format!("{json}\nsynthetic").as_bytes())?;
        }
        reject(header.as_bytes())?;
        reject(&[header.as_bytes(), b"\n\xff"].concat())?;
        reject(format!("{header}\n{}", "x".repeat(MAX_TEXT + 1)).as_bytes())?;
        Ok(())
    }

    #[test]
    fn armor_and_recipient_profile() -> Result<()> {
        use age::armor::{ArmoredWriter, Format};

        let (secret, key) = generate();
        let (other, other_key) = generate();
        let msg = message("synthetic");
        let wire = seal(&key, REPO, &msg)?;
        let crlf = String::from_utf8(wire.clone())?.replace('\n', "\r\n");
        assert_eq!(open(&secret, REPO, FROM, TO, crlf.as_bytes())?, Some(msg));
        assert!(open(&other, REPO, FROM, TO, &wire[..wire.len() - 5]).is_err());
        assert!(open(&secret, REPO, FROM, TO, &[&wire[..], b"\n"].concat()).is_err());
        let plaintext = format!("{}\nsynthetic", header());
        let key = parse_recipient(&key)?;
        let other_key = parse_recipient(&other_key)?;
        let binary = age::encrypt(&key, plaintext.as_bytes())?;
        assert!(open(&secret, REPO, FROM, TO, &binary).is_err());
        let armor = ArmoredWriter::wrap_output(Vec::new(), Format::AsciiArmor)?;
        let mut enc =
            age::Encryptor::with_recipients([&key as &dyn age::Recipient, &other_key].into_iter())?
                .wrap_output(armor)?;
        enc.write_all(plaintext.as_bytes())?;
        assert!(open(&secret, REPO, FROM, TO, &enc.finish()?.finish()?).is_err());
        Ok(())
    }

    #[test]
    fn attachment_limits_and_authenticated_eof() -> Result<()> {
        let (secret, key) = generate();
        let (other, _) = generate();
        let mut bytes = vec![0xa9; MAX_FILE];
        let (info, mut wire) = seal_file(&key, "synthetic.dat", &bytes)?;
        assert!(wire.len() <= MAX_FILE_CIPHER);
        assert!(open_file(&secret, &info, &wire)? == bytes);
        assert!(open_file(&other, &info, &wire).is_err());
        let mut wrong = info.clone();
        wrong.sha256 = "0".repeat(64);
        assert!(open_file(&secret, &wrong, &wire).is_err());
        let mut wrong = info.clone();
        wrong.bytes -= 1;
        assert!(open_file(&secret, &wrong, &wire).is_err());
        assert!(open_file(&secret, &info, &wire[..wire.len() - 1]).is_err());
        wire.push(0);
        assert!(open_file(&secret, &info, &wire).is_err());
        bytes.push(0);
        assert!(seal_file(&key, "too-big", &bytes).is_err());
        assert!(seal_file(&key, "../synthetic", b"").is_err());

        let (empty_file, file_wire) = seal_file(&key, "synthetic.empty", b"")?;
        assert!(open_file(&secret, &empty_file, &file_wire)?.is_empty());
        let mut msg = message("");
        msg.file = Some(empty_file);
        assert_eq!(
            open(&secret, REPO, FROM, TO, &seal(&key, REPO, &msg)?)?,
            Some(msg)
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires the official age v1.4+ CLI on PATH"]
    fn age_cli_interop() -> Result<()> {
        use std::process::{Command, Stdio};

        fn run_age(args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
            let mut child = Command::new("age")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            child
                .stdin
                .take()
                .context("missing age stdin")?
                .write_all(input)?;
            let output = child.wait_with_output()?;
            ensure!(output.status.success(), "age CLI failed");
            Ok(output.stdout)
        }

        let (secret, key) = generate();
        let mut identity = tempfile::NamedTempFile::new()?;
        writeln!(identity, "{secret}")?;
        let path = identity
            .path()
            .to_str()
            .context("non-UTF-8 temporary path")?;
        let msg = message("synthetic interop 🌱\n");
        let plaintext = format!("{}\n{}", header(), msg.text);
        let wire = seal(&key, REPO, &msg)?;
        assert_eq!(run_age(&["-d", "-i", path], &wire)?, plaintext.as_bytes());
        let wire = run_age(&["-a", "-r", &key], plaintext.as_bytes())?;
        assert_eq!(open(&secret, REPO, FROM, TO, &wire)?, Some(msg));

        let synthetic = b"\x00\xff\x20";
        let (file, wire) = seal_file(&key, "synthetic.bin", synthetic)?;
        assert_eq!(run_age(&["-d", "-i", path], &wire)?, synthetic);
        let wire = run_age(&["-r", &key], synthetic)?;
        assert_eq!(open_file(&secret, &file, &wire)?, synthetic);
        Ok(())
    }
}
