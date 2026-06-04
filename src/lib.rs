use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};
use xxhash_rust::xxh3::Xxh3;
use xxhash_rust::xxh64::Xxh64;

const BUFFER_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    Sha256,
    Xxh64,
    Blake3,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Checksum {
    Modern(Vec<u8>),
}

impl Algorithm {
    pub fn parse(name: &str, length: Option<u16>) -> Result<Self, String> {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "sha256" => Ok(Self::Sha256),
            "sha2" if matches!(length, Some(256)) => Ok(Self::Sha256),
            "sha2" => Err("--algorithm=sha2 requires --length=256 in this build".to_string()),
            "xxh64" => Ok(Self::Xxh64),
            "blake3" | "b3" => Ok(Self::Blake3),
            _ => Err(format!(
                "unsupported checksum algorithm: {name} (supported: sha256, xxh64, blake3)"
            )),
        }
    }

    pub fn digest_name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA256",
            Self::Xxh64 => "XXH64",
            Self::Blake3 => "BLAKE3",
        }
    }

    pub fn from_digest_name(name: &str) -> Option<Self> {
        Self::parse(name, None).ok()
    }
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn compute_reader(algorithm: Algorithm, reader: impl Read) -> io::Result<Checksum> {
    match algorithm {
        Algorithm::Sha256 => digest_reader::<Sha256>(reader),
        Algorithm::Xxh64 => {
            let digest = xxh64_reader(reader)?;
            Ok(Checksum::Modern(
                from_hex(&digest).expect("xxh64 hex digest is valid"),
            ))
        }
        Algorithm::Blake3 => blake3_reader(reader),
    }
}

pub fn compute_file(path: impl AsRef<Path>, algorithm: Algorithm) -> io::Result<Checksum> {
    let file = File::open(path)?;
    compute_reader(algorithm, file)
}

pub fn sha256_bytes(data: impl AsRef<[u8]>) -> String {
    let digest = Sha256::digest(data.as_ref());
    to_hex(&digest)
}

pub fn sha256_reader(reader: impl Read) -> io::Result<String> {
    let Checksum::Modern(digest) = digest_reader::<Sha256>(reader)?;
    Ok(to_hex(&digest))
}

pub fn sha256_file(path: impl AsRef<Path>) -> io::Result<String> {
    let file = File::open(path)?;
    sha256_reader(file)
}

pub fn xxh3_64_bytes(data: impl AsRef<[u8]>) -> String {
    format!("{:016x}", xxhash_rust::xxh3::xxh3_64(data.as_ref()))
}

pub fn xxh3_64_reader(mut reader: impl Read) -> io::Result<String> {
    let mut hasher = Xxh3::new();
    let mut buffer = [0_u8; BUFFER_SIZE];

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    Ok(format!("{:016x}", hasher.digest()))
}

pub fn xxh3_64_file(path: impl AsRef<Path>) -> io::Result<String> {
    let file = File::open(path)?;
    xxh3_64_reader(file)
}

pub fn xxh64_bytes(data: impl AsRef<[u8]>) -> String {
    format!("{:016x}", xxhash_rust::xxh64::xxh64(data.as_ref(), 0))
}

pub fn xxh64_reader(mut reader: impl Read) -> io::Result<String> {
    let mut hasher = Xxh64::new(0);
    let mut buffer = [0_u8; BUFFER_SIZE];

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    Ok(format!("{:016x}", hasher.digest()))
}

pub fn xxh64_file(path: impl AsRef<Path>) -> io::Result<String> {
    let file = File::open(path)?;
    xxh64_reader(file)
}

pub fn blake3_bytes(data: impl AsRef<[u8]>) -> String {
    let digest = blake3::hash(data.as_ref());
    to_hex(digest.as_bytes())
}

pub fn blake3_reader(mut reader: impl Read) -> io::Result<Checksum> {
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0_u8; BUFFER_SIZE];

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    Ok(Checksum::Modern(hasher.finalize().as_bytes().to_vec()))
}

pub fn blake3_file(path: impl AsRef<Path>) -> io::Result<String> {
    let file = File::open(path)?;
    let Checksum::Modern(digest) = blake3_reader(file)?;
    Ok(to_hex(&digest))
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }

    out
}

pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }

    let mut bytes = Vec::with_capacity(text.len() / 2);
    let raw = text.as_bytes();
    for index in (0..raw.len()).step_by(2) {
        let high = hex_value(raw[index])?;
        let low = hex_value(raw[index + 1])?;
        bytes.push((high << 4) | low);
    }
    Some(bytes)
}

fn digest_reader<D>(mut reader: impl Read) -> io::Result<Checksum>
where
    D: Digest + Default,
{
    let mut hasher = D::new();
    let mut buffer = [0_u8; BUFFER_SIZE];

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    Ok(Checksum::Modern(hasher.finalize().to_vec()))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_bytes_matches_known_value() {
        assert_eq!(
            sha256_bytes("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn reader_hashes_match_byte_hashes() {
        let data = b"airs hash test data";

        assert_eq!(sha256_reader(&data[..]).unwrap(), sha256_bytes(data));
        assert_eq!(xxh3_64_reader(&data[..]).unwrap(), xxh3_64_bytes(data));
        assert_eq!(xxh64_reader(&data[..]).unwrap(), xxh64_bytes(data));
        let Checksum::Modern(digest) = blake3_reader(&data[..]).unwrap();
        assert_eq!(to_hex(&digest), blake3_bytes(data));
    }

    #[test]
    fn parses_supported_algorithms() {
        assert_eq!(Algorithm::parse("sha256", None).unwrap(), Algorithm::Sha256);
        assert_eq!(
            Algorithm::parse("sha2", Some(256)).unwrap(),
            Algorithm::Sha256
        );
        assert_eq!(Algorithm::parse("xxh64", None).unwrap(), Algorithm::Xxh64);
        assert_eq!(Algorithm::parse("blake3", None).unwrap(), Algorithm::Blake3);
        assert!(Algorithm::parse("md5", None).is_err());
    }

    #[test]
    fn blake3_bytes_matches_known_value() {
        assert_eq!(
            blake3_bytes("abc"),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
    }

    #[test]
    fn xxh64_algorithm_returns_eight_digest_bytes() {
        let checksum = compute_reader(Algorithm::Xxh64, &b"123456789"[..]).unwrap();
        let Checksum::Modern(digest) = checksum;

        assert_eq!(digest.len(), 8);
        assert_eq!(to_hex(&digest), xxh64_bytes(b"123456789"));
    }

    #[test]
    fn version_matches_package_version() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
    }
}
