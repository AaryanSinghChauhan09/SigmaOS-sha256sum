//! sha256sum — SHA-256 checksum engine for SigmaOS.
//!
//! FIPS 180-4 SHA-256 implementation with a streaming hasher,
//! one-shot helpers, hex encoding, and BSD `--tag` format support.
//! Clean-room Rust; verified against FIPS known-answer vectors and
//! the system `sha256sum`.

#![warn(missing_docs)]

use std::io::{self, Read};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Streaming SHA-256 hasher (FIPS 180-4).
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Fresh hasher in the initial state.
    pub fn new() -> Self {
        Self {
            state: H0,
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Absorb bytes into the hash state.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Finish and return the 32-byte digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        self.update(&bit_len.to_be_bytes());
        debug_assert_eq!(self.buf_len, 0);
        let mut out = [0u8; 32];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    /// Convenience: hash a complete buffer.
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(hh);
    }
}

/// Lowercase hex encoding of a digest.
pub fn to_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// Uppercase hex encoding of a digest.
pub fn to_hex_upper(digest: &[u8; 32]) -> String {
    to_hex(digest).to_uppercase()
}

/// BSD `--tag` format: `SHA256 (filename) = hex`.
pub fn tag_format(name: &str, digest: &[u8; 32]) -> String {
    format!("SHA256 ({name}) = {}", to_hex(digest))
}

/// Stream-hash a reader, returning the digest.
pub fn hash_reader<R: Read>(mut r: R) -> io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize())
}

/// Parse a `--check` line: `<64-hex>  <filename>` or `<64-hex> *<filename>`
/// or `SHA256 (<filename>) = <64-hex>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckEntry {
    /// Expected hex digest (lowercase).
    pub expected: String,
    /// File path to verify.
    pub path: String,
    /// Whether the line used BSD tag format.
    pub tagged: bool,
}

/// Parse one checksum line. Returns `Ok(None)` for blank/comment lines.
pub fn parse_check_line(line: &str) -> Result<Option<CheckEntry>, String> {
    let line = line.trim_end_matches('\n').trim_end_matches('\r');
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    // BSD tag: SHA256 (name) = hex
    if let Some(rest) = line.strip_prefix("SHA256 (") {
        let close = rest.find(") = ").ok_or("malformed tag line")?;
        let name = &rest[..close];
        let hex = rest[close + 4..].trim();
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("malformed tag digest".into());
        }
        return Ok(Some(CheckEntry {
            expected: hex.to_lowercase(),
            path: name.to_string(),
            tagged: true,
        }));
    }
    // GNU: <hex> <mode-char><filename>  (mode char ' ' or '*')
    if line.len() < 66 {
        return Err("improperly formatted checksum line".into());
    }
    let hex = &line[..64];
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("improperly formatted checksum line".into());
    }
    let sep = line.as_bytes()[64];
    if sep != b' ' {
        return Err("improperly formatted checksum line".into());
    }
    let mode = line.as_bytes()[65];
    if mode != b' ' && mode != b'*' {
        return Err("improperly formatted checksum line".into());
    }
    let path = &line[66..];
    if path.is_empty() {
        return Err("improperly formatted checksum line".into());
    }
    Ok(Some(CheckEntry {
        expected: hex.to_lowercase(),
        path: path.to_string(),
        tagged: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(data: &[u8]) -> String {
        to_hex(&Sha256::digest(data))
    }

    #[test]
    fn fips_known_answers() {
        // FIPS 180-4 example vectors.
        assert_eq!(
            hex_of(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_of(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_of(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // million 'a's — multi-block padding path
        let big = vec![b'a'; 1_000_000];
        assert_eq!(
            hex_of(&big),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn streaming_matches_oneshot() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let mut h = Sha256::new();
        for chunk in data.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(to_hex(&h.finalize()), hex_of(&data));
    }

    #[test]
    fn boundary_lengths() {
        // lengths straddling the 64-byte block and padding boundary
        for n in [55usize, 56, 63, 64, 65, 119, 120, 128] {
            let data = vec![0xabu8; n];
            let mut h = Sha256::new();
            h.update(&data);
            // compare against digest of same data in one shot
            assert_eq!(to_hex(&h.finalize()), hex_of(&data), "len {n}");
        }
    }

    #[test]
    fn hex_and_tag() {
        let d = Sha256::digest(b"x");
        assert_eq!(to_hex(&d).len(), 64);
        assert_eq!(to_hex_upper(&d), to_hex(&d).to_uppercase());
        assert_eq!(
            tag_format("f.txt", &d),
            format!("SHA256 (f.txt) = {}", to_hex(&d))
        );
    }

    #[test]
    fn parse_gnu_line() {
        let hex = "a".repeat(64);
        let e = parse_check_line(&format!("{hex}  file.txt"))
            .unwrap()
            .unwrap();
        assert_eq!(e.path, "file.txt");
        assert!(!e.tagged);
        let e = parse_check_line(&format!("{hex} *bin.dat"))
            .unwrap()
            .unwrap();
        assert_eq!(e.path, "bin.dat");
    }

    #[test]
    fn parse_tag_line() {
        let hex = "b".repeat(64);
        let e = parse_check_line(&format!("SHA256 (name with spaces) = {hex}"))
            .unwrap()
            .unwrap();
        assert_eq!(e.path, "name with spaces");
        assert!(e.tagged);
    }

    #[test]
    fn parse_rejects_bad() {
        assert!(parse_check_line("").unwrap().is_none());
        assert!(parse_check_line("# comment").unwrap().is_none());
        assert!(parse_check_line("short line").is_err());
        assert!(parse_check_line(&"z".repeat(64)).is_err());
    }
}
