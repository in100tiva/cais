//! Autenticação 2FA TOTP (RFC 6238, SHA-1 + Base32) e hashing de senhas via PBKDF2-HMAC-SHA256.

use crate::hook::hmac_sha256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use sha2::{Digest, Sha256};

const PBKDF2_ITERS: u32 = 210_000;
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Alfabeto de 32 caracteres sem `0`, `O`, `1`, `I` (evita ambiguidade visual e viés de módulo).
#[allow(dead_code)]
const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Gera segredo TOTP aleatório de 160 bits codificado em Base32 sem padding.
pub fn generate_secret_base32() -> Result<String, String> {
    let mut raw = [0u8; 20];
    getrandom::fill(&mut raw).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
    Ok(base32_encode(&raw))
}

/// Monta a URI `otpauth://totp/...` compatível com Google Authenticator / 1Password / Bitwarden.
pub fn otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    let iss = pct_encode(issuer);
    let acc = pct_encode(account);
    format!("otpauth://totp/{iss}:{acc}?secret={secret_b32}&issuer={iss}&algorithm=SHA1&digits=6&period=30")
}

/// Calcula o código TOTP (6 dígitos) para um timestamp Unix em segundos.
#[cfg(test)]
pub fn totp_at(secret_b32: &str, unix_secs: u64) -> Result<String, String> {
    totp_code(secret_b32, unix_secs, 6)
}

/// Verifica um código TOTP de 6 dígitos aceitando janela de ±1 passo de 30s em tempo constante.
pub fn verify_totp(secret_b32: &str, code: &str, now_unix: u64) -> Result<bool, String> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let step = now_unix / 30;
    let mut matched = false;
    for offset in [-1i64, 0, 1] {
        let candidate_step = match step.checked_add_signed(offset) {
            Some(s) => s,
            None => continue,
        };
        let expected = totp_code(secret_b32, candidate_step * 30, 6)?;
        matched |= constant_time_eq(code.as_bytes(), expected.as_bytes());
    }
    Ok(matched)
}

/// Gera hash PBKDF2-HMAC-SHA256 com salt aleatório de 128 bits (`$pbkdf2-sha256$i=...$salt$dk`).
pub fn hash_password(password: &str) -> Result<String, String> {
    if password.is_empty() {
        return Err("senha não pode ser vazia".to_string());
    }
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
    let dk = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERS);
    Ok(format!("$pbkdf2-sha256$i={PBKDF2_ITERS}${}${}", STANDARD_NO_PAD.encode(salt), STANDARD_NO_PAD.encode(dk)))
}

/// Verifica uma senha contra um hash no formato `$pbkdf2-sha256$i=<n>$<salt>$<dk>`.
/// Contas OAuth/convidadas sem senha (`stored` vazio) sempre retornam `false`.
pub fn verify_password(password: &str, stored: &str) -> bool {
    if stored.is_empty() || password.is_empty() {
        return false;
    }
    let rest = match stored.strip_prefix("$pbkdf2-sha256$i=") {
        Some(r) => r,
        None => return false,
    };
    let parts: Vec<&str> = rest.split('$').collect();
    if parts.len() != 3 {
        return false;
    }
    let Ok(iters) = parts[0].parse::<u32>() else { return false };
    if iters == 0 || iters > 2_000_000 {
        return false;
    }
    let Ok(salt) = STANDARD_NO_PAD.decode(parts[1]) else { return false };
    let Ok(expected) = STANDARD_NO_PAD.decode(parts[2]) else { return false };
    if expected.len() != 32 {
        return false;
    }
    let dk = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iters);
    constant_time_eq(&dk, &expected)
}

/// Gera `count` códigos de recuperação de uso único no formato `XXXX-XXXX` sem `0/O/1/I`.
#[allow(dead_code)]
pub fn generate_recovery_codes(count: usize) -> Result<Vec<String>, String> {
    let mut codes = Vec::with_capacity(count);
    let mut raw = [0u8; 8];
    for _ in 0..count {
        loop {
            getrandom::fill(&mut raw).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
            let mut formatted = String::with_capacity(9);
            for (idx, &b) in raw.iter().enumerate() {
                if idx == 4 {
                    formatted.push('-');
                }
                formatted.push(RECOVERY_ALPHABET[(b & 0x1f) as usize] as char);
            }
            if !codes.contains(&formatted) {
                codes.push(formatted);
                break;
            }
        }
    }
    Ok(codes)
}

/// Normaliza um código de recuperação (remove hífens/espaços, maiúsculas) e retorna o SHA-256 em hex.
#[allow(dead_code)]
pub fn hash_recovery_code(code: &str) -> String {
    let normalized: String =
        code.chars().filter(|c| !c.is_whitespace() && *c != '-').map(|c| c.to_ascii_uppercase()).collect();
    let digest = Sha256::digest(normalized.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn totp_code(secret_b32: &str, unix_secs: u64, digits: u32) -> Result<String, String> {
    let key = base32_decode(secret_b32)?;
    let counter = (unix_secs / 30).to_be_bytes();
    let mac = hmac_sha1(&key, &counter);
    let offset = (mac[19] & 0x0f) as usize;
    let bin = ((mac[offset] as u32 & 0x7f) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    let modulo = 10u32.pow(digits);
    Ok(format!("{:0width$}", bin % modulo, width = digits as usize))
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&sha1(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_in = Vec::with_capacity(64 + msg.len());
    inner_in.extend_from_slice(&block.map(|b| b ^ 0x36));
    inner_in.extend_from_slice(msg);
    let inner = sha1(&inner_in);

    let mut outer_in = Vec::with_capacity(64 + 20);
    outer_in.extend_from_slice(&block.map(|b| b ^ 0x5c));
    outer_in.extend_from_slice(&inner);
    sha1(&outer_in)
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in bytes {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean = input.trim().trim_end_matches('=');
    if clean.is_empty() {
        return Err("segredo Base32 vazio".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() * 5 / 8);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in clean.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        let upper = b.to_ascii_uppercase();
        let val = match upper {
            b'A'..=b'Z' => upper - b'A',
            b'2'..=b'7' => upper - b'2' + 26,
            _ => return Err("caractere inválido em segredo Base32".to_string()),
        };
        buf = (buf << 5) | val as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

fn pct_encode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_and_hmac_sha1_match_rfc_vectors() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn totp_matches_official_rfc6238_sha1_vectors() {
        // RFC 6238 Appendix B: ASCII("12345678901234567890") em Base32
        let secret_b32 = base32_encode(b"12345678901234567890");
        assert_eq!(secret_b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

        for (ts, want8) in [
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
        ] {
            assert_eq!(totp_code(&secret_b32, ts, 8).unwrap(), want8, "ts={ts}");
            let code6 = &want8[2..];
            assert_eq!(totp_at(&secret_b32, ts).unwrap(), code6);
            assert!(verify_totp(&secret_b32, code6, ts).unwrap());
            assert!(verify_totp(&secret_b32, code6, ts + 30).unwrap());
        }
        assert!(!verify_totp(&secret_b32, "000000", 59).unwrap());
        assert!(!verify_totp(&secret_b32, "12345", 59).unwrap());

        let lower = secret_b32.to_ascii_lowercase();
        assert_eq!(totp_at(&lower, 59).unwrap(), "287082");
        assert!(verify_totp(&lower, "287082", 59).unwrap());
    }

    #[test]
    fn secret_generation_otpauth_uri_and_pbkdf2_work() {
        let s = generate_secret_base32().unwrap();
        assert_eq!(s.len(), 32);
        let uri = otpauth_uri("Cais PaaS", "admin@cais.local", &s);
        assert!(uri.starts_with("otpauth://totp/Cais%20PaaS:admin%40cais.local?secret="));

        // RFC 6070 PBKDF2-HMAC-SHA256 vector (c=1)
        let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        let hex: String = dk.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(hex, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");

        let hash = hash_password("minha-senha-segura").unwrap();
        assert!(verify_password("minha-senha-segura", &hash));
        assert!(!verify_password("outra-senha", &hash));
        assert!(!verify_password("minha-senha-segura", "invalido"));
        assert!(!verify_password("minha-senha-segura", ""));
        assert!(!verify_password("", ""));
    }

    #[test]
    fn recovery_codes_format_alphabet_and_hashing_work() {
        assert!(generate_recovery_codes(0).unwrap().is_empty());

        let codes = generate_recovery_codes(8).unwrap();
        assert_eq!(codes.len(), 8);
        let unique: std::collections::HashSet<&String> = codes.iter().collect();
        assert_eq!(unique.len(), 8);

        for code in &codes {
            assert_eq!(code.len(), 9, "formato deve ser XXXX-XXXX: {code}");
            assert_eq!(code.as_bytes()[4], b'-');
            for (i, ch) in code.chars().enumerate() {
                if i == 4 {
                    continue;
                }
                assert!(!matches!(ch, '0' | 'O' | '1' | 'I'), "caractere ambíguo em {code}");
                assert!(RECOVERY_ALPHABET.contains(&(ch as u8)), "caractere fora do alfabeto: {code}");
            }
        }

        let sample = &codes[0];
        let h_exact = hash_recovery_code(sample);
        assert_eq!(h_exact.len(), 64);
        let no_dash = sample.replace('-', "").to_ascii_lowercase();
        let with_spaces = format!("  {} {}  ", &no_dash[..4], &no_dash[4..]);
        assert_eq!(hash_recovery_code(&no_dash), h_exact);
        assert_eq!(hash_recovery_code(&with_spaces), h_exact);
        assert_ne!(hash_recovery_code(&codes[1]), h_exact);
    }
}
