//! Cofre criptográfico nativo (AES-256-GCM + envelope encryption), `SecretString` com
//! limpeza de memória (`zeroize`) e `SecretScrubber` (Aho-Corasick) para redação em logs.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use aho_corasick::{AhoCorasick, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use std::collections::BTreeSet;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const ENC_PREFIX: &str = "enc:v1:";
const REDACTED: &str = "[REDACTED]";
const MIN_SCRUB_LEN: usize = 6;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// String sensível zerada na memória ao cair fora de escopo e ocultada em `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn into_string(mut self) -> String {
        std::mem::take(&mut *self.0)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Cofre local baseado em KEK de 256 bits para envelope encryption (DEKs e settings).
#[derive(Clone)]
pub struct NativeVault {
    kek: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for NativeVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeVault([REDACTED])")
    }
}

impl NativeVault {
    /// Carrega a KEK de 256 bits na ordem:
    /// 1. `$CREDENTIALS_DIRECTORY/cais-master.key` (se definida e o arquivo existir)
    /// 2. `CAIS_MASTER_KEY_FILE` (se definida)
    /// 3. `{data_dir}/master.key` (criada atomicamente com modo `0600` se não existir)
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        let creds_dir = non_empty_env_path("CREDENTIALS_DIRECTORY");
        let key_file = non_empty_env_path("CAIS_MASTER_KEY_FILE");
        Self::open_with_env(data_dir, creds_dir.as_deref(), key_file.as_deref())
    }

    fn open_with_env(data_dir: &Path, creds_dir: Option<&Path>, key_file: Option<&Path>) -> Result<Self, String> {
        if let Some(dir) = creds_dir
            && let Some(kek) = read_optional_kek(&dir.join("cais-master.key"))?
        {
            return Ok(Self { kek });
        }

        if let Some(path) = key_file {
            let bytes = Zeroizing::new(
                std::fs::read(path)
                    .map_err(|e| format!("falha ao ler CAIS_MASTER_KEY_FILE {}: {e}", path.display()))?,
            );
            return Ok(Self { kek: parse_kek(&bytes, path)? });
        }

        let master_path = data_dir.join("master.key");
        if let Some(kek) = read_optional_kek(&master_path)? {
            return Ok(Self { kek });
        }

        std::fs::create_dir_all(data_dir)
            .map_err(|e| format!("falha ao criar diretório de dados {}: {e}", data_dir.display()))?;

        let kek = Zeroizing::new(Self::generate_dek()?);
        let hex = hex_encode(kek.as_slice());
        let line = Zeroizing::new(format!("{}\n", &*hex));

        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
        let tmp_name = format!(".master.key.tmp.{}.{}", std::process::id(), &*hex_encode(&rand_bytes));
        let tmp_path = data_dir.join(tmp_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("falha ao criar arquivo temporário {}: {e}", tmp_path.display()))?;
        let _cleanup = RemoveOnDrop(tmp_path.clone());

        file.write_all(line.as_bytes()).map_err(|e| format!("falha ao gravar {}: {e}", tmp_path.display()))?;
        file.sync_all().map_err(|e| format!("falha ao sincronizar {}: {e}", tmp_path.display()))?;
        drop(file);

        match std::fs::hard_link(&tmp_path, &master_path) {
            Ok(()) => {
                #[cfg(unix)]
                if let Ok(dir) = std::fs::File::open(data_dir) {
                    let _ = dir.sync_all();
                }
                Ok(Self { kek })
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let bytes = Zeroizing::new(
                    std::fs::read(&master_path)
                        .map_err(|err| format!("falha ao ler {}: {err}", master_path.display()))?,
                );
                Ok(Self { kek: parse_kek(&bytes, &master_path)? })
            }
            Err(e) => Err(format!("falha ao publicar {}: {e}", master_path.display())),
        }
    }

    /// Gera uma KEK efêmera apenas em memória (ideal para testes `:memory:`).
    pub fn ephemeral() -> Self {
        let mut kek = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *kek).unwrap_or_else(|e| panic!("sem fonte de aleatoriedade para KEK efêmera: {e}"));
        Self { kek }
    }

    pub fn is_encrypted(s: &str) -> bool {
        s.starts_with(ENC_PREFIX)
    }

    pub fn generate_dek() -> Result<[u8; 32], String> {
        let mut dek = [0u8; 32];
        getrandom::fill(&mut dek).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
        Ok(dek)
    }

    pub fn encrypt_with_dek(dek: &[u8; 32], aad: &str, plaintext: &str) -> Result<String, String> {
        encrypt_bytes(dek, aad, plaintext.as_bytes())
    }

    pub fn decrypt_with_dek(dek: &[u8; 32], aad: &str, stored: &str) -> Result<String, String> {
        let mut plain = decrypt_bytes(dek, aad, stored)?;
        String::from_utf8(std::mem::take(&mut *plain)).map_err(|e| {
            let _z = Zeroizing::new(e.into_bytes());
            "conteúdo decifrado não é UTF-8 válido".to_string()
        })
    }

    pub fn wrap_dek(&self, scope: &str, dek: &[u8; 32]) -> Result<String, String> {
        encrypt_bytes(&self.kek, &format!("cais:dek:v1:{scope}"), dek)
    }

    pub fn unwrap_dek(&self, scope: &str, wrapped: &str) -> Result<[u8; 32], String> {
        let plain = decrypt_bytes(&self.kek, &format!("cais:dek:v1:{scope}"), wrapped)?;
        if plain.len() != 32 {
            return Err("DEK embrulhada com tamanho inválido".to_string());
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&plain);
        Ok(dek)
    }

    pub fn encrypt_setting(&self, key: &str, plaintext: &str) -> Result<String, String> {
        encrypt_bytes(&self.kek, &format!("cais:setting:v1:{key}"), plaintext.as_bytes())
    }

    pub fn decrypt_setting(&self, key: &str, stored: &str) -> Result<String, String> {
        let mut plain = decrypt_bytes(&self.kek, &format!("cais:setting:v1:{key}"), stored)?;
        String::from_utf8(std::mem::take(&mut *plain)).map_err(|e| {
            let _z = Zeroizing::new(e.into_bytes());
            "configuração decifrada não é UTF-8 válido".to_string()
        })
    }
}

/// Redator em passagem única (`AhoCorasick`) para segredos brutos e suas formas codificadas.
#[derive(Clone)]
pub struct SecretScrubber {
    ac: Option<AhoCorasick>,
}

impl fmt::Debug for SecretScrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretScrubber(..)")
    }
}

impl SecretScrubber {
    pub fn new<'a>(secrets: impl IntoIterator<Item = &'a str>) -> Self {
        let mut patterns = BTreeSet::new();
        for s in secrets {
            if s.len() < MIN_SCRUB_LEN {
                continue;
            }
            patterns.insert(s.to_string());
            patterns.insert(STANDARD.encode(s.as_bytes()));
            patterns.insert(URL_SAFE_NO_PAD.encode(s.as_bytes()));
            patterns.insert(percent_encode(s.as_bytes(), false));
            patterns.insert(percent_encode(s.as_bytes(), true));

            let basic = Zeroizing::new(format!("x-access-token:{s}"));
            patterns.insert(STANDARD.encode(basic.as_bytes()));
            patterns.insert(URL_SAFE_NO_PAD.encode(basic.as_bytes()));
        }

        let ac = if patterns.is_empty() {
            None
        } else {
            let mut list: Vec<String> = patterns.into_iter().collect();
            let built = AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&list)
                .unwrap_or_else(|e| panic!("falha ao construir autômato SecretScrubber: {e}"));
            for item in &mut list {
                item.zeroize();
            }
            Some(built)
        };
        Self { ac }
    }

    pub fn scrub(&self, text: &str) -> String {
        let Some(ac) = &self.ac else {
            return text.to_string();
        };
        let mut out = String::with_capacity(text.len());
        ac.replace_all_with(text, &mut out, |_mat, _matched, dst| {
            dst.push_str(REDACTED);
            true
        });
        out
    }
}

fn encrypt_bytes(key: &[u8; 32], aad: &str, plaintext: &[u8]) -> Result<String, String> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("sem fonte de aleatoriedade para nonce: {e}"))?;

    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad: aad.as_bytes() })
        .map_err(|_| "falha ao cifrar payload AES-256-GCM".to_string())?;

    let mut blob = Zeroizing::new(Vec::with_capacity(NONCE_LEN + ciphertext.len()));
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);

    Ok(format!("{ENC_PREFIX}{}", STANDARD.encode(&*blob)))
}

fn decrypt_bytes(key: &[u8; 32], aad: &str, stored: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let encoded = stored.strip_prefix(ENC_PREFIX).ok_or_else(|| "valor cifrado sem prefixo enc:v1:".to_string())?;
    let blob = Zeroizing::new(STANDARD.decode(encoded).map_err(|_| "base64 inválido em valor cifrado".to_string())?);
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err("payload cifrado truncado".to_string());
    }

    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    let plain = cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad: aad.as_bytes() })
        .map_err(|_| "falha na decifragem: chave, AAD ou payload inválido".to_string())?;

    Ok(Zeroizing::new(plain))
}

struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn read_optional_kek(path: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let bytes = Zeroizing::new(bytes);
            parse_kek(&bytes, path).map(Some)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("falha ao ler chave mestra em {}: {e}", path.display())),
    }
}

fn parse_kek(bytes: &[u8], path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    if bytes.len() == 32 {
        let mut kek = Zeroizing::new([0u8; 32]);
        kek.copy_from_slice(bytes);
        return Ok(kek);
    }

    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("chave mestra inválida em {}: esperado 32 bytes crus ou 64 chars hex", path.display()))?;
    let trimmed = text.trim();
    if trimmed.len() != 64 || !trimmed.is_ascii() {
        return Err(format!(
            "chave mestra inválida em {}: tamanho inesperado (esperado 32 bytes crus ou 64 chars hex)",
            path.display()
        ));
    }

    let mut kek = Zeroizing::new([0u8; 32]);
    for (i, slot) in kek.iter_mut().enumerate() {
        let pair = &trimmed[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("chave mestra inválida em {}: caractere hex inválido", path.display()))?;
    }
    Ok(kek)
}

fn hex_encode(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn percent_encode(bytes: &[u8], space_as_plus: bool) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else if space_as_plus && b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cais-vault-test-{name}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn secret_string_redacts_debug_exposes_and_extracts() {
        let s = SecretString::new("super-segredo-123".to_string());
        assert_eq!(s.expose(), "super-segredo-123");
        assert_eq!(format!("{s:?}"), "[REDACTED]");

        let clone = s.clone();
        assert_eq!(s, clone);
        assert_ne!(s, SecretString::new("outro-segredo-456".to_string()));
        assert_eq!(clone.into_string(), "super-segredo-123");
    }

    #[test]
    fn vault_open_creates_0600_master_key_and_reloads() {
        let dir = temp_dir("create");
        let v1 = NativeVault::open_with_env(&dir, None, None).unwrap();
        let key_path = dir.join("master.key");
        let content = std::fs::read_to_string(&key_path).unwrap();
        assert_eq!(content.len(), 65);
        assert!(content.ends_with('\n'));
        assert!(content.trim().chars().all(|c| c.is_ascii_hexdigit()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let v2 = NativeVault::open_with_env(&dir, None, None).unwrap();
        let wrapped = v1.wrap_dek("app:1", &[7u8; 32]).unwrap();
        assert_eq!(v2.unwrap_dek("app:1", &wrapped).unwrap(), [7u8; 32]);
        if std::env::var_os("CREDENTIALS_DIRECTORY").is_none() && std::env::var_os("CAIS_MASTER_KEY_FILE").is_none() {
            let v3 = NativeVault::open(&dir).unwrap();
            assert_eq!(v3.unwrap_dek("app:1", &wrapped).unwrap(), [7u8; 32]);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_open_concurrent_first_start_converges_to_same_kek() {
        use std::sync::{Arc, Barrier};

        let dir = temp_dir("concurrent");
        let barrier = Arc::new(Barrier::new(4));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let d = dir.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    NativeVault::open_with_env(&d, None, None).unwrap()
                })
            })
            .collect();

        let vaults: Vec<NativeVault> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let dek = [0x5au8; 32];
        let wrapped = vaults[0].wrap_dek("concurrent:test", &dek).unwrap();
        for v in &vaults {
            assert_eq!(v.unwrap_dek("concurrent:test", &wrapped).unwrap(), dek);
        }

        let entries: Vec<_> =
            std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(entries, vec!["master.key".to_string()]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_open_supports_master_key_file_hex_and_raw_and_precedence() {
        let dir = temp_dir("precedence");
        let creds_dir = temp_dir("creds");
        let explicit_file = dir.join("explicit.key");

        // 32 bytes crus começando/terminando com espaço e newline para garantir que raw não sofre trim.
        let mut raw_kek = [0x42u8; 32];
        raw_kek[0] = b' ';
        raw_kek[31] = b'\n';
        std::fs::write(&explicit_file, raw_kek).unwrap();

        // CREDENTIALS_DIRECTORY definida mas sem cais-master.key cai para CAIS_MASTER_KEY_FILE.
        let v_explicit = NativeVault::open_with_env(&dir, Some(&creds_dir), Some(&explicit_file)).unwrap();
        assert!(!dir.join("master.key").exists());

        // Mesma chave em hex com espaços/quebra de linha produz a mesma KEK.
        let explicit_hex = dir.join("explicit-hex.key");
        let hex_str = hex_encode(&raw_kek);
        std::fs::write(&explicit_hex, format!("  {}  \r\n", hex_str.to_uppercase())).unwrap();
        let v_hex = NativeVault::open_with_env(&dir, None, Some(&explicit_hex)).unwrap();
        let wrapped = v_explicit.wrap_dek("app:raw", &[9u8; 32]).unwrap();
        assert_eq!(v_hex.unwrap_dek("app:raw", &wrapped).unwrap(), [9u8; 32]);

        // Quando CREDENTIALS_DIRECTORY/cais-master.key existe, ela tem prioridade máxima.
        let cred_hex = hex_encode(&[0xabu8; 32]);
        std::fs::write(creds_dir.join("cais-master.key"), format!("{}\n", &*cred_hex)).unwrap();
        let v_cred = NativeVault::open_with_env(&dir, Some(&creds_dir), Some(&explicit_file)).unwrap();
        assert!(v_cred.unwrap_dek("app:raw", &wrapped).is_err());

        // CAIS_MASTER_KEY_FILE ausente ou inválido deve falhar explicitamente.
        assert!(NativeVault::open_with_env(&dir, None, Some(&dir.join("nao-existe.key"))).is_err());
        std::fs::write(&explicit_hex, "deadbeef\n").unwrap();
        assert!(NativeVault::open_with_env(&dir, None, Some(&explicit_hex)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&creds_dir);
    }

    #[test]
    fn envelope_encryption_roundtrip_and_tamper_detection() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<NativeVault>();

        let vault = NativeVault::ephemeral();
        let other_vault = NativeVault::ephemeral();
        let dek = NativeVault::generate_dek().unwrap();

        let wrapped = vault.wrap_dek("app:42", &dek).unwrap();
        assert!(NativeVault::is_encrypted(&wrapped));
        assert!(!NativeVault::is_encrypted("plain-text"));
        assert_eq!(vault.unwrap_dek("app:42", &wrapped).unwrap(), dek);
        assert!(vault.unwrap_dek("app:99", &wrapped).is_err());
        assert!(other_vault.unwrap_dek("app:42", &wrapped).is_err());

        let ct1 = NativeVault::encrypt_with_dek(&dek, "app:42:env:API_KEY", "segredo-top").unwrap();
        let ct2 = NativeVault::encrypt_with_dek(&dek, "app:42:env:API_KEY", "segredo-top").unwrap();
        assert_ne!(ct1, ct2, "nonces aleatórios devem produzir ciphertexts distintos");
        assert_eq!(NativeVault::decrypt_with_dek(&dek, "app:42:env:API_KEY", &ct1).unwrap(), "segredo-top");
        assert!(NativeVault::decrypt_with_dek(&dek, "app:42:env:OTHER", &ct1).is_err());

        // Adulteração de ciphertext / payload / prefixo.
        let b64 = ct1.strip_prefix("enc:v1:").unwrap();
        let mut raw = STANDARD.decode(b64).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        let tampered = format!("enc:v1:{}", STANDARD.encode(&raw));
        assert!(NativeVault::decrypt_with_dek(&dek, "app:42:env:API_KEY", &tampered).is_err());
        assert!(NativeVault::decrypt_with_dek(&dek, "app:42:env:API_KEY", "sem-prefixo").is_err());
        assert!(NativeVault::decrypt_with_dek(&dek, "app:42:env:API_KEY", "enc:v1:AAAA").is_err());

        let setting_ct = vault.encrypt_setting("hook_secret", "whsec_123456").unwrap();
        assert_eq!(vault.decrypt_setting("hook_secret", &setting_ct).unwrap(), "whsec_123456");
        assert!(vault.decrypt_setting("admin_token", &setting_ct).is_err());
    }

    #[test]
    fn secret_scrubber_redacts_all_variants_and_ignores_short() {
        let empty = SecretScrubber::new(["abc", "12345"]);
        assert_eq!(empty.scrub("abc 12345 ok"), "abc 12345 ok");

        let s1 = "ghp_tok+1/2= a";
        let s2 = "sk_live_abcdefgh";
        let s3 = "sk_live_abcdefghijklmnop";
        let scrubber = SecretScrubber::new([s1, s2, s3, "tiny"]);

        let b64_std = STANDARD.encode(s1.as_bytes());
        let b64_url = URL_SAFE_NO_PAD.encode(s1.as_bytes());
        let url_rfc = percent_encode(s1.as_bytes(), false);
        let url_plus = percent_encode(s1.as_bytes(), true);
        let basic_auth = STANDARD.encode(format!("x-access-token:{s1}"));

        let log = format!(
            "raw={s1} std={b64_std} url={b64_url} rfc={url_rfc} plus={url_plus} hdr=Basic {basic_auth} long={s3} short=tiny"
        );
        let cleaned = scrubber.scrub(&log);
        assert_eq!(
            cleaned,
            "raw=[REDACTED] std=[REDACTED] url=[REDACTED] rfc=[REDACTED] plus=[REDACTED] hdr=Basic [REDACTED] long=[REDACTED] short=tiny"
        );
    }
}
