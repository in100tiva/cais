//! Cliente leve S3/Cloudflare R2 em Rust puro com assinatura AWS SigV4 (`sha2` + `hook::hmac_sha256`).

use crate::hook::hmac_sha256;
use futures_util::StreamExt;
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use reqwest::{Client, StatusCode};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub prefix: String,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("access_key", &"[REDACTED]")
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

impl S3Config {
    pub fn validate(&self) -> Result<(), String> {
        let ep = self.endpoint.trim();
        if !(ep.starts_with("https://") || ep.starts_with("http://")) {
            return Err("endpoint S3 deve começar com https:// ou http://".to_string());
        }
        if self.bucket.trim().is_empty()
            || self.bucket.contains('/')
            || self.access_key.trim().is_empty()
            || self.secret_key.is_empty()
        {
            return Err("bucket, access_key e secret_key S3 são obrigatórios".to_string());
        }
        Ok(())
    }

    #[cfg(test)]
    pub async fn put_bytes(&self, key: &str, data: &[u8], content_type: &str) -> Result<(), String> {
        let payload_hash = hex(&Sha256::digest(data));
        let (url, hdrs) = self.signed_request("PUT", Some(key), "", &payload_hash, now_unix())?;
        let resp = http_client()?
            .put(&url)
            .headers(hdrs)
            .header(CONTENT_TYPE, content_type)
            .header(CONTENT_LENGTH, data.len().to_string())
            .body(data.to_vec())
            .send()
            .await
            .map_err(|e| format!("S3 PUT falhou: {e}"))?;
        ensure_ok(resp, "PUT").await?;
        Ok(())
    }

    pub async fn put_file_streaming(&self, key: &str, path: &Path, content_type: &str) -> Result<(), String> {
        let (len, payload_hash) = hash_file_streaming(path).await?;
        let (url, hdrs) = self.signed_request("PUT", Some(key), "", &payload_hash, now_unix())?;
        let file = tokio::fs::File::open(path)
            .await
            .map_err(|e| format!("falha ao abrir {} para upload S3: {e}", path.display()))?;
        let stream = futures_util::stream::try_unfold(file, |mut f| async move {
            let mut buf = vec![0u8; 64 * 1024];
            let n = f.read(&mut buf).await?;
            if n == 0 {
                Ok::<_, std::io::Error>(None)
            } else {
                buf.truncate(n);
                Ok(Some((buf, f)))
            }
        });
        let resp = http_client()?
            .put(&url)
            .headers(hdrs)
            .header(CONTENT_TYPE, content_type)
            .header(CONTENT_LENGTH, len.to_string())
            .body(reqwest::Body::wrap_stream(stream))
            .send()
            .await
            .map_err(|e| format!("S3 upload streaming falhou: {e}"))?;
        ensure_ok(resp, "PUT").await?;
        Ok(())
    }

    pub async fn get_to_file(&self, key: &str, dest: &Path) -> Result<u64, String> {
        let (url, hdrs) = self.signed_request("GET", Some(key), "", EMPTY_SHA256, now_unix())?;
        let resp = http_client()?.get(&url).headers(hdrs).send().await.map_err(|e| format!("S3 GET falhou: {e}"))?;
        let resp = ensure_ok(resp, "GET").await?;

        let mut file = tokio::fs::File::create(dest)
            .await
            .map_err(|e| format!("falha ao criar destino {}: {e}", dest.display()))?;
        let mut total = 0u64;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(|e| format!("erro ao baixar stream S3: {e}"))?;
            file.write_all(&bytes).await.map_err(|e| format!("erro ao gravar {}: {e}", dest.display()))?;
            total += bytes.len() as u64;
        }
        file.sync_all().await.map_err(|e| format!("erro ao sincronizar {}: {e}", dest.display()))?;
        Ok(total)
    }

    pub async fn delete_object(&self, key: &str) -> Result<(), String> {
        let (url, hdrs) = self.signed_request("DELETE", Some(key), "", EMPTY_SHA256, now_unix())?;
        let resp =
            http_client()?.delete(&url).headers(hdrs).send().await.map_err(|e| format!("S3 DELETE falhou: {e}"))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        ensure_ok(resp, "DELETE").await?;
        Ok(())
    }

    #[cfg(test)]
    pub async fn head_object(&self, key: &str) -> Result<Option<u64>, String> {
        let (url, hdrs) = self.signed_request("HEAD", Some(key), "", EMPTY_SHA256, now_unix())?;
        let resp = http_client()?
            .request(reqwest::Method::HEAD, &url)
            .headers(hdrs)
            .send()
            .await
            .map_err(|e| format!("S3 HEAD falhou: {e}"))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resp = ensure_ok(resp, "HEAD").await?;
        let len = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(Some(len))
    }

    pub async fn test_bucket(&self) -> Result<(), String> {
        let (url, hdrs) = self.signed_request("GET", None, "list-type=2&max-keys=1", EMPTY_SHA256, now_unix())?;
        let resp = http_client()?
            .get(&url)
            .headers(hdrs)
            .send()
            .await
            .map_err(|e| format!("falha ao conectar no bucket S3: {e}"))?;
        ensure_ok(resp, "LIST").await?;
        Ok(())
    }

    fn signed_request(
        &self,
        method: &str,
        key: Option<&str>,
        query: &str,
        payload_hash: &str,
        unix_secs: u64,
    ) -> Result<(String, reqwest::header::HeaderMap), String> {
        self.validate()?;
        let endpoint = self.endpoint.trim().trim_end_matches('/');
        let parsed = reqwest::Url::parse(endpoint).map_err(|e| format!("endpoint S3 inválido: {e}"))?;
        let host_hdr = match (parsed.host_str(), parsed.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => return Err("endpoint S3 sem host".to_string()),
        };

        let base_path = parsed.path().trim_end_matches('/');
        let full_key = key.map(|k| self.full_key(k)).unwrap_or_default();
        let raw_path = if full_key.is_empty() {
            format!("{base_path}/{}", self.bucket.trim())
        } else {
            format!("{base_path}/{}/{}", self.bucket.trim(), full_key)
        };
        let canonical_uri = sigv4_uri_encode(&raw_path, false);
        let canonical_query = canonicalize_query(query);
        let url = if canonical_query.is_empty() {
            format!("{}://{host_hdr}{canonical_uri}", parsed.scheme())
        } else {
            format!("{}://{host_hdr}{canonical_uri}?{canonical_query}", parsed.scheme())
        };

        let region = if self.region.trim().is_empty() { "auto" } else { self.region.trim() };
        let (date, amz_date) = format_amz_datetime(unix_secs);
        let sig = compute_sigv4(
            method,
            &canonical_uri,
            &canonical_query,
            &host_hdr,
            payload_hash,
            &date,
            &amz_date,
            region,
            self.access_key.trim(),
            &self.secret_key,
        );

        let mut map = reqwest::header::HeaderMap::new();
        map.insert(HOST, host_hdr.parse().map_err(|_| "header Host inválido".to_string())?);
        map.insert("x-amz-date", amz_date.parse().map_err(|_| "x-amz-date inválido".to_string())?);
        map.insert(
            "x-amz-content-sha256",
            payload_hash.parse().map_err(|_| "x-amz-content-sha256 inválido".to_string())?,
        );
        map.insert(AUTHORIZATION, sig.parse().map_err(|_| "Authorization inválido".to_string())?);
        Ok((url, map))
    }

    fn full_key(&self, key: &str) -> String {
        let p = self.prefix.trim().trim_matches('/');
        let k = key.trim().trim_start_matches('/');
        if p.is_empty() {
            k.to_string()
        } else if k.is_empty() {
            p.to_string()
        } else {
            format!("{p}/{k}")
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_sigv4(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host: &str,
    payload_hash: &str,
    date: &str,
    amz_date: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
) -> String {
    let canonical_headers = format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_req =
        format!("{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date}/{region}/s3/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", hex(&Sha256::digest(canonical_req.as_bytes())));

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}")
}

fn canonicalize_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (sigv4_uri_encode(k, true), sigv4_uri_encode(v, true))
        })
        .collect();
    pairs.sort();
    pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

fn sigv4_uri_encode(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

async fn hash_file_streaming(path: &Path) -> Result<(u64, String), String> {
    let mut file = tokio::fs::File::open(path).await.map_err(|e| format!("falha ao ler {}: {e}", path.display()))?;
    let len = file.metadata().await.map_err(|e| format!("falha ao ler metadata de {}: {e}", path.display()))?.len();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).await.map_err(|e| format!("falha ao ler {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((len, hex(&hasher.finalize())))
}

async fn ensure_ok(resp: reqwest::Response, op: &str) -> Result<reqwest::Response, String> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    let snippet: String = body.chars().take(300).collect();
    Err(format!("S3 {op} retornou {status}: {snippet}"))
}

fn http_client() -> Result<Client, String> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
            Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(300))
                .build()
                .map_err(|e| format!("erro ao criar cliente HTTP S3: {e}"))
        })
        .clone()
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn format_amz_datetime(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let sod = unix_secs % 86_400;
    let hh = sod / 3_600;
    let mm = (sod % 3_600) / 60;
    let ss = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);

    let date = format!("{y:04}{m:02}{d:02}");
    let amz = format!("{date}T{hh:02}{mm:02}{ss:02}Z");
    (date, amz)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_uri_encoding_and_canonical_signature_vector() {
        assert_eq!(sigv4_uri_encode("/bkt/dir/file name+1.tar.gz", false), "/bkt/dir/file%20name%2B1.tar.gz");
        assert_eq!(sigv4_uri_encode("a/b=c", true), "a%2Fb%3Dc");
        assert_eq!(canonicalize_query("max-keys=1&list-type=2"), "list-type=2&max-keys=1");

        // Vetor AWS SigV4 (PUT em us-east-1, 2013-05-24T00:00:00Z) com cabeçalhos canônicos determinísticos
        let auth = compute_sigv4(
            "PUT",
            "/examplebucket/test%20file.txt",
            "list-type=2&prefix=backups%2F",
            "s3.us-east-1.amazonaws.com",
            EMPTY_SHA256,
            "20130524",
            "20130524T000000Z",
            "us-east-1",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        assert_eq!(auth.split("Signature=").nth(1).unwrap().len(), 64);

        // Mesma entrada produz exatamente a mesma assinatura; alterar chave ou URI altera a assinatura.
        let auth_again = compute_sigv4(
            "PUT",
            "/examplebucket/test%20file.txt",
            "list-type=2&prefix=backups%2F",
            "s3.us-east-1.amazonaws.com",
            EMPTY_SHA256,
            "20130524",
            "20130524T000000Z",
            "us-east-1",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        assert_eq!(auth, auth_again);
        let auth_r2 = compute_sigv4(
            "PUT",
            "/examplebucket/test%20file.txt",
            "list-type=2&prefix=backups%2F",
            "acct.r2.cloudflarestorage.com",
            EMPTY_SHA256,
            "20261201",
            "20261201T120000Z",
            "auto",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        assert!(auth_r2.contains("/20261201/auto/s3/aws4_request"));
        assert_ne!(auth, auth_r2);
    }

    #[test]
    fn datetime_formatting_and_debug_redaction() {
        assert_eq!(format_amz_datetime(0), ("19700101".into(), "19700101T000000Z".into()));
        assert_eq!(format_amz_datetime(1_709_164_800), ("20240229".into(), "20240229T000000Z".into()));

        let cfg = S3Config {
            endpoint: "https://acct.r2.cloudflarestorage.com".into(),
            region: "auto".into(),
            bucket: "cais-backups".into(),
            access_key: "secret-access".into(),
            secret_key: "super-secret-key".into(),
            prefix: "/prod/".into(),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret-access") && !dbg.contains("super-secret-key"));
        assert_eq!(cfg.full_key("/app/db.tar.gz"), "prod/app/db.tar.gz");
    }

    #[tokio::test]
    async fn s3_operations_work_against_local_http_server() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::<String, Vec<u8>>::new()));
        let store_srv = std::sync::Arc::clone(&store);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let st = std::sync::Arc::clone(&store_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("").split('?').next().unwrap_or("").to_string();
                    let cl: usize = head
                        .lines()
                        .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")))
                        .and_then(|(_, v)| v.trim().parse().ok())
                        .unwrap_or(0);
                    while buf.len() < head_end + cl {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[head_end..head_end + cl].to_vec();
                    let (status, resp_body) = match method {
                        "PUT" => {
                            st.lock().unwrap().insert(path, body);
                            ("200 OK", Vec::new())
                        }
                        "GET" if path == "/bkt" => ("200 OK", b"<ListBucketResult/>".to_vec()),
                        "GET" => match st.lock().unwrap().get(&path).cloned() {
                            Some(d) => ("200 OK", d),
                            None => ("404 Not Found", Vec::new()),
                        },
                        "HEAD" => {
                            let found_len = st.lock().unwrap().get(&path).map(|d| d.len());
                            match found_len {
                                Some(n) => {
                                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n");
                                    let _ = sock.write_all(hdr.as_bytes()).await;
                                    return;
                                }
                                None => ("404 Not Found", Vec::new()),
                            }
                        }
                        "DELETE" => {
                            st.lock().unwrap().remove(&path);
                            ("204 No Content", Vec::new())
                        }
                        _ => ("405 Method Not Allowed", Vec::new()),
                    };
                    let hdr = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n", resp_body.len());
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                });
            }
        });

        let cfg = S3Config {
            endpoint: format!("http://{addr}"),
            region: "auto".into(),
            bucket: "bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            prefix: "p".into(),
        };
        cfg.test_bucket().await.unwrap();
        cfg.put_bytes("a.txt", b"hello", "text/plain").await.unwrap();
        assert_eq!(cfg.head_object("a.txt").await.unwrap(), Some(5));

        let dir = std::env::temp_dir().join(format!("cais-s3-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let up = dir.join("up.bin");
        let dn = dir.join("dn.bin");
        std::fs::write(&up, b"stream-bytes-123").unwrap();
        cfg.put_file_streaming("b.bin", &up, "application/octet-stream").await.unwrap();
        assert_eq!(cfg.get_to_file("b.bin", &dn).await.unwrap(), 16);
        assert_eq!(std::fs::read(&dn).unwrap(), b"stream-bytes-123");
        cfg.delete_object("b.bin").await.unwrap();
        assert_eq!(cfg.head_object("b.bin").await.unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
