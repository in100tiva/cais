//! Suíte Cloudflare Gratuita ("1-Token / 2 Cliques"): Onboarding, Tunnel, DNS + Universal SSL flat,
//! R2, Zero Trust Access SSO JWT, Origin CA (15 anos via Bearer), Cache Purge e helper DNS-01.

use crate::jwt_ring::{AccessClaims, verify_rs256_jwt_with_jwks};
use crate::vault::SecretString;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

pub const CF_FREE_UPLOAD_LIMIT_MB: u64 = 100;
pub const CF_IDLE_TIMEOUT_SECS: u64 = 100;
pub const CF_FREE_DNS_LIMIT: usize = 200;
const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const JWKS_TTL_SECS: u64 = 900;

/// CIDRs oficiais Cloudflare (IPv4 + IPv6) mais loopback local (`cloudflared` local).
pub const CLOUDFLARE_TRUSTED_CIDRS: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
    "127.0.0.1/32",
    "::1/128",
];

/// Deep link oficial da Cloudflare já pré-preenchido com as permissões do Cais (incluindo Tunnel).
/// A Cloudflare descarta calada a chave que não reconhece: `dns` e `argotunnel` foram conferidas no
/// formulário do painel em 03/12/2026 (`zone_dns` e `tunnel` sumiam e o token nascia sem DNS e Tunnel).
pub fn api_token_template_url(label: &str) -> String {
    let perms = r#"[{"key":"dns","type":"edit"},{"key":"ssl_and_certificates","type":"edit"},{"key":"cache","type":"purge"},{"key":"workers_r2","type":"edit"},{"key":"access","type":"edit"},{"key":"argotunnel","type":"edit"}]"#;
    let name = if label.trim().is_empty() { "Cais PaaS" } else { label.trim() };
    format!(
        "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys={}&accountId=*&zoneId=all&name={}",
        url_encode(perms),
        url_encode(name)
    )
}

/// Gera hostname plano de 1º nível (`pr-{pr}-{app}.{zone}`) compatível com Universal SSL gratuito `*.{zone}`.
pub fn flat_preview_hostname(pr: u64, app: &str, zone: &str) -> String {
    let clean_app: String = app
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    let clean_app = clean_app.trim_matches('-');
    let app_part = if clean_app.is_empty() { "app" } else { clean_app };
    let clean_zone = zone.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
    format!("pr-{pr}-{app_part}.{clean_zone}")
}

pub fn r2_s3_endpoint(account_id: &str) -> String {
    format!("https://{}.r2.cloudflarestorage.com", account_id.trim())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareAccount {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareZone {
    pub id: String,
    pub name: String,
    pub account_id: String,
    pub plan: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareDiscovery {
    pub token_status: String,
    pub accounts: Vec<CloudflareAccount>,
    pub zones: Vec<CloudflareZone>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelInfo {
    pub id: String,
    pub name: String,
    pub token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CloudflaredSpec {
    pub image: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, SecretString>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub id: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub proxied: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R2TempCreds {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessAppInfo {
    pub id: String,
    pub aud: String,
    pub domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginCaCert {
    pub id: String,
    pub certificate_pem: String,
    pub private_key_pem: String,
    pub expires_on: String,
}

#[derive(Clone)]
pub struct CloudflareClient {
    token: SecretString,
    api_base: String,
    http: Client,
    jwks_cache: Arc<RwLock<HashMap<String, (String, u64)>>>,
}

impl fmt::Debug for CloudflareClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareClient").field("api_base", &self.api_base).field("token", &"[REDACTED]").finish()
    }
}

impl CloudflareClient {
    pub fn new(token: &str) -> Result<Self, String> {
        Self::with_base(token, CF_API_BASE)
    }

    pub fn with_base(token: &str, api_base: &str) -> Result<Self, String> {
        let tok = token.trim();
        if tok.is_empty() {
            return Err("token Cloudflare não pode ser vazio".to_string());
        }
        Ok(Self {
            token: SecretString::new(tok.to_string()),
            api_base: api_base.trim_end_matches('/').to_string(),
            http: shared_client()?,
            jwks_cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub async fn verify_and_discover(&self) -> Result<CloudflareDiscovery, String> {
        let verify: serde_json::Value = self.api_json(Method::GET, "/user/tokens/verify", None).await?;
        let token_status = verify["status"].as_str().unwrap_or("active").to_string();
        let mut warnings = Vec::new();

        let accounts = match self.api_json::<Vec<serde_json::Value>>(Method::GET, "/accounts?per_page=50", None).await {
            Ok(list) => list
                .into_iter()
                .filter_map(|a| {
                    Some(CloudflareAccount { id: a["id"].as_str()?.into(), name: a["name"].as_str()?.into() })
                })
                .collect(),
            Err(e) => {
                warnings.push(format!("contas indisponíveis (permissão ausente): {e}"));
                Vec::new()
            }
        };

        let zones = match self.api_json::<Vec<serde_json::Value>>(Method::GET, "/zones?per_page=50", None).await {
            Ok(list) => list
                .into_iter()
                .filter_map(|z| {
                    Some(CloudflareZone {
                        id: z["id"].as_str()?.into(),
                        name: z["name"].as_str()?.into(),
                        account_id: z["account"]["id"].as_str().unwrap_or_default().into(),
                        plan: z["plan"]["legacy_id"].as_str().unwrap_or("free").into(),
                    })
                })
                .collect(),
            Err(e) => {
                warnings.push(format!("zonas indisponíveis (permissão ausente): {e}"));
                Vec::new()
            }
        };

        Ok(CloudflareDiscovery { token_status, accounts, zones, warnings })
    }

    pub async fn create_tunnel(&self, account_id: &str, name: &str) -> Result<TunnelInfo, String> {
        let path = format!("/accounts/{account_id}/cfd_tunnel");
        let res: serde_json::Value =
            self.api_json(Method::POST, &path, Some(json!({ "name": name, "config_src": "cloudflare" }))).await?;
        Ok(TunnelInfo {
            id: res["id"].as_str().ok_or("tunnel sem id")?.to_string(),
            name: res["name"].as_str().unwrap_or(name).to_string(),
            token: res["token"].as_str().map(str::to_string),
        })
    }

    pub async fn update_tunnel_ingress(
        &self,
        account_id: &str,
        tunnel_id: &str,
        proxy_http_port: u16,
        hostnames: &[String],
    ) -> Result<(), String> {
        let service = format!("http://127.0.0.1:{proxy_http_port}");
        let mut ingress: Vec<serde_json::Value> =
            hostnames.iter().map(|h| json!({ "hostname": h, "service": service })).collect();
        ingress.push(json!({ "service": "http_status:404" }));

        let path = format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations");
        let _: serde_json::Value =
            self.api_json(Method::PUT, &path, Some(json!({ "config": { "ingress": ingress } }))).await?;
        Ok(())
    }

    pub async fn delete_tunnel(&self, account_id: &str, tunnel_id: &str) -> Result<(), String> {
        let path = format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}");
        let _: serde_json::Value = self.api_json(Method::DELETE, &path, None).await?;
        Ok(())
    }

    /// Especificação segura de sidecar `cloudflared`: o token vai apenas em `env` (`--env-file`), nunca em `args`.
    pub fn cloudflared_container_spec(tunnel_token: &str) -> CloudflaredSpec {
        CloudflaredSpec {
            image: "cloudflare/cloudflared:latest".to_string(),
            args: vec!["tunnel".into(), "--no-autoupdate".into(), "run".into()],
            env: BTreeMap::from([("TUNNEL_TOKEN".to_string(), SecretString::new(tunnel_token.to_string()))]),
        }
    }

    pub async fn list_records(&self, zone_id: &str, name: Option<&str>) -> Result<Vec<DnsRecord>, String> {
        let path = match name {
            Some(n) => format!("/zones/{zone_id}/dns_records?per_page=250&name={}", url_encode(n)),
            None => format!("/zones/{zone_id}/dns_records?per_page=250"),
        };
        self.api_json(Method::GET, &path, None).await
    }

    pub async fn ensure_record(
        &self,
        zone_id: &str,
        rtype: &str,
        name: &str,
        content: &str,
        proxied: bool,
    ) -> Result<DnsRecord, String> {
        let all = self.list_records(zone_id, None).await?;
        if let Some(existing) =
            all.iter().find(|r| r.rtype.eq_ignore_ascii_case(rtype) && r.name.eq_ignore_ascii_case(name))
        {
            if existing.content == content && existing.proxied == proxied {
                return Ok(existing.clone());
            }
            let path = format!("/zones/{zone_id}/dns_records/{}", existing.id);
            return self
                .api_json(
                    Method::PUT,
                    &path,
                    Some(json!({ "type": rtype, "name": name, "content": content, "proxied": proxied })),
                )
                .await;
        }
        if all.len() >= CF_FREE_DNS_LIMIT {
            return Err(format!("zona Cloudflare atingiu limite de {CF_FREE_DNS_LIMIT} registros DNS"));
        }
        let path = format!("/zones/{zone_id}/dns_records");
        self.api_json(
            Method::POST,
            &path,
            Some(json!({ "type": rtype, "name": name, "content": content, "proxied": proxied })),
        )
        .await
    }

    pub async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), String> {
        let path = format!("/zones/{zone_id}/dns_records/{record_id}");
        let _: serde_json::Value = self.api_json(Method::DELETE, &path, None).await?;
        Ok(())
    }

    pub async fn create_r2_bucket(&self, account_id: &str, bucket_name: &str) -> Result<(), String> {
        let path = format!("/accounts/{account_id}/r2/buckets");
        match self.api_json::<serde_json::Value>(Method::POST, &path, Some(json!({ "name": bucket_name }))).await {
            Ok(_) => Ok(()),
            Err(e) if e.contains("409") || e.contains("already exists") => Ok(()),
            Err(e) => Err(e),
        }
    }

    #[allow(dead_code)]
    pub async fn create_r2_temp_credentials(
        &self,
        account_id: &str,
        bucket: &str,
        parent_access_key_id: &str,
        ttl_secs: u64,
    ) -> Result<R2TempCreds, String> {
        let path = format!("/accounts/{account_id}/r2/temporary-credentials");
        let body = json!({
            "bucket": bucket,
            "parentAccessKeyId": parent_access_key_id,
            "permission": "object-read-write",
            "ttlSeconds": ttl_secs.clamp(900, 31_536_000),
        });
        let res: serde_json::Value = self.api_json(Method::POST, &path, Some(body)).await?;
        Ok(R2TempCreds {
            access_key_id: res["accessKeyId"].as_str().ok_or("R2 sem accessKeyId")?.to_string(),
            secret_access_key: res["secretAccessKey"].as_str().ok_or("R2 sem secretAccessKey")?.to_string(),
            session_token: res["sessionToken"].as_str().ok_or("R2 sem sessionToken")?.to_string(),
        })
    }

    pub async fn create_access_app_with_policy(
        &self,
        account_id: &str,
        domain: &str,
        name: &str,
        allowed_emails: &[String],
    ) -> Result<AccessAppInfo, String> {
        let entries: Vec<&str> = allowed_emails.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
        if entries.is_empty() {
            return Err("informe ao menos um email ou @domínio permitido para política Cloudflare Access".into());
        }
        let mut include = Vec::with_capacity(entries.len());
        for item in entries {
            if let Some(dom) = item.strip_prefix('@') {
                if dom.is_empty() {
                    return Err("domínio permitido inválido em política Cloudflare Access".into());
                }
                include.push(json!({ "email_domain": { "domain": dom } }));
            } else {
                include.push(json!({ "email": { "email": item } }));
            }
        }

        let path = format!("/accounts/{account_id}/access/apps");
        let app: serde_json::Value = self
            .api_json(
                Method::POST,
                &path,
                Some(json!({ "name": name, "domain": domain, "type": "self_hosted", "session_duration": "24h" })),
            )
            .await?;
        let app_id = app["id"].as_str().ok_or("Access app sem id")?.to_string();
        let aud = app["aud"].as_str().unwrap_or_default().to_string();

        let pol_path = format!("/accounts/{account_id}/access/apps/{app_id}/policies");
        let _: serde_json::Value = self
            .api_json(
                Method::POST,
                &pol_path,
                Some(json!({ "name": format!("{name}-allow"), "decision": "allow", "include": include })),
            )
            .await?;
        Ok(AccessAppInfo { id: app_id, aud, domain: domain.to_string() })
    }

    pub async fn delete_access_app(&self, account_id: &str, app_id: &str) -> Result<(), String> {
        let path = format!("/accounts/{account_id}/access/apps/{app_id}");
        let _: serde_json::Value = self.api_json(Method::DELETE, &path, None).await?;
        Ok(())
    }

    /// Valida o JWT `Cf-Access-Jwt-Assertion` buscando e cacheando o JWKS de `{team_domain}/cdn-cgi/access/certs`.
    pub async fn verify_access_jwt(
        &self,
        team_domain: &str,
        token: &str,
        expected_aud: &str,
        now_unix: u64,
    ) -> Result<AccessClaims, String> {
        let base = if team_domain.starts_with("http://") || team_domain.starts_with("https://") {
            team_domain.trim_end_matches('/').to_string()
        } else {
            format!("https://{}", team_domain.trim_end_matches('/'))
        };
        let jwks = {
            let guard = self.jwks_cache.read().unwrap_or_else(|e| e.into_inner());
            guard.get(&base).filter(|(_, exp)| *exp > now_unix).map(|(j, _)| j.clone())
        };
        let jwks_json = match jwks {
            Some(cached) => cached,
            None => {
                let url = format!("{base}/cdn-cgi/access/certs");
                let resp = self.http.get(&url).send().await.map_err(|e| format!("erro ao buscar JWKS Access: {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!("JWKS Cloudflare Access retornou {}", resp.status()));
                }
                let text = resp.text().await.map_err(|e| format!("erro ao ler JWKS Access: {e}"))?;
                self.jwks_cache
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(base.clone(), (text.clone(), now_unix + JWKS_TTL_SECS));
                text
            }
        };
        verify_rs256_jwt_with_jwks(token, &jwks_json, expected_aud, Some(&base), now_unix)
    }

    /// Gera CSR via `rcgen` e emite certificado Origin CA de 15 anos (5.475 dias) usando `Authorization: Bearer`.
    pub async fn issue_origin_ca(&self, domains: &[String]) -> Result<OriginCaCert, String> {
        if domains.is_empty() {
            return Err("informe ao menos um domínio para Origin CA".to_string());
        }
        let params = rcgen::CertificateParams::new(domains.to_vec())
            .map_err(|e| format!("domínio inválido para CSR Origin CA: {e}"))?;
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("falha ao gerar chave ECDSA para Origin CA: {e}"))?;
        let csr = params.serialize_request(&key_pair).map_err(|e| format!("falha ao serializar CSR: {e}"))?;
        let csr_pem = csr.pem().map_err(|e| format!("falha ao codificar CSR PEM: {e}"))?;

        let body = json!({
            "hostnames": domains,
            "requested_validity": 5475,
            "request_type": "origin-ecc",
            "csr": csr_pem,
        });
        let res: serde_json::Value = self.api_json(Method::POST, "/certificates", Some(body)).await?;
        Ok(OriginCaCert {
            id: res["id"].as_str().unwrap_or_default().to_string(),
            certificate_pem: res["certificate"].as_str().ok_or("Origin CA sem certificate")?.to_string(),
            private_key_pem: key_pair.serialize_pem(),
            expires_on: res["expires_on"].as_str().unwrap_or_default().to_string(),
        })
    }

    pub async fn purge_cache(&self, zone_id: &str, urls: Option<&[String]>) -> Result<(), String> {
        let path = format!("/zones/{zone_id}/purge_cache");
        let payload = match urls {
            Some(list) if !list.is_empty() => json!({ "files": list }),
            _ => json!({ "purge_everything": true }),
        };
        let _: serde_json::Value = self.api_json(Method::POST, &path, Some(payload)).await?;
        Ok(())
    }

    async fn api_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, String> {
        let url = format!("{}{path}", self.api_base);
        let mut backoff_ms = 250u64;

        for attempt in 0..=3 {
            let mut req = self.http.request(method.clone(), &url).bearer_auth(self.token.expose());
            if let Some(ref payload) = body {
                req = req.json(payload);
            }
            let resp = req.send().await.map_err(|e| format!("erro na chamada Cloudflare {path}: {e}"))?;
            let status = resp.status();

            if status == StatusCode::TOO_MANY_REQUESTS && attempt < 3 {
                let wait_secs = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|s| s.min(10));
                let delay = wait_secs.map(Duration::from_secs).unwrap_or_else(|| Duration::from_millis(backoff_ms));
                tokio::time::sleep(delay).await;
                backoff_ms *= 2;
                continue;
            }

            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                let snippet: String = text.chars().take(300).collect();
                return Err(format!("Cloudflare {path} retornou {status}: {snippet}"));
            }
            let envelope: CfEnvelope<T> =
                serde_json::from_str(&text).map_err(|e| format!("resposta Cloudflare inválida em {path}: {e}"))?;
            if !envelope.success {
                let msg = envelope.errors.iter().filter_map(|e| e["message"].as_str()).collect::<Vec<_>>().join("; ");
                return Err(format!("Cloudflare {path} recusou: {msg}"));
            }
            return envelope.result.ok_or_else(|| format!("Cloudflare {path} retornou result vazio"));
        }
        Err(format!("Cloudflare {path} excedeu tentativas após 429"))
    }
}

/// Helper DNS-01 para o `Certs` usar via Cloudflare DNS API (`_acme-challenge.<domínio>`).
#[derive(Clone)]
pub struct CloudflareDns01 {
    client: CloudflareClient,
}

impl CloudflareDns01 {
    pub fn new(client: CloudflareClient) -> Self {
        Self { client }
    }

    pub async fn present_txt(&self, fqdn: &str, value: &str) -> Result<(), String> {
        let zone = self.find_zone_for_fqdn(fqdn).await?;
        let _ = self.client.ensure_record(&zone.id, "TXT", fqdn, value, false).await?;
        Ok(())
    }

    pub async fn cleanup_txt(&self, fqdn: &str, value: &str) -> Result<(), String> {
        let zone = self.find_zone_for_fqdn(fqdn).await?;
        let records = self.client.list_records(&zone.id, Some(fqdn)).await?;
        for rec in records {
            if rec.rtype.eq_ignore_ascii_case("TXT") && rec.content.trim_matches('"') == value {
                let _ = self.client.delete_record(&zone.id, &rec.id).await;
            }
        }
        Ok(())
    }

    async fn find_zone_for_fqdn(&self, fqdn: &str) -> Result<CloudflareZone, String> {
        let clean = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        let discovery = self.client.verify_and_discover().await?;
        discovery
            .zones
            .into_iter()
            .filter(|z| {
                let zn = z.name.to_ascii_lowercase();
                clean == zn || clean.ends_with(&format!(".{zn}"))
            })
            .max_by_key(|z| z.name.len())
            .ok_or_else(|| format!("nenhuma zona Cloudflare encontrada para '{fqdn}'"))
    }
}

#[derive(Deserialize)]
struct CfEnvelope<T> {
    success: bool,
    result: Option<T>,
    #[serde(default)]
    errors: Vec<serde_json::Value>,
}

fn shared_client() -> Result<Client, String> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
            Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| format!("erro ao criar cliente HTTP Cloudflare: {e}"))
        })
        .clone()
}

fn url_encode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rustls::SignatureScheme;
    use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn template_url_and_flat_hostname_and_cloudflared_spec() {
        let url = api_token_template_url("Prod Cais");
        assert!(url.starts_with("https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys="));
        let tem = |key: &str| url.contains(&url_encode(&format!("\"key\":\"{key}\"")));
        for key in ["dns", "ssl_and_certificates", "cache", "workers_r2", "access", "argotunnel"] {
            assert!(tem(key), "falta {key} em {url}");
        }
        assert!(!tem("zone_dns") && !tem("tunnel"), "chave que a Cloudflare descarta: {url}");
        assert!(url.contains("name=Prod%20Cais"));

        assert_eq!(flat_preview_hostname(42, "Meu_App", "*.Exemplo.COM."), "pr-42-meu-app.exemplo.com");
        assert_eq!(r2_s3_endpoint("acct123"), "https://acct123.r2.cloudflarestorage.com");

        let spec = CloudflareClient::cloudflared_container_spec("tok-secreto-tunnel");
        assert!(!spec.args.iter().any(|a| a.contains("tok-secreto-tunnel")));
        assert_eq!(spec.env.get("TUNNEL_TOKEN").unwrap().expose(), "tok-secreto-tunnel");
    }

    #[tokio::test]
    async fn cloudflare_client_handles_429_retry_ingress_origin_ca_bearer_and_access_jwt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = Arc::clone(&calls);

        // Chave RSA-2048 de teste para validar JWKS do Access SSO.
        let pem = "\
-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDFK96L7c/LEv4J
5hWKK9Taxr5YEv95Kdb/Pp/pJ2+t/MKH+hksyk0hSGk8Qm5+eInHKA/GKCTAcr+H
u4rTRWYyoFB4X40MpWLVrjK1YmBklWBBa3p33BuIQAXror5ukyti/E0zCV5SdZV/
OegcHJ5JuXlkAcHkerjDRD6CDod2Em8SWcQh3z+ryMk7s8Rr78fIg/oG7Emxgiza
qry07vsaS7i6uUo2NDCMouI4J4UH2UvrMeFU5gFf7ufcuZsqqDTYuk3RU3nkHorv
3wpQt0btGWzw0tKdy5N4XeJB1trKto8LXHai5nourlVX+iC5moKkRjJV2mb+qky+
bGr4SbkNAgMBAAECggEAMNyjRQgFE608OVXEhr4//It+BjOHDg65Uf3CATSdr39Q
8gOfk4L6xEG+molX+o2Cj1E1P4UZPnvxTQDD8YFkRy2FY59CRB0ENjH6LQsZGjQO
a4foDKYGSKidDv0AtkRQXzJpKzmqH0M2bhX6mGTbMSf+ljL9StLC0NkrqG1TUoXl
Wtg1xmT/Hurqoa6ZKqy3ZxTUTuXtmVUaIBZgjCQoaN5qQUK60GvqEKnJj3jtr6ui
9zi+QmU7gDGOGega9PFGjVY9WIyUKZtR2Q2Nr4OmWULGj2+lYYjVLBz9c/hbXRhV
NbHigYVU99QEiCRbvkKHwHb5cXlYHwVND9cZxh7R3QKBgQDv4wkSM85Sp+cus+Up
nXmDE3wrgcrQv1sMzKOVKJKRWZVBFTsh/kpSubdLR5bS3K64Yqj5YvYQjK3jx9+6
ooZ2482wHf1jzEVUF1RyYn9EPmeeHedndDB1brvxDsBPBip6vrH9KUgFSOtffhv8
xJDEik5cXqszaIIbBJHGES5N0wKBgQDSalJG/LKICpx96XflrKcxt2gwULty/9Ld
9ZaJYOBuh0bVuP3JFsDcQRpekZJ9iy/UusZTQSb4MgSHwTYrSvwwEXErJDaY41n8
wUD0cKYZNWJByvTM2ysAtE6k0JMw78npPFWbCv/wwd7Sqpz+26v4iIwBZnCjapEb
0FQ2EpYxnwKBgA2L/7YkcNFgJAESLa3U88jAL/HxCXgSZlzprY891FEbAv/C6Cz6
RE45qK06pLzRs5g8EhjLSuQSXbuQTQUoKnnKUZJRjz60iXG/Q4iWIWPENmvKeofw
GtB26WwqjheoXHvECx8l1qhdvtUMtR3oJ9jBir1Sp05m53oJHwZVcAz7AoGBALQn
tCpzUaiI7VQhATb0jHJUxjAX72aXAsRn8WvONlpsGIoEycXSZW4vj5RIr1QuR9Wr
1QKTVfpLWPWix+5pVWMSjAKUDur4PaPbEvI3QP90ZZxPWSnMvRTtTChxLJVJuWao
8eK9mEVauJ1G1wSesK8qujS4sNg59eQKiw+A+nehAoGBAI3LiKmKvEUlVLpnmYhH
C5f9i9X4K3pO+TrZbcTM1pH1QAUH2m8CYbhdeYTTjvBwZZqYn0v6MBoGCLrjZ327
nzKxxVHEvSMpnTWyYuTw5pH975NF+eu+oAfEC33i5SA8LgNksWm41VHttKO2EtKv
GlvqZdKBzKerbVBRqaVezOeV
-----END PRIVATE KEY-----";
        let der = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
        let key = rustls::crypto::ring::default_provider().key_provider.load_private_key(der).unwrap();
        let spki = key.public_key().unwrap();
        let (n, e) = parse_spki_ne(spki.as_ref());
        let jwks_body = json!({
            "keys": [{ "kty": "RSA", "alg": "RS256", "kid": "cf-k1", "n": URL_SAFE_NO_PAD.encode(n), "e": URL_SAFE_NO_PAD.encode(e) }]
        })
        .to_string();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let c = Arc::clone(&calls_srv);
                let jwks = jwks_body.clone();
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
                    let path = first.split_whitespace().nth(1).unwrap_or("");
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
                    let body_str = String::from_utf8_lossy(&buf[head_end..head_end + cl]).into_owned();

                    let (status, resp) = if path == "/user/tokens/verify" {
                        let idx = c.fetch_add(1, Ordering::Relaxed);
                        if idx == 0 {
                            let r = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                            let _ = sock.write_all(r.as_bytes()).await;
                            return;
                        }
                        ("200 OK", json!({ "success": true, "result": { "status": "active" } }).to_string())
                    } else if path.starts_with("/accounts") && path.ends_with("/configurations") {
                        assert!(body_str.contains("http://127.0.0.1:80"));
                        assert!(body_str.contains("http_status:404"));
                        ("200 OK", json!({ "success": true, "result": {} }).to_string())
                    } else if path == "/certificates" {
                        assert!(head.to_ascii_lowercase().contains("authorization: bearer cf-tok-123"));
                        assert!(!head.to_ascii_lowercase().contains("x-auth-user-service-key"));
                        assert!(body_str.contains("5475") && body_str.contains("BEGIN CERTIFICATE REQUEST"));
                        (
                            "200 OK",
                            json!({
                                "success": true,
                                "result": { "id": "cert-1", "certificate": "-----BEGIN CERTIFICATE-----\nOK\n-----END CERTIFICATE-----", "expires_on": "2041-01-01T00:00:00Z" }
                            })
                            .to_string(),
                        )
                    } else if path == "/accounts/acc1/access/apps" {
                        ("200 OK", json!({ "success": true, "result": { "id": "ap1", "aud": "aud-cf" } }).to_string())
                    } else if path == "/accounts/acc1/access/apps/ap1/policies" {
                        assert!(!body_str.contains("everyone"));
                        assert!(body_str.contains("alice@cais.dev") && body_str.contains("email_domain"));
                        ("200 OK", json!({ "success": true, "result": { "id": "pol1" } }).to_string())
                    } else if path == "/cdn-cgi/access/certs" {
                        ("200 OK", jwks)
                    } else {
                        ("200 OK", json!({ "success": true, "result": [] }).to_string())
                    };
                    let hdr =
                        format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", resp.len());
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let cf = CloudflareClient::with_base("cf-tok-123", &format!("http://{addr}")).unwrap();
        let disc = cf.verify_and_discover().await.unwrap();
        assert_eq!(disc.token_status, "active");
        assert!(calls.load(Ordering::Relaxed) >= 2);

        cf.update_tunnel_ingress("acc1", "tun1", 80, &["app.test".into()]).await.unwrap();
        let cert = cf.issue_origin_ca(&["app.test".into()]).await.unwrap();
        assert!(cert.certificate_pem.contains("BEGIN CERTIFICATE"));

        // Assina e verifica Access JWT via JWKS remoto cacheado.
        let signer = key.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256]).unwrap();
        let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT","kid":"cf-k1"}"#);
        let p = URL_SAFE_NO_PAD.encode(
            json!({
                "iss": format!("http://{addr}"),
                "aud": ["aud-cf"],
                "email": "alice@cais.dev",
                "exp": 1_800_000_000u64,
            })
            .to_string(),
        );
        let msg = format!("{h}.{p}");
        let sig = URL_SAFE_NO_PAD.encode(signer.sign(msg.as_bytes()).unwrap());
        let claims = cf
            .verify_access_jwt(&format!("http://{addr}"), &format!("{msg}.{sig}"), "aud-cf", 1_700_000_000)
            .await
            .unwrap();
        assert_eq!(claims.email.as_deref(), Some("alice@cais.dev"));

        // Access policy deve rejeitar lista vazia (fail-closed) e aceitar e-mail + @domínio.
        assert!(cf.create_access_app_with_policy("acc1", "panel.test", "panel", &[]).await.is_err());
        let app = cf
            .create_access_app_with_policy(
                "acc1",
                "panel.test",
                "panel",
                &["alice@cais.dev".into(), "@cais.dev".into()],
            )
            .await
            .unwrap();
        assert_eq!(app.id, "ap1");
    }

    fn parse_spki_ne(spki: &[u8]) -> (&[u8], &[u8]) {
        fn tlv(b: &[u8]) -> (u8, &[u8], &[u8]) {
            let tag = b[0];
            let (len, hl) = if b[1] < 0x80 {
                (b[1] as usize, 2)
            } else if b[1] == 0x81 {
                (b[2] as usize, 3)
            } else {
                (((b[2] as usize) << 8) | b[3] as usize, 4)
            };
            (tag, &b[hl..hl + len], &b[hl + len..])
        }
        let (_, body, _) = tlv(spki);
        let (_, _, rest) = tlv(body);
        let (_, bs, _) = tlv(rest);
        let (_, rsa_body, _) = tlv(&bs[1..]);
        let (_, n, rest2) = tlv(rsa_body);
        let (_, e, _) = tlv(rest2);
        (n.strip_prefix(&[0]).unwrap_or(n), e.strip_prefix(&[0]).unwrap_or(e))
    }
}
