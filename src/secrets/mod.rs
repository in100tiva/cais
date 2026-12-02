//! Abstração `SecretProvider` com suporte de 1ª classe ao KeyHybrid (Unix socket, HTTPS,
//! ETag/304, Zero-Exposure Proxy e SSE `secret.updated`) mais Infisical, Doppler, Vault/OpenBao e 1Password.

use crate::vault::SecretString;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use reqwest::header::IF_NONE_MATCH;
use reqwest::{Certificate, Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::sync::mpsc;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    NativeVault,
    KeyHybrid,
    Infisical,
    Doppler,
    HashiCorpVault,
    OnePassword,
}

impl ProviderKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "native" | "native_vault" => Ok(Self::NativeVault),
            "keyhybrid" | "key_hybrid" => Ok(Self::KeyHybrid),
            "infisical" => Ok(Self::Infisical),
            "doppler" => Ok(Self::Doppler),
            "vault" | "openbao" | "hashicorp_vault" => Ok(Self::HashiCorpVault),
            "1password" | "one_password" | "onepassword" => Ok(Self::OnePassword),
            other => Err(format!("provedor de secrets desconhecido: '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    pub supports_proxy: bool,
    pub supports_write: bool,
    pub supports_rotation_watch: bool,
    pub supports_namespaces: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMeta {
    pub key: String,
    pub kind: String,
    pub namespace: String,
    pub version: Option<u64>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone)]
pub enum FetchBatchResult {
    NotModified,
    Secrets {
        values: BTreeMap<String, SecretString>,
        etag: Option<String>,
        #[allow(dead_code)]
        versions: BTreeMap<String, u64>,
    },
}

#[derive(Debug, Clone)]
pub struct ProxyInjection {
    pub proxy_url: String,
    pub openai_base_url: String,
    pub token: SecretString,
    pub headers: BTreeMap<String, SecretString>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationEvent {
    pub event: String,
    pub namespace: String,
    pub alias: String,
    pub version: u64,
    pub action: String,
    pub timestamp: String,
}

pub trait SecretProvider: Send + Sync {
    fn id(&self) -> &str;
    fn kind(&self) -> ProviderKind;
    fn capabilities(&self) -> ProviderCapabilities;
    fn health(&self) -> BoxFuture<'_, Result<(), String>>;
    fn list_keys<'a>(&'a self, namespace: &'a str) -> BoxFuture<'a, Result<Vec<SecretMeta>, String>>;
    fn fetch_batch<'a>(
        &'a self,
        namespace: &'a str,
        keys: &'a [String],
        if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FetchBatchResult, String>>;
    fn resolve_proxy<'a>(
        &'a self,
        namespace: &'a str,
        alias: Option<&'a str>,
    ) -> BoxFuture<'a, Result<ProxyInjection, String>>;
    #[allow(dead_code)]
    fn put_secret<'a>(&'a self, namespace: &'a str, key: &'a str, value: &'a str) -> BoxFuture<'a, Result<(), String>>;
}

pub fn build_provider(id: &str, kind: ProviderKind, config_json: &str) -> Result<Box<dyn SecretProvider>, String> {
    let cfg: serde_json::Value =
        serde_json::from_str(config_json).map_err(|e| format!("configuração JSON do provedor inválida: {e}"))?;
    match kind {
        ProviderKind::KeyHybrid => Ok(Box::new(KeyHybridProvider::from_json(id, &cfg)?)),
        ProviderKind::Infisical => Ok(Box::new(InfisicalProvider::from_json(id, &cfg)?)),
        ProviderKind::Doppler => Ok(Box::new(DopplerProvider::from_json(id, &cfg)?)),
        ProviderKind::HashiCorpVault => Ok(Box::new(VaultOpenBaoProvider::from_json(id, &cfg)?)),
        ProviderKind::OnePassword => Ok(Box::new(OnePasswordProvider::from_json(id, &cfg)?)),
        ProviderKind::NativeVault => Err("NativeVault é gerenciado nativamente pelo banco local".to_string()),
    }
}

#[derive(Clone)]
pub enum KeyHybridEndpoint {
    Unix(PathBuf),
    Http(String),
}

/// Driver de 1ª classe do KeyHybrid: suporta `unix:///path`, `http://` e `https://` (com CA opcional),
/// tokens escopados `kh_st_*`, `ETag`/`304`, proxy zero-exposure e SSE `secret.updated`.
#[derive(Clone)]
pub struct KeyHybridProvider {
    id: String,
    endpoint: KeyHybridEndpoint,
    container_proxy_base: Option<String>,
    token: SecretString,
    http: Client,
}

impl KeyHybridProvider {
    pub fn new(
        id: &str,
        endpoint_url: &str,
        token: &str,
        ca_pem: Option<&str>,
        container_proxy_base: Option<&str>,
    ) -> Result<Self, String> {
        let ep_trim = endpoint_url.trim();
        let endpoint = if let Some(sock) = ep_trim.strip_prefix("unix://") {
            if sock.is_empty() {
                return Err("caminho de Unix socket KeyHybrid vazio".to_string());
            }
            KeyHybridEndpoint::Unix(PathBuf::from(sock))
        } else if ep_trim.starts_with("http://") || ep_trim.starts_with("https://") {
            KeyHybridEndpoint::Http(ep_trim.trim_end_matches('/').to_string())
        } else {
            return Err("endpoint KeyHybrid deve iniciar com unix://, http:// ou https://".to_string());
        };
        let tok = token.trim();
        if tok.is_empty() {
            return Err("token KeyHybrid não pode ser vazio".to_string());
        }
        let http = client_with_ca(ca_pem)?;
        Ok(Self {
            id: id.to_string(),
            endpoint,
            container_proxy_base: container_proxy_base.map(|s| s.trim_end_matches('/').to_string()),
            token: SecretString::new(tok.to_string()),
            http,
        })
    }

    fn from_json(id: &str, cfg: &serde_json::Value) -> Result<Self, String> {
        let ep = req_str(cfg, "endpoint")?;
        let tok = req_str(cfg, "token")?;
        let ca = cfg.get("ca_pem").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
        let proxy_base = cfg.get("container_proxy_base").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
        Self::new(id, ep, tok, ca, proxy_base)
    }

    /// Consome SSE `GET /api/keyhybrid/events` e emite eventos `secret.updated` no canal `tx`.
    pub async fn watch_rotation(&self, namespace: Option<&str>, tx: mpsc::Sender<RotationEvent>) -> Result<(), String> {
        let path = match namespace.filter(|s| !s.is_empty()) {
            Some(ns) => format!("/api/keyhybrid/events?namespace={}", url_enc(ns)),
            None => "/api/keyhybrid/events".to_string(),
        };
        match &self.endpoint {
            KeyHybridEndpoint::Http(base) => {
                let url = format!("{base}{path}");
                let resp = stream_client()?
                    .get(&url)
                    .header("X-KeyHybrid-Token", self.token.expose())
                    .send()
                    .await
                    .map_err(|e| format!("erro ao conectar SSE KeyHybrid: {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!("KeyHybrid SSE retornou {}", resp.status()));
                }
                let mut stream = resp.bytes_stream();
                let mut parser = SseLineParser::default();
                while let Some(chunk) = stream.next().await {
                    let bytes = chunk.map_err(|e| format!("erro lendo SSE KeyHybrid: {e}"))?;
                    for ev in parser.push(&bytes) {
                        if tx.send(ev).await.is_err() {
                            return Ok(());
                        }
                    }
                }
            }
            KeyHybridEndpoint::Unix(sock_path) => {
                let stream = UnixStream::connect(sock_path)
                    .await
                    .map_err(|e| format!("erro conectando Unix socket KeyHybrid {}: {e}", sock_path.display()))?;
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|e| format!("handshake HTTP Unix socket KeyHybrid falhou: {e}"))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let req = hyper::Request::builder()
                    .method(Method::GET)
                    .uri(&path)
                    .header("Host", "localhost")
                    .header("X-KeyHybrid-Token", self.token.expose())
                    .body(Full::new(Bytes::new()))
                    .map_err(|e| format!("erro montando request SSE Unix: {e}"))?;
                let resp = sender.send_request(req).await.map_err(|e| format!("request SSE Unix falhou: {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!("KeyHybrid SSE Unix retornou {}", resp.status()));
                }
                let mut body = resp.into_body();
                let mut parser = SseLineParser::default();
                while let Some(frame) = body.frame().await {
                    let frame = frame.map_err(|e| format!("erro lendo frame SSE Unix: {e}"))?;
                    if let Some(data) = frame.data_ref() {
                        for ev in parser.push(data) {
                            if tx.send(ev).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn call_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        if_none_match: Option<&str>,
    ) -> Result<(StatusCode, Option<String>, Vec<u8>), String> {
        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v).map_err(|e| format!("erro JSON KeyHybrid: {e}"))?,
            None => Vec::new(),
        };

        match &self.endpoint {
            KeyHybridEndpoint::Http(base) => {
                let url = format!("{base}{path}");
                let mut req = self.http.request(method, &url).header("X-KeyHybrid-Token", self.token.expose());
                if let Some(etag) = if_none_match {
                    req = req.header(IF_NONE_MATCH, etag);
                }
                if body.is_some() {
                    req = req.header("Content-Type", "application/json").body(body_bytes);
                }
                let resp = req.send().await.map_err(|e| format!("erro KeyHybrid HTTP {path}: {e}"))?;
                let status = resp.status();
                let etag = resp.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_string);
                let bytes = resp.bytes().await.unwrap_or_default().to_vec();
                Ok((status, etag, bytes))
            }
            KeyHybridEndpoint::Unix(sock_path) => {
                let stream = UnixStream::connect(sock_path)
                    .await
                    .map_err(|e| format!("erro conectando Unix socket {}: {e}", sock_path.display()))?;
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|e| format!("handshake HTTP Unix socket falhou: {e}"))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });

                let mut b = hyper::Request::builder()
                    .method(method)
                    .uri(path)
                    .header("Host", "localhost")
                    .header("X-KeyHybrid-Token", self.token.expose());
                if let Some(etag) = if_none_match {
                    b = b.header("If-None-Match", etag);
                }
                if body.is_some() {
                    b = b.header("Content-Type", "application/json");
                }
                let req = b
                    .body(Full::new(Bytes::from(body_bytes)))
                    .map_err(|e| format!("erro request KeyHybrid Unix: {e}"))?;
                let resp = sender.send_request(req).await.map_err(|e| format!("erro KeyHybrid Unix {path}: {e}"))?;
                let status = resp.status();
                let etag = resp.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_string);
                let bytes = resp.into_body().collect().await.map_err(|e| e.to_string())?.to_bytes().to_vec();
                Ok((status, etag, bytes))
            }
        }
    }
}

impl SecretProvider for KeyHybridProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::KeyHybrid
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            supports_proxy: true,
            supports_write: true,
            supports_rotation_watch: true,
            supports_namespaces: true,
        }
    }

    fn health(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let (status, _, bytes) = self.call_raw(Method::GET, "/api/keyhybrid/health", None, None).await?;
            if status.is_success() {
                return Ok(());
            }
            Err(format!("KeyHybrid /health retornou {status}: {}", snippet(&bytes)))
        })
    }

    fn list_keys<'a>(&'a self, namespace: &'a str) -> BoxFuture<'a, Result<Vec<SecretMeta>, String>> {
        Box::pin(async move {
            let path = if namespace.is_empty() {
                "/api/keyhybrid/keys".to_string()
            } else {
                format!("/api/keyhybrid/keys?namespace={}", url_enc(namespace))
            };
            let (status, _, bytes) = self.call_raw(Method::GET, &path, None, None).await?;
            if !status.is_success() {
                return Err(format!("KeyHybrid list_keys retornou {status}: {}", snippet(&bytes)));
            }
            let list: Vec<serde_json::Value> =
                serde_json::from_slice(&bytes).map_err(|e| format!("JSON inválido KeyHybrid list_keys: {e}"))?;
            Ok(list
                .into_iter()
                .filter_map(|item| {
                    Some(SecretMeta {
                        key: item["alias"].as_str()?.to_string(),
                        kind: item["kind"].as_str().unwrap_or("secret").to_string(),
                        namespace: item["namespace"].as_str().unwrap_or(namespace).to_string(),
                        version: item["version"].as_u64(),
                        updated_at: item["updated_at"].as_str().map(str::to_string),
                    })
                })
                .collect())
        })
    }

    fn fetch_batch<'a>(
        &'a self,
        namespace: &'a str,
        keys: &'a [String],
        if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FetchBatchResult, String>> {
        Box::pin(async move {
            let payload = json!({
                "aliases": keys,
                "namespace": namespace,
                "all": keys.is_empty(),
            });
            let (status, etag, bytes) =
                self.call_raw(Method::POST, "/api/keyhybrid/reveal", Some(&payload), if_none_match).await?;
            if status == StatusCode::NOT_MODIFIED {
                return Ok(FetchBatchResult::NotModified);
            }
            if !status.is_success() {
                return Err(format!("KeyHybrid reveal retornou {status}: {}", snippet(&bytes)));
            }
            let val: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|e| format!("JSON inválido KeyHybrid reveal: {e}"))?;
            let mut values = BTreeMap::new();
            if let Some(obj) = val["secrets"].as_object() {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        values.insert(k.clone(), SecretString::new(s.to_string()));
                    }
                }
            }
            let mut versions = BTreeMap::new();
            if let Some(obj) = val["versions"].as_object() {
                for (k, v) in obj {
                    if let Some(ver) = v.as_u64() {
                        versions.insert(k.clone(), ver);
                    }
                }
            }
            Ok(FetchBatchResult::Secrets { values, etag, versions })
        })
    }

    fn resolve_proxy<'a>(
        &'a self,
        namespace: &'a str,
        alias: Option<&'a str>,
    ) -> BoxFuture<'a, Result<ProxyInjection, String>> {
        Box::pin(async move {
            let base = match (&self.container_proxy_base, &self.endpoint) {
                (Some(b), _) => b.clone(),
                (None, KeyHybridEndpoint::Http(b)) => b.clone(),
                (None, KeyHybridEndpoint::Unix(_)) => "http://keyhybrid.cais.internal:8090".to_string(),
            };
            let proxy_url = match alias.filter(|s| !s.is_empty()) {
                Some(a) => format!("{base}/proxy/{a}"),
                None => format!("{base}/proxy"),
            };
            let openai_base_url = format!("{base}/v1");
            let mut headers = BTreeMap::new();
            headers.insert("X-KeyHybrid-Token".to_string(), self.token.clone());
            if !namespace.is_empty() {
                headers.insert("X-KeyHybrid-Namespace".to_string(), SecretString::new(namespace.to_string()));
            }
            Ok(ProxyInjection { proxy_url, openai_base_url, token: self.token.clone(), headers })
        })
    }

    fn put_secret<'a>(&'a self, namespace: &'a str, key: &'a str, value: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let payload = json!({
                "alias": key,
                "value": value,
                "kind": "secret",
                "namespace": namespace,
            });
            let (status, _, bytes) = self.call_raw(Method::POST, "/api/keyhybrid/keys", Some(&payload), None).await?;
            if status.is_success() {
                return Ok(());
            }
            Err(format!("KeyHybrid put_secret retornou {status}: {}", snippet(&bytes)))
        })
    }
}

#[derive(Default)]
struct SseLineParser {
    buf: String,
    event_name: String,
    data: Vec<String>,
}

impl SseLineParser {
    fn push(&mut self, bytes: &[u8]) -> Vec<RotationEvent> {
        let mut out = Vec::new();
        self.buf.push_str(&String::from_utf8_lossy(bytes));
        while let Some(nl) = self.buf.find('\n') {
            let line = self.buf[..nl].trim_end_matches('\r').to_string();
            self.buf.drain(..=nl);
            if line.is_empty() {
                if !self.data.is_empty() {
                    let payload = self.data.join("\n");
                    self.data.clear();
                    if self.event_name == "secret.updated"
                        && let Ok(ev) = serde_json::from_str::<RotationEvent>(&payload)
                    {
                        out.push(ev);
                    }
                }
                self.event_name.clear();
            } else if let Some(ev) = line.strip_prefix("event:") {
                self.event_name = ev.trim().to_string();
            } else if let Some(d) = line.strip_prefix("data:") {
                self.data.push(d.strip_prefix(' ').unwrap_or(d).to_string());
            }
        }
        out
    }
}

// ---------- Drivers HTTP leves adicionais (Infisical, Doppler, Vault/OpenBao, 1Password) ----------

struct InfisicalProvider {
    id: String,
    api_base: String,
    token: SecretString,
    project_id: String,
    environment: String,
}

impl InfisicalProvider {
    fn from_json(id: &str, cfg: &serde_json::Value) -> Result<Self, String> {
        Ok(Self {
            id: id.into(),
            api_base: cfg
                .get("api_base")
                .and_then(|v| v.as_str())
                .unwrap_or("https://app.infisical.com")
                .trim_end_matches('/')
                .into(),
            token: SecretString::new(req_str(cfg, "token")?.into()),
            project_id: req_str(cfg, "project_id")?.into(),
            environment: cfg.get("environment").and_then(|v| v.as_str()).unwrap_or("prod").into(),
        })
    }
}

impl SecretProvider for InfisicalProvider {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::Infisical
    }
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            supports_proxy: false,
            supports_write: false,
            supports_rotation_watch: false,
            supports_namespaces: true,
        }
    }
    fn health(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { self.list_keys("/").await.map(|_| ()) })
    }
    fn list_keys<'a>(&'a self, namespace: &'a str) -> BoxFuture<'a, Result<Vec<SecretMeta>, String>> {
        Box::pin(async move {
            let res = self.fetch_batch(namespace, &[], None).await?;
            match res {
                FetchBatchResult::Secrets { values, .. } => Ok(values
                    .into_keys()
                    .map(|k| SecretMeta {
                        key: k,
                        kind: "secret".into(),
                        namespace: namespace.into(),
                        version: None,
                        updated_at: None,
                    })
                    .collect()),
                FetchBatchResult::NotModified => Ok(Vec::new()),
            }
        })
    }
    fn fetch_batch<'a>(
        &'a self,
        namespace: &'a str,
        keys: &'a [String],
        _if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FetchBatchResult, String>> {
        Box::pin(async move {
            let path_param = if namespace.is_empty() { "/" } else { namespace };
            let url = format!(
                "{}/api/v3/secrets/raw?workspaceId={}&environment={}&secretPath={}",
                self.api_base,
                url_enc(&self.project_id),
                url_enc(&self.environment),
                url_enc(path_param)
            );
            let val: serde_json::Value = http_get_json(&url, self.token.expose(), None).await?;
            let mut values = BTreeMap::new();
            if let Some(arr) = val["secrets"].as_array() {
                for item in arr {
                    if let (Some(k), Some(v)) = (item["secretKey"].as_str(), item["secretValue"].as_str())
                        && (keys.is_empty() || keys.iter().any(|x| x == k))
                    {
                        values.insert(k.to_string(), SecretString::new(v.to_string()));
                    }
                }
            }
            Ok(FetchBatchResult::Secrets { values, etag: None, versions: BTreeMap::new() })
        })
    }
    fn resolve_proxy<'a>(&'a self, _: &'a str, _: Option<&'a str>) -> BoxFuture<'a, Result<ProxyInjection, String>> {
        Box::pin(async { Err("Infisical não suporta Proxy Zero-Exposure".to_string()) })
    }
    fn put_secret<'a>(&'a self, _: &'a str, _: &'a str, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("escrita via API Infisical não habilitada".to_string()) })
    }
}

struct DopplerProvider {
    id: String,
    api_base: String,
    token: SecretString,
    project: Option<String>,
    config: Option<String>,
}

impl DopplerProvider {
    fn from_json(id: &str, cfg: &serde_json::Value) -> Result<Self, String> {
        Ok(Self {
            id: id.into(),
            api_base: cfg
                .get("api_base")
                .and_then(|v| v.as_str())
                .unwrap_or("https://api.doppler.com")
                .trim_end_matches('/')
                .into(),
            token: SecretString::new(req_str(cfg, "token")?.into()),
            project: cfg.get("project").and_then(|v| v.as_str()).map(str::to_string),
            config: cfg.get("config").and_then(|v| v.as_str()).map(str::to_string),
        })
    }
}

impl SecretProvider for DopplerProvider {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::Doppler
    }
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            supports_proxy: false,
            supports_write: false,
            supports_rotation_watch: false,
            supports_namespaces: false,
        }
    }
    fn health(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { self.list_keys("").await.map(|_| ()) })
    }
    fn list_keys<'a>(&'a self, namespace: &'a str) -> BoxFuture<'a, Result<Vec<SecretMeta>, String>> {
        Box::pin(async move {
            let res = self.fetch_batch(namespace, &[], None).await?;
            match res {
                FetchBatchResult::Secrets { values, .. } => Ok(values
                    .into_keys()
                    .map(|k| SecretMeta {
                        key: k,
                        kind: "secret".into(),
                        namespace: namespace.into(),
                        version: None,
                        updated_at: None,
                    })
                    .collect()),
                FetchBatchResult::NotModified => Ok(Vec::new()),
            }
        })
    }
    fn fetch_batch<'a>(
        &'a self,
        _namespace: &'a str,
        keys: &'a [String],
        _if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FetchBatchResult, String>> {
        Box::pin(async move {
            let mut url = format!("{}/v3/configs/config/secrets/download?format=json", self.api_base);
            if let (Some(p), Some(c)) = (&self.project, &self.config) {
                url.push_str(&format!("&project={}&config={}", url_enc(p), url_enc(c)));
            }
            let val: serde_json::Value = http_get_json(&url, self.token.expose(), None).await?;
            let mut values = BTreeMap::new();
            if let Some(obj) = val.as_object() {
                for (k, v) in obj {
                    if let Some(s) = v.as_str()
                        && (keys.is_empty() || keys.iter().any(|x| x == k))
                    {
                        values.insert(k.clone(), SecretString::new(s.to_string()));
                    }
                }
            }
            Ok(FetchBatchResult::Secrets { values, etag: None, versions: BTreeMap::new() })
        })
    }
    fn resolve_proxy<'a>(&'a self, _: &'a str, _: Option<&'a str>) -> BoxFuture<'a, Result<ProxyInjection, String>> {
        Box::pin(async { Err("Doppler não suporta Proxy Zero-Exposure".to_string()) })
    }
    fn put_secret<'a>(&'a self, _: &'a str, _: &'a str, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("escrita via API Doppler não habilitada".to_string()) })
    }
}

struct VaultOpenBaoProvider {
    id: String,
    api_base: String,
    token: SecretString,
    mount: String,
}

impl VaultOpenBaoProvider {
    fn from_json(id: &str, cfg: &serde_json::Value) -> Result<Self, String> {
        Ok(Self {
            id: id.into(),
            api_base: req_str(cfg, "endpoint")?.trim_end_matches('/').into(),
            token: SecretString::new(req_str(cfg, "token")?.into()),
            mount: cfg.get("mount").and_then(|v| v.as_str()).unwrap_or("secret").trim_matches('/').into(),
        })
    }
}

impl SecretProvider for VaultOpenBaoProvider {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::HashiCorpVault
    }
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            supports_proxy: false,
            supports_write: false,
            supports_rotation_watch: false,
            supports_namespaces: true,
        }
    }
    fn health(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let url = format!("{}/v1/sys/health", self.api_base);
            let _: serde_json::Value = http_get_json(&url, self.token.expose(), Some("X-Vault-Token")).await?;
            Ok(())
        })
    }
    fn list_keys<'a>(&'a self, namespace: &'a str) -> BoxFuture<'a, Result<Vec<SecretMeta>, String>> {
        Box::pin(async move {
            let res = self.fetch_batch(namespace, &[], None).await?;
            match res {
                FetchBatchResult::Secrets { values, .. } => Ok(values
                    .into_keys()
                    .map(|k| SecretMeta {
                        key: k,
                        kind: "secret".into(),
                        namespace: namespace.into(),
                        version: None,
                        updated_at: None,
                    })
                    .collect()),
                FetchBatchResult::NotModified => Ok(Vec::new()),
            }
        })
    }
    fn fetch_batch<'a>(
        &'a self,
        namespace: &'a str,
        keys: &'a [String],
        _if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FetchBatchResult, String>> {
        Box::pin(async move {
            let path = namespace.trim_matches('/');
            let url = format!("{}/v1/{}/data/{path}", self.api_base, self.mount);
            let val: serde_json::Value = http_get_json(&url, self.token.expose(), Some("X-Vault-Token")).await?;
            let mut values = BTreeMap::new();
            if let Some(obj) = val["data"]["data"].as_object() {
                for (k, v) in obj {
                    if let Some(s) = v.as_str()
                        && (keys.is_empty() || keys.iter().any(|x| x == k))
                    {
                        values.insert(k.clone(), SecretString::new(s.to_string()));
                    }
                }
            }
            Ok(FetchBatchResult::Secrets { values, etag: None, versions: BTreeMap::new() })
        })
    }
    fn resolve_proxy<'a>(&'a self, _: &'a str, _: Option<&'a str>) -> BoxFuture<'a, Result<ProxyInjection, String>> {
        Box::pin(async { Err("Vault/OpenBao não suporta Proxy Zero-Exposure".to_string()) })
    }
    fn put_secret<'a>(&'a self, _: &'a str, _: &'a str, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("escrita via Vault KV não habilitada".to_string()) })
    }
}

struct OnePasswordProvider {
    id: String,
    api_base: String,
    token: SecretString,
    vault_id: String,
}

impl OnePasswordProvider {
    fn from_json(id: &str, cfg: &serde_json::Value) -> Result<Self, String> {
        Ok(Self {
            id: id.into(),
            api_base: req_str(cfg, "endpoint")?.trim_end_matches('/').into(),
            token: SecretString::new(req_str(cfg, "token")?.into()),
            vault_id: req_str(cfg, "vault_id")?.into(),
        })
    }
}

impl SecretProvider for OnePasswordProvider {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::OnePassword
    }
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            supports_proxy: false,
            supports_write: false,
            supports_rotation_watch: false,
            supports_namespaces: false,
        }
    }
    fn health(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let url = format!("{}/v1/vaults/{}", self.api_base, url_enc(&self.vault_id));
            let _: serde_json::Value = http_get_json(&url, self.token.expose(), None).await?;
            Ok(())
        })
    }
    fn list_keys<'a>(&'a self, namespace: &'a str) -> BoxFuture<'a, Result<Vec<SecretMeta>, String>> {
        Box::pin(async move {
            let url = format!("{}/v1/vaults/{}/items", self.api_base, url_enc(&self.vault_id));
            let list: Vec<serde_json::Value> = http_get_json(&url, self.token.expose(), None).await?;
            Ok(list
                .into_iter()
                .filter_map(|i| i["title"].as_str().map(str::to_string))
                .map(|k| SecretMeta {
                    key: k,
                    kind: "secret".into(),
                    namespace: namespace.into(),
                    version: None,
                    updated_at: None,
                })
                .collect())
        })
    }
    fn fetch_batch<'a>(
        &'a self,
        _namespace: &'a str,
        keys: &'a [String],
        _if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FetchBatchResult, String>> {
        Box::pin(async move {
            let url = format!("{}/v1/vaults/{}/items", self.api_base, url_enc(&self.vault_id));
            let items: Vec<serde_json::Value> = http_get_json(&url, self.token.expose(), None).await?;
            let mut values = BTreeMap::new();
            for item in items {
                let Some(id) = item["id"].as_str() else { continue };
                let title = item["title"].as_str().unwrap_or("");
                if !keys.is_empty() && !keys.iter().any(|k| k == title) {
                    continue;
                }
                let item_url = format!("{}/v1/vaults/{}/items/{}", self.api_base, url_enc(&self.vault_id), url_enc(id));
                let detail: serde_json::Value = http_get_json(&item_url, self.token.expose(), None).await?;
                if let Some(fields) = detail["fields"].as_array() {
                    for f in fields {
                        if let (Some(label), Some(val)) = (f["label"].as_str(), f["value"].as_str())
                            && (keys.is_empty() || keys.iter().any(|k| k == label || k == title))
                        {
                            let key = if label == "password" && !title.is_empty() { title } else { label };
                            values.insert(key.to_string(), SecretString::new(val.to_string()));
                        }
                    }
                }
            }
            Ok(FetchBatchResult::Secrets { values, etag: None, versions: BTreeMap::new() })
        })
    }
    fn resolve_proxy<'a>(&'a self, _: &'a str, _: Option<&'a str>) -> BoxFuture<'a, Result<ProxyInjection, String>> {
        Box::pin(async { Err("1Password Connect não suporta Proxy Zero-Exposure".to_string()) })
    }
    fn put_secret<'a>(&'a self, _: &'a str, _: &'a str, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("escrita 1Password não habilitada".to_string()) })
    }
}

async fn http_get_json<T: for<'de> Deserialize<'de>>(
    url: &str,
    token: &str,
    custom_header: Option<&str>,
) -> Result<T, String> {
    let client = shared_client()?;
    let mut req = client.get(url);
    req = match custom_header {
        Some(h) => req.header(h, token),
        None => req.bearer_auth(token),
    };
    let resp = req.send().await.map_err(|e| format!("erro HTTP provedor de secrets: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snip: String = text.chars().take(240).collect();
        return Err(format!("provedor retornou {status}: {snip}"));
    }
    serde_json::from_str(&text).map_err(|e| format!("JSON inválido do provedor: {e}"))
}

fn client_with_ca(ca_pem: Option<&str>) -> Result<Client, String> {
    let Some(pem) = ca_pem else {
        return shared_client();
    };
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = Certificate::from_pem(pem.as_bytes()).map_err(|e| format!("CA PEM inválida: {e}"))?;
    Client::builder()
        .add_root_certificate(cert)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("erro ao criar cliente TLS custom: {e}"))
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
                .map_err(|e| format!("erro ao criar cliente HTTP secrets: {e}"))
        })
        .clone()
}

fn stream_client() -> Result<Client, String> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
            Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .build()
                .map_err(|e| format!("erro ao criar cliente SSE secrets: {e}"))
        })
        .clone()
}

fn req_str<'a>(cfg: &'a serde_json::Value, key: &str) -> Result<&'a str, String> {
    cfg.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("campo '{key}' obrigatório no provedor de secrets"))
}

fn snippet(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).chars().take(240).collect()
}

fn url_enc(s: &str) -> String {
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UnixListener};

    #[tokio::test]
    async fn keyhybrid_provider_supports_unix_socket_etag_304_proxy_and_sse_rotation() {
        let dir = std::env::temp_dir().join(format!("cais-kh-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("kh.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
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
                    assert!(
                        head.contains("x-keyhybrid-token: kh_st_test_123")
                            || head.contains("X-KeyHybrid-Token: kh_st_test_123")
                    );

                    if path.starts_with("/api/keyhybrid/events") {
                        let sse = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n\
                                   event: secret.updated\n\
                                   data: {\"event\":\"secret.updated\",\"namespace\":\"app/prod\",\"alias\":\"OPENAI_KEY\",\"version\":2,\"action\":\"updated\",\"timestamp\":\"2026-12-01T00:00:00Z\"}\n\n";
                        let _ = sock.write_all(sse.as_bytes()).await;
                        return;
                    }
                    if path == "/api/keyhybrid/reveal"
                        && head.to_ascii_lowercase().contains("if-none-match: \"etag-v1\"")
                    {
                        let _ = sock.write_all(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n").await;
                        return;
                    }
                    let (headers, body) = if path == "/api/keyhybrid/health" {
                        ("HTTP/1.1 200 OK", json!({ "ok": true }).to_string())
                    } else if path.starts_with("/api/keyhybrid/keys") {
                        (
                            "HTTP/1.1 200 OK",
                            json!([{ "alias": "DB_URL", "kind": "secret", "namespace": "app/prod", "version": 1 }])
                                .to_string(),
                        )
                    } else if path == "/api/keyhybrid/reveal" {
                        (
                            "HTTP/1.1 200 OK\r\nETag: \"etag-v1\"",
                            json!({ "secrets": { "DB_URL": "postgres://ok" }, "versions": { "DB_URL": 1 } })
                                .to_string(),
                        )
                    } else {
                        ("HTTP/1.1 404 Not Found", "{}".into())
                    };
                    let raw = format!("{headers}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(raw.as_bytes()).await;
                });
            }
        });

        let p = KeyHybridProvider::new(
            "kh-local",
            &format!("unix://{}", sock_path.display()),
            "kh_st_test_123",
            None,
            Some("http://kh.cais.internal:8090"),
        )
        .unwrap();
        p.health().await.unwrap();
        let keys = p.list_keys("app/prod").await.unwrap();
        assert_eq!(keys[0].key, "DB_URL");

        let res = p.fetch_batch("app/prod", &["DB_URL".into()], None).await.unwrap();
        match res {
            FetchBatchResult::Secrets { values, etag, .. } => {
                assert_eq!(etag.as_deref(), Some("\"etag-v1\""));
                assert_eq!(values.get("DB_URL").unwrap().expose(), "postgres://ok");
            }
            FetchBatchResult::NotModified => panic!("esperado Secrets"),
        }
        let cached = p.fetch_batch("app/prod", &["DB_URL".into()], Some("\"etag-v1\"")).await.unwrap();
        assert!(matches!(cached, FetchBatchResult::NotModified));

        let inj = p.resolve_proxy("app/prod", Some("openai")).await.unwrap();
        assert_eq!(inj.proxy_url, "http://kh.cais.internal:8090/proxy/openai");
        assert_eq!(inj.openai_base_url, "http://kh.cais.internal:8090/v1");
        assert_eq!(inj.token.expose(), "kh_st_test_123");

        let (tx, mut rx) = mpsc::channel(4);
        p.watch_rotation(Some("app/prod"), tx).await.unwrap();
        let rot = rx.recv().await.unwrap();
        assert_eq!(rot.alias, "OPENAI_KEY");
        assert_eq!(rot.version, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn doppler_provider_fetches_secrets_over_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"API_KEY":"dp_secret_1"}"#;
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let prov = build_provider(
            "dop",
            ProviderKind::Doppler,
            &json!({ "api_base": format!("http://{addr}"), "token": "dp.st.1" }).to_string(),
        )
        .unwrap();
        let res = prov.fetch_batch("", &["API_KEY".into()], None).await.unwrap();
        match res {
            FetchBatchResult::Secrets { values, .. } => assert_eq!(values["API_KEY"].expose(), "dp_secret_1"),
            FetchBatchResult::NotModified => panic!("esperado Secrets"),
        }
    }
}
