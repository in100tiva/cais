//! Proxy reverso: roteia por domínio (Host) para o container do app em 127.0.0.1:PORTA.
//! Roda como processo separado (`cais proxy`) e relê as rotas do SQLite sozinho, então
//! reiniciar o painel não derruba os sites.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::client::legacy::{Client as HyperClient, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::db::Db;
use crate::tls;

pub type Body = BoxBody<Bytes, hyper::Error>;
type Client = HyperClient<HttpConnector, Body>;

/// Teto de conexões abertas (HTTP + HTTPS + túneis WebSocket) do processo: sem ele, um único
/// cliente abrindo sockets esgota os descritores de arquivo e derruba todos os sites.
pub static CONNS: Semaphore = Semaphore::const_new(MAX_EACH);
/// Teto de pedidos em andamento para os apps (um socket de upstream cada).
static UPSTREAMS: Semaphore = Semaphore::const_new(MAX_EACH);
const MAX_EACH: usize = 4096;
const DEFAULT_MAX_CONNS_PER_IP: usize = 256;
const DEFAULT_WS_IDLE_TIMEOUT_SECS: u64 = 600;
const GZIP_MAX_BYTES: usize = 8 * 1024 * 1024;
pub const TRUSTED_PROXIES_KEY: &str = "trusted_proxies";
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const SUPERVISOR_BACKOFF: Duration = Duration::from_secs(5);

fn ws_idle_timeout_from_env() -> Duration {
    let secs = std::env::var("CAIS_WS_IDLE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&s| s > 0)
        .unwrap_or(DEFAULT_WS_IDLE_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// Configura `TCP_NODELAY` e `SO_KEEPALIVE` (`time = 30s`, `interval = 10s`) no socket aceito.
pub(crate) fn configure_tcp(tcp: &tokio::net::TcpStream) {
    let _ = tcp.set_nodelay(true);
    let mut keepalive = socket2::TcpKeepalive::new().with_time(Duration::from_secs(30));
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "windows",
    ))]
    {
        keepalive = keepalive.with_interval(Duration::from_secs(10));
    }
    let _ = socket2::SockRef::from(tcp).set_tcp_keepalive(&keepalive);
}

/// Limitador de conexões simultâneas por IP com liberação garantida via RAII (`IpConnGuard`).
#[derive(Clone, Debug)]
pub struct IpConnLimiter {
    max: usize,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// Guarda RAII que decrementa o contador do IP ao sair de escopo.
#[derive(Debug)]
pub struct IpConnGuard {
    ip: IpAddr,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl IpConnLimiter {
    pub fn new(max: usize) -> Self {
        Self { max, counts: Arc::new(Mutex::new(HashMap::new())) }
    }

    pub fn from_env() -> Self {
        let max = std::env::var("CAIS_MAX_CONNS_PER_IP")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_CONNS_PER_IP);
        Self::new(max)
    }

    pub fn try_acquire(&self, ip: IpAddr) -> Option<IpConnGuard> {
        let ip = ip.to_canonical();
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = map.get(&ip).copied().unwrap_or(0);
        if count >= self.max {
            return None;
        }
        map.insert(ip, count + 1);
        Some(IpConnGuard { ip, counts: Arc::clone(&self.counts) })
    }
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.ip) {
            if *count <= 1 {
                map.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Faixa CIDR IPv4 ou IPv6 usada na validação de proxies confiáveis (ex.: Cloudflare).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4(u32, u32),
    V6(u128, u128),
}

impl IpCidr {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        match addr.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => {
                let p: u32 = match prefix {
                    Some(s) => s.parse().ok()?,
                    None => 32,
                };
                if p > 32 {
                    return None;
                }
                let mask = if p == 0 { 0 } else { !0u32 << (32 - p) };
                Some(Self::V4(u32::from(v4) & mask, mask))
            }
            IpAddr::V6(v6) => {
                let p: u32 = match prefix {
                    Some(s) => s.parse().ok()?,
                    None => 128,
                };
                if p > 128 {
                    return None;
                }
                let mask = if p == 0 { 0 } else { !0u128 << (128 - p) };
                Some(Self::V6(u128::from(v6) & mask, mask))
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip.to_canonical()) {
            (Self::V4(net, mask), IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6(net, mask), IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            (Self::V6(net, mask), IpAddr::V4(_)) => matches!(ip, IpAddr::V6(v6) if (u128::from(v6) & mask) == net),
            _ => false,
        }
    }
}

pub fn parse_trusted_proxies(csv: &str) -> Vec<IpCidr> {
    csv.split(',')
        .filter_map(|item| {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                return None;
            }
            let parsed = IpCidr::parse(trimmed);
            if parsed.is_none() {
                log!("proxy: CIDR invalido em trusted_proxies ignorado: {trimmed}");
            }
            parsed
        })
        .collect()
}

/// Encolhe os dois tetos para caberem no limite de descritores do processo. Sem isso, com o
/// limite padrão de 1024, os descritores acabariam muito antes de o teto de 4096 agir.
#[cfg(target_os = "linux")]
fn fit_caps_to_nofile() {
    // /proc em vez de getrlimit: evita `unsafe` e uma dependência só para ler um número.
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap_or_default();
    let soft = limits
        .lines()
        .find(|l| l.starts_with("Max open files"))
        .and_then(|l| l.split_whitespace().nth(3))
        .and_then(|n| n.parse::<usize>().ok());
    // 64 de folga: listeners, SQLite + WAL, cliente ACME, stdio.
    let Some(each) = soft.map(|s| (s.saturating_sub(64) / 2).max(16)) else { return };
    if each < MAX_EACH {
        CONNS.forget_permits(MAX_EACH - each);
        UPSTREAMS.forget_permits(MAX_EACH - each);
        log!(
            "proxy: limite de {} arquivos abertos -> teto de {each} conexoes. Para o teto cheio, suba o limite (LimitNOFILE=16384 no systemd ou `ulimit -n 16384`).",
            soft.unwrap_or(0)
        );
    }
}

// Nos testes 5 s: acima dos ~2 s de conexão recusada no Windows, curto para exercitar o 504.
const IDLE_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 60 });

const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Cabeçalhos que só o proxy pode afirmar. O que o cliente mandar com esses nomes é descartado
/// (salvo quando o remetente está em `trusted_proxies`, após extrair IP e esquema efetivos).
const EDGE_ONLY: [&str; 10] = [
    "forwarded",
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-scheme",
    "x-forwarded-ssl",
    "cf-connecting-ip",
    "cf-visitor",
];

/// Regras e destino de roteamento por domínio.
#[derive(Debug, Clone)]
pub struct RouteTarget {
    pub upstream: Option<SocketAddr>,
    pub redirect_www: Option<String>,
    pub basic_auth_hash: Option<String>,
    pub maintenance_mode: bool,
    pub gzip: bool,
}

impl RouteTarget {
    pub fn simple(addr: SocketAddr) -> Self {
        Self { upstream: Some(addr), redirect_www: None, basic_auth_hash: None, maintenance_mode: false, gzip: false }
    }
}

pub struct State {
    client: Client,
    /// domínio (minúsculo, sem porta) -> regras e destino do container.
    pub routes: RwLock<HashMap<String, RouteTarget>>,
    /// Store de certificados ACME e customizados (também atende desafios HTTP-01).
    certs: Option<Arc<tls::Certs>>,
    /// Se true, pedido em HTTP puro vira 308 para https quando `certs.has_cert(&key)` é true.
    redirect_https: bool,
    /// Domínio do webhook e endereço do painel. Nesse domínio só `POST /hooks/github` é
    /// encaminhado; todo o resto é 404, então a API de administração nunca fica exposta.
    pub hook: RwLock<Option<(String, SocketAddr)>>,
    /// Faixas CIDR confiáveis para leitura de cabeçalhos de proxy (`CF-Connecting-IP`,
    /// `X-Forwarded-For`, `X-Forwarded-Proto`, `CF-Visitor`). Vazio = não confia em nenhum.
    pub trusted_proxies: RwLock<Vec<IpCidr>>,
    /// Teto simultâneo de conexões por IP compartilhado entre HTTP e HTTPS.
    pub ip_limiter: IpConnLimiter,
    /// Prazo de ociosidade para encerrar túneis WebSocket silenciosos.
    ws_idle_timeout: Duration,
}

impl State {
    #[cfg(test)]
    pub fn new(https_redirect: Option<Arc<tls::Certs>>) -> Arc<State> {
        let redirect_https = https_redirect.is_some();
        Self::with_certs(https_redirect, redirect_https)
    }

    pub fn with_certs(certs: Option<Arc<tls::Certs>>, redirect_https: bool) -> Arc<State> {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(10)));
        connector.set_nodelay(true);
        let client = HyperClient::builder(TokioExecutor::new())
            // O Node fecha keep-alive ocioso em 5 s; ficando abaixo, quase nunca reusamos um
            // socket que já está morrendo. O timer é o que de fato fecha os ociosos.
            .pool_idle_timeout(Duration::from_secs(4))
            .pool_timer(TokioTimer::new())
            .build(connector);
        Arc::new(State {
            client,
            routes: RwLock::default(),
            certs,
            redirect_https,
            hook: RwLock::default(),
            trusted_proxies: RwLock::default(),
            ip_limiter: IpConnLimiter::from_env(),
            ws_idle_timeout: ws_idle_timeout_from_env(),
        })
    }

    /// Para onde vai este pedido. O domínio do webhook tem precedência sobre os apps;
    /// em seguida tenta match exato e, sem match exato, fallback wildcard `*.dominio.com`.
    pub fn lookup_route(&self, host: &str, req: &Request<Incoming>) -> Option<RouteTarget> {
        if let Some((domain, panel)) = self.hook.read().unwrap_or_else(|e| e.into_inner()).as_ref()
            && domain == host
        {
            // Comparação exata do caminho bruto: nada de prefixo, `..`, `%2e` ou query.
            let exact = req.method() == hyper::Method::POST
                && req.uri().path() == crate::api::HOOK_PATH
                && req.uri().query().is_none();
            return exact.then(|| RouteTarget::simple(*panel));
        }
        let routes = self.routes.read().unwrap_or_else(|e| e.into_inner());
        if let Some(exact) = routes.get(host) {
            return Some(exact.clone());
        }
        let (_, parent) = host.split_once('.')?;
        parent.contains('.').then(|| routes.get(&format!("*.{parent}"))).flatten().cloned()
    }
}

fn text(status: StatusCode, msg: &'static str) -> Response<Body> {
    let mut res = Response::new(Full::new(Bytes::from_static(msg.as_bytes())).map_err(|e| match e {}).boxed());
    *res.status_mut() = status;
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    res
}

fn maintenance_response() -> Response<Body> {
    const HTML: &str = "<!doctype html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\">\
        <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
        <title>Em manuten&ccedil;&atilde;o</title><style>\
        body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.6 system-ui,sans-serif;\
        background:#0f1115;color:#e5e7eb}main{max-width:440px;padding:2rem;text-align:center;\
        border:1px solid #262b36;border-radius:12px;background:#161a22}\
        h1{margin:0 0 .5rem;font-size:1.35rem}p{margin:0;color:#9ca3af}</style></head>\
        <body><main><h1>Servi&ccedil;o em manuten&ccedil;&atilde;o</h1>\
        <p>Estamos realizando ajustes r&aacute;pidos. Tente novamente em instantes.</p></main></body></html>";
    let mut res = Response::new(Full::new(Bytes::from_static(HTML.as_bytes())).map_err(|e| match e {}).boxed());
    *res.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Gera hash `user:$sha256$<salt>$<hex>` compatível com `verify_basic_auth`.
pub fn hash_basic_auth(user: &str, pass: &str) -> Result<String, &'static str> {
    if user.is_empty() || user.contains(':') {
        return Err("usuario de basic auth invalido");
    }
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| "sem fonte de aleatoriedade")?;
    let salt_hex: String = salt.iter().map(|b| format!("{b:02x}")).collect();
    let digest = sha256_hex(format!("{salt_hex}:{pass}").as_bytes());
    Ok(format!("{user}:$sha256${salt_hex}${digest}"))
}

fn verify_basic_auth(auth_header: Option<&HeaderValue>, expected: &str) -> bool {
    let Some((exp_user, exp_spec)) = expected.split_once(':') else {
        return false;
    };
    let Some(raw) = auth_header.and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(b64) = raw.get(..6).filter(|p| p.eq_ignore_ascii_case("basic ")).map(|_| raw[6..].trim()) else {
        return false;
    };
    let Ok(decoded) = BASE64.decode(b64.as_bytes()) else {
        return false;
    };
    let Ok(creds) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let Some((got_user, got_pass)) = creds.split_once(':') else {
        return false;
    };
    let user_ok = constant_time_eq(got_user.as_bytes(), exp_user.as_bytes());
    let pass_ok = if let Some(rest) = exp_spec.strip_prefix("$sha256$")
        && let Some((salt, exp_hex)) = rest.split_once('$')
    {
        let got_hex = sha256_hex(format!("{salt}:{got_pass}").as_bytes());
        constant_time_eq(got_hex.as_bytes(), exp_hex.to_ascii_lowercase().as_bytes())
    } else {
        let got_hex = sha256_hex(got_pass.as_bytes());
        constant_time_eq(got_hex.as_bytes(), exp_spec.to_ascii_lowercase().as_bytes())
    };
    user_ok && pass_ok
}

fn accepts_gzip(hdr: Option<&HeaderValue>) -> bool {
    let Some(raw) = hdr.and_then(|v| v.to_str().ok()) else {
        return false;
    };
    raw.split(',').any(|item| {
        let mut parts = item.split(';');
        let enc = parts.next().map(str::trim).unwrap_or("");
        if !enc.eq_ignore_ascii_case("gzip") {
            return false;
        }
        !parts.any(|p| p.trim().strip_prefix("q=").and_then(|q| q.trim().parse::<f32>().ok()).is_some_and(|q| q <= 0.0))
    })
}

fn compressible_content_type(headers: &HeaderMap) -> bool {
    let Some(ct) = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let mime = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if mime == "text/event-stream" {
        return false;
    }
    mime.starts_with("text/")
        || matches!(mime.as_str(), "application/json" | "application/javascript" | "application/xml" | "image/svg+xml")
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
}

fn should_gzip(res: &Response<Incoming>) -> bool {
    let status = res.status();
    if status.is_informational() || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        return false;
    }
    let headers = res.headers();
    if headers.contains_key(header::CONTENT_ENCODING) || headers.contains_key(header::CONTENT_RANGE) {
        return false;
    }
    if !compressible_content_type(headers) {
        return false;
    }
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .is_some_and(|n| n > 0 && n <= GZIP_MAX_BYTES)
}

fn ensure_vary_accept_encoding(headers: &mut HeaderMap) {
    let has = headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("accept-encoding") || t.trim() == "*");
    if !has {
        headers.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

async fn compress_gzip(res: Response<Incoming>, upstream_permit: tokio::sync::SemaphorePermit<'_>) -> Response<Body> {
    let (mut parts, body) = res.into_parts();
    let raw = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => return text(StatusCode::BAD_GATEWAY, "502 resposta interrompida\n"),
    };
    drop(upstream_permit);
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    if std::io::Write::write_all(&mut encoder, &raw).is_err() {
        return text(StatusCode::INTERNAL_SERVER_ERROR, "500 erro ao comprimir resposta\n");
    }
    let Ok(gz) = encoder.finish() else {
        return text(StatusCode::INTERNAL_SERVER_ERROR, "500 erro ao comprimir resposta\n");
    };
    parts.headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(gz.len()));
    parts.headers.remove(header::ACCEPT_RANGES);
    ensure_vary_accept_encoding(&mut parts.headers);
    Response::from_parts(parts, Full::new(Bytes::from(gz)).map_err(|e| match e {}).boxed())
}

/// Chave de rota a partir do Host. Só aceita `host` ou `host:porta`: qualquer outra coisa
/// (ex.: `a.test:@evil.com`) iria parar em links que o app monta a partir do Host.
fn host_key(raw: &str) -> Option<String> {
    let end = match raw.starts_with('[') {
        true => raw.find(']')? + 1,
        false => raw.find(':').unwrap_or(raw.len()),
    };
    let (host, port) = raw.split_at(end);
    let host_ok = !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_[]:".contains(&b));
    let port_ok = port.is_empty() || port.strip_prefix(':').is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()));
    (host_ok && port_ok).then(|| host.trim_end_matches('.').to_ascii_lowercase())
}

/// Remove os cabeçalhos hop-by-hop, inclusive os nomeados em `Connection`.
/// Devolve o valor de `Upgrade` quando a mensagem pede ou confirma troca de protocolo.
fn strip_hop_by_hop(headers: &mut HeaderMap) -> Option<HeaderValue> {
    let named: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let upgrade = match named.iter().any(|t| t == "upgrade") {
        true => headers.get(header::UPGRADE).cloned(),
        false => None,
    };
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    for name in named {
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(name);
        }
    }
    upgrade
}

fn set_upgrade(headers: &mut HeaderMap, proto: HeaderValue) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, proto);
}

fn real_client_ip(headers: &HeaderMap, socket_ip: IpAddr, trusted: &[IpCidr]) -> IpAddr {
    if let Some(cf_ip) =
        headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return cf_ip.to_canonical();
    }
    let xff: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|p| p.trim().parse::<IpAddr>().ok())
        .collect();
    // Percorre da direita para a esquerda pulando hops confiáveis para impedir spoofing à esquerda.
    let xff_ip = xff.into_iter().rev().find(|ip| !trusted.iter().any(|cidr| cidr.contains(*ip)));
    xff_ip.unwrap_or(socket_ip).to_canonical()
}

fn real_scheme<'a>(headers: &HeaderMap, socket_scheme: &'a str) -> &'a str {
    if let Some(proto) = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).map(str::trim) {
        if proto.eq_ignore_ascii_case("https") {
            return "https";
        }
        if proto.eq_ignore_ascii_case("http") {
            return "http";
        }
    }
    if let Some(visitor) = headers.get("cf-visitor").and_then(|v| v.to_str().ok())
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(visitor)
        && let Some(s) = val.get("scheme").and_then(|v| v.as_str())
    {
        if s.eq_ignore_ascii_case("https") {
            return "https";
        }
        if s.eq_ignore_ascii_case("http") {
            return "http";
        }
    }
    socket_scheme
}

/// `sni`: nome do certificado servido nesta conexão TLS (None em HTTP puro).
pub async fn proxy(
    mut req: Request<Incoming>,
    state: &State,
    client_ip: IpAddr,
    scheme: &str,
    sni: Option<&str>,
) -> Response<Body> {
    // HTTP/1.1 traz o host no cabeçalho Host; HTTP/2 e a forma absoluta trazem na URI.
    let host_value = match req.headers().get(header::HOST) {
        Some(v) => Some(v.clone()),
        None => req.uri().authority().and_then(|a| HeaderValue::from_str(a.as_str()).ok()),
    };
    let Some(key) = host_value.as_ref().and_then(|v| v.to_str().ok()).and_then(host_key) else {
        return text(StatusCode::NOT_FOUND, "404 nenhum app configurado para este host\n");
    };
    let Ok(normalized_host) = HeaderValue::from_str(&key) else {
        return text(StatusCode::NOT_FOUND, "404 nenhum app configurado para este host\n");
    };
    // Cada certificado cobre um único domínio: um pedido para outro Host na mesma conexão
    // alcançaria um app por cima do certificado errado (RFC 9110, 421).
    if sni.is_some_and(|sni| sni != key) {
        return text(StatusCode::MISDIRECTED_REQUEST, "421 host diferente do certificado desta conexao\n");
    }
    let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
    // Desafio ACME HTTP-01 responde antes de redirect 308, upstream, manutenção ou auth.
    if let Some(token) = req.uri().path().strip_prefix("/.well-known/acme-challenge/")
        && !token.is_empty()
        && !token.contains('/')
        && let Some(key_auth) = state.certs.as_ref().and_then(|c| c.http_challenge(&key, token))
    {
        let mut res = Response::new(Full::new(Bytes::from(key_auth)).map_err(|e| match e {}).boxed());
        res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        return res;
    }
    let Some(target) = state.lookup_route(&key, &req) else {
        return text(StatusCode::NOT_FOUND, "404 nenhum app configurado para este host\n");
    };
    let (effective_ip, effective_scheme) = {
        let trusted = state.trusted_proxies.read().unwrap_or_else(|e| e.into_inner());
        if !trusted.is_empty() && trusted.iter().any(|cidr| cidr.contains(client_ip)) {
            (real_client_ip(req.headers(), client_ip, &trusted), real_scheme(req.headers(), scheme))
        } else {
            (client_ip.to_canonical(), scheme)
        }
    };
    if let Some(mode) = target.redirect_www.as_deref() {
        let dest = match mode {
            "to_www" if !key.starts_with("www.") => Some(format!("https://www.{key}{path}")),
            "to_apex" => key.strip_prefix("www.").map(|apex| format!("https://{apex}{path}")),
            _ => None,
        };
        if let Some(location) = dest {
            let mut res = text(StatusCode::MOVED_PERMANENTLY, "301 redirecionado\n");
            if let Ok(v) = HeaderValue::from_str(&location) {
                res.headers_mut().insert(header::LOCATION, v);
            }
            return res;
        }
    }
    if effective_scheme == "http"
        && state.redirect_https
        && state.certs.as_ref().is_some_and(|certs| certs.has_cert(&key))
    {
        let mut res = text(StatusCode::PERMANENT_REDIRECT, "308 use https\n");
        if let Ok(v) = HeaderValue::from_str(&format!("https://{key}{path}")) {
            res.headers_mut().insert(header::LOCATION, v);
        }
        return res;
    }
    if target.maintenance_mode {
        return maintenance_response();
    }
    if let Some(expected) = target.basic_auth_hash.as_deref()
        && !verify_basic_auth(req.headers().get(header::AUTHORIZATION), expected)
    {
        let mut res = text(StatusCode::UNAUTHORIZED, "401 autenticacao necessaria\n");
        res.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"Cais\""));
        return res;
    }
    let Some(upstream) = target.upstream else {
        return text(StatusCode::BAD_GATEWAY, "502 o app nao esta acessivel\n");
    };
    let client_accepts_gzip = accepts_gzip(req.headers().get(header::ACCEPT_ENCODING));
    let is_head = req.method() == hyper::Method::HEAD;
    let Ok(uri) = format!("http://{upstream}{path}").parse::<Uri>() else {
        return text(StatusCode::BAD_REQUEST, "400 destino invalido\n");
    };
    *req.uri_mut() = uri;
    *req.version_mut() = Version::HTTP_11;

    // Um socket de upstream por pedido em andamento: sem este teto, os streams HTTP/2 de
    // poucas conexões abririam sockets sem limite. A licença vive até o corpo da resposta
    // (ou o túnel) terminar.
    let Ok(upstream_permit) = UPSTREAMS.try_acquire() else {
        return text(StatusCode::SERVICE_UNAVAILABLE, "503 proxy sobrecarregado, tente de novo\n");
    };

    // Só WebSocket vira túnel: `Upgrade: h2c` abriria HTTP/2 direto no app, por fora do
    // filtro de cabeçalhos. Qualquer outro upgrade segue como pedido comum.
    let upgrade = strip_hop_by_hop(req.headers_mut()).filter(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let downstream = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));
    let headers = req.headers_mut();
    // HTTP/2 manda um campo `cookie` por par; HTTP/1.1 precisa de uma linha só (RFC 9113
    // 8.2.3). Backends que juntam duplicados com vírgula perderiam todos os cookies menos um.
    if headers.get_all(header::COOKIE).iter().nth(1).is_some() {
        let joined = headers.get_all(header::COOKIE).iter().map(|v| v.as_bytes()).collect::<Vec<_>>().join(&b"; "[..]);
        if let Ok(v) = HeaderValue::from_bytes(&joined) {
            headers.insert(header::COOKIE, v);
        }
    }
    for name in EDGE_ONLY {
        headers.remove(name);
    }
    // Stacks estilo CGI/WSGI tratam `X_Forwarded_For` como `X-Forwarded-For`.
    let underscored: Vec<HeaderName> = headers.keys().filter(|k| k.as_str().contains('_')).cloned().collect();
    for name in underscored {
        headers.remove(name);
    }
    if let Some(proto) = upgrade {
        set_upgrade(headers, proto);
    }
    if let Ok(v) = HeaderValue::from_str(&effective_ip.to_string()) {
        headers.insert("x-forwarded-for", v);
    }
    if let Ok(v) = HeaderValue::from_str(effective_scheme) {
        headers.insert("x-forwarded-proto", v);
    }
    // Normaliza Host e X-Forwarded-Host para `key` (sem porta arbitrária injetada pelo cliente).
    headers.insert("x-forwarded-host", normalized_host.clone());
    headers.insert(header::HOST, normalized_host);

    // Timeout de ociosidade, não de duração: enquanto o corpo do pedido estiver fluindo
    // (upload grande em rede lenta) o relógio reinicia. Sem progresso por 60 s vira 504.
    let progress = Arc::new(AtomicBool::new(false));
    let seen = progress.clone();
    let req = req.map(|b| {
        b.map_frame(move |f| {
            seen.store(true, Ordering::Relaxed);
            f
        })
        .boxed()
    });
    let call = state.client.request(req);
    tokio::pin!(call);
    let mut res = loop {
        match tokio::time::timeout(IDLE_TIMEOUT, &mut call).await {
            Ok(Ok(res)) => break res,
            Ok(Err(_)) => return text(StatusCode::BAD_GATEWAY, "502 o app nao esta acessivel\n"),
            Err(_) if progress.swap(false, Ordering::Relaxed) => continue,
            Err(_) => return text(StatusCode::GATEWAY_TIMEOUT, "504 o app nao respondeu a tempo\n"),
        }
    };

    let upgrade = strip_hop_by_hop(res.headers_mut());
    if res.status() == StatusCode::SWITCHING_PROTOCOLS {
        // Um 101 sem túnel deixaria o cliente achando que o protocolo trocou.
        let (Some(proto), Some(downstream), Ok(permit)) = (upgrade, downstream, CONNS.try_acquire()) else {
            return text(StatusCode::BAD_GATEWAY, "502 troca de protocolo inesperada\n");
        };
        set_upgrade(res.headers_mut(), proto);
        let upstream = hyper::upgrade::on(&mut res);
        let ws_idle = state.ws_idle_timeout;
        // O lado do cliente só termina o upgrade depois que o 101 abaixo é escrito: daí a task.
        tokio::spawn(async move {
            let _permits = (permit, upstream_permit);
            if let (Ok(down), Ok(up)) = tokio::join!(downstream, upstream) {
                let _ = copy_bidirectional_idle(TokioIo::new(down), TokioIo::new(up), ws_idle).await;
            }
        });
        return res.map(|b| b.boxed());
    }
    if target.gzip && client_accepts_gzip && !is_head && should_gzip(&res) {
        return compress_gzip(res, upstream_permit).await;
    }
    // A closure carrega a licença: ela é solta quando o corpo da resposta é descartado.
    res.map(|b| {
        b.map_frame(move |f| {
            let _ = &upstream_permit;
            f
        })
        .boxed()
    })
}

/// Wrapper de I/O que registra o instante (> 0 us) de qualquer leitura ou escrita >= 1 byte
/// para reiniciar o prazo de ociosidade em túneis WebSocket bidirecionais.
struct ActivityIo<T> {
    inner: T,
    start: tokio::time::Instant,
    last_us: Arc<AtomicU64>,
}

impl<T> ActivityIo<T> {
    fn touch(&self) {
        let us = (self.start.elapsed().as_micros().min(u64::MAX as u128 - 1) as u64) + 1;
        self.last_us.store(us, Ordering::Relaxed);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.touch();
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.touch();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.touch();
        }
        res
    }
}

async fn copy_bidirectional_idle<A, B>(down: A, up: B, idle: Duration) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let start = tokio::time::Instant::now();
    let last_us = Arc::new(AtomicU64::new(0));
    let mut down = ActivityIo { inner: down, start, last_us: Arc::clone(&last_us) };
    let mut up = ActivityIo { inner: up, start, last_us: Arc::clone(&last_us) };
    let fut = tokio::io::copy_bidirectional(&mut down, &mut up);
    tokio::pin!(fut);
    let mut prev_us = 0u64;
    let mut deadline = start + idle;
    loop {
        tokio::select! {
            res = &mut fut => return res,
            _ = tokio::time::sleep_until(deadline) => {
                let cur = last_us.load(Ordering::Relaxed);
                if cur > prev_us {
                    prev_us = cur;
                    deadline = start + Duration::from_micros(cur - 1) + idle;
                    continue;
                }
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "tunnel idle timeout"));
            }
        }
    }
}

/// Aguarda até o sinal de shutdown ser ativado (`true`). Se o remetente cair (ex.: em testes),
/// estaciona indefinidamente para não encerrar o serviço por engano.
pub(crate) async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await
}

/// Atende uma conexão HTTP/1.1 já aceita, encerrando keep-alive quando `shutdown` dispara.
pub async fn serve_conn<S>(io: S, client_ip: IpAddr, state: Arc<State>, mut shutdown: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |req| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(proxy(req, &state, client_ip, "http", None).await) }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new()) // sem timer o limite de 30 s para ler cabeçalhos não vale (slowloris)
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades();
    tokio::pin!(conn);
    if *shutdown.borrow() {
        conn.as_mut().graceful_shutdown();
        let _ = conn.await;
        return;
    }
    tokio::select! {
        _ = &mut conn => {}
        _ = wait_shutdown(&mut shutdown) => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

pub async fn serve_http(listener: TcpListener, state: Arc<State>, mut shutdown: watch::Receiver<bool>) {
    let mut conns = JoinSet::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let permit = tokio::select! {
            p = CONNS.acquire() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
            _ = conns.join_next(), if !conns.is_empty() => continue,
            _ = wait_shutdown(&mut shutdown) => break,
        };
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = conns.join_next(), if !conns.is_empty() => {
                drop(permit);
                continue;
            }
            _ = wait_shutdown(&mut shutdown) => {
                drop(permit);
                break;
            }
        };
        match accepted {
            Ok((stream, peer)) => {
                let Some(ip_guard) = state.ip_limiter.try_acquire(peer.ip()) else {
                    continue;
                };
                configure_tcp(&stream);
                let state = state.clone();
                let conn_shutdown = shutdown.clone();
                conns.spawn(async move {
                    let (_permit, _ip_guard) = (permit, ip_guard);
                    serve_conn(stream, peer.ip(), state, conn_shutdown).await;
                });
            }
            // Tipicamente falta de descritores: recua em vez de girar em falso.
            Err(_) => tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                _ = wait_shutdown(&mut shutdown) => break,
            },
        }
    }
    drop(listener);
    while conns.join_next().await.is_some() {}
}

pub struct Config {
    /// Endereço HTTP (ex.: 0.0.0.0:80); None desliga.
    pub http: Option<String>,
    /// Endereço HTTPS (ex.: 0.0.0.0:443); None desliga HTTPS e a emissão de certificados.
    pub https: Option<String>,
    pub acme_url: String,
    /// PEM da CA do próprio servidor ACME (só para o Pebble, em testes).
    pub acme_ca: Option<PathBuf>,
    pub data_dir: PathBuf,
    /// Endereço do painel, para onde vai o webhook.
    pub panel: SocketAddr,
}

/// Relê rotas e proxies confiáveis quando outro processo grava no banco (`PRAGMA data_version` muda).
async fn reload(
    db: Db,
    state: Arc<State>,
    certs: Option<Arc<tls::Certs>>,
    panel: SocketAddr,
    env_trusted: Vec<IpCidr>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut seen: Option<i64> = None;
    // None até a primeira leitura, para que ela sempre apareça no log (inclusive "0 domínios",
    // que é o sintoma de CAIS_DATA apontando para o diretório errado).
    let mut domains: Option<Vec<String>> = None;
    let mut trusted_cache: Option<Vec<IpCidr>> = None;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let version = db.data_version().ok();
        if (version.is_none() || version != seen)
            && let Ok(rows) = db.proxy_routes()
        {
            let mut map = HashMap::new();
            let mut names: Vec<String> = Vec::new();
            for row in rows {
                let domain = row.domain.to_ascii_lowercase();
                let upstream = row.upstream.parse::<SocketAddr>().ok();
                if upstream.is_none() && !row.maintenance_mode {
                    continue;
                }
                if tls::valid_name_or_wildcard(&domain) && !names.contains(&domain) {
                    names.push(domain.clone());
                }
                map.insert(
                    domain,
                    RouteTarget {
                        upstream,
                        redirect_www: row.redirect_www,
                        basic_auth_hash: row.basic_auth_hash,
                        maintenance_mode: row.maintenance_mode,
                        gzip: row.gzip,
                    },
                );
            }
            // O domínio do webhook também precisa de certificado.
            let hook = db
                .setting(crate::api::HOOK_DOMAIN_KEY)
                .ok()
                .flatten()
                .map(|d| d.to_ascii_lowercase())
                .filter(|d| tls::valid_name(d));
            if let Some(domain) = &hook
                && !names.contains(domain)
            {
                names.push(domain.clone());
            }
            names.sort();
            *state.routes.write().unwrap_or_else(|e| e.into_inner()) = map;
            *state.hook.write().unwrap_or_else(|e| e.into_inner()) = hook.map(|d| (d, panel));
            if let Some(certs) = &certs
                && let Ok(custom) = db.custom_certificates()
            {
                certs.set_custom_certs(&custom);
            }
            if domains.as_ref() != Some(&names) {
                log!("proxy: {} dominio(s) roteado(s): {}", names.len(), names.join(", "));
                if let Some(certs) = &certs {
                    certs.set_domains(&names);
                }
                domains = Some(names);
            }
            let mut merged_trusted = env_trusted.clone();
            if let Ok(Some(csv)) = db.setting(TRUSTED_PROXIES_KEY) {
                for cidr in parse_trusted_proxies(&csv) {
                    if !merged_trusted.contains(&cidr) {
                        merged_trusted.push(cidr);
                    }
                }
            }
            *state.trusted_proxies.write().unwrap_or_else(|e| e.into_inner()) = merged_trusted.clone();
            if trusted_cache.as_ref() != Some(&merged_trusted) {
                if !merged_trusted.is_empty() || trusted_cache.is_some() {
                    log!("proxy: {} proxy(ies) confiavel(is) ativo(s)", merged_trusted.len());
                }
                trusted_cache = Some(merged_trusted);
            }
            seen = version;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            _ = wait_shutdown(&mut shutdown) => return,
        }
    }
}

/// Executa uma tarefa auxiliar isolada: se encerrar ou entrar em pânico, registra e reinicia com backoff.
async fn supervise<F, Fut>(name: &'static str, backoff: Duration, mut shutdown: watch::Receiver<bool>, mut make: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    loop {
        if *shutdown.borrow() {
            return;
        }
        let mut handle = tokio::spawn(make());
        let outcome = tokio::select! {
            res = &mut handle => Some(res),
            _ = wait_shutdown(&mut shutdown) => None,
        };
        let Some(res) = outcome else {
            if tokio::time::timeout(Duration::from_secs(1), &mut handle).await.is_err() {
                handle.abort();
            }
            return;
        };
        if *shutdown.borrow() {
            return;
        }
        match res {
            Ok(()) => log!("proxy: tarefa {name} encerrou inesperadamente; reiniciando em {}s", backoff.as_secs()),
            Err(e) => log!("proxy: tarefa {name} falhou ({e}); reiniciando em {}s", backoff.as_secs()),
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = wait_shutdown(&mut shutdown) => return,
        }
    }
}

#[cfg(unix)]
async fn shutdown_signal() {
    let mut sigterm = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(s) => Some(s),
        Err(e) => {
            log!("proxy: falha ao registrar SIGTERM ({e}); seguindo apenas com SIGINT");
            None
        }
    };
    let term = async {
        match sigterm.as_mut() {
            Some(s) => {
                s.recv().await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term => {}
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

pub async fn run_with_solver(
    db: Db,
    cfg: Config,
    dns01: Option<Arc<dyn tls::Dns01Solver>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    run_until(db, cfg, dns01, shutdown_signal()).await
}

async fn run_until(
    db: Db,
    cfg: Config,
    dns01: Option<Arc<dyn tls::Dns01Solver>>,
    shutdown_trigger: impl Future<Output = ()>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Faz o bind antes de qualquer outra coisa: porta ocupada precisa ser um erro imediato.
    let http = match &cfg.http {
        Some(addr) => Some(TcpListener::bind(addr).await.map_err(|e| format!("HTTP em {addr}: {e}"))?),
        None => None,
    };
    let https = match &cfg.https {
        Some(addr) => Some(TcpListener::bind(addr).await.map_err(|e| format!("HTTPS em {addr}: {e}"))?),
        None => None,
    };
    if http.is_none() && https.is_none() {
        return Err("nenhuma porta configurada para o proxy".into());
    }
    #[cfg(target_os = "linux")]
    fit_caps_to_nofile();

    let certs = match &https {
        Some(_) => Some(tls::Certs::new(&cfg.data_dir.join("acme"), &cfg.acme_url, cfg.acme_ca.clone())?),
        None => None,
    };
    if let Some(c) = &certs {
        c.set_https_active(https.is_some());
        if let Some(solver) = dns01 {
            c.set_dns01_solver(solver);
        }
    }
    // Só redireciona para https quando o HTTPS está na porta padrão; em porta alternativa
    // (testes) o redirecionamento apontaria para o lugar errado.
    let https_on_443 = https.as_ref().and_then(|l| l.local_addr().ok()).is_some_and(|a| a.port() == 443);
    let state = State::with_certs(certs.clone(), https_on_443);
    let env_trusted = std::env::var("CAIS_TRUSTED_PROXIES").map(|v| parse_trusted_proxies(&v)).unwrap_or_default();
    if !env_trusted.is_empty() {
        *state.trusted_proxies.write().unwrap_or_else(|e| e.into_inner()) = env_trusted.clone();
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    // Tarefas auxiliares (reload/ACME) são supervisionadas com backoff e nunca derrubam o proxy.
    let mut bg_tasks = JoinSet::new();
    {
        let (db, state, certs, rx) = (db, state.clone(), certs.clone(), shutdown_rx.clone());
        let panel = cfg.panel;
        bg_tasks.spawn(supervise("reload", SUPERVISOR_BACKOFF, rx.clone(), move || {
            reload(db.clone(), state.clone(), certs.clone(), panel, env_trusted.clone(), rx.clone())
        }));
    }

    let mut listener_tasks = JoinSet::new();
    if let Some(listener) = http {
        println!("proxy HTTP em {}", listener.local_addr()?);
        listener_tasks.spawn(serve_http(listener, state.clone(), shutdown_rx.clone()));
    }
    if let (Some(listener), Some(certs)) = (https, certs) {
        println!("proxy HTTPS em {} (certificados via {})", listener.local_addr()?, cfg.acme_url);
        {
            let (certs, rx) = (certs.clone(), shutdown_rx.clone());
            bg_tasks.spawn(supervise("acme", SUPERVISOR_BACKOFF, rx.clone(), move || {
                tls::run_acme(certs.clone(), rx.clone())
            }));
        }
        let limiter = state.ip_limiter.clone();
        let rx = shutdown_rx.clone();
        listener_tasks.spawn(async move {
            let handler = move |req: Request<Incoming>| {
                let state = state.clone();
                async move {
                    let ip = req.extensions().get::<SocketAddr>().map(|a| a.ip());
                    let sni = req.extensions().get::<tls::Sni>().map(|s| s.0.clone());
                    let Some(ip) = ip else { return text(StatusCode::INTERNAL_SERVER_ERROR, "500\n") };
                    proxy(req, &state, ip, "https", sni.as_deref()).await
                }
            };
            if let Err(e) = tls::serve(listener, certs, limiter, rx, handler).await {
                log!("proxy: HTTPS parou: {e}");
            }
        });
    }

    let unexpected_stop = tokio::select! {
        _ = shutdown_trigger => {
            log!("proxy: sinal de encerramento recebido; drenando conexoes por ate 10s");
            false
        }
        _ = listener_tasks.join_next() => {
            log!("proxy: um listener encerrou inesperadamente; iniciando encerramento");
            true
        }
    };
    let _ = shutdown_tx.send(true);
    let drained = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        while listener_tasks.join_next().await.is_some() {}
        while bg_tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        log!("proxy: tempo limite de drenagem (10s) atingido; encerrando tarefas restantes");
        listener_tasks.abort_all();
        bg_tasks.abort_all();
    }
    if unexpected_stop {
        return Err("um listener do proxy parou".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    type TestClient = HyperClient<HttpConnector, Full<Bytes>>;

    async fn upstream_handler(mut req: Request<Incoming>, name: &'static str, peer: SocketAddr) -> Response<Body> {
        match req.uri().path() {
            "/body" => Response::new(req.into_body().boxed()),
            "/ws" => {
                assert_eq!(req.headers()["upgrade"], "websocket");
                assert_eq!(req.headers()["connection"], "upgrade");
                let on = hyper::upgrade::on(&mut req);
                tokio::spawn(async move {
                    let mut io = TokioIo::new(on.await.unwrap());
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = io.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let reply = [b"echo:", &buf[..n]].concat();
                        io.write_all(&reply).await.unwrap();
                    }
                });
                let mut res = text(StatusCode::SWITCHING_PROTOCOLS, "");
                set_upgrade(res.headers_mut(), HeaderValue::from_static("websocket"));
                res.headers_mut().insert("keep-alive", HeaderValue::from_static("timeout=5"));
                res
            }
            _ => {
                let mut out = format!("name={name}\npeer={peer}\nrequest={} {}\n", req.method(), req.uri());
                for (k, v) in req.headers() {
                    out += &format!("{k}: {}\n", v.to_str().unwrap());
                }
                Response::new(Full::new(Bytes::from(out)).map_err(|e| match e {}).boxed())
            }
        }
    }

    async fn spawn_upstream(name: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, peer) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req| async move {
                        Ok::<_, Infallible>(upstream_handler(req, name, peer).await)
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades()
                        .await;
                });
            }
        });
        addr
    }

    async fn spawn_with(state: Arc<State>, map: &[(&str, SocketAddr)]) -> (SocketAddr, Arc<State>) {
        *state.routes.write().unwrap() = map.iter().map(|(h, a)| (h.to_string(), RouteTarget::simple(*a))).collect();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_tx, shutdown) = watch::channel(false);
        tokio::spawn(serve_http(listener, state.clone(), shutdown));
        (addr, state)
    }

    async fn spawn_proxy(map: &[(&str, SocketAddr)]) -> (SocketAddr, Arc<State>) {
        spawn_with(State::new(None), map).await
    }

    /// Frente HTTP/2 (como o listener TLS) chamando o proxy, para testar a tradução h2 -> h1.
    async fn spawn_h2_front(state: Arc<State>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, peer) = listener.accept().await.unwrap();
                let state = state.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req| {
                        let state = state.clone();
                        async move { Ok::<_, Infallible>(super::proxy(req, &state, peer.ip(), "https", None).await) }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn http2_cookie_crumbs_become_one_cookie_line() {
        let a = spawn_upstream("a").await;
        let state = State::new(None);
        *state.routes.write().unwrap() = HashMap::from([("a.test".to_string(), RouteTarget::simple(a))]);
        let front = spawn_h2_front(state).await;
        let io = TokioIo::new(TcpStream::connect(front).await.unwrap());
        let (mut tx, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await.unwrap();
        tokio::spawn(conn);
        // Navegadores mandam um campo `cookie` por par em HTTP/2.
        let req = Request::get("https://a.test/echo")
            .header("cookie", "a=1")
            .header("cookie", "session=xyz")
            .body(Full::<Bytes>::default())
            .unwrap();
        let res = tx.send_request(req).await.unwrap();
        assert_eq!(res.status(), 200);
        let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(body.contains("cookie: a=1; session=xyz\n"), "{body}");
        assert_eq!(body.matches("cookie:").count(), 1, "{body}");
        // Sem cabeçalho Host em h2: o proxy usa a :authority e ainda entrega Host ao app.
        assert!(body.contains("host: a.test\n"), "{body}");
    }

    #[tokio::test]
    async fn hook_domain_exposes_only_the_webhook_path_of_the_panel() {
        let panel = spawn_upstream("painel").await;
        let (proxy, state) = spawn_proxy(&[]).await;
        *state.hook.write().unwrap() = Some(("cais.test".to_string(), panel));
        let send = |method: &'static str, path: &'static str| async move {
            let req = Request::builder()
                .method(method)
                .uri(format!("http://{proxy}{path}"))
                .header("host", "cais.test")
                .body(Full::default())
                .unwrap();
            test_client().request(req).await.unwrap().status().as_u16()
        };
        assert_eq!(send("POST", "/hooks/github").await, 200);
        // Qualquer outra coisa nesse domínio não chega ao painel: a API de admin fica inacessível.
        for (method, path) in [
            ("GET", "/hooks/github"),
            ("POST", "/api/apps"),
            ("GET", "/healthz"),
            ("POST", "/hooks/github/../api/apps"),
            ("POST", "/hooks/github?x=1"),
            ("POST", "/hooks/%2e%2e/api/apps"),
            ("POST", "//hooks/github"),
            ("POST", "/hooks/github/"),
        ] {
            assert_eq!(send(method, path).await, 404, "{method} {path}");
        }
    }

    #[tokio::test]
    async fn only_websocket_upgrades_become_tunnels() {
        let a = spawn_upstream("a").await;
        let (proxy, _state) = spawn_proxy(&[("a.test", a)]).await;
        let extra =
            [("connection", "Upgrade, HTTP2-Settings"), ("upgrade", "h2c"), ("http2-settings", "AAMAAABkAAQAAP__")];
        let (status, body) = get(&test_client(), proxy, "a.test", &extra).await;
        assert_eq!(status, 200);
        for gone in ["upgrade", "h2c", "http2-settings", "connection"] {
            assert!(!body.contains(gone), "{gone} chegou ao app:\n{body}");
        }
    }

    #[tokio::test]
    async fn upstream_permit_is_released_when_the_response_ends() {
        let a = spawn_upstream("a").await;
        let (proxy, _state) = spawn_proxy(&[("a.test", a)]).await;
        // Outros testes rodam em paralelo e usam o mesmo teto: mede só a ida e volta daqui.
        for _ in 0..50 {
            assert_eq!(get(&test_client(), proxy, "a.test", &[]).await.0, 200);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(UPSTREAMS.available_permits() > MAX_EACH - 40, "licencas vazando: {}", UPSTREAMS.available_permits());
    }

    fn test_client() -> TestClient {
        HyperClient::builder(TokioExecutor::new()).build(HttpConnector::new())
    }

    async fn get(client: &TestClient, proxy: SocketAddr, host: &str, extra: &[(&str, &str)]) -> (StatusCode, String) {
        let mut req = Request::get(format!("http://{proxy}/echo?x=1")).header("host", host);
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let res = client.request(req.body(Full::default()).unwrap()).await.unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn routes_by_host_and_replaces_routes_at_runtime() {
        let (a, b) = (spawn_upstream("a").await, spawn_upstream("b").await);
        let (proxy, routes) = spawn_proxy(&[("a.test", a), ("b.test", b)]).await;
        let client = test_client();

        let (status, body) = get(&client, proxy, "a.test", &[]).await;
        assert_eq!(status, 200);
        assert!(body.contains("name=a\n"), "{body}");
        assert!(body.contains("request=GET /echo?x=1\n"), "{body}");
        // case-insensitive, port and trailing dot ignored
        let (_, body) = get(&client, proxy, "B.Test.:8080", &[]).await;
        assert!(body.contains("name=b\n"), "{body}");

        let (status, body) = get(&client, proxy, "nope.test", &[]).await;
        assert_eq!(status, 404);
        assert!(body.starts_with("404"), "{body}");

        *routes.routes.write().unwrap() = HashMap::from([("a.test".to_string(), RouteTarget::simple(b))]);
        let (_, body) = get(&client, proxy, "a.test", &[]).await;
        assert!(body.contains("name=b\n"), "{body}");
        assert_eq!(get(&client, proxy, "b.test", &[]).await.0, 404);
    }

    #[tokio::test]
    async fn forwarded_headers_host_and_hop_by_hop() {
        let a = spawn_upstream("a").await;
        let (proxy, _routes) = spawn_proxy(&[("a.test", a)]).await;
        let client = test_client();

        let (_, body) = get(&client, proxy, "A.test:8080", &[]).await;
        assert!(body.contains("host: a.test\n"), "{body}");
        assert!(body.contains("x-forwarded-host: a.test\n"), "{body}");
        assert!(!body.contains(":8080"), "{body}");
        assert!(body.contains("x-forwarded-for: 127.0.0.1\n"), "{body}");
        assert!(body.contains("x-forwarded-proto: http\n"), "{body}");

        let extra = [
            ("x-forwarded-for", "203.0.113.9"),
            ("x-forwarded-proto", "https"),
            ("x-real-ip", "203.0.113.9"),
            ("forwarded", "for=203.0.113.9;proto=https"),
            ("x_forwarded_for", "203.0.113.9"),
            ("cf-connecting-ip", "203.0.113.9"),
            ("cf-visitor", "{\"scheme\":\"https\"}"),
            ("connection", "keep-alive, x-secret-hop"),
            ("x-secret-hop", "1"),
            ("keep-alive", "timeout=5"),
            ("proxy-authorization", "Basic abc"),
            ("te", "trailers"),
            ("upgrade", "websocket"),
            ("x-kept", "yes"),
        ];
        let (status, body) = get(&client, proxy, "a.test", &extra).await;
        assert_eq!(status, 200);
        // O IP declarado pelo cliente é descartado: vale o do socket.
        assert!(body.contains("x-forwarded-for: 127.0.0.1\n"), "{body}");
        assert!(body.contains("x-forwarded-proto: http\n"), "{body}");
        assert!(body.contains("x-kept: yes\n"), "{body}");
        for gone in [
            "x-secret-hop",
            "keep-alive",
            "proxy-authorization",
            "te:",
            "upgrade",
            "connection",
            "https",
            "203.0.113.9",
            "x-real-ip",
            "forwarded:",
            "x_forwarded_for",
            "cf-connecting-ip",
            "cf-visitor",
        ] {
            assert!(!body.contains(gone), "{gone} leaked:\n{body}");
        }
    }

    #[tokio::test]
    async fn reuses_upstream_connection() {
        let a = spawn_upstream("a").await;
        let (proxy, _routes) = spawn_proxy(&[("a.test", a)]).await;
        let peer = |body: String| body.lines().find(|l| l.starts_with("peer=")).unwrap().to_string();
        // two different client connections, one pooled upstream connection
        let first = peer(get(&test_client(), proxy, "a.test", &[]).await.1);
        let second = peer(get(&test_client(), proxy, "a.test", &[]).await.1);
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn bad_gateway_when_upstream_is_down() {
        // Porta 1 (tcpmux) nunca tem ninguém ouvindo. Pegar uma porta livre e soltar dava
        // corrida: outro teste em paralelo podia abrir um listener nela antes do pedido.
        let down = SocketAddr::from(([127, 0, 0, 1], 1));
        let (proxy, _routes) = spawn_proxy(&[("down.test", down)]).await;
        let (status, body) = get(&test_client(), proxy, "down.test", &[]).await;
        assert_eq!(status, 502);
        assert!(body.starts_with("502"), "{body}");
    }

    #[tokio::test]
    async fn gateway_timeout_when_upstream_is_silent() {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (proxy, _routes) = spawn_proxy(&[("slow.test", silent.local_addr().unwrap())]).await;
        let (status, _) = get(&test_client(), proxy, "slow.test", &[]).await;
        assert_eq!(status, 504);
    }

    #[tokio::test]
    async fn large_body_round_trip() {
        let a = spawn_upstream("a").await;
        let (proxy, _routes) = spawn_proxy(&[("a.test", a)]).await;
        let payload: Bytes = (0..6 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        let req = Request::post(format!("http://{proxy}/body"))
            .header("host", "a.test")
            .body(Full::new(payload.clone()))
            .unwrap();
        let res = test_client().request(req).await.unwrap();
        assert_eq!(res.status(), 200);
        let mut body = res.into_body();
        let (mut got, mut frames) = (Vec::with_capacity(payload.len()), 0);
        while let Some(frame) = body.frame().await {
            got.extend_from_slice(frame.unwrap().data_ref().unwrap());
            frames += 1;
        }
        assert!(frames > 1, "body arrived as a single frame");
        assert!(got == payload, "body mismatch: {} bytes", got.len());
    }

    #[tokio::test]
    async fn response_is_streamed_not_buffered() {
        // Raw upstream: sends one chunk, then waits for the test before finishing (SSE-like).
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut s, _) = upstream.accept().await.unwrap();
            read_head(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nfirst\r\n").await.unwrap();
            wait.await.unwrap();
            s.write_all(b"6\r\nsecond\r\n0\r\n\r\n").await.unwrap();
        });
        let (proxy, _routes) = spawn_proxy(&[("sse.test", addr)]).await;
        let req = Request::get(format!("http://{proxy}/")).header("host", "sse.test").body(Full::default()).unwrap();
        let mut body = test_client().request(req).await.unwrap().into_body();
        assert_eq!(body.frame().await.unwrap().unwrap().data_ref().unwrap(), "first");
        go.send(()).unwrap();
        assert_eq!(body.frame().await.unwrap().unwrap().data_ref().unwrap(), "second");
        assert!(body.frame().await.is_none());
    }

    async fn read_head(s: &mut TcpStream) -> String {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(s.read_u8().await.unwrap());
        }
        String::from_utf8(head).unwrap().to_ascii_lowercase()
    }

    #[tokio::test]
    async fn websocket_style_upgrade_round_trip() {
        let a = spawn_upstream("a").await;
        let (proxy, _routes) = spawn_proxy(&[("a.test", a)]).await;
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(
            b"GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
        let head = read_head(&mut s).await;
        assert!(head.starts_with("http/1.1 101 "), "{head}");
        assert!(head.contains("\r\nupgrade: websocket\r\n"), "{head}");
        assert!(head.contains("\r\nconnection: upgrade\r\n"), "{head}");
        assert!(!head.contains("keep-alive"), "{head}");

        for msg in ["ping", "second message"] {
            s.write_all(msg.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 5 + msg.len()];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, format!("echo:{msg}").into_bytes());
        }
        // closing our side closes the tunnel
        s.shutdown().await.unwrap();
        assert_eq!(s.read(&mut [0u8; 8]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn malformed_host_never_panics() {
        let a = spawn_upstream("a").await;
        let (proxy, _routes) = spawn_proxy(&[("a.test", a)]).await;
        let hosts: [&[u8]; 8] = [
            b"",
            b"[::1",
            b":::::",
            b"\xff\xfe\xfd",
            b"a.test:notaport:x",
            b"[]",
            // Rotearia para a.test e iria parar em links montados pelo app a partir do Host.
            b"a.test:@evil.com",
            b"a.test:80/../admin?",
        ];
        for host in hosts {
            let mut s = TcpStream::connect(proxy).await.unwrap();
            s.write_all(&[b"GET / HTTP/1.1\r\nHost: ", host, b"\r\nConnection: close\r\n\r\n"].concat()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            let out = String::from_utf8_lossy(&out);
            assert!(out.starts_with("HTTP/1.1 404"), "{host:?} -> {out}");
        }
        // no Host at all (HTTP/1.0)
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.contains(" 404 "), "{out}");
        // the proxy is still alive afterwards
        assert_eq!(get(&test_client(), proxy, "a.test", &[]).await.0, 200);
    }

    #[test]
    fn host_keys() {
        for (raw, want) in [("A.Test:443", "a.test"), ("a.test.", "a.test"), ("[::1]:80", "[::1]")] {
            assert_eq!(host_key(raw).as_deref(), Some(want));
        }
        for bad in ["", "[::1", "a.test:x", "a.test:@evil.com", "a.test:80/x", "a b.test"] {
            assert_eq!(host_key(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn plain_http_redirects_to_https_only_for_known_hosts() {
        let a = spawn_upstream("a").await;
        let certs = tls::test_store("redirect", &["a.test"], &["pendente.test"]);
        let (proxy, _state) = spawn_with(State::new(Some(certs)), &[("a.test", a), ("pendente.test", a)]).await;
        let req =
            Request::get(format!("http://{proxy}/p?q=1")).header("host", "A.test:80").body(Full::default()).unwrap();
        let res = test_client().request(req).await.unwrap();
        assert_eq!(res.status(), 308);
        assert_eq!(res.headers()["location"], "https://a.test/p?q=1");
        assert_eq!(get(&test_client(), proxy, "nope.test", &[]).await.0, 404);
        // Domínio ainda sem certificado continua servido em HTTP: redirecionar o deixaria fora do ar.
        assert_eq!(get(&test_client(), proxy, "pendente.test", &[]).await.0, 200);
    }

    #[tokio::test]
    async fn host_must_match_the_certificate_of_the_connection() {
        let (a, b) = (spawn_upstream("a").await, spawn_upstream("b").await);
        let state = State::new(None);
        *state.routes.write().unwrap() = HashMap::from([
            ("a.test".to_string(), RouteTarget::simple(a)),
            ("b.test".to_string(), RouteTarget::simple(b)),
        ]);
        // Simula o que o listener TLS faz: uma conexão cujo certificado é de a.test.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, peer) = listener.accept().await.unwrap();
                let state = state.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req| {
                        let state = state.clone();
                        async move {
                            Ok::<_, Infallible>(super::proxy(req, &state, peer.ip(), "https", Some("a.test")).await)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        let (status, body) = get(&test_client(), proxy, "a.test", &[]).await;
        assert_eq!(status, 200);
        assert!(body.contains("x-forwarded-proto: https\n"), "{body}");
        assert_eq!(get(&test_client(), proxy, "b.test", &[]).await.0, 421);
    }

    #[tokio::test]
    async fn host_header_strips_client_injected_port() {
        let a = spawn_upstream("a").await;
        let (proxy, state) = spawn_proxy(&[("app.com", a), ("a.test", a)]).await;
        let client = test_client();

        for raw in ["app.com:1337", "App.Com.:9090"] {
            let (status, body) = get(&client, proxy, raw, &[]).await;
            assert_eq!(status, 200);
            assert!(body.contains("host: app.com\n"), "{raw} -> {body}");
            assert!(body.contains("x-forwarded-host: app.com\n"), "{raw} -> {body}");
            assert!(!body.contains(":1337") && !body.contains(":9090"), "{body}");
        }

        // HTTP/2 sem Host header usa :authority e também remove a porta injetada.
        let front = spawn_h2_front(state).await;
        let io = TokioIo::new(TcpStream::connect(front).await.unwrap());
        let (mut tx, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await.unwrap();
        tokio::spawn(conn);
        let req = Request::get("https://A.test:8443/echo").body(Full::<Bytes>::default()).unwrap();
        let res = tx.send_request(req).await.unwrap();
        assert_eq!(res.status(), 200);
        let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(body.contains("host: a.test\n"), "{body}");
        assert!(body.contains("x-forwarded-host: a.test\n"), "{body}");
        assert!(!body.contains(":8443"), "{body}");
    }

    #[test]
    fn ip_cidr_parses_and_matches_ipv4_and_ipv6() {
        let cf_v4 = IpCidr::parse("173.245.48.0/20").unwrap();
        assert!(cf_v4.contains("173.245.48.1".parse().unwrap()));
        assert!(cf_v4.contains("173.245.63.254".parse().unwrap()));
        assert!(cf_v4.contains("::ffff:173.245.48.10".parse().unwrap()));
        assert!(!cf_v4.contains("173.245.64.1".parse().unwrap()));

        let single = IpCidr::parse("127.0.0.1").unwrap();
        assert!(single.contains("127.0.0.1".parse().unwrap()));
        assert!(!single.contains("127.0.0.2".parse().unwrap()));

        let cf_v6 = IpCidr::parse("2400:cb00::/32").unwrap();
        assert!(cf_v6.contains("2400:cb00::1".parse().unwrap()));
        assert!(!cf_v6.contains("2400:cb01::1".parse().unwrap()));

        assert!(IpCidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!(IpCidr::parse("::/0").unwrap().contains("2001:db8::1".parse().unwrap()));

        for bad in ["", "1.2.3.4/33", "::1/129", "1.2.3.4/", "not-an-ip", "1.2.3.4/1/2"] {
            assert_eq!(IpCidr::parse(bad), None, "{bad}");
        }
    }

    async fn spawn_http_with_peer(state: Arc<State>, peer_ip: IpAddr) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { break };
                let state = state.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req| {
                        let state = state.clone();
                        async move { Ok::<_, Infallible>(super::proxy(req, &state, peer_ip, "http", None).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn trusted_proxies_cloudflare_headers_and_untrusted_rejection() {
        let a = spawn_upstream("a").await;
        let certs = tls::test_store("cf-trusted", &["a.test"], &[]);
        let state = State::new(Some(certs.clone()));
        *state.routes.write().unwrap() = HashMap::from([
            ("a.test".to_string(), RouteTarget::simple(a)),
            ("plain.test".to_string(), RouteTarget::simple(a)),
        ]);
        *state.trusted_proxies.write().unwrap() = parse_trusted_proxies("173.245.48.0/20, 2400:cb00::/32");

        let trusted_v4 = spawn_http_with_peer(state.clone(), "173.245.48.5".parse().unwrap()).await;
        let trusted_v6 = spawn_http_with_peer(state.clone(), "2400:cb00::42".parse().unwrap()).await;
        let untrusted = spawn_http_with_peer(state.clone(), "198.51.100.88".parse().unwrap()).await;
        let client = test_client();

        // Cloudflare CIDR confiável + CF-Connecting-IP + X-Forwarded-Proto: https -> 200 sem loop 308.
        let (status, body) = get(
            &client,
            trusted_v4,
            "a.test",
            &[
                ("cf-connecting-ip", "198.51.100.42"),
                ("x-forwarded-for", "198.51.100.99, 10.0.0.1"),
                ("x-forwarded-proto", "https"),
            ],
        )
        .await;
        assert_eq!(status, 200);
        assert!(body.contains("x-forwarded-for: 198.51.100.42\n"), "{body}");
        assert!(body.contains("x-forwarded-proto: https\n"), "{body}");
        assert!(!body.contains("198.51.100.99") && !body.contains("cf-connecting-ip:"), "{body}");

        // Fallback para X-Forwarded-For + CF-Visitor {"scheme":"https"}: ignora IP forjado à esquerda
        // e pula hops confiáveis à direita, selecionando o IP real mais à direita não confiável.
        let (status, body) = get(
            &client,
            trusted_v4,
            "a.test",
            &[("x-forwarded-for", "1.2.3.4, 203.0.113.15, 173.245.48.9"), ("cf-visitor", "{\"scheme\":\"https\"}")],
        )
        .await;
        assert_eq!(status, 200);
        assert!(body.contains("x-forwarded-for: 203.0.113.15\n"), "{body}");
        assert!(body.contains("x-forwarded-proto: https\n"), "{body}");
        assert!(!body.contains("1.2.3.4") && !body.contains("173.245.48.9") && !body.contains("cf-visitor:"), "{body}");

        // Se todos os IPs do XFF forem confiáveis, cai de volta para o IP do socket.
        let (status, body) =
            get(&client, trusted_v4, "a.test", &[("x-forwarded-for", "173.245.48.9"), ("x-forwarded-proto", "https")])
                .await;
        assert_eq!(status, 200);
        assert!(body.contains("x-forwarded-for: 173.245.48.5\n"), "{body}");

        // CIDR IPv6 confiável.
        let (status, body) =
            get(&client, trusted_v6, "a.test", &[("cf-connecting-ip", "2001:db8::5"), ("x-forwarded-proto", "https")])
                .await;
        assert_eq!(status, 200);
        assert!(body.contains("x-forwarded-for: 2001:db8::5\n"), "{body}");

        // Remetente NÃO confiável tentando forjar Cloudflare: sofre 308 em domínio com cert...
        let (status, _) = get(
            &client,
            untrusted,
            "a.test",
            &[
                ("cf-connecting-ip", "1.2.3.4"),
                ("x-forwarded-for", "1.2.3.4"),
                ("x-forwarded-proto", "https"),
                ("cf-visitor", "{\"scheme\":\"https\"}"),
            ],
        )
        .await;
        assert_eq!(status, 308);

        // ...e em domínio HTTP sem cert, os cabeçalhos forjados são descartados e vale o socket IP.
        let (status, body) = get(
            &client,
            untrusted,
            "plain.test",
            &[
                ("cf-connecting-ip", "1.2.3.4"),
                ("x-forwarded-for", "1.2.3.4"),
                ("x-forwarded-proto", "https"),
                ("cf-visitor", "{\"scheme\":\"https\"}"),
            ],
        )
        .await;
        assert_eq!(status, 200);
        assert!(body.contains("x-forwarded-for: 198.51.100.88\n"), "{body}");
        assert!(body.contains("x-forwarded-proto: http\n"), "{body}");
        assert!(
            !body.contains("1.2.3.4") && !body.contains("cf-connecting-ip") && !body.contains("cf-visitor"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn reload_reads_trusted_proxies_from_sqlite() {
        let db = Db::open(":memory:").unwrap();
        db.set_setting(TRUSTED_PROXIES_KEY, "173.245.48.0/20, 2400:cb00::/32").unwrap();
        let state = State::new(None);
        let (tx, rx) = watch::channel(false);
        let env_trusted = parse_trusted_proxies("127.0.0.1");
        let task = tokio::spawn(reload(db, state.clone(), None, "127.0.0.1:8700".parse().unwrap(), env_trusted, rx));
        tokio::time::sleep(Duration::from_millis(80)).await;
        let loaded = state.trusted_proxies.read().unwrap().clone();
        assert_eq!(loaded.len(), 3);
        assert!(loaded.iter().any(|c| c.contains("127.0.0.1".parse().unwrap())));
        assert!(loaded.iter().any(|c| c.contains("173.245.48.10".parse().unwrap())));
        assert!(loaded.iter().any(|c| c.contains("2400:cb00::1".parse().unwrap())));
        tx.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn ip_conn_limiter_blocks_above_limit_and_releases_on_drop() {
        let limiter = IpConnLimiter::new(2);
        let ip1: IpAddr = "198.51.100.10".parse().unwrap();
        let ip2: IpAddr = "198.51.100.11".parse().unwrap();

        let g1 = limiter.try_acquire(ip1).unwrap();
        let g2 = limiter.try_acquire(ip1).unwrap();
        assert!(limiter.try_acquire(ip1).is_none());
        let g3 = limiter.try_acquire(ip2).unwrap();

        drop(g1);
        let g4 = limiter.try_acquire(ip1).unwrap();
        assert!(limiter.try_acquire(ip1).is_none());
        drop((g2, g3, g4));
        assert!(limiter.counts.lock().unwrap().is_empty());

        // Integração com serve_http: limite 1 por IP bloqueia a 2ª conexão simultânea até fechar a 1ª.
        let a = spawn_upstream("a").await;
        let state = Arc::new(State {
            client: HyperClient::builder(TokioExecutor::new()).build(HttpConnector::new()),
            routes: RwLock::new(HashMap::from([("a.test".to_string(), RouteTarget::simple(a))])),
            certs: None,
            redirect_https: false,
            hook: RwLock::default(),
            trusted_proxies: RwLock::default(),
            ip_limiter: IpConnLimiter::new(1),
            ws_idle_timeout: Duration::from_secs(DEFAULT_WS_IDLE_TIMEOUT_SECS),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        tokio::spawn(serve_http(listener, state, rx));

        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(b"GET /echo HTTP/1.1\r\nHost: a.test\r\n\r\n").await.unwrap();
        let head = read_head(&mut s1).await;
        assert!(head.starts_with("http/1.1 200 "), "{head}");

        let mut s2 = TcpStream::connect(addr).await.unwrap();
        let _ = s2.write_all(b"GET /echo HTTP/1.1\r\nHost: a.test\r\n\r\n").await;
        let mut buf = Vec::new();
        let _ = s2.read_to_end(&mut buf).await;
        assert!(buf.is_empty(), "segunda conexao deveria ser fechada pelo limite por IP: {buf:?}");

        drop(s1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(get(&test_client(), addr, "a.test", &[]).await.0, 200);
        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn supervisor_restarts_panicking_task_and_stops_on_shutdown() {
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let done = Arc::new(tokio::sync::Notify::new());
        let (tx, rx) = watch::channel(false);

        let runs_c = runs.clone();
        let done_c = done.clone();
        let sup = tokio::spawn(supervise("panic-test", Duration::from_millis(15), rx.clone(), move || {
            let runs = runs_c.clone();
            let done = done_c.clone();
            let mut task_rx = rx.clone();
            async move {
                let n = runs.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    panic!("falha simulada");
                }
                if n == 2 {
                    return;
                }
                done.notify_one();
                wait_shutdown(&mut task_rx).await;
            }
        }));

        tokio::time::timeout(Duration::from_secs(2), done.notified()).await.unwrap();
        assert_eq!(runs.load(Ordering::SeqCst), 3);
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), sup).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn run_until_graceful_shutdown_drains_inflight_and_returns_ok() {
        // 1. Verifica que serve_http fecha novas conexões imediatamente e drena a requisição ativa.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = upstream.accept().await.unwrap();
            read_head(&mut s).await;
            entered_tx.send(()).unwrap();
            release_rx.await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ndrained").await.unwrap();
        });

        let state = State::new(None);
        *state.routes.write().unwrap() = HashMap::from([("a.test".to_string(), RouteTarget::simple(up_addr))]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(serve_http(listener, state, rx));

        let client = test_client();
        let req_fut = tokio::spawn(async move { get(&client, addr, "a.test", &[]).await });
        entered_rx.await.unwrap();
        tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!srv.is_finished());
        assert!(TcpStream::connect(addr).await.is_err());

        release_tx.send(()).unwrap();
        let (status, body) = req_fut.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "drained");
        srv.await.unwrap();

        // 2. Verifica que proxy::run_until encerra com Ok(()) quando recebe sinal de shutdown.
        let dir = std::env::temp_dir().join(format!("cais-proxy-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("cais.db").to_string_lossy()).unwrap();
        let cfg = Config {
            http: Some("127.0.0.1:0".to_string()),
            https: None,
            acme_url: "https://pebble.invalid/dir".to_string(),
            acme_ca: None,
            data_dir: dir.clone(),
            panel: "127.0.0.1:8700".parse().unwrap(),
        };
        let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<()>();
        let run_fut = tokio::spawn(run_until(db, cfg, None, async move {
            let _ = sig_rx.await;
        }));
        tokio::time::sleep(Duration::from_millis(80)).await;
        sig_tx.send(()).unwrap();
        let res = tokio::time::timeout(Duration::from_secs(3), run_fut).await.unwrap().unwrap();
        assert!(res.is_ok(), "{res:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn configure_tcp_enables_keepalive_and_nodelay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_fut = tokio::spawn(TcpStream::connect(addr));
        let (server_stream, _) = listener.accept().await.unwrap();
        configure_tcp(&server_stream);
        let sock = socket2::SockRef::from(&server_stream);
        assert!(sock.tcp_nodelay().unwrap());
        assert!(sock.keepalive().unwrap());
        drop(client_fut.await.unwrap());
    }

    #[tokio::test]
    async fn websocket_idle_tunnel_times_out_and_releases_permits() {
        let a = spawn_upstream("a").await;
        let state = Arc::new(State {
            client: HyperClient::builder(TokioExecutor::new()).build(HttpConnector::new()),
            routes: RwLock::new(HashMap::from([("a.test".to_string(), RouteTarget::simple(a))])),
            certs: None,
            redirect_https: false,
            hook: RwLock::default(),
            trusted_proxies: RwLock::default(),
            ip_limiter: IpConnLimiter::new(256),
            ws_idle_timeout: Duration::from_millis(180),
        });
        let (proxy, _) = spawn_with(state, &[("a.test", a)]).await;

        let open_ws = || async {
            let mut s = TcpStream::connect(proxy).await.unwrap();
            s.write_all(
                b"GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
            let head = read_head(&mut s).await;
            assert!(head.starts_with("http/1.1 101 "), "{head}");
            s
        };

        // Atividade reinicia o prazo de ociosidade: ping a cada 100ms sobrevive além de 180ms.
        let mut active = open_ws().await;
        for msg in ["ping1", "ping2"] {
            tokio::time::sleep(Duration::from_millis(100)).await;
            active.write_all(msg.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 5 + msg.len()];
            active.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, format!("echo:{msg}").into_bytes());
        }
        drop(active);

        // Túneis silenciosos fecham no timeout e devolvem os permits de CONNS e UPSTREAMS.
        let mut idle_conns = Vec::new();
        for _ in 0..10 {
            idle_conns.push(open_ws().await);
        }
        let up_while_open = UPSTREAMS.available_permits();
        let conns_while_open = CONNS.available_permits();

        for mut s in idle_conns {
            let mut buf = [0u8; 8];
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await.unwrap().unwrap();
            assert_eq!(n, 0, "tunel ocioso deveria encerrar ao atingir idle timeout");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(UPSTREAMS.available_permits() >= up_while_open + 8, "UPSTREAMS vazando");
        assert!(CONNS.available_permits() >= conns_while_open + 8, "CONNS vazando");
        assert!(UPSTREAMS.available_permits() > MAX_EACH - 20);
        assert!(CONNS.available_permits() > MAX_EACH - 20);
    }

    #[tokio::test]
    async fn routes_and_reload_support_arbitrary_docker_bridge_upstream_ips() {
        let db = Db::open(":memory:").unwrap();
        let app1 = db
            .upsert_app(&crate::db::AppSpec {
                domain: Some("bridge.test"),
                port: Some(3000),
                ..crate::db::test_spec("bridge")
            })
            .unwrap();
        db.set_app_live(app1.id, "cais-bridge-1", Some("172.18.0.5:3000")).unwrap();
        let app2 = db
            .upsert_app(&crate::db::AppSpec {
                domain: Some("v6bridge.test"),
                port: Some(8080),
                ..crate::db::test_spec("v6bridge")
            })
            .unwrap();
        db.set_app_live(app2.id, "cais-v6bridge-1", Some("[fd00:ca15::2]:8080")).unwrap();

        let state = State::new(None);
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(reload(db, state.clone(), None, "127.0.0.1:8700".parse().unwrap(), vec![], rx));
        tokio::time::sleep(Duration::from_millis(80)).await;
        {
            let routes = state.routes.read().unwrap();
            assert_eq!(
                routes.get("bridge.test").and_then(|t| t.upstream),
                Some("172.18.0.5:3000".parse::<SocketAddr>().unwrap())
            );
            assert_eq!(
                routes.get("v6bridge.test").and_then(|t| t.upstream),
                Some("[fd00:ca15::2]:8080".parse::<SocketAddr>().unwrap())
            );
        }
        tx.send(true).unwrap();
        task.await.unwrap();

        // Roteamento real para um IP não-127.0.0.1 (ex.: 127.0.0.2 quando suportado pelo loopback).
        if let Ok(listener) = TcpListener::bind("127.0.0.2:0").await {
            let up_addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, peer)) = listener.accept().await else { break };
                    tokio::spawn(async move {
                        let service = hyper::service::service_fn(move |req| async move {
                            Ok::<_, Infallible>(upstream_handler(req, "docker-bridge", peer).await)
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            });
            let (proxy, _) = spawn_proxy(&[("docker.test", up_addr)]).await;
            let (status, body) = get(&test_client(), proxy, "docker.test", &[]).await;
            assert_eq!(status, 200);
            assert!(body.contains("name=docker-bridge\n"), "{body}");
        }
    }

    #[tokio::test]
    async fn redirect_www_to_www_and_to_apex() {
        let a = spawn_upstream("a").await;
        let state = State::new(None);
        *state.routes.write().unwrap() = HashMap::from([
            (
                "exemplo.com".to_string(),
                RouteTarget { redirect_www: Some("to_www".to_string()), ..RouteTarget::simple(a) },
            ),
            (
                "www.exemplo.com".to_string(),
                RouteTarget { redirect_www: Some("to_www".to_string()), ..RouteTarget::simple(a) },
            ),
            (
                "www.apex.test".to_string(),
                RouteTarget { redirect_www: Some("to_apex".to_string()), ..RouteTarget::simple(a) },
            ),
            (
                "apex.test".to_string(),
                RouteTarget { redirect_www: Some("to_apex".to_string()), ..RouteTarget::simple(a) },
            ),
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let (_tx, rx) = watch::channel(false);
        tokio::spawn(serve_http(listener, state, rx));
        let client = test_client();

        let req = Request::get(format!("http://{proxy}/docs?tab=1"))
            .header("host", "exemplo.com")
            .body(Full::default())
            .unwrap();
        let res = client.request(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(res.headers()["location"], "https://www.exemplo.com/docs?tab=1");
        assert_eq!(get(&client, proxy, "www.exemplo.com", &[]).await.0, 200);

        let req = Request::get(format!("http://{proxy}/p?q=2"))
            .header("host", "www.apex.test")
            .body(Full::default())
            .unwrap();
        let res = client.request(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(res.headers()["location"], "https://apex.test/p?q=2");
        assert_eq!(get(&client, proxy, "apex.test", &[]).await.0, 200);
    }

    #[tokio::test]
    async fn maintenance_mode_returns_503_with_retry_after_without_calling_upstream() {
        let down = SocketAddr::from(([127, 0, 0, 1], 1));
        let state = State::new(None);
        *state.routes.write().unwrap() = HashMap::from([
            ("maint.test".to_string(), RouteTarget { maintenance_mode: true, ..RouteTarget::simple(down) }),
            (
                "stopped.test".to_string(),
                RouteTarget {
                    upstream: None,
                    redirect_www: None,
                    basic_auth_hash: None,
                    maintenance_mode: true,
                    gzip: false,
                },
            ),
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let (_tx, rx) = watch::channel(false);
        tokio::spawn(serve_http(listener, state, rx));
        let client = test_client();

        for host in ["maint.test", "stopped.test"] {
            let req = Request::get(format!("http://{proxy}/")).header("host", host).body(Full::default()).unwrap();
            let res = client.request(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(res.headers()["retry-after"], "60");
            assert!(res.headers()["content-type"].to_str().unwrap().contains("text/html"));
            let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
            assert!(body.contains("manuten"), "{body}");
        }
    }

    #[tokio::test]
    async fn basic_auth_protects_route_in_constant_time() {
        let a = spawn_upstream("a").await;
        let state = State::new(None);
        let raw_hash = format!("alice:{}", sha256_hex(b"s3cr3t"));
        let salted_hash = hash_basic_auth("bob", "hunter2").unwrap();
        *state.routes.write().unwrap() = HashMap::from([
            ("raw.test".to_string(), RouteTarget { basic_auth_hash: Some(raw_hash), ..RouteTarget::simple(a) }),
            ("salted.test".to_string(), RouteTarget { basic_auth_hash: Some(salted_hash), ..RouteTarget::simple(a) }),
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let (_tx, rx) = watch::channel(false);
        tokio::spawn(serve_http(listener, state, rx));
        let client = test_client();

        // Sem header -> 401 + WWW-Authenticate
        let req = Request::get(format!("http://{proxy}/")).header("host", "raw.test").body(Full::default()).unwrap();
        let res = client.request(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(res.headers()["www-authenticate"], "Basic realm=\"Cais\"");

        // Senha errada -> 401
        let bad_b64 = format!("Basic {}", BASE64.encode("alice:wrong"));
        assert_eq!(get(&client, proxy, "raw.test", &[("authorization", &bad_b64)]).await.0, 401);
        assert_eq!(get(&client, proxy, "salted.test", &[("authorization", &bad_b64)]).await.0, 401);

        // Credenciais corretas -> 200
        let ok_raw = format!("Basic {}", BASE64.encode("alice:s3cr3t"));
        let ok_salted = format!("Basic {}", BASE64.encode("bob:hunter2"));
        assert_eq!(get(&client, proxy, "raw.test", &[("authorization", &ok_raw)]).await.0, 200);
        assert_eq!(get(&client, proxy, "salted.test", &[("authorization", &ok_salted)]).await.0, 200);
    }

    #[tokio::test]
    async fn gzip_compresses_eligible_responses_and_skips_streaming_and_already_encoded() {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let big_text = "cais-gzip-payload-".repeat(64);
        let big_text_clone = big_text.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = up.accept().await else { break };
                let payload = big_text_clone.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let payload = payload.clone();
                        async move {
                            match req.uri().path() {
                                "/json" => {
                                    let mut r =
                                        Response::new(Full::new(Bytes::from(payload)).map_err(|e| match e {}).boxed());
                                    r.headers_mut()
                                        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
                                    Ok::<_, Infallible>(r)
                                }
                                "/pre" => {
                                    let mut r =
                                        Response::new(Full::new(Bytes::from("raw")).map_err(|e| match e {}).boxed());
                                    r.headers_mut()
                                        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                                    r.headers_mut().insert(header::CONTENT_ENCODING, HeaderValue::from_static("br"));
                                    Ok(r)
                                }
                                "/sse" => {
                                    let mut r = Response::new(
                                        Full::new(Bytes::from("data: ping\n\n")).map_err(|e| match e {}).boxed(),
                                    );
                                    r.headers_mut()
                                        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
                                    Ok(r)
                                }
                                _ => Ok(text(StatusCode::NOT_FOUND, "no")),
                            }
                        }
                    });
                    let _ =
                        hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                });
            }
        });

        let state = State::new(None);
        *state.routes.write().unwrap() =
            HashMap::from([("gz.test".to_string(), RouteTarget { gzip: true, ..RouteTarget::simple(up_addr) })]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let (_tx, rx) = watch::channel(false);
        tokio::spawn(serve_http(listener, state, rx));
        let client = test_client();

        // Cliente com Accept-Encoding: gzip recebe corpo comprimido válido e Content-Encoding: gzip.
        let req = Request::get(format!("http://{proxy}/json"))
            .header("host", "gz.test")
            .header("accept-encoding", "deflate, gzip")
            .body(Full::default())
            .unwrap();
        let res = client.request(req).await.unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(res.headers()["content-encoding"], "gzip");
        let gz_bytes = res.into_body().collect().await.unwrap().to_bytes();
        let mut decoder = flate2::read::GzDecoder::new(gz_bytes.as_ref());
        let mut decoded = String::new();
        std::io::Read::read_to_string(&mut decoder, &mut decoded).unwrap();
        assert_eq!(decoded, big_text);

        // Sem Accept-Encoding: gzip, não comprime.
        let req = Request::get(format!("http://{proxy}/json")).header("host", "gz.test").body(Full::default()).unwrap();
        let res = client.request(req).await.unwrap();
        assert!(res.headers().get(header::CONTENT_ENCODING).is_none());

        // Já comprimido (/pre) ou SSE (/sse) permanece intacto.
        let req = Request::get(format!("http://{proxy}/pre"))
            .header("host", "gz.test")
            .header("accept-encoding", "gzip")
            .body(Full::default())
            .unwrap();
        assert_eq!(client.request(req).await.unwrap().headers()["content-encoding"], "br");

        let req = Request::get(format!("http://{proxy}/sse"))
            .header("host", "gz.test")
            .header("accept-encoding", "gzip")
            .body(Full::default())
            .unwrap();
        assert!(client.request(req).await.unwrap().headers().get(header::CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn acme_http_01_challenge_responds_200_without_308_redirect() {
        let a = spawn_upstream("a").await;
        let certs = tls::test_store("http01", &["a.test"], &[]);
        tls::insert_test_http_challenge(&certs, "a.test", "tok-abc", "tok-abc.thumbprint");
        let state = State::with_certs(Some(certs.clone()), true);
        *state.routes.write().unwrap() = HashMap::from([("a.test".to_string(), RouteTarget::simple(a))]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let (_tx, rx) = watch::channel(false);
        tokio::spawn(serve_http(listener, state, rx));
        let client = test_client();

        // Desafio HTTP-01 precisa responder 200 text/plain sem redirecionar 308 para HTTPS.
        let req = Request::get(format!("http://{proxy}/.well-known/acme-challenge/tok-abc"))
            .header("host", "A.test")
            .body(Full::default())
            .unwrap();
        let res = client.request(req).await.unwrap();
        assert_eq!(res.status(), 200);
        assert!(res.headers()["content-type"].to_str().unwrap().starts_with("text/plain"));
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"tok-abc.thumbprint");

        // Demais caminhos em HTTP para domínio com cert continuam redirecionando 308.
        let req = Request::get(format!("http://{proxy}/")).header("host", "a.test").body(Full::default()).unwrap();
        assert_eq!(client.request(req).await.unwrap().status(), 308);
    }

    #[tokio::test]
    async fn reload_loads_app_domains_and_custom_certificates_from_sqlite() {
        let db = Db::open(":memory:").unwrap();
        let app = db.upsert_app(&crate::db::test_spec("app")).unwrap();
        db.set_app_live(app.id, "cais-app-1", Some("127.0.0.1:20000")).unwrap();
        let auth_hash = hash_basic_auth("admin", "pw").unwrap();
        db.upsert_app_domain(app.id, "custom.test", true, Some("to_www"), Some(&auth_hash), true, Some(20099), true)
            .unwrap();

        let mut params = rcgen::CertificateParams::new(vec!["custom.test".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 11, 1);
        params.not_after = rcgen::date_time_ymd(2028, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = format!("{}\n{}", key.serialize_pem(), cert.pem());
        db.upsert_ssl_certificate("custom.test", &pem, 1_830_297_600).unwrap();

        let certs = tls::test_store("reload-custom", &[], &[]);
        let state = State::with_certs(Some(certs.clone()), true);
        let (tx, rx) = watch::channel(false);
        let task =
            tokio::spawn(reload(db, state.clone(), Some(certs.clone()), "127.0.0.1:8700".parse().unwrap(), vec![], rx));
        tokio::time::sleep(Duration::from_millis(80)).await;
        {
            let routes = state.routes.read().unwrap();
            let target = &routes["custom.test"];
            assert_eq!(target.upstream, Some("127.0.0.1:20099".parse().unwrap()));
            assert_eq!(target.redirect_www.as_deref(), Some("to_www"));
            assert!(target.maintenance_mode);
            assert!(target.gzip);
            assert_eq!(target.basic_auth_hash.as_deref(), Some(auth_hash.as_str()));
        }
        assert!(certs.has_cert("custom.test"));
        tx.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn wildcard_routing_fallback_exact_precedence_and_cf_connecting_ip() {
        let (wild, exact) = (spawn_upstream("wild").await, spawn_upstream("exact").await);
        let state = State::new(None);
        *state.routes.write().unwrap() = HashMap::from([
            ("*.dom.com".to_string(), RouteTarget::simple(wild)),
            ("exact.dom.com".to_string(), RouteTarget::simple(exact)),
        ]);
        *state.trusted_proxies.write().unwrap() = parse_trusted_proxies("173.245.48.0/20");

        let proxy = spawn_http_with_peer(state, "173.245.48.20".parse().unwrap()).await;
        let client = test_client();

        // Fallback para wildcard *.dom.com + CF-Connecting-IP em trusted_proxies.
        let (status, body) = get(
            &client,
            proxy,
            "pr-42-app.dom.com",
            &[("cf-connecting-ip", "198.51.100.55"), ("x-forwarded-proto", "https")],
        )
        .await;
        assert_eq!(status, 200);
        assert!(body.contains("name=wild\n"), "{body}");
        assert!(body.contains("x-forwarded-for: 198.51.100.55\n"), "{body}");
        assert!(body.contains("x-forwarded-proto: https\n"), "{body}");

        // Match exato tem precedência sobre wildcard.
        let (status, body) = get(&client, proxy, "exact.dom.com", &[]).await;
        assert_eq!(status, 200);
        assert!(body.contains("name=exact\n"), "{body}");

        // Multi-nível e apex não casam com wildcard *.dom.com.
        assert_eq!(get(&client, proxy, "a.b.dom.com", &[]).await.0, 404);
        assert_eq!(get(&client, proxy, "dom.com", &[]).await.0, 404);
    }
}
