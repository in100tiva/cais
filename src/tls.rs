//! HTTPS listener with automatic certificates (ACME TLS-ALPN-01, port 443 only).
//!
//! One certificate per domain. The allow-list (`Certs::set_domains`) is the only thing that
//! can cause an order: the handshake path (`resolve`) only reads maps, it never issues.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hyper::body::{Body, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::crypto::ring;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const ACME_ALPN: &[u8] = b"acme-tls/1";

/// Resolvedor assíncrono para desafios ACME DNS-01 (ex.: Cloudflare DNS API).
pub trait Dns01Solver: Send + Sync {
    fn present(&self, fqdn: &str, value: &str) -> BoxFuture<'_, Result<(), Error>>;
    fn cleanup(&self, fqdn: &str, value: &str) -> BoxFuture<'_, Result<(), Error>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeChallengeMode {
    Auto,
    TlsAlpn01,
    Http01,
    Dns01,
}

impl AcmeChallengeMode {
    fn from_env() -> Self {
        match std::env::var("CAIS_ACME_CHALLENGE").ok().as_deref().map(str::trim) {
            Some(s) if s.eq_ignore_ascii_case("tls-alpn-01") => Self::TlsAlpn01,
            Some(s) if s.eq_ignore_ascii_case("http-01") => Self::Http01,
            Some(s) if s.eq_ignore_ascii_case("dns-01") => Self::Dns01,
            _ => Self::Auto,
        }
    }
}

fn dns01_propagation() -> Duration {
    if let Some(secs) = std::env::var("CAIS_DNS01_PROPAGATION_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()) {
        return Duration::from_secs(secs);
    }
    Duration::from_secs(if cfg!(test) { 0 } else { 5 })
}

fn dns01_fqdn(domain: &str) -> String {
    format!("_acme-challenge.{}", domain.trim_start_matches("*."))
}

fn wildcard_parent(domain: &str) -> Option<String> {
    let (_, parent) = domain.split_once('.')?;
    parent.contains('.').then(|| format!("*.{parent}"))
}

/// Name of the certificate served on a connection; inserted in the request extensions so the
/// handler can refuse a Host that differs from it.
#[derive(Clone)]
pub struct Sni(pub String);

#[derive(Debug, Default)]
struct Entry {
    key: Option<Arc<CertifiedKey>>,
    renew_at: u64, // unix secs; 0 = no certificate yet
    not_after: u64,
    retry_at: u64,
    fails: u32,
}

pub struct Certs {
    dir: PathBuf,
    directory_url: String,
    root_ca: Option<PathBuf>,
    domains: RwLock<HashMap<String, Entry>>,
    custom_domains: RwLock<HashMap<String, (Arc<CertifiedKey>, u64)>>,
    challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    http_challenges: RwLock<HashMap<(String, String), String>>,
    dns01_solver: RwLock<Option<Arc<dyn Dns01Solver>>>,
    https_active: AtomicBool,
    challenge_mode: AcmeChallengeMode,
    changed: Notify,
}

impl std::fmt::Debug for Certs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certs").field("dir", &self.dir).field("directory_url", &self.directory_url).finish()
    }
}

impl Certs {
    /// `root_ca`: PEM file with the CA of the ACME directory itself (Pebble); None = system roots.
    pub fn new(dir: &Path, directory_url: &str, root_ca: Option<PathBuf>) -> std::io::Result<Arc<Self>> {
        let _ = ring::default_provider().install_default();
        // Account and certificates are per ACME directory, so staging/Pebble files are never
        // served or reused after switching to production.
        let sub: String = directory_url
            .trim_start_matches("https://")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
            .collect();
        let dir = dir.join(sub);
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&dir)?;
        Ok(Arc::new(Self {
            dir,
            directory_url: directory_url.to_string(),
            root_ca,
            domains: Default::default(),
            custom_domains: Default::default(),
            challenges: Default::default(),
            http_challenges: Default::default(),
            dns01_solver: RwLock::default(),
            https_active: AtomicBool::new(true),
            challenge_mode: AcmeChallengeMode::from_env(),
            changed: Notify::new(),
        }))
    }

    pub fn set_dns01_solver(&self, solver: Arc<dyn Dns01Solver>) {
        *self.dns01_solver.write().unwrap_or_else(|e| e.into_inner()) = Some(solver);
        self.changed.notify_one();
    }

    fn has_dns01_solver(&self) -> bool {
        self.dns01_solver.read().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    pub fn set_https_active(&self, active: bool) {
        self.https_active.store(active, Ordering::Relaxed);
    }

    /// Carrega certificados customizados `(domain, pem, not_after)` com precedência sobre ACME.
    pub fn set_custom_certs(&self, list: &[(String, String, u64)]) {
        let t = now();
        let mut loaded = HashMap::new();
        for (domain, pem, not_after) in list {
            let domain = domain.trim().to_ascii_lowercase();
            if !valid_name_or_wildcard(&domain) {
                continue;
            }
            match load(pem.as_bytes()) {
                Ok((key, _renew_at, parsed_not_after)) => {
                    let eff_not_after =
                        if *not_after > 0 { (*not_after).min(parsed_not_after) } else { parsed_not_after };
                    if eff_not_after > t {
                        loaded.insert(domain, (key, eff_not_after));
                    }
                }
                Err(e) => log!("tls: certificado customizado invalido para {domain}: {e}"),
            }
        }
        *self.custom_domains.write().unwrap_or_else(|e| e.into_inner()) = loaded;
    }

    fn lookup_custom(&self, domain: &str, t: u64) -> Option<Arc<CertifiedKey>> {
        let map = self.custom_domains.read().unwrap_or_else(|e| e.into_inner());
        if let Some((key, exp)) = map.get(domain)
            && *exp > t
        {
            return Some(Arc::clone(key));
        }
        let wild = wildcard_parent(domain)?;
        let (key, exp) = map.get(&wild)?;
        (*exp > t).then(|| Arc::clone(key))
    }

    fn lookup_acme(&self, domain: &str, t: u64) -> Option<Arc<CertifiedKey>> {
        let map = self.domains.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get(domain)
            && entry.not_after > t
            && let Some(key) = &entry.key
        {
            return Some(Arc::clone(key));
        }
        let wild = wildcard_parent(domain)?;
        let entry = map.get(&wild)?;
        (entry.not_after > t).then(|| entry.key.clone()).flatten()
    }

    fn has_valid_custom_cert(&self, domain: &str, t: u64) -> bool {
        self.lookup_custom(domain, t).is_some()
    }

    /// Retorna o valor `key_authorization` pendente para um desafio HTTP-01 (`/.well-known/acme-challenge/{token}`).
    pub fn http_challenge(&self, domain: &str, token: &str) -> Option<String> {
        self.http_challenges
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(domain.to_ascii_lowercase(), token.to_string()))
            .cloned()
    }

    /// Replaces the allow-list. New names get their cached certificate from disk right away
    /// (or are queued for issuance); removed names stop resolving but keep their file, so
    /// re-adding does not spend CA rate limit. Invalid names are ignored.
    pub fn set_domains<S: AsRef<str>>(&self, names: &[S]) {
        let allow_wildcards = self.has_dns01_solver();
        let names: std::collections::HashSet<String> = names
            .iter()
            .map(|n| n.as_ref().to_ascii_lowercase())
            .filter(|n| valid_name(n) || (allow_wildcards && valid_name_or_wildcard(n)))
            .collect();
        // Disk reads happen outside the write lock: every TLS handshake takes the read lock.
        let have: Vec<String> = self.domains.read().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
        let loaded: Vec<(String, Entry)> = names
            .iter()
            .filter(|n| !have.contains(n))
            .map(|name| {
                let mut e = Entry::default();
                if let Ok((key, renew_at, not_after)) =
                    std::fs::read(self.cert_path(name)).map_err(Error::from).and_then(|pem| load(&pem))
                    && not_after > now()
                {
                    e.key = Some(key);
                    e.renew_at = renew_at;
                    e.not_after = not_after;
                }
                // Backoff survives restarts and remove/re-add, otherwise a domain with broken
                // DNS would be retried on every restart and burn the CA's failure rate limit.
                e.retry_at = std::fs::read_to_string(self.retry_path(name))
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0);
                (name.clone(), e)
            })
            .collect();
        let mut map = self.domains.write().unwrap_or_else(|e| e.into_inner());
        map.retain(|d, _| names.contains(d));
        for (name, e) in loaded {
            map.entry(name).or_insert(e);
        }
        drop(map);
        self.changed.notify_one();
    }

    /// True when an HTTPS handshake for `domain` (lowercase) can succeed right now.
    pub fn has_cert(&self, domain: &str) -> bool {
        let t = now();
        self.lookup_custom(domain, t).is_some() || self.lookup_acme(domain, t).is_some()
    }

    fn retry_path(&self, domain: &str) -> PathBuf {
        self.dir.join(format!("{}.retry", domain.replace('*', "_wildcard_")))
    }

    fn cert_path(&self, domain: &str) -> PathBuf {
        self.dir.join(format!("{}.pem", domain.replace('*', "_wildcard_")))
    }
}

impl ResolvesServerCert for Certs {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?.to_ascii_lowercase();
        // RFC 8737: a validation handshake offers exactly one protocol, "acme-tls/1".
        if hello.alpn().is_some_and(|a| a.eq([ACME_ALPN])) {
            return self.challenges.read().unwrap_or_else(|e| e.into_inner()).get(&name).cloned();
        }
        let t = now();
        self.lookup_custom(&name, t).or_else(|| self.lookup_acme(&name, t))
    }
}

/// Loop de aceite HTTPS. Falhas de handshake (SNI desconhecido, timeout) apenas fecham o socket.
/// O endereço do cliente fica disponível ao handler via `req.extensions().get::<SocketAddr>()`.
pub async fn serve<F, Fut, B>(
    listener: TcpListener,
    certs: Arc<Certs>,
    ip_limiter: crate::proxy::IpConnLimiter,
    mut shutdown: watch::Receiver<bool>,
    handler: F,
) -> Result<(), Error>
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Error>,
{
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(certs);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), ACME_ALPN.to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let mut conns = JoinSet::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        // Mesmo teto global do listener HTTP simples.
        let permit = tokio::select! {
            p = crate::proxy::CONNS.acquire() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
            _ = conns.join_next(), if !conns.is_empty() => continue,
            _ = crate::proxy::wait_shutdown(&mut shutdown) => break,
        };
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = conns.join_next(), if !conns.is_empty() => {
                drop(permit);
                continue;
            }
            _ = crate::proxy::wait_shutdown(&mut shutdown) => {
                drop(permit);
                break;
            }
        };
        let Ok((tcp, peer)) = accepted else {
            // EMFILE e congêneres: evita giro em falso.
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                _ = crate::proxy::wait_shutdown(&mut shutdown) => break,
            }
            continue;
        };
        let Some(ip_guard) = ip_limiter.try_acquire(peer.ip()) else {
            continue;
        };
        crate::proxy::configure_tcp(&tcp);
        let (acceptor, handler, mut conn_shutdown) = (acceptor.clone(), handler.clone(), shutdown.clone());
        conns.spawn(async move {
            let (_permit, _ip_guard) = (permit, ip_guard);
            let accepted_tls = tokio::select! {
                res = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)) => res,
                _ = crate::proxy::wait_shutdown(&mut conn_shutdown) => return,
            };
            let Ok(Ok(mut tls)) = accepted_tls else {
                return;
            };
            let (alpn, sni) = {
                let conn = tls.get_ref().1;
                (conn.alpn_protocol().map(<[u8]>::to_vec), conn.server_name().unwrap_or_default().to_ascii_lowercase())
            };
            if alpn.as_deref() == Some(ACME_ALPN) {
                // A CA só queria validar o certificado de desafio.
                let _ = tls.shutdown().await;
                return;
            }
            let h2 = alpn.as_deref() == Some(b"h2");
            let sni = Sni(sni);
            let started = Arc::new(AtomicBool::new(false));
            let seen = started.clone();
            let svc = service_fn(move |mut req: Request<Incoming>| {
                seen.store(true, Ordering::Relaxed);
                req.extensions_mut().insert(peer);
                req.extensions_mut().insert(sni.clone());
                let fut = handler(req);
                async move { Ok::<_, Infallible>(fut.await) }
            });
            // Sem timer o timeout de leitura de cabeçalhos do hyper fica desligado (slowloris), e
            // o h2 não envia keep-alive ping para colher clientes mortos.
            let mut b = auto::Builder::new(TokioExecutor::new());
            b.http1().timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(10));
            b.http2()
                .timer(TokioTimer::new())
                .keep_alive_interval(Duration::from_secs(20))
                .keep_alive_timeout(Duration::from_secs(20))
                // Cada stream vira um socket de upstream; o padrão de 200 do hyper permitiria que
                // poucas conexões esgotassem os descritores de arquivo.
                .max_concurrent_streams(32);
            // ALPN já define o protocolo: evita a detecção sem timeout do hyper-util.
            let b = if h2 { b.http2_only() } else { b.http1_only() };
            let conn = b.serve_connection_with_upgrades(TokioIo::new(tls), svc);
            tokio::pin!(conn);
            let preface = tokio::time::sleep(Duration::from_secs(15));
            tokio::pin!(preface);
            let mut preface_armed = h2;
            let mut shutting_down = false;
            if *conn_shutdown.borrow() {
                if !started.load(Ordering::Relaxed) {
                    return;
                }
                shutting_down = true;
                conn.as_mut().graceful_shutdown();
            }
            loop {
                tokio::select! {
                    _ = &mut conn => break,
                    // O hyper não tem timer para o prefácio h2 do cliente (os pings só começam
                    // depois dele): um cliente silencioso após o TLS seguraria a licença para sempre.
                    _ = &mut preface, if preface_armed => {
                        if !started.load(Ordering::Relaxed) {
                            break;
                        }
                        preface_armed = false;
                    }
                    _ = crate::proxy::wait_shutdown(&mut conn_shutdown), if !shutting_down => {
                        shutting_down = true;
                        if !started.load(Ordering::Relaxed) {
                            break;
                        }
                        conn.as_mut().graceful_shutdown();
                    }
                }
            }
        });
    }
    drop(listener);
    while conns.join_next().await.is_some() {}
    Ok(())
}

/// Emite e renova certificados da lista permitida. Roda como uma tarefa em segundo plano.
// shortcut: domínios são processados um por vez (validação na CA leva segundos, uma falha
// até ~30s); tornar concorrente se muitos apps forem adicionados ao mesmo tempo.
pub async fn run_acme(certs: Arc<Certs>, mut shutdown: watch::Receiver<bool>) {
    let mut account: Option<Account> = None;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let t = now();
        let due: Vec<String> = certs
            .domains
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(d, e)| is_due(e, t) && !certs.has_valid_custom_cert(d, t))
            .map(|(d, _)| d.clone())
            .collect();
        for domain in due {
            if *shutdown.borrow() {
                return;
            }
            // O snapshot pode estar minutos atrasado (tentativas são sequenciais): só a lista
            // permitida atual pode gerar uma ordem, e certificados customizados têm precedência.
            if certs.has_valid_custom_cert(&domain, now())
                || !certs
                    .domains
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&domain)
                    .is_some_and(|e| is_due(e, now()))
            {
                continue;
            }
            // instant-acme não define timeout de requisição: uma conexão travada na CA pararia
            // emissão e renovação de todos os domínios até o reinício.
            let attempt = tokio::select! {
                res = tokio::time::timeout(Duration::from_secs(120), async {
                    let acc = match account {
                        Some(ref a) => a,
                        None => account.insert(load_account(&certs).await?),
                    };
                    issue(&certs, acc, &domain).await
                }) => res,
                _ = crate::proxy::wait_shutdown(&mut shutdown) => {
                    clear_challenges(&certs, &domain);
                    return;
                }
            };
            let result = attempt.unwrap_or_else(|_| Err("ACME attempt timed out after 120s".into()));
            clear_challenges(&certs, &domain);
            // The guard is released before any file I/O or logging: every TLS handshake takes
            // this lock.
            let (line, retry_file) = {
                let mut map = certs.domains.write().unwrap_or_else(|e| e.into_inner());
                let Some(e) = map.get_mut(&domain) else { continue }; // removed meanwhile
                match result {
                    Ok((key, renew_at, not_after)) => {
                        *e = Entry { key: Some(key), renew_at, not_after, retry_at: 0, fails: 0 };
                        (format!("tls: certificate issued for {domain}"), Some(None))
                    }
                    Err(err) => {
                        let unreachable = ca_unreachable(&err);
                        if unreachable {
                            // Not the domain's fault and nothing was validated: short fixed
                            // retry, not persisted, no escalation.
                            e.retry_at = now() + 300;
                        } else {
                            // 15min, 30min, ... capped at 1 day: stays under Let's Encrypt's
                            // 5 failed validations per hostname per hour (the time is on disk).
                            e.retry_at = now() + (900u64 << e.fails.min(7)).min(86400);
                            e.fails += 1;
                        }
                        // hyper's errors only say "client error (Connect)"; the cause is in the chain
                        let mut msg = err.to_string();
                        let mut source = err.source();
                        while let Some(s) = source {
                            msg = format!("{msg}: {s}");
                            source = s.source();
                        }
                        let line = format!("tls: issuing {domain} failed (attempt {}): {msg}", e.fails);
                        (line, (!unreachable).then_some(Some(e.retry_at)))
                    }
                }
            };
            // Some(Some(t)) = persist the backoff; Some(None) = clear it; None = leave as is.
            let _ = match retry_file {
                Some(Some(at)) => std::fs::write(certs.retry_path(&domain), at.to_string()),
                Some(None) => std::fs::remove_file(certs.retry_path(&domain)),
                None => Ok(()),
            };
            log!("{line}");
        }
        tokio::select! {
            _ = certs.changed.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            _ = crate::proxy::wait_shutdown(&mut shutdown) => return,
        }
    }
}

/// A retry time further away than the largest backoff (1 day) can only come from a clock that
/// was ahead when it was written: treat it as due instead of waiting for that date.
fn is_due(e: &Entry, t: u64) -> bool {
    e.renew_at <= t && (e.retry_at <= t || e.retry_at > t + 86400)
}

/// The request never got an answer from the CA (DNS, connect, TLS): nothing was validated, so
/// it does not count against the CA's failed-validation limit.
fn ca_unreachable(err: &Error) -> bool {
    matches!(
        err.downcast_ref::<instant_acme::Error>(),
        Some(instant_acme::Error::Other(e)) if e.is::<hyper_util::client::legacy::Error>()
    )
}

async fn load_account(certs: &Certs) -> Result<Account, Error> {
    let builder = || match &certs.root_ca {
        Some(pem) => Account::builder_with_root(pem),
        None => Account::builder(),
    };
    let path = certs.dir.join("account.json");
    // A truncated account.json (power loss) falls through to creating a new account instead
    // of failing every attempt forever.
    if let Some(creds) = std::fs::read(&path).ok().and_then(|j| serde_json::from_slice(&j).ok()) {
        return Ok(builder()?.from_credentials(creds).await?);
    }
    let new = NewAccount { contact: &[], terms_of_service_agreed: true, only_return_existing: false };
    let (account, credentials) = builder()?.create(&new, certs.directory_url.clone(), None).await?;
    // Keep using the account in memory: failing here would register a new one on every attempt.
    if let Err(e) = write_private(&path, &serde_json::to_vec(&credentials)?) {
        log!("tls: ACME account created but NOT saved ({e}); a new one will be registered after a restart");
    }
    Ok(account)
}

fn clear_challenges(certs: &Certs, domain: &str) {
    certs.challenges.write().unwrap_or_else(|e| e.into_inner()).remove(domain);
    certs.http_challenges.write().unwrap_or_else(|e| e.into_inner()).retain(|(d, _), _| d != domain);
}

async fn issue(certs: &Certs, account: &Account, domain: &str) -> Result<(Arc<CertifiedKey>, u64, u64), Error> {
    if domain.starts_with("*.") {
        return issue_with(certs, account, domain, ChallengeType::Dns01).await;
    }
    match certs.challenge_mode {
        AcmeChallengeMode::TlsAlpn01 => issue_with(certs, account, domain, ChallengeType::TlsAlpn01).await,
        AcmeChallengeMode::Http01 => issue_with(certs, account, domain, ChallengeType::Http01).await,
        AcmeChallengeMode::Dns01 => issue_with(certs, account, domain, ChallengeType::Dns01).await,
        AcmeChallengeMode::Auto => {
            if certs.has_dns01_solver() {
                match issue_with(certs, account, domain, ChallengeType::Dns01).await {
                    Ok(res) => return Ok(res),
                    Err(err) if ca_unreachable(&err) => return Err(err),
                    Err(err) => log!("tls: dns-01 falhou para {domain} ({err}); tentando fallback"),
                }
            }
            if !certs.https_active.load(Ordering::Relaxed) {
                return issue_with(certs, account, domain, ChallengeType::Http01).await;
            }
            match issue_with(certs, account, domain, ChallengeType::TlsAlpn01).await {
                Ok(res) => Ok(res),
                Err(err) if ca_unreachable(&err) => Err(err),
                Err(err) => {
                    clear_challenges(certs, domain);
                    log!("tls: tls-alpn-01 falhou para {domain} ({err}); tentando fallback http-01");
                    issue_with(certs, account, domain, ChallengeType::Http01).await
                }
            }
        }
    }
}

async fn issue_with(
    certs: &Certs,
    account: &Account,
    domain: &str,
    challenge_type: ChallengeType,
) -> Result<(Arc<CertifiedKey>, u64, u64), Error> {
    let solver = if challenge_type == ChallengeType::Dns01 {
        Some(
            certs
                .dns01_solver
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .ok_or("DNS-01 requer Dns01Solver configurado")?,
        )
    } else {
        None
    };
    let ids = [Identifier::Dns(domain.to_string())];
    let mut order = account.new_order(&NewOrder::new(&ids)).await?;
    let mut dns_records: Vec<(String, String)> = Vec::new();
    let challenge_flow: Result<(), Error> = async {
        {
            let mut authorizations = order.authorizations();
            while let Some(authz) = authorizations.next().await {
                let mut authz = authz?;
                match authz.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    s => return Err(format!("authorization is {s:?}").into()),
                }
                let mut challenge = authz
                    .challenge(challenge_type.clone())
                    .ok_or_else(|| format!("CA offered no {challenge_type:?} challenge"))?;
                match challenge_type {
                    ChallengeType::TlsAlpn01 => {
                        let cert = challenge_cert(domain, challenge.key_authorization().digest().as_ref())?;
                        certs.challenges.write().unwrap_or_else(|e| e.into_inner()).insert(domain.to_string(), cert);
                    }
                    ChallengeType::Http01 => {
                        let token = challenge.token.clone();
                        let key_auth = challenge.key_authorization().as_str().to_string();
                        certs
                            .http_challenges
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert((domain.to_string(), token), key_auth);
                    }
                    ChallengeType::Dns01 => {
                        let solver = solver.as_ref().ok_or("DNS-01 requer Dns01Solver configurado")?;
                        let fqdn = dns01_fqdn(domain);
                        let txt = challenge.key_authorization().dns_value();
                        solver.present(&fqdn, &txt).await?;
                        dns_records.push((fqdn, txt));
                        let prop = dns01_propagation();
                        if !prop.is_zero() {
                            tokio::time::sleep(prop).await;
                        }
                    }
                    _ => return Err("unsupported ACME challenge type".into()),
                }
                challenge.set_ready().await?;
            }
        }
        let status = order.poll_ready(&RetryPolicy::default()).await?;
        if status != OrderStatus::Ready {
            return Err(format!("order is {status:?}").into());
        }
        Ok(())
    }
    .await;
    if let Some(solver) = &solver {
        for (fqdn, txt) in &dns_records {
            if let Err(e) = solver.cleanup(fqdn, txt).await {
                log!("tls: falha ao limpar TXT DNS-01 {fqdn}: {e}");
            }
        }
    }
    challenge_flow?;
    let key_pem = order.finalize().await?;
    let chain_pem = order.poll_certificate(&RetryPolicy::default()).await?;
    let pem = format!("{key_pem}\n{chain_pem}");
    let (key, renew_at, not_after) = load(pem.as_bytes())?;
    // The certificate is valid even if it cannot be cached: serve it from memory instead of
    // discarding it and ordering another one (5 duplicate certificates per week at the CA).
    if let Err(e) = write_private(&certs.cert_path(domain), pem.as_bytes()) {
        log!("tls: certificate for {domain} issued but NOT saved ({e}); it will be re-issued after a restart");
    }
    Ok((key, renew_at, not_after))
}

/// Self-signed certificate carrying the acmeIdentifier extension (RFC 8737 section 3).
fn challenge_cert(domain: &str, digest: &[u8]) -> Result<Arc<CertifiedKey>, Error> {
    let mut params = rcgen::CertificateParams::new(vec![domain.to_string()])?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let key = PrivateKeyDer::try_from(key.serialize_der())?;
    // Not CertifiedKey::from_der: it parses the certificate with webpki, which rejects the
    // (mandatory) critical acmeIdentifier extension.
    let key = ring::default_provider().key_provider.load_private_key(key)?;
    Ok(Arc::new(CertifiedKey::new(vec![cert.der().clone()], key)))
}

/// Interpreta PEM "chave privada + cadeia"; retorna a chave, o instante de renovação
/// (2/3 da validade, servindo para 90, 45 ou 6 dias) e o `notAfter` em segundos unix.
fn load(pem: &[u8]) -> Result<(Arc<CertifiedKey>, u64, u64), Error> {
    let chain = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(pem)?;
    let (not_before, not_after) =
        validity(chain.first().ok_or("no certificate in PEM")?).ok_or("unreadable validity")?;
    let key = CertifiedKey::from_der(chain, key, &ring::default_provider())?;
    Ok((Arc::new(key), not_before + not_after.saturating_sub(not_before) / 3 * 2, not_after))
}

// The name becomes a file name and an ACME identifier: letters, digits, '-' and '.' only.
// No wildcards (TLS-ALPN-01 cannot validate them).
// A public CA never issues for single labels or IP literals: require a dot and a
// non-numeric last label, otherwise we would send a doomed order every backoff period.
pub fn valid_name(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.contains('.')
        && d.rsplit('.').next().is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_lowercase()))
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Aceita domínio comum (`valid_name`) ou wildcard de 1º nível (`*.dominio.com`).
pub fn valid_name_or_wildcard(d: &str) -> bool {
    valid_name(d) || (d.len() <= 253 && d.strip_prefix("*.").is_some_and(valid_name))
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp); // mode() below only applies when the file is created
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp)?;
    std::io::Write::write_all(&mut f, data)?;
    f.sync_all()?; // a zero-length cert after power loss would cost a re-issue
    std::fs::rename(tmp, path)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// (notBefore, notAfter) in unix seconds from a DER certificate.
/// Certificate ::= SEQ { tbs SEQ { [0] version?, serial, sigAlg, issuer, validity SEQ { t, t } ..
fn validity(cert: &[u8]) -> Option<(u64, u64)> {
    // -> (tag, value, rest)
    fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (tag, l0) = (*d.first()?, *d.get(1)? as usize);
        let (len, hdr) = if l0 < 0x80 {
            (l0, 2)
        } else {
            let n = l0 & 0x7f;
            if n > 4 {
                return None;
            }
            (d.get(2..2 + n)?.iter().fold(0, |a, &b| a << 8 | b as usize), 2 + n)
        };
        Some((tag, d.get(hdr..hdr.checked_add(len)?)?, &d[hdr + len..]))
    }
    let mut tbs = tlv(tlv(cert)?.1)?.1;
    let (tag, _, rest) = tlv(tbs)?;
    if tag == 0xa0 {
        tbs = rest;
    }
    for _ in 0..3 {
        tbs = tlv(tbs)?.2;
    }
    let (t1, not_before, rest) = tlv(tlv(tbs)?.1)?;
    let (t2, not_after, _) = tlv(rest)?;
    Some((asn1_time(t1, not_before)?, asn1_time(t2, not_after)?))
}

/// UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime (YYYYMMDDHHMMSSZ) to unix seconds.
fn asn1_time(tag: u8, v: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(v).ok()?;
    let (year, s) = match tag {
        0x17 => {
            let y: i64 = s.get(..2)?.parse().ok()?;
            (if y < 50 { 2000 + y } else { 1900 + y }, s.get(2..)?)
        }
        0x18 => (s.get(..4)?.parse().ok()?, s.get(4..)?),
        _ => return None,
    };
    let n = |i: usize| s.get(i..i + 2)?.parse::<i64>().ok();
    let (mo, d, h, mi, sec) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    // days from civil
    let y = if mo <= 2 { year - 1 } else { year };
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    u64::try_from(days * 86400 + h * 3600 + mi * 60 + sec).ok()
}

/// Test helper for other modules: a store in a temp dir with a self-signed certificate
/// already loaded for each of `with_cert`, and `without_cert` allowed but not issued.
#[cfg(test)]
pub fn test_store(tag: &str, with_cert: &[&str], without_cert: &[&str]) -> Arc<Certs> {
    let dir = std::env::temp_dir().join(format!("cais-tls-{tag}-{}-{}", std::process::id(), now()));
    let certs = Certs::new(&dir, "https://pebble.invalid/dir", None).unwrap();
    for domain in with_cert {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap().self_signed(&key).unwrap();
        write_private(&certs.cert_path(domain), format!("{}\n{}", key.serialize_pem(), cert.pem()).as_bytes()).unwrap();
    }
    certs.set_domains(&[with_cert, without_cert].concat());
    certs
}

#[cfg(test)]
pub fn insert_test_http_challenge(certs: &Certs, domain: &str, token: &str, key_auth: &str) {
    certs
        .http_challenges
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert((domain.to_ascii_lowercase(), token.to_string()), key_auth.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::client::TlsStream;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cais-tls-{tag}-{}-{}", std::process::id(), now()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Writes a self-signed cert for `domain` into the cache, the way `issue` would.
    fn plant(certs: &Certs, domain: &str) -> CertificateDer<'static> {
        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 11, 1);
        params.not_after = rcgen::date_time_ymd(2027, 1, 30);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = format!("{}\n{}", key.serialize_pem(), cert.pem());
        write_private(&certs.cert_path(domain), pem.as_bytes()).unwrap();
        cert.der().clone()
    }

    async fn start(certs: Arc<Certs>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_tx, shutdown) = watch::channel(false);
        let limiter = crate::proxy::IpConnLimiter::new(256);
        tokio::spawn(serve(listener, certs, limiter, shutdown, |req: Request<Incoming>| async move {
            let peer = req.extensions().get::<SocketAddr>().is_some();
            Response::new(Full::new(Bytes::from(format!("hello {:?} peer={peer}", req.version()))))
        }));
        addr
    }

    fn client(roots: &[CertificateDer<'static>], alpn: &[&[u8]]) -> TlsConnector {
        let mut store = RootCertStore::empty();
        for r in roots {
            store.add(r.clone()).unwrap();
        }
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(store)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        TlsConnector::from(Arc::new(cfg))
    }

    async fn connect(c: &TlsConnector, addr: SocketAddr, sni: &str) -> std::io::Result<TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(addr).await?;
        c.connect(ServerName::try_from(sni.to_string()).unwrap(), tcp).await
    }

    async fn get(tls: TlsStream<TcpStream>, host: &str) -> String {
        let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        let req = Request::get(format!("https://{host}/")).header("host", host).body(Full::<Bytes>::default()).unwrap();
        let res = if h2 {
            let (mut tx, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await.unwrap();
            tokio::spawn(conn);
            tx.send_request(req).await.unwrap()
        } else {
            let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
            tokio::spawn(conn);
            tx.send_request(req).await.unwrap()
        };
        assert_eq!(res.status(), 200);
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
    }

    #[tokio::test]
    async fn sni_allow_list_and_runtime_changes() {
        let certs = Certs::new(&temp_dir("sni"), "https://pebble.invalid/dir", None).unwrap();
        let app = plant(&certs, "app.test");
        let late = plant(&certs, "late.test");
        certs.set_domains(&["app.test"]);
        let addr = start(certs.clone()).await;

        // known SNI: handshake + HTTP response, over h1 and h2
        let h1 = client(&[app.clone(), late.clone()], &[b"http/1.1"]);
        let h2 = client(&[app.clone(), late.clone()], &[b"h2", b"http/1.1"]);
        let none = client(&[app.clone(), late.clone()], &[]);
        assert_eq!(get(connect(&h1, addr, "app.test").await.unwrap(), "app.test").await, "hello HTTP/1.1 peer=true");
        assert_eq!(get(connect(&h2, addr, "app.test").await.unwrap(), "app.test").await, "hello HTTP/2.0 peer=true");
        assert_eq!(get(connect(&none, addr, "app.test").await.unwrap(), "app.test").await, "hello HTTP/1.1 peer=true");
        assert!(connect(&h1, addr, "APP.test").await.is_ok());

        // unknown SNI fails the handshake and queues nothing
        let err = connect(&h1, addr, "evil.test").await.unwrap_err();
        println!("evil.test -> {err}");
        assert!(!certs.domains.read().unwrap_or_else(|e| e.into_inner()).contains_key("evil.test"));
        assert!(certs.challenges.read().unwrap_or_else(|e| e.into_inner()).is_empty());
        // on disk but not allowed: still refused
        assert!(connect(&h1, addr, "late.test").await.is_err());

        // added at runtime, same listener
        certs.set_domains(&["app.test", "late.test"]);
        assert_eq!(get(connect(&h1, addr, "late.test").await.unwrap(), "late.test").await, "hello HTTP/1.1 peer=true");

        // removed at runtime; a connection opened before the removal keeps working
        let open = connect(&h1, addr, "app.test").await.unwrap();
        certs.set_domains(&["late.test"]);
        assert!(connect(&h1, addr, "app.test").await.is_err());
        assert_eq!(get(open, "app.test").await, "hello HTTP/1.1 peer=true");
        assert!(certs.cert_path("app.test").exists());

        // allowed but no certificate yet: refused, and it is due for issuance
        certs.set_domains(&["late.test", "new.test", "../evil", "*.wild.test", ""]);
        assert!(connect(&h1, addr, "new.test").await.is_err());
        let map = certs.domains.read().unwrap_or_else(|e| e.into_inner());
        assert_eq!(map.len(), 2);
        assert_eq!(map["new.test"].renew_at, 0);
        // 2/3 of 2026-11-01 .. 2027-01-30 (90 days) = 2026-12-31
        assert_eq!(map["late.test"].renew_at, 1_793_491_200 + 60 * 86400);
        let _ = std::fs::remove_dir_all(certs.dir.parent().unwrap());
    }

    #[derive(Debug)]
    struct Capture(Mutex<Vec<u8>>);
    impl ServerCertVerifier for Capture {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            *self.0.lock().unwrap() = end_entity.to_vec();
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            ring::default_provider().signature_verification_algorithms.supported_schemes()
        }
    }

    /// What the CA does for TLS-ALPN-01: SNI = domain, ALPN = acme-tls/1 only, then it reads
    /// the acmeIdentifier extension from the certificate.
    #[tokio::test]
    async fn tls_alpn_01_responder() {
        let certs = Certs::new(&temp_dir("alpn"), "https://pebble.invalid/dir", None).unwrap();
        let app = plant(&certs, "app.test");
        certs.set_domains(&["app.test"]);
        let addr = start(certs.clone()).await;

        let capture = Arc::new(Capture(Mutex::new(Vec::new())));
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(capture.clone())
            .with_no_client_auth();
        cfg.alpn_protocols = vec![ACME_ALPN.to_vec()];
        let ca = TlsConnector::from(Arc::new(cfg));

        // no challenge pending: refused even for an allowed domain (never the real cert)
        assert!(connect(&ca, addr, "app.test").await.is_err());

        let digest = [0xabu8; 32];
        certs
            .challenges
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert("app.test".into(), challenge_cert("app.test", &digest).unwrap());
        let tls = connect(&ca, addr, "app.test").await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(ACME_ALPN));
        let der = capture.0.lock().unwrap().clone();
        // id-pe-acmeIdentifier 1.3.6.1.5.5.7.1.31, critical, OCTET STRING { OCTET STRING digest }
        let mut ext =
            vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f, 0x01, 0x01, 0xff, 0x04, 0x22, 0x04, 0x20];
        ext.extend_from_slice(&digest);
        assert!(der.windows(ext.len()).any(|w| w == ext), "acmeIdentifier extension missing");
        assert!(connect(&ca, addr, "evil.test").await.is_err());

        // normal clients still get the real certificate while a challenge is pending
        let h1 = client(&[app], &[b"http/1.1"]);
        assert_eq!(get(connect(&h1, addr, "app.test").await.unwrap(), "app.test").await, "hello HTTP/1.1 peer=true");
        let _ = std::fs::remove_dir_all(certs.dir.parent().unwrap());
    }

    #[test]
    fn der_validity() {
        let mut params = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 11, 30); // UTCTime
        params.not_after = rcgen::date_time_ymd(2051, 3, 1); // GeneralizedTime
        let cert = params.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap();
        assert_eq!(validity(cert.der()), Some((1_795_996_800, 2_561_241_600)));
        assert_eq!(validity(&cert.der()[..40]), None);
        assert_eq!(validity(b""), None);
        assert_eq!(asn1_time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(asn1_time(0x17, b"240229235959Z"), Some(1_709_251_199));
    }

    #[test]
    fn names() {
        for ok in ["app.test", "a-b.example.com", "xn--caf-dma.example"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "a..b",
            "../x",
            "a/b",
            "a\\b",
            "*.a.test",
            "-a.test",
            "a-.test",
            "A.test",
            "a.test.",
            "a b",
            "localhost",
            "127.0.0.1",
            "10.0.0.5",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_files() {
        use std::os::unix::fs::PermissionsExt;
        let certs = Certs::new(&temp_dir("perm"), "https://pebble.invalid/dir", None).unwrap();
        plant(&certs, "app.test");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&certs.cert_path("app.test")), 0o600);
        assert_eq!(mode(&certs.dir), 0o700);
        let _ = std::fs::remove_dir_all(certs.dir.parent().unwrap());
    }

    #[tokio::test]
    async fn expired_cert_on_disk_is_not_served_and_triggers_renewal() {
        let certs = Certs::new(&temp_dir("expired"), "https://pebble.invalid/dir", None).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["expired.test".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 4, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = format!("{}\n{}", key.serialize_pem(), cert.pem());
        write_private(&certs.cert_path("expired.test"), pem.as_bytes()).unwrap();

        let valid = plant(&certs, "valid.test");
        certs.set_domains(&["expired.test", "valid.test"]);

        assert!(!certs.has_cert("expired.test"));
        assert!(certs.has_cert("valid.test"));
        {
            let map = certs.domains.read().unwrap_or_else(|e| e.into_inner());
            let entry = &map["expired.test"];
            assert!(entry.key.is_none());
            assert_eq!(entry.renew_at, 0);
            assert!(is_due(entry, now()));
        }

        let addr = start(certs.clone()).await;
        let c = client(&[cert.der().clone(), valid], &[b"http/1.1"]);
        assert!(connect(&c, addr, "expired.test").await.is_err());
        assert!(connect(&c, addr, "valid.test").await.is_ok());

        // Simula certificado que venceu em memória após >30 dias: has_cert() e resolve() param de servi-lo.
        {
            let mut map = certs.domains.write().unwrap_or_else(|e| e.into_inner());
            map.get_mut("valid.test").unwrap().not_after = now().saturating_sub(1);
        }
        assert!(!certs.has_cert("valid.test"));
        assert!(connect(&c, addr, "valid.test").await.is_err());

        let _ = std::fs::remove_dir_all(certs.dir.parent().unwrap());
    }

    #[tokio::test]
    async fn tls_per_ip_rate_limit_blocks_above_max_and_releases() {
        let certs = Certs::new(&temp_dir("ratelimit"), "https://pebble.invalid/dir", None).unwrap();
        let app = plant(&certs, "app.test");
        certs.set_domains(&["app.test"]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_tx, shutdown) = watch::channel(false);
        tokio::spawn(serve(listener, certs.clone(), crate::proxy::IpConnLimiter::new(2), shutdown, |_| async {
            Response::new(Full::new(Bytes::from_static(b"ok")))
        }));

        let h1 = client(&[app], &[b"http/1.1"]);
        let c1 = connect(&h1, addr, "app.test").await.unwrap();
        let c2 = connect(&h1, addr, "app.test").await.unwrap();
        assert!(connect(&h1, addr, "app.test").await.is_err());

        drop(c1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let c3 = connect(&h1, addr, "app.test").await.unwrap();
        drop((c2, c3));
        let _ = std::fs::remove_dir_all(certs.dir.parent().unwrap());
    }

    #[tokio::test]
    async fn tls_graceful_shutdown_stops_accepting_and_drains_active() {
        let certs = Certs::new(&temp_dir("shutdown"), "https://pebble.invalid/dir", None).unwrap();
        let app = plant(&certs, "app.test");
        certs.set_domains(&["app.test"]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, shutdown) = watch::channel(false);
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

        let srv =
            tokio::spawn(serve(listener, certs.clone(), crate::proxy::IpConnLimiter::new(16), shutdown, move |_| {
                let entered_tx = entered_tx.clone();
                let release_rx = release_rx.clone();
                async move {
                    if let Some(tx) = entered_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                    Response::new(Full::new(Bytes::from_static(b"drained")))
                }
            }));

        let h1 = client(&[app], &[b"http/1.1"]);
        let tls = connect(&h1, addr, "app.test").await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
        tokio::spawn(conn);
        let req = Request::get("https://app.test/").header("host", "app.test").body(Full::<Bytes>::default()).unwrap();
        let resp_fut = tokio::spawn(async move { sender.send_request(req).await });

        entered_rx.await.unwrap();
        tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!srv.is_finished(), "listener fechou antes da requisicao ativa drenar");
        assert!(TcpStream::connect(addr).await.is_err(), "nova conexao aceita apos shutdown");

        release_tx.send(()).unwrap();
        let res = resp_fut.await.unwrap().unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(res.into_body().collect().await.unwrap().to_bytes().as_ref(), b"drained");
        srv.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(certs.dir.parent().unwrap());
    }

    #[tokio::test]
    async fn custom_certs_override_acme_and_resolve_tls_handshake() {
        let certs = Certs::new(&temp_dir("custom"), "https://pebble.invalid/dir", None).unwrap();
        let _acme_cert = plant(&certs, "app.test");
        certs.set_domains(&["app.test"]);

        // Gera certificado customizado distinto para o mesmo domínio: precisa ter precedência.
        let mut params = rcgen::CertificateParams::new(vec!["app.test".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 11, 1);
        params.not_after = rcgen::date_time_ymd(2028, 1, 1);
        let custom_key = rcgen::KeyPair::generate().unwrap();
        let custom_cert = params.self_signed(&custom_key).unwrap();
        let custom_pem = format!("{}\n{}", custom_key.serialize_pem(), custom_cert.pem());

        let mut exp_params = rcgen::CertificateParams::new(vec!["expired-custom.test".to_string()]).unwrap();
        exp_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        exp_params.not_after = rcgen::date_time_ymd(2020, 2, 1);
        let exp_key = rcgen::KeyPair::generate().unwrap();
        let exp_cert = exp_params.self_signed(&exp_key).unwrap();
        let exp_pem = format!("{}\n{}", exp_key.serialize_pem(), exp_cert.pem());

        certs.set_custom_certs(&[
            ("APP.TEST".to_string(), custom_pem, 0),
            ("expired-custom.test".to_string(), exp_pem, 0),
        ]);

        assert!(certs.has_cert("app.test"));
        assert!(certs.has_valid_custom_cert("app.test", now()));
        assert!(!certs.has_cert("expired-custom.test"));

        // Cliente confiando APENAS no certificado customizado consegue concluir o handshake TLS.
        let addr = start(certs.clone()).await;
        let h1 = client(&[custom_cert.der().clone()], &[b"http/1.1"]);
        assert_eq!(get(connect(&h1, addr, "app.test").await.unwrap(), "app.test").await, "hello HTTP/1.1 peer=true");

        // HTTP-01 challenge lookup case-insensitive.
        certs
            .http_challenges
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(("app.test".into(), "tok123".into()), "tok123.thumb".into());
        assert_eq!(certs.http_challenge("APP.Test", "tok123").as_deref(), Some("tok123.thumb"));
        assert_eq!(certs.http_challenge("app.test", "other"), None);

        let _ = std::fs::remove_dir_all(certs.dir.parent().unwrap());
    }

    #[tokio::test]
    async fn wildcard_custom_cert_serves_subdomain_and_skips_acme() {
        let certs = Certs::new(&temp_dir("wild-custom"), "https://pebble.invalid/dir", None).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["*.app.test".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 11, 1);
        params.not_after = rcgen::date_time_ymd(2028, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = format!("{}\n{}", key.serialize_pem(), cert.pem());

        certs.set_custom_certs(&[("*.app.test".to_string(), pem, 0)]);
        certs.set_domains(&["api.app.test"]);

        assert!(certs.has_cert("api.app.test"));
        assert!(certs.has_valid_custom_cert("api.app.test", now()));
        // Subdomínio de 2 níveis ou apex não casa com wildcard de 1º nível.
        assert!(!certs.has_cert("a.b.app.test"));
        assert!(!certs.has_cert("app.test"));

        let addr = start(certs.clone()).await;
        let h1 = client(&[cert.der().clone()], &[b"http/1.1"]);
        assert_eq!(
            get(connect(&h1, addr, "api.app.test").await.unwrap(), "api.app.test").await,
            "hello HTTP/1.1 peer=true"
        );
        let _ = std::fs::remove_dir_all(certs.dir.parent().unwrap());
    }

    struct MockDnsSolver {
        events: Mutex<Vec<String>>,
    }

    async fn run_dns01_step<F, Fut>(
        solver: &dyn Dns01Solver,
        domain: &str,
        txt_value: &str,
        propagation: Duration,
        notify_and_poll: F,
    ) -> Result<(), Error>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), Error>>,
    {
        let fqdn = dns01_fqdn(domain);
        solver.present(&fqdn, txt_value).await?;
        let outcome = async {
            if !propagation.is_zero() {
                tokio::time::sleep(propagation).await;
            }
            notify_and_poll().await
        }
        .await;
        if let Err(e) = solver.cleanup(&fqdn, txt_value).await {
            log!("tls: falha ao limpar TXT DNS-01 {fqdn}: {e}");
        }
        outcome
    }

    impl Dns01Solver for MockDnsSolver {
        fn present(&self, fqdn: &str, value: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.events.lock().unwrap().push(format!("present:{fqdn}:{value}"));
            Box::pin(async { Ok(()) })
        }

        fn cleanup(&self, fqdn: &str, value: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.events.lock().unwrap().push(format!("cleanup:{fqdn}:{value}"));
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn dns01_solver_presents_and_cleans_up_even_on_error_and_allows_wildcards() {
        assert!(valid_name_or_wildcard("*.app.test"));
        assert!(valid_name_or_wildcard("api.app.test"));
        assert!(!valid_name_or_wildcard("*.test"));
        assert!(!valid_name_or_wildcard("*.*.app.test"));

        let solver = Arc::new(MockDnsSolver { events: Mutex::new(Vec::new()) });
        run_dns01_step(solver.as_ref(), "*.app.test", "digest-val", Duration::ZERO, || async {
            assert_eq!(solver.events.lock().unwrap().as_slice(), ["present:_acme-challenge.app.test:digest-val"]);
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            solver.events.lock().unwrap().as_slice(),
            ["present:_acme-challenge.app.test:digest-val", "cleanup:_acme-challenge.app.test:digest-val"]
        );

        // Mesmo quando a validação ACME falha, cleanup precisa ser executado.
        solver.events.lock().unwrap().clear();
        let err = run_dns01_step(solver.as_ref(), "api.app.test", "digest-2", Duration::ZERO, || async {
            Err("ordem falhou".into())
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("ordem falhou"));
        assert_eq!(
            solver.events.lock().unwrap().as_slice(),
            ["present:_acme-challenge.api.app.test:digest-2", "cleanup:_acme-challenge.api.app.test:digest-2"]
        );

        // Com solver configurado, set_domains passa a aceitar wildcard *.app.test.
        let certs = Certs::new(&temp_dir("dns01"), "https://pebble.invalid/dir", None).unwrap();
        certs.set_dns01_solver(solver);
        certs.set_domains(&["*.app.test", "app.test", "*.invalid"]);
        let map = certs.domains.read().unwrap_or_else(|e| e.into_inner());
        assert!(map.contains_key("*.app.test"));
        assert!(map.contains_key("app.test"));
        assert!(!map.contains_key("*.invalid"));
        drop(map);
        let _ = std::fs::remove_dir_all(certs.dir.parent().unwrap());
    }
}
