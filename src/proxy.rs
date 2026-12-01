//! Proxy reverso: roteia por domínio (Host) para o container do app em 127.0.0.1:PORTA.
//! Roda como processo separado (`cais proxy`) e relê as rotas do SQLite sozinho, então
//! reiniciar o painel não derruba os sites.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::client::legacy::{Client as HyperClient, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::db::Db;
use crate::tls;

pub type Body = BoxBody<Bytes, hyper::Error>;
type Client = HyperClient<HttpConnector, Body>;

/// Teto de conexões abertas (HTTP + HTTPS + túneis WebSocket) do processo: sem ele, um único
/// cliente abrindo sockets esgota os descritores de arquivo e derruba todos os sites.
// shortcut: teto global fixo, sem limite por IP. Evoluir para limite por IP se houver abuso.
pub static CONNS: Semaphore = Semaphore::const_new(MAX_EACH);
/// Teto de pedidos em andamento para os apps (um socket de upstream cada).
static UPSTREAMS: Semaphore = Semaphore::const_new(MAX_EACH);
const MAX_EACH: usize = 4096;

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

/// Cabeçalhos que só o proxy pode afirmar. O que o cliente mandar com esses nomes é descartado,
/// senão ele forjaria o próprio IP ou "https" para o app.
const EDGE_ONLY: [&str; 8] = [
    "forwarded",
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-scheme",
    "x-forwarded-ssl",
];

pub struct State {
    client: Client,
    /// domínio (minúsculo, sem porta) -> endereço do container.
    pub routes: RwLock<HashMap<String, SocketAddr>>,
    /// Some = pedido em HTTP puro vira 308 para https, mas só para domínio que JÁ tem
    /// certificado: redirecionar antes disso deixaria o site fora do ar enquanto a emissão
    /// está pendente ou falhando.
    https_redirect: Option<Arc<tls::Certs>>,
    /// Domínio do webhook e endereço do painel. Nesse domínio só `POST /hooks/github` é
    /// encaminhado; todo o resto é 404, então a API de administração nunca fica exposta.
    pub hook: RwLock<Option<(String, SocketAddr)>>,
}

impl State {
    pub fn new(https_redirect: Option<Arc<tls::Certs>>) -> Arc<State> {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(10)));
        connector.set_nodelay(true);
        let client = HyperClient::builder(TokioExecutor::new())
            // O Node fecha keep-alive ocioso em 5 s; ficando abaixo, quase nunca reusamos um
            // socket que já está morrendo. O timer é o que de fato fecha os ociosos.
            .pool_idle_timeout(Duration::from_secs(4))
            .pool_timer(TokioTimer::new())
            .build(connector);
        Arc::new(State { client, routes: RwLock::default(), https_redirect, hook: RwLock::default() })
    }

    /// Para onde vai este pedido. O domínio do webhook tem precedência sobre os apps.
    fn upstream(&self, host: &str, req: &Request<Incoming>) -> Option<SocketAddr> {
        if let Some((domain, panel)) = self.hook.read().unwrap_or_else(|e| e.into_inner()).as_ref()
            && domain == host
        {
            // Comparação exata do caminho bruto: nada de prefixo, `..`, `%2e` ou query.
            let exact = req.method() == hyper::Method::POST
                && req.uri().path() == crate::api::HOOK_PATH
                && req.uri().query().is_none();
            return exact.then_some(*panel);
        }
        self.routes.read().unwrap_or_else(|e| e.into_inner()).get(host).copied()
    }
}

fn text(status: StatusCode, msg: &'static str) -> Response<Body> {
    let mut res = Response::new(Full::new(Bytes::from_static(msg.as_bytes())).map_err(|e| match e {}).boxed());
    *res.status_mut() = status;
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    res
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
    let key = host_value.as_ref().and_then(|v| v.to_str().ok()).and_then(host_key);
    let (Some(host_value), Some(key)) = (host_value, key) else {
        return text(StatusCode::NOT_FOUND, "404 nenhum app configurado para este host\n");
    };
    // Cada certificado cobre um único domínio: um pedido para outro Host na mesma conexão
    // alcançaria um app por cima do certificado errado (RFC 9110, 421).
    if sni.is_some_and(|sni| sni != key) {
        return text(StatusCode::MISDIRECTED_REQUEST, "421 host diferente do certificado desta conexao\n");
    }
    let Some(upstream) = state.upstream(&key, &req) else {
        return text(StatusCode::NOT_FOUND, "404 nenhum app configurado para este host\n");
    };
    let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
    if scheme == "http" && state.https_redirect.as_ref().is_some_and(|certs| certs.has_cert(&key)) {
        let mut res = text(StatusCode::PERMANENT_REDIRECT, "308 use https\n");
        if let Ok(v) = HeaderValue::from_str(&format!("https://{key}{path}")) {
            res.headers_mut().insert(header::LOCATION, v);
        }
        return res;
    }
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
    // Somos a borda: o IP do cliente é o do socket, não o que ele declarar.
    if let Ok(v) = HeaderValue::from_str(&client_ip.to_string()) {
        headers.insert("x-forwarded-for", v);
    }
    if let Ok(v) = HeaderValue::from_str(scheme) {
        headers.insert("x-forwarded-proto", v);
    }
    headers.insert("x-forwarded-host", host_value.clone());
    // O cliente HTTP só preenche Host quando falta, então o original é preservado.
    headers.insert(header::HOST, host_value);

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
        // O lado do cliente só termina o upgrade depois que o 101 abaixo é escrito: daí a task.
        // shortcut: túnel sem timeout de ociosidade; um par que some sem FIN segura o socket
        // até o keepalive do SO. Evoluir para SO_KEEPALIVE explícito no socket aceito.
        tokio::spawn(async move {
            let _permits = (permit, upstream_permit);
            if let (Ok(down), Ok(up)) = tokio::join!(downstream, upstream) {
                let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(down), &mut TokioIo::new(up)).await;
            }
        });
        return res.map(|b| b.boxed());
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

/// Atende uma conexão HTTP/1.1 já aceita.
pub async fn serve_conn<S>(io: S, client_ip: IpAddr, state: Arc<State>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |req| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(proxy(req, &state, client_ip, "http", None).await) }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new()) // sem timer o limite de 30 s para ler cabeçalhos não vale (slowloris)
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades()
        .await;
}

pub async fn serve_http(listener: TcpListener, state: Arc<State>) {
    loop {
        let Ok(permit) = CONNS.acquire().await else { return };
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let state = state.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_conn(stream, peer.ip(), state).await;
                });
            }
            // Tipicamente falta de descritores: recua em vez de girar em falso.
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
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

/// Relê as rotas quando outro processo grava no banco (`PRAGMA data_version` muda).
async fn reload(db: Db, state: Arc<State>, certs: Option<Arc<tls::Certs>>, panel: SocketAddr) {
    let mut seen: Option<i64> = None;
    // None até a primeira leitura, para que ela sempre apareça no log (inclusive "0 domínios",
    // que é o sintoma de CAIS_DATA apontando para o diretório errado).
    let mut domains: Option<Vec<String>> = None;
    loop {
        let version = db.data_version().ok();
        if (version.is_none() || version != seen)
            && let Ok(rows) = db.routes()
        {
            let map: HashMap<String, SocketAddr> = rows
                .into_iter()
                .filter_map(|(domain, upstream)| Some((domain.to_ascii_lowercase(), upstream.parse().ok()?)))
                .collect();
            let mut names: Vec<String> = map.keys().cloned().collect();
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
            if domains.as_ref() != Some(&names) {
                log!("proxy: {} dominio(s) roteado(s): {}", names.len(), names.join(", "));
                if let Some(certs) = &certs {
                    certs.set_domains(&names);
                }
                domains = Some(names);
            }
            seen = version;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

pub async fn run(db: Db, cfg: Config) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
    // Só redireciona para https quando o HTTPS está na porta padrão; em porta alternativa
    // (testes) o redirecionamento apontaria para o lugar errado.
    let https_on_443 = https.as_ref().and_then(|l| l.local_addr().ok()).is_some_and(|a| a.port() == 443);
    let state = State::new(certs.clone().filter(|_| https_on_443));

    // Todas as tarefas de fundo ficam no mesmo conjunto: se qualquer uma morrer, o processo
    // sai (e o supervisor reinicia) em vez de seguir servindo rotas congeladas.
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(reload(db, state.clone(), certs.clone(), cfg.panel));
    if let Some(listener) = http {
        println!("proxy HTTP em {}", listener.local_addr()?);
        tasks.spawn(serve_http(listener, state.clone()));
    }
    if let (Some(listener), Some(certs)) = (https, certs) {
        println!("proxy HTTPS em {} (certificados via {})", listener.local_addr()?, cfg.acme_url);
        tasks.spawn(tls::run_acme(certs.clone()));
        tasks.spawn(async move {
            let handler = move |req: Request<Incoming>| {
                let state = state.clone();
                async move {
                    let ip = req.extensions().get::<SocketAddr>().map(|a| a.ip());
                    let sni = req.extensions().get::<tls::Sni>().map(|s| s.0.clone());
                    let Some(ip) = ip else { return text(StatusCode::INTERNAL_SERVER_ERROR, "500\n") };
                    proxy(req, &state, ip, "https", sni.as_deref()).await
                }
            };
            if let Err(e) = tls::serve(listener, certs, handler).await {
                log!("proxy: HTTPS parou: {e}");
            }
        });
    }
    tasks.join_next().await;
    Err("uma das tarefas do proxy parou".into())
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
        *state.routes.write().unwrap() = map.iter().map(|(h, a)| (h.to_string(), *a)).collect();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_http(listener, state.clone()));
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
        *state.routes.write().unwrap() = HashMap::from([("a.test".to_string(), a)]);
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

        *routes.routes.write().unwrap() = HashMap::from([("a.test".to_string(), b)]);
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
        assert!(body.contains("host: A.test:8080\n"), "{body}");
        assert!(body.contains("x-forwarded-host: A.test:8080\n"), "{body}");
        assert!(body.contains("x-forwarded-for: 127.0.0.1\n"), "{body}");
        assert!(body.contains("x-forwarded-proto: http\n"), "{body}");

        let extra = [
            ("x-forwarded-for", "203.0.113.9"),
            ("x-forwarded-proto", "https"),
            ("x-real-ip", "203.0.113.9"),
            ("forwarded", "for=203.0.113.9;proto=https"),
            ("x_forwarded_for", "203.0.113.9"),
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
        *state.routes.write().unwrap() = HashMap::from([("a.test".to_string(), a), ("b.test".to_string(), b)]);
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
}
