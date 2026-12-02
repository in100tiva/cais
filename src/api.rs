//! API HTTP: apps, deploys e logs ao vivo (SSE). Tudo sob /api exige o token de admin.

use crate::db::{App, AppSpec, Deployment};
use crate::deploy::{self, Ctx};
use crate::hook;
use crate::proxy::IpConnLimiter;
use axum::extract::{ConnectInfo, FromRef, Path, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::{self, Stream};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

pub const TOKEN_HASH_KEY: &str = "admin_token_hash";
/// Segredo que assina as entregas do webhook (o mesmo que se cola no GitHub).
pub const HOOK_SECRET_KEY: &str = "hook_secret";
/// Domínio público do webhook; lido também pelo proxy.
pub const HOOK_DOMAIN_KEY: &str = "hook_domain";
/// Único caminho que o proxy encaminha ao painel.
pub const HOOK_PATH: &str = "/hooks/github";

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn token_hash(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Clone)]
struct ApiState {
    ctx: Ctx,
    hook_slots: Arc<Semaphore>,
    hook_ip_slots: IpConnLimiter,
}

impl FromRef<ApiState> for Ctx {
    fn from_ref(state: &ApiState) -> Self {
        state.ctx.clone()
    }
}

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        log!("cais: erro de banco: {e}");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "erro interno de banco".into())
    }
}

fn bad(msg: String) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg)
}

fn not_found(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("{what} não encontrado"))
}

async fn auth(State(ctx): State<Ctx>, req: Request, next: Next) -> Response {
    let presented =
        req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    let cached = ctx.admin_token_hash.read().unwrap_or_else(|e| e.into_inner()).clone();
    let stored = match cached {
        Some(h) => Some(h),
        None => {
            let fetched = ctx.db.setting(TOKEN_HASH_KEY).ok().flatten();
            if let Some(ref h) = fetched {
                *ctx.admin_token_hash.write().unwrap_or_else(|e| e.into_inner()) = Some(h.clone());
            }
            fetched
        }
    };
    match (presented, stored) {
        (Some(t), Some(h)) if constant_time_eq(token_hash(t).as_bytes(), h.as_bytes()) => next.run(req).await,
        _ => ApiError(StatusCode::UNAUTHORIZED, "token ausente ou inválido".into()).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppInput {
    name: String,
    image: Option<String>,
    git_url: Option<String>,
    git_ref: Option<String>,
    port: Option<u16>,
    host_port: Option<u16>,
    /// Domínio público roteado pelo proxy. Exige `port`.
    domain: Option<String>,
    /// Token de leitura para repositório privado. Ausente = mantém o atual; "" = apaga.
    git_token: Option<String>,
    /// Deploy automático a cada push no branch (`git_ref`) pelo webhook do GitHub.
    #[serde(default)]
    auto_deploy: bool,
    /// Ausente = mantém as variáveis atuais; `{}` = apaga todas.
    env: Option<BTreeMap<String, String>>,
    /// Variáveis não secretas exclusivas do build. Ausente = mantém; `{}` = apaga.
    build_env: Option<BTreeMap<String, String>>,
    /// Segredos exclusivos do build (cifrados). Ausente = mantém; `{}` = apaga.
    build_secrets: Option<BTreeMap<String, String>>,
    health_path: Option<String>,
    health_timeout_secs: Option<u64>,
    health_status_max: Option<u16>,
    drain_secs: Option<u64>,
    memory_mb: Option<u64>,
    cpus: Option<f64>,
    pids_limit: Option<u32>,
}

/// O que a API devolve de um app: os valores das variáveis nunca saem, só os nomes.
#[derive(Serialize)]
struct AppView {
    #[serde(flatten)]
    app: App,
    env_keys: Vec<String>,
    build_env_keys: Vec<String>,
    build_secret_keys: Vec<String>,
    has_git_token: bool,
}

fn view(app: App) -> AppView {
    let env_keys = app.env.keys().cloned().collect();
    let build_env_keys = app.build_env.keys().cloned().collect();
    let build_secret_keys = app.build_secrets.keys().cloned().collect();
    let has_git_token = app.git_token.is_some();
    AppView { app, env_keys, build_env_keys, build_secret_keys, has_git_token }
}

// ---------- configuração da instância ----------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    /// Domínio público que recebe o webhook do GitHub (ex.: cais.exemplo.com.br). null ou "" desliga.
    hook_domain: Option<String>,
}

fn settings_view(ctx: &Ctx) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = ctx.db.setting(HOOK_DOMAIN_KEY)?.filter(|d| !d.is_empty());
    let url = domain.as_ref().map(|d| format!("https://{d}{HOOK_PATH}"));
    Ok(Json(json!({ "hook_domain": domain, "hook_url": url })))
}

async fn get_settings(State(ctx): State<Ctx>) -> Result<Json<serde_json::Value>, ApiError> {
    settings_view(&ctx)
}

async fn put_settings(
    State(ctx): State<Ctx>,
    Json(input): Json<SettingsInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = input.hook_domain.unwrap_or_default();
    if !domain.is_empty() {
        deploy::validate_domain(&domain).map_err(bad)?;
        if ctx.db.apps()?.iter().any(|a| a.domain.as_deref() == Some(domain.as_str())) {
            return Err(ApiError(StatusCode::CONFLICT, "este domínio já está em uso por um app".into()));
        }
    }
    ctx.db.set_setting(HOOK_DOMAIN_KEY, &domain)?;
    settings_view(&ctx)
}

// ---------- webhook do GitHub (público, autenticado pela assinatura) ----------

/// Teto do corpo de uma entrega.
const HOOK_BODY_MAX: usize = 5 << 20;
const HOOK_GLOBAL_MAX: usize = 8;
const HOOK_PER_IP_MAX: usize = 2;

fn plain(status: StatusCode, msg: &str) -> Response {
    (status, msg.to_string()).into_response()
}

/// Prazo total para receber o corpo de uma entrega (a vaga fica presa durante a leitura).
const HOOK_READ_TIMEOUT: Duration = Duration::from_secs(15);

async fn github_hook(State(state): State<ApiState>, req: Request) -> Response {
    let ctx = &state.ctx;
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    // Recusas baratas primeiro, antes de gastar vaga ou memória.
    if !header("content-type").starts_with("application/json") {
        return plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, "configure o webhook com Content type application/json");
    }
    if !header("x-hub-signature-256").starts_with("sha256=") {
        return plain(StatusCode::UNAUTHORIZED, "assinatura inválida");
    }
    let peer_ip = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .or_else(|| parts.extensions.get::<SocketAddr>().map(|a| a.ip()))
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let client_ip = if peer_ip.is_loopback() {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next_back())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .unwrap_or(peer_ip)
    } else {
        peer_ip
    };
    let Some(_ip_slot) = state.hook_ip_slots.try_acquire(client_ip) else {
        return plain(StatusCode::TOO_MANY_REQUESTS, "muitas entregas simultâneas deste IP");
    };
    let Ok(_slot) = state.hook_slots.try_acquire() else {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "ocupado, reenvie a entrega");
    };
    let body = match tokio::time::timeout(HOOK_READ_TIMEOUT, axum::body::to_bytes(body, HOOK_BODY_MAX)).await {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return plain(StatusCode::PAYLOAD_TOO_LARGE, "corpo grande demais ou interrompido"),
        Err(_) => return plain(StatusCode::REQUEST_TIMEOUT, "o corpo demorou demais"),
    };
    let secret = match ctx.db.setting(HOOK_SECRET_KEY) {
        Ok(Some(s)) => s,
        _ => return plain(StatusCode::SERVICE_UNAVAILABLE, "webhook não configurado"),
    };
    if !hook::verify_signature(secret.as_bytes(), &body, header("x-hub-signature-256")) {
        return plain(StatusCode::UNAUTHORIZED, "assinatura inválida");
    }
    let (repo, branch, sha, default_branch) = match hook::parse_event(header("x-github-event"), &body) {
        Ok(hook::Event::Push { repo, branch, sha, default_branch }) => (repo, branch, sha, default_branch),
        Ok(hook::Event::Ping) => return plain(StatusCode::OK, "pong"),
        Ok(hook::Event::Ignored(why)) => return plain(StatusCode::OK, why),
        Ok(hook::Event::PullRequest { .. }) => {
            return plain(StatusCode::OK, "prévias de pull request ainda não são suportadas");
        }
        Err(e) => return plain(StatusCode::BAD_REQUEST, &e),
    };
    let apps = match ctx.db.apps() {
        Ok(apps) => apps,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let tracked = apps.iter().filter(|a| {
        a.auto_deploy
            && a.source_kind == "git"
            && hook::repo_of_git_url(&a.source).as_deref() == Some(repo.as_str())
            && match &a.git_ref {
                Some(r) => !r.starts_with(deploy::TAG_PREFIX) && *r == branch,
                None => default_branch,
            }
    });
    let mut queued = Vec::new();
    for app in tracked {
        match ctx.db.enqueue(app.id, Some(&sha)) {
            Ok(id) => queued.push(json!({ "app": app.name, "deployment_id": id })),
            Err(rusqlite::Error::QueryReturnedNoRows) => continue,
            Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation => continue,
            Err(e) => return ApiError::from(e).into_response(),
        }
    }
    if queued.is_empty() {
        return plain(StatusCode::OK, "nenhum app com auto_deploy acompanha este branch");
    }
    ctx.wake.notify_waiters();
    (StatusCode::ACCEPTED, Json(json!({ "deployments": queued }))).into_response()
}

async fn upsert_app(State(ctx): State<Ctx>, Json(input): Json<AppInput>) -> Result<Json<AppView>, ApiError> {
    deploy::validate_name(&input.name).map_err(bad)?;
    let (kind, source) = match (&input.image, &input.git_url) {
        (Some(image), None) => {
            deploy::validate_image(image).map_err(bad)?;
            ("image", image)
        }
        (None, Some(url)) => {
            deploy::validate_git_url(url).map_err(bad)?;
            ("git", url)
        }
        _ => return Err(bad("informe exatamente um entre image e git_url".into())),
    };
    if let Some(r) = &input.git_ref {
        if kind != "git" {
            return Err(bad("git_ref só vale junto com git_url".into()));
        }
        deploy::validate_git_ref(r).map_err(bad)?;
    }
    if input.port == Some(0) || input.host_port == Some(0) {
        return Err(bad("porta 0 não é válida".into()));
    }
    if input.host_port.is_some() && input.port.is_none() {
        return Err(bad("host_port exige port (a porta interna do container)".into()));
    }
    for (key, value) in input.env.iter().flatten() {
        deploy::validate_env(key, value).map_err(bad)?;
    }
    for (key, value) in input.build_env.iter().flatten() {
        deploy::validate_build_var(key, value).map_err(bad)?;
    }
    for (key, value) in input.build_secrets.iter().flatten() {
        deploy::validate_build_var(key, value).map_err(bad)?;
    }
    let health_path = input.health_path.as_deref().unwrap_or("/");
    deploy::validate_health_path(health_path).map_err(bad)?;
    let health_timeout_secs = input.health_timeout_secs.unwrap_or(60);
    let health_status_max = input.health_status_max.unwrap_or(399);
    let drain_secs = input.drain_secs.unwrap_or(5);
    let pids_limit = input.pids_limit.unwrap_or(256);
    deploy::validate_resource_limits(
        health_timeout_secs,
        health_status_max,
        drain_secs,
        input.memory_mb,
        input.cpus,
        pids_limit,
    )
    .map_err(bad)?;

    if let Some(domain) = &input.domain {
        deploy::validate_domain(domain).map_err(bad)?;
        if input.port.is_none() && kind == "image" {
            return Err(bad("domain exige port (a porta interna do container)".into()));
        }
        if ctx.db.setting(HOOK_DOMAIN_KEY)?.filter(|d| !d.is_empty()).as_deref() == Some(domain.as_str()) {
            return Err(ApiError(StatusCode::CONFLICT, "este domínio é o endereço do webhook do cais".into()));
        }
    }
    if let Some(token) = input.git_token.as_deref().filter(|t| !t.is_empty()) {
        if kind != "git" {
            return Err(bad("git_token só vale junto com git_url".into()));
        }
        crate::gitfetch::validate_token(token).map_err(bad)?;
    }
    let keeps_token = match input.git_token.as_deref() {
        Some(token) => !token.is_empty(),
        None => ctx.db.apps()?.iter().any(|a| a.name == input.name && a.git_token.is_some()),
    };
    if keeps_token && kind == "git" && crate::gitfetch::validate_github_repo(source).is_err() {
        return Err(bad("com git_token, git_url precisa ser exatamente https://github.com/dono/repositorio (sem barra final); para trocar de origem envie git_token: \"\" para apagar o token".into()));
    }
    if input.auto_deploy && hook::repo_of_git_url(source).filter(|_| kind == "git").is_none() {
        return Err(bad("auto_deploy exige git_url de um repositório do GitHub".into()));
    }
    if input.auto_deploy && input.git_ref.as_deref().is_some_and(|r| r.starts_with(deploy::TAG_PREFIX)) {
        return Err(bad("auto_deploy acompanha um branch; git_ref é uma tag".into()));
    }
    let spec = AppSpec {
        name: &input.name,
        source_kind: kind,
        source,
        git_ref: input.git_ref.as_deref(),
        port: input.port,
        host_port: input.host_port,
        domain: input.domain.as_deref(),
        env: input.env.as_ref(),
        git_token: input.git_token.as_deref(),
        auto_deploy: input.auto_deploy,
        build_env: input.build_env.as_ref(),
        build_secrets: input.build_secrets.as_ref(),
        health_path,
        health_timeout_secs,
        health_status_max,
        drain_secs,
        memory_mb: input.memory_mb,
        cpus: input.cpus,
        pids_limit,
    };
    match ctx.db.upsert_app(&spec) {
        Ok(app) => Ok(Json(view(app))),
        Err(rusqlite::Error::QueryReturnedNoRows) => Err(being_removed()),
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation => {
            Err(ApiError(StatusCode::CONFLICT, "este domínio já está em uso por outro app".into()))
        }
        Err(e) => Err(e.into()),
    }
}

async fn list_apps(State(ctx): State<Ctx>) -> Result<Json<Vec<AppView>>, ApiError> {
    Ok(Json(ctx.db.apps()?.into_iter().map(view).collect()))
}

async fn deploy_app(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Response, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    let deployment_id = match ctx.db.enqueue(id, None) {
        Err(rusqlite::Error::QueryReturnedNoRows) => return Err(being_removed()),
        other => other?,
    };
    ctx.wake.notify_waiters();
    Ok((StatusCode::ACCEPTED, Json(json!({ "deployment_id": deployment_id }))).into_response())
}

fn being_removed() -> ApiError {
    ApiError(StatusCode::CONFLICT, "o app está sendo removido; aguarde a remoção terminar".into())
}

/// Remove o app. A rota some do proxy na hora; containers e imagens saem pela fila.
async fn delete_app(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Response, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    let deployment_id = ctx.db.enqueue_destroy(id)?;
    ctx.wake.notify_waiters();
    Ok((StatusCode::ACCEPTED, Json(json!({ "deployment_id": deployment_id }))).into_response())
}

async fn get_deployment(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<Deployment>, ApiError> {
    Ok(Json(ctx.db.deployment(id)?.ok_or_else(|| not_found("deploy"))?))
}

async fn cancel_deployment(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Response, ApiError> {
    match ctx.db.cancel_deployment(id)? {
        None => Err(not_found("deploy")),
        Some(s) if s == "queued" => {
            Ok((StatusCode::OK, Json(json!({ "id": id, "status": "cancelled" }))).into_response())
        }
        Some(s) if s == "running" => {
            let tx = ctx.cancellations.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned();
            if let Some(tx) = tx {
                let _ = tx.send(true);
            }
            Ok((StatusCode::ACCEPTED, Json(json!({ "id": id, "status": "cancelling" }))).into_response())
        }
        Some(other) => Err(ApiError(StatusCode::CONFLICT, format!("deploy já está em estado final ({other})"))),
    }
}

struct Tail {
    ctx: Ctx,
    id: i64,
    cursor: i64,
    pending: VecDeque<String>,
    ended: bool,
}

/// Logs por SSE lendo do banco: funciona igual para deploy em andamento, já terminado ou
/// depois de o cais reiniciar. Termina com o evento `end` contendo o status final.
async fn deployment_logs(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    ctx.db.deployment(id)?.ok_or_else(|| not_found("deploy"))?;
    let tail = Tail { ctx, id, cursor: 0, pending: VecDeque::new(), ended: false };
    let stream = stream::unfold(tail, |mut t| async move {
        loop {
            if let Some(line) = t.pending.pop_front() {
                return Some((Ok(Event::default().data(line)), t));
            }
            if t.ended {
                return None;
            }
            // Lê o status ANTES dos logs: se já era final, nenhuma linha nova pode surgir depois.
            let status = t.ctx.db.deployment(t.id).ok().flatten().map(|d| d.status);
            let rows = t.ctx.db.logs_after(t.id, t.cursor).unwrap_or_default();
            if let Some((last, _)) = rows.last() {
                t.cursor = *last;
                // Uma linha de log com \r ou \n viraria vários campos SSE.
                t.pending.extend(rows.into_iter().map(|(_, l)| l.replace(['\r', '\n'], " ")));
                continue;
            }
            match status.as_deref() {
                Some("queued") | Some("running") => tokio::time::sleep(Duration::from_millis(500)).await,
                other => {
                    t.ended = true;
                    let status = other.unwrap_or("removed").to_string();
                    return Some((Ok(Event::default().event("end").data(status)), t));
                }
            }
        }
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

pub fn router(ctx: Ctx) -> Router {
    let state = ApiState {
        ctx: ctx.clone(),
        hook_slots: Arc::new(Semaphore::new(HOOK_GLOBAL_MAX)),
        hook_ip_slots: IpConnLimiter::new(HOOK_PER_IP_MAX),
    };
    let api = Router::new()
        .route("/apps", get(list_apps).post(upsert_app))
        .route("/apps/{id}", axum::routing::delete(delete_app))
        .route("/apps/{id}/deploy", post(deploy_app))
        .route("/deployments/{id}", get(get_deployment))
        .route("/deployments/{id}/cancel", post(cancel_deployment))
        .route("/deployments/{id}/logs", get(deployment_logs))
        .route("/settings", get(get_settings).put(put_settings))
        .layer(middleware::from_fn_with_state(ctx, auth));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        // Fora do middleware de token: quem autentica aqui é a assinatura HMAC da entrega.
        .route(HOOK_PATH, post(github_hook))
        .nest("/api", api)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper_util::client::legacy::{Client as HyperClient, connect::HttpConnector};
    use hyper_util::rt::TokioExecutor;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const ADMIN_TOKEN: &str = "admin-test-token-0123456789";

    async fn spawn_api() -> (SocketAddr, Ctx, tokio::sync::watch::Sender<bool>) {
        let db = Db::open(":memory:").unwrap();
        let hash = token_hash(ADMIN_TOKEN);
        db.set_setting(TOKEN_HASH_KEY, &hash).unwrap();
        let (ctx, shutdown_tx) = deploy::test_ctx(db, std::env::temp_dir());
        *ctx.admin_token_hash.write().unwrap() = Some(hash);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(ctx.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
        });
        (addr, ctx, shutdown_tx)
    }

    async fn req_json(
        addr: SocketAddr,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let client: HyperClient<HttpConnector, Full<Bytes>> =
            HyperClient::builder(TokioExecutor::new()).build(HttpConnector::new());
        let mut b = hyper::Request::builder().method(method).uri(format!("http://{addr}{path}"));
        if let Some(t) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let bytes = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Bytes::from(v.to_string())
            }
            None => Bytes::new(),
        };
        let res = client.request(b.body(Full::new(bytes)).unwrap()).await.unwrap();
        let status = res.status();
        let raw = res.into_body().collect().await.unwrap().to_bytes();
        let val = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&raw) }));
        (status, val)
    }

    async fn req_raw(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (StatusCode, String) {
        let client: HyperClient<HttpConnector, Full<Bytes>> =
            HyperClient::builder(TokioExecutor::new()).build(HttpConnector::new());
        let mut b = hyper::Request::builder().method(method).uri(format!("http://{addr}{path}"));
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let res = client.request(b.body(Full::new(Bytes::copy_from_slice(body))).unwrap()).await.unwrap();
        let status = res.status();
        let raw = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&raw).into_owned())
    }

    #[test]
    fn token_compare() {
        let h = token_hash("abc");
        assert_eq!(h.len(), 64);
        assert!(constant_time_eq(token_hash("abc").as_bytes(), h.as_bytes()));
        assert!(!constant_time_eq(token_hash("abd").as_bytes(), h.as_bytes()));
        assert!(!constant_time_eq(b"", h.as_bytes()));
    }

    #[tokio::test]
    async fn auth_rejects_invalid_and_uses_ram_cache() {
        let (addr, ctx, _tx) = spawn_api().await;
        let (s1, _) = req_json(addr, "GET", "/api/apps", None, None).await;
        let (s2, _) = req_json(addr, "GET", "/api/apps", Some("errado"), None).await;
        assert_eq!(s1, StatusCode::UNAUTHORIZED);
        assert_eq!(s2, StatusCode::UNAUTHORIZED);

        // Remove do SQLite para provar que auth lê da RAM sem ir ao banco.
        ctx.db.set_setting(TOKEN_HASH_KEY, "outro-hash").unwrap();
        let (s3, _) = req_json(addr, "GET", "/api/apps", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s3, StatusCode::OK);
    }

    #[tokio::test]
    async fn settings_put_clears_hook_domain_to_null_and_rejects_app_domain_conflict() {
        let (addr, _, _tx) = spawn_api().await;
        let (s, v) = req_json(addr, "GET", "/api/settings", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v, json!({ "hook_domain": null, "hook_url": null }));

        // Cria app ocupando app.exemplo.com
        let (s, _) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "site", "image": "nginx", "port": 80, "domain": "app.exemplo.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        // Conflito 409 ao tentar usar o mesmo domínio no webhook
        let (s, _) = req_json(
            addr,
            "PUT",
            "/api/settings",
            Some(ADMIN_TOKEN),
            Some(json!({ "hook_domain": "app.exemplo.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT);

        let (s, v) = req_json(
            addr,
            "PUT",
            "/api/settings",
            Some(ADMIN_TOKEN),
            Some(json!({ "hook_domain": "hooks.exemplo.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            v,
            json!({ "hook_domain": "hooks.exemplo.com", "hook_url": "https://hooks.exemplo.com/hooks/github" })
        );

        // Limpar com "" ou null devolve null (nunca "https:///hooks/github")
        let (s, v) =
            req_json(addr, "PUT", "/api/settings", Some(ADMIN_TOKEN), Some(json!({ "hook_domain": "" }))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v, json!({ "hook_domain": null, "hook_url": null }));

        let (s, v) =
            req_json(addr, "PUT", "/api/settings", Some(ADMIN_TOKEN), Some(json!({ "hook_domain": null }))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v, json!({ "hook_domain": null, "hook_url": null }));
    }

    #[tokio::test]
    async fn upsert_app_handles_build_secrets_and_multiline_env_without_exposing_values() {
        let (addr, _, _tx) = spawn_api().await;
        let payload = json!({
            "name": "web",
            "git_url": "https://github.com/org/repo",
            "git_token": "ghp_0123456789abcdefghijABCDEFGHIJ012345",
            "port": 3000,
            "env": {
                "DATABASE_URL": "postgres://secret-db-val",
                "PEM_CERT": "-----BEGIN CERT-----\nabcdef\n-----END CERT-----"
            },
            "build_env": {
                "NEXT_PUBLIC_API": "https://api.exemplo.com"
            },
            "build_secrets": {
                "NPM_TOKEN": "npm_secret_value_xyz"
            },
            "health_path": "/healthz",
            "health_timeout_secs": 45,
            "health_status_max": 299,
            "drain_secs": 3,
            "memory_mb": 512,
            "cpus": 1.5,
            "pids_limit": 128
        });
        let (s, v) = req_json(addr, "POST", "/api/apps", Some(ADMIN_TOKEN), Some(payload)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let raw_json = v.to_string();
        assert!(!raw_json.contains("secret-db-val"));
        assert!(!raw_json.contains("BEGIN CERT"));
        assert!(!raw_json.contains("npm_secret_value_xyz"));
        assert!(!raw_json.contains("api.exemplo.com"));
        assert!(!raw_json.contains("ghp_012345"));
        assert_eq!(v["env_keys"], json!(["DATABASE_URL", "PEM_CERT"]));
        assert_eq!(v["build_env_keys"], json!(["NEXT_PUBLIC_API"]));
        assert_eq!(v["build_secret_keys"], json!(["NPM_TOKEN"]));
        assert_eq!(v["has_git_token"], json!(true));
        assert_eq!(v["health_path"], json!("/healthz"));
        assert_eq!(v["memory_mb"], json!(512));
        assert_eq!(v["pids_limit"], json!(128));

        let (s, list) = req_json(addr, "GET", "/api/apps", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        let list_raw = list.to_string();
        assert!(!list_raw.contains("secret-db-val") && !list_raw.contains("npm_secret_value_xyz"));
    }

    #[tokio::test]
    async fn upsert_app_validates_health_limits_and_multiline_build_vars() {
        let (addr, _, _tx) = spawn_api().await;
        for bad in [
            json!({ "name": "a", "image": "nginx", "health_path": "sem-barra" }),
            json!({ "name": "a", "image": "nginx", "health_path": "/a b" }),
            json!({ "name": "a", "image": "nginx", "pids_limit": 8 }),
            json!({ "name": "a", "image": "nginx", "memory_mb": 8 }),
            json!({ "name": "a", "image": "nginx", "cpus": 0.0 }),
            json!({ "name": "a", "image": "nginx", "build_secrets": { "K": "a\nb" } }),
        ] {
            let (s, _) = req_json(addr, "POST", "/api/apps", Some(ADMIN_TOKEN), Some(bad.clone())).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        }
    }

    #[tokio::test]
    async fn upsert_app_preserves_and_clears_build_secrets() {
        let (addr, ctx, _tx) = spawn_api().await;
        let (s, _) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "a", "image": "nginx:1", "build_secrets": { "S": "val123" } })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        // Atualizar imagem omitindo build_secrets mantém o segredo.
        let (s, v) =
            req_json(addr, "POST", "/api/apps", Some(ADMIN_TOKEN), Some(json!({ "name": "a", "image": "nginx:2" })))
                .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["build_secret_keys"], json!(["S"]));
        assert_eq!(ctx.db.apps().unwrap()[0].build_secrets.get("S").map(String::as_str), Some("val123"));

        // Enviar {} apaga.
        let (s, v) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "a", "image": "nginx:2", "build_secrets": {} })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["build_secret_keys"], json!([]));
    }

    #[tokio::test]
    async fn deploy_and_cancel_queued_and_running_deployments() {
        let (addr, ctx, _tx) = spawn_api().await;
        let (s, app) =
            req_json(addr, "POST", "/api/apps", Some(ADMIN_TOKEN), Some(json!({ "name": "api", "image": "nginx" })))
                .await;
        assert_eq!(s, StatusCode::OK);
        let app_id = app["id"].as_i64().unwrap();

        // Deploy queued -> cancelamento imediato
        let (s, dep) = req_json(addr, "POST", &format!("/api/apps/{app_id}/deploy"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        let dep_id = dep["deployment_id"].as_i64().unwrap();

        let (s, res) =
            req_json(addr, "POST", &format!("/api/deployments/{dep_id}/cancel"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(res["status"], "cancelled");
        assert_eq!(ctx.db.deployment(dep_id).unwrap().unwrap().status, "cancelled");

        // Cancelar deploy já finalizado -> 409 Conflict
        let (s, _) =
            req_json(addr, "POST", &format!("/api/deployments/{dep_id}/cancel"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::CONFLICT);

        // Deploy running -> dispara watch channel em ctx.cancellations
        let (_, dep2) = req_json(addr, "POST", &format!("/api/apps/{app_id}/deploy"), Some(ADMIN_TOKEN), None).await;
        let dep2_id = dep2["deployment_id"].as_i64().unwrap();
        ctx.db.claim_next().unwrap().unwrap();
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        ctx.cancellations.lock().unwrap().insert(dep2_id, cancel_tx);

        let (s, res) =
            req_json(addr, "POST", &format!("/api/deployments/{dep2_id}/cancel"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        assert_eq!(res["status"], "cancelling");
        assert!(*cancel_rx.borrow());
    }

    #[tokio::test]
    async fn delete_app_enqueues_destroy_and_blocks_new_deploys() {
        let (addr, _, _tx) = spawn_api().await;
        let (_, app) =
            req_json(addr, "POST", "/api/apps", Some(ADMIN_TOKEN), Some(json!({ "name": "bye", "image": "nginx" })))
                .await;
        let id = app["id"].as_i64().unwrap();
        let (s, _) = req_json(addr, "DELETE", &format!("/api/apps/{id}"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        let (s, _) = req_json(addr, "POST", &format!("/api/apps/{id}/deploy"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn github_hook_verifies_hmac_and_enqueues_matching_app() {
        let (addr, ctx, _tx) = spawn_api().await;
        let secret = "whsec_teste_hmac_12345";
        ctx.db.set_setting(HOOK_SECRET_KEY, secret).unwrap();

        let (s, _) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({
                "name": "hooked",
                "git_url": "https://github.com/org/repo",
                "auto_deploy": true
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        let payload = serde_json::json!({
            "ref": "refs/heads/main",
            "after": "0123456789abcdef0123456789abcdef01234567",
            "repository": { "full_name": "org/repo", "default_branch": "main" }
        })
        .to_string();
        let sig = format!("sha256={}", hex(&hook::hmac_sha256(secret.as_bytes(), payload.as_bytes())));

        // Assinatura inválida -> 401
        let (s, _) = req_raw(
            addr,
            "POST",
            HOOK_PATH,
            &[
                ("content-type", "application/json"),
                ("x-github-event", "push"),
                ("x-hub-signature-256", "sha256=0000000000000000000000000000000000000000000000000000000000000000"),
            ],
            payload.as_bytes(),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // Content-type errado -> 415
        let (s, _) = req_raw(
            addr,
            "POST",
            HOOK_PATH,
            &[("content-type", "text/plain"), ("x-hub-signature-256", &sig)],
            payload.as_bytes(),
        )
        .await;
        assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // Válido -> 202 com deployment enfileirado
        let (s, body) = req_raw(
            addr,
            "POST",
            HOOK_PATH,
            &[("content-type", "application/json"), ("x-github-event", "push"), ("x-hub-signature-256", &sig)],
            payload.as_bytes(),
        )
        .await;
        assert_eq!(s, StatusCode::ACCEPTED, "{body}");
        assert!(body.contains("hooked"));
    }

    #[tokio::test]
    async fn github_hook_enforces_per_ip_rate_limit_of_2_slots() {
        let (addr, ctx, _tx) = spawn_api().await;
        ctx.db.set_setting(HOOK_SECRET_KEY, "whsec_rate").unwrap();

        // Segura 2 entregas em voo pelo mesmo IP (corpo parcial sem fechar).
        let mut s1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let partial = concat!(
            "POST /hooks/github HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "Content-Type: application/json\r\n",
            "X-Hub-Signature-256: sha256=0000000000000000000000000000000000000000000000000000000000000000\r\n",
            "Content-Length: 100\r\n\r\n{\"a\":",
        );
        s1.write_all(partial.as_bytes()).await.unwrap();
        s2.write_all(partial.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        // 3ª entrega simultânea do mesmo IP -> 429 Too Many Requests.
        let (s, _) = req_raw(
            addr,
            "POST",
            HOOK_PATH,
            &[
                ("content-type", "application/json"),
                ("x-github-event", "ping"),
                ("x-hub-signature-256", "sha256=0000000000000000000000000000000000000000000000000000000000000000"),
            ],
            b"{}",
        )
        .await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);

        // Soltando os sockets lentos, as vagas por IP são liberadas.
        drop(s1);
        drop(s2);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let ping = b"{\"zen\":\"ok\"}";
        let sig = format!("sha256={}", hex(&hook::hmac_sha256(b"whsec_rate", ping)));
        let (s, body) = req_raw(
            addr,
            "POST",
            HOOK_PATH,
            &[("content-type", "application/json"), ("x-github-event", "ping"), ("x-hub-signature-256", &sig)],
            ping,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body, "pong");
    }

    #[tokio::test]
    async fn github_hook_loopback_proxy_uses_x_forwarded_for_per_ip_buckets() {
        let (addr, ctx, _tx) = spawn_api().await;
        ctx.db.set_setting(HOOK_SECRET_KEY, "whsec_xff").unwrap();

        let mut s1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let partial_ip1 = concat!(
            "POST /hooks/github HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "Content-Type: application/json\r\n",
            "X-Forwarded-For: 198.51.100.10\r\n",
            "X-Hub-Signature-256: sha256=0000000000000000000000000000000000000000000000000000000000000000\r\n",
            "Content-Length: 100\r\n\r\n{\"a\":",
        );
        s1.write_all(partial_ip1.as_bytes()).await.unwrap();
        s2.write_all(partial_ip1.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        // 3º pedido do mesmo X-Forwarded-For em loopback é bloqueado com 429.
        let ping = b"{\"zen\":\"ok\"}";
        let sig = format!("sha256={}", hex(&hook::hmac_sha256(b"whsec_xff", ping)));
        let (s_blocked, _) = req_raw(
            addr,
            "POST",
            HOOK_PATH,
            &[
                ("content-type", "application/json"),
                ("x-forwarded-for", "198.51.100.10"),
                ("x-github-event", "ping"),
                ("x-hub-signature-256", &sig),
            ],
            ping,
        )
        .await;
        assert_eq!(s_blocked, StatusCode::TOO_MANY_REQUESTS);

        // Outro IP real via loopback tem cota independente e passa normalmente.
        let (s_other, body_other) = req_raw(
            addr,
            "POST",
            HOOK_PATH,
            &[
                ("content-type", "application/json"),
                ("x-forwarded-for", "203.0.113.20"),
                ("x-github-event", "ping"),
                ("x-hub-signature-256", &sig),
            ],
            ping,
        )
        .await;
        assert_eq!(s_other, StatusCode::OK);
        assert_eq!(body_other, "pong");
    }

    #[tokio::test]
    async fn deployment_logs_sse_streams_lines_and_ends_with_status() {
        let (addr, ctx, _tx) = spawn_api().await;
        let app = ctx.db.upsert_app(&crate::db::test_spec("sse")).unwrap();
        let dep_id = ctx.db.enqueue(app.id, None).unwrap();
        ctx.db.claim_next().unwrap();
        ctx.db.log_batch(dep_id, &["linha 1".into(), "linha 2".into()]);
        ctx.db.finish(dep_id, None).unwrap();

        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let raw_req = format!(
            "GET /api/deployments/{dep_id}/logs HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("200 OK"), "{text}");
        assert!(text.contains("data: linha 1"), "{text}");
        assert!(text.contains("data: linha 2"), "{text}");
        assert!(text.contains("event: end\ndata: succeeded"), "{text}");
    }

    #[tokio::test]
    async fn pump_with_secret_scrubber_redacts_env_and_build_secrets() {
        let db = Db::open(":memory:").unwrap();
        let env = BTreeMap::from([("DB_PASS".to_string(), "rt_super_secret_99".to_string())]);
        let build_env = BTreeMap::from([("BUILD_VAR".to_string(), "build_val_123456".to_string())]);
        let build_secrets = BTreeMap::from([("NPM_TOKEN".to_string(), "npm_secret_token_88".to_string())]);
        let app = db
            .upsert_app(&AppSpec {
                git_token: Some("ghp_token_secreto_123456"),
                env: Some(&env),
                build_env: Some(&build_env),
                build_secrets: Some(&build_secrets),
                ..crate::db::test_spec("scrub")
            })
            .unwrap();
        let dep = db.enqueue(app.id, None).unwrap();
        let scrubber = deploy::build_scrubber(&app);
        let input =
            "erro rt=rt_super_secret_99 bv=build_val_123456 bs=npm_secret_token_88 tok=ghp_token_secreto_123456\n";
        let tail = deploy::pump(input.as_bytes(), &db, dep, &scrubber).await;
        let logged: String = db.logs_after(dep, 0).unwrap().into_iter().map(|(_, l)| l).collect();

        for secret in ["rt_super_secret_99", "build_val_123456", "npm_secret_token_88", "ghp_token_secreto_123456"] {
            assert!(!tail.contains(secret), "tail vazou {secret}: {tail}");
            assert!(!logged.contains(secret), "log vazou {secret}: {logged}");
        }
        assert!(tail.contains("[REDACTED]") && logged.contains("[REDACTED]"));
    }
}
