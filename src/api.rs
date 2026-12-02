//! API HTTP: painel, PaaS CRUD, logs SSE, terminal WebSocket e fallback SPA embarcado.

use crate::backups;
use crate::buildplan::safe_subpath;
use crate::compose;
use crate::cron::validate_cron;
use crate::databases;
use crate::db::{App, AppPatch, Db, Deployment, PatchField, User, is_valid_language};
use crate::deploy::{self, CleanupReport, ContainerAction, Ctx};
use crate::hook;
use crate::notify::{NotifyEvent, send_notification};
use crate::proxy::{self, IpConnLimiter, TRUSTED_PROXIES_KEY};
use crate::s3::S3Config;
use crate::scheduler;
use crate::templates::{self, TemplateParams};
use crate::totp;
use crate::vault::SecretScrubber;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, FromRef, Path, Query, Request, State};
use axum::http::{Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use futures_util::stream::{self, Stream};
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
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

fn being_removed() -> ApiError {
    ApiError(StatusCode::CONFLICT, "o app está sendo removido; aguarde a remoção terminar".into())
}

fn map_app_write_err(e: rusqlite::Error) -> ApiError {
    match e {
        rusqlite::Error::InvalidParameterName(msg) => bad(msg),
        rusqlite::Error::QueryReturnedNoRows => being_removed(),
        rusqlite::Error::SqliteFailure(err, msg) if err.code == rusqlite::ErrorCode::ConstraintViolation => {
            if msg.as_deref() == Some("hook_domain") {
                ApiError(StatusCode::CONFLICT, "este domínio é o endereço do webhook do cais".into())
            } else {
                ApiError(StatusCode::CONFLICT, "este domínio já está em uso por outro app".into())
            }
        }
        other => other.into(),
    }
}

#[derive(Clone)]
struct Principal {
    actor: String,
    user: Option<User>,
    role: String,
    scope: String,
    token_raw: Option<String>,
}

impl Principal {
    fn is_read_only(&self) -> bool {
        self.scope == "read"
    }

    fn can_admin(&self) -> bool {
        matches!(self.role.as_str(), "owner" | "admin") && matches!(self.scope.as_str(), "admin" | "write")
    }

    fn can_deploy(&self) -> bool {
        matches!(self.scope.as_str(), "admin" | "write" | "deploy")
    }

    fn user_json(&self) -> serde_json::Value {
        match &self.user {
            Some(u) => json!({
                "id": u.id,
                "email": u.email,
                "name": u.name,
                "role": u.role,
                "totp_enabled": u.totp_enabled,
            }),
            None => json!({
                "id": 0,
                "email": "admin@local",
                "name": "Admin",
                "role": "owner",
                "totp_enabled": false,
            }),
        }
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn resolve_bearer(ctx: &Ctx, presented: &str) -> Option<Principal> {
    let presented_hash = token_hash(presented);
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
    if let Some(h) = stored
        && constant_time_eq(presented_hash.as_bytes(), h.as_bytes())
    {
        return Some(Principal {
            actor: "admin@local".into(),
            user: None,
            role: "owner".into(),
            scope: "admin".into(),
            token_raw: Some(presented.to_string()),
        });
    }
    let now = now_unix_secs();
    if let Ok(Some(user)) = ctx.db.lookup_session(&presented_hash, now) {
        let actor = user.email.clone();
        let role = user.role.clone();
        return Some(Principal {
            actor,
            user: Some(user),
            role,
            scope: "admin".into(),
            token_raw: Some(presented.into()),
        });
    }
    if let Ok(Some((user, scope, _))) = ctx.db.lookup_api_token(&presented_hash, now) {
        let actor = user.email.clone();
        let role = user.role.clone();
        return Some(Principal { actor, user: Some(user), role, scope, token_raw: None });
    }
    None
}

async fn auth(State(ctx): State<Ctx>, mut req: Request, next: Next) -> Response {
    let presented =
        req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    let Some(principal) = presented.and_then(|t| resolve_bearer(&ctx, t)) else {
        return ApiError(StatusCode::UNAUTHORIZED, "token ausente ou inválido".into()).into_response();
    };
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    if method != Method::GET && method != Method::HEAD {
        if principal.is_read_only() {
            return ApiError(StatusCode::FORBIDDEN, "token com permissão apenas de leitura".into()).into_response();
        }
        if principal.scope == "deploy" {
            let deploy_ok = path.ends_with("/deploy")
                || path.ends_with("/start")
                || path.ends_with("/stop")
                || path.ends_with("/restart")
                || path.contains("/rollback/")
                || path.ends_with("/cancel")
                || path.ends_with("/logout");
            if !deploy_ok {
                return ApiError(StatusCode::FORBIDDEN, "token com escopo apenas de deploy".into()).into_response();
            }
        }
        if principal.role == "member"
            && (path.ends_with("/users")
                || path.ends_with("/settings")
                || path.ends_with("/tokens")
                || path.starts_with("/api/tokens"))
        {
            return ApiError(StatusCode::FORBIDDEN, "permissão de administrador necessária".into()).into_response();
        }
    }
    req.extensions_mut().insert(principal);
    next.run(req).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppInput {
    name: String,
    image: Option<String>,
    git_url: Option<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    git_ref: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    port: PatchField<u16>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    host_port: PatchField<u16>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    domain: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    git_token: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    auto_deploy: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    env: PatchField<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    build_env: PatchField<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    build_secrets: PatchField<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    health_path: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    health_timeout_secs: PatchField<u64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    health_status_max: PatchField<u16>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    drain_secs: PatchField<u64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    memory_mb: PatchField<u64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cpus: PatchField<f64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    pids_limit: PatchField<u32>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    environment_id: PatchField<i64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    build_pack: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    base_directory: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    publish_directory: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    watch_paths: PatchField<Vec<String>>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    pre_deploy_cmd: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    post_deploy_cmd: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    disable_build_cache: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    images_to_keep: PatchField<u32>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    compose_yaml: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    registry_id: PatchField<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppPatchInput {
    name: Option<String>,
    image: Option<String>,
    git_url: Option<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    git_ref: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    port: PatchField<u16>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    host_port: PatchField<u16>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    domain: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    git_token: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    auto_deploy: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    env: PatchField<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    build_env: PatchField<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    build_secrets: PatchField<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    health_path: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    health_timeout_secs: PatchField<u64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    health_status_max: PatchField<u16>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    drain_secs: PatchField<u64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    memory_mb: PatchField<u64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cpus: PatchField<f64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    pids_limit: PatchField<u32>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    environment_id: PatchField<i64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    build_pack: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    base_directory: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    publish_directory: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    watch_paths: PatchField<Vec<String>>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    pre_deploy_cmd: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    post_deploy_cmd: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    disable_build_cache: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    images_to_keep: PatchField<u32>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    compose_yaml: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    registry_id: PatchField<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvPatchInput {
    #[serde(default)]
    set: BTreeMap<String, String>,
    #[serde(default)]
    unset: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CleanupInput {
    #[serde(default)]
    force: Option<bool>,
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
    latest_deployment_id: Option<i64>,
}

fn view_with_latest(app: App, latest_deployment_id: Option<i64>) -> AppView {
    let env_keys = app.env.keys().cloned().collect();
    let build_env_keys = app.build_env.keys().cloned().collect();
    let build_secret_keys = app.build_secrets.keys().cloned().collect();
    let has_git_token = app.git_token.is_some();
    AppView { app, env_keys, build_env_keys, build_secret_keys, has_git_token, latest_deployment_id }
}

fn view_app(db: &Db, app: App) -> Result<AppView, ApiError> {
    let latest = db.latest_deployment_id(app.id)?;
    Ok(view_with_latest(app, latest))
}

fn validate_merged_app(app: &App) -> Result<(), String> {
    deploy::validate_name(&app.name)?;
    deploy::validate_build_pack(&app.build_pack)?;
    for wp in &app.watch_paths {
        deploy::validate_watch_path(wp)?;
    }
    if let Some(cmd) = app.pre_deploy_cmd.as_deref() {
        deploy::validate_cmd_hook(cmd)?;
    }
    if let Some(cmd) = app.post_deploy_cmd.as_deref() {
        deploy::validate_cmd_hook(cmd)?;
    }
    if let Some(sub) = app.base_directory.as_deref() {
        safe_subpath(sub)?;
    }
    if let Some(sub) = app.publish_directory.as_deref() {
        safe_subpath(sub)?;
    }
    if let Some(yaml) = app.compose_yaml.as_deref() {
        compose::extract_compose_metadata(yaml)?;
    }
    match app.source_kind.as_str() {
        "image" => {
            deploy::validate_image(&app.source)?;
            if app.git_ref.is_some() {
                return Err("git_ref só vale junto com git_url".into());
            }
            if app.git_token.is_some() {
                return Err("git_token só vale junto com git_url".into());
            }
            if app.auto_deploy {
                return Err("auto_deploy exige git_url de um repositório do GitHub".into());
            }
        }
        "git" => {
            deploy::validate_git_url(&app.source)?;
            if let Some(r) = &app.git_ref {
                deploy::validate_git_ref(r)?;
            }
            if let Some(token) = &app.git_token {
                crate::gitfetch::validate_token(token)?;
                if crate::gitfetch::validate_github_repo(&app.source).is_err() {
                    return Err("com git_token, git_url precisa ser exatamente https://github.com/dono/repositorio (sem barra final); para trocar de origem envie git_token: \"\" para apagar o token".into());
                }
            }
            if app.auto_deploy && hook::repo_of_git_url(&app.source).is_none() {
                return Err("auto_deploy exige git_url de um repositório do GitHub".into());
            }
            if app.auto_deploy && app.git_ref.as_deref().is_some_and(|r| r.starts_with(deploy::TAG_PREFIX)) {
                return Err("auto_deploy acompanha um branch; git_ref é uma tag".into());
            }
        }
        "compose" => {
            if app.compose_yaml.as_deref().is_none_or(|y| y.trim().is_empty()) {
                return Err("compose_yaml obrigatório para origem compose".into());
            }
        }
        _ => return Err("origem inválida".into()),
    }
    if app.port == Some(0) || app.host_port == Some(0) {
        return Err("porta 0 não é válida".into());
    }
    if app.host_port.is_some() && app.port.is_none() {
        return Err("host_port exige port (a porta interna do container)".into());
    }
    for (k, v) in &app.env {
        deploy::validate_env(k, v)?;
    }
    for (k, v) in &app.build_env {
        deploy::validate_build_var(k, v)?;
    }
    for (k, v) in &app.build_secrets {
        deploy::validate_build_var(k, v)?;
    }
    deploy::validate_health_path(&app.health_path)?;
    deploy::validate_resource_limits(
        app.health_timeout_secs,
        app.health_status_max,
        app.drain_secs,
        app.memory_mb,
        app.cpus,
        app.pids_limit,
    )?;
    if let Some(domain) = &app.domain {
        deploy::validate_domain(domain)?;
        if app.port.is_none() && app.source_kind == "image" {
            return Err("domain exige port (a porta interna do container)".into());
        }
    }
    Ok(())
}

// ---------- configuração da instância ----------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    /// Domínio público que recebe o webhook do GitHub (ex.: cais.exemplo.com.br). null ou "" desliga.
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    hook_domain: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    language: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    trusted_proxies: PatchField<String>,
}

fn settings_view(ctx: &Ctx) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = ctx.db.setting(HOOK_DOMAIN_KEY)?.filter(|d| !d.is_empty());
    let url = domain.as_ref().map(|d| format!("https://{d}{HOOK_PATH}"));
    let language = ctx.db.setting("language")?.filter(|l| is_valid_language(l)).unwrap_or_else(|| "pt-BR".into());
    let trusted_proxies = ctx.db.setting(TRUSTED_PROXIES_KEY)?.filter(|p| !p.is_empty());
    Ok(Json(json!({
        "hook_domain": domain,
        "hook_url": url,
        "language": language,
        "trusted_proxies": trusted_proxies,
    })))
}

async fn get_settings(State(ctx): State<Ctx>) -> Result<Json<serde_json::Value>, ApiError> {
    settings_view(&ctx)
}

async fn put_settings(
    State(ctx): State<Ctx>,
    principal: Option<Extension<Principal>>,
    Json(input): Json<SettingsInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    match input.hook_domain {
        PatchField::Absent => {}
        PatchField::Null => {
            ctx.db.set_hook_domain(None)?;
        }
        PatchField::Value(ref domain) => {
            if !domain.is_empty() {
                deploy::validate_domain(domain).map_err(bad)?;
            }
            if !ctx.db.set_hook_domain((!domain.is_empty()).then_some(domain.as_str()))? {
                return Err(ApiError(StatusCode::CONFLICT, "este domínio já está em uso por um app".into()));
            }
        }
    }
    match input.language {
        PatchField::Absent => {}
        PatchField::Null => {
            ctx.db.set_setting("language", "pt-BR").map_err(map_app_write_err)?;
        }
        PatchField::Value(ref lang) => {
            ctx.db.set_setting("language", lang).map_err(map_app_write_err)?;
        }
    }
    match input.trusted_proxies {
        PatchField::Absent => {}
        PatchField::Null => {
            ctx.db.set_setting(TRUSTED_PROXIES_KEY, "")?;
        }
        PatchField::Value(ref csv) => {
            for part in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let valid = part.parse::<IpAddr>().is_ok()
                    || part
                        .split_once('/')
                        .is_some_and(|(ip, prefix)| ip.parse::<IpAddr>().is_ok() && prefix.parse::<u8>().is_ok());
                if !valid {
                    return Err(bad(format!("CIDR/IP inválido em trusted_proxies: {part:?}")));
                }
            }
            ctx.db.set_setting(TRUSTED_PROXIES_KEY, csv)?;
        }
    }
    if let Some(Extension(p)) = principal {
        let _ = ctx.db.record_audit(&p.actor, "settings.update", "settings", "", None);
    }
    settings_view(&ctx)
}

// ---------- webhook do GitHub (público, autenticado pela assinatura) ----------

const HOOK_BODY_MAX: usize = 5 << 20;
const HOOK_GLOBAL_MAX: usize = 8;
const HOOK_PER_IP_MAX: usize = 2;
const HOOK_READ_TIMEOUT: Duration = Duration::from_secs(15);

fn plain(status: StatusCode, msg: &str) -> Response {
    (status, msg.to_string()).into_response()
}

async fn github_hook(State(state): State<ApiState>, req: Request) -> Response {
    let ctx = &state.ctx;
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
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

async fn upsert_app(
    State(ctx): State<Ctx>,
    principal: Option<Extension<Principal>>,
    Json(input): Json<AppInput>,
) -> Result<Json<AppView>, ApiError> {
    let has_inline_compose = matches!(&input.compose_yaml, PatchField::Value(y) if !y.trim().is_empty())
        || matches!(&input.build_pack, PatchField::Value(bp) if bp == "compose");
    let (kind, source) = match (&input.image, &input.git_url) {
        (Some(image), None) => ("image", image.as_str()),
        (None, Some(url)) => ("git", url.as_str()),
        (None, None) if has_inline_compose => ("compose", "compose"),
        _ => return Err(bad("informe exatamente um entre image e git_url (ou compose_yaml)".into())),
    };
    let wp_slice = input.watch_paths.as_deref();
    let patch = AppPatch {
        name: Some(&input.name),
        source_kind: Some(kind),
        source: Some(source),
        git_ref: input.git_ref.as_deref(),
        port: input.port,
        host_port: input.host_port,
        domain: input.domain.as_deref(),
        env: input.env.as_ref(),
        git_token: input.git_token.as_deref(),
        auto_deploy: input.auto_deploy,
        build_env: input.build_env.as_ref(),
        build_secrets: input.build_secrets.as_ref(),
        health_path: input.health_path.as_deref(),
        health_timeout_secs: input.health_timeout_secs,
        health_status_max: input.health_status_max,
        drain_secs: input.drain_secs,
        memory_mb: input.memory_mb,
        cpus: input.cpus,
        pids_limit: input.pids_limit,
        environment_id: input.environment_id,
        build_pack: input.build_pack.as_deref(),
        base_directory: input.base_directory.as_deref(),
        publish_directory: input.publish_directory.as_deref(),
        watch_paths: wp_slice,
        pre_deploy_cmd: input.pre_deploy_cmd.as_deref(),
        post_deploy_cmd: input.post_deploy_cmd.as_deref(),
        disable_build_cache: input.disable_build_cache,
        images_to_keep: input.images_to_keep,
        compose_yaml: input.compose_yaml.as_deref(),
        registry_id: input.registry_id,
    };
    let app = ctx.db.upsert_patch_checked(&input.name, &patch, validate_merged_app).map_err(map_app_write_err)?;
    if let Some(Extension(p)) = principal {
        let _ = ctx.db.record_audit(&p.actor, "app.upsert", &app.name, "", None);
    }
    Ok(Json(view_app(&ctx.db, app)?))
}

async fn patch_app(
    State(ctx): State<Ctx>,
    principal: Option<Extension<Principal>>,
    Path(id): Path<i64>,
    Json(input): Json<AppPatchInput>,
) -> Result<Json<AppView>, ApiError> {
    let has_inline_compose = matches!(&input.compose_yaml, PatchField::Value(y) if !y.trim().is_empty());
    let (source_kind, source) = match (&input.image, &input.git_url) {
        (Some(image), None) => (Some("image"), Some(image.as_str())),
        (None, Some(url)) => (Some("git"), Some(url.as_str())),
        (None, None) if has_inline_compose => (Some("compose"), Some("compose")),
        (None, None) => (None, None),
        (Some(_), Some(_)) => return Err(bad("informe no máximo um entre image e git_url".into())),
    };
    let wp_slice = input.watch_paths.as_deref();
    let patch = AppPatch {
        name: input.name.as_deref(),
        source_kind,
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
        health_path: input.health_path.as_deref(),
        health_timeout_secs: input.health_timeout_secs,
        health_status_max: input.health_status_max,
        drain_secs: input.drain_secs,
        memory_mb: input.memory_mb,
        cpus: input.cpus,
        pids_limit: input.pids_limit,
        environment_id: input.environment_id,
        build_pack: input.build_pack.as_deref(),
        base_directory: input.base_directory.as_deref(),
        publish_directory: input.publish_directory.as_deref(),
        watch_paths: wp_slice,
        pre_deploy_cmd: input.pre_deploy_cmd.as_deref(),
        post_deploy_cmd: input.post_deploy_cmd.as_deref(),
        disable_build_cache: input.disable_build_cache,
        images_to_keep: input.images_to_keep,
        compose_yaml: input.compose_yaml.as_deref(),
        registry_id: input.registry_id,
    };
    let Some(app) = ctx.db.patch_app_checked(id, &patch, validate_merged_app).map_err(map_app_write_err)? else {
        return Err(not_found("app"));
    };
    if let Some(Extension(p)) = principal {
        let _ = ctx.db.record_audit(&p.actor, "app.patch", &app.name, "", None);
    }
    Ok(Json(view_app(&ctx.db, app)?))
}

async fn patch_app_env(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
    Json(input): Json<EnvPatchInput>,
) -> Result<Json<AppView>, ApiError> {
    for (k, v) in &input.set {
        deploy::validate_env(k, v).map_err(bad)?;
    }
    for k in &input.unset {
        deploy::validate_env(k, "").map_err(bad)?;
    }
    match ctx.db.patch_env(id, &input.set, &input.unset) {
        Ok(Some(app)) => Ok(Json(view_app(&ctx.db, app)?)),
        Ok(None) => Err(not_found("app")),
        Err(rusqlite::Error::QueryReturnedNoRows) => Err(being_removed()),
        Err(e) => Err(e.into()),
    }
}

async fn list_apps(State(ctx): State<Ctx>) -> Result<Json<Vec<AppView>>, ApiError> {
    let latest = ctx.db.latest_deployment_ids()?;
    Ok(Json(
        ctx.db
            .apps()?
            .into_iter()
            .map(|a| {
                let id = a.id;
                view_with_latest(a, latest.get(&id).copied())
            })
            .collect(),
    ))
}

async fn get_app(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<AppView>, ApiError> {
    let app = ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    Ok(Json(view_app(&ctx.db, app)?))
}

async fn list_app_deployments(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<Vec<Deployment>>, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    Ok(Json(ctx.db.app_deployments(id, 20)?))
}

async fn deploy_app(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Response, ApiError> {
    match ctx.db.enqueue(id, None) {
        Ok(deployment_id) => {
            ctx.wake.notify_waiters();
            Ok((StatusCode::ACCEPTED, Json(json!({ "deployment_id": deployment_id }))).into_response())
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            if ctx.db.app(id)?.is_none() {
                Err(not_found("app"))
            } else {
                Err(being_removed())
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// Remove o app. A rota some do proxy na hora; containers e imagens saem pela fila.
async fn delete_app(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Response, ApiError> {
    match ctx.db.enqueue_destroy(id) {
        Ok(deployment_id) => {
            ctx.wake.notify_waiters();
            Ok((StatusCode::ACCEPTED, Json(json!({ "deployment_id": deployment_id }))).into_response())
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => Err(not_found("app")),
        Err(e) => Err(e.into()),
    }
}

async fn handle_container_action(ctx: Ctx, id: i64, action: ContainerAction) -> Result<Json<AppView>, ApiError> {
    let app = ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    if ctx.db.has_active_deployment(id)? {
        return Err(ApiError(StatusCode::CONFLICT, "há um deploy ou remoção em andamento para este app".into()));
    }
    if app.container.is_none() {
        return Err(ApiError(StatusCode::CONFLICT, "app ainda não possui container; faça um deploy primeiro".into()));
    }
    let upstream =
        deploy::control_container(&ctx, &app, action).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    ctx.db.set_app_upstream(id, upstream.as_deref())?;
    let updated = ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    Ok(Json(view_app(&ctx.db, updated)?))
}

async fn start_app(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<AppView>, ApiError> {
    handle_container_action(ctx, id, ContainerAction::Start).await
}

async fn stop_app(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<AppView>, ApiError> {
    handle_container_action(ctx, id, ContainerAction::Stop).await
}

async fn restart_app(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<AppView>, ApiError> {
    handle_container_action(ctx, id, ContainerAction::Restart).await
}

async fn cleanup(State(ctx): State<Ctx>, body: Option<Json<CleanupInput>>) -> Result<Json<CleanupReport>, ApiError> {
    let force = body.and_then(|b| b.0.force).unwrap_or(false);
    let threshold = std::env::var("CAIS_CLEANUP_DISK_PCT").ok().and_then(|v| v.parse::<u8>().ok()).or(Some(80));
    let report =
        deploy::docker_cleanup(&ctx, threshold, force).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(report))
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
            let status = t.ctx.db.deployment(t.id).ok().flatten().map(|d| d.status);
            let rows = t.ctx.db.logs_after(t.id, t.cursor).unwrap_or_default();
            if let Some((last, _)) = rows.last() {
                t.cursor = *last;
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
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(30)).text("ping")))
}

// ---------- Auth multiusuário, TOTP, API tokens & Audit ----------

#[derive(Deserialize)]
struct LoginInput {
    token: Option<String>,
    email: Option<String>,
    password: Option<String>,
    totp_code: Option<String>,
}

fn random_hex(bytes_len: usize) -> Result<String, ApiError> {
    let mut buf = vec![0u8; bytes_len];
    getrandom::fill(&mut buf).map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("entropia: {e}")))?;
    Ok(hex(&buf))
}

async fn auth_me(Extension(p): Extension<Principal>) -> Json<serde_json::Value> {
    Json(json!({ "authenticated": true, "user": p.user_json() }))
}

async fn auth_login(State(ctx): State<Ctx>, Json(input): Json<LoginInput>) -> Response {
    if let Some(tok) = input.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(p) = resolve_bearer(&ctx, tok) {
            let _ = ctx.db.record_audit(&p.actor, "auth.login", "token", "", None);
            return (StatusCode::OK, Json(json!({ "token": tok, "user": p.user_json() }))).into_response();
        }
        return ApiError(StatusCode::UNAUTHORIZED, "token inválido".into()).into_response();
    }

    let (Some(email), Some(password)) =
        (input.email.as_deref().map(str::trim).filter(|s| !s.is_empty()), input.password.as_deref())
    else {
        return ApiError(StatusCode::BAD_REQUEST, "informe token ou email e senha".into()).into_response();
    };

    let Ok(Some(user)) = ctx.db.user_by_email(email) else {
        return ApiError(StatusCode::UNAUTHORIZED, "credenciais inválidas".into()).into_response();
    };
    if !totp::verify_password(password, &user.password_hash) {
        return ApiError(StatusCode::UNAUTHORIZED, "credenciais inválidas".into()).into_response();
    }
    let now = now_unix_secs();
    if user.totp_enabled {
        let code = input.totp_code.as_deref().map(str::trim).unwrap_or("");
        if code.is_empty() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "código TOTP obrigatório", "totp_required": true })),
            )
                .into_response();
        }
        let ok = user
            .totp_secret
            .as_deref()
            .and_then(|s| totp::verify_totp(s, code, now.max(0) as u64).ok())
            .unwrap_or(false);
        if !ok {
            return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "código TOTP inválido", "totp_required": true })))
                .into_response();
        }
    }

    let Ok(raw_suffix) = random_hex(24) else {
        return ApiError(StatusCode::INTERNAL_SERVER_ERROR, "falha de entropia".into()).into_response();
    };
    let raw_token = format!("cais_sess_{raw_suffix}");
    let expires_at = now + 7 * 86_400;
    if let Err(e) = ctx.db.create_session(user.id, &token_hash(&raw_token), expires_at) {
        return ApiError::from(e).into_response();
    }
    let _ = ctx.db.record_audit(&user.email, "auth.login", "session", "", None);
    (
        StatusCode::OK,
        Json(json!({
            "token": raw_token,
            "user": {
                "id": user.id,
                "email": user.email,
                "name": user.name,
                "role": user.role,
                "totp_enabled": user.totp_enabled,
            }
        })),
    )
        .into_response()
}

async fn auth_logout(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(tok) = p.token_raw {
        ctx.db.delete_session(&token_hash(&tok))?;
    }
    let _ = ctx.db.record_audit(&p.actor, "auth.logout", "session", "", None);
    Ok(Json(json!({ "ok": true })))
}

async fn totp_setup(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Some(user) = p.user else {
        return Err(bad("crie um usuário antes de habilitar 2FA TOTP (não disponível para admin-token legado)".into()));
    };
    let secret = totp::generate_secret_base32().map_err(bad)?;
    ctx.db.set_user_totp_secret(user.id, &secret)?;
    let uri = totp::otpauth_uri("Cais", &user.email, &secret);
    Ok(Json(json!({ "secret": secret, "otpauth_uri": uri })))
}

#[derive(Deserialize)]
struct TotpVerifyInput {
    code: String,
}

async fn totp_verify(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<TotpVerifyInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Some(user) = p.user else {
        return Err(bad("usuário inválido para 2FA TOTP".into()));
    };
    let secret = user.totp_secret.as_deref().ok_or_else(|| bad("execute totp/setup primeiro".into()))?;
    let ok = totp::verify_totp(secret, input.code.trim(), now_unix_secs().max(0) as u64).map_err(bad)?;
    if !ok {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "código TOTP inválido".into()));
    }
    ctx.db.enable_user_totp(user.id)?;
    let _ = ctx.db.record_audit(&p.actor, "auth.totp_enable", &user.email, "", None);
    Ok(Json(json!({ "enabled": true })))
}

#[derive(Deserialize)]
struct CreateUserInput {
    email: String,
    name: String,
    password: String,
    role: Option<String>,
}

async fn list_users(State(ctx): State<Ctx>) -> Result<Json<Vec<User>>, ApiError> {
    Ok(Json(ctx.db.users()?))
}

async fn create_user(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CreateUserInput>,
) -> Result<Json<User>, ApiError> {
    if !p.can_admin() {
        return Err(ApiError(StatusCode::FORBIDDEN, "permissão de administrador necessária".into()));
    }
    let email = input.email.trim().to_ascii_lowercase();
    if !email.contains('@') || email.len() > 200 {
        return Err(bad("email inválido".into()));
    }
    if input.password.len() < 8 {
        return Err(bad("senha deve ter pelo menos 8 caracteres".into()));
    }
    let role = input.role.as_deref().unwrap_or("admin");
    if !matches!(role, "owner" | "admin" | "member") {
        return Err(bad("role inválida (use owner, admin ou member)".into()));
    }
    let hash = totp::hash_password(&input.password).map_err(bad)?;
    let user = ctx.db.create_user(&email, input.name.trim(), &hash, role).map_err(|e| match e {
        rusqlite::Error::SqliteFailure(err, _) if err.code == rusqlite::ErrorCode::ConstraintViolation => {
            ApiError(StatusCode::CONFLICT, "email já cadastrado".into())
        }
        other => other.into(),
    })?;
    let _ = ctx.db.record_audit(&p.actor, "user.create", &email, role, None);
    Ok(Json(user))
}

#[derive(Deserialize)]
struct CreateTokenInput {
    name: String,
    scope: Option<String>,
    expires_days: Option<u64>,
}

async fn list_tokens(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
) -> Result<Json<Vec<crate::db::ApiToken>>, ApiError> {
    let uid = p.user.as_ref().map(|u| u.id);
    Ok(Json(ctx.db.api_tokens(if p.can_admin() { None } else { uid })?))
}

async fn create_token(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CreateTokenInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = input.scope.as_deref().unwrap_or("deploy");
    if !matches!(scope, "read" | "deploy" | "write" | "admin") {
        return Err(bad("scope inválido (use read, deploy, write ou admin)".into()));
    }
    if !p.can_admin() && matches!(scope, "admin" | "write") {
        return Err(ApiError(StatusCode::FORBIDDEN, "apenas administradores emitem tokens write/admin".into()));
    }
    let user_id = match p.user {
        Some(ref u) => u.id,
        None => {
            let users = ctx.db.users()?;
            users.first().ok_or_else(|| bad("cadastre um usuário antes de gerar API tokens".into()))?.id
        }
    };
    let raw_hex = random_hex(24)?;
    let raw = format!("cais_tk_{raw_hex}");
    let prefix = raw[..15].to_string();
    let expires_at = input.expires_days.map(|d| now_unix_secs() + (d as i64) * 86_400);
    let rec = ctx.db.create_api_token(user_id, input.name.trim(), &token_hash(&raw), &prefix, scope, expires_at)?;
    let _ = ctx.db.record_audit(&p.actor, "token.create", &rec.name, scope, None);
    Ok(Json(json!({ "token": raw, "record": rec })))
}

async fn delete_token(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !p.can_admin() {
        return Err(ApiError(StatusCode::FORBIDDEN, "permissão de administrador necessária".into()));
    }
    if !ctx.db.delete_api_token(id)? {
        return Err(not_found("token"));
    }
    let _ = ctx.db.record_audit(&p.actor, "token.delete", &id.to_string(), "", None);
    Ok(Json(json!({ "deleted": true })))
}

async fn list_audit_logs(State(ctx): State<Ctx>) -> Result<Json<Vec<crate::db::AuditLog>>, ApiError> {
    Ok(Json(ctx.db.audit_logs(200)?))
}

// ---------- Host Metrics & Projetos / Ambientes ----------

async fn host_metrics(State(ctx): State<Ctx>) -> Json<scheduler::HostMetrics> {
    Json(scheduler::collect_host_metrics(&ctx.data_dir).await)
}

#[derive(Deserialize)]
struct ProjectInput {
    name: String,
    slug: Option<String>,
    description: Option<String>,
}

async fn list_projects(State(ctx): State<Ctx>) -> Result<Json<Vec<crate::db::Project>>, ApiError> {
    Ok(Json(ctx.db.projects()?))
}

async fn create_project(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<ProjectInput>,
) -> Result<Json<crate::db::Project>, ApiError> {
    let raw_slug = input.slug.as_deref().unwrap_or(input.name.as_str()).trim().to_ascii_lowercase();
    let slug: String = raw_slug.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() || slug.len() > 40 {
        return Err(bad("slug de projeto inválido".into()));
    }
    let proj = ctx.db.create_project(input.name.trim(), &slug, input.description.as_deref().unwrap_or("")).map_err(
        |e| match e {
            rusqlite::Error::SqliteFailure(err, _) if err.code == rusqlite::ErrorCode::ConstraintViolation => {
                ApiError(StatusCode::CONFLICT, "projeto ou slug já existe".into())
            }
            other => other.into(),
        },
    )?;
    let _ = ctx.db.record_audit(&p.actor, "project.create", &proj.slug, "", None);
    Ok(Json(proj))
}

#[derive(Deserialize)]
struct EnvironmentInput {
    name: String,
    slug: Option<String>,
}

async fn list_project_envs(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Json<Vec<crate::db::Environment>>, ApiError> {
    ctx.db.project(id)?.ok_or_else(|| not_found("projeto"))?;
    Ok(Json(ctx.db.project_environments(id)?))
}

async fn create_project_env(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
    Json(input): Json<EnvironmentInput>,
) -> Result<Json<crate::db::Environment>, ApiError> {
    ctx.db.project(id)?.ok_or_else(|| not_found("projeto"))?;
    let raw_slug = input.slug.as_deref().unwrap_or(input.name.as_str()).trim().to_ascii_lowercase();
    let slug = raw_slug
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    if slug.is_empty() || slug.len() > 40 {
        return Err(bad("slug de ambiente inválido".into()));
    }
    Ok(Json(ctx.db.create_environment(id, input.name.trim(), &slug)?))
}

// ---------- Rollback, Logs Runtime SSE (30s heartbeat) & WebSocket Terminal ----------

async fn rollback_app(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path((id, dep_id)): Path<(i64, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !p.can_deploy() {
        return Err(ApiError(StatusCode::FORBIDDEN, "permissão de deploy necessária".into()));
    }
    if ctx.db.has_active_deployment(id)? {
        return Err(ApiError(StatusCode::CONFLICT, "há um deploy ativo em andamento".into()));
    }
    let container =
        deploy::rollback_to_deployment(&ctx, id, dep_id).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let _ = ctx.db.record_audit(&p.actor, "app.rollback", &format!("app:{id}"), &format!("dep:{dep_id}"), None);
    let app = ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    Ok(Json(json!({ "container": container, "app": view_app(&ctx.db, app)? })))
}

async fn app_runtime_logs(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let app = ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    let container = app
        .container
        .as_deref()
        .ok_or_else(|| ApiError(StatusCode::CONFLICT, "app ainda não possui container ativo".into()))?
        .to_string();
    let shared = ctx.db.shared_env_map_for_app(app.environment_id).unwrap_or_default();
    let scrubber = deploy::build_scrubber_with(&app, &shared, &[]);

    let (tx, rx) = tokio::sync::mpsc::channel::<String>(128);
    let docker = ctx.docker.clone();
    tokio::spawn(async move {
        let Ok(mut child) = Command::new(&docker)
            .args(["logs", "-f", "--tail", "100", &container])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        else {
            return;
        };
        let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        let tx_out = tx.clone();
        let sc_out = scrubber.clone();
        let h_out = tokio::spawn(async move {
            let mut r = BufReader::new(out);
            let mut line = String::new();
            while r.read_line(&mut line).await.unwrap_or(0) > 0 {
                let clean = sc_out.scrub(line.trim_end_matches(['\r', '\n']));
                if tx_out.send(clean).await.is_err() {
                    break;
                }
                line.clear();
            }
        });
        let h_err = tokio::spawn(async move {
            let mut r = BufReader::new(err);
            let mut line = String::new();
            while r.read_line(&mut line).await.unwrap_or(0) > 0 {
                let clean = scrubber.scrub(line.trim_end_matches(['\r', '\n']));
                if tx.send(clean).await.is_err() {
                    break;
                }
                line.clear();
            }
        });
        let _ = tokio::join!(h_out, h_err, child.wait());
    });

    let stream =
        stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|line| (Ok(Event::default().data(line)), rx)) });
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(30)).text("ping")))
}

#[derive(Deserialize)]
struct TerminalQuery {
    token: Option<String>,
}

/// Terminal Web (`GET /api/apps/{id}/terminal`): aceita `Authorization: Bearer` ou `?token=`.
/// Regra crítica: nunca registrar query string nem o token em logs ou `audit_logs`.
async fn terminal_ws(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
    Query(query): Query<TerminalQuery>,
    headers: axum::http::HeaderMap,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let bearer =
        headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    let candidate = bearer.or(query.token.as_deref());
    let Some(principal) = candidate.and_then(|t| resolve_bearer(&ctx, t)) else {
        return ApiError(StatusCode::UNAUTHORIZED, "token ausente ou inválido".into()).into_response();
    };
    if !matches!(principal.scope.as_str(), "write" | "admin") {
        return ApiError(StatusCode::FORBIDDEN, "permissão insuficiente para abrir terminal".into()).into_response();
    }
    let app = match ctx.db.app(id) {
        Ok(Some(a)) => a,
        Ok(None) => return not_found("app").into_response(),
        Err(e) => return ApiError::from(e).into_response(),
    };
    let Some(container) = app.container.clone() else {
        return ApiError(StatusCode::CONFLICT, "app sem container ativo".into()).into_response();
    };
    let ws = match ws {
        Ok(u) => u,
        Err(rej) => return rej.into_response(),
    };
    let _ = ctx.db.record_audit(&principal.actor, "terminal.open", &format!("app:{}", app.id), &app.name, None);
    let shared = ctx.db.shared_env_map_for_app(app.environment_id).unwrap_or_default();
    let scrubber = deploy::build_scrubber_with(&app, &shared, &[]);
    let docker = ctx.docker.clone();
    ws.on_upgrade(move |socket| handle_terminal_socket(socket, docker, container, scrubber))
}

async fn handle_terminal_socket(mut socket: WebSocket, docker: String, container: String, scrubber: SecretScrubber) {
    let Ok(mut child) = Command::new(&docker)
        .args(["exec", "-i", &container, "/bin/sh"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    else {
        let _ = socket.send(Message::Text("erro ao iniciar /bin/sh no container\n".into())).await;
        return;
    };

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<String>(64);
    let tx_err = out_tx.clone();
    let sc1 = scrubber.clone();
    let sc2 = scrubber;

    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let text = sc1.scrub(&String::from_utf8_lossy(&buf[..n]));
            if out_tx.send(text).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stderr.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let text = sc2.scrub(&String::from_utf8_lossy(&buf[..n]));
            if tx_err.send(text).await.is_err() {
                break;
            }
        }
    });

    let mut ping_tick = tokio::time::interval(Duration::from_secs(30));
    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_tick.tick().await;

    loop {
        tokio::select! {
            _ = ping_tick.tick() => {
                if socket.send(Message::Ping(Default::default())).await.is_err() {
                    break;
                }
            }
            maybe = out_rx.recv() => {
                match maybe {
                    Some(chunk) => {
                        if socket.send(Message::Text(chunk.into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = socket.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(t))) => {
                        if stdin.write_all(t.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = stdin.flush().await;
                    }
                    Some(Ok(Message::Binary(b))) => {
                        if stdin.write_all(&b).await.is_err() {
                            break;
                        }
                        let _ = stdin.flush().await;
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    _ => break,
                }
            }
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

// ---------- Múltiplos Domínios, TLS Custom, Volumes, Files, Shared Envs & Registries ----------

#[derive(Deserialize)]
struct AppDomainInput {
    domain: String,
    #[serde(default)]
    is_primary: bool,
    redirect_www: Option<String>,
    basic_auth_user: Option<String>,
    basic_auth_password: Option<String>,
    #[serde(default)]
    maintenance_mode: bool,
    port_override: Option<u16>,
    gzip: Option<bool>,
}

async fn list_app_domains(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Json<Vec<crate::db::AppDomain>>, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    Ok(Json(ctx.db.app_domains(id)?))
}

async fn upsert_app_domain(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
    Json(input): Json<AppDomainInput>,
) -> Result<Json<crate::db::AppDomain>, ApiError> {
    deploy::validate_domain(input.domain.trim()).map_err(bad)?;
    let redirect = input.redirect_www.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(r) = redirect
        && !matches!(r, "to_www" | "to_apex")
    {
        return Err(bad("redirect_www deve ser 'to_www' ou 'to_apex'".into()));
    }
    let auth_hash = match (
        input.basic_auth_user.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        input.basic_auth_password.as_deref().filter(|s| !s.is_empty()),
    ) {
        (Some(u), Some(p)) => Some(proxy::hash_basic_auth(u, p).map_err(|e| bad(e.into()))?),
        (None, None) => None,
        _ => return Err(bad("informe basic_auth_user e basic_auth_password juntos".into())),
    };
    let rec = ctx
        .db
        .upsert_app_domain(
            id,
            input.domain.trim(),
            input.is_primary,
            redirect,
            auth_hash.as_deref(),
            input.maintenance_mode,
            input.port_override,
            input.gzip.unwrap_or(true),
        )
        .map_err(map_app_write_err)?;
    Ok(Json(rec))
}

async fn delete_app_domain(
    State(ctx): State<Ctx>,
    Path((id, item_id)): Path<(i64, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_app_domain(id, item_id)? {
        return Err(not_found("domínio"));
    }
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
struct CustomTlsInput {
    domain: String,
    cert_pem: Option<String>,
    key_pem: Option<String>,
    pem: Option<String>,
    not_after: Option<u64>,
}

fn validate_custom_pem(pem: &str, fallback_not_after: Option<u64>) -> Result<u64, String> {
    let chain: Vec<CertificateDer<'_>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "cert_pem inválido".to_string())?;
    if chain.is_empty() {
        return Err("nenhum certificado X.509 encontrado no PEM".into());
    }
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|_| "key_pem privada inválida".to_string())?;
    let leaf = chain[0].as_ref().to_vec();
    CertifiedKey::from_der(chain, key, &ring::default_provider())
        .map_err(|_| "chave privada não corresponde ao certificado informado".to_string())?;
    let not_after = extract_der_not_after(&leaf)
        .or(fallback_not_after)
        .unwrap_or_else(|| now_unix_secs().max(0) as u64 + 86_400 * 365);
    if not_after <= now_unix_secs().max(0) as u64 {
        return Err("certificado já expirado".into());
    }
    Ok(not_after)
}

fn extract_der_not_after(cert: &[u8]) -> Option<u64> {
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
    let (_, _, rest) = tlv(tlv(tbs)?.1)?;
    let (t2, v, _) = tlv(rest)?;
    let s = std::str::from_utf8(v).ok()?;
    let (year, r) = match t2 {
        0x17 => {
            let y: i64 = s.get(..2)?.parse().ok()?;
            (if y < 50 { 2000 + y } else { 1900 + y }, s.get(2..)?)
        }
        0x18 => (s.get(..4)?.parse().ok()?, s.get(4..)?),
        _ => return None,
    };
    let n = |i: usize| r.get(i..i + 2)?.parse::<i64>().ok();
    let (mo, d, h, mi, sec) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    let y = year - i64::from(mo <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (mo + if mo > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let secs = (era * 146_097 + doe - 719_468) * 86_400 + h * 3600 + mi * 60 + sec;
    u64::try_from(secs).ok()
}

async fn list_custom_tls(State(ctx): State<Ctx>) -> Result<Json<Vec<crate::db::SslCertificateInfo>>, ApiError> {
    Ok(Json(ctx.db.ssl_certificates()?))
}

async fn upload_custom_tls(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CustomTlsInput>,
) -> Result<Json<crate::db::SslCertificateInfo>, ApiError> {
    deploy::validate_domain(input.domain.trim()).map_err(bad)?;
    let combined = match (&input.pem, &input.cert_pem, &input.key_pem) {
        (Some(p), _, _) if !p.trim().is_empty() => p.clone(),
        (_, Some(c), Some(k)) => format!("{k}\n{c}"),
        _ => return Err(bad("informe cert_pem + key_pem ou pem completo".into())),
    };
    let not_after = validate_custom_pem(&combined, input.not_after).map_err(bad)?;
    let info = ctx.db.upsert_ssl_certificate(input.domain.trim(), &combined, not_after)?;
    let _ = ctx.db.record_audit(&p.actor, "tls.upload", &info.domain, "", None);
    Ok(Json(info))
}

#[derive(Deserialize)]
struct VolumeInput {
    name: String,
    container_path: String,
    #[serde(default)]
    read_only: bool,
}

async fn list_volumes(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Json<Vec<crate::db::AppVolume>>, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    Ok(Json(ctx.db.app_volumes(id)?))
}

async fn create_volume(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
    Json(input): Json<VolumeInput>,
) -> Result<Json<crate::db::AppVolume>, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    deploy::validate_volume_name(input.name.trim()).map_err(bad)?;
    deploy::validate_container_path(input.container_path.trim()).map_err(bad)?;
    Ok(Json(ctx.db.create_volume(id, input.name.trim(), input.container_path.trim(), input.read_only)?))
}

async fn delete_volume(
    State(ctx): State<Ctx>,
    Path((id, item_id)): Path<(i64, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_volume(id, item_id)? {
        return Err(not_found("volume"));
    }
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
struct InlineFileInput {
    container_path: String,
    content: String,
    mode: Option<u32>,
}

async fn list_files(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<Vec<crate::db::InlineFile>>, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    Ok(Json(ctx.db.app_inline_files(id)?))
}

async fn upsert_file(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
    Json(input): Json<InlineFileInput>,
) -> Result<Json<crate::db::InlineFile>, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    deploy::validate_container_path(input.container_path.trim()).map_err(bad)?;
    if input.content.len() > 256 * 1024 {
        return Err(bad("arquivo inline deve ter no máximo 256 KiB".into()));
    }
    let mode = input.mode.unwrap_or(0o644) & 0o777;
    Ok(Json(ctx.db.upsert_inline_file(id, input.container_path.trim(), &input.content, mode)?))
}

async fn delete_file(
    State(ctx): State<Ctx>,
    Path((id, item_id)): Path<(i64, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_inline_file(id, item_id)? {
        return Err(not_found("arquivo"));
    }
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
struct SharedEnvInput {
    scope: Option<String>,
    key: String,
    value: String,
    #[serde(default = "default_true")]
    is_secret: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct SharedEnvQuery {
    scope: Option<String>,
}

async fn list_shared_envs(
    State(ctx): State<Ctx>,
    Query(q): Query<SharedEnvQuery>,
) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let rows = ctx.db.shared_envs(q.scope.as_deref())?;
    Ok(Json(
        rows.into_iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "scope": r.scope,
                    "key": r.key,
                    "value": if r.is_secret { serde_json::Value::Null } else { json!(r.value) },
                    "is_secret": r.is_secret,
                    "created_at": r.created_at,
                })
            })
            .collect(),
    ))
}

async fn upsert_shared_env(
    State(ctx): State<Ctx>,
    Json(input): Json<SharedEnvInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = input.scope.as_deref().unwrap_or("global").trim();
    if !(scope == "global" || scope.starts_with("project:") || scope.starts_with("env:")) {
        return Err(bad("scope deve ser 'global', 'project:<id>' ou 'env:<id>'".into()));
    }
    deploy::validate_env(input.key.trim(), &input.value).map_err(bad)?;
    let r = ctx.db.upsert_shared_env(scope, input.key.trim(), &input.value, input.is_secret)?;
    Ok(Json(json!({
        "id": r.id,
        "scope": r.scope,
        "key": r.key,
        "value": if r.is_secret { serde_json::Value::Null } else { json!(r.value) },
        "is_secret": r.is_secret,
        "created_at": r.created_at,
    })))
}

async fn delete_shared_env(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_shared_env(id)? {
        return Err(not_found("variável compartilhada"));
    }
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
struct RegistryInput {
    name: String,
    url: String,
    username: String,
    password: String,
}

async fn list_registries(State(ctx): State<Ctx>) -> Result<Json<Vec<crate::db::Registry>>, ApiError> {
    Ok(Json(ctx.db.registries()?))
}

async fn create_registry(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<RegistryInput>,
) -> Result<Json<crate::db::Registry>, ApiError> {
    if input.name.trim().is_empty()
        || input.url.trim().is_empty()
        || input.username.trim().is_empty()
        || input.password.is_empty()
    {
        return Err(bad("name, url, username e password são obrigatórios".into()));
    }
    let reg = ctx.db.create_registry(input.name.trim(), input.url.trim(), input.username.trim(), &input.password)?;
    let _ = ctx.db.record_audit(&p.actor, "registry.create", &reg.name, "", None);
    Ok(Json(reg))
}

async fn delete_registry(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_registry(id)? {
        return Err(not_found("registry"));
    }
    Ok(Json(json!({ "deleted": true })))
}

// ---------- Bancos Gerenciados & Templates ----------

#[derive(Deserialize)]
struct CreateDatabaseInput {
    name: String,
    kind: String,
    version: Option<String>,
    #[serde(default)]
    pgvector: bool,
    #[serde(default)]
    public_port: bool,
    environment_id: Option<i64>,
}

fn db_view(d: crate::db::ManagedDatabase) -> serde_json::Value {
    json!({
        "id": d.id,
        "environment_id": d.environment_id,
        "name": d.name,
        "kind": d.kind,
        "version": d.version,
        "pgvector": d.pgvector,
        "container": d.container,
        "volume_name": d.volume_name,
        "network_name": d.network_name,
        "public_port": d.public_port,
        "status": d.status,
        "internal_host": d.credentials.internal_host,
        "internal_port": d.credentials.internal_port,
        "created_at": d.created_at,
    })
}

async fn list_databases(State(ctx): State<Ctx>) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    Ok(Json(ctx.db.databases()?.into_iter().map(db_view).collect()))
}

async fn create_database(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CreateDatabaseInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let db = databases::create_and_start(
        &ctx,
        input.environment_id.or(Some(1)),
        input.name.trim(),
        input.kind.trim(),
        input.version.as_deref().unwrap_or(""),
        input.pgvector,
        input.public_port,
    )
    .await
    .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let _ = ctx.db.record_audit(&p.actor, "database.create", &db.name, &db.kind, None);
    Ok(Json(db_view(db)))
}

async fn delete_database(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    if !databases::delete(&ctx, id).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))? {
        return Err(not_found("banco"));
    }
    Ok(Json(json!({ "deleted": true })))
}

async fn start_database(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(db_view(databases::start(&ctx, id).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?)))
}

async fn stop_database(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(db_view(databases::stop(&ctx, id).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?)))
}

async fn wire_database(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path((id, app_id)): Path<(i64, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (env_key, host) = databases::wire_to_app(&ctx, id, app_id).await.map_err(bad)?;
    let _ = ctx.db.record_audit(&p.actor, "database.wire", &format!("db:{id}"), &format!("app:{app_id}"), None);
    Ok(Json(json!({ "wired": true, "env_key": env_key, "internal_host": host })))
}

#[derive(Deserialize)]
struct DatabaseRestoreInput {
    sql: Option<String>,
    path: Option<String>,
}

fn resolve_safe_backup_restore_path(data_dir: &std::path::Path, raw: &str) -> Result<std::path::PathBuf, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(bad("caminho de backup inválido".into()));
    }
    let req_path = std::path::Path::new(trimmed);
    if req_path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(ApiError(StatusCode::FORBIDDEN, "caminho de backup fora do diretório permitido".into()));
    }
    let backups_root = data_dir.join("backups");
    let canon_root_opt = std::fs::canonicalize(&backups_root).ok();
    if req_path.is_absolute()
        && !req_path.starts_with(&backups_root)
        && !canon_root_opt.as_ref().is_some_and(|cr| req_path.starts_with(cr))
    {
        return Err(ApiError(StatusCode::FORBIDDEN, "caminho de backup fora do diretório permitido".into()));
    }
    let canon_root =
        canon_root_opt.ok_or_else(|| bad("arquivo de backup não encontrado no diretório backups".into()))?;
    let candidate = if req_path.is_absolute() { req_path.to_path_buf() } else { backups_root.join(req_path) };
    let canon_file = std::fs::canonicalize(&candidate)
        .map_err(|_| bad("arquivo de backup não encontrado no diretório backups".into()))?;
    if !canon_file.starts_with(&canon_root) {
        return Err(ApiError(StatusCode::FORBIDDEN, "caminho de backup fora do diretório permitido".into()));
    }
    if !canon_file.is_file() {
        return Err(bad("caminho de backup não é um arquivo regular".into()));
    }
    Ok(canon_file)
}

async fn restore_database(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Json(input): Json<DatabaseRestoreInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let msg = if let Some(ref raw_sql) = input.sql {
        let tmp = ctx.data_dir.join("tmp").join(format!("db-restore-{id}-{}.sql", now_unix_secs()));
        if let Some(parent) = tmp.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| bad(e.to_string()))?;
        }
        tokio::fs::write(&tmp, raw_sql.as_bytes()).await.map_err(|e| bad(e.to_string()))?;
        let res = databases::import_restore(&ctx, id, &tmp).await;
        let _ = tokio::fs::remove_file(&tmp).await;
        res.map_err(bad)?
    } else if let Some(ref pth) = input.path {
        let safe_path = resolve_safe_backup_restore_path(&ctx.data_dir, pth)?;
        databases::import_restore(&ctx, id, &safe_path).await.map_err(bad)?
    } else {
        return Err(bad("informe 'sql' ou 'path'".into()));
    };
    let _ = ctx.db.record_audit(&p.actor, "database.restore", &format!("db:{id}"), "", None);
    Ok(Json(json!({ "message": msg })))
}

async fn list_templates() -> Json<&'static [templates::TemplateSpec]> {
    Json(templates::catalog())
}

#[derive(Deserialize)]
struct DeployTemplateInput {
    app_name: Option<String>,
    name: Option<String>,
    domain: Option<String>,
    environment_id: Option<i64>,
    wire_app_id: Option<i64>,
}

async fn deploy_template(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(slug): Path<String>,
    Json(input): Json<DeployTemplateInput>,
) -> Result<Response, ApiError> {
    let app_name = input
        .app_name
        .as_deref()
        .or(input.name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(slug.as_str());
    deploy::validate_name(app_name).map_err(bad)?;
    let domain = input.domain.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(d) = domain {
        deploy::validate_domain(d).map_err(bad)?;
    }

    let rendered = templates::render_template(&slug, &TemplateParams { app_name, domain }).map_err(bad)?;
    let patch = AppPatch {
        name: Some(app_name),
        source_kind: Some(if rendered.compose_yaml.is_some() { "compose" } else { "image" }),
        source: Some(rendered.image.as_deref().unwrap_or("compose")),
        port: rendered.port.map_or(PatchField::Absent, PatchField::Value),
        domain: domain.map_or(PatchField::Absent, PatchField::Value),
        env: PatchField::Value(&rendered.env),
        environment_id: PatchField::Value(input.environment_id.unwrap_or(1)),
        build_pack: PatchField::Value(if rendered.compose_yaml.is_some() { "compose" } else { "image" }),
        compose_yaml: rendered.compose_yaml.as_deref().map_or(PatchField::Absent, PatchField::Value),
        ..Default::default()
    };
    let app = ctx.db.upsert_patch_checked(app_name, &patch, validate_merged_app).map_err(map_app_write_err)?;
    for (idx, vol) in rendered.volumes.iter().enumerate() {
        let cpath = vol.split(':').next_back().unwrap_or(vol.as_str()).trim();
        if deploy::validate_container_path(cpath).is_ok() {
            let vname = format!("cais-{app_name}-vol-{idx}");
            let _ = ctx.db.create_volume(app.id, &vname, cpath, false);
        }
    }
    let deployment_id = ctx.db.enqueue(app.id, None)?;
    ctx.wake.notify_waiters();

    if let Some(target_id) = input.wire_app_id
        && !rendered.wires.is_empty()
    {
        let _ = ctx.db.patch_env(target_id, &rendered.wires, &[]);
    }
    let _ = ctx.db.record_audit(&p.actor, "template.deploy", &slug, app_name, None);
    Ok((StatusCode::ACCEPTED, Json(json!({ "app": view_app(&ctx.db, app)?, "deployment_id": deployment_id })))
        .into_response())
}

// ---------- Backups, Tasks, Notificações, Uptime & Status Page ----------

#[derive(Deserialize)]
struct BackupTargetInput {
    name: String,
    kind: String,
    endpoint: Option<String>,
    region: Option<String>,
    bucket: String,
    #[serde(default)]
    prefix: String,
    access_key: String,
    secret_key: String,
}

async fn list_backup_targets(State(ctx): State<Ctx>) -> Result<Json<Vec<crate::db::BackupTarget>>, ApiError> {
    Ok(Json(ctx.db.backup_targets()?))
}

async fn create_backup_target(
    State(ctx): State<Ctx>,
    Json(input): Json<BackupTargetInput>,
) -> Result<Json<crate::db::BackupTarget>, ApiError> {
    if !matches!(input.kind.as_str(), "s3" | "r2" | "local") {
        return Err(bad("kind de destino deve ser s3, r2 ou local".into()));
    }
    let region = input.region.as_deref().unwrap_or("auto");
    if input.kind != "local" {
        let cfg = S3Config {
            endpoint: input
                .endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com")),
            region: region.to_string(),
            bucket: input.bucket.clone(),
            access_key: input.access_key.clone(),
            secret_key: input.secret_key.clone(),
            prefix: input.prefix.clone(),
        };
        cfg.validate().map_err(bad)?;
    }
    Ok(Json(ctx.db.create_backup_target(
        input.name.trim(),
        &input.kind,
        input.endpoint.as_deref(),
        region,
        input.bucket.trim(),
        input.prefix.trim(),
        &input.access_key,
        &input.secret_key,
    )?))
}

async fn delete_backup_target(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_backup_target(id)? {
        return Err(not_found("destino de backup"));
    }
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
struct BackupScheduleInput {
    name: String,
    source_kind: String,
    source_id: Option<i64>,
    target_id: i64,
    cron_expr: String,
    retain_count: Option<u32>,
    retain_days: Option<u32>,
    enabled: Option<bool>,
}

async fn list_backup_schedules(State(ctx): State<Ctx>) -> Result<Json<Vec<crate::db::BackupSchedule>>, ApiError> {
    Ok(Json(ctx.db.backup_schedules()?))
}

async fn create_backup_schedule(
    State(ctx): State<Ctx>,
    Json(input): Json<BackupScheduleInput>,
) -> Result<Json<crate::db::BackupSchedule>, ApiError> {
    if !matches!(input.source_kind.as_str(), "database" | "volume" | "cais_db") {
        return Err(bad("source_kind deve ser database, volume ou cais_db".into()));
    }
    validate_cron(input.cron_expr.trim()).map_err(bad)?;
    Ok(Json(ctx.db.create_backup_schedule(
        input.name.trim(),
        &input.source_kind,
        input.source_id,
        input.target_id,
        input.cron_expr.trim(),
        input.retain_count.unwrap_or(7).max(1),
        input.retain_days.unwrap_or(30),
        input.enabled.unwrap_or(true),
    )?))
}

async fn delete_backup_schedule(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_backup_schedule(id)? {
        return Err(not_found("agendamento de backup"));
    }
    Ok(Json(json!({ "deleted": true })))
}

async fn run_backup_schedule_now(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Json<crate::db::BackupRun>, ApiError> {
    let run = backups::run_schedule(&ctx, id).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(run))
}

#[derive(Deserialize)]
struct BackupAdhocInput {
    source_kind: String,
    source_id: Option<i64>,
    target_id: i64,
}

async fn run_backup_adhoc(
    State(ctx): State<Ctx>,
    Json(input): Json<BackupAdhocInput>,
) -> Result<Json<crate::db::BackupRun>, ApiError> {
    let run = backups::run_adhoc(&ctx, input.source_kind.trim(), input.source_id, input.target_id)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(run))
}

async fn test_backup_target(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    let target = ctx.db.backup_target(id)?.ok_or_else(|| not_found("destino de backup"))?;
    if target.kind == "local" {
        return Ok(Json(json!({ "ok": true })));
    }
    backups::s3_config_from_target(&target).test_bucket().await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(json!({ "ok": true })))
}

async fn list_backup_runs(State(ctx): State<Ctx>) -> Result<Json<Vec<crate::db::BackupRun>>, ApiError> {
    Ok(Json(ctx.db.backup_runs(100)?))
}

async fn restore_backup_run_now(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let msg = backups::restore_run(&ctx, id).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let _ = ctx.db.record_audit(&p.actor, "backup.restore", &format!("run:{id}"), "", None);
    Ok(Json(json!({ "message": msg })))
}

#[derive(Deserialize)]
struct TaskInput {
    name: String,
    command: String,
    cron_expr: String,
    timeout_secs: Option<u64>,
}

async fn list_tasks(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Json<Vec<crate::db::ScheduledTask>>, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    Ok(Json(ctx.db.app_tasks(id)?))
}

async fn create_task(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
    Json(input): Json<TaskInput>,
) -> Result<Json<crate::db::ScheduledTask>, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    deploy::validate_cmd_hook(&input.command).map_err(bad)?;
    validate_cron(input.cron_expr.trim()).map_err(bad)?;
    Ok(Json(ctx.db.create_task(
        id,
        input.name.trim(),
        &input.command,
        input.cron_expr.trim(),
        input.timeout_secs.unwrap_or(300).clamp(5, 3600),
    )?))
}

async fn delete_task(
    State(ctx): State<Ctx>,
    Path((id, item_id)): Path<(i64, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_task(id, item_id)? {
        return Err(not_found("tarefa"));
    }
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
struct NotificationInput {
    name: String,
    kind: String,
    config: serde_json::Value,
    #[serde(default)]
    events: Vec<String>,
    enabled: Option<bool>,
}

async fn list_notifications(State(ctx): State<Ctx>) -> Result<Json<Vec<crate::db::NotificationChannel>>, ApiError> {
    Ok(Json(ctx.db.notification_channels()?))
}

async fn create_notification(
    State(ctx): State<Ctx>,
    Json(input): Json<NotificationInput>,
) -> Result<Json<crate::db::NotificationChannel>, ApiError> {
    if scheduler::parse_channel_kind(input.kind.trim()).is_none() {
        return Err(bad("canal inválido (use telegram, discord, slack, ntfy, resend, smtp ou webhook)".into()));
    }
    let cfg = serde_json::to_string(&input.config).map_err(|e| bad(e.to_string()))?;
    Ok(Json(ctx.db.create_notification_channel(
        input.name.trim(),
        input.kind.trim(),
        &cfg,
        &input.events,
        input.enabled.unwrap_or(true),
    )?))
}

async fn delete_notification(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_notification_channel(id)? {
        return Err(not_found("canal de notificação"));
    }
    Ok(Json(json!({ "deleted": true })))
}

async fn test_notification(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    let ch = ctx.db.notification_channel(id)?.ok_or_else(|| not_found("canal de notificação"))?;
    let ck = scheduler::parse_channel_kind(&ch.kind).ok_or_else(|| bad("tipo de canal inválido".into()))?;
    let ev = NotifyEvent {
        kind: "test".into(),
        title: "Teste Cais".into(),
        body: format!("Notificação de teste disparada para o canal '{}'.", ch.name),
        app: None,
        severity: "info".into(),
        timestamp: now_unix_secs().max(0) as u64,
    };
    send_notification(ck, &ch.config_json, &ev).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(json!({ "sent": true })))
}

#[derive(Deserialize)]
struct UptimeInput {
    app_id: Option<i64>,
    name: String,
    kind: Option<String>,
    target: String,
    expected_status: Option<u16>,
    interval_secs: Option<u64>,
    timeout_secs: Option<u64>,
}

async fn list_uptime(State(ctx): State<Ctx>) -> Result<Json<Vec<crate::db::UptimeCheck>>, ApiError> {
    Ok(Json(ctx.db.uptime_checks()?))
}

async fn create_uptime(
    State(ctx): State<Ctx>,
    Json(input): Json<UptimeInput>,
) -> Result<Json<crate::db::UptimeCheck>, ApiError> {
    let kind = input.kind.as_deref().unwrap_or("http").trim();
    if !matches!(kind, "http" | "tcp") {
        return Err(bad("kind de uptime deve ser 'http' ou 'tcp'".into()));
    }
    if input.target.trim().is_empty() {
        return Err(bad("target obrigatório".into()));
    }
    Ok(Json(ctx.db.create_uptime_check(
        input.app_id,
        input.name.trim(),
        kind,
        input.target.trim(),
        input.expected_status.unwrap_or(200),
        input.interval_secs.unwrap_or(60).clamp(10, 3600),
        input.timeout_secs.unwrap_or(10).clamp(1, 60),
    )?))
}

async fn delete_uptime(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_uptime_check(id)? {
        return Err(not_found("monitor de uptime"));
    }
    Ok(Json(json!({ "deleted": true })))
}

async fn list_uptime_history(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Json<Vec<crate::db::UptimeSample>>, ApiError> {
    Ok(Json(ctx.db.uptime_history(id, 200)?))
}

async fn list_integrations() -> Json<Vec<serde_json::Value>> {
    Json(Vec::new())
}

// ---------- Status Page HTML Pública (6 idiomas) & SPA Embarcado ----------

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn status_labels(lang: &str) -> (&'static str, &'static str, &'static str, &'static str, &'static str, &'static str) {
    match lang {
        "en" => (
            "Cais Status",
            "All systems operational",
            "Service degradation detected",
            "Monitors",
            "Latency",
            "Updated via Cais",
        ),
        "zh-CN" => ("Cais 状态页", "所有系统运行正常", "检测到服务异常", "监控项", "延迟", "由 Cais 提供"),
        "hi" => ("Cais स्थिति", "सभी सेवाएँ सामान्य हैं", "सेवा में समस्या पाई गई", "मॉनिटर", "लेटेन्सी", "Cais द्वारा संचालित"),
        "es" => (
            "Estado de Cais",
            "Todos los sistemas operativos",
            "Degradación detectada",
            "Monitores",
            "Latencia",
            "Actualizado por Cais",
        ),
        "fr" => (
            "Statut Cais",
            "Tous les systèmes sont opérationnels",
            "Dégradation détectée",
            "Moniteurs",
            "Latence",
            "Propulsé par Cais",
        ),
        _ => (
            "Status do Cais",
            "Todos os sistemas operacionais",
            "Instabilidade detectada",
            "Monitores",
            "Latência",
            "Atualizado pelo Cais",
        ),
    }
}

#[derive(Deserialize)]
struct StatusQuery {
    lang: Option<String>,
}

async fn status_page(State(ctx): State<Ctx>, Query(q): Query<StatusQuery>) -> Html<String> {
    let db_lang = ctx.db.setting("language").ok().flatten().unwrap_or_else(|| "pt-BR".into());
    let lang = q.lang.as_deref().filter(|l| is_valid_language(l)).unwrap_or(db_lang.as_str());
    let (title, ok_banner, down_banner, col_name, col_lat, footer) = status_labels(lang);
    let checks = ctx.db.uptime_checks().unwrap_or_default();
    let any_down = checks.iter().any(|c| c.enabled && c.last_status == "down");
    let banner = if any_down { down_banner } else { ok_banner };
    let banner_cls = if any_down { "bad" } else { "ok" };

    let mut rows = String::new();
    for c in &checks {
        let st = escape_html(&c.last_status);
        let lat = c.last_latency_ms.map(|ms| format!("{ms} ms")).unwrap_or_else(|| "-".into());
        rows.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td><span class=\"pill {st}\">{st}</span></td><td>{lat}</td></tr>",
            escape_html(&c.name),
            escape_html(&c.kind),
        ));
    }

    let html = format!(
        "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{title}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:2rem}}.wrap{{max-width:760px;margin:0 auto}}.banner{{padding:1rem 1.25rem;border-radius:10px;font-weight:600;margin-bottom:1.5rem}}.banner.ok{{background:#064e3b;color:#a7f3d0}}.banner.bad{{background:#7f1d1d;color:#fecaca}}table{{width:100%;border-collapse:collapse;background:#111827;border-radius:10px;overflow:hidden}}th,td{{text-align:left;padding:.85rem 1rem;border-bottom:1px solid #1f2937}}.pill{{padding:.2rem .6rem;border-radius:999px;font-size:.8rem;text-transform:uppercase}}.pill.up{{background:#065f46;color:#d1fae5}}.pill.down{{background:#991b1b;color:#fee2e2}}.pill.unknown{{background:#374151;color:#d1d5db}}.foot{{margin-top:1rem;color:#94a3b8;font-size:.85rem}}</style></head><body><div class=\"wrap\"><h1>{title}</h1><div class=\"banner {banner_cls}\">{banner}</div><table><thead><tr><th>{col_name}</th><th>Tipo</th><th>Status</th><th>{col_lat}</th></tr></thead><tbody>{rows}</tbody></table><p class=\"foot\">{footer}</p></div></body></html>"
    );
    Html(html)
}

#[derive(rust_embed::RustEmbed)]
#[folder = "web/dist"]
struct SpaAssets;

async fn spa_fallback(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path == "api"
        || path.starts_with("api/")
        || path.starts_with("hooks/")
        || path == "healthz"
        || path == "status"
        || path == "mcp"
        || path.starts_with("mcp/")
    {
        return ApiError(StatusCode::NOT_FOUND, "endpoint não encontrado".into()).into_response();
    }

    let lookup = if path.is_empty() { "index.html" } else { path };
    if let Some(asset) = SpaAssets::get(lookup) {
        let mime = mime_guess::from_path(lookup).first_or_octet_stream();
        let cache = if lookup.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
        return (
            [(header::CONTENT_TYPE, mime.as_ref().to_string()), (header::CACHE_CONTROL, cache.into())],
            asset.data,
        )
            .into_response();
    }

    if lookup.contains('.') {
        return StatusCode::NOT_FOUND.into_response();
    }
    match SpaAssets::get("index.html") {
        Some(index) => {
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")], index.data)
                .into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub fn router(ctx: Ctx) -> Router {
    let state = ApiState {
        ctx: ctx.clone(),
        hook_slots: Arc::new(Semaphore::new(HOOK_GLOBAL_MAX)),
        hook_ip_slots: IpConnLimiter::new(HOOK_PER_IP_MAX),
    };
    let api = Router::new()
        .route("/auth/me", get(auth_me))
        .route("/auth/logout", post(auth_logout))
        .route("/auth/totp/setup", post(totp_setup))
        .route("/auth/totp/verify", post(totp_verify))
        .route("/users", get(list_users).post(create_user))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{id}", delete(delete_token))
        .route("/audit", get(list_audit_logs))
        .route("/metrics/host", get(host_metrics))
        .route("/projects", get(list_projects).post(create_project))
        .route("/projects/{id}/environments", get(list_project_envs).post(create_project_env))
        .route("/apps", get(list_apps).post(upsert_app))
        .route("/apps/{id}", get(get_app).patch(patch_app).delete(delete_app))
        .route("/apps/{id}/env", patch(patch_app_env))
        .route("/apps/{id}/deployments", get(list_app_deployments))
        .route("/apps/{id}/deploy", post(deploy_app))
        .route("/apps/{id}/rollback/{dep_id}", post(rollback_app))
        .route("/apps/{id}/start", post(start_app))
        .route("/apps/{id}/stop", post(stop_app))
        .route("/apps/{id}/restart", post(restart_app))
        .route("/apps/{id}/logs", get(app_runtime_logs))
        .route("/apps/{id}/domains", get(list_app_domains).post(upsert_app_domain))
        .route("/apps/{id}/domains/{item_id}", delete(delete_app_domain))
        .route("/apps/{id}/volumes", get(list_volumes).post(create_volume))
        .route("/apps/{id}/volumes/{item_id}", delete(delete_volume))
        .route("/apps/{id}/files", get(list_files).post(upsert_file))
        .route("/apps/{id}/files/{item_id}", delete(delete_file))
        .route("/apps/{id}/tasks", get(list_tasks).post(create_task))
        .route("/apps/{id}/tasks/{item_id}", delete(delete_task))
        .route("/deployments/{id}", get(get_deployment))
        .route("/deployments/{id}/cancel", post(cancel_deployment))
        .route("/deployments/{id}/logs", get(deployment_logs))
        .route("/tls/custom", get(list_custom_tls).post(upload_custom_tls))
        .route("/shared-envs", get(list_shared_envs).post(upsert_shared_env))
        .route("/shared-envs/{id}", delete(delete_shared_env))
        .route("/registries", get(list_registries).post(create_registry))
        .route("/registries/{id}", delete(delete_registry))
        .route("/databases", get(list_databases).post(create_database))
        .route("/databases/{id}", delete(delete_database))
        .route("/databases/{id}/start", post(start_database))
        .route("/databases/{id}/stop", post(stop_database))
        .route("/databases/{id}/wire/{app_id}", post(wire_database))
        .route("/databases/{id}/restore", post(restore_database))
        .route("/templates", get(list_templates))
        .route("/templates/{slug}/deploy", post(deploy_template))
        .route("/backups/targets", get(list_backup_targets).post(create_backup_target))
        .route("/backups/targets/{id}", delete(delete_backup_target))
        .route("/backups/targets/{id}/test", post(test_backup_target))
        .route("/backups/schedules", get(list_backup_schedules).post(create_backup_schedule))
        .route("/backups/schedules/{id}", delete(delete_backup_schedule))
        .route("/backups/schedules/{id}/run", post(run_backup_schedule_now))
        .route("/backups/run", post(run_backup_adhoc))
        .route("/backups/runs", get(list_backup_runs))
        .route("/backups/runs/{id}/restore", post(restore_backup_run_now))
        .route("/notifications", get(list_notifications).post(create_notification))
        .route("/notifications/{id}", delete(delete_notification))
        .route("/notifications/{id}/test", post(test_notification))
        .route("/uptime", get(list_uptime).post(create_uptime))
        .route("/uptime/{id}", delete(delete_uptime))
        .route("/uptime/{id}/history", get(list_uptime_history))
        .route("/integrations", get(list_integrations))
        .route("/cleanup", post(cleanup))
        .route("/settings", get(get_settings).put(put_settings))
        .layer(middleware::from_fn_with_state(ctx, auth));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/status", get(status_page))
        // Login e terminal WebSocket tratam auth própria (query ?token= apenas no terminal).
        .route("/api/auth/login", post(auth_login))
        .route("/api/apps/{id}/terminal", get(terminal_ws))
        // Fora do middleware de token: quem autentica aqui é a assinatura HMAC da entrega.
        .route(HOOK_PATH, post(github_hook))
        .nest("/api", api)
        .fallback(spa_fallback)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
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

        ctx.db.set_setting(TOKEN_HASH_KEY, "outro-hash").unwrap();
        let (s3, _) = req_json(addr, "GET", "/api/apps", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s3, StatusCode::OK);
    }

    #[tokio::test]
    async fn settings_put_clears_hook_domain_to_null_and_rejects_app_domain_conflict() {
        let (addr, _, _tx) = spawn_api().await;
        let (s, v) = req_json(addr, "GET", "/api/settings", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v, json!({ "hook_domain": null, "hook_url": null, "language": "pt-BR", "trusted_proxies": null }));

        let (s, _) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "site", "image": "nginx", "port": 80, "domain": "app.exemplo.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);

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
            json!({
                "hook_domain": "hooks.exemplo.com",
                "hook_url": "https://hooks.exemplo.com/hooks/github",
                "language": "pt-BR",
                "trusted_proxies": null
            })
        );

        let (s, v) =
            req_json(addr, "PUT", "/api/settings", Some(ADMIN_TOKEN), Some(json!({ "hook_domain": "" }))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["hook_domain"], json!(null));
        assert_eq!(v["hook_url"], json!(null));

        let (s, v) =
            req_json(addr, "PUT", "/api/settings", Some(ADMIN_TOKEN), Some(json!({ "hook_domain": null }))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["hook_domain"], json!(null));
        assert_eq!(v["hook_url"], json!(null));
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
    async fn upsert_and_patch_preserve_absent_fields_and_clear_on_null() {
        let (addr, ctx, _tx) = spawn_api().await;
        let (s, created) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({
                "name": "a",
                "git_url": "https://github.com/org/repo",
                "port": 3000,
                "domain": "a.exemplo.com",
                "auto_deploy": true,
                "health_path": "/ready",
                "memory_mb": 256,
                "build_secrets": { "S": "val123" }
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{created}");
        let id = created["id"].as_i64().unwrap();

        // POST parcial omitindo domain/auto_deploy/health_path/memory_mb/build_secrets preserva tudo!
        let (s, v) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "a", "git_url": "https://github.com/org/repo2" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["domain"], json!("a.exemplo.com"));
        assert_eq!(v["auto_deploy"], json!(true));
        assert_eq!(v["health_path"], json!("/ready"));
        assert_eq!(v["memory_mb"], json!(256));
        assert_eq!(v["build_secret_keys"], json!(["S"]));

        // PATCH /api/apps/{id} altera só memory_mb e limpa domain com null, preservando resto.
        let (s, patched) = req_json(
            addr,
            "PATCH",
            &format!("/api/apps/{id}"),
            Some(ADMIN_TOKEN),
            Some(json!({ "memory_mb": 512, "domain": null })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{patched}");
        assert_eq!(patched["memory_mb"], json!(512));
        assert_eq!(patched["domain"], json!(null));
        assert_eq!(patched["auto_deploy"], json!(true));
        assert_eq!(patched["health_path"], json!("/ready"));

        // GET /api/apps/{id} e 404 para inexistente.
        let (s, fetched) = req_json(addr, "GET", &format!("/api/apps/{id}"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(fetched["memory_mb"], json!(512));
        let (s_missing, _) = req_json(addr, "GET", "/api/apps/9999", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s_missing, StatusCode::NOT_FOUND);

        // PATCH /api/apps/{id}/env set + unset sem perder outras chaves.
        let (s, env_v) = req_json(
            addr,
            "PATCH",
            &format!("/api/apps/{id}/env"),
            Some(ADMIN_TOKEN),
            Some(json!({ "set": { "FOO": "1", "BAR": "2" } })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{env_v}");
        assert_eq!(env_v["env_keys"], json!(["BAR", "FOO"]));

        let (s, env_v2) = req_json(
            addr,
            "PATCH",
            &format!("/api/apps/{id}/env"),
            Some(ADMIN_TOKEN),
            Some(json!({ "unset": ["FOO"] })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(env_v2["env_keys"], json!(["BAR"]));
        assert_eq!(ctx.db.app(id).unwrap().unwrap().env.get("BAR").map(String::as_str), Some("2"));

        // Enviar {} em build_secrets limpa.
        let (s, v_clear) = req_json(
            addr,
            "PATCH",
            &format!("/api/apps/{id}"),
            Some(ADMIN_TOKEN),
            Some(json!({ "build_secrets": {} })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v_clear["build_secret_keys"], json!([]));
    }

    #[tokio::test]
    async fn deploy_delete_missing_app_returns_404_and_list_deployments_works() {
        let (addr, _, _tx) = spawn_api().await;
        let (s1, _) = req_json(addr, "POST", "/api/apps/9999/deploy", Some(ADMIN_TOKEN), None).await;
        let (s2, _) = req_json(addr, "DELETE", "/api/apps/9999", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s1, StatusCode::NOT_FOUND);
        assert_eq!(s2, StatusCode::NOT_FOUND);

        let (_, app) =
            req_json(addr, "POST", "/api/apps", Some(ADMIN_TOKEN), Some(json!({ "name": "deps", "image": "nginx" })))
                .await;
        let app_id = app["id"].as_i64().unwrap();
        let (_, dep) = req_json(addr, "POST", &format!("/api/apps/{app_id}/deploy"), Some(ADMIN_TOKEN), None).await;
        let dep_id = dep["deployment_id"].as_i64().unwrap();

        let (s, fetched) = req_json(addr, "GET", &format!("/api/apps/{app_id}"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(fetched["latest_deployment_id"], json!(dep_id));

        let (s, list) =
            req_json(addr, "GET", &format!("/api/apps/{app_id}/deployments"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["id"], json!(dep_id));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn container_lifecycle_start_stop_restart_and_cleanup_routes_work() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cais-api-docker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake_docker = dir.join("docker");
        std::fs::write(
            &fake_docker,
            "#!/bin/sh\ncase \"$1\" in\n  stop|start|restart) exit 0 ;;\n  inspect) echo 20005 ;;\n  container|image|builder) echo \"Total reclaimed space: 0B\" ;;\n  *) exit 1 ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_docker, std::fs::Permissions::from_mode(0o755)).unwrap();

        let db = Db::open(":memory:").unwrap();
        let hash = token_hash(ADMIN_TOKEN);
        db.set_setting(TOKEN_HASH_KEY, &hash).unwrap();
        let (mut ctx, _tx) = deploy::test_ctx(db, dir.clone());
        ctx.docker = fake_docker.to_string_lossy().into_owned();
        *ctx.admin_token_hash.write().unwrap() = Some(hash);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app_router = router(ctx.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app_router.into_make_service_with_connect_info::<SocketAddr>()).await;
        });

        let (_, created) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "life", "image": "nginx", "port": 80 })),
        )
        .await;
        let id = created["id"].as_i64().unwrap();
        // Sem container ainda -> 409
        let (s_no, _) = req_json(addr, "POST", &format!("/api/apps/{id}/stop"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s_no, StatusCode::CONFLICT);

        ctx.db.set_app_live_fenced(id, "cais-life-1", Some("127.0.0.1:20005"), 1).unwrap();
        let (s_stop, v_stop) = req_json(addr, "POST", &format!("/api/apps/{id}/stop"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s_stop, StatusCode::OK, "{v_stop}");
        assert_eq!(v_stop["upstream"], json!(null));

        let (s_start, v_start) =
            req_json(addr, "POST", &format!("/api/apps/{id}/start"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s_start, StatusCode::OK, "{v_start}");
        assert_eq!(v_start["upstream"], json!("127.0.0.1:20005"));

        let (s_rest, v_rest) =
            req_json(addr, "POST", &format!("/api/apps/{id}/restart"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s_rest, StatusCode::OK, "{v_rest}");
        assert_eq!(v_rest["upstream"], json!("127.0.0.1:20005"));

        let (s_clean, v_clean) =
            req_json(addr, "POST", "/api/cleanup", Some(ADMIN_TOKEN), Some(json!({ "force": true }))).await;
        assert_eq!(s_clean, StatusCode::OK, "{v_clean}");
        assert_eq!(v_clean["ran"], json!(true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn deploy_and_cancel_queued_and_running_deployments() {
        let (addr, ctx, _tx) = spawn_api().await;
        let (s, app) =
            req_json(addr, "POST", "/api/apps", Some(ADMIN_TOKEN), Some(json!({ "name": "api", "image": "nginx" })))
                .await;
        assert_eq!(s, StatusCode::OK);
        let app_id = app["id"].as_i64().unwrap();

        let (s, dep) = req_json(addr, "POST", &format!("/api/apps/{app_id}/deploy"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        let dep_id = dep["deployment_id"].as_i64().unwrap();

        let (s, res) =
            req_json(addr, "POST", &format!("/api/deployments/{dep_id}/cancel"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(res["status"], "cancelled");
        assert_eq!(ctx.db.deployment(dep_id).unwrap().unwrap().status, "cancelled");

        let (s, _) =
            req_json(addr, "POST", &format!("/api/deployments/{dep_id}/cancel"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::CONFLICT);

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

        let (s, _) = req_raw(
            addr,
            "POST",
            HOOK_PATH,
            &[("content-type", "text/plain"), ("x-hub-signature-256", &sig)],
            payload.as_bytes(),
        )
        .await;
        assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);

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
        use crate::db::AppSpec;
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

    #[tokio::test]
    async fn multiuser_login_totp_rbac_and_api_tokens_work() {
        let (addr, _ctx, _tx) = spawn_api().await;

        let (s, me_err) = req_json(addr, "GET", "/api/auth/me", None, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{me_err}");

        let (s, _) = req_json(
            addr,
            "POST",
            "/api/users",
            Some(ADMIN_TOKEN),
            Some(json!({ "email": "alice@cais.local", "name": "Alice", "password": "Password#1234", "role": "owner" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        let (s, login) = req_json(
            addr,
            "POST",
            "/api/auth/login",
            None,
            Some(json!({ "email": "alice@cais.local", "password": "Password#1234" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{login}");
        let sess = login["token"].as_str().unwrap().to_string();

        let (s, me) = req_json(addr, "GET", "/api/auth/me", Some(&sess), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(me["authenticated"], true);
        assert_eq!(me["user"]["email"], "alice@cais.local");

        let (s, totp_s) = req_json(addr, "POST", "/api/auth/totp/setup", Some(&sess), None).await;
        assert_eq!(s, StatusCode::OK, "{totp_s}");
        let secret = totp_s["secret"].as_str().unwrap().to_string();
        let code = totp::totp_at(&secret, now_unix_secs().max(0) as u64).unwrap();
        let (s, _) = req_json(addr, "POST", "/api/auth/totp/verify", Some(&sess), Some(json!({ "code": code }))).await;
        assert_eq!(s, StatusCode::OK);

        // Sem totp_code deve devolver 401 + totp_required: true.
        let (s, need_totp) = req_json(
            addr,
            "POST",
            "/api/auth/login",
            None,
            Some(json!({ "email": "alice@cais.local", "password": "Password#1234" })),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_eq!(need_totp["totp_required"], json!(true));

        let code2 = totp::totp_at(&secret, now_unix_secs().max(0) as u64).unwrap();
        let (s, ok2) = req_json(
            addr,
            "POST",
            "/api/auth/login",
            None,
            Some(json!({ "email": "alice@cais.local", "password": "Password#1234", "totp_code": code2 })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{ok2}");

        // Token com scope "read" só lê e recebe 403 em POST.
        let (s, tk_read) =
            req_json(addr, "POST", "/api/tokens", Some(&sess), Some(json!({ "name": "ro", "scope": "read" }))).await;
        assert_eq!(s, StatusCode::OK, "{tk_read}");
        let ro_tok = tk_read["token"].as_str().unwrap();
        assert_eq!(req_json(addr, "GET", "/api/apps", Some(ro_tok), None).await.0, StatusCode::OK);
        assert_eq!(
            req_json(addr, "POST", "/api/apps", Some(ro_tok), Some(json!({ "name": "x", "image": "nginx" }))).await.0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn paas_endpoints_spa_status_6_langs_and_custom_tls_work() {
        let (addr, ctx, _tx) = spawn_api().await;

        // Settings i18n + Status Page em 6 idiomas.
        for (lang, expected_word) in [
            ("pt-BR", "Todos os sistemas operacionais"),
            ("en", "All systems operational"),
            ("zh-CN", "所有系统运行正常"),
            ("hi", "सभी सेवाएँ सामान्य हैं"),
            ("es", "Todos los sistemas operativos"),
            ("fr", "Tous les systèmes sont opérationnels"),
        ] {
            let (s, v) =
                req_json(addr, "PUT", "/api/settings", Some(ADMIN_TOKEN), Some(json!({ "language": lang }))).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let (st, html) = req_raw(addr, "GET", "/status", &[], &[]).await;
            assert_eq!(st, StatusCode::OK);
            assert!(html.contains(expected_word), "{lang}: {html}");
        }
        assert_eq!(
            req_json(addr, "PUT", "/api/settings", Some(ADMIN_TOKEN), Some(json!({ "language": "xx" }))).await.0,
            StatusCode::BAD_REQUEST
        );

        // SPA fallback serve index.html e 404 JSON para /api desconhecida.
        let (st_spa, body_spa) = req_raw(addr, "GET", "/databases", &[], &[]).await;
        assert_eq!(st_spa, StatusCode::OK);
        assert!(body_spa.contains("<!doctype html>") || body_spa.contains("<!DOCTYPE html>"), "{body_spa}");
        let (st_api404, _) = req_json(addr, "GET", "/api/nao-existe", Some(ADMIN_TOKEN), None).await;
        assert_eq!(st_api404, StatusCode::NOT_FOUND);

        // Certificados TLS customizados via rcgen.
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["custom.exemplo.com".into()]).unwrap();
        let (s_tls, v_tls) = req_json(
            addr,
            "POST",
            "/api/tls/custom",
            Some(ADMIN_TOKEN),
            Some(json!({
                "domain": "custom.exemplo.com",
                "cert_pem": cert.pem(),
                "key_pem": signing_key.serialize_pem(),
            })),
        )
        .await;
        assert_eq!(s_tls, StatusCode::OK, "{v_tls}");
        assert_eq!(ctx.db.custom_certificates().unwrap().len(), 1);

        // Shared envs ocultando segredos.
        let (s_se, v_se) = req_json(
            addr,
            "POST",
            "/api/shared-envs",
            Some(ADMIN_TOKEN),
            Some(json!({ "scope": "global", "key": "SHARED_KEY", "value": "segredo-1234", "is_secret": true })),
        )
        .await;
        assert_eq!(s_se, StatusCode::OK, "{v_se}");
        assert_eq!(v_se["value"], json!(null));

        // Templates + Integrações + Métricas.
        let (s_tpl, tpls) = req_json(addr, "GET", "/api/templates", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s_tpl, StatusCode::OK);
        assert_eq!(tpls.as_array().unwrap().len(), 10);
        let (s_int, ints) = req_json(addr, "GET", "/api/integrations", Some(ADMIN_TOKEN), None).await;
        assert_eq!((s_int, ints), (StatusCode::OK, json!([])));
        let (s_met, met) = req_json(addr, "GET", "/api/metrics/host", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s_met, StatusCode::OK);
        assert!(met.get("memory_total_mb").is_some());

        // Terminal WS recusa token errado sem gravar token em audit_logs.
        let (s_ws_bad, _) = req_raw(addr, "GET", "/api/apps/1/terminal?token=errado-secreto-999", &[], &[]).await;
        assert_eq!(s_ws_bad, StatusCode::UNAUTHORIZED);
        let audit_raw = serde_json::to_string(&ctx.db.audit_logs(50).unwrap()).unwrap();
        assert!(!audit_raw.contains("errado-secreto-999"));
    }

    #[tokio::test]
    async fn restore_path_traversal_and_terminal_ws_scope_and_exit_close() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!("cais-sec-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let backups_dir = dir.join("backups");
        std::fs::create_dir_all(&backups_dir).unwrap();
        std::fs::write(backups_dir.join("good.sql"), b"-- sql\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", backups_dir.join("escape.sql")).unwrap();

        let fake_docker = dir.join("docker");
        std::fs::write(&fake_docker, "#!/bin/sh\necho terminal-bye\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_docker, std::fs::Permissions::from_mode(0o755)).unwrap();

        let db = Db::open(":memory:").unwrap();
        let hash = token_hash(ADMIN_TOKEN);
        db.set_setting(TOKEN_HASH_KEY, &hash).unwrap();
        let (mut ctx, _tx) = deploy::test_ctx(db, dir.clone());
        ctx.docker = fake_docker.to_string_lossy().into_owned();
        *ctx.admin_token_hash.write().unwrap() = Some(hash);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app_router = router(ctx.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app_router.into_make_service_with_connect_info::<SocketAddr>()).await;
        });

        // 1) Path traversal e escape por symlink em /api/databases/{id}/restore
        assert!(resolve_safe_backup_restore_path(&dir, "good.sql").is_ok());
        for bad_path in ["../etc/passwd", "/etc/passwd", "backups/../../etc/passwd", "escape.sql"] {
            let (st, body) = req_json(
                addr,
                "POST",
                "/api/databases/1/restore",
                Some(ADMIN_TOKEN),
                Some(json!({ "path": bad_path })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "path inesperado aceito ({bad_path}): {body}");
        }

        // 2) Escopo 'deploy' e 'read' bloqueados em /api/apps/{id}/terminal
        let (_, created) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "termapp", "image": "nginx", "port": 80 })),
        )
        .await;
        let app_id = created["id"].as_i64().unwrap();
        assert!(ctx.db.set_app_live_fenced(app_id, "cais-termapp-1", Some("127.0.0.1:20100"), 1).unwrap());
        let (st_u, user_v) = req_json(
            addr,
            "POST",
            "/api/users",
            Some(ADMIN_TOKEN),
            Some(json!({ "email": "ops@cais.local", "name": "Ops", "password": "Password#1234", "role": "owner" })),
        )
        .await;
        assert_eq!(st_u, StatusCode::OK, "{user_v}");

        for scope in ["deploy", "read"] {
            let (st_tok, tok_v) = req_json(
                addr,
                "POST",
                "/api/tokens",
                Some(ADMIN_TOKEN),
                Some(json!({ "name": format!("tok-{scope}"), "scope": scope })),
            )
            .await;
            assert_eq!(st_tok, StatusCode::OK, "{tok_v}");
            let raw_tok = tok_v["token"].as_str().unwrap();
            let (st_ws, _) =
                req_raw(addr, "GET", &format!("/api/apps/{app_id}/terminal?token={raw_tok}"), &[], &[]).await;
            assert_eq!(st_ws, StatusCode::FORBIDDEN, "escopo '{scope}' deveria receber 403 no terminal");
        }

        // 3) Token write/admin abre WS e recebe Close frame limpo quando o processo filho termina
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /api/apps/{app_id}/terminal HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let (seen_text, seen_close) = tokio::time::timeout(Duration::from_secs(3), async {
            let mut raw = Vec::new();
            let header_end;
            loop {
                let mut tmp = [0u8; 1024];
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "conexão fechada antes de 101");
                raw.extend_from_slice(&tmp[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            let head = String::from_utf8_lossy(&raw[..header_end]);
            assert!(head.starts_with("HTTP/1.1 101"), "esperava 101 Switching Protocols, veio: {head}");
            let mut frames = raw.split_off(header_end);
            let mut text_acc = String::new();
            let mut got_close = false;
            loop {
                while frames.len() < 2 {
                    let mut tmp = [0u8; 1024];
                    let n = stream.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    frames.extend_from_slice(&tmp[..n]);
                }
                if frames.len() < 2 {
                    break;
                }
                let opcode = frames[0] & 0x0f;
                let mut len = (frames[1] & 0x7f) as usize;
                let mut offset = 2;
                if len == 126 {
                    while frames.len() < 4 {
                        let mut tmp = [0u8; 1024];
                        let n = stream.read(&mut tmp).await.unwrap();
                        assert!(n > 0);
                        frames.extend_from_slice(&tmp[..n]);
                    }
                    len = u16::from_be_bytes([frames[2], frames[3]]) as usize;
                    offset = 4;
                }
                while frames.len() < offset + len {
                    let mut tmp = [0u8; 1024];
                    let n = stream.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    frames.extend_from_slice(&tmp[..n]);
                }
                let payload = frames[offset..offset + len].to_vec();
                frames.drain(..offset + len);
                match opcode {
                    0x1 => text_acc.push_str(&String::from_utf8_lossy(&payload)),
                    0x8 => {
                        got_close = true;
                        break;
                    }
                    0x9 | 0xa => {}
                    other => panic!("opcode WS inesperado: {other}"),
                }
            }
            (text_acc, got_close)
        })
        .await
        .expect("WebSocket deveria fechar após saída do /bin/sh sem travar");

        assert!(seen_text.contains("terminal-bye"), "stdout ausente: {seen_text}");
        assert!(seen_close, "frame WS Close ausente após término do processo");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
