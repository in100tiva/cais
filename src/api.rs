//! API HTTP: painel, PaaS CRUD, logs SSE, terminal WebSocket e fallback SPA embarcado.

use crate::agent::AgentClient;
use crate::backups;
use crate::buildplan::{DetectOpts, detect_with_opts, safe_subpath};
use crate::compose;
use crate::cron::validate_cron;
use crate::databases;
use crate::db::{
    APPS_BASE_DOMAIN_KEY, App, AppPatch, CloudflareZoneCache, Db, Deployment, GithubAppRow, PatchField, User,
    is_valid_language,
};
use crate::deploy::{self, CleanupReport, ContainerAction, Ctx};
use crate::hook;
use crate::integrations::{cloudflare, github_app, tailscale};
use crate::mcp::{ApiBridge, McpPrincipal, handle_mcp_request_with_integrations};
use crate::notify::{NotifyEvent, send_notification};
use crate::oauth;
use crate::proxy::{self, IpConnLimiter, TRUSTED_PROXIES_KEY};
use crate::rbac;
use crate::s3::S3Config;
use crate::scheduler;
use crate::secrets::{ProviderKind, build_provider};
use crate::templates::{self, TemplateParams};
use crate::totp;
use crate::vault::SecretScrubber;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, FromRef, OriginalUri, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use futures_util::stream::{self, Stream};
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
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

const MAX_PENDING_AUTH_ENTRIES: usize = 512;

#[derive(Clone)]
struct PendingOAuthState {
    provider: oauth::Provider,
    code_verifier: String,
    redirect_uri: String,
    origin: String,
    expires_at: i64,
}

#[derive(Clone)]
struct PendingOAuthTicket {
    user_id: i64,
    provider: String,
    expires_at: i64,
}

#[derive(Clone)]
struct Pending2faChallenge {
    user_id: i64,
    provider: String,
    attempts: u8,
    expires_at: i64,
}

fn insert_bounded<K: Eq + std::hash::Hash + Clone, V>(
    map: &mut HashMap<K, V>,
    key: K,
    val: V,
    now: i64,
    expires_of: impl Fn(&V) -> i64,
) {
    map.retain(|_, v| expires_of(v) > now);
    while map.len() >= MAX_PENDING_AUTH_ENTRIES {
        if let Some(oldest_k) = map.iter().min_by_key(|(_, v)| expires_of(v)).map(|(k, _)| k.clone()) {
            map.remove(&oldest_k);
        } else {
            break;
        }
    }
    map.insert(key, val);
}

/// Conexão GitHub pedida por um usuário, esperando a volta do GitHub (10 min, uso único).
struct PendingGhUser {
    user_id: i64,
    gh_id: i64,
    expires_at: i64,
    /// PKCE: o code só vira token com este verifier, que nunca sai do servidor.
    verifier: String,
}

#[derive(Clone)]
struct ApiState {
    ctx: Ctx,
    hook_slots: Arc<Semaphore>,
    hook_ip_slots: IpConnLimiter,
    pending_gh_states: Arc<Mutex<HashMap<String, i64>>>,
    pending_gh_user_states: Arc<Mutex<HashMap<String, PendingGhUser>>>,
    /// O refresh token do GitHub é de uso único: renovação um por vez.
    gh_refresh_lock: Arc<tokio::sync::Mutex<()>>,
    cf_jwks: Arc<OnceLock<cloudflare::CloudflareClient>>,
    oauth_http: reqwest::Client,
    oauth_endpoints_override: Option<HashMap<String, oauth::OAuthEndpoints>>,
    bootstrap_owner_override: Option<String>,
    pending_oauth_states: Arc<Mutex<HashMap<String, PendingOAuthState>>>,
    pending_oauth_tickets: Arc<Mutex<HashMap<String, PendingOAuthTicket>>>,
    pending_2fa_challenges: Arc<Mutex<HashMap<String, Pending2faChallenge>>>,
    login_totp_failures: Arc<Mutex<HashMap<i64, (u8, i64)>>>,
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
    is_api_token: bool,
}

fn user_payload(db: &Db, u: &User) -> serde_json::Value {
    let role = rbac::normalize_role(&u.role).unwrap_or("intern");
    let providers = db.providers_for_user(u.id).unwrap_or_default();
    let recovery_codes_remaining = db.recovery_codes_remaining(u.id).unwrap_or(0);
    json!({
        "id": u.id,
        "email": u.email,
        "name": u.name,
        "role": role,
        "status": u.status,
        "avatar_url": u.avatar_url,
        "providers": providers,
        "totp_enabled": u.totp_enabled,
        "recovery_codes_remaining": recovery_codes_remaining,
        "is_legacy_token": false,
        "permissions": rbac::permissions_for_role(role),
        "last_login_at": u.last_login_at,
        "created_at": u.created_at,
    })
}

impl Principal {
    fn user_json(&self, db: &Db) -> serde_json::Value {
        match &self.user {
            Some(u) => user_payload(db, u),
            None => json!({
                "id": 0,
                "email": "admin@local",
                "name": "Admin",
                "role": "owner",
                "status": "active",
                "avatar_url": null,
                "providers": [],
                "totp_enabled": false,
                "recovery_codes_remaining": 0,
                "is_legacy_token": true,
                "permissions": rbac::permissions_for_role("owner"),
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
            is_api_token: false,
        });
    }
    let now = now_unix_secs();
    if let Ok(Some(user)) = ctx.db.lookup_session(&presented_hash, now) {
        let actor = user.email.clone();
        let role = rbac::normalize_role(&user.role).unwrap_or("intern").to_string();
        let scope = rbac::effective_scope_for_role(&role).to_string();
        return Some(Principal {
            actor,
            user: Some(user),
            role,
            scope,
            token_raw: Some(presented.into()),
            is_api_token: false,
        });
    }
    if let Ok(Some((user, scope, _))) = ctx.db.lookup_api_token(&presented_hash, now) {
        let actor = user.email.clone();
        let role = rbac::normalize_role(&user.role).unwrap_or("intern").to_string();
        return Some(Principal { actor, user: Some(user), role, scope, token_raw: None, is_api_token: true });
    }
    None
}

async fn auth(State(state): State<ApiState>, mut req: Request, next: Next) -> Response {
    let ctx = &state.ctx;
    let presented =
        req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    let principal = if let Some(tok) = presented {
        let Some(p) = resolve_bearer(ctx, tok) else {
            return ApiError(StatusCode::UNAUTHORIZED, "token ausente ou inválido".into()).into_response();
        };
        p
    } else if let Some(cf_jwt) = req.headers().get("cf-access-jwt-assertion").and_then(|v| v.to_str().ok()) {
        let team_domain = ctx.db.setting("cf_access_team_domain").ok().flatten().unwrap_or_default();
        let expected_aud = ctx.db.setting("cf_access_aud").ok().flatten().unwrap_or_default();
        if team_domain.trim().is_empty() || expected_aud.trim().is_empty() {
            return ApiError(StatusCode::UNAUTHORIZED, "Cloudflare Access SSO não configurado".into()).into_response();
        }
        let verifier = state.cf_jwks.get_or_init(|| {
            cloudflare::CloudflareClient::new("cf-access-jwks").expect("cliente Cloudflare Access válido")
        });
        let claims = match verifier
            .verify_access_jwt(&team_domain, cf_jwt, &expected_aud, now_unix_secs().max(0) as u64)
            .await
        {
            Ok(c) => c,
            Err(_) => {
                return ApiError(StatusCode::UNAUTHORIZED, "token Cloudflare Access inválido".into()).into_response();
            }
        };
        let Some(email) = claims.email.as_deref().filter(|s| !s.is_empty()) else {
            return ApiError(StatusCode::FORBIDDEN, "token Cloudflare Access sem email".into()).into_response();
        };
        let Ok(Some(user)) = ctx.db.user_by_email(email) else {
            return ApiError(StatusCode::FORBIDDEN, "usuário Cloudflare Access não cadastrado no Cais".into())
                .into_response();
        };
        let role = rbac::normalize_role(&user.role).unwrap_or("intern").to_string();
        let scope = rbac::effective_scope_for_role(&role).to_string();
        Principal { actor: user.email.clone(), role, user: Some(user), scope, token_raw: None, is_api_token: false }
    } else {
        return ApiError(StatusCode::UNAUTHORIZED, "token ausente ou inválido".into()).into_response();
    };
    let method = req.method().clone();
    let raw_path = req
        .extensions()
        .get::<OriginalUri>()
        .map(|u| u.0.path().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let full_path = if raw_path == "/mcp" || raw_path == "/api" || raw_path.starts_with("/api/") {
        raw_path
    } else {
        format!("/api{raw_path}")
    };
    if full_path == "/mcp" {
        if rbac::normalize_role(&principal.role).is_none() {
            return ApiError(StatusCode::FORBIDDEN, "permissão insuficiente".into()).into_response();
        }
    } else if !rbac::can_http(&principal.role, &principal.scope, &method, &full_path) {
        return ApiError(StatusCode::FORBIDDEN, "permissão insuficiente para este recurso".into()).into_response();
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
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    secret_provider_id: PatchField<i64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    secret_namespace: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    secret_mode: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    secret_offline_policy: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cf_zone_id: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cf_tunnel_enabled: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cf_access_enabled: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cf_purge_on_deploy: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    github_app_id: PatchField<i64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    pr_previews_enabled: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    node_id: PatchField<i64>,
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
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    secret_provider_id: PatchField<i64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    secret_namespace: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    secret_mode: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    secret_offline_policy: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cf_zone_id: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cf_tunnel_enabled: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cf_access_enabled: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cf_purge_on_deploy: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    github_app_id: PatchField<i64>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    pr_previews_enabled: PatchField<bool>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    node_id: PatchField<i64>,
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
    /// Domínio para abrir o app: o principal de `app_domains`; sem nenhum, o campo antigo `apps.domain`.
    primary_domain: Option<String>,
}

fn view_with_latest(app: App, latest_deployment_id: Option<i64>, dominio: Option<String>) -> AppView {
    let primary_domain = dominio.or_else(|| app.domain.clone());
    let env_keys = app.env.keys().cloned().collect();
    let build_env_keys = app.build_env.keys().cloned().collect();
    let build_secret_keys = app.build_secrets.keys().cloned().collect();
    let has_git_token = app.git_token.is_some();
    AppView { app, env_keys, build_env_keys, build_secret_keys, has_git_token, latest_deployment_id, primary_domain }
}

fn view_app(db: &Db, app: App) -> Result<AppView, ApiError> {
    let latest = db.latest_deployment_id(app.id)?;
    let dominio = db.app_domains(app.id)?.into_iter().next().map(|d| d.domain);
    Ok(view_with_latest(app, latest, dominio))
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
    if !matches!(app.secret_mode.as_str(), "native" | "pull" | "zero_exposure") {
        return Err("secret_mode deve ser 'native', 'pull' ou 'zero_exposure'".into());
    }
    if !matches!(app.secret_offline_policy.as_str(), "cache" | "fail_closed" | "fail") {
        return Err("secret_offline_policy deve ser 'cache' ou 'fail_closed'".into());
    }
    if let Some(ns) = app.secret_namespace.as_deref()
        && ns.chars().any(char::is_control)
    {
        return Err("secret_namespace inválido".into());
    }
    if let Some(zid) = app.cf_zone_id.as_deref()
        && zid.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("cf_zone_id inválido".into());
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
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cf_access_team_domain: PatchField<String>,
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    cf_access_aud: PatchField<String>,
    /// Base dos domínios automáticos (ex.: apps.exemplo.com.br). null ou "" desliga.
    #[serde(default, deserialize_with = "PatchField::deserialize_with")]
    apps_base_domain: PatchField<String>,
}

fn settings_view(ctx: &Ctx) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = ctx.db.setting(HOOK_DOMAIN_KEY)?.filter(|d| !d.is_empty());
    let url = domain.as_ref().map(|d| format!("https://{d}{HOOK_PATH}"));
    let language = ctx.db.setting("language")?.filter(|l| is_valid_language(l)).unwrap_or_else(|| "pt-BR".into());
    let trusted_proxies = ctx.db.setting(TRUSTED_PROXIES_KEY)?.filter(|p| !p.is_empty());
    let cf_access_team_domain = ctx.db.setting("cf_access_team_domain")?.filter(|s| !s.is_empty());
    let cf_access_aud = ctx.db.setting("cf_access_aud")?.filter(|s| !s.is_empty());
    let apps_base_domain = ctx.db.setting(APPS_BASE_DOMAIN_KEY)?.filter(|s| !s.is_empty());
    Ok(Json(json!({
        "hook_domain": domain,
        "hook_url": url,
        "language": language,
        "trusted_proxies": trusted_proxies,
        "cf_access_team_domain": cf_access_team_domain,
        "cf_access_aud": cf_access_aud,
        "apps_base_domain": apps_base_domain,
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
    // Valida a base antes de qualquer gravação, para não deixar escrita parcial.
    let apps_base = match input.apps_base_domain {
        PatchField::Absent => None,
        PatchField::Null => Some(""),
        PatchField::Value(ref base) => {
            let base = base.trim();
            if !base.is_empty() {
                deploy::validate_domain(base).map_err(bad)?;
            }
            Some(base)
        }
    };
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
    match input.cf_access_team_domain {
        PatchField::Absent => {}
        PatchField::Null => ctx.db.set_setting("cf_access_team_domain", "")?,
        PatchField::Value(ref d) => {
            let trimmed = d.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                ctx.db.set_setting("cf_access_team_domain", "")?;
            } else if cfg!(test)
                && (trimmed.strip_prefix("http://").is_some_and(|hp| {
                    hp.strip_prefix("127.0.0.1:").is_some_and(|p| p.parse::<u16>().is_ok())
                        || hp.strip_prefix("localhost:").is_some_and(|p| p.parse::<u16>().is_ok())
                }))
            {
                ctx.db.set_setting("cf_access_team_domain", trimmed)?;
            } else {
                let host = trimmed.strip_prefix("https://").unwrap_or(trimmed).to_ascii_lowercase();
                deploy::validate_domain(&host).map_err(bad)?;
                ctx.db.set_setting("cf_access_team_domain", &host)?;
            }
        }
    }
    match input.cf_access_aud {
        PatchField::Absent => {}
        PatchField::Null => ctx.db.set_setting("cf_access_aud", "")?,
        PatchField::Value(ref aud) => ctx.db.set_setting("cf_access_aud", aud.trim())?,
    }
    if let Some(base) = apps_base {
        let (trocados, ganharam) = ctx.db.set_apps_base_domain(base)?;
        log!(
            "cais: domínio base {base:?}: {trocados} automático(s) antigo(s) trocado(s) ou removido(s), {ganharam} app(s) ganharam o novo"
        );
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
    let sig = header("x-hub-signature-256");
    let global_secret = ctx.db.setting(HOOK_SECRET_KEY).ok().flatten().filter(|s| !s.is_empty());
    let gh_apps = ctx.db.github_apps().unwrap_or_default();
    if global_secret.is_none() && gh_apps.is_empty() {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "webhook não configurado");
    }
    let verified = global_secret.as_deref().is_some_and(|s| hook::verify_signature(s.as_bytes(), &body, sig))
        || gh_apps
            .iter()
            .any(|g| !g.webhook_secret.is_empty() && hook::verify_signature(g.webhook_secret.as_bytes(), &body, sig));
    if !verified {
        return plain(StatusCode::UNAUTHORIZED, "assinatura inválida");
    }

    let (repo, branch, sha, default_branch) = match hook::parse_event(header("x-github-event"), &body) {
        Ok(hook::Event::Push { repo, branch, sha, default_branch }) => (repo, branch, sha, default_branch),
        Ok(hook::Event::Ping) => return plain(StatusCode::OK, "pong"),
        Ok(hook::Event::Ignored(why)) => return plain(StatusCode::OK, why),
        Ok(hook::Event::PullRequest { repo, number, action, sha, head_branch, from_fork }) => {
            return handle_pr_webhook(ctx, repo, number, action, sha, head_branch, from_fork).await;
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

fn preview_child_app_name(pr: u64, app_name: &str) -> String {
    let prefix = format!("pr-{pr}-");
    let raw = format!("{prefix}{app_name}");
    let mut cut: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' { c } else { '-' })
        .take(40)
        .collect();
    while cut.ends_with('-') {
        cut.pop();
    }
    if cut.len() < prefix.len() { format!("pr-{pr}-app").chars().take(40).collect() } else { cut }
}

async fn handle_pr_webhook(
    ctx: &Ctx,
    repo: String,
    number: u64,
    action: hook::PrAction,
    sha: String,
    head_branch: Option<String>,
    from_fork: bool,
) -> Response {
    let apps = match ctx.db.apps() {
        Ok(apps) => apps,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let tracked: Vec<App> = apps
        .into_iter()
        .filter(|a| {
            a.pr_previews_enabled
                && a.source_kind == "git"
                && hook::repo_of_git_url(&a.source).as_deref() == Some(repo.as_str())
        })
        .collect();
    if tracked.is_empty() {
        return plain(StatusCode::OK, "nenhum app com pr_previews_enabled acompanha este repositório");
    }

    if matches!(action, hook::PrAction::Close) {
        let mut closed = Vec::new();
        for app in tracked {
            if let Ok(Some(prev)) = ctx.db.delete_pr_preview(app.id, number as i64) {
                if let (Some(zone_id), Some(rec_id)) = (app.cf_zone_id.as_deref(), prev.cf_record_id.as_deref()) {
                    if let Ok((_, _, _, cf)) = cf_client_from_db(&ctx.db) {
                        let _ = cf.delete_record(zone_id, rec_id).await;
                    }
                    let _ = ctx.db.delete_cloudflare_dns_record_by_cf_id(rec_id);
                }
                if let Some(prev_app_id) = prev.preview_app_id {
                    let _ = ctx.db.enqueue_destroy(prev_app_id);
                }
                closed.push(json!({ "app": app.name, "pr": number }));
            }
        }
        ctx.wake.notify_waiters();
        return (StatusCode::OK, Json(json!({ "closed": closed }))).into_response();
    }

    let zones = ctx.db.cloudflare_zones().unwrap_or_default();
    let empty_map = BTreeMap::new();
    let branch_label = head_branch.unwrap_or_else(|| format!("fork-pr-{number}"));
    let pr_ref = format!("refs/pull/{number}/head");
    let mut queued = Vec::new();

    for app in tracked {
        let child_name = preview_child_app_name(number, &app.name);
        let subdomain = app
            .cf_zone_id
            .as_deref()
            .and_then(|zid| zones.iter().find(|z| z.zone_id == zid))
            .map(|z| cloudflare::flat_preview_hostname(number, &app.name, &z.name));

        let patch = if from_fork {
            AppPatch {
                name: Some(&child_name),
                source_kind: Some("git"),
                source: Some(&app.source),
                git_ref: PatchField::Value(&pr_ref),
                port: PatchField::from_nullable(app.port),
                domain: PatchField::from_nullable(subdomain.as_deref()),
                env: PatchField::Value(&empty_map),
                build_env: PatchField::Value(&empty_map),
                build_secrets: PatchField::Value(&empty_map),
                git_token: PatchField::Null,
                auto_deploy: PatchField::Value(false),
                health_path: PatchField::Value(&app.health_path),
                health_timeout_secs: PatchField::Value(app.health_timeout_secs),
                health_status_max: PatchField::Value(app.health_status_max),
                drain_secs: PatchField::Value(app.drain_secs),
                environment_id: PatchField::Null,
                build_pack: PatchField::Value(&app.build_pack),
                base_directory: PatchField::from_nullable(app.base_directory.as_deref()),
                publish_directory: PatchField::from_nullable(app.publish_directory.as_deref()),
                secret_provider_id: PatchField::Null,
                secret_namespace: PatchField::Null,
                secret_mode: PatchField::Value("native"),
                secret_offline_policy: PatchField::Value("cache"),
                pr_previews_enabled: PatchField::Value(false),
                github_app_id: PatchField::from_nullable(app.github_app_id),
                ..Default::default()
            }
        } else {
            AppPatch {
                name: Some(&child_name),
                source_kind: Some("git"),
                source: Some(&app.source),
                git_ref: PatchField::Value(&pr_ref),
                port: PatchField::from_nullable(app.port),
                domain: PatchField::from_nullable(subdomain.as_deref()),
                env: PatchField::Value(&app.env),
                build_env: PatchField::Value(&app.build_env),
                build_secrets: PatchField::Value(&app.build_secrets),
                git_token: PatchField::from_nullable(app.git_token.as_deref()),
                auto_deploy: PatchField::Value(false),
                health_path: PatchField::Value(&app.health_path),
                health_timeout_secs: PatchField::Value(app.health_timeout_secs),
                health_status_max: PatchField::Value(app.health_status_max),
                drain_secs: PatchField::Value(app.drain_secs),
                environment_id: PatchField::from_nullable(app.environment_id),
                build_pack: PatchField::Value(&app.build_pack),
                base_directory: PatchField::from_nullable(app.base_directory.as_deref()),
                publish_directory: PatchField::from_nullable(app.publish_directory.as_deref()),
                secret_provider_id: PatchField::from_nullable(app.secret_provider_id),
                secret_namespace: PatchField::from_nullable(app.secret_namespace.as_deref()),
                secret_mode: PatchField::Value(&app.secret_mode),
                secret_offline_policy: PatchField::Value(&app.secret_offline_policy),
                cf_zone_id: PatchField::from_nullable(app.cf_zone_id.as_deref()),
                cf_tunnel_enabled: PatchField::Value(app.cf_tunnel_enabled),
                cf_access_enabled: PatchField::Value(app.cf_access_enabled),
                cf_purge_on_deploy: PatchField::Value(false),
                github_app_id: PatchField::from_nullable(app.github_app_id),
                pr_previews_enabled: PatchField::Value(false),
                node_id: PatchField::from_nullable(app.node_id),
                ..Default::default()
            }
        };

        let Ok(preview_app) = ctx.db.upsert_patch_checked(&child_name, &patch, validate_merged_app) else {
            continue;
        };
        let Ok(prev) = ctx.db.upsert_pr_preview(
            app.id,
            number as i64,
            &branch_label,
            &sha,
            from_fork,
            subdomain.as_deref(),
            None,
            Some(preview_app.id),
            "queued",
        ) else {
            continue;
        };

        let mut cf_record_id = None;
        if let (Some(sub), Some(zone_id)) = (subdomain.as_deref(), app.cf_zone_id.as_deref())
            && let Ok((_, _, state_val, cf)) = cf_client_from_db(&ctx.db)
            && let Some(cname_target) = state_val.get("cname_target").and_then(|v| v.as_str())
            && let Ok(rec) = cf.ensure_record(zone_id, "CNAME", sub, cname_target, true).await
        {
            let _ = ctx.db.upsert_cloudflare_dns_record(
                zone_id,
                &rec.id,
                Some(app.id),
                Some(prev.id),
                "CNAME",
                sub,
                cname_target,
                true,
            );
            cf_record_id = Some(rec.id.clone());
            let _ = ctx.db.upsert_pr_preview(
                app.id,
                number as i64,
                &branch_label,
                &sha,
                from_fork,
                Some(sub),
                Some(&rec.id),
                Some(preview_app.id),
                "queued",
            );
        }

        if let Ok(dep_id) = ctx.db.enqueue(preview_app.id, Some(&sha)) {
            queued.push(json!({
                "app": app.name,
                "preview_app": preview_app.name,
                "preview_app_id": preview_app.id,
                "deployment_id": dep_id,
                "subdomain": subdomain,
                "cf_record_id": cf_record_id,
                "from_fork": from_fork,
            }));
        }
    }
    ctx.wake.notify_waiters();
    (StatusCode::ACCEPTED, Json(json!({ "previews": queued }))).into_response()
}

/// Repo que o app passa a puxar pelo GitHub App: confere ANTES de gravar que o App está instalado na
/// conta dona e que quem importa enxerga o repo no GitHub dela. Sem isso, saber o nome de um repo de
/// outra pessoa bastaria para publicá-lo (e marcar os commits dela).
async fn check_github_repo_access(
    state: &ApiState,
    principal: Option<&Principal>,
    gh_id: i64,
    git_url: &str,
    api_base: Option<&str>,
) -> Result<(), ApiError> {
    let gh = state.ctx.db.github_app(gh_id)?.ok_or_else(|| not_found("GitHub App"))?;
    let repo = hook::repo_of_git_url(git_url)
        .ok_or_else(|| bad("com github_app_id, git_url precisa ser https://github.com/dono/repo".into()))?;
    let Some(inst) =
        github_app::repo_installation_id(gh.app_id, &gh.pem, &repo, api_base).await.map_err(github_bad_gateway)?
    else {
        let msg = format!("o GitHub App não está instalado na conta dona de {repo}");
        return Err(ApiError(StatusCode::CONFLICT, msg));
    };
    // Token de admin de emergência não tem GitHub próprio: basta o App estar instalado no repo.
    let Some(user_id) = principal.and_then(|p| p.user.as_ref()).map(|u| u.id) else { return Ok(()) };
    let Some((token, _)) = github_user_access(state, user_id, &gh, api_base).await? else {
        return Err(ApiError(StatusCode::CONFLICT, "conecte o seu GitHub antes de importar".into()));
    };
    let user_err = |e| github_user_error(state, user_id, gh_id, e);
    let insts = github_app::list_user_installations(&token, api_base).await.map_err(user_err)?;
    let readable = insts.iter().any(|i| i.id == inst)
        && github_app::user_can_read_repo(&token, &repo, api_base).await.map_err(user_err)?;
    if !readable {
        return Err(ApiError(StatusCode::FORBIDDEN, format!("{repo} não está entre os seus repositórios no GitHub")));
    }
    Ok(())
}

/// Dentro da transação: o par (GitHub App, repo) gravado é o que foi conferido antes dela. Um PATCH
/// concorrente que trocou um dos dois no meio faz esta escrita falhar, em vez de ligar um repo não conferido.
fn mesmo_repo_conferido(app: &App, conferido: Option<&(Option<i64>, String)>) -> Result<(), String> {
    if app.source_kind != "git" || app.github_app_id.is_none() {
        return Ok(());
    }
    match conferido {
        Some((gh, src)) if *gh == app.github_app_id && *src == app.source => Ok(()),
        _ => Err("o app mudou enquanto era salvo: confira e tente de novo".into()),
    }
}

async fn upsert_app(
    State(state): State<ApiState>,
    principal: Option<Extension<Principal>>,
    Query(qs): Query<GithubApiBaseQuery>,
    Json(input): Json<AppInput>,
) -> Result<Json<AppView>, ApiError> {
    let ctx = &state.ctx;
    let has_inline_compose = matches!(&input.compose_yaml, PatchField::Value(y) if !y.trim().is_empty())
        || matches!(&input.build_pack, PatchField::Value(bp) if bp == "compose");
    let (kind, source) = match (&input.image, &input.git_url) {
        (Some(image), None) => ("image", image.as_str()),
        (None, Some(url)) => ("git", url.as_str()),
        (None, None) if has_inline_compose => ("compose", "compose"),
        _ => return Err(bad("informe exatamente um entre image e git_url (ou compose_yaml)".into())),
    };
    let mut conferido = None;
    if kind == "git" {
        let existing = ctx.db.apps()?.into_iter().find(|a| a.name == input.name);
        let gh = crate::db::resolve_opt(input.github_app_id, existing.as_ref().and_then(|a| a.github_app_id));
        let unchanged = existing.as_ref().is_some_and(|a| a.github_app_id == gh && a.source == source);
        if let Some(gh_id) = gh
            && !unchanged
        {
            let api_base = github_api_base_override(qs.api_base.as_deref())?;
            let p = principal.as_ref().map(|Extension(p)| p);
            check_github_repo_access(&state, p, gh_id, source, api_base.as_deref()).await?;
        }
        conferido = Some((gh, source.to_string()));
    }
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
        secret_provider_id: input.secret_provider_id,
        secret_namespace: input.secret_namespace.as_deref(),
        secret_mode: input.secret_mode.as_deref(),
        secret_offline_policy: input.secret_offline_policy.as_deref(),
        cf_zone_id: input.cf_zone_id.as_deref(),
        cf_tunnel_enabled: input.cf_tunnel_enabled,
        cf_access_enabled: input.cf_access_enabled,
        cf_purge_on_deploy: input.cf_purge_on_deploy,
        github_app_id: input.github_app_id,
        pr_previews_enabled: input.pr_previews_enabled,
        node_id: input.node_id,
    };
    let validar = |a: &App| {
        validate_merged_app(a)?;
        mesmo_repo_conferido(a, conferido.as_ref())
    };
    let app = ctx.db.upsert_patch_checked(&input.name, &patch, validar).map_err(map_app_write_err)?;
    if let Some(Extension(p)) = principal {
        let _ = ctx.db.record_audit(&p.actor, "app.upsert", &app.name, "", None);
    }
    Ok(Json(view_app(&ctx.db, app)?))
}

async fn patch_app(
    State(state): State<ApiState>,
    principal: Option<Extension<Principal>>,
    Path(id): Path<i64>,
    Query(qs): Query<GithubApiBaseQuery>,
    Json(input): Json<AppPatchInput>,
) -> Result<Json<AppView>, ApiError> {
    let ctx = &state.ctx;
    let has_inline_compose = matches!(&input.compose_yaml, PatchField::Value(y) if !y.trim().is_empty());
    let (source_kind, source) = match (&input.image, &input.git_url) {
        (Some(image), None) => (Some("image"), Some(image.as_str())),
        (None, Some(url)) => (Some("git"), Some(url.as_str())),
        (None, None) if has_inline_compose => (Some("compose"), Some("compose")),
        (None, None) => (None, None),
        (Some(_), Some(_)) => return Err(bad("informe no máximo um entre image e git_url".into())),
    };
    let existing = ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    let gh = crate::db::resolve_opt(input.github_app_id, existing.github_app_id);
    let (new_kind, new_source) =
        (source_kind.unwrap_or(existing.source_kind.as_str()), source.unwrap_or(existing.source.as_str()));
    if new_kind == "git"
        && let Some(gh_id) = gh
        && (gh != existing.github_app_id || new_source != existing.source)
    {
        let api_base = github_api_base_override(qs.api_base.as_deref())?;
        let p = principal.as_ref().map(|Extension(p)| p);
        check_github_repo_access(&state, p, gh_id, new_source, api_base.as_deref()).await?;
    }
    let conferido = (gh, new_source.to_string());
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
        secret_provider_id: input.secret_provider_id,
        secret_namespace: input.secret_namespace.as_deref(),
        secret_mode: input.secret_mode.as_deref(),
        secret_offline_policy: input.secret_offline_policy.as_deref(),
        cf_zone_id: input.cf_zone_id.as_deref(),
        cf_tunnel_enabled: input.cf_tunnel_enabled,
        cf_access_enabled: input.cf_access_enabled,
        cf_purge_on_deploy: input.cf_purge_on_deploy,
        github_app_id: input.github_app_id,
        pr_previews_enabled: input.pr_previews_enabled,
        node_id: input.node_id,
    };
    let validar = |a: &App| {
        validate_merged_app(a)?;
        mesmo_repo_conferido(a, Some(&conferido))
    };
    let Some(app) = ctx.db.patch_app_checked(id, &patch, validar).map_err(map_app_write_err)? else {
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
    let mut dominios = ctx.db.primary_domains()?;
    Ok(Json(
        ctx.db
            .apps()?
            .into_iter()
            .map(|a| {
                let id = a.id;
                view_with_latest(a, latest.get(&id).copied(), dominios.remove(&id))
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
    for node in ctx.db.nodes()? {
        if let Ok(client) = AgentClient::new(&node.agent_url, &node.token) {
            let _ = client.cleanup(force).await;
        }
    }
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

// ---------- Auth multiusuário, OAuth2 + PKCE, 2FA, RBAC, Membros & API Tokens ----------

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

fn normalize_origin_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else {
        ("http", trimmed.strip_prefix("http://")?)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() || authority.contains('@') || authority.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

fn sanitize_host_header(raw: &str) -> Option<String> {
    let first = raw.split(',').next().unwrap_or("").trim();
    if first.is_empty()
        || first.contains('/')
        || first.contains('@')
        || first.contains('?')
        || first.contains('#')
        || first.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    Some(first.to_string())
}

fn public_origin_from(env_public_url: Option<&str>, hook_domain: Option<&str>, headers: &HeaderMap) -> String {
    if let Some(url) = env_public_url
        && let Some(origin) = normalize_origin_url(url)
    {
        return origin;
    }
    if let Some(domain) = hook_domain {
        let d = domain.trim();
        if !d.is_empty() {
            if let Some(origin) = normalize_origin_url(d) {
                return origin;
            }
            return format!("https://{}", d.trim_end_matches('/'));
        }
    }
    let host = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_host_header)
        .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()).and_then(sanitize_host_header))
        .unwrap_or_else(|| "127.0.0.1:8700".to_string());
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|p| matches!(*p, "http" | "https"))
        .unwrap_or_else(|| {
            if host.starts_with("127.0.0.1") || host.starts_with("localhost") || host.starts_with("[::1]") {
                "http"
            } else {
                "https"
            }
        });
    format!("{proto}://{host}")
}

fn public_origin(ctx: &Ctx, headers: &HeaderMap) -> String {
    let env_url = std::env::var("CAIS_PUBLIC_URL").ok();
    let hook_dom = ctx.db.setting(HOOK_DOMAIN_KEY).ok().flatten();
    public_origin_from(env_url.as_deref(), hook_dom.as_deref(), headers)
}

fn oauth_callback_url(origin: &str, provider: oauth::Provider) -> String {
    format!("{origin}/api/auth/oauth/{}/callback", provider.as_str())
}

fn issue_user_session(ctx: &Ctx, user: &User) -> Result<String, ApiError> {
    let raw_suffix = random_hex(24)?;
    let raw_token = format!("cais_sess_{raw_suffix}");
    let expires_at = now_unix_secs() + 7 * 86_400;
    ctx.db.create_session(user.id, &token_hash(&raw_token), expires_at)?;
    Ok(raw_token)
}

fn verify_user_totp_or_recovery(db: &Db, user: &User, raw_code: &str, now: i64) -> Result<(bool, bool), ApiError> {
    let code = raw_code.trim();
    if code.is_empty() {
        return Ok((false, false));
    }
    if let Some(secret) = user.totp_secret.as_deref()
        && totp::verify_totp(secret, code, now.max(0) as u64).unwrap_or(false)
    {
        return Ok((true, false));
    }
    let rec_hash = totp::hash_recovery_code(code);
    if db.consume_recovery_code(user.id, &rec_hash)? {
        return Ok((true, true));
    }
    Ok((false, false))
}

#[derive(Clone)]
struct ResolvedOAuthConfig {
    provider: oauth::Provider,
    enabled: bool,
    client_id: String,
    client_secret: String,
    has_client_secret: bool,
    from_env: bool,
    exists_in_db: bool,
    env_secret: Option<String>,
}

fn oauth_env_keys(provider: oauth::Provider) -> (&'static str, &'static str) {
    match provider {
        oauth::Provider::Github => ("CAIS_OAUTH_GITHUB_CLIENT_ID", "CAIS_OAUTH_GITHUB_CLIENT_SECRET"),
        oauth::Provider::Google => ("CAIS_OAUTH_GOOGLE_CLIENT_ID", "CAIS_OAUTH_GOOGLE_CLIENT_SECRET"),
    }
}

fn resolve_oauth_config_from(
    provider: oauth::Provider,
    db_row: Option<crate::db::OAuthProviderConfig>,
    env_id: Option<&str>,
    env_secret: Option<&str>,
) -> ResolvedOAuthConfig {
    let clean_env_id = env_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let clean_env_secret = env_secret.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);

    if let Some(cfg) = db_row {
        return ResolvedOAuthConfig {
            provider,
            enabled: cfg.enabled,
            client_id: cfg.client_id,
            client_secret: cfg.client_secret,
            has_client_secret: cfg.has_client_secret,
            from_env: false,
            exists_in_db: true,
            env_secret: clean_env_secret,
        };
    }

    if let Some(cid) = clean_env_id {
        let has_sec = clean_env_secret.is_some();
        return ResolvedOAuthConfig {
            provider,
            enabled: has_sec,
            client_id: cid,
            client_secret: clean_env_secret.clone().unwrap_or_default(),
            has_client_secret: has_sec,
            from_env: true,
            exists_in_db: false,
            env_secret: clean_env_secret,
        };
    }

    ResolvedOAuthConfig {
        provider,
        enabled: false,
        client_id: String::new(),
        client_secret: String::new(),
        has_client_secret: false,
        from_env: false,
        exists_in_db: false,
        env_secret: clean_env_secret,
    }
}

fn resolve_oauth_config(ctx: &Ctx, provider: oauth::Provider) -> Result<ResolvedOAuthConfig, ApiError> {
    let db_row = ctx.db.oauth_provider(provider.as_str())?;
    let (id_key, sec_key) = oauth_env_keys(provider);
    let env_id = std::env::var(id_key).ok();
    let env_sec = std::env::var(sec_key).ok();
    Ok(resolve_oauth_config_from(provider, db_row, env_id.as_deref(), env_sec.as_deref()))
}

fn oauth_config_json(cfg: &ResolvedOAuthConfig, origin: &str) -> serde_json::Value {
    json!({
        "provider": cfg.provider.as_str(),
        "enabled": cfg.enabled,
        "client_id": cfg.client_id,
        "has_client_secret": cfg.has_client_secret,
        "callback_url": oauth_callback_url(origin, cfg.provider),
        "from_env": cfg.from_env,
    })
}

async fn auth_me(State(ctx): State<Ctx>, Extension(p): Extension<Principal>) -> Json<serde_json::Value> {
    Json(json!({ "authenticated": true, "user": p.user_json(&ctx.db) }))
}

async fn rbac_matrix() -> Json<rbac::RoleMatrix> {
    Json(rbac::role_matrix())
}

async fn auth_login(State(state): State<ApiState>, Json(input): Json<LoginInput>) -> Response {
    let ctx = &state.ctx;
    if let Some(tok) = input.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(p) = resolve_bearer(ctx, tok) {
            let _ = ctx.db.record_audit(&p.actor, "auth.login", "token", "", None);
            return (StatusCode::OK, Json(json!({ "token": tok, "user": p.user_json(&ctx.db) }))).into_response();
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
        {
            let mut guard = state.login_totp_failures.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, (_, exp)| *exp > now);
            if guard.get(&user.id).is_some_and(|(attempts, exp)| *attempts >= 5 && *exp > now) {
                return ApiError(
                    StatusCode::TOO_MANY_REQUESTS,
                    "muitas tentativas TOTP inválidas; aguarde alguns minutos".into(),
                )
                .into_response();
            }
        }
        let ok = user
            .totp_secret
            .as_deref()
            .and_then(|s| totp::verify_totp(s, code, now.max(0) as u64).ok())
            .unwrap_or(false);
        if !ok {
            let mut guard = state.login_totp_failures.lock().unwrap_or_else(|e| e.into_inner());
            let next = guard.get(&user.id).filter(|(_, exp)| *exp > now).map_or(1, |(a, _)| a.saturating_add(1));
            insert_bounded(&mut guard, user.id, (next, now + 300), now, |v| v.1);
            if next >= 5 {
                return ApiError(
                    StatusCode::TOO_MANY_REQUESTS,
                    "muitas tentativas TOTP inválidas; aguarde alguns minutos".into(),
                )
                .into_response();
            }
            return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "código TOTP inválido", "totp_required": true })))
                .into_response();
        }
        state.login_totp_failures.lock().unwrap_or_else(|e| e.into_inner()).remove(&user.id);
    }

    let raw_token = match issue_user_session(ctx, &user) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let _ = ctx.db.record_audit(&user.email, "auth.login", "session", "", None);
    (StatusCode::OK, Json(json!({ "token": raw_token, "user": user_payload(&ctx.db, &user) }))).into_response()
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

async fn auth_providers(State(ctx): State<Ctx>) -> Result<Json<serde_json::Value>, ApiError> {
    let gh = resolve_oauth_config(&ctx, oauth::Provider::Github)?;
    let gg = resolve_oauth_config(&ctx, oauth::Provider::Google)?;
    let has_users = ctx.db.has_users()?;
    Ok(Json(json!({
        "github": gh.enabled && !gh.client_id.is_empty() && gh.has_client_secret,
        "google": gg.enabled && !gg.client_id.is_empty() && gg.has_client_secret,
        "has_users": has_users,
    })))
}

async fn get_oauth_config(State(ctx): State<Ctx>, headers: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let origin = public_origin(&ctx, &headers);
    let mut list = Vec::with_capacity(2);
    for prov in [oauth::Provider::Github, oauth::Provider::Google] {
        let cfg = resolve_oauth_config(&ctx, prov)?;
        list.push(oauth_config_json(&cfg, &origin));
    }
    Ok(Json(json!({ "providers": list })))
}

#[derive(Deserialize)]
struct OAuthConfigInput {
    enabled: bool,
    client_id: String,
    client_secret: Option<String>,
}

async fn put_oauth_config(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    headers: HeaderMap,
    Path(provider): Path<String>,
    Json(input): Json<OAuthConfigInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let prov = oauth::Provider::parse(&provider).map_err(bad)?;
    let current = resolve_oauth_config(&ctx, prov)?;
    let client_id = input.client_id.trim();
    let new_secret = input.client_secret.as_deref().map(str::trim).filter(|s| !s.is_empty());

    if input.enabled {
        if client_id.is_empty() {
            return Err(bad("client_id é obrigatório para habilitar o provedor OAuth".into()));
        }
        if new_secret.is_none() && !current.has_client_secret {
            return Err(bad("client_secret é obrigatório para habilitar o provedor OAuth".into()));
        }
    }

    let secret_to_save = match new_secret {
        Some(s) => Some(s),
        None if !current.exists_in_db => current.env_secret.as_deref(),
        None => None,
    };
    let saved = ctx.db.upsert_oauth_provider(prov.as_str(), client_id, secret_to_save, input.enabled)?;
    let _ = ctx.db.record_audit(
        &p.actor,
        "oauth.config.update",
        prov.as_str(),
        if saved.enabled { "enabled" } else { "disabled" },
        None,
    );
    let origin = public_origin(&ctx, &headers);
    Ok(Json(json!({
        "provider": saved.provider,
        "enabled": saved.enabled,
        "client_id": saved.client_id,
        "has_client_secret": saved.has_client_secret,
        "callback_url": oauth_callback_url(&origin, prov),
        "from_env": false,
    })))
}

fn redirect_302(url: &str) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, url.to_string())]).into_response()
}

async fn oauth_start(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(provider): Path<String>,
) -> Result<Response, ApiError> {
    let prov = oauth::Provider::parse(&provider).map_err(bad)?;
    let origin = public_origin(&state.ctx, &headers);
    let cfg = resolve_oauth_config(&state.ctx, prov)?;
    if !cfg.enabled || cfg.client_id.is_empty() || !cfg.has_client_secret {
        return Ok(redirect_302(&format!("{origin}/?auth_error=provider_disabled")));
    }

    let state_tok = random_hex(24)?;
    let (code_verifier, code_challenge) =
        oauth::generate_pkce_pair().map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let redirect_uri = oauth_callback_url(&origin, prov);
    let now = now_unix_secs();

    {
        let mut guard = state.pending_oauth_states.lock().unwrap_or_else(|e| e.into_inner());
        insert_bounded(
            &mut guard,
            state_tok.clone(),
            PendingOAuthState {
                provider: prov,
                code_verifier,
                redirect_uri: redirect_uri.clone(),
                origin,
                expires_at: now + 600,
            },
            now,
            |v| v.expires_at,
        );
    }

    let override_auth =
        state.oauth_endpoints_override.as_ref().and_then(|m| m.get(prov.as_str())).map(|ep| ep.auth_url.as_str());
    let auth_url =
        oauth::build_authorize_url(prov, &cfg.client_id, &redirect_uri, &state_tok, &code_challenge, override_auth);
    Ok(redirect_302(&auth_url))
}

fn allow_oauth_bootstrap(has_users: bool, bootstrap_env: Option<&str>, email: &str) -> bool {
    match bootstrap_env.map(str::trim).filter(|s| !s.is_empty()) {
        Some(expected) => expected.eq_ignore_ascii_case(email),
        None => !has_users,
    }
}

#[derive(Deserialize)]
struct OAuthCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn oauth_callback(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(provider): Path<String>,
    Query(q): Query<OAuthCallbackQuery>,
) -> Response {
    let origin = public_origin(&state.ctx, &headers);
    let Ok(prov) = oauth::Provider::parse(&provider) else {
        return redirect_302(&format!("{origin}/?auth_error=oauth_failed"));
    };
    if q.error.as_deref().is_some_and(|e| !e.trim().is_empty()) {
        return redirect_302(&format!("{origin}/?auth_error=oauth_denied"));
    }

    let Some(state_str) = q.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return redirect_302(&format!("{origin}/?auth_error=oauth_failed"));
    };
    let now = now_unix_secs();
    let pending = {
        let mut guard = state.pending_oauth_states.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.remove(state_str)
    };
    let Some(pending) = pending.filter(|p| p.provider == prov && p.expires_at > now) else {
        return redirect_302(&format!("{origin}/?auth_error=oauth_failed"));
    };
    let app_origin = &pending.origin;

    let Some(code) = q.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return redirect_302(&format!("{app_origin}/?auth_error=oauth_failed"));
    };
    let Ok(cfg) = resolve_oauth_config(&state.ctx, prov) else {
        return redirect_302(&format!("{app_origin}/?auth_error=oauth_failed"));
    };
    if !cfg.enabled || cfg.client_id.is_empty() || cfg.client_secret.is_empty() {
        return redirect_302(&format!("{app_origin}/?auth_error=provider_disabled"));
    }

    let ep_override = state.oauth_endpoints_override.as_ref().and_then(|m| m.get(prov.as_str()));
    let profile = match oauth::exchange_and_fetch_profile(
        &state.oauth_http,
        prov,
        &cfg.client_id,
        &cfg.client_secret,
        code,
        &pending.redirect_uri,
        &pending.code_verifier,
        ep_override,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            if err.contains("unverified_email") {
                return redirect_302(&format!("{app_origin}/?auth_error=unverified_email"));
            }
            return redirect_302(&format!("{app_origin}/?auth_error=oauth_failed"));
        }
    };

    if !profile.email_verified {
        return redirect_302(&format!("{app_origin}/?auth_error=unverified_email"));
    }

    let db = &state.ctx.db;
    let found = match db.find_user_by_identity(prov.as_str(), &profile.provider_user_id) {
        Ok(Some(u)) => Some(u),
        Ok(None) => match db.user_by_email(&profile.email) {
            Ok(opt) => opt,
            Err(_) => return redirect_302(&format!("{app_origin}/?auth_error=oauth_failed")),
        },
        Err(_) => return redirect_302(&format!("{app_origin}/?auth_error=oauth_failed")),
    };

    let user = match found {
        Some(u) => u,
        None => {
            let has_users = db.has_users().unwrap_or(true);
            let bootstrap_env =
                state.bootstrap_owner_override.clone().or_else(|| std::env::var("CAIS_BOOTSTRAP_OWNER_EMAIL").ok());
            if allow_oauth_bootstrap(has_users, bootstrap_env.as_deref(), &profile.email) {
                match db.create_user_invited(
                    &profile.email,
                    &profile.name,
                    "owner",
                    "active",
                    profile.avatar_url.as_deref(),
                ) {
                    Ok(u) => {
                        let _ = db.record_audit(&u.email, "auth.oauth_bootstrap", prov.as_str(), "owner", None);
                        u
                    }
                    Err(_) => return redirect_302(&format!("{app_origin}/?auth_error=oauth_failed")),
                }
            } else {
                let _ = db.record_audit(&profile.email, "auth.oauth_denied", prov.as_str(), "not_invited", None);
                return redirect_302(&format!("{app_origin}/?auth_error=not_invited"));
            }
        }
    };

    if db.touch_oauth_login(user.id, Some(&profile.name), profile.avatar_url.as_deref()).is_err()
        || db
            .upsert_user_identity(
                user.id,
                prov.as_str(),
                &profile.provider_user_id,
                &profile.email,
                profile.avatar_url.as_deref(),
            )
            .is_err()
    {
        return redirect_302(&format!("{app_origin}/?auth_error=oauth_failed"));
    }

    if user.totp_enabled {
        let Ok(challenge) = random_hex(24) else {
            return redirect_302(&format!("{app_origin}/?auth_error=oauth_failed"));
        };
        let mut guard = state.pending_2fa_challenges.lock().unwrap_or_else(|e| e.into_inner());
        insert_bounded(
            &mut guard,
            challenge.clone(),
            Pending2faChallenge {
                user_id: user.id,
                provider: prov.as_str().to_string(),
                attempts: 0,
                expires_at: now + 300,
            },
            now,
            |v| v.expires_at,
        );
        return redirect_302(&format!(
            "{app_origin}/#mfa_challenge={challenge}&provider={}&email={}",
            prov.as_str(),
            pct_encode(&user.email)
        ));
    }

    let Ok(ticket) = random_hex(24) else {
        return redirect_302(&format!("{app_origin}/?auth_error=oauth_failed"));
    };
    {
        let mut guard = state.pending_oauth_tickets.lock().unwrap_or_else(|e| e.into_inner());
        insert_bounded(
            &mut guard,
            ticket.clone(),
            PendingOAuthTicket { user_id: user.id, provider: prov.as_str().to_string(), expires_at: now + 60 },
            now,
            |v| v.expires_at,
        );
    }
    redirect_302(&format!("{app_origin}/#oauth_ticket={ticket}"))
}

#[derive(Deserialize)]
struct OAuthExchangeInput {
    ticket: String,
}

async fn oauth_exchange(
    State(state): State<ApiState>,
    Json(input): Json<OAuthExchangeInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ticket = input.ticket.trim();
    if ticket.is_empty() {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "ticket OAuth inválido ou expirado".into()));
    }
    let now = now_unix_secs();
    let entry = {
        let mut guard = state.pending_oauth_tickets.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.remove(ticket)
    };
    let Some(item) = entry.filter(|v| v.expires_at > now) else {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "ticket OAuth inválido ou expirado".into()));
    };
    let Some(user) = state.ctx.db.user_by_id(item.user_id)? else {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "usuário não encontrado".into()));
    };
    let raw_token = issue_user_session(&state.ctx, &user)?;
    let _ = state.ctx.db.record_audit(&user.email, "auth.oauth_login", &item.provider, "session", None);
    Ok(Json(json!({ "token": raw_token, "user": user_payload(&state.ctx.db, &user) })))
}

#[derive(Deserialize)]
struct TwoFactorCompleteInput {
    challenge: String,
    code: String,
}

async fn two_fa_complete(
    State(state): State<ApiState>,
    Json(input): Json<TwoFactorCompleteInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let challenge = input.challenge.trim();
    let code = input.code.trim();
    if challenge.is_empty() || code.is_empty() {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "desafio ou código 2FA inválido".into()));
    }
    let now = now_unix_secs();
    let user_id = {
        let mut guard = state.pending_2fa_challenges.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.get(challenge).map(|v| v.user_id)
    };
    let Some(uid) = user_id else {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "desafio 2FA inválido ou expirado".into()));
    };
    let Some(user) = state.ctx.db.user_by_id(uid)? else {
        state.pending_2fa_challenges.lock().unwrap_or_else(|e| e.into_inner()).remove(challenge);
        return Err(ApiError(StatusCode::UNAUTHORIZED, "usuário não encontrado".into()));
    };

    let (ok, used_recovery_code) = verify_user_totp_or_recovery(&state.ctx.db, &user, code, now)?;
    if !ok {
        let mut guard = state.pending_2fa_challenges.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(challenge) {
            entry.attempts = entry.attempts.saturating_add(1);
            if entry.attempts >= 5 {
                guard.remove(challenge);
                return Err(ApiError(
                    StatusCode::UNAUTHORIZED,
                    "código 2FA inválido; desafio expirado após 5 tentativas".into(),
                ));
            }
        }
        return Err(ApiError(StatusCode::UNAUTHORIZED, "código 2FA inválido".into()));
    }

    let consumed = {
        let mut guard = state.pending_2fa_challenges.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(challenge)
    };
    let Some(item) = consumed.filter(|v| v.expires_at > now) else {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "desafio 2FA inválido ou expirado".into()));
    };

    let raw_token = issue_user_session(&state.ctx, &user)?;
    let detail = if used_recovery_code { "recovery_code" } else { "totp" };
    let _ = state.ctx.db.record_audit(&user.email, "auth.oauth_2fa_login", &item.provider, detail, None);
    Ok(Json(json!({
        "token": raw_token,
        "user": user_payload(&state.ctx.db, &user),
        "used_recovery_code": used_recovery_code,
    })))
}

fn require_totp_session_user(p: &Principal) -> Result<&User, ApiError> {
    if p.is_api_token {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "gerenciamento de 2FA requer sessão interativa (não permitido via API token)".into(),
        ));
    }
    p.user.as_ref().ok_or_else(|| {
        bad("crie um usuário antes de habilitar 2FA TOTP (não disponível para admin-token legado)".into())
    })
}

async fn totp_setup(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_totp_session_user(&p)?;
    if user.totp_enabled {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "2FA TOTP já está habilitado; desative com código válido antes de reconfigurar".into(),
        ));
    }
    let secret = totp::generate_secret_base32().map_err(bad)?;
    ctx.db.set_user_totp_secret(user.id, &secret)?;
    let uri = totp::otpauth_uri("Cais", &user.email, &secret);
    Ok(Json(json!({ "secret": secret, "otpauth_uri": uri })))
}

#[derive(Deserialize)]
struct TotpCodeInput {
    code: String,
}

async fn totp_verify(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<TotpCodeInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_totp_session_user(&p)?;
    if user.totp_enabled {
        return Err(ApiError(StatusCode::CONFLICT, "2FA TOTP já está habilitado".into()));
    }
    let secret = user.totp_secret.as_deref().ok_or_else(|| bad("execute totp/setup primeiro".into()))?;
    let ok = totp::verify_totp(secret, input.code.trim(), now_unix_secs().max(0) as u64).map_err(bad)?;
    if !ok {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "código TOTP inválido".into()));
    }
    ctx.db.enable_user_totp(user.id)?;
    let codes = totp::generate_recovery_codes(8).map_err(bad)?;
    let hashes: Vec<String> = codes.iter().map(|c| totp::hash_recovery_code(c)).collect();
    ctx.db.replace_recovery_codes(user.id, &hashes)?;
    let _ = ctx.db.record_audit(&p.actor, "auth.totp_enable", &user.email, "", None);
    Ok(Json(json!({ "enabled": true, "recovery_codes": codes })))
}

async fn totp_disable(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<TotpCodeInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_totp_session_user(&p)?;
    if !user.totp_enabled {
        return Err(bad("2FA TOTP não está habilitado".into()));
    }
    let (ok, _) = verify_user_totp_or_recovery(&ctx.db, user, &input.code, now_unix_secs())?;
    if !ok {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "código TOTP ou de recuperação inválido".into()));
    }
    ctx.db.disable_user_totp(user.id)?;
    let _ = ctx.db.record_audit(&p.actor, "auth.totp_disable", &user.email, "", None);
    Ok(Json(json!({ "enabled": false })))
}

async fn totp_recovery_regenerate(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<TotpCodeInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_totp_session_user(&p)?;
    if !user.totp_enabled {
        return Err(bad("2FA TOTP precisa estar habilitado para regenerar códigos".into()));
    }
    let secret = user.totp_secret.as_deref().ok_or_else(|| bad("segredo TOTP ausente".into()))?;
    let ok = totp::verify_totp(secret, input.code.trim(), now_unix_secs().max(0) as u64).map_err(bad)?;
    if !ok {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "código TOTP inválido".into()));
    }
    let codes = totp::generate_recovery_codes(8).map_err(bad)?;
    let hashes: Vec<String> = codes.iter().map(|c| totp::hash_recovery_code(c)).collect();
    ctx.db.replace_recovery_codes(user.id, &hashes)?;
    let _ = ctx.db.record_audit(&p.actor, "auth.totp_recovery_regenerate", &user.email, "", None);
    Ok(Json(json!({ "recovery_codes": codes })))
}

fn user_summary_json(u: &User, providers: Vec<String>) -> serde_json::Value {
    let role = rbac::normalize_role(&u.role).unwrap_or("intern");
    json!({
        "id": u.id,
        "email": u.email,
        "name": u.name,
        "role": role,
        "status": u.status,
        "avatar_url": u.avatar_url,
        "providers": providers,
        "totp_enabled": u.totp_enabled,
        "last_login_at": u.last_login_at,
        "created_at": u.created_at,
    })
}

#[derive(Deserialize)]
struct CreateUserInput {
    email: String,
    name: String,
    password: Option<String>,
    role: Option<String>,
}

async fn list_users(State(ctx): State<Ctx>) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let users = ctx.db.users()?;
    let mut prov_map = ctx.db.all_user_providers_map()?;
    let out = users
        .into_iter()
        .map(|u| {
            let provs = prov_map.remove(&u.id).unwrap_or_default();
            user_summary_json(&u, provs)
        })
        .collect();
    Ok(Json(out))
}

async fn create_user(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CreateUserInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let email = input.email.trim().to_ascii_lowercase();
    if !email.contains('@') || email.len() > 200 {
        return Err(bad("email inválido".into()));
    }
    let name = input.name.trim();
    if name.is_empty() {
        return Err(bad("nome é obrigatório".into()));
    }
    let raw_role = input.role.as_deref().unwrap_or("developer");
    let role = rbac::normalize_role(raw_role)
        .ok_or_else(|| bad("cargo inválido (use owner, admin, developer ou intern)".into()))?;
    if !rbac::can_manage_user(&p.role, None, role) {
        return Err(ApiError(StatusCode::FORBIDDEN, "permissão insuficiente para criar usuário com este cargo".into()));
    }
    let map_conflict = |e: rusqlite::Error| match e {
        rusqlite::Error::SqliteFailure(err, _) if err.code == rusqlite::ErrorCode::ConstraintViolation => {
            ApiError(StatusCode::CONFLICT, "email já cadastrado".into())
        }
        other => other.into(),
    };
    let user = match input.password {
        Some(pw) => {
            if pw.len() < 8 {
                return Err(bad("senha deve ter pelo menos 8 caracteres".into()));
            }
            let hash = totp::hash_password(&pw).map_err(bad)?;
            ctx.db.create_user(&email, name, &hash, role).map_err(map_conflict)?
        }
        None => ctx.db.create_user_invited(&email, name, role, "invited", None).map_err(map_conflict)?,
    };
    let _ = ctx.db.record_audit(&p.actor, "user.create", &email, role, None);
    Ok(Json(user_summary_json(&user, Vec::new())))
}

#[derive(Deserialize)]
struct UpdateUserInput {
    role: Option<String>,
    name: Option<String>,
}

async fn update_user(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Json(input): Json<UpdateUserInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let target = ctx.db.user_by_id(id)?.ok_or_else(|| not_found("usuário"))?;
    let next_role = match input.role.as_deref() {
        Some(raw) => Some(
            rbac::normalize_role(raw)
                .ok_or_else(|| bad("cargo inválido (use owner, admin, developer ou intern)".into()))?,
        ),
        None => None,
    };
    if let Some(ref n) = input.name
        && n.trim().is_empty()
    {
        return Err(bad("nome não pode ser vazio".into()));
    }
    let effective_new = next_role.unwrap_or_else(|| rbac::normalize_role(&target.role).unwrap_or("intern"));
    if !rbac::can_manage_user(&p.role, Some(&target.role), effective_new) {
        return Err(ApiError(StatusCode::FORBIDDEN, "permissão insuficiente para alterar este usuário".into()));
    }
    if target.role == "owner" && next_role.is_some_and(|r| r != "owner") && ctx.db.count_owners()? <= 1 {
        return Err(ApiError(StatusCode::CONFLICT, "não é possível rebaixar o último proprietário (owner)".into()));
    }
    let updated = ctx.db.update_user(id, next_role, input.name.as_deref())?.ok_or_else(|| not_found("usuário"))?;
    let providers = ctx.db.providers_for_user(updated.id)?;
    let _ = ctx.db.record_audit(&p.actor, "user.update", &updated.email, &updated.role, None);
    Ok(Json(user_summary_json(&updated, providers)))
}

async fn delete_user(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if p.user.as_ref().is_some_and(|u| u.id == id) {
        return Err(bad("não é possível excluir o próprio usuário autenticado".into()));
    }
    let target = ctx.db.user_by_id(id)?.ok_or_else(|| not_found("usuário"))?;
    if !rbac::can_manage_user(&p.role, Some(&target.role), &target.role) {
        return Err(ApiError(StatusCode::FORBIDDEN, "apenas um proprietário pode excluir outro proprietário".into()));
    }
    if target.role == "owner" && ctx.db.count_owners()? <= 1 {
        return Err(ApiError(StatusCode::CONFLICT, "não é possível excluir o último proprietário (owner)".into()));
    }
    if !ctx.db.delete_user(id)? {
        return Err(not_found("usuário"));
    }
    let _ = ctx.db.record_audit(&p.actor, "user.delete", &target.email, &target.role, None);
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
struct CreateTokenInput {
    name: String,
    scope: Option<String>,
    expires_days: Option<u64>,
}

fn is_admin_caller(p: &Principal) -> bool {
    matches!(rbac::normalize_role(&p.role), Some("owner" | "admin")) && matches!(p.scope.as_str(), "admin" | "write")
}

async fn list_tokens(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
) -> Result<Json<Vec<crate::db::ApiToken>>, ApiError> {
    let uid = p.user.as_ref().map(|u| u.id);
    Ok(Json(ctx.db.api_tokens(if is_admin_caller(&p) { None } else { uid })?))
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
    if !rbac::can_create_token_scope(&p.role, &p.scope, scope) {
        return Err(ApiError(StatusCode::FORBIDDEN, "permissão insuficiente para emitir token com este escopo".into()));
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
    if !is_admin_caller(&p) {
        let Some(ref u) = p.user else {
            return Err(ApiError(StatusCode::FORBIDDEN, "permissão insuficiente".into()));
        };
        let own = ctx.db.api_tokens(Some(u.id))?.into_iter().any(|t| t.id == id);
        if !own {
            if ctx.db.api_tokens(None)?.into_iter().any(|t| t.id == id) {
                return Err(ApiError(StatusCode::FORBIDDEN, "não é permitido remover token de outro usuário".into()));
            }
            return Err(not_found("token"));
        }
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
    if ctx.db.has_active_deployment(id)? {
        return Err(ApiError(StatusCode::CONFLICT, "há um deploy ativo em andamento".into()));
    }
    // Tarefa própria: se o cliente desconectar no meio, o rollback termina (ou desfaz) em vez
    // de ser abandonado com o container antigo parado.
    let task_ctx = ctx.clone();
    let container = tokio::spawn(async move { deploy::rollback_to_deployment(&task_ctx, id, dep_id).await })
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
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
    if !rbac::can_terminal(&principal.role, &principal.scope) {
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

#[derive(Serialize)]
struct AppDomainRow {
    #[serde(flatten)]
    domain: crate::db::AppDomain,
    /// Domínio automático `<app>.<base>`, marcado na listagem em vez de guardado em coluna.
    is_default: bool,
}

/// `<nome>.<base>` quando a base dos domínios automáticos está definida; None quando desligada.
fn auto_app_domain(ctx: &Ctx, app_name: &str) -> Result<Option<String>, ApiError> {
    let base = ctx.db.setting(APPS_BASE_DOMAIN_KEY)?.filter(|b| !b.is_empty());
    Ok(base.map(|b| format!("{app_name}.{b}")))
}

async fn list_app_domains(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<Vec<AppDomainRow>>, ApiError> {
    let app = ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    let auto = auto_app_domain(&ctx, &app.name)?;
    let rows = ctx
        .db
        .app_domains(id)?
        .into_iter()
        .map(|d| {
            let is_default = auto.as_deref() == Some(d.domain.as_str());
            AppDomainRow { domain: d, is_default }
        })
        .collect();
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct TlsAskQuery {
    domain: Option<String>,
}

/// Permissão para o proxy emitir certificado: só domínio cadastrado em app_domains.
async fn tls_ask(State(ctx): State<Ctx>, Query(q): Query<TlsAskQuery>) -> Result<StatusCode, ApiError> {
    let domain =
        q.domain.as_deref().map(str::trim).filter(|d| !d.is_empty()).ok_or_else(|| bad("domain obrigatório".into()))?;
    if !crate::tls::valid_name(domain) {
        return Err(bad("domain inválido".into()));
    }
    if ctx.db.app_domain_exists(domain)? { Ok(StatusCode::OK) } else { Err(not_found("domínio")) }
}

#[derive(Debug, PartialEq, Serialize)]
struct DnsRecord {
    #[serde(rename = "type")]
    kind: &'static str,
    name: String,
    value: String,
}

#[derive(Serialize)]
struct DnsCheck {
    ok: bool,
    found: Vec<String>,
    expected: Vec<DnsRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct TlsCheck {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct DomainCheck {
    domain: String,
    dns: DnsCheck,
    tls: TlsCheck,
}

const DOMAIN_CHECK_DNS_TIMEOUT: Duration = Duration::from_secs(3);
const DOMAIN_CHECK_TLS_TIMEOUT: Duration = Duration::from_secs(5);
const DOMAIN_CHECK_TOTAL_TIMEOUT: Duration = Duration::from_secs(8);

/// Registros que o cliente cria para `domain` apontar ao Cais.
/// simplificação: sufixo de dois níveis por lista curta (`.com.br`, `.co.uk`); fora dela o nome sai com um rótulo a mais, trocar por Public Suffix List se aparecer.
fn expected_records(domain: &str, cname_target: Option<&str>, ips: &[Ipv4Addr]) -> Vec<DnsRecord> {
    const SEGUNDO_NIVEL: &[&str] = &[
        "com", "net", "org", "gov", "edu", "co", "ac", "adv", "art", "blog", "dev", "app", "eco", "emp", "eng", "ind",
        "log", "med", "odo", "psi", "srv", "tur", "tv", "vet", "wiki",
    ];
    let labels: Vec<&str> = domain.split('.').collect();
    let zone = match labels.as_slice() {
        [.., sl, tl] if labels.len() >= 3 && tl.len() == 2 && SEGUNDO_NIVEL.contains(sl) => 3,
        _ => 2,
    };
    if labels.len() <= zone {
        return ips.iter().map(|ip| DnsRecord { kind: "A", name: "@".into(), value: ip.to_string() }).collect();
    }
    let name = labels[..labels.len() - zone].join(".");
    let mut out = Vec::new();
    if let Some(target) = cname_target {
        out.push(DnsRecord { kind: "CNAME", name: name.clone(), value: target.into() });
    }
    out.extend(ips.iter().map(|ip| DnsRecord { kind: "A", name: name.clone(), value: ip.to_string() }));
    out
}

/// Só IPv4: o registro A da checagem é IPv4.
async fn resolve_ipv4(host: &str) -> Result<Vec<Ipv4Addr>, String> {
    let addrs = tokio::net::lookup_host((host, 443)).await.map_err(|e| format!("falha ao resolver {host}: {e}"))?;
    let mut ips: Vec<Ipv4Addr> = addrs
        .filter_map(|a| match a.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect();
    ips.sort();
    ips.dedup();
    if ips.is_empty() {
        return Err(format!("{host} não tem registro A (IPv4)"));
    }
    Ok(ips)
}

async fn resolve_ipv4_within(host: &str) -> Result<Vec<Ipv4Addr>, String> {
    tokio::time::timeout(DOMAIN_CHECK_DNS_TIMEOUT, resolve_ipv4(host))
        .await
        .unwrap_or_else(|_| Err(format!("tempo esgotado ao resolver {host}")))
}

async fn check_dns(domain: &str, hook: Option<&str>, cname_target: Option<&str>) -> DnsCheck {
    let Some(hook) = hook else {
        return DnsCheck {
            ok: false,
            found: vec![],
            expected: vec![],
            error: Some("domínio público do Cais não configurado: defina hook_domain em Configurações".into()),
        };
    };
    let (expected_ips, found) = tokio::join!(resolve_ipv4_within(hook), resolve_ipv4_within(domain));
    let mut errors = Vec::new();
    let expected_ips = expected_ips.unwrap_or_else(|e| {
        errors.push(e);
        vec![]
    });
    let found_ips = found.unwrap_or_else(|e| {
        errors.push(e);
        vec![]
    });
    let ok = expected_ips.iter().any(|ip| found_ips.contains(ip));
    if !ok && errors.is_empty() {
        errors.push("o domínio não aponta para o IP do Cais".into());
    }
    DnsCheck {
        ok,
        found: found_ips.iter().map(|ip| ip.to_string()).collect(),
        expected: expected_records(domain, cname_target, &expected_ips),
        error: (!errors.is_empty()).then(|| errors.join("; ")),
    }
}

async fn check_tls(domain: &str) -> TlsCheck {
    // Qualquer status serve: o que interessa é o handshake TLS passar. Sem seguir redirect.
    let res: Result<(), String> = async {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(DOMAIN_CHECK_TLS_TIMEOUT)
            .build()
            .map_err(|e| e.to_string())?;
        client.get(format!("https://{domain}/")).send().await.map_err(|e| e.to_string())?;
        Ok(())
    }
    .await;
    match res {
        Ok(()) => TlsCheck { ok: true, error: None },
        Err(e) => TlsCheck { ok: false, error: Some(e) },
    }
}

async fn check_app_domain(
    State(ctx): State<Ctx>,
    Path((id, item_id)): Path<(i64, i64)>,
) -> Result<Json<DomainCheck>, ApiError> {
    let app = ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    let item = ctx.db.app_domains(id)?.into_iter().find(|d| d.id == item_id).ok_or_else(|| not_found("domínio"))?;
    let hook = ctx.db.setting(HOOK_DOMAIN_KEY)?.filter(|h| !h.is_empty());
    // O CNAME aponta ao domínio automático do app; para o próprio domínio automático, ao hook_domain.
    let cname_target =
        auto_app_domain(&ctx, &app.name)?.filter(|t| !t.eq_ignore_ascii_case(&item.domain)).or(hook.clone());
    // HTTPS só depois do DNS: fora do IP do Cais o resultado não diz nada, e conectar no endereço
    // que o domínio escolher daria a quem edita domínios uma sonda da rede interna.
    let work = async {
        let dns = check_dns(&item.domain, hook.as_deref(), cname_target.as_deref()).await;
        let tls = if dns.ok { check_tls(&item.domain).await } else { TlsCheck { ok: false, error: None } };
        (dns, tls)
    };
    let (dns, tls) = tokio::time::timeout(DOMAIN_CHECK_TOTAL_TIMEOUT, work).await.unwrap_or_else(|_| {
        let msg = "tempo esgotado na checagem".to_string();
        (
            DnsCheck { ok: false, found: vec![], expected: vec![], error: Some(msg.clone()) },
            TlsCheck { ok: false, error: Some(msg) },
        )
    });
    Ok(Json(DomainCheck { domain: item.domain, dns, tls }))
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
    #[serde(default)]
    exclusive: bool,
}

/// O volume como o painel o vê: o vínculo mais o que o usuário precisa saber antes de confiar
/// nele (se é anterior ao isolamento por app e com quem divide os dados).
#[derive(Serialize)]
struct VolumeView {
    #[serde(flatten)]
    volume: crate::db::AppVolume,
    legacy: bool,
    shared_with: Vec<String>,
}

fn view_volume(db: &Db, volume: crate::db::AppVolume) -> Result<VolumeView, ApiError> {
    let shared_with = db.volume_sharers(&volume.docker_name, volume.app_id)?;
    Ok(VolumeView { legacy: deploy::is_legacy_volume(&volume), shared_with, volume })
}

async fn list_volumes(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<Vec<VolumeView>>, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    ctx.db.app_volumes(id)?.into_iter().map(|v| view_volume(&ctx.db, v)).collect::<Result<Vec<_>, _>>().map(Json)
}

async fn create_volume(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
    Json(input): Json<VolumeInput>,
) -> Result<Json<VolumeView>, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    deploy::validate_volume_name(input.name.trim()).map_err(bad)?;
    deploy::validate_container_path(input.container_path.trim()).map_err(bad)?;
    let volume = ctx
        .db
        .create_volume(id, input.name.trim(), input.container_path.trim(), input.read_only, input.exclusive)?
        .ok_or_else(|| {
            ApiError(StatusCode::CONFLICT, "este app já tem um volume com esse nome ou nesse caminho".into())
        })?;
    Ok(Json(view_volume(&ctx.db, volume)?))
}

/// Remove só o vínculo: os dados continuam no Docker e passam a aparecer nos volumes órfãos.
async fn delete_volume(
    State(ctx): State<Ctx>,
    Path((id, item_id)): Path<(i64, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_volume(id, item_id)? {
        return Err(not_found("volume"));
    }
    Ok(Json(json!({ "deleted": true })))
}

/// `docker volume rm` sem `-f`: o Docker recusa volume em uso, e é essa recusa que protege os
/// dados de um app no ar. Volume que já não existe conta como apagado.
async fn remove_docker_volume(ctx: &Ctx, docker_name: &str) -> Result<(), ApiError> {
    deploy::validate_docker_volume_ref(docker_name).map_err(bad)?;
    match deploy::docker_output(ctx, &["volume", "rm", docker_name]).await {
        Ok(_) => Ok(()),
        Err(e) if e.to_ascii_lowercase().contains("no such volume") => Ok(()),
        Err(e) if e.to_ascii_lowercase().contains("in use") => Err(ApiError(
            StatusCode::CONFLICT,
            // Parar o app não basta: container parado também segura o volume no Docker.
            "o volume está montado no container do app. Remova o vínculo, faça um deploy e apague o volume em \"Volumes sem app\""
                .into(),
        )),
        Err(e) => Err(ApiError(StatusCode::BAD_GATEWAY, format!("o Docker não apagou o volume: {e}"))),
    }
}

/// Remove o vínculo E apaga os dados. Rota própria (e não `?purge=`) para o RBAC por caminho
/// deixá-la só com dono e admin: quem pode editar o app não pode destruir o disco dele.
async fn purge_volume(
    State(ctx): State<Ctx>,
    Path((id, item_id)): Path<(i64, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let volume = ctx.db.volume(item_id)?.filter(|v| v.app_id == id).ok_or_else(|| not_found("volume"))?;
    // Nome legado é global no Docker: nada prova que aqueles dados são deste app.
    if deploy::is_legacy_volume(&volume) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "volume com nome legado: remova só o vínculo e apague os dados direto no Docker".into(),
        ));
    }
    let sharers = ctx.db.volume_sharers(&volume.docker_name, id)?;
    if !sharers.is_empty() {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("os dados deste volume também são usados por: {}. Remova só o vínculo.", sharers.join(", ")),
        ));
    }
    // Vínculo que nunca teve volume criado não tem dados seus: um volume com esse nome sobrou
    // de outro app e só sai por "Volumes sem app".
    if volume.provisioned {
        remove_docker_volume(&ctx, &volume.docker_name).await?;
    }
    ctx.db.delete_volume(id, item_id)?;
    Ok(Json(json!({ "deleted": true, "purged": volume.provisioned })))
}

#[derive(Serialize, Debug, PartialEq)]
struct OrphanVolume {
    name: String,
    /// App que criou o volume (rótulo `cais.app`); pode já não existir.
    app: String,
}

/// Volumes criados pelo cais que nenhum app referencia mais. `listing` é a saída de
/// `docker volume ls --format '{{.Name}}\t{{.Label "cais.app"}}'`.
fn orphan_volumes(listing: &str, linked: &std::collections::HashSet<String>) -> Vec<OrphanVolume> {
    listing
        .lines()
        .filter_map(|line| {
            let (name, app) = line.split_once('\t').unwrap_or((line, ""));
            let name = name.trim();
            (deploy::validate_docker_volume_ref(name).is_ok() && !linked.contains(name))
                .then(|| OrphanVolume { name: name.to_string(), app: app.trim().to_string() })
        })
        .collect()
}

async fn load_orphan_volumes(ctx: &Ctx) -> Result<Vec<OrphanVolume>, ApiError> {
    let filter = format!("label={}", deploy::VOLUME_LABEL);
    let listing = deploy::docker_output(
        ctx,
        &["volume", "ls", "--filter", &filter, "--format", "{{.Name}}\t{{.Label \"cais.app\"}}"],
    )
    .await
    .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("não consegui listar os volumes do Docker: {e}")))?;
    Ok(orphan_volumes(&listing, &ctx.db.volume_docker_names()?))
}

async fn list_orphan_volumes(State(ctx): State<Ctx>) -> Result<Json<Vec<OrphanVolume>>, ApiError> {
    load_orphan_volumes(&ctx).await.map(Json)
}

/// Só apaga o que a listagem acabou de classificar como órfão: o nome da URL nunca chega ao
/// Docker sem passar por ela, então esta rota não serve para apagar o volume de outro recurso.
async fn delete_orphan_volume(
    State(ctx): State<Ctx>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !load_orphan_volumes(&ctx).await?.iter().any(|o| o.name == name) {
        return Err(not_found("volume órfão"));
    }
    remove_docker_volume(&ctx, &name).await?;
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatabaseQueryInput {
    sql: String,
}

/// Roda SQL no banco e devolve a saída. Mesmo nível de permissão do restore (SQL arbitrário).
async fn query_database(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Json(input): Json<DatabaseQueryInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let output = databases::run_sql(&ctx, id, &input.sql).await.map_err(bad)?;
    // O SQL não vai para a auditoria: pode carregar segredo.
    let _ = ctx.db.record_audit(&p.actor, "database.query", &format!("db:{id}"), "", None);
    Ok(Json(json!({ "output": output })))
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
            let _ = ctx.db.create_volume(app.id, &format!("vol-{idx}"), cpath, false, false);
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
    // Tarefa própria: a restauração para apps e precisa chegar ao fim para religá-los, mesmo
    // que o cliente desista de esperar.
    let task_ctx = ctx.clone();
    let msg = tokio::spawn(async move { backups::restore_run(&task_ctx, id).await })
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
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

// ---------- Integrações (Cloudflare Suite, Secrets/KeyHybrid, GitHub App, Tailscale, Nodes & MCP) ----------

fn cf_client_from_cfg(cfg: &serde_json::Value) -> Result<cloudflare::CloudflareClient, ApiError> {
    let token = cfg.get("token").and_then(|v| v.as_str()).ok_or_else(|| bad("token Cloudflare ausente".into()))?;
    match cfg.get("api_base").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        Some(base) => cloudflare::CloudflareClient::with_base(token, base).map_err(bad),
        None => cloudflare::CloudflareClient::new(token).map_err(bad),
    }
}

fn cf_client_from_db(
    db: &Db,
) -> Result<(crate::db::Integration, serde_json::Value, serde_json::Value, cloudflare::CloudflareClient), ApiError> {
    let integ = db
        .integration_by_kind("cloudflare")?
        .filter(|i| i.enabled)
        .ok_or_else(|| bad("integração Cloudflare não está conectada".into()))?;
    let cfg: serde_json::Value = serde_json::from_str(&integ.config_json).unwrap_or_else(|_| json!({}));
    let state: serde_json::Value = serde_json::from_str(&integ.state_json).unwrap_or_else(|_| json!({}));
    let client = cf_client_from_cfg(&cfg)?;
    Ok((integ, cfg, state, client))
}

fn mask_integration(i: crate::db::Integration) -> serde_json::Value {
    let state: serde_json::Value = serde_json::from_str(&i.state_json).unwrap_or_else(|_| json!({}));
    json!({
        "id": i.id,
        "kind": i.kind,
        "name": i.name,
        "enabled": i.enabled,
        "state_json": i.state_json,
        "state": state,
        "created_at": i.created_at,
        "updated_at": i.updated_at,
    })
}

async fn list_integrations(State(ctx): State<Ctx>) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let list = ctx.db.integrations()?.into_iter().map(mask_integration).collect();
    Ok(Json(list))
}

async fn cloudflare_template_url() -> Json<serde_json::Value> {
    Json(json!({ "url": cloudflare::api_token_template_url("Cais PaaS") }))
}

#[derive(Deserialize)]
struct CfConnectInput {
    token: String,
    name: Option<String>,
    api_base: Option<String>,
}

fn validate_optional_api_base(raw: Option<&str>, prod_default_prefix: &str) -> Result<Option<String>, ApiError> {
    let Some(base) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let ok = same_api_origin(base, prod_default_prefix) || (cfg!(test) && is_loopback_http(base));
    if !ok {
        return Err(bad("api_base inválido".into()));
    }
    Ok(Some(base.trim_end_matches('/').to_string()))
}

/// Mesmo esquema, host e porta do padrão, sem usuário/senha. Comparar por prefixo deixava passar
/// `https://api.github.com@outro-host` e `https://api.github.com.outro-host`.
fn same_api_origin(raw: &str, expected: &str) -> bool {
    match (reqwest::Url::parse(raw), reqwest::Url::parse(expected)) {
        (Ok(u), Ok(e)) => {
            u.username().is_empty()
                && u.password().is_none()
                && u.scheme() == e.scheme()
                && u.host_str() == e.host_str()
                && u.port_or_known_default() == e.port_or_known_default()
        }
        _ => false,
    }
}

fn is_loopback_http(raw: &str) -> bool {
    reqwest::Url::parse(raw).is_ok_and(|u| {
        u.scheme() == "http"
            && u.username().is_empty()
            && u.password().is_none()
            && matches!(u.host_str(), Some("127.0.0.1" | "localhost"))
    })
}

async fn cloudflare_connect(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CfConnectInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = input.token.trim();
    if token.is_empty() {
        return Err(bad("informe o API Token da Cloudflare".into()));
    }
    let api_base = validate_optional_api_base(input.api_base.as_deref(), "https://api.cloudflare.com")?;
    let cfg = json!({ "token": token, "api_base": api_base });
    let cf = cf_client_from_cfg(&cfg)?;
    let discovery = cf.verify_and_discover().await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;

    let mut zone_rows = Vec::with_capacity(discovery.zones.len());
    for z in &discovery.zones {
        let count = cf.list_records(&z.id, None).await.map(|r| r.len() as u32).unwrap_or(0);
        zone_rows.push(CloudflareZoneCache {
            zone_id: z.id.clone(),
            account_id: z.account_id.clone(),
            name: z.name.clone(),
            plan: z.plan.clone(),
            record_count: count,
            synced_at: String::new(),
        });
    }
    ctx.db.replace_cloudflare_zones(&zone_rows)?;
    let primary_acc =
        discovery.accounts.first().map(|a| a.id.clone()).or_else(|| zone_rows.first().map(|z| z.account_id.clone()));
    let state = json!({
        "token_status": discovery.token_status,
        "account_id": primary_acc,
        "accounts": discovery.accounts,
        "warnings": discovery.warnings,
        "zones_count": zone_rows.len(),
        "dns_limit": cloudflare::CF_FREE_DNS_LIMIT,
        "upload_limit_mb": cloudflare::CF_FREE_UPLOAD_LIMIT_MB,
    });
    let name = input.name.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("Cloudflare");
    let saved = ctx.db.upsert_integration("cloudflare", name, &cfg.to_string(), &state.to_string(), true)?;
    ctx.db.set_setting("cloudflare_token", token)?;
    let _ = ctx.db.record_audit(&p.actor, "integration.cloudflare.connect", name, "", None);
    let mut out = mask_integration(saved);
    out["zones"] = json!(ctx.db.cloudflare_zones()?);
    Ok(Json(out))
}

#[derive(Deserialize)]
struct ZonesQuery {
    refresh: Option<bool>,
}

async fn cloudflare_zones(
    State(ctx): State<Ctx>,
    Query(q): Query<ZonesQuery>,
) -> Result<Json<Vec<CloudflareZoneCache>>, ApiError> {
    if q.refresh.unwrap_or(false)
        && let Ok((_, _, _, cf)) = cf_client_from_db(&ctx.db)
        && let Ok(discovery) = cf.verify_and_discover().await
    {
        let mut rows = Vec::with_capacity(discovery.zones.len());
        for z in &discovery.zones {
            let count = cf.list_records(&z.id, None).await.map(|r| r.len() as u32).unwrap_or(0);
            rows.push(CloudflareZoneCache {
                zone_id: z.id.clone(),
                account_id: z.account_id.clone(),
                name: z.name.clone(),
                plan: z.plan.clone(),
                record_count: count,
                synced_at: String::new(),
            });
        }
        let _ = ctx.db.replace_cloudflare_zones(&rows);
    }
    Ok(Json(ctx.db.cloudflare_zones()?))
}

fn resolve_cf_account(
    ctx_db: &Db,
    state: &serde_json::Value,
    requested: Option<&str>,
    zone_id: Option<&str>,
) -> Result<String, ApiError> {
    if let Some(acc) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(acc.to_string());
    }
    if let Some(zid) = zone_id
        && let Ok(zones) = ctx_db.cloudflare_zones()
        && let Some(z) = zones.into_iter().find(|z| z.zone_id == zid && !z.account_id.is_empty())
    {
        return Ok(z.account_id);
    }
    if let Some(acc) = state.get("account_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        return Ok(acc.to_string());
    }
    Err(bad("account_id Cloudflare não identificado; informe account_id ou selecione uma zona".into()))
}

fn resolve_cf_zone(db: &Db, requested_zone_id: Option<&str>) -> Result<CloudflareZoneCache, ApiError> {
    let zones = db.cloudflare_zones()?;
    if let Some(zid) = requested_zone_id.map(str::trim).filter(|s| !s.is_empty()) {
        zones
            .into_iter()
            .find(|z| z.zone_id == zid)
            .ok_or_else(|| bad(format!("zona Cloudflare '{zid}' não encontrada")))
    } else {
        zones.into_iter().next().ok_or_else(|| bad("nenhuma zona Cloudflare disponível".into()))
    }
}

fn merge_trusted_proxies(db: &Db, cidrs: &[&str]) -> Result<(), ApiError> {
    let cur = db.setting(TRUSTED_PROXIES_KEY)?.unwrap_or_default();
    let mut items: Vec<String> = cur.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect();
    for cidr in cidrs {
        if !items.iter().any(|x| x == cidr) {
            items.push((*cidr).to_string());
        }
    }
    db.set_setting(TRUSTED_PROXIES_KEY, &items.join(","))?;
    Ok(())
}

#[derive(Deserialize)]
struct CfTunnelInput {
    zone_id: Option<String>,
    account_id: Option<String>,
    name: Option<String>,
}

async fn cloudflare_tunnel_setup(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CfTunnelInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (integ, mut cfg, mut state, cf) = cf_client_from_db(&ctx.db)?;
    let account_id = resolve_cf_account(&ctx.db, &state, input.account_id.as_deref(), input.zone_id.as_deref())?;
    let t_name = input.name.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("cais-tunnel");
    let tunnel = cf.create_tunnel(&account_id, t_name).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;

    let mut hostnames = Vec::new();
    for app in ctx.db.apps()? {
        if let Some(d) = app.domain {
            hostnames.push(d);
        }
        for ad in ctx.db.app_domains(app.id)? {
            hostnames.push(ad.domain);
        }
    }
    if hostnames.is_empty()
        && let Ok(z) = resolve_cf_zone(&ctx.db, input.zone_id.as_deref())
    {
        hostnames.push(format!("*.{}", z.name));
    }
    let proxy_port: u16 =
        std::env::var("CAIS_PROXY_HTTP").ok().and_then(|s| s.rsplit(':').next()?.parse().ok()).unwrap_or(80);
    cf.update_tunnel_ingress(&account_id, &tunnel.id, proxy_port, &hostnames)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;

    merge_trusted_proxies(&ctx.db, cloudflare::CLOUDFLARE_TRUSTED_CIDRS)?;
    let cname_target = format!("{}.cfargotunnel.com", tunnel.id);

    let mut cloudflared_image = "cloudflare/cloudflared:latest".to_string();
    if let Some(ref tun_tok) = tunnel.token {
        cfg["tunnel_token"] = json!(tun_tok);
        let spec = cloudflare::CloudflareClient::cloudflared_container_spec(tun_tok);
        cloudflared_image = spec.image;
        // Só inicia o sidecar automaticamente se docker estiver configurado explicitamente ou em produção.
        if !cfg!(test) {
            let env_path = ctx.data_dir.join("cloudflared.env");
            let mut env_content = String::new();
            for (k, v) in &spec.env {
                env_content.push_str(&format!("{k}={}\n", v.expose()));
            }
            if deploy::write_env_file(&env_path, &env_content).await.is_ok() {
                let _ = deploy::docker_output(&ctx, &["rm", "-f", "cais-cloudflared"]).await;
                let mut args = vec![
                    "run".to_string(),
                    "-d".into(),
                    "--name".into(),
                    "cais-cloudflared".into(),
                    "--restart".into(),
                    "unless-stopped".into(),
                    "--network".into(),
                    "host".into(),
                    "--env-file".into(),
                    env_path.to_string_lossy().into_owned(),
                    cloudflared_image.clone(),
                ];
                args.extend(spec.args);
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let _ = deploy::docker_output(&ctx, &refs).await;
                let _ = tokio::fs::remove_file(&env_path).await;
            }
        }
    }

    state["account_id"] = json!(account_id);
    state["tunnel_id"] = json!(tunnel.id);
    state["tunnel_name"] = json!(tunnel.name);
    state["cname_target"] = json!(cname_target);
    state["has_tunnel"] = json!(true);
    let _ = ctx.db.upsert_integration("cloudflare", &integ.name, &cfg.to_string(), &state.to_string(), true)?;
    let _ = ctx.db.record_audit(&p.actor, "integration.cloudflare.tunnel", &tunnel.id, "", None);

    Ok(Json(json!({
        "ok": true,
        "tunnel_id": tunnel.id,
        "tunnel_name": tunnel.name,
        "cname_target": cname_target,
        "cloudflared_image": cloudflared_image,
        "upload_limit_mb": cloudflare::CF_FREE_UPLOAD_LIMIT_MB,
        "idle_timeout_secs": cloudflare::CF_IDLE_TIMEOUT_SECS,
        "message": format!("Cloudflare Tunnel ativo ({cname_target}). Atenção: plano Free limita uploads a 100 MB (413)."),
    })))
}

#[derive(Deserialize)]
struct CfR2Input {
    bucket: String,
    account_id: Option<String>,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
}

async fn cloudflare_r2_setup(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CfR2Input>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let bucket = input.bucket.trim();
    if bucket.is_empty()
        || bucket.len() > 63
        || !bucket.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(bad("nome do bucket R2 inválido (use [a-z0-9-])".into()));
    }
    let (integ, cfg, mut state, cf) = cf_client_from_db(&ctx.db)?;
    let account_id = resolve_cf_account(&ctx.db, &state, input.account_id.as_deref(), None)?;
    cf.create_r2_bucket(&account_id, bucket).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let endpoint = cloudflare::r2_s3_endpoint(&account_id);

    if let (Some(ak), Some(sk)) = (
        input.access_key_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        input.secret_access_key.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        let target_name = format!("r2-{bucket}");
        let _ = ctx.db.create_backup_target(&target_name, "r2", Some(&endpoint), "auto", bucket, "", ak, sk);
    }

    state["account_id"] = json!(account_id);
    state["r2_bucket"] = json!(bucket);
    state["r2_endpoint"] = json!(endpoint);
    let _ = ctx.db.upsert_integration("cloudflare", &integ.name, &cfg.to_string(), &state.to_string(), true)?;
    let _ = ctx.db.record_audit(&p.actor, "integration.cloudflare.r2", bucket, "", None);

    Ok(Json(json!({
        "ok": true,
        "bucket": bucket,
        "endpoint": endpoint,
        "free_gb": 10,
        "message": format!("Bucket R2 '{bucket}' pronto em {endpoint} (10 GB grátis, egress $0). Configure alerta de billing no painel Cloudflare."),
    })))
}

#[derive(Deserialize)]
struct CfOriginCaInput {
    #[allow(dead_code)]
    zone_id: Option<String>,
    domains: Vec<String>,
}

async fn cloudflare_origin_ca(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CfOriginCaInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if input.domains.is_empty() {
        return Err(bad("informe ao menos um domínio para Origin CA".into()));
    }
    let mut clean_domains = Vec::with_capacity(input.domains.len());
    for raw in &input.domains {
        let d = raw.trim().to_ascii_lowercase();
        if !crate::tls::valid_name_or_wildcard(&d) {
            return Err(bad(format!("domínio inválido para Origin CA: {d}")));
        }
        clean_domains.push(d);
    }
    let (integ, cfg, mut state, cf) = cf_client_from_db(&ctx.db)?;
    let issued = cf.issue_origin_ca(&clean_domains).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let combined_pem = format!("{}\n{}", issued.certificate_pem.trim(), issued.private_key_pem.trim());
    let not_after = now_unix_secs().max(0) as u64 + 5475 * 86_400;
    for d in &clean_domains {
        ctx.db.upsert_ssl_certificate(d, &combined_pem, not_after)?;
    }

    state["origin_ca_domains"] = json!(clean_domains);
    state["origin_ca_expires_on"] = json!(issued.expires_on);
    let _ = ctx.db.upsert_integration("cloudflare", &integ.name, &cfg.to_string(), &state.to_string(), true)?;
    let _ = ctx.db.record_audit(&p.actor, "integration.cloudflare.origin_ca", &clean_domains.join(","), "", None);

    Ok(Json(json!({
        "ok": true,
        "id": issued.id,
        "domains": clean_domains,
        "expires_on": issued.expires_on,
        "message": format!("Origin CA (15 anos) emitido e instalado no Cais para {} domínio(s)", clean_domains.len()),
    })))
}

#[derive(Deserialize)]
struct CfAccessToggleInput {
    enabled: bool,
    domain: String,
    zone_id: Option<String>,
    name: Option<String>,
    #[serde(default)]
    allowed_emails: Vec<String>,
}

async fn cloudflare_access_toggle(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CfAccessToggleInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = input.domain.trim().to_ascii_lowercase();
    if domain.is_empty() {
        return Err(bad("informe o domínio para Cloudflare Zero Trust Access".into()));
    }
    let (integ, cfg, mut state, cf) = cf_client_from_db(&ctx.db)?;
    let account_id = resolve_cf_account(&ctx.db, &state, None, input.zone_id.as_deref())?;

    if !state.get("access_apps").is_some_and(serde_json::Value::is_object) {
        state["access_apps"] = json!({});
    }
    if input.enabled {
        let mut allowed: Vec<String> =
            input.allowed_emails.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        if allowed.is_empty() {
            allowed = ctx.db.users()?.into_iter().map(|u| u.email).collect();
        }
        if allowed.is_empty() {
            return Err(bad(
                "informe allowed_emails ou cadastre ao menos um usuário no Cais antes de ativar o Cloudflare Access"
                    .into(),
            ));
        }
        let app_name = input.name.as_deref().unwrap_or(&domain);
        let created = cf
            .create_access_app_with_policy(&account_id, &domain, app_name, &allowed)
            .await
            .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
        if !created.aud.is_empty() && ctx.db.setting("cf_access_aud")?.unwrap_or_default().is_empty() {
            let _ = ctx.db.set_setting("cf_access_aud", &created.aud);
        }
        state["access_apps"][&domain] = json!({ "id": created.id, "aud": created.aud });
        let _ = ctx.db.upsert_integration("cloudflare", &integ.name, &cfg.to_string(), &state.to_string(), true)?;
        let _ = ctx.db.record_audit(&p.actor, "integration.cloudflare.access.enable", &domain, "", None);
        Ok(Json(json!({
            "ok": true,
            "enabled": true,
            "domain": domain,
            "access_app_id": created.id,
            "aud": created.aud,
            "message": format!("Cloudflare Access ativado para {domain} (até 50 usuários grátis)"),
        })))
    } else {
        if let Some(access_id) =
            state["access_apps"].get(&domain).and_then(|v| v.get("id")).and_then(|v| v.as_str()).map(str::to_string)
        {
            cf.delete_access_app(&account_id, &access_id).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
            if let Some(obj) = state["access_apps"].as_object_mut() {
                obj.remove(&domain);
            }
            let _ = ctx.db.upsert_integration("cloudflare", &integ.name, &cfg.to_string(), &state.to_string(), true)?;
        }
        let _ = ctx.db.record_audit(&p.actor, "integration.cloudflare.access.disable", &domain, "", None);
        Ok(Json(json!({
            "ok": true,
            "enabled": false,
            "domain": domain,
            "message": format!("Cloudflare Access desativado para {domain}"),
        })))
    }
}

#[derive(Deserialize)]
struct CfDnsSyncInput {
    zone_id: Option<String>,
    domain: Option<String>,
    content: Option<String>,
    proxied: Option<bool>,
}

async fn cloudflare_dns_sync(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<CfDnsSyncInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, _, state, cf) = cf_client_from_db(&ctx.db)?;
    let zone = resolve_cf_zone(&ctx.db, input.zone_id.as_deref())?;
    let proxied = input.proxied.unwrap_or(true);
    let cname_target = state.get("cname_target").and_then(|v| v.as_str()).map(str::to_string);
    let mut synced = Vec::new();

    let mut targets: Vec<(Option<i64>, String)> = Vec::new();
    if let Some(d) = input.domain.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        targets.push((None, d.to_ascii_lowercase()));
    } else {
        for app in ctx.db.apps()? {
            if let Some(d) = app.domain
                && (d == zone.name || d.ends_with(&format!(".{}", zone.name)))
            {
                targets.push((Some(app.id), d));
            }
        }
    }

    if !targets.is_empty() {
        let (rtype, target_content) = if let Some(c) = input.content.as_deref().filter(|s| !s.is_empty()) {
            ("A", c.to_string())
        } else if let Some(ref cname) = cname_target {
            ("CNAME", cname.clone())
        } else {
            return Err(bad(
                "configure o Cloudflare Tunnel ou informe 'content' (IP público) para sincronizar DNS".into()
            ));
        };
        for (app_id, dom) in targets {
            let rec = cf
                .ensure_record(&zone.zone_id, rtype, &dom, &target_content, proxied)
                .await
                .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
            ctx.db.upsert_cloudflare_dns_record(
                &zone.zone_id,
                &rec.id,
                app_id,
                None,
                &rec.rtype,
                &rec.name,
                &rec.content,
                rec.proxied,
            )?;
            synced.push(rec);
        }
    }
    cf.purge_cache(&zone.zone_id, None).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let total_records = cf.list_records(&zone.zone_id, None).await.map(|r| r.len() as u32).unwrap_or(zone.record_count);
    let mut zones = ctx.db.cloudflare_zones()?;
    if let Some(z) = zones.iter_mut().find(|z| z.zone_id == zone.zone_id) {
        z.record_count = total_records;
    }
    ctx.db.replace_cloudflare_zones(&zones)?;
    let _ = ctx.db.record_audit(&p.actor, "integration.cloudflare.dns_sync", &zone.name, "", None);

    Ok(Json(json!({
        "ok": true,
        "zone": zone.name,
        "record_count": total_records,
        "synced_records": synced,
        "message": format!("DNS sincronizado e cache purgado na zona {} ({total_records}/{} registros)", zone.name, cloudflare::CF_FREE_DNS_LIMIT),
    })))
}

async fn delete_cloudflare(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Ok((_, _, state, cf)) = cf_client_from_db(&ctx.db)
        && let (Some(acc_id), Some(tun_id)) = (
            state.get("account_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()),
            state.get("tunnel_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()),
        )
    {
        let _ = cf.delete_tunnel(acc_id, tun_id).await;
    }
    let deleted = ctx.db.delete_integrations_by_kind("cloudflare")?;
    let _ = ctx.db.set_setting("cloudflare_token", "");
    let _ = ctx.db.record_audit(&p.actor, "integration.cloudflare.disconnect", "cloudflare", "", None);
    Ok(Json(json!({ "deleted": deleted > 0 })))
}

// ---- Secrets Providers & KeyHybrid ----

#[derive(Serialize)]
struct SecretProviderView {
    id: i64,
    name: String,
    kind: String,
    enabled: bool,
    capabilities: Option<crate::secrets::ProviderCapabilities>,
    created_at: String,
}

fn mask_secret_provider(row: crate::db::SecretProviderRow) -> SecretProviderView {
    let capabilities = ProviderKind::parse(&row.kind)
        .ok()
        .and_then(|k| build_provider(&row.id.to_string(), k, &row.config_json).ok())
        .map(|p| {
            let _ = (p.id(), p.kind());
            p.capabilities()
        });
    SecretProviderView {
        id: row.id,
        name: row.name,
        kind: row.kind,
        enabled: row.enabled,
        capabilities,
        created_at: row.created_at,
    }
}

fn normalize_provider_config(kind: ProviderKind, mut cfg: serde_json::Value) -> Result<String, ApiError> {
    if let Some(obj) = cfg.as_object_mut() {
        let url_val =
            obj.get("url").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        if let Some(u) = url_val {
            match kind {
                ProviderKind::Infisical | ProviderKind::Doppler => {
                    obj.entry("api_base".to_string()).or_insert_with(|| json!(u));
                }
                _ => {
                    obj.entry("endpoint".to_string()).or_insert_with(|| json!(u));
                }
            }
        }
        obj.retain(|_, v| !v.is_null());
    }
    let cfg_json = cfg.to_string();
    let _ = build_provider("0", kind, &cfg_json).map_err(bad)?;
    Ok(cfg_json)
}

#[derive(Deserialize)]
struct SecretProviderInput {
    name: String,
    kind: String,
    config: serde_json::Value,
    enabled: Option<bool>,
}

async fn list_secret_providers(State(ctx): State<Ctx>) -> Result<Json<Vec<SecretProviderView>>, ApiError> {
    Ok(Json(ctx.db.secret_providers()?.into_iter().map(mask_secret_provider).collect()))
}

async fn create_secret_provider(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<SecretProviderInput>,
) -> Result<Json<SecretProviderView>, ApiError> {
    let name = input.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(bad("nome do provedor inválido".into()));
    }
    let kind = ProviderKind::parse(&input.kind).map_err(bad)?;
    let cfg_json = normalize_provider_config(kind, input.config)?;
    let kind_str = match kind {
        ProviderKind::KeyHybrid => "keyhybrid",
        ProviderKind::Infisical => "infisical",
        ProviderKind::Doppler => "doppler",
        ProviderKind::HashiCorpVault => "hashicorp_vault",
        ProviderKind::OnePassword => "onepassword",
        ProviderKind::NativeVault => "native",
    };
    let created =
        ctx.db.create_secret_provider(name, kind_str, &cfg_json, input.enabled.unwrap_or(true)).map_err(|e| {
            if let rusqlite::Error::SqliteFailure(err, _) = e
                && err.code == rusqlite::ErrorCode::ConstraintViolation
            {
                return ApiError(StatusCode::CONFLICT, "já existe um provedor de secrets com este nome".into());
            }
            e.into()
        })?;
    let _ = ctx.db.record_audit(&p.actor, "secret_provider.create", &created.name, &created.kind, None);
    Ok(Json(mask_secret_provider(created)))
}

async fn delete_secret_provider(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_secret_provider(id)? {
        return Err(not_found("provedor de secrets"));
    }
    let _ = ctx.db.record_audit(&p.actor, "secret_provider.delete", &format!("provider:{id}"), "", None);
    Ok(Json(json!({ "deleted": true })))
}

async fn test_secret_provider(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row = ctx.db.secret_provider(id)?.ok_or_else(|| not_found("provedor de secrets"))?;
    let kind = ProviderKind::parse(&row.kind).map_err(bad)?;
    let prov = build_provider(&row.id.to_string(), kind, &row.config_json).map_err(bad)?;
    prov.health().await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(json!({ "ok": true, "status": "connected" })))
}

#[derive(Deserialize)]
struct ProviderKeysQuery {
    namespace: Option<String>,
}

async fn list_secret_provider_keys(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
    Query(q): Query<ProviderKeysQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row = ctx.db.secret_provider(id)?.ok_or_else(|| not_found("provedor de secrets"))?;
    let kind = ProviderKind::parse(&row.kind).map_err(bad)?;
    let prov = build_provider(&row.id.to_string(), kind, &row.config_json).map_err(bad)?;
    let ns = q.namespace.as_deref().unwrap_or("");
    let metas = prov.list_keys(ns).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let keys: Vec<String> = metas.iter().map(|m| m.key.clone()).collect();
    Ok(Json(json!({ "keys": keys, "items": metas })))
}

#[derive(Deserialize, Default)]
struct ManagedKeyHybridInput {
    name: Option<String>,
    endpoint: Option<String>,
    token: Option<String>,
    ca_pem: Option<String>,
    container_proxy_base: Option<String>,
}

async fn setup_managed_keyhybrid(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    body: Option<Json<ManagedKeyHybridInput>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let input = body.map(|b| b.0).unwrap_or_default();
    let endpoint = input
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| std::env::var("CAIS_KEYHYBRID_ENDPOINT").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| {
            if std::path::Path::new("/run/keyhybrid/keyhybrid.sock").exists() {
                "unix:///run/keyhybrid/keyhybrid.sock".to_string()
            } else {
                "http://127.0.0.1:8090".to_string()
            }
        });
    let token = input
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| std::env::var("CAIS_KEYHYBRID_TOKEN").ok().filter(|s| !s.trim().is_empty()))
        .ok_or_else(|| {
            bad("informe o token escopado `kh_st_...` do KeyHybrid (ou defina CAIS_KEYHYBRID_TOKEN)".into())
        })?;
    let cfg = json!({
        "endpoint": endpoint,
        "token": token,
        "ca_pem": input.ca_pem,
        "container_proxy_base": input.container_proxy_base,
    });
    let cfg_json = normalize_provider_config(ProviderKind::KeyHybrid, cfg)?;
    let prov = build_provider("kh", ProviderKind::KeyHybrid, &cfg_json).map_err(bad)?;
    prov.health().await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;

    let base_name = input.name.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("KeyHybrid Gerenciado");
    let created = match ctx.db.create_secret_provider(base_name, "keyhybrid", &cfg_json, true) {
        Ok(r) => r,
        Err(rusqlite::Error::SqliteFailure(err, _)) if err.code == rusqlite::ErrorCode::ConstraintViolation => {
            ctx.db.create_secret_provider(&format!("{base_name}-{}", now_unix_secs()), "keyhybrid", &cfg_json, true)?
        }
        Err(e) => return Err(e.into()),
    };
    let state = json!({ "provider_id": created.id, "endpoint": endpoint, "managed": true });
    let _ = ctx.db.upsert_integration(
        "keyhybrid",
        &created.name,
        &json!({ "provider_id": created.id }).to_string(),
        &state.to_string(),
        true,
    )?;
    let _ = ctx.db.record_audit(&p.actor, "integration.keyhybrid.setup", &created.name, "", None);

    Ok(Json(json!({
        "ok": true,
        "provider": mask_secret_provider(created),
        "message": "KeyHybrid conectado e verificado com suporte a Zero-Exposure Proxy e SSE secret.updated",
    })))
}

async fn sync_app_secrets(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let app = ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    if app.secret_mode == "native" {
        return Err(bad(
            "este app está em modo 'native'; selecione 'pull' ou 'zero_exposure' e um provedor primeiro".into()
        ));
    }
    if ctx.db.pr_preview_by_preview_app(app.id)?.is_some_and(|prev| prev.from_fork) {
        return Err(ApiError(StatusCode::FORBIDDEN, "preview de fork não pode sincronizar segredos externos".into()));
    }
    let (vars, _) = deploy::resolve_external_secrets(&ctx, &app, None, false)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let keys: Vec<String> = vars.keys().cloned().collect();
    let _ = ctx.db.record_audit(&p.actor, "app.secrets.sync", &app.name, &format!("{} chaves", keys.len()), None);
    Ok(Json(json!({ "ok": true, "mode": app.secret_mode, "count": keys.len(), "keys": keys })))
}

// ---- GitHub App (Manifest Flow) & PR Previews ----

async fn github_manifest(State(state): State<ApiState>, req: Request) -> Result<Json<serde_json::Value>, ApiError> {
    let ctx = &state.ctx;
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1:8700");
    let proto = req.headers().get("x-forwarded-proto").and_then(|v| v.to_str().ok()).unwrap_or("https");
    let base_url = match ctx.db.setting(HOOK_DOMAIN_KEY)?.filter(|d| !d.is_empty()) {
        Some(dom) => format!("https://{dom}"),
        None => format!("{proto}://{host}"),
    };
    let mut raw = [0u8; 12];
    getrandom::fill(&mut raw).map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("entropia: {e}")))?;
    let state_tok = hex(&raw);
    let app_name = format!("cais-{}", &state_tok[..8]);
    let manifest = github_app::manifest_json(&app_name, &base_url);
    let html = github_app::manifest_auto_submit_html(&state_tok, &manifest);

    let now = now_unix_secs();
    {
        let mut guard = state.pending_gh_states.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, exp| *exp > now);
        guard.insert(state_tok.clone(), now + 900);
    }

    Ok(Json(json!({
        "html": html,
        "action_url": format!("https://github.com/settings/apps/new?state={state_tok}"),
        "state": state_tok,
        "manifest": manifest,
    })))
}

#[derive(Deserialize)]
struct GhCallbackQuery {
    code: Option<String>,
    #[serde(default)]
    state: String,
    error: Option<String>,
    #[serde(default)]
    api_base: Option<String>,
}

async fn github_callback(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<GhCallbackQuery>,
) -> Response {
    let now = now_unix_secs();
    // O mesmo callback do App atende a conexão de um usuário: o state diz qual fluxo é.
    let user_state = {
        let mut guard = state.pending_gh_user_states.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.remove(q.state.trim())
    };
    if let Some(pending) = user_state {
        return github_user_callback(&state, &headers, &pending, &q).await;
    }
    let expected = {
        let mut guard = state.pending_gh_states.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, exp| *exp > now);
        guard.remove(q.state.trim())
    };
    if expected.is_none() {
        return ApiError(StatusCode::BAD_REQUEST, "state do GitHub App Manifest inválido ou expirado".into())
            .into_response();
    }
    let api_base = match validate_optional_api_base(q.api_base.as_deref(), "https://api.github.com") {
        Ok(b) => b,
        Err(e) => return e.into_response(),
    };
    let Some(code) = q.code.as_deref() else {
        return ApiError(StatusCode::BAD_REQUEST, "GitHub não devolveu o code do Manifest".into()).into_response();
    };
    let creds = match github_app::exchange_manifest_code(code, api_base.as_deref()).await {
        Ok(c) => c,
        Err(e) => return ApiError(StatusCode::BAD_GATEWAY, e).into_response(),
    };
    // O GitHub gera o secret do webhook (o manifest não aceita a chave); sem ele nenhum push seria validado.
    if creds.webhook_secret.is_empty() {
        return ApiError(StatusCode::BAD_GATEWAY, "GitHub não devolveu o webhook_secret do App".into()).into_response();
    }
    let wh = creds.webhook_secret;
    let created = match state.ctx.db.create_github_app(
        creds.id,
        &creds.slug,
        &creds.name,
        &creds.pem,
        &wh,
        &creds.client_id,
        &creds.client_secret,
        &creds.html_url,
    ) {
        Ok(row) => row,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let _ = state.ctx.db.upsert_integration(
        "github_app",
        &created.name,
        &json!({ "github_app_db_id": created.id }).to_string(),
        &json!({ "app_id": created.app_id, "slug": created.slug, "html_url": created.html_url }).to_string(),
        true,
    );
    Html(format!(
        "<!doctype html><html><meta charset=\"utf-8\"><body><h2>GitHub App '{}' conectado ao Cais</h2><p><a href=\"/integrations\">Voltar para Integrações</a></p></body></html>",
        escape_html(&created.name)
    ))
    .into_response()
}

const GH_CONNECT_COOKIE: &str = "cais_gh_connect";

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(name)?.strip_prefix('='))
}

/// Fim da conexão GitHub de um usuário: guarda o token dele (cifrado) e volta para o /new.
async fn github_user_callback(
    state: &ApiState,
    headers: &HeaderMap,
    pending: &PendingGhUser,
    q: &GhCallbackQuery,
) -> Response {
    let (user_id, gh_id) = (pending.user_id, pending.gh_id);
    let go = |result: &str| {
        let clear = format!("{GH_CONNECT_COOKIE}=; Path=/api/integrations/github/callback; Max-Age=0");
        (StatusCode::FOUND, [(header::LOCATION, format!("/new?github={result}")), (header::SET_COOKIE, clear)])
            .into_response()
    };
    let db = &state.ctx.db;
    let actor = db.user_by_id(user_id).ok().flatten().map_or_else(|| format!("user:{user_id}"), |u| u.email);
    let target = format!("github_app:{gh_id}");
    // O state precisa voltar no MESMO navegador que pediu: sem isso, quem manda o próprio link a
    // outra pessoa ganharia o GitHub dela (o GitHub não pergunta de novo a quem já autorizou o App).
    let same_browser = cookie_value(headers, GH_CONNECT_COOKIE)
        .is_some_and(|c| constant_time_eq(c.as_bytes(), q.state.trim().as_bytes()));
    if !same_browser {
        let why = "state sem o cookie do navegador que pediu a conexão";
        let _ = db.record_audit(&actor, "integration.github.user_connect_failed", &target, why, None);
        return go("error");
    }
    if q.error.is_some() {
        return go("denied");
    }
    let result: Result<String, String> = async {
        let base = github_api_base_override(q.api_base.as_deref()).map_err(|e| e.1)?;
        let gh = db.github_app(gh_id).map_err(|e| e.to_string())?.ok_or("o GitHub App não existe mais")?;
        let code = q.code.as_deref().ok_or("GitHub não devolveu o code")?;
        let tok =
            github_app::exchange_user_code(&gh.client_id, &gh.client_secret, code, &pending.verifier, base.as_deref())
                .await?;
        let login = github_app::fetch_user_login(&tok.access, base.as_deref()).await?;
        // Mesma trava da renovação: um refresh em andamento não pode sobrescrever a conexão nova.
        let _guard = state.gh_refresh_lock.lock().await;
        let now = now_unix_secs();
        db.upsert_github_user_token(
            user_id,
            gh_id,
            &login,
            &tok.access,
            tok.expires_in.map(|s| now + s),
            &tok.refresh,
            tok.refresh_expires_in.map(|s| now + s),
        )
        .map_err(|e| e.to_string())?;
        Ok(login)
    }
    .await;
    match result {
        Ok(login) => {
            let _ = db.record_audit(&actor, "integration.github.user_connect", &target, &login, None);
            go("connected")
        }
        Err(e) => {
            let _ = db.record_audit(&actor, "integration.github.user_connect_failed", &target, &e, None);
            go("error")
        }
    }
}

fn principal_user_id(p: &Principal) -> Result<i64, ApiError> {
    p.user
        .as_ref()
        .map(|u| u.id)
        .ok_or_else(|| bad("conecte o GitHub com uma sessão de usuário, não com o token de admin".into()))
}

fn token_expired(expires_at: Option<i64>, margin: i64) -> bool {
    expires_at.is_some_and(|exp| now_unix_secs() >= exp - margin)
}

/// Token de usuário válido do GitHub App, renovado se venceu. `None` = a pessoa precisa conectar.
async fn github_user_access(
    state: &ApiState,
    user_id: i64,
    gh: &GithubAppRow,
    api_base: Option<&str>,
) -> Result<Option<(String, String)>, ApiError> {
    let db = &state.ctx.db;
    let Some(tok) = db.github_user_token(user_id, gh.id)? else { return Ok(None) };
    if !token_expired(tok.access_expires_at, 60) {
        return Ok(Some((tok.access, tok.login)));
    }
    let _guard = state.gh_refresh_lock.lock().await;
    // Outro request pode ter renovado enquanto este esperava a trava.
    let Some(tok) = db.github_user_token(user_id, gh.id)? else { return Ok(None) };
    if !token_expired(tok.access_expires_at, 60) {
        return Ok(Some((tok.access, tok.login)));
    }
    let renewed = if tok.refresh.is_empty() || token_expired(tok.refresh_expires_at, 0) {
        Err(github_app::RefreshError::Dead)
    } else {
        github_app::refresh_user_token(&gh.client_id, &gh.client_secret, &tok.refresh, api_base).await
    };
    match renewed {
        Ok(n) => {
            let now = now_unix_secs();
            db.upsert_github_user_token(
                user_id,
                gh.id,
                &tok.login,
                &n.access,
                n.expires_in.map(|s| now + s),
                &n.refresh,
                n.refresh_expires_in.map(|s| now + s),
            )?;
            Ok(Some((n.access, tok.login)))
        }
        Err(github_app::RefreshError::Dead) => {
            db.delete_github_user_token(user_id, gh.id)?;
            Ok(None)
        }
        Err(github_app::RefreshError::Transient(e)) => Err(ApiError(StatusCode::BAD_GATEWAY, e)),
    }
}

/// Link para a pessoa autorizar o App (PKCE + state de 10 min e uso único) e o de instalá-lo na conta
/// ou org dela. A instalação volta pela Setup URL (`/new`), não pelo callback.
async fn github_user_connect(
    State(state): State<ApiState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    let user_id = principal_user_id(&p)?;
    let gh = state.ctx.db.github_app(id)?.ok_or_else(|| not_found("GitHub App"))?;
    if gh.client_id.is_empty() || gh.client_secret.is_empty() {
        return Err(ApiError(StatusCode::CONFLICT, "GitHub App sem client_id/secret: recrie o App pelo Cais".into()));
    }
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("entropia: {e}")))?;
    let st = hex(&raw);
    let (verifier, challenge) =
        oauth::generate_pkce_pair().map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let now = now_unix_secs();
    {
        let mut guard = state.pending_gh_user_states.lock().unwrap_or_else(|e| e.into_inner());
        let pending = PendingGhUser { user_id, gh_id: gh.id, expires_at: now + 600, verifier };
        insert_bounded(&mut guard, st.clone(), pending, now, |v| v.expires_at);
    }
    let cookie = format!(
        "{GH_CONNECT_COOKIE}={st}; Path=/api/integrations/github/callback; Max-Age=600; HttpOnly; SameSite=Lax; Secure"
    );
    let body = Json(json!({
        "authorize_url": github_app::user_authorize_url(&gh.client_id, &st, &challenge),
        "install_url": github_app::install_url(&gh.html_url, None),
    }));
    Ok(([(header::SET_COOKIE, cookie)], body).into_response())
}

/// A conexão GitHub de quem está logado e as contas/orgs em que o App está instalado para ela.
async fn github_user_me(
    State(state): State<ApiState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Query(qs): Query<GithubApiBaseQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = principal_user_id(&p)?;
    let gh = state.ctx.db.github_app(id)?.ok_or_else(|| not_found("GitHub App"))?;
    let api_base = github_api_base_override(qs.api_base.as_deref())?;
    let Some((token, login)) = github_user_access(&state, user_id, &gh, api_base.as_deref()).await? else {
        return Ok(Json(json!({ "connected": false })));
    };
    let installations = match github_app::list_user_installations(&token, api_base.as_deref()).await {
        Ok(v) => v,
        // A pessoa revogou o App no GitHub: some a conexão em vez de 502 até ela reconectar.
        Err(e) if e.contains("HTTP 401") => {
            state.ctx.db.delete_github_user_token(user_id, gh.id)?;
            return Ok(Json(json!({ "connected": false })));
        }
        Err(e) => return Err(github_bad_gateway(e)),
    };
    Ok(Json(json!({
        "connected": true,
        "login": login,
        "installations": installations,
        "install_url": github_app::install_url(&gh.html_url, None),
    })))
}

#[derive(Serialize)]
struct GithubAppView {
    id: i64,
    app_id: i64,
    slug: String,
    name: String,
    html_url: String,
    has_client_secret: bool,
    created_at: String,
}

async fn list_github_apps(State(ctx): State<Ctx>) -> Result<Json<Vec<GithubAppView>>, ApiError> {
    let list = ctx
        .db
        .github_apps()?
        .into_iter()
        .map(|g| GithubAppView {
            id: g.id,
            app_id: g.app_id,
            slug: g.slug,
            name: g.name,
            html_url: g.html_url,
            has_client_secret: !g.client_secret.is_empty(),
            created_at: g.created_at,
        })
        .collect();
    Ok(Json(list))
}

async fn delete_github_app(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_github_app(id)? {
        return Err(not_found("GitHub App"));
    }
    let _ = ctx.db.record_audit(&p.actor, "integration.github_app.delete", &format!("github_app:{id}"), "", None);
    Ok(Json(json!({ "deleted": true })))
}

// ---- Importar repositório do GitHub: lista, branches e detecção do build ----

#[derive(Deserialize)]
struct GithubApiBaseQuery {
    api_base: Option<String>,
}

#[derive(Deserialize)]
struct GithubReposQuery {
    q: Option<String>,
    api_base: Option<String>,
}

#[derive(Deserialize)]
struct GithubBranchesQuery {
    repo: Option<String>,
    api_base: Option<String>,
}

#[derive(Deserialize)]
struct GithubDetectInput {
    repo: String,
    #[serde(rename = "ref")]
    git_ref: String,
    root_dir: Option<String>,
}

/// `api_base` só existe para teste, e só aponta para loopback: o token de instalação
/// nunca pode sair para um host escolhido pelo cliente.
fn github_api_base_override(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(v) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if cfg!(test) && is_loopback_http(v) {
        return Ok(Some(v.trim_end_matches('/').to_string()));
    }
    Err(bad("api_base não é aceito fora de teste".into()))
}

fn github_bad_gateway(e: String) -> ApiError {
    ApiError(StatusCode::BAD_GATEWAY, e)
}

/// Token GitHub de quem está logado. Sem conexão: 409 `{connect: true}`, para a tela oferecer o botão.
async fn github_user_token_or_409(
    state: &ApiState,
    p: &Principal,
    id: i64,
    api_base: Option<&str>,
) -> Result<Result<(String, i64), Response>, ApiError> {
    let user_id = principal_user_id(p)?;
    let gh = state.ctx.db.github_app(id)?.ok_or_else(|| not_found("GitHub App"))?;
    Ok(match github_user_access(state, user_id, &gh, api_base).await? {
        Some((token, _)) => Ok((token, user_id)),
        None => Err((
            StatusCode::CONFLICT,
            Json(json!({ "error": "conecte o seu GitHub para continuar", "connect": true })),
        )
            .into_response()),
    })
}

/// Erro do GitHub com o token da pessoa. 401 = acesso revogado: apaga a conexão e responde 409, como o `/me`.
fn github_user_error(state: &ApiState, user_id: i64, gh_id: i64, e: String) -> ApiError {
    if !e.contains("HTTP 401") {
        return github_bad_gateway(e);
    }
    if let Err(db_err) = state.ctx.db.delete_github_user_token(user_id, gh_id) {
        return db_err.into();
    }
    ApiError(StatusCode::CONFLICT, "o acesso ao seu GitHub foi revogado: conecte de novo".into())
}

/// Repos da pessoa: só os das contas/orgs dela onde o App está instalado, o push mais recente primeiro.
async fn github_repos(
    State(state): State<ApiState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Query(qs): Query<GithubReposQuery>,
) -> Result<Response, ApiError> {
    let api_base = github_api_base_override(qs.api_base.as_deref())?;
    let (token, user_id) = match github_user_token_or_409(&state, &p, id, api_base.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let mut repos = Vec::new();
    for inst in github_app::list_user_installations(&token, api_base.as_deref())
        .await
        .map_err(|e| github_user_error(&state, user_id, id, e))?
    {
        repos.extend(
            github_app::list_user_installation_repos(&token, inst.id, api_base.as_deref())
                .await
                .map_err(|e| github_user_error(&state, user_id, id, e))?,
        );
    }
    repos.sort_by(|a, b| b.pushed_at.cmp(&a.pushed_at));
    let needle = qs.q.unwrap_or_default().trim().to_lowercase();
    let list: Vec<github_app::RepoInfo> =
        repos.into_iter().filter(|r| needle.is_empty() || r.full_name.to_lowercase().contains(&needle)).collect();
    Ok(Json(list).into_response())
}

async fn github_branches(
    State(state): State<ApiState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Query(qs): Query<GithubBranchesQuery>,
) -> Result<Response, ApiError> {
    let repo = qs.repo.unwrap_or_default();
    if !github_app::is_valid_full_name(&repo) {
        return Err(bad("repo deve estar no formato owner/nome".into()));
    }
    let api_base = github_api_base_override(qs.api_base.as_deref())?;
    let (token, user_id) = match github_user_token_or_409(&state, &p, id, api_base.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let branches = github_app::list_branches(&token, &repo, api_base.as_deref())
        .await
        .map_err(|e| github_user_error(&state, user_id, id, e))?;
    Ok(Json(branches).into_response())
}

async fn github_detect(
    State(state): State<ApiState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Query(qs): Query<GithubApiBaseQuery>,
    Json(input): Json<GithubDetectInput>,
) -> Result<Response, ApiError> {
    if !github_app::is_valid_full_name(&input.repo) {
        return Err(bad("repo deve estar no formato owner/nome".into()));
    }
    crate::gitfetch::validate_ref_name(&input.git_ref).map_err(bad)?;
    let root = safe_subpath(input.root_dir.as_deref().unwrap_or("")).map_err(bad)?;
    let api_base = github_api_base_override(qs.api_base.as_deref())?;
    let (token, user_id) = match github_user_token_or_409(&state, &p, id, api_base.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let entries = github_app::list_dir(&token, &input.repo, &input.git_ref, &root, api_base.as_deref())
        .await
        .map_err(|e| github_user_error(&state, user_id, id, e))?;
    if entries.iter().any(|e| e.kind == "file" && e.name == "Dockerfile") {
        return Ok(Json(json!({ "kind": "dockerfile", "port": null, "notes": [] })).into_response());
    }
    let read = github_app::fetch_probe_files(&token, &input.repo, &input.git_ref, &root, &entries, api_base.as_deref())
        .await
        .map_err(|e| github_user_error(&state, user_id, id, e))?;
    let plan = detect_with_opts(&|name: &str| read.get(name).cloned(), "detect", &DetectOpts::default())
        .map_err(|e| ApiError(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    Ok(Json(json!({ "kind": plan.kind, "port": plan.port, "notes": plan.notes })).into_response())
}

async fn list_app_previews(
    State(ctx): State<Ctx>,
    Path(id): Path<i64>,
) -> Result<Json<Vec<crate::db::PrPreview>>, ApiError> {
    if ctx.db.app(id)?.is_none() {
        return Err(not_found("app"));
    }
    Ok(Json(ctx.db.pr_previews(Some(id))?))
}

// ---- Multi-Server (`cais agent`), Tailscale Mesh & MCP ----

#[derive(Serialize)]
struct NodeView {
    id: i64,
    name: String,
    address: String,
    agent_url: String,
    tailscale_ip: Option<String>,
    role: String,
    status: String,
    last_seen_at: Option<String>,
    created_at: String,
}

fn mask_node(n: crate::db::NodeRow) -> NodeView {
    NodeView {
        id: n.id,
        name: n.name,
        address: n.address,
        agent_url: n.agent_url,
        tailscale_ip: n.tailscale_ip,
        role: n.role,
        status: n.status,
        last_seen_at: n.last_seen_at,
        created_at: n.created_at,
    }
}

#[derive(Deserialize)]
struct NodeInput {
    name: String,
    address: String,
    agent_url: String,
    token: String,
    tailscale_ip: Option<String>,
    role: Option<String>,
}

async fn list_nodes(State(ctx): State<Ctx>) -> Result<Json<Vec<NodeView>>, ApiError> {
    Ok(Json(ctx.db.nodes()?.into_iter().map(mask_node).collect()))
}

async fn create_node(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Json(input): Json<NodeInput>,
) -> Result<Json<NodeView>, ApiError> {
    let name = input.name.trim();
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(bad("nome do nó inválido".into()));
    }
    if input.address.trim().is_empty() || input.token.trim().is_empty() {
        return Err(bad("address e token do agente são obrigatórios".into()));
    }
    let _ = AgentClient::new(&input.agent_url, &input.token).map_err(bad)?;
    let ts_ip = match input.tailscale_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(ip) => Some(tailscale::validate_tailscale_ip(ip).map_err(bad)?.to_string()),
        None => None,
    };
    let role = input.role.as_deref().unwrap_or("deployment").trim();
    if !matches!(role, "deployment" | "build" | "both") {
        return Err(bad("role deve ser 'deployment', 'build' ou 'both'".into()));
    }
    let node = ctx
        .db
        .create_node(
            name,
            input.address.trim(),
            input.agent_url.trim().trim_end_matches('/'),
            input.token.trim(),
            ts_ip.as_deref(),
            role,
        )
        .map_err(|e| {
            if let rusqlite::Error::SqliteFailure(err, _) = e
                && err.code == rusqlite::ErrorCode::ConstraintViolation
            {
                return ApiError(StatusCode::CONFLICT, "já existe um nó com este nome".into());
            }
            e.into()
        })?;
    let _ = ctx.db.record_audit(&p.actor, "node.create", &node.name, &node.role, None);
    Ok(Json(mask_node(node)))
}

async fn delete_node(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !ctx.db.delete_node(id)? {
        return Err(not_found("nó"));
    }
    let _ = ctx.db.record_audit(&p.actor, "node.delete", &format!("node:{id}"), "", None);
    Ok(Json(json!({ "deleted": true })))
}

async fn check_node(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    let node = ctx.db.node(id)?.ok_or_else(|| not_found("nó"))?;
    let client = AgentClient::new(&node.agent_url, &node.token).map_err(bad)?;
    match client.health().await {
        Ok(health) => {
            let metrics = client.metrics().await.ok();
            let _ = ctx.db.update_node_status(id, "online", None);
            Ok(Json(json!({ "ok": true, "status": "online", "health": health, "metrics": metrics })))
        }
        Err(e) => {
            let _ = ctx.db.update_node_status(id, "offline", None);
            Err(ApiError(StatusCode::BAD_GATEWAY, e))
        }
    }
}

#[derive(Deserialize)]
struct TailscaleBootstrapInput {
    auth_key: String,
    hostname: String,
    tags: Option<serde_json::Value>,
    control_url: Option<String>,
}

async fn tailscale_bootstrap_script(
    Json(input): Json<TailscaleBootstrapInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tags: Vec<String> = match input.tags {
        Some(serde_json::Value::String(s)) => {
            s.split(',').map(str::trim).filter(|t| !t.is_empty()).map(str::to_string).collect()
        }
        Some(serde_json::Value::Array(arr)) => {
            arr.into_iter().filter_map(|v| v.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect()
        }
        _ => Vec::new(),
    };
    let script =
        tailscale::bootstrap_node_script(&input.auth_key, &input.hostname, &tags, input.control_url.as_deref())
            .map_err(bad)?;
    Ok(Json(json!({ "script": script })))
}

async fn mcp_endpoint(
    State(ctx): State<Ctx>,
    Extension(p): Extension<Principal>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    // Notificação JSON-RPC (sem `id`): o transporte Streamable HTTP do MCP pede 202 sem corpo.
    if body.get("method").is_some() && body.get("id").is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    let mp = McpPrincipal { actor: p.actor, role: p.role, scope: p.scope };
    let integrations = ctx.db.integrations().unwrap_or_default().into_iter().map(mask_integration).collect::<Vec<_>>();
    // simplificação: o router da ponte é novo a cada chamada, então estado só em memória do
    // ApiState (ex.: `state` do manifest do GitHub App) não chega ao servidor de verdade; fluxos de
    // navegador seguem pelo painel. Trocar por um router compartilhado se um deles virar tool.
    let bridge = ApiBridge::new(router(ctx.clone()), &headers);
    Json(
        handle_mcp_request_with_integrations(&ctx, &mp, serde_json::Value::Array(integrations), Some(&bridge), body)
            .await,
    )
    .into_response()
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

/// Faixa da página de status quando não há o que mostrar: (nenhum monitor ativo, falha ao ler).
fn status_empty_labels(lang: &str) -> (&'static str, &'static str) {
    match lang {
        "en" => ("No active monitors", "Could not read monitors"),
        "zh-CN" => ("没有启用的监控项", "无法读取监控项"),
        "hi" => ("कोई सक्रिय मॉनिटर नहीं है", "मॉनिटर पढ़े नहीं जा सके"),
        "es" => ("Ningún monitor activo", "No se pudieron leer los monitores"),
        "fr" => ("Aucun moniteur actif", "Impossible de lire les moniteurs"),
        _ => ("Nenhum monitor ativo", "Não foi possível ler os monitores"),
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
    let (empty_banner, error_banner) = status_empty_labels(lang);
    // Sem monitor ativo ou com falha de leitura a página não pode afirmar "tudo operacional".
    let (checks, banner, banner_cls) = match ctx.db.uptime_checks() {
        Err(e) => {
            log!("cais: status page não leu os monitores: {e}");
            (Vec::new(), error_banner, "bad")
        }
        Ok(c) if !c.iter().any(|c| c.enabled) => (c, empty_banner, "empty"),
        Ok(c) if c.iter().any(|c| c.enabled && c.last_status == "down") => (c, down_banner, "bad"),
        Ok(c) => (c, ok_banner, "ok"),
    };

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
        "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\"><title>{title}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:2rem}}.wrap{{max-width:760px;margin:0 auto}}.brand-head{{display:flex;align-items:center;gap:.75rem;margin-bottom:1.25rem}}.brand-head h1{{margin:0}}.banner{{padding:1rem 1.25rem;border-radius:10px;font-weight:600;margin-bottom:1.5rem}}.banner.ok{{background:#064e3b;color:#a7f3d0}}.banner.bad{{background:#7f1d1d;color:#fecaca}}.banner.empty{{background:#1f2937;color:#d1d5db}}table{{width:100%;border-collapse:collapse;background:#111827;border-radius:10px;overflow:hidden}}th,td{{text-align:left;padding:.85rem 1rem;border-bottom:1px solid #1f2937}}.pill{{padding:.2rem .6rem;border-radius:999px;font-size:.8rem;text-transform:uppercase}}.pill.up{{background:#065f46;color:#d1fae5}}.pill.down{{background:#991b1b;color:#fee2e2}}.pill.unknown{{background:#374151;color:#d1d5db}}.foot{{margin-top:1rem;color:#94a3b8;font-size:.85rem}}</style></head><body><div class=\"wrap\"><div class=\"brand-head\"><svg width=\"32\" height=\"32\" viewBox=\"0 0 32 32\" fill=\"none\" aria-hidden=\"true\"><rect x=\"0.5\" y=\"0.5\" width=\"31\" height=\"31\" rx=\"7.5\" fill=\"#0f0f0f\" stroke=\"#ffffff\" stroke-opacity=\"0.14\"/><path d=\"M9 10h14v4H13v4h8v4H9V10z\" fill=\"#ffffff\"/><circle cx=\"22\" cy=\"22\" r=\"3\" fill=\"#1a9e5c\"/></svg><h1>{title}</h1></div><div class=\"banner {banner_cls}\">{banner}</div><table><thead><tr><th>{col_name}</th><th>Tipo</th><th>Status</th><th>{col_lat}</th></tr></thead><tbody>{rows}</tbody></table><p class=\"foot\">{footer}</p></div></body></html>"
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
        || path == "tls"
        || path.starts_with("tls/")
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
    router_with_oauth_override(ctx, None, None)
}

fn router_with_oauth_override(
    ctx: Ctx,
    oauth_endpoints_override: Option<HashMap<String, oauth::OAuthEndpoints>>,
    bootstrap_owner_override: Option<String>,
) -> Router {
    let oauth_http =
        reqwest::Client::builder().timeout(Duration::from_secs(15)).build().unwrap_or_else(|_| reqwest::Client::new());
    let state = ApiState {
        ctx: ctx.clone(),
        hook_slots: Arc::new(Semaphore::new(HOOK_GLOBAL_MAX)),
        hook_ip_slots: IpConnLimiter::new(HOOK_PER_IP_MAX),
        pending_gh_states: Arc::new(Mutex::new(HashMap::new())),
        pending_gh_user_states: Arc::new(Mutex::new(HashMap::new())),
        gh_refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
        cf_jwks: Arc::new(OnceLock::new()),
        oauth_http,
        oauth_endpoints_override,
        bootstrap_owner_override,
        pending_oauth_states: Arc::new(Mutex::new(HashMap::new())),
        pending_oauth_tickets: Arc::new(Mutex::new(HashMap::new())),
        pending_2fa_challenges: Arc::new(Mutex::new(HashMap::new())),
        login_totp_failures: Arc::new(Mutex::new(HashMap::new())),
    };
    let api = Router::new()
        .route("/auth/me", get(auth_me))
        .route("/auth/logout", post(auth_logout))
        .route("/auth/totp/setup", post(totp_setup))
        .route("/auth/totp/verify", post(totp_verify))
        .route("/auth/totp/disable", post(totp_disable))
        .route("/auth/totp/recovery-codes/regenerate", post(totp_recovery_regenerate))
        .route("/auth/oauth/config", get(get_oauth_config))
        .route("/auth/oauth/config/{provider}", put(put_oauth_config))
        .route("/rbac/matrix", get(rbac_matrix))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", patch(update_user).delete(delete_user))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{id}", delete(delete_token))
        .route("/audit", get(list_audit_logs))
        .route("/metrics/host", get(host_metrics))
        .route("/projects", get(list_projects).post(create_project))
        .route("/projects/{id}/environments", get(list_project_envs).post(create_project_env))
        .route("/apps", get(list_apps).post(upsert_app))
        .route("/apps/{id}", get(get_app).patch(patch_app).delete(delete_app))
        .route("/apps/{id}/env", patch(patch_app_env))
        .route("/apps/{id}/secrets/sync", post(sync_app_secrets))
        .route("/apps/{id}/previews", get(list_app_previews))
        .route("/apps/{id}/deployments", get(list_app_deployments))
        .route("/apps/{id}/deploy", post(deploy_app))
        .route("/apps/{id}/rollback/{dep_id}", post(rollback_app))
        .route("/apps/{id}/start", post(start_app))
        .route("/apps/{id}/stop", post(stop_app))
        .route("/apps/{id}/restart", post(restart_app))
        .route("/apps/{id}/logs", get(app_runtime_logs))
        .route("/apps/{id}/domains", get(list_app_domains).post(upsert_app_domain))
        .route("/apps/{id}/domains/{item_id}", delete(delete_app_domain))
        .route("/apps/{id}/domains/{item_id}/check", get(check_app_domain))
        .route("/apps/{id}/volumes", get(list_volumes).post(create_volume))
        .route("/apps/{id}/volumes/{item_id}", delete(delete_volume))
        .route("/apps/{id}/volumes/{item_id}/data", delete(purge_volume))
        .route("/volumes/orphans", get(list_orphan_volumes))
        .route("/volumes/orphans/{name}", delete(delete_orphan_volume))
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
        .route("/databases/{id}/query", post(query_database))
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
        .route("/integrations/cloudflare", delete(delete_cloudflare))
        .route("/integrations/cloudflare/template-url", get(cloudflare_template_url))
        .route("/integrations/cloudflare/connect", post(cloudflare_connect))
        .route("/integrations/cloudflare/zones", get(cloudflare_zones))
        .route("/integrations/cloudflare/tunnel/setup", post(cloudflare_tunnel_setup))
        .route("/integrations/cloudflare/r2/setup", post(cloudflare_r2_setup))
        .route("/integrations/cloudflare/origin-ca", post(cloudflare_origin_ca))
        .route("/integrations/cloudflare/access/toggle", post(cloudflare_access_toggle))
        .route("/integrations/cloudflare/dns/sync", post(cloudflare_dns_sync))
        .route("/integrations/github/manifest", get(github_manifest))
        .route("/integrations/github/apps", get(list_github_apps))
        .route("/integrations/github/{id}", delete(delete_github_app))
        .route("/integrations/github/{id}/repos", get(github_repos))
        .route("/integrations/github/{id}/branches", get(github_branches))
        .route("/integrations/github/{id}/detect", post(github_detect))
        .route("/integrations/github/{id}/connect", get(github_user_connect))
        .route("/integrations/github/{id}/me", get(github_user_me))
        .route("/integrations/tailscale/bootstrap-script", post(tailscale_bootstrap_script))
        .route("/secrets/providers", get(list_secret_providers).post(create_secret_provider))
        .route("/secrets/providers/{id}", delete(delete_secret_provider))
        .route("/secrets/providers/{id}/test", post(test_secret_provider))
        .route("/secrets/providers/{id}/keys", get(list_secret_provider_keys))
        .route("/secrets/keyhybrid/setup-managed", post(setup_managed_keyhybrid))
        .route("/nodes", get(list_nodes).post(create_node))
        .route("/nodes/{id}", delete(delete_node))
        .route("/nodes/{id}/check", post(check_node))
        .route("/cleanup", post(cleanup))
        .route("/settings", get(get_settings).put(put_settings))
        .layer(middleware::from_fn_with_state(state.clone(), auth));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        // Sem auth: o proxy consulta antes de emitir certificado.
        .route("/tls/ask", get(tls_ask))
        .route("/status", get(status_page))
        // Login, OAuth2 passwordless, GitHub App callback (state nonce) e terminal WebSocket tratam auth própria.
        .route("/api/auth/providers", get(auth_providers))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/oauth/{provider}/start", get(oauth_start))
        .route("/api/auth/oauth/{provider}/callback", get(oauth_callback))
        .route("/api/auth/oauth/exchange", post(oauth_exchange))
        .route("/api/auth/2fa/complete", post(two_fa_complete))
        .route("/api/integrations/github/callback", get(github_callback))
        .route("/api/apps/{id}/terminal", get(terminal_ws))
        .route("/mcp", post(mcp_endpoint).route_layer(middleware::from_fn_with_state(state.clone(), auth)))
        // Fora do middleware de token: quem autentica aqui é a assinatura HMAC da entrega.
        .route(HOOK_PATH, post(github_hook))
        .nest("/api", api)
        .fallback(spa_fallback)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn base_nova_da_dominio_aos_apps_que_ja_existiam_menos_preview() {
        let (addr, ctx, _tx) = spawn_api().await;
        let cria = |name: &'static str| async move {
            let (s, v) = req_json(
                addr,
                "POST",
                "/api/apps",
                Some(ADMIN_TOKEN),
                Some(json!({ "name": name, "image": "nginx", "port": 80 })),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{v}");
            v["id"].as_i64().unwrap()
        };
        let lp = cria("lp").await;
        let preview = cria("lp-pr-7").await;
        ctx.db.upsert_pr_preview(lp, 7, "b", "abc", false, None, None, Some(preview), "running").unwrap();

        for _ in 0..2 {
            let (s, v) = req_json(
                addr,
                "PUT",
                "/api/settings",
                Some(ADMIN_TOKEN),
                Some(json!({ "apps_base_domain": "apps.exemplo.com" })),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
        let dominios = |id: i64| ctx.db.app_domains(id).unwrap().into_iter().map(|d| d.domain).collect::<Vec<_>>();
        assert_eq!(dominios(lp), vec!["lp.apps.exemplo.com".to_string()], "gravar 2 vezes não duplica");
        assert!(dominios(preview).is_empty(), "preview de PR não ganha domínio automático");
    }

    #[test]
    fn orfao_e_so_o_volume_do_cais_que_nenhum_app_referencia_mesmo_em_listagem_enorme() {
        let linked: std::collections::HashSet<String> = (0..20_000).map(|i| format!("cais-vol-{i}-dados")).collect();
        // 40 mil volumes: metade em uso, metade órfã, mais linhas que não são nome de volume.
        let mut listing = String::new();
        for i in 0..40_000 {
            listing.push_str(&format!("cais-vol-{i}-dados\tapp{i}\n"));
        }
        listing.push_str("-rf\tx\n/etc\tx\n\na:b\tx\n../x\tx\n");
        listing.push_str("cais-vol-7-sem-rotulo\n");
        let inicio = std::time::Instant::now();
        let orfaos = orphan_volumes(&listing, &linked);
        assert!(inicio.elapsed() < Duration::from_secs(10), "lento: {:?}", inicio.elapsed());
        assert_eq!(orfaos.len(), 20_001);
        assert!(orfaos.iter().all(|o| !linked.contains(&o.name)), "volume em uso listado como órfão");
        assert_eq!(orfaos[0], OrphanVolume { name: "cais-vol-20000-dados".into(), app: "app20000".into() });
        assert_eq!(orfaos.last().unwrap(), &OrphanVolume { name: "cais-vol-7-sem-rotulo".into(), app: String::new() });
        assert!(orphan_volumes("", &linked).is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn volumes_isolados_por_app_e_dados_so_saem_pela_rota_certa() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cais-api-volumes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Docker de mentira: anota as chamadas; `volume ls` devolve um órfão e um volume em uso.
        let fake_docker = dir.join("docker");
        std::fs::write(
            &fake_docker,
            format!(
                "#!/bin/sh\necho \"$@\" >> {d}/docker.log\nif [ \"$1 $2\" = \"volume ls\" ]; then\n  printf 'cais-vol-9-velho\\tsumiu\\ncais-vol-1-dados\\tloja\\n'\nfi\nexit 0\n",
                d = dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_docker, std::fs::Permissions::from_mode(0o755)).unwrap();
        let log = || std::fs::read_to_string(dir.join("docker.log")).unwrap_or_default();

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
        let call = |method: &'static str, path: String, body: Option<serde_json::Value>| async move {
            req_json(addr, method, &path, Some(ADMIN_TOKEN), body).await
        };
        let mut ids = Vec::new();
        for name in ["loja", "blog"] {
            let (s, v) =
                call("POST", "/api/apps".into(), Some(json!({ "name": name, "image": "nginx", "port": 80 }))).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            ids.push(v["id"].as_i64().unwrap());
        }
        let (loja, blog) = (ids[0], ids[1]);
        assert_eq!(loja, 1, "o docker de mentira lista cais-vol-1-dados como volume da loja");

        // Mesmo nome nos dois apps: dois volumes diferentes no Docker.
        let vol = json!({ "name": "dados", "container_path": "/data", "exclusive": true });
        let (s, a) = call("POST", format!("/api/apps/{loja}/volumes"), Some(vol.clone())).await;
        assert_eq!(s, StatusCode::OK, "{a}");
        let (s, b) = call("POST", format!("/api/apps/{blog}/volumes"), Some(vol.clone())).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(a["docker_name"], json!(format!("cais-vol-{loja}-dados")));
        assert_eq!(b["docker_name"], json!(format!("cais-vol-{blog}-dados")));
        assert_eq!(
            (a["exclusive"].clone(), a["legacy"].clone(), a["shared_with"].clone()),
            (json!(true), json!(false), json!([]))
        );
        let (s, _) = call("POST", format!("/api/apps/{loja}/volumes"), Some(vol)).await;
        assert_eq!(s, StatusCode::CONFLICT, "nome repetido no mesmo app");

        // Nenhum nome digitado alcança volume alheio, caminho do host ou opção do Docker.
        for ruim in ["cais-vol-2-dados", "cais-db-pg", "CAIS-db-pg", "/etc", "../x", "-v", "a:b", "a/b", ""] {
            let body = json!({ "name": ruim, "container_path": "/x" });
            let (s, v) = call("POST", format!("/api/apps/{loja}/volumes"), Some(body)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "aceitou {ruim:?}: {v}");
        }
        assert_eq!(ctx.db.app_volumes(loja).unwrap().len(), 1);

        // Vínculo novo, volume já existente no Docker: é sobra de outro app. Aparece como órfão
        // (é ali que o deploy manda apagar) e "apagar dados" pelo vínculo não toca nele.
        let (_, orfaos) = call("GET", "/api/volumes/orphans".into(), None).await;
        assert!(orfaos.as_array().unwrap().iter().any(|o| o["name"] == "cais-vol-1-dados"), "{orfaos}");
        let extra = json!({ "name": "extra", "container_path": "/extra" });
        let (_, e) = call("POST", format!("/api/apps/{blog}/volumes"), Some(extra)).await;
        let (s, v) = call("DELETE", format!("/api/apps/{blog}/volumes/{}/data", e["id"]), None).await;
        assert_eq!((s, v["purged"].clone()), (StatusCode::OK, json!(false)));
        assert!(!log().contains("volume rm"), "{}", log());
        // Depois do primeiro deploy o volume é do vínculo.
        ctx.db.set_volume_provisioned(a["id"].as_i64().unwrap()).unwrap();

        // Órfãos: só o que nenhum app referencia. Em uso, banco gerenciado e nome inventado = 404.
        let (s, orfaos) = call("GET", "/api/volumes/orphans".into(), None).await;
        assert_eq!(s, StatusCode::OK, "{orfaos}");
        assert_eq!(orfaos, json!([{ "name": "cais-vol-9-velho", "app": "sumiu" }]));
        for alvo in ["cais-vol-1-dados", "cais-db-pg", "qualquer", "-f"] {
            let (s, _) = call("DELETE", format!("/api/volumes/orphans/{alvo}"), None).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{alvo}");
        }
        assert!(!log().contains("volume rm"), "apagou volume que não era órfão: {}", log());
        let (s, v) = call("DELETE", "/api/volumes/orphans/cais-vol-9-velho".into(), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(log().contains("volume rm cais-vol-9-velho"));
        assert!(!log().contains("rm -f"), "volume em uso nunca é forçado");

        // Apagar dados: só pelo app dono do vínculo.
        let (va, vb) = (a["id"].as_i64().unwrap(), b["id"].as_i64().unwrap());
        let (s, _) = call("DELETE", format!("/api/apps/{blog}/volumes/{va}/data"), None).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "app apagou os dados de outro app");
        assert!(!log().contains("volume rm cais-vol-1-dados"));
        // Desvincular não toca no Docker.
        let (s, _) = call("DELETE", format!("/api/apps/{blog}/volumes/{vb}"), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(!log().contains(&format!("volume rm cais-vol-{blog}-dados")));
        let (s, v) = call("DELETE", format!("/api/apps/{loja}/volumes/{va}/data"), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(log().contains("volume rm cais-vol-1-dados"));
        assert!(ctx.db.app_volumes(loja).unwrap().is_empty());

        // Volume legado (nome global) e volume compartilhado: os dados não saem por aqui.
        ctx.db.insert_legacy_volume(loja, "antigo", "/a").unwrap();
        ctx.db.insert_legacy_volume(blog, "antigo", "/a").unwrap();
        let (_, lista) = call("GET", format!("/api/apps/{loja}/volumes"), None).await;
        assert_eq!((lista[0]["legacy"].clone(), lista[0]["shared_with"].clone()), (json!(true), json!(["blog"])));
        let legado = lista[0]["id"].as_i64().unwrap();
        let (s, _) = call("DELETE", format!("/api/apps/{loja}/volumes/{legado}/data"), None).await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert!(!log().contains("volume rm antigo"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn api_base_exige_host_exato_sem_usuario() {
        let gh = "https://api.github.com";
        assert!(validate_optional_api_base(Some("https://api.github.com/"), gh).is_ok());
        for ruim in [
            "https://api.github.com@evil.example",
            "https://api.github.com.evil.example",
            "https://user:pw@api.github.com",
            "http://api.github.com",
            "https://api.github.com:8443",
        ] {
            assert!(validate_optional_api_base(Some(ruim), gh).is_err(), "aceitou {ruim}");
        }
        assert!(validate_optional_api_base(Some("http://127.0.0.1:9/gh"), gh).is_ok());
        assert!(validate_optional_api_base(Some("http://127.0.0.1:9@evil.example"), gh).is_err());
    }
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper_util::client::legacy::{Client as HyperClient, connect::HttpConnector};
    use hyper_util::rt::TokioExecutor;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const ADMIN_TOKEN: &str = "admin-test-token-0123456789";

    const TEST_PKCS8_PEM: &str = "\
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
    async fn mcp_bridge_tools_run_the_api_with_the_caller_token() {
        let (addr, _, _tx) = spawn_api().await;
        let call = |id: i64, name: &str, args: serde_json::Value| json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": args } });
        let text = |v: &serde_json::Value| v["result"]["content"][0]["text"].as_str().unwrap_or_default().to_string();

        // Notificação JSON-RPC: 202 sem corpo (transporte Streamable HTTP).
        let note = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        let (s, v) = req_json(addr, "POST", "/mcp", Some(ADMIN_TOKEN), Some(note)).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        assert_eq!(v, json!({ "raw": "" }));
        let init =
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } });
        let (_, v) = req_json(addr, "POST", "/mcp", Some(ADMIN_TOKEN), Some(init)).await;
        assert_eq!(v["result"]["protocolVersion"], "2025-06-18");

        let up_args = json!({ "name": "mcp-app", "image": "nginx:alpine", "port": 80 });
        let (_, up) = req_json(addr, "POST", "/mcp", Some(ADMIN_TOKEN), Some(call(2, "upsert_app", up_args))).await;
        assert_eq!(up["result"]["isError"], false, "{up}");
        let app_id = serde_json::from_str::<serde_json::Value>(&text(&up)).unwrap()["id"].as_i64().unwrap();
        let list = call(3, "cais_api", json!({ "method": "GET", "path": "/api/apps" }));
        let (_, apps) = req_json(addr, "POST", "/mcp", Some(ADMIN_TOKEN), Some(list)).await;
        assert!(text(&apps).contains("mcp-app"), "{apps}");
        let env = call(4, "set_app_env", json!({ "app_id": app_id, "set": { "FOO": "bar" } }));
        let (_, env) = req_json(addr, "POST", "/mcp", Some(ADMIN_TOKEN), Some(env)).await;
        assert_eq!(env["result"]["isError"], false, "{env}");

        // Erro da API volta como resultado com isError e o status, para o agente ler e corrigir.
        let q = call(5, "query_database", json!({ "database_id": 9999, "sql": "select 1" }));
        let (_, q) = req_json(addr, "POST", "/mcp", Some(ADMIN_TOKEN), Some(q)).await;
        assert_eq!(q["result"]["isError"], true, "{q}");
        assert!(text(&q).starts_with("HTTP 400"), "{q}");
        for bad in ["/mcp", "/api/../mcp"] {
            let r = call(6, "cais_api", json!({ "method": "GET", "path": bad }));
            let (_, r) = req_json(addr, "POST", "/mcp", Some(ADMIN_TOKEN), Some(r)).await;
            assert_eq!(r["error"]["code"], -32602, "{r}");
        }

        // Token só de leitura: a ponte aplica o RBAC da API (403), sem escalar privilégio.
        let owner =
            json!({ "email": "ponte@cais.local", "name": "Ponte", "password": "Password#1234", "role": "owner" });
        let (su, _) = req_json(addr, "POST", "/api/users", Some(ADMIN_TOKEN), Some(owner)).await;
        assert_eq!(su, StatusCode::OK);
        let ro = json!({ "name": "ponte-ro", "scope": "read" });
        let (_, ro_v) = req_json(addr, "POST", "/api/tokens", Some(ADMIN_TOKEN), Some(ro)).await;
        let ro_tok = ro_v["token"].as_str().unwrap();
        let denied = call(7, "upsert_app", json!({ "name": "mcp-ro-app", "image": "nginx:alpine" }));
        let (_, denied) = req_json(addr, "POST", "/mcp", Some(ro_tok), Some(denied)).await;
        assert_eq!(denied["result"]["isError"], true, "{denied}");
        assert!(text(&denied).contains("403"), "{denied}");
    }

    #[tokio::test]
    async fn settings_put_clears_hook_domain_to_null_and_rejects_app_domain_conflict() {
        let (addr, _, _tx) = spawn_api().await;
        let (s, v) = req_json(addr, "GET", "/api/settings", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            v,
            json!({
                "hook_domain": null,
                "hook_url": null,
                "language": "pt-BR",
                "trusted_proxies": null,
                "cf_access_team_domain": null,
                "cf_access_aud": null,
                "apps_base_domain": null
            })
        );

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
                "trusted_proxies": null,
                "cf_access_team_domain": null,
                "cf_access_aud": null,
                "apps_base_domain": null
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

    #[test]
    fn expected_records_apex_usa_a_em_arroba() {
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        assert_eq!(
            expected_records("exemplo.com", Some("exemplo.cais.dev"), &[ip]),
            vec![DnsRecord { kind: "A", name: "@".into(), value: "203.0.113.7".into() }]
        );
    }

    #[test]
    fn expected_records_sufixo_de_dois_niveis() {
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        let a = |name: &str| DnsRecord { kind: "A", name: name.into(), value: "203.0.113.7".into() };
        assert_eq!(expected_records("cliente.com.br", None, &[ip]), vec![a("@")]);
        assert_eq!(expected_records("app.cliente.com.br", None, &[ip]), vec![a("app")]);
        assert_eq!(expected_records("www.loja.co.uk", None, &[ip]), vec![a("www")]);
        // ccTLD sem segundo nível conhecido continua com 2 rótulos.
        assert_eq!(expected_records("app.empresa.io", None, &[ip]), vec![a("app")]);
    }

    #[test]
    fn expected_records_subdominio_tem_cname_e_a() {
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        assert_eq!(
            expected_records("app.exemplo.com", Some("exemplo.cais.dev"), &[ip]),
            vec![
                DnsRecord { kind: "CNAME", name: "app".into(), value: "exemplo.cais.dev".into() },
                DnsRecord { kind: "A", name: "app".into(), value: "203.0.113.7".into() },
            ]
        );
        assert_eq!(
            expected_records("app.exemplo.com", None, &[ip]),
            vec![DnsRecord { kind: "A", name: "app".into(), value: "203.0.113.7".into() }]
        );
    }

    #[tokio::test]
    async fn criacao_de_app_gera_dominio_automatico_so_com_base_definida() {
        let (addr, _, _tx) = spawn_api().await;
        let (s, v) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "semauto", "image": "nginx", "port": 80 })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let id = v["id"].as_i64().unwrap();
        let (s, v) = req_json(addr, "GET", &format!("/api/apps/{id}/domains"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v, json!([]));

        let (s, v) = req_json(
            addr,
            "PUT",
            "/api/settings",
            Some(ADMIN_TOKEN),
            Some(json!({ "apps_base_domain": "exemplo.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["apps_base_domain"], json!("exemplo.com"));
        let (s, v) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "site", "image": "nginx", "port": 80 })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let id = v["id"].as_i64().unwrap();
        let (s, v) = req_json(addr, "GET", &format!("/api/apps/{id}/domains"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        let auto = v
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["domain"] == json!("site.exemplo.com"))
            .expect("domínio automático ausente");
        assert_eq!(auto["is_default"], json!(true));
    }

    #[tokio::test]
    async fn colisao_do_dominio_automatico_nao_quebra_a_criacao() {
        let (addr, _, _tx) = spawn_api().await;
        let (s, v) = req_json(
            addr,
            "PUT",
            "/api/settings",
            Some(ADMIN_TOKEN),
            Some(json!({ "apps_base_domain": "exemplo.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        // outro app já ocupa o nome que o automático do "site" geraria
        let (s, v) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "outro", "image": "nginx", "port": 80, "domain": "site.exemplo.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (s, v) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "site", "image": "nginx", "port": 80 })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let id = v["id"].as_i64().unwrap();
        let (s, v) = req_json(addr, "GET", &format!("/api/apps/{id}/domains"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(v.as_array().unwrap().iter().all(|d| d["is_default"] != json!(true)));
    }

    #[tokio::test]
    async fn lista_e_detalhe_mostram_o_dominio_principal_do_app() {
        let (addr, _, _tx) = spawn_api().await;
        let (s, v) =
            req_json(addr, "POST", "/api/apps", Some(ADMIN_TOKEN), Some(json!({ "name": "sem", "image": "nginx" })))
                .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(v["primary_domain"].is_null(), "sem domínio nenhum: {v}");
        let (s, v) =
            req_json(addr, "PUT", "/api/settings", Some(ADMIN_TOKEN), Some(json!({ "apps_base_domain": "base.com" })))
                .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (s, v) =
            req_json(addr, "POST", "/api/apps", Some(ADMIN_TOKEN), Some(json!({ "name": "site", "image": "nginx" })))
                .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let id = v["id"].as_i64().unwrap();
        assert_eq!(v["primary_domain"], "site.base.com", "{v}");
        // O domínio próprio marcado como principal passa na frente do automático.
        let (s, v) = req_json(
            addr,
            "POST",
            &format!("/api/apps/{id}/domains"),
            Some(ADMIN_TOKEN),
            Some(json!({ "domain": "loja.cliente.com.br", "is_primary": true })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (s, v) = req_json(addr, "GET", "/api/apps", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let por_nome =
            |nome: &str| v.as_array().unwrap().iter().find(|a| a["name"] == nome).unwrap()["primary_domain"].clone();
        assert_eq!(por_nome("site"), "loja.cliente.com.br");
        assert_eq!(por_nome("sem"), "sem.base.com", "o app antigo ganhou o automático ao salvar a base");
        let (s, v) = req_json(addr, "GET", &format!("/api/apps/{id}"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["primary_domain"], "loja.cliente.com.br");
    }

    #[tokio::test]
    async fn trocar_a_base_troca_o_dominio_automatico_e_mantem_o_proprio() {
        let (addr, _, _tx) = spawn_api().await;
        let put_base = |base: serde_json::Value| async move {
            let (s, v) =
                req_json(addr, "PUT", "/api/settings", Some(ADMIN_TOKEN), Some(json!({ "apps_base_domain": base })))
                    .await;
            assert_eq!(s, StatusCode::OK, "{v}");
        };
        let dominios = |id: i64| async move {
            let (s, v) = req_json(addr, "GET", &format!("/api/apps/{id}/domains"), Some(ADMIN_TOKEN), None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let mut d: Vec<String> =
                v.as_array().unwrap().iter().map(|d| d["domain"].as_str().unwrap().to_string()).collect();
            d.sort();
            d
        };
        put_base(json!("antiga.com")).await;
        let (s, v) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "site", "image": "nginx", "port": 80 })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let id = v["id"].as_i64().unwrap();
        let (s, v) = req_json(
            addr,
            "POST",
            &format!("/api/apps/{id}/domains"),
            Some(ADMIN_TOKEN),
            Some(json!({ "domain": "loja.cliente.com.br" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(dominios(id).await, ["loja.cliente.com.br", "site.antiga.com"]);
        // O automático vira o principal e ganha senha: a troca da base não pode perder nenhum dos dois.
        let (s, v) = req_json(
            addr,
            "POST",
            &format!("/api/apps/{id}/domains"),
            Some(ADMIN_TOKEN),
            Some(json!({ "domain": "site.antiga.com", "is_primary": true, "basic_auth_user": "eu", "basic_auth_password": "segredo" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");

        put_base(json!("nova.com")).await;
        assert_eq!(dominios(id).await, ["loja.cliente.com.br", "site.nova.com"]);
        let (_, v) = req_json(addr, "GET", &format!("/api/apps/{id}/domains"), Some(ADMIN_TOKEN), None).await;
        let novo = v.as_array().unwrap().iter().find(|d| d["domain"] == json!("site.nova.com")).unwrap();
        assert_eq!((novo["is_primary"].clone(), novo["has_basic_auth"].clone()), (json!(true), json!(true)), "{novo}");
        let (s, _) = req_raw(addr, "GET", "/tls/ask?domain=site.antiga.com", &[], &[]).await;
        assert_ne!(s, StatusCode::OK, "o endereço da base antiga não pode mais ganhar certificado");

        // Gravar a mesma base de novo não apaga nada; base vazia só remove o automático.
        put_base(json!("nova.com")).await;
        assert_eq!(dominios(id).await, ["loja.cliente.com.br", "site.nova.com"]);
        put_base(json!(null)).await;
        assert_eq!(dominios(id).await, ["loja.cliente.com.br"]);
    }

    #[tokio::test]
    async fn trocar_a_base_com_o_nome_novo_ocupado_so_remove_o_antigo() {
        let (addr, _, _tx) = spawn_api().await;
        let (s, v) = req_json(
            addr,
            "PUT",
            "/api/settings",
            Some(ADMIN_TOKEN),
            Some(json!({ "apps_base_domain": "antiga.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let mut ids = Vec::new();
        for corpo in [
            json!({ "name": "site", "image": "nginx", "port": 80 }),
            json!({ "name": "outro", "image": "nginx", "port": 80, "domain": "site.nova.com" }),
        ] {
            let (s, v) = req_json(addr, "POST", "/api/apps", Some(ADMIN_TOKEN), Some(corpo)).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            ids.push(v["id"].as_i64().unwrap());
        }
        let (s, v) =
            req_json(addr, "PUT", "/api/settings", Some(ADMIN_TOKEN), Some(json!({ "apps_base_domain": "nova.com" })))
                .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (_, v) = req_json(addr, "GET", &format!("/api/apps/{}/domains", ids[0]), Some(ADMIN_TOKEN), None).await;
        assert_eq!(v, json!([]), "site.nova.com já é de outro app: o antigo sai sem substituto");
    }

    #[tokio::test]
    async fn tls_ask_responde_200_so_para_dominio_cadastrado() {
        let (addr, _, _tx) = spawn_api().await;
        let (s, v) = req_json(
            addr,
            "PUT",
            "/api/settings",
            Some(ADMIN_TOKEN),
            Some(json!({ "apps_base_domain": "exemplo.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (s, v) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "app", "image": "nginx", "port": 80 })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");

        let (s, body) = req_raw(addr, "GET", "/tls/ask?domain=app.exemplo.com", &[], &[]).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body, "");
        // Domínio guardado no campo antigo apps.domain também é atendido pelo proxy.
        let (s, v) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "legado", "image": "nginx", "port": 80, "domain": "legado.outro.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (s, _) = req_raw(addr, "GET", "/tls/ask?domain=legado.outro.com", &[], &[]).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = req_raw(addr, "GET", "/tls/ask?domain=naoexiste.exemplo.com", &[], &[]).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = req_raw(addr, "GET", "/tls/ask", &[], &[]).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = req_raw(addr, "GET", "/tls/ask?domain=ruim", &[], &[]).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn put_settings_recusa_base_invalida_sem_gravar_nada() {
        let (addr, _, _tx) = spawn_api().await;
        for ruim in ["sem-ponto", "exemplo.123", "com espaco.com", "*.exemplo.com"] {
            let (s, _) =
                req_json(addr, "PUT", "/api/settings", Some(ADMIN_TOKEN), Some(json!({ "apps_base_domain": ruim })))
                    .await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "aceitou {ruim}");
        }
        // base inválida junto com outro campo: nem o outro campo pode ser gravado
        let (s, _) = req_json(
            addr,
            "PUT",
            "/api/settings",
            Some(ADMIN_TOKEN),
            Some(json!({ "hook_domain": "hooks.exemplo.com", "apps_base_domain": "sem-ponto" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, v) = req_json(addr, "GET", "/api/settings", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["hook_domain"], json!(null));
        assert_eq!(v["apps_base_domain"], json!(null));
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

        // Sem monitor a página não afirma que está tudo operacional.
        let (st, html) = req_raw(addr, "GET", "/status", &[], &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert!(html.contains("Nenhum monitor ativo"), "{html}");
        assert!(!html.contains("Todos os sistemas operacionais"), "{html}");
        let (s, v) = req_json(
            addr,
            "POST",
            "/api/uptime",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "painel", "target": "http://127.0.0.1:1/healthz" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");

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

    #[tokio::test]
    async fn cloudflare_suite_github_app_pr_preview_fork_isolation_secrets_nodes_and_mcp_routes() {
        use axum::{
            Json as AxJson, Router as AxRouter,
            routing::{delete as ax_delete, get as ax_get, post as ax_post, put as ax_put},
        };

        let rc_cert = rcgen::generate_simple_self_signed(["*.example.com".to_string()]).unwrap();
        let origin_cert_pem = rc_cert.cert.pem();

        let mock_router = AxRouter::new()
            .route("/client/v4/user/tokens/verify", ax_get(|| async { AxJson(json!({"success": true, "result": {"status": "active"}})) }))
            .route("/client/v4/accounts", ax_get(|| async { AxJson(json!({"success": true, "result": [{"id": "acc1", "name": "Conta"}]})) }))
            .route("/client/v4/zones", ax_get(|| async { AxJson(json!({"success": true, "result": [{"id": "z1", "name": "example.com", "account": {"id": "acc1"}, "plan": {"legacy_id": "free"}}]})) }))
            .route(
                "/client/v4/zones/z1/dns_records",
                ax_get(|| async { AxJson(json!({"success": true, "result": []})) })
                    .post(|AxJson(body): AxJson<serde_json::Value>| async move {
                        AxJson(json!({"success": true, "result": {"id": "rec-99", "type": body["type"], "name": body["name"], "content": body["content"], "proxied": body["proxied"]}}))
                    }),
            )
            .route("/client/v4/zones/z1/dns_records/rec-99", ax_delete(|| async { AxJson(json!({"success": true, "result": {"id": "rec-99"}})) }))
            .route("/client/v4/zones/z1/purge_cache", ax_post(|| async { AxJson(json!({"success": true, "result": {"id": "z1"}})) }))
            .route("/client/v4/accounts/acc1/cfd_tunnel", ax_post(|| async { AxJson(json!({"success": true, "result": {"id": "tun1", "name": "cais-tunnel", "token": "tun-secret-token"}})) }))
            .route("/client/v4/accounts/acc1/cfd_tunnel/tun1", ax_delete(|| async { AxJson(json!({"success": true, "result": {"id": "tun1"}})) }))
            .route("/client/v4/accounts/acc1/cfd_tunnel/tun1/configurations", ax_put(|| async { AxJson(json!({"success": true, "result": {}})) }))
            .route("/client/v4/accounts/acc1/r2/buckets", ax_post(|| async { AxJson(json!({"success": true, "result": {}})) }))
            .route("/client/v4/certificates", ax_post(move || {
                let pem = origin_cert_pem.clone();
                async move { AxJson(json!({"success": true, "result": {"id": "orig1", "certificate": pem, "expires_on": "2041-12-01T00:00:00Z"}})) }
            }))
            .route("/client/v4/accounts/acc1/access/apps", ax_post(|| async { AxJson(json!({"success": true, "result": {"id": "accapp1", "aud": "aud-123"}})) }))
            .route("/client/v4/accounts/acc1/access/apps/accapp1", ax_delete(|| async { AxJson(json!({"success": true, "result": {"id": "accapp1"}})) }))
            .route("/client/v4/accounts/acc1/access/apps/accapp1/policies", ax_post(|| async { AxJson(json!({"success": true, "result": {"id": "pol1"}})) }))
            .route("/gh/app-manifests/mock_code/conversions", ax_post(|| async {
                AxJson(json!({
                    "id": 7771,
                    "slug": "cais-preview-bot",
                    "name": "Cais Preview Bot",
                    "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
                    "webhook_secret": "whsec_gh_manifest",
                    "client_id": "Iv1.123",
                    "client_secret": "cs_secret",
                    "html_url": "https://github.com/apps/cais-preview-bot"
                }))
            }))
            .route("/api/keyhybrid/health", ax_get(|| async { AxJson(json!({"ok": true})) }))
            .route("/api/keyhybrid/keys", ax_get(|| async { AxJson(json!([{"alias": "OPENAI_API_KEY", "kind": "ai", "namespace": "app/prod", "version": 1}])) }))
            .route("/agent/health", ax_get(|| async { AxJson(json!({"ok": true, "docker_version": "28.0.1"})) }))
            .route("/agent/metrics", ax_get(|| async { AxJson(json!({"cpu_pct": 12.0, "memory_used_mb": 256, "memory_total_mb": 2048, "disk_used_gb": 5.0, "disk_total_gb": 50.0, "uptime_secs": 100})) }))
            .route("/agent/cleanup", ax_post(|| async { AxJson(json!({"ran": true, "containers_pruned": "", "images_pruned": "", "builder_pruned": ""})) }));

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_router).await;
        });

        let dir = std::env::temp_dir().join(format!("cais-r4b-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(":memory:").unwrap();
        let hash = token_hash(ADMIN_TOKEN);
        db.set_setting(TOKEN_HASH_KEY, &hash).unwrap();
        let (ctx, _tx) = deploy::test_ctx(db, dir.clone());
        *ctx.admin_token_hash.write().unwrap() = Some(hash);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let r = router(ctx.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, r.into_make_service_with_connect_info::<SocketAddr>()).await;
        });

        // Cloudflare suite
        let (s, tpl) =
            req_json(addr, "GET", "/api/integrations/cloudflare/template-url", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(tpl["url"].as_str().unwrap().contains("dash.cloudflare.com/profile/api-tokens"));

        let (s, cf_conn) = req_json(
            addr,
            "POST",
            "/api/integrations/cloudflare/connect",
            Some(ADMIN_TOKEN),
            Some(json!({ "token": "cf-tok-secret", "api_base": format!("http://{mock_addr}/client/v4") })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{cf_conn}");
        assert_eq!(cf_conn["zones"][0]["zone_id"], "z1");

        let (s, zones) = req_json(addr, "GET", "/api/integrations/cloudflare/zones", Some(ADMIN_TOKEN), None).await;
        assert_eq!((s, zones[0]["name"].as_str()), (StatusCode::OK, Some("example.com")));

        let (s, tun) = req_json(
            addr,
            "POST",
            "/api/integrations/cloudflare/tunnel/setup",
            Some(ADMIN_TOKEN),
            Some(json!({ "zone_id": "z1" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{tun}");
        assert_eq!(tun["cname_target"], "tun1.cfargotunnel.com");
        assert!(!tun.to_string().contains("tun-secret-token"));

        let (s, r2) = req_json(
            addr,
            "POST",
            "/api/integrations/cloudflare/r2/setup",
            Some(ADMIN_TOKEN),
            Some(json!({ "bucket": "cais-bkp" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{r2}");
        assert_eq!(r2["endpoint"], "https://acc1.r2.cloudflarestorage.com");

        let (s, orig) = req_json(
            addr,
            "POST",
            "/api/integrations/cloudflare/origin-ca",
            Some(ADMIN_TOKEN),
            Some(json!({ "domains": ["*.example.com"] })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{orig}");
        assert!(!orig.to_string().contains("PRIVATE KEY"));
        assert_eq!(ctx.db.custom_certificates().unwrap().len(), 1);

        // Sem usuários nem allowed_emails, Access toggle deve falhar fechado (400).
        let (s_acc_deny, _) = req_json(
            addr,
            "POST",
            "/api/integrations/cloudflare/access/toggle",
            Some(ADMIN_TOKEN),
            Some(json!({ "enabled": true, "domain": "panel.example.com", "zone_id": "z1" })),
        )
        .await;
        assert_eq!(s_acc_deny, StatusCode::BAD_REQUEST);

        let (s, acc_on) = req_json(
            addr,
            "POST",
            "/api/integrations/cloudflare/access/toggle",
            Some(ADMIN_TOKEN),
            Some(json!({
                "enabled": true,
                "domain": "panel.example.com",
                "zone_id": "z1",
                "allowed_emails": ["ops@example.com"]
            })),
        )
        .await;
        assert_eq!((s, acc_on["enabled"].as_bool()), (StatusCode::OK, Some(true)));
        let (s, acc_off) = req_json(
            addr,
            "POST",
            "/api/integrations/cloudflare/access/toggle",
            Some(ADMIN_TOKEN),
            Some(json!({ "enabled": false, "domain": "panel.example.com", "zone_id": "z1" })),
        )
        .await;
        assert_eq!((s, acc_off["enabled"].as_bool()), (StatusCode::OK, Some(false)));

        let (s, dns) = req_json(
            addr,
            "POST",
            "/api/integrations/cloudflare/dns/sync",
            Some(ADMIN_TOKEN),
            Some(json!({ "zone_id": "z1", "domain": "api.example.com" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{dns}");
        assert_eq!(ctx.db.cloudflare_dns_records(None, None).unwrap().len(), 1);

        // Integrações mascaradas não expõem config_enc/token
        let (s, integs) = req_json(addr, "GET", "/api/integrations", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(!integs.to_string().contains("cf-tok-secret"));

        // GitHub App Manifest Flow + Callback público validado por state nonce
        let (s, mf) = req_json(addr, "GET", "/api/integrations/github/manifest", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK, "{mf}");
        let gh_state = mf["state"].as_str().unwrap();
        let (s_cb, cb_body) = req_raw(
            addr,
            "GET",
            &format!("/api/integrations/github/callback?code=mock_code&state={gh_state}&installation_id=888&api_base=http://{mock_addr}/gh"),
            &[],
            &[],
        )
        .await;
        assert_eq!(s_cb, StatusCode::OK, "{cb_body}");
        let (s, gh_list) = req_json(addr, "GET", "/api/integrations/github/apps", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(gh_list.as_array().unwrap().len(), 1);
        assert!(!gh_list.to_string().contains("PRIVATE KEY"));
        let gh_db_id = gh_list[0]["id"].as_i64().unwrap();

        // KeyHybrid + Providers + Secrets Sync
        let (s, kh) = req_json(
            addr,
            "POST",
            "/api/secrets/keyhybrid/setup-managed",
            Some(ADMIN_TOKEN),
            Some(json!({
                "name": "kh-main",
                "endpoint": format!("http://{mock_addr}"),
                "token": "kh_st_0123456789abcde_fedcba9876543210"
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{kh}");
        let kh_id = kh["provider"]["id"].as_i64().unwrap();
        assert_eq!(kh["provider"]["capabilities"]["supports_proxy"], true);

        let (s, p_test) =
            req_json(addr, "POST", &format!("/api/secrets/providers/{kh_id}/test"), Some(ADMIN_TOKEN), None).await;
        assert_eq!((s, p_test["ok"].as_bool()), (StatusCode::OK, Some(true)));
        let (s, p_keys) = req_json(
            addr,
            "GET",
            &format!("/api/secrets/providers/{kh_id}/keys?namespace=app/prod"),
            Some(ADMIN_TOKEN),
            None,
        )
        .await;
        assert_eq!((s, p_keys["keys"][0].as_str()), (StatusCode::OK, Some("OPENAI_API_KEY")));

        // App com secrets zero_exposure + pr_previews_enabled + fork PR isolation
        ctx.db.upsert_shared_env("global", "SHARED_PROD_KEY", "super-global-secret", true).unwrap();
        let (s, app_v) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(ADMIN_TOKEN),
            Some(json!({
                "name": "myapp",
                "git_url": "https://github.com/org/repo",
                "port": 3000,
                "env": { "APP_SECRET": "app-secret-123" },
                "build_secrets": { "NPM_TOKEN": "npm-secret-456" },
                "secret_provider_id": kh_id,
                "secret_namespace": "app/prod",
                "secret_mode": "zero_exposure",
                "cf_zone_id": "z1",
                "pr_previews_enabled": true
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{app_v}");
        let app_id = app_v["id"].as_i64().unwrap();
        // O PEM daqui é falso: liga o App direto no banco (o import, que confere a instalação, tem teste próprio).
        let liga_gh = crate::db::AppPatch { github_app_id: PatchField::Value(gh_db_id), ..Default::default() };
        ctx.db.patch_app_checked(app_id, &liga_gh, |_| Ok(())).unwrap();

        let (s, sync_v) =
            req_json(addr, "POST", &format!("/api/apps/{app_id}/secrets/sync"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK, "{sync_v}");
        assert!(!sync_v.to_string().contains("kh_st_0123456789"));

        let pr_open = json!({
            "action": "opened",
            "number": 42,
            "pull_request": {
                "head": { "ref": "feat/fork", "sha": "0123456789abcdef0123456789abcdef01234567", "repo": { "full_name": "stranger/repo" } },
                "base": { "ref": "main", "sha": "fedcba9876543210fedcba9876543210fedcba98", "repo": { "full_name": "org/repo" } }
            }
        })
        .to_string();
        let sig = format!("sha256={}", hex(&hook::hmac_sha256(b"whsec_gh_manifest", pr_open.as_bytes())));
        let (s_pr, pr_resp) = req_raw(
            addr,
            "POST",
            HOOK_PATH,
            &[("content-type", "application/json"), ("x-github-event", "pull_request"), ("x-hub-signature-256", &sig)],
            pr_open.as_bytes(),
        )
        .await;
        assert_eq!(s_pr, StatusCode::ACCEPTED, "{pr_resp}");
        assert!(pr_resp.contains("pr-42-myapp.example.com"), "{pr_resp}");

        // Isolamento estrito de fork: child preview tem zero env/build_secrets/environment_id/secret_provider!
        let prev_child = ctx.db.apps().unwrap().into_iter().find(|a| a.name == "pr-42-myapp").unwrap();
        assert!(prev_child.env.is_empty());
        assert!(prev_child.build_secrets.is_empty());
        assert_eq!(prev_child.environment_id, None);
        assert_eq!(prev_child.secret_provider_id, None);
        assert_eq!(prev_child.secret_mode, "native");

        let (s, prevs) = req_json(addr, "GET", &format!("/api/apps/{app_id}/previews"), Some(ADMIN_TOKEN), None).await;
        assert_eq!((s, prevs[0]["from_fork"].as_bool()), (StatusCode::OK, Some(true)));

        let pr_close = json!({
            "action": "closed",
            "number": 42,
            "pull_request": {
                "head": { "ref": "feat/fork", "sha": "0123456789abcdef0123456789abcdef01234567", "repo": { "full_name": "stranger/repo" } },
                "base": { "ref": "main", "sha": "fedcba9876543210fedcba9876543210fedcba98", "repo": { "full_name": "org/repo" } }
            }
        })
        .to_string();
        let sig_c = format!("sha256={}", hex(&hook::hmac_sha256(b"whsec_gh_manifest", pr_close.as_bytes())));
        let (s_cl, _) = req_raw(
            addr,
            "POST",
            HOOK_PATH,
            &[
                ("content-type", "application/json"),
                ("x-github-event", "pull_request"),
                ("x-hub-signature-256", &sig_c),
            ],
            pr_close.as_bytes(),
        )
        .await;
        assert_eq!(s_cl, StatusCode::OK);
        assert!(ctx.db.pr_previews(Some(app_id)).unwrap().is_empty());

        // Nodes + Tailscale + MCP + Cleanup
        let (s, node_v) = req_json(
            addr,
            "POST",
            "/api/nodes",
            Some(ADMIN_TOKEN),
            Some(json!({
                "name": "worker-1",
                "address": "100.64.0.5",
                "agent_url": format!("http://{mock_addr}"),
                "token": "agent-tok-secret",
                "tailscale_ip": "100.64.0.5",
                "role": "both"
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{node_v}");
        let nid = node_v["id"].as_i64().unwrap();
        let (s, chk) = req_json(addr, "POST", &format!("/api/nodes/{nid}/check"), Some(ADMIN_TOKEN), None).await;
        assert_eq!((s, chk["status"].as_str()), (StatusCode::OK, Some("online")));
        assert!(chk["metrics"]["cpu_pct"].is_number());

        let (s, ts_scr) = req_json(
            addr,
            "POST",
            "/api/integrations/tailscale/bootstrap-script",
            Some(ADMIN_TOKEN),
            Some(json!({ "auth_key": "tskey-auth-abc", "hostname": "worker-1", "tags": "tag:prod,tag:cais" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{ts_scr}");
        assert!(ts_scr["script"].as_str().unwrap().contains("--advertise-tags='tag:prod,tag:cais'"));

        let (s, mcp_tools) = req_json(
            addr,
            "POST",
            "/mcp",
            Some(ADMIN_TOKEN),
            Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(mcp_tools["result"]["tools"].as_array().unwrap().len(), 16);

        // RBAC por tool em POST /mcp com tokens 'read' e 'deploy' via HTTP
        let (su, _) = req_json(
            addr,
            "POST",
            "/api/users",
            Some(ADMIN_TOKEN),
            Some(json!({ "email": "mcp@cais.local", "name": "MCP", "password": "Password#1234", "role": "owner" })),
        )
        .await;
        assert_eq!(su, StatusCode::OK);
        let (_, ro_v) = req_json(
            addr,
            "POST",
            "/api/tokens",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "mcp-ro", "scope": "read" })),
        )
        .await;
        let ro_tok = ro_v["token"].as_str().unwrap();
        let (_, dep_v) = req_json(
            addr,
            "POST",
            "/api/tokens",
            Some(ADMIN_TOKEN),
            Some(json!({ "name": "mcp-dep", "scope": "deploy" })),
        )
        .await;
        let dep_tok = dep_v["token"].as_str().unwrap();

        let (s_ro_list, ro_list) = req_json(
            addr,
            "POST",
            "/mcp",
            Some(ro_tok),
            Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })),
        )
        .await;
        assert_eq!(s_ro_list, StatusCode::OK);
        assert_eq!(ro_list["result"]["tools"].as_array().unwrap().len(), 16);
        let (s_ro_apps, ro_apps) = req_json(
            addr,
            "POST",
            "/mcp",
            Some(ro_tok),
            Some(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "list_apps", "arguments": {} } })),
        )
        .await;
        assert_eq!(s_ro_apps, StatusCode::OK);
        assert!(ro_apps.get("result").is_some(), "{ro_apps}");
        let (s_ro_deny, ro_deny) = req_json(
            addr,
            "POST",
            "/mcp",
            Some(ro_tok),
            Some(json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "trigger_deploy", "arguments": { "app_id": app_id } } })),
        )
        .await;
        assert_eq!(s_ro_deny, StatusCode::OK);
        assert_eq!(ro_deny["error"]["code"], -32003, "{ro_deny}");

        let (s_dep_ok, dep_ok) = req_json(
            addr,
            "POST",
            "/mcp",
            Some(dep_tok),
            Some(json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": { "name": "trigger_deploy", "arguments": { "app_id": app_id } } })),
        )
        .await;
        assert_eq!(s_dep_ok, StatusCode::OK);
        assert!(dep_ok.get("result").is_some(), "{dep_ok}");
        let (s_dep_deny, dep_deny) = req_json(
            addr,
            "POST",
            "/mcp",
            Some(dep_tok),
            Some(json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": { "name": "trigger_backup", "arguments": { "target_id": 1 } } })),
        )
        .await;
        assert_eq!(s_dep_deny, StatusCode::OK);
        assert_eq!(dep_deny["error"]["code"], -32003, "{dep_deny}");

        let (s, _) = req_json(addr, "POST", "/api/cleanup", Some(ADMIN_TOKEN), Some(json!({ "force": true }))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            req_json(addr, "DELETE", &format!("/api/nodes/{nid}"), Some(ADMIN_TOKEN), None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            req_json(addr, "DELETE", &format!("/api/secrets/providers/{kh_id}"), Some(ADMIN_TOKEN), None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            req_json(addr, "DELETE", &format!("/api/integrations/github/{gh_db_id}"), Some(ADMIN_TOKEN), None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            req_json(addr, "DELETE", "/api/integrations/cloudflare", Some(ADMIN_TOKEN), None).await.0,
            StatusCode::OK
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cloudflare_access_sso_jwt_middleware_validates_jwt_and_enforces_rbac() {
        use axum::{Json as AxJson, Router as AxRouter, routing::get as ax_get};
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use rustls::SignatureScheme;

        fn read_tlv(data: &[u8]) -> (u8, &[u8], &[u8]) {
            let tag = data[0];
            let (len, hdr) = if data[1] < 0x80 {
                (data[1] as usize, 2)
            } else if data[1] == 0x81 {
                (data[2] as usize, 3)
            } else {
                (((data[2] as usize) << 8) | data[3] as usize, 4)
            };
            (tag, &data[hdr..hdr + len], &data[hdr + len..])
        }

        let der = PrivateKeyDer::from_pem_slice(TEST_PKCS8_PEM.as_bytes()).unwrap();
        let key = ring::default_provider().key_provider.load_private_key(der).unwrap();
        let spki = key.public_key().unwrap();
        let (_, spki_body, _) = read_tlv(spki.as_ref());
        let (_, _, rest) = read_tlv(spki_body);
        let (_, bits, _) = read_tlv(rest);
        let (_, rsa_body, _) = read_tlv(&bits[1..]);
        let (_, n, rest2) = read_tlv(rsa_body);
        let (_, e, _) = read_tlv(rest2);
        let jwks = json!({
            "keys": [{
                "kty": "RSA", "alg": "RS256", "kid": "cf-k1",
                "n": URL_SAFE_NO_PAD.encode(n.strip_prefix(&[0]).unwrap_or(n)),
                "e": URL_SAFE_NO_PAD.encode(e.strip_prefix(&[0]).unwrap_or(e)),
            }]
        });

        let jwks_srv =
            AxRouter::new().route("/cdn-cgi/access/certs", ax_get(move || async move { AxJson(jwks.clone()) }));
        let jwks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let jwks_addr = jwks_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(jwks_listener, jwks_srv).await;
        });

        let sign_jwt = |claims: serde_json::Value| {
            let hdr = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"alg": "RS256", "kid": "cf-k1"})).unwrap());
            let pay = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
            let msg = format!("{hdr}.{pay}");
            let sig = key.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256]).unwrap().sign(msg.as_bytes()).unwrap();
            format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig))
        };

        let (addr, _ctx, _tx) = spawn_api().await;

        // Rejeita http://, path, query e credenciais em cf_access_team_domain; normaliza https://dominio/
        for bad_dom in [
            "http://evil.example.com",
            "https://org.cloudflareaccess.com/evil?x=1",
            "https://user@org.cloudflareaccess.com",
        ] {
            assert_eq!(
                req_json(
                    addr,
                    "PUT",
                    "/api/settings",
                    Some(ADMIN_TOKEN),
                    Some(json!({ "cf_access_team_domain": bad_dom }))
                )
                .await
                .0,
                StatusCode::BAD_REQUEST,
                "{bad_dom}"
            );
        }
        let (s_norm, norm_v) = req_json(
            addr,
            "PUT",
            "/api/settings",
            Some(ADMIN_TOKEN),
            Some(json!({ "cf_access_team_domain": "https://Org.CloudflareAccess.com/" })),
        )
        .await;
        assert_eq!(
            (s_norm, norm_v["cf_access_team_domain"].as_str()),
            (StatusCode::OK, Some("org.cloudflareaccess.com"))
        );

        let team_url = format!("http://{jwks_addr}");
        let (s, _) = req_json(
            addr,
            "PUT",
            "/api/settings",
            Some(ADMIN_TOKEN),
            Some(json!({ "cf_access_team_domain": team_url, "cf_access_aud": "aud-cais" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = req_json(
            addr,
            "POST",
            "/api/users",
            Some(ADMIN_TOKEN),
            Some(json!({ "email": "dev@cais.local", "name": "Dev", "password": "Password#1234", "role": "member" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        let now = now_unix_secs() as u64;
        let ok_jwt = sign_jwt(
            json!({ "sub": "u1", "email": "dev@cais.local", "iss": team_url, "aud": "aud-cais", "exp": now + 300 }),
        );
        let (s_get, _) = req_raw(addr, "GET", "/api/apps", &[("cf-access-jwt-assertion", &ok_jwt)], &[]).await;
        assert_eq!(s_get, StatusCode::OK);

        // Member autenticado via Access SSO continua bloqueado de alterar infra/settings.
        let (s_mem_deny, _) = req_raw(
            addr,
            "POST",
            "/api/nodes",
            &[("cf-access-jwt-assertion", &ok_jwt), ("content-type", "application/json")],
            b"{\"name\":\"x\"}",
        )
        .await;
        assert_eq!(s_mem_deny, StatusCode::FORBIDDEN);

        let bad_aud = sign_jwt(
            json!({ "sub": "u1", "email": "dev@cais.local", "iss": team_url, "aud": "outro", "exp": now + 300 }),
        );
        assert_eq!(
            req_raw(addr, "GET", "/api/apps", &[("cf-access-jwt-assertion", &bad_aud)], &[]).await.0,
            StatusCode::UNAUTHORIZED
        );

        let unknown = sign_jwt(
            json!({ "sub": "u2", "email": "stranger@evil.com", "iss": team_url, "aud": "aud-cais", "exp": now + 300 }),
        );
        assert_eq!(
            req_raw(addr, "GET", "/api/apps", &[("cf-access-jwt-assertion", &unknown)], &[]).await.0,
            StatusCode::FORBIDDEN
        );
    }

    async fn spawn_api_with_oauth_and_bootstrap(
        overrides: HashMap<String, oauth::OAuthEndpoints>,
        bootstrap_owner: Option<String>,
    ) -> (SocketAddr, Ctx, tokio::sync::watch::Sender<bool>) {
        let db = Db::open(":memory:").unwrap();
        let hash = token_hash(ADMIN_TOKEN);
        db.set_setting(TOKEN_HASH_KEY, &hash).unwrap();
        let (ctx, shutdown_tx) = deploy::test_ctx(db, std::env::temp_dir());
        *ctx.admin_token_hash.write().unwrap() = Some(hash);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router_with_oauth_override(ctx.clone(), Some(overrides), bootstrap_owner);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
        });
        (addr, ctx, shutdown_tx)
    }

    async fn spawn_api_with_oauth(
        overrides: HashMap<String, oauth::OAuthEndpoints>,
    ) -> (SocketAddr, Ctx, tokio::sync::watch::Sender<bool>) {
        spawn_api_with_oauth_and_bootstrap(overrides, None).await
    }

    async fn req_headers(addr: SocketAddr, method: &str, path: &str) -> (StatusCode, HeaderMap, String) {
        req_headers_with(addr, method, path, &[]).await
    }

    async fn req_headers_with(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, String) {
        let client: HyperClient<HttpConnector, Full<Bytes>> =
            HyperClient::builder(TokioExecutor::new()).build(HttpConnector::new());
        let mut b = hyper::Request::builder().method(method).uri(format!("http://{addr}{path}"));
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        let req = b.body(Full::new(Bytes::new())).unwrap();
        let res = client.request(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let raw = res.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&raw).into_owned())
    }

    fn extract_query_param(url: &str, key: &str) -> Option<String> {
        let query = url.split('?').nth(1)?.split('#').next()?;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == key
            {
                return Some(v.to_string());
            }
        }
        None
    }

    fn extract_fragment_param(url: &str, key: &str) -> Option<String> {
        let frag = url.split('#').nth(1)?;
        for pair in frag.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == key
            {
                return Some(v.to_string());
            }
        }
        None
    }

    #[derive(Clone)]
    struct MockOAuthState {
        gh_emails: Arc<Mutex<serde_json::Value>>,
        google_userinfo: Arc<Mutex<serde_json::Value>>,
        seen_verifiers: Arc<Mutex<Vec<String>>>,
    }

    async fn spawn_mock_oauth_server(st: MockOAuthState) -> String {
        use axum::extract::Form;
        use axum::routing::{get as ax_get, post as ax_post};
        use axum::{Json as AxJson, Router as AxRouter};

        let app = AxRouter::new()
            .route(
                "/token",
                ax_post(|State(s): State<MockOAuthState>, Form(form): Form<HashMap<String, String>>| async move {
                    if let Some(v) = form.get("code_verifier") {
                        s.seen_verifiers.lock().unwrap().push(v.clone());
                    }
                    let code = form.get("code").map(String::as_str).unwrap_or("");
                    if code == "bad-code" {
                        return (StatusCode::BAD_REQUEST, AxJson(json!({ "error": "invalid_grant" })));
                    }
                    (StatusCode::OK, AxJson(json!({ "access_token": format!("tok-{code}"), "token_type": "bearer" })))
                }),
            )
            .route(
                "/gh/user",
                ax_get(|| async move {
                    AxJson(json!({
                        "id": 424242,
                        "login": "octo-owner",
                        "name": "Octo Owner",
                        "avatar_url": "https://avatars.example.com/octo.png"
                    }))
                }),
            )
            .route(
                "/gh/emails",
                ax_get(|State(s): State<MockOAuthState>| async move { AxJson(s.gh_emails.lock().unwrap().clone()) }),
            )
            .route(
                "/google/userinfo",
                ax_get(
                    |State(s): State<MockOAuthState>| async move { AxJson(s.google_userinfo.lock().unwrap().clone()) },
                ),
            )
            .with_state(st);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[test]
    fn oauth_env_fallback_and_public_origin_normalization_work() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "127.0.0.1:8700".parse().unwrap());
        assert_eq!(public_origin_from(None, None, &h), "http://127.0.0.1:8700");
        assert_eq!(
            public_origin_from(Some("https://painel.exemplo.com/extra/path/"), Some("hook.exemplo.com"), &h),
            "https://painel.exemplo.com"
        );
        assert_eq!(public_origin_from(None, Some("hook.exemplo.com"), &h), "https://hook.exemplo.com");

        h.insert("x-forwarded-proto", "https".parse().unwrap());
        h.insert(header::HOST, "cais.local".parse().unwrap());
        assert_eq!(public_origin_from(None, None, &h), "https://cais.local");

        let from_env = resolve_oauth_config_from(oauth::Provider::Github, None, Some("env-cid"), Some("env-sec"));
        assert!(from_env.enabled);
        assert!(from_env.from_env);
        assert!(from_env.has_client_secret);
        assert_eq!(from_env.client_id, "env-cid");
    }

    #[tokio::test]
    async fn oauth_github_google_bootstrap_2fa_and_recovery_codes_flow() {
        let mock_state = MockOAuthState {
            gh_emails: Arc::new(Mutex::new(json!([
                { "email": "owner@empresa.com", "primary": true, "verified": true }
            ]))),
            google_userinfo: Arc::new(Mutex::new(json!({
                "sub": "google-dev-1",
                "email": "dev@empresa.com",
                "email_verified": true,
                "name": "Dev Google",
                "picture": "https://img.example.com/dev.png"
            }))),
            seen_verifiers: Arc::new(Mutex::new(Vec::new())),
        };
        let mock_base = spawn_mock_oauth_server(mock_state.clone()).await;
        let overrides = HashMap::from([
            (
                "github".to_string(),
                oauth::OAuthEndpoints {
                    auth_url: format!("{mock_base}/gh/auth"),
                    token_url: format!("{mock_base}/token"),
                    user_url: format!("{mock_base}/gh/user"),
                    emails_url: Some(format!("{mock_base}/gh/emails")),
                },
            ),
            (
                "google".to_string(),
                oauth::OAuthEndpoints {
                    auth_url: format!("{mock_base}/gg/auth"),
                    token_url: format!("{mock_base}/token"),
                    user_url: format!("{mock_base}/google/userinfo"),
                    emails_url: None,
                },
            ),
        ]);
        let (addr, ctx, _tx) = spawn_api_with_oauth(overrides).await;

        // 1) Legacy admin@local em /api/auth/me e rejeição em /api/auth/totp/setup.
        let (s_me_leg, me_leg) = req_json(addr, "GET", "/api/auth/me", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s_me_leg, StatusCode::OK);
        assert_eq!(me_leg["user"]["is_legacy_token"], true);
        assert_eq!(me_leg["user"]["role"], "owner");
        assert_eq!(me_leg["user"]["status"], "active");
        assert_eq!(me_leg["user"]["providers"], json!([]));
        assert_eq!(me_leg["user"]["recovery_codes_remaining"], 0);
        assert!(me_leg["user"]["permissions"]["apps"].as_array().unwrap().contains(&json!("delete")));
        assert_eq!(
            req_json(addr, "POST", "/api/auth/totp/setup", Some(ADMIN_TOKEN), None).await.0,
            StatusCode::BAD_REQUEST
        );

        // 2) Estado inicial dos provedores e validação de configuração OAuth.
        let (s_prov, prov0) = req_json(addr, "GET", "/api/auth/providers", None, None).await;
        assert_eq!((s_prov, prov0), (StatusCode::OK, json!({ "github": false, "google": false, "has_users": false })));

        let (s_start_dis, hdr_dis, _) = req_headers(addr, "GET", "/api/auth/oauth/github/start").await;
        assert_eq!(s_start_dis, StatusCode::FOUND);
        assert!(hdr_dis.get(header::LOCATION).unwrap().to_str().unwrap().ends_with("/?auth_error=provider_disabled"));

        assert_eq!(
            req_json(
                addr,
                "PUT",
                "/api/auth/oauth/config/github",
                Some(ADMIN_TOKEN),
                Some(json!({ "enabled": true, "client_id": "gh-cid" })),
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        let (s_cfg_gh, cfg_gh) = req_json(
            addr,
            "PUT",
            "/api/auth/oauth/config/github",
            Some(ADMIN_TOKEN),
            Some(json!({ "enabled": true, "client_id": "gh-cid", "client_secret": "gh-super-secret" })),
        )
        .await;
        assert_eq!(s_cfg_gh, StatusCode::OK, "{cfg_gh}");
        assert_eq!(cfg_gh["has_client_secret"], true);
        assert_eq!(cfg_gh["from_env"], false);
        assert!(cfg_gh.get("client_secret").is_none());

        // Preserva secret existente quando client_secret é omitido.
        let (s_cfg_gh2, cfg_gh2) = req_json(
            addr,
            "PUT",
            "/api/auth/oauth/config/github",
            Some(ADMIN_TOKEN),
            Some(json!({ "enabled": true, "client_id": "gh-cid-2" })),
        )
        .await;
        assert_eq!(s_cfg_gh2, StatusCode::OK);
        assert_eq!(cfg_gh2["has_client_secret"], true);

        let (s_get_cfg, get_cfg) = req_json(addr, "GET", "/api/auth/oauth/config", Some(ADMIN_TOKEN), None).await;
        assert_eq!(s_get_cfg, StatusCode::OK);
        assert_eq!(get_cfg["providers"].as_array().unwrap().len(), 2);
        assert!(!serde_json::to_string(&get_cfg).unwrap().contains("gh-super-secret"));

        // 3) Fluxo GitHub: erro oauth_denied, state inválido, e bootstrap do 1º owner sem session token na URL.
        let (s_err, hdr_err, _) = req_headers(addr, "GET", "/api/auth/oauth/github/callback?error=access_denied").await;
        assert_eq!(s_err, StatusCode::FOUND);
        assert!(hdr_err.get(header::LOCATION).unwrap().to_str().unwrap().ends_with("/?auth_error=oauth_denied"));

        let (s_badst, hdr_badst, _) =
            req_headers(addr, "GET", "/api/auth/oauth/github/callback?code=c1&state=invalido").await;
        assert_eq!(s_badst, StatusCode::FOUND);
        assert!(hdr_badst.get(header::LOCATION).unwrap().to_str().unwrap().ends_with("/?auth_error=oauth_failed"));

        let (s_start, hdr_start, _) = req_headers(addr, "GET", "/api/auth/oauth/github/start").await;
        assert_eq!(s_start, StatusCode::FOUND);
        let auth_loc = hdr_start.get(header::LOCATION).unwrap().to_str().unwrap();
        assert!(auth_loc.contains("code_challenge_method=S256"), "{auth_loc}");
        let st_gh = extract_query_param(auth_loc, "state").unwrap();

        let (s_cb, hdr_cb, _) =
            req_headers(addr, "GET", &format!("/api/auth/oauth/github/callback?code=gh1&state={st_gh}")).await;
        assert_eq!(s_cb, StatusCode::FOUND);
        let cb_loc = hdr_cb.get(header::LOCATION).unwrap().to_str().unwrap();
        assert!(!cb_loc.contains("cais_sess_"), "session token nunca pode ir na URL");
        let ticket = extract_fragment_param(cb_loc, "oauth_ticket").unwrap();

        // Troca ticket single-use por sessão.
        let (s_ex, ex_body) =
            req_json(addr, "POST", "/api/auth/oauth/exchange", None, Some(json!({ "ticket": ticket }))).await;
        assert_eq!(s_ex, StatusCode::OK, "{ex_body}");
        let owner_sess = ex_body["token"].as_str().unwrap().to_string();
        assert_eq!(ex_body["user"]["role"], "owner");
        assert_eq!(ex_body["user"]["status"], "active");
        assert_eq!(ex_body["user"]["providers"], json!(["github"]));
        assert!(!mock_state.seen_verifiers.lock().unwrap().is_empty());

        // Reuso do ticket falha com 401.
        assert_eq!(
            req_json(addr, "POST", "/api/auth/oauth/exchange", None, Some(json!({ "ticket": ticket }))).await.0,
            StatusCode::UNAUTHORIZED
        );

        // 4) Google OAuth: não convidado (not_invited), e-mail não verificado (unverified_email) e convite ativado.
        assert_eq!(
            req_json(
                addr,
                "PUT",
                "/api/auth/oauth/config/google",
                Some(&owner_sess),
                Some(json!({ "enabled": true, "client_id": "gg-cid", "client_secret": "gg-sec" })),
            )
            .await
            .0,
            StatusCode::OK
        );

        // Não convidado -> not_invited + audit.
        let (_, hdr_g1, _) = req_headers(addr, "GET", "/api/auth/oauth/google/start").await;
        let st_g1 = extract_query_param(hdr_g1.get(header::LOCATION).unwrap().to_str().unwrap(), "state").unwrap();
        let (s_gcb1, hdr_gcb1, _) =
            req_headers(addr, "GET", &format!("/api/auth/oauth/google/callback?code=g1&state={st_g1}")).await;
        assert_eq!(s_gcb1, StatusCode::FOUND);
        assert!(hdr_gcb1.get(header::LOCATION).unwrap().to_str().unwrap().ends_with("/?auth_error=not_invited"));
        assert!(ctx.db.audit_logs(20).unwrap().iter().any(|a| a.action == "auth.oauth_denied"));

        // E-mail não verificado -> unverified_email.
        *mock_state.google_userinfo.lock().unwrap() = json!({
            "sub": "google-dev-1",
            "email": "dev@empresa.com",
            "email_verified": false,
            "name": "Dev Unverified"
        });
        let (_, hdr_g2, _) = req_headers(addr, "GET", "/api/auth/oauth/google/start").await;
        let st_g2 = extract_query_param(hdr_g2.get(header::LOCATION).unwrap().to_str().unwrap(), "state").unwrap();
        let (_, hdr_gcb2, _) =
            req_headers(addr, "GET", &format!("/api/auth/oauth/google/callback?code=g2&state={st_g2}")).await;
        assert!(hdr_gcb2.get(header::LOCATION).unwrap().to_str().unwrap().ends_with("/?auth_error=unverified_email"));

        // Convida dev sem senha -> ativa no login Google.
        let (s_inv, inv_u) = req_json(
            addr,
            "POST",
            "/api/users",
            Some(&owner_sess),
            Some(json!({ "email": "dev@empresa.com", "name": "Dev", "role": "developer" })),
        )
        .await;
        assert_eq!(s_inv, StatusCode::OK, "{inv_u}");
        assert_eq!(inv_u["status"], "invited");

        // Conta convidada sem senha nunca aceita login por senha.
        assert_eq!(
            req_json(
                addr,
                "POST",
                "/api/auth/login",
                None,
                Some(json!({ "email": "dev@empresa.com", "password": "" })),
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );

        *mock_state.google_userinfo.lock().unwrap() = json!({
            "sub": "google-dev-1",
            "email": "dev@empresa.com",
            "email_verified": true,
            "name": "Dev Google",
            "picture": "https://img.example.com/dev.png"
        });
        let (_, hdr_g3, _) = req_headers(addr, "GET", "/api/auth/oauth/google/start").await;
        let st_g3 = extract_query_param(hdr_g3.get(header::LOCATION).unwrap().to_str().unwrap(), "state").unwrap();
        let (_, hdr_gcb3, _) =
            req_headers(addr, "GET", &format!("/api/auth/oauth/google/callback?code=g3&state={st_g3}")).await;
        let t_dev =
            extract_fragment_param(hdr_gcb3.get(header::LOCATION).unwrap().to_str().unwrap(), "oauth_ticket").unwrap();
        let (s_ex_dev, ex_dev) =
            req_json(addr, "POST", "/api/auth/oauth/exchange", None, Some(json!({ "ticket": t_dev }))).await;
        assert_eq!(s_ex_dev, StatusCode::OK);
        let dev_sess = ex_dev["token"].as_str().unwrap().to_string();
        assert_eq!(ex_dev["user"]["status"], "active");
        assert_eq!(ex_dev["user"]["providers"], json!(["google"]));
        assert_eq!(ex_dev["user"]["role"], "developer");

        // 5) 2FA TOTP completo + 8 recovery codes + challenge pós-OAuth + bloqueio após 5 tentativas + regenerate + disable.
        let (s_set, setup_v) = req_json(addr, "POST", "/api/auth/totp/setup", Some(&dev_sess), None).await;
        assert_eq!(s_set, StatusCode::OK);
        let secret = setup_v["secret"].as_str().unwrap().to_string();
        let code = totp::totp_at(&secret, now_unix_secs().max(0) as u64).unwrap();
        let (s_ver, ver_v) =
            req_json(addr, "POST", "/api/auth/totp/verify", Some(&dev_sess), Some(json!({ "code": code }))).await;
        assert_eq!(s_ver, StatusCode::OK, "{ver_v}");
        assert_eq!(ver_v["enabled"], true);
        let rec_codes: Vec<String> =
            ver_v["recovery_codes"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
        assert_eq!(rec_codes.len(), 8);

        let (_, dev_me) = req_json(addr, "GET", "/api/auth/me", Some(&dev_sess), None).await;
        assert_eq!(dev_me["user"]["totp_enabled"], true);
        assert_eq!(dev_me["user"]["recovery_codes_remaining"], 8);

        // Novo login Google exige #mfa_challenge=... e bloqueia após 5 tentativas erradas.
        let (_, hdr_mfa1, _) = req_headers(addr, "GET", "/api/auth/oauth/google/start").await;
        let st_mfa1 = extract_query_param(hdr_mfa1.get(header::LOCATION).unwrap().to_str().unwrap(), "state").unwrap();
        let (_, hdr_mcb1, _) =
            req_headers(addr, "GET", &format!("/api/auth/oauth/google/callback?code=g4&state={st_mfa1}")).await;
        let mcb1_loc = hdr_mcb1.get(header::LOCATION).unwrap().to_str().unwrap();
        let ch1 = extract_fragment_param(mcb1_loc, "mfa_challenge").unwrap();
        assert_eq!(extract_fragment_param(mcb1_loc, "provider").as_deref(), Some("google"));
        assert_eq!(extract_fragment_param(mcb1_loc, "email").as_deref(), Some("dev%40empresa.com"));

        for _ in 0..5 {
            assert_eq!(
                req_json(
                    addr,
                    "POST",
                    "/api/auth/2fa/complete",
                    None,
                    Some(json!({ "challenge": ch1, "code": "000000" })),
                )
                .await
                .0,
                StatusCode::UNAUTHORIZED
            );
        }
        // Mesmo com código válido agora, challenge já foi invalidado na 5ª tentativa.
        let valid_totp = totp::totp_at(&secret, now_unix_secs().max(0) as u64).unwrap();
        assert_eq!(
            req_json(
                addr,
                "POST",
                "/api/auth/2fa/complete",
                None,
                Some(json!({ "challenge": ch1, "code": valid_totp })),
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );

        // Novo challenge: completar com recovery code (sem hífen/minúsculo) consome 1 código.
        let (_, hdr_mfa2, _) = req_headers(addr, "GET", "/api/auth/oauth/google/start").await;
        let st_mfa2 = extract_query_param(hdr_mfa2.get(header::LOCATION).unwrap().to_str().unwrap(), "state").unwrap();
        let (_, hdr_mcb2, _) =
            req_headers(addr, "GET", &format!("/api/auth/oauth/google/callback?code=g5&state={st_mfa2}")).await;
        let ch2 =
            extract_fragment_param(hdr_mcb2.get(header::LOCATION).unwrap().to_str().unwrap(), "mfa_challenge").unwrap();
        let raw_rec = rec_codes[0].replace('-', "").to_ascii_lowercase();
        let (s_rec_ok, rec_ok) =
            req_json(addr, "POST", "/api/auth/2fa/complete", None, Some(json!({ "challenge": ch2, "code": raw_rec })))
                .await;
        assert_eq!(s_rec_ok, StatusCode::OK, "{rec_ok}");
        assert_eq!(rec_ok["used_recovery_code"], true);
        assert_eq!(rec_ok["user"]["recovery_codes_remaining"], 7);

        // Regenerate com TOTP atual restaura para 8 códigos novos e invalida os antigos.
        let totp_regen = totp::totp_at(&secret, now_unix_secs().max(0) as u64).unwrap();
        let (s_reg, reg_v) = req_json(
            addr,
            "POST",
            "/api/auth/totp/recovery-codes/regenerate",
            Some(&dev_sess),
            Some(json!({ "code": totp_regen })),
        )
        .await;
        assert_eq!(s_reg, StatusCode::OK, "{reg_v}");
        let new_codes: Vec<String> =
            reg_v["recovery_codes"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
        assert_eq!(new_codes.len(), 8);
        assert_ne!(new_codes, rec_codes);

        // Desativa 2FA usando um dos novos recovery codes.
        let (s_dis, dis_v) =
            req_json(addr, "POST", "/api/auth/totp/disable", Some(&dev_sess), Some(json!({ "code": new_codes[0] })))
                .await;
        assert_eq!((s_dis, dis_v), (StatusCode::OK, json!({ "enabled": false })));
        let (_, dev_me2) = req_json(addr, "GET", "/api/auth/me", Some(&dev_sess), None).await;
        assert_eq!(dev_me2["user"]["totp_enabled"], false);
        assert_eq!(dev_me2["user"]["recovery_codes_remaining"], 0);
    }

    #[tokio::test]
    async fn github_conexao_por_usuario_guarda_token_e_renova() {
        let (addr, ctx, _tx) = spawn_api().await;
        let mock = Router::new()
            .route(
                "/gh/login/oauth/access_token",
                post(|body: String| async move {
                    if body.contains("grant_type=refresh_token") {
                        if body.contains("ghr_dead") {
                            return Json(json!({ "error": "bad_refresh_token" }));
                        }
                        return Json(json!({ "access_token": "ghu_renovado", "expires_in": 28800,
                            "refresh_token": "ghr_novo", "refresh_token_expires_in": 15724800 }));
                    }
                    // Sem o verifier do PKCE o GitHub recusa a troca.
                    if !body.contains("code_verifier=") {
                        return Json(json!({ "error": "bad_verification_code" }));
                    }
                    Json(json!({ "access_token": "ghu_segredo_1", "expires_in": 28800,
                        "refresh_token": "ghr_vivo", "refresh_token_expires_in": 15724800 }))
                }),
            )
            .route("/gh/user", get(|| async { Json(json!({ "login": "octo" })) }))
            .route(
                "/gh/user/installations",
                get(|h: HeaderMap| async move {
                    if h.get(header::AUTHORIZATION).is_some_and(|v| v == "Bearer ghu_revogado") {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    Json(json!({ "total_count": 1,
                        "installations": [{ "id": 42, "account": { "login": "octo", "type": "User" } }] }))
                    .into_response()
                }),
            );
        let ml = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/gh", ml.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(ml, mock).await;
        });
        let gh = ctx
            .db
            .create_github_app(
                1,
                "cais-t",
                "cais-t",
                TEST_PKCS8_PEM,
                "wh",
                "Iv1.cid",
                "cs",
                "https://github.com/apps/cais-t",
            )
            .unwrap();
        let u = ctx.db.create_user_invited("dev@cais.local", "Dev", "developer", "active", None).unwrap();
        let dev = format!("cais_sess_test_{}", u.id);
        ctx.db.create_session(u.id, &token_hash(&dev), now_unix_secs() + 86_400).unwrap();
        let connect = format!("/api/integrations/github/{}/connect", gh.id);
        let me_path = format!("/api/integrations/github/{}/me?api_base={base}", gh.id);
        let location = |h: &HeaderMap| h.get(header::LOCATION).unwrap().to_str().unwrap().to_string();

        // O token de admin de emergência não tem usuário: não há de quem guardar o GitHub.
        assert_eq!(req_json(addr, "GET", &connect, Some(ADMIN_TOKEN), None).await.0, StatusCode::BAD_REQUEST);
        let (s, me) = req_json(addr, "GET", &me_path, Some(&dev), None).await;
        assert_eq!((s, me["connected"].as_bool()), (StatusCode::OK, Some(false)), "{me}");

        let bearer = format!("Bearer {dev}");
        let start = || async {
            let (s, h, body) = req_headers_with(addr, "GET", &connect, &[("authorization", &bearer)]).await;
            assert_eq!(s, StatusCode::OK, "{body}");
            let c: serde_json::Value = serde_json::from_str(&body).unwrap();
            let st = extract_query_param(c["authorize_url"].as_str().unwrap(), "state").unwrap();
            let set = h.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
            assert!(set.starts_with(&format!("cais_gh_connect={st};")) && set.contains("HttpOnly"), "{set}");
            (c, st)
        };
        let (c, st) = start().await;
        let auth = c["authorize_url"].as_str().unwrap();
        assert!(auth.starts_with("https://github.com/login/oauth/authorize?client_id=Iv1.cid&state="), "{auth}");
        assert!(auth.ends_with("&code_challenge_method=S256") && auth.contains("&code_challenge="), "{auth}");
        assert_eq!(c["install_url"], "https://github.com/apps/cais-t/installations/new");

        // Link repassado a outro navegador (sem o cookie): não conecta ninguém.
        let cb = format!("/api/integrations/github/callback?code=c1&state={st}&api_base={base}");
        let (s, h, _) = req_headers(addr, "GET", &cb).await;
        assert_eq!((s, location(&h)), (StatusCode::FOUND, "/new?github=error".to_string()));
        assert!(ctx.db.github_user_token(u.id, gh.id).unwrap().is_none());

        let (_, st) = start().await;
        let cb = format!("/api/integrations/github/callback?code=c1&state={st}&api_base={base}");
        let ck = format!("outro=1; cais_gh_connect={st}");
        let (s, h, body) = req_headers_with(addr, "GET", &cb, &[("cookie", &ck)]).await;
        assert_eq!((s, location(&h)), (StatusCode::FOUND, "/new?github=connected".to_string()), "{body}");
        // State de uso único: a segunda volta cai no fluxo do Manifest e é recusada.
        assert_eq!(req_headers_with(addr, "GET", &cb, &[("cookie", &ck)]).await.0, StatusCode::BAD_REQUEST);

        let (s, me) = req_json(addr, "GET", &me_path, Some(&dev), None).await;
        assert_eq!((s, me["connected"].as_bool(), me["login"].as_str()), (StatusCode::OK, Some(true), Some("octo")));
        assert_eq!(me["installations"], json!([{ "id": 42, "account_login": "octo", "account_type": "User" }]));
        assert!(!me.to_string().contains("ghu_"));

        // Vencido: renova e grava o novo par (o refresh antigo morre no GitHub).
        let now = now_unix_secs();
        ctx.db
            .upsert_github_user_token(u.id, gh.id, "octo", "ghu_velho", Some(now - 10), "ghr_vivo", Some(now + 999))
            .unwrap();
        assert_eq!(req_json(addr, "GET", &me_path, Some(&dev), None).await.1["connected"], true);
        let t = ctx.db.github_user_token(u.id, gh.id).unwrap().unwrap();
        assert_eq!((t.access.as_str(), t.refresh.as_str()), ("ghu_renovado", "ghr_novo"));

        // Refresh morto: desconecta em vez de ficar dando erro.
        ctx.db
            .upsert_github_user_token(u.id, gh.id, "octo", "ghu_velho", Some(now - 10), "ghr_dead", Some(now + 999))
            .unwrap();
        assert_eq!(req_json(addr, "GET", &me_path, Some(&dev), None).await.1["connected"], false);
        assert!(ctx.db.github_user_token(u.id, gh.id).unwrap().is_none());

        // Revogou o App no GitHub (401): desconecta em vez de 502.
        ctx.db.upsert_github_user_token(u.id, gh.id, "octo", "ghu_revogado", Some(now + 999), "", None).unwrap();
        let (s, me) = req_json(addr, "GET", &me_path, Some(&dev), None).await;
        assert_eq!((s, me["connected"].as_bool()), (StatusCode::OK, Some(false)), "{me}");
        assert!(ctx.db.github_user_token(u.id, gh.id).unwrap().is_none());

        // Recusou no GitHub: volta para o /new avisando.
        let (_, st) = start().await;
        let ck = format!("cais_gh_connect={st}");
        let denied = format!("/api/integrations/github/callback?error=access_denied&state={st}");
        let (s, h, _) = req_headers_with(addr, "GET", &denied, &[("cookie", &ck)]).await;
        assert_eq!((s, location(&h)), (StatusCode::FOUND, "/new?github=denied".to_string()));
    }

    #[tokio::test]
    async fn member_crud_last_owner_protection_and_full_rbac_work() {
        let (addr, ctx, _tx) = spawn_api().await;

        let make_user = |email: &str, name: &str, role: &str| {
            let u = ctx.db.create_user_invited(email, name, role, "active", None).unwrap();
            let raw = format!("cais_sess_test_{}", u.id);
            ctx.db.create_session(u.id, &token_hash(&raw), now_unix_secs() + 86_400).unwrap();
            (u.id, raw)
        };

        let (owner1_id, owner1_tok) = make_user("owner1@cais.local", "Owner 1", "owner");
        let (admin_id, admin_tok) = make_user("admin@cais.local", "Admin", "admin");
        let (_dev_id, dev_tok) = make_user("dev@cais.local", "Dev", "developer");
        let (_intern_id, intern_tok) = make_user("intern@cais.local", "Intern", "intern");

        // 1) GET /api/rbac/matrix acessível a todos os cargos autenticados.
        for tok in [&owner1_tok, &admin_tok, &dev_tok, &intern_tok] {
            let (s, mat) = req_json(addr, "GET", "/api/rbac/matrix", Some(tok), None).await;
            assert_eq!(s, StatusCode::OK);
            assert_eq!(mat["roles"].as_array().unwrap().len(), 4);
            assert_eq!(mat["resources"].as_array().unwrap().len(), 16);
        }

        // 2) CRUD de membros e proteções ao owner + autoexclusão.
        let (s_list, list_v) = req_json(addr, "GET", "/api/users", Some(&admin_tok), None).await;
        assert_eq!(s_list, StatusCode::OK);
        assert_eq!(list_v.as_array().unwrap().len(), 4);

        // Admin não cria owner, não altera owner e não exclui owner.
        assert_eq!(
            req_json(
                addr,
                "POST",
                "/api/users",
                Some(&admin_tok),
                Some(json!({ "email": "o2@cais.local", "name": "O2", "role": "owner" })),
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            req_json(
                addr,
                "PATCH",
                &format!("/api/users/{owner1_id}"),
                Some(&admin_tok),
                Some(json!({ "role": "admin" }))
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            req_json(addr, "DELETE", &format!("/api/users/{owner1_id}"), Some(&admin_tok), None).await.0,
            StatusCode::FORBIDDEN
        );

        // Admin não pode se autoexcluir (400).
        assert_eq!(
            req_json(addr, "DELETE", &format!("/api/users/{admin_id}"), Some(&admin_tok), None).await.0,
            StatusCode::BAD_REQUEST
        );

        // Único owner não pode ser rebaixado (409).
        assert_eq!(
            req_json(
                addr,
                "PATCH",
                &format!("/api/users/{owner1_id}"),
                Some(&owner1_tok),
                Some(json!({ "role": "admin" }))
            )
            .await
            .0,
            StatusCode::CONFLICT
        );

        // Owner cria segundo owner -> agora pode rebaixar ou excluir o segundo owner, mantendo proteção no último.
        let (s_o2, o2) = req_json(
            addr,
            "POST",
            "/api/users",
            Some(&owner1_tok),
            Some(json!({ "email": "owner2@cais.local", "name": "Owner 2", "role": "owner" })),
        )
        .await;
        assert_eq!(s_o2, StatusCode::OK);
        let o2_id = o2["id"].as_i64().unwrap();
        let (s_patch, patched) = req_json(
            addr,
            "PATCH",
            &format!("/api/users/{o2_id}"),
            Some(&owner1_tok),
            Some(json!({ "role": "developer", "name": "Dev 2" })),
        )
        .await;
        assert_eq!(s_patch, StatusCode::OK);
        assert_eq!(patched["role"], "developer");
        assert_eq!(patched["name"], "Dev 2");
        assert_eq!(
            req_json(addr, "DELETE", &format!("/api/users/{o2_id}"), Some(&admin_tok), None).await.0,
            StatusCode::OK
        );

        // 3) RBAC CRUD completo HTTP para intern, developer, admin e owner.
        let (s_app, created_app) = req_json(
            addr,
            "POST",
            "/api/apps",
            Some(&dev_tok),
            Some(json!({ "name": "rbac-app", "image": "nginx:alpine", "port": 80 })),
        )
        .await;
        assert_eq!(s_app, StatusCode::OK, "{created_app}");
        let app_id = created_app["id"].as_i64().unwrap();

        // Developer lê integrações/segredos, edita app/env, mas não deleta app, não lê users/audit/oauth/settings e só cria tokens read/deploy.
        assert_eq!(req_json(addr, "GET", "/api/integrations", Some(&dev_tok), None).await.0, StatusCode::OK);
        assert_eq!(req_json(addr, "GET", "/api/secrets/providers", Some(&dev_tok), None).await.0, StatusCode::OK);
        assert_eq!(
            req_json(
                addr,
                "PATCH",
                &format!("/api/apps/{app_id}/env"),
                Some(&dev_tok),
                Some(json!({ "set": { "A": "1" }, "unset": [] }))
            )
            .await
            .0,
            StatusCode::OK
        );
        for (m, p) in [
            ("DELETE", format!("/api/apps/{app_id}")),
            ("DELETE", "/api/databases/1".into()),
            ("POST", "/api/backups/targets".into()),
            ("GET", "/api/users".into()),
            ("GET", "/api/audit".into()),
            ("GET", "/api/auth/oauth/config".into()),
            ("GET", "/api/settings".into()),
            ("POST", "/api/cleanup".into()),
        ] {
            assert_eq!(
                req_json(addr, m, &p, Some(&dev_tok), Some(json!({}))).await.0,
                StatusCode::FORBIDDEN,
                "dev {m} {p}"
            );
        }

        // Token ownership para developer: cria read/deploy, falha write/admin, não deleta token do owner.
        let (s_adm_tk, adm_tk) = req_json(
            addr,
            "POST",
            "/api/tokens",
            Some(&owner1_tok),
            Some(json!({ "name": "owner-tk", "scope": "admin" })),
        )
        .await;
        assert_eq!(s_adm_tk, StatusCode::OK);
        let owner_tk_id = adm_tk["record"]["id"].as_i64().unwrap();

        assert_eq!(
            req_json(addr, "POST", "/api/tokens", Some(&dev_tok), Some(json!({ "name": "bad", "scope": "admin" })))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let (s_dev_tk, dev_tk_res) =
            req_json(addr, "POST", "/api/tokens", Some(&dev_tok), Some(json!({ "name": "ci-dev", "scope": "deploy" })))
                .await;
        assert_eq!(s_dev_tk, StatusCode::OK);
        let dev_tk_id = dev_tk_res["record"]["id"].as_i64().unwrap();
        assert_eq!(
            req_json(addr, "DELETE", &format!("/api/tokens/{owner_tk_id}"), Some(&dev_tok), None).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            req_json(addr, "DELETE", &format!("/api/tokens/{dev_tk_id}"), Some(&dev_tok), None).await.0,
            StatusCode::OK
        );

        // Intern: lê apps/databases/metrics, configura próprio 2FA, bloqueado em terminal, tokens, integrações, users e qualquer escrita infra.
        for p in [
            "/api/apps",
            "/api/databases",
            "/api/templates",
            "/api/backups/runs",
            "/api/notifications",
            "/api/uptime",
            "/api/metrics/host",
        ] {
            assert_eq!(req_json(addr, "GET", p, Some(&intern_tok), None).await.0, StatusCode::OK, "intern GET {p}");
        }
        assert_eq!(req_json(addr, "POST", "/api/auth/totp/setup", Some(&intern_tok), None).await.0, StatusCode::OK);
        for (m, p) in [
            ("GET", format!("/api/apps/{app_id}/terminal")),
            ("GET", "/api/integrations".into()),
            ("GET", "/api/secrets/providers".into()),
            ("GET", "/api/tokens".into()),
            ("GET", "/api/users".into()),
            ("GET", "/api/audit".into()),
            ("GET", "/api/auth/oauth/config".into()),
            ("POST", "/api/apps".into()),
            ("DELETE", format!("/api/apps/{app_id}")),
        ] {
            assert_eq!(
                req_json(addr, m, &p, Some(&intern_tok), if m == "POST" { Some(json!({})) } else { None }).await.0,
                StatusCode::FORBIDDEN,
                "intern {m} {p}"
            );
        }

        // Owner e Admin acessam rotas administrativas e podem deletar app (202 Accepted).
        assert_eq!(req_json(addr, "GET", "/api/audit", Some(&owner1_tok), None).await.0, StatusCode::OK);
        assert_eq!(req_json(addr, "GET", "/api/auth/oauth/config", Some(&admin_tok), None).await.0, StatusCode::OK);
        assert_eq!(
            req_json(addr, "PUT", "/api/settings", Some(&admin_tok), Some(json!({ "language": "pt-BR" }))).await.0,
            StatusCode::OK
        );
        assert_eq!(
            req_json(addr, "DELETE", &format!("/api/apps/{app_id}"), Some(&admin_tok), None).await.0,
            StatusCode::ACCEPTED
        );
        assert_eq!(req_json(addr, "POST", "/api/auth/logout", Some(&intern_tok), None).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn security_2fa_setup_conflict_api_token_blocks_and_bootstrap_email_work() {
        // 1) Regra pura de CAIS_BOOTSTRAP_OWNER_EMAIL (quando definido, só o e-mail esperado faz bootstrap mesmo com !has_users).
        assert!(allow_oauth_bootstrap(false, None, "a@x.com"));
        assert!(!allow_oauth_bootstrap(true, None, "a@x.com"));
        assert!(!allow_oauth_bootstrap(false, Some("chefe@empresa.com"), "intruso@empresa.com"));
        assert!(allow_oauth_bootstrap(false, Some("Chefe@Empresa.com"), "chefe@empresa.com"));
        assert!(allow_oauth_bootstrap(true, Some("chefe@empresa.com"), "chefe@empresa.com"));

        // 2) Fluxo HTTP com CAIS_BOOTSTRAP_OWNER_EMAIL ativo: bloqueia estranho mesmo com banco vazio e promove dono esperado.
        let mock_state = MockOAuthState {
            gh_emails: Arc::new(Mutex::new(json!([
                { "email": "intruso@empresa.com", "primary": true, "verified": true }
            ]))),
            google_userinfo: Arc::new(Mutex::new(json!({}))),
            seen_verifiers: Arc::new(Mutex::new(Vec::new())),
        };
        let mock_base = spawn_mock_oauth_server(mock_state.clone()).await;
        let overrides = HashMap::from([(
            "github".to_string(),
            oauth::OAuthEndpoints {
                auth_url: format!("{mock_base}/gh/auth"),
                token_url: format!("{mock_base}/token"),
                user_url: format!("{mock_base}/gh/user"),
                emails_url: Some(format!("{mock_base}/gh/emails")),
            },
        )]);
        let (addr, ctx, _tx) =
            spawn_api_with_oauth_and_bootstrap(overrides, Some("chefe@empresa.com".to_string())).await;

        assert_eq!(
            req_json(
                addr,
                "PUT",
                "/api/auth/oauth/config/github",
                Some(ADMIN_TOKEN),
                Some(json!({ "enabled": true, "client_id": "cid", "client_secret": "csec" })),
            )
            .await
            .0,
            StatusCode::OK
        );

        // Banco sem usuários, mas e-mail diferente do bootstrap -> not_invited.
        let (_, hdr_s1, _) = req_headers(addr, "GET", "/api/auth/oauth/github/start").await;
        let st1 = extract_query_param(hdr_s1.get(header::LOCATION).unwrap().to_str().unwrap(), "state").unwrap();
        let (s_cb1, hdr_cb1, _) =
            req_headers(addr, "GET", &format!("/api/auth/oauth/github/callback?code=c1&state={st1}")).await;
        assert_eq!(s_cb1, StatusCode::FOUND);
        assert!(hdr_cb1.get(header::LOCATION).unwrap().to_str().unwrap().ends_with("/?auth_error=not_invited"));
        assert!(!ctx.db.has_users().unwrap());

        // Agora e-mail igual a CAIS_BOOTSTRAP_OWNER_EMAIL -> cria owner via bootstrap.
        *mock_state.gh_emails.lock().unwrap() = json!([
            { "email": "chefe@empresa.com", "primary": true, "verified": true }
        ]);
        let (_, hdr_s2, _) = req_headers(addr, "GET", "/api/auth/oauth/github/start").await;
        let st2 = extract_query_param(hdr_s2.get(header::LOCATION).unwrap().to_str().unwrap(), "state").unwrap();
        let (_, hdr_cb2, _) =
            req_headers(addr, "GET", &format!("/api/auth/oauth/github/callback?code=c2&state={st2}")).await;
        let ticket =
            extract_fragment_param(hdr_cb2.get(header::LOCATION).unwrap().to_str().unwrap(), "oauth_ticket").unwrap();
        let (s_ex, ex) =
            req_json(addr, "POST", "/api/auth/oauth/exchange", None, Some(json!({ "ticket": ticket }))).await;
        assert_eq!(s_ex, StatusCode::OK);
        assert_eq!(ex["user"]["role"], "owner");
        let owner_sess = ex["token"].as_str().unwrap().to_string();

        // 3) API tokens (read e admin) NÃO podem chamar /api/auth/totp/* (403 Forbidden), enquanto sessão do usuário pode.
        let (_, tk_ro_v) =
            req_json(addr, "POST", "/api/tokens", Some(&owner_sess), Some(json!({ "name": "ro", "scope": "read" })))
                .await;
        let (_, tk_adm_v) =
            req_json(addr, "POST", "/api/tokens", Some(&owner_sess), Some(json!({ "name": "adm", "scope": "admin" })))
                .await;
        let ro_tok = tk_ro_v["token"].as_str().unwrap();
        let adm_tok = tk_adm_v["token"].as_str().unwrap();

        for tok in [ro_tok, adm_tok] {
            for path in [
                "/api/auth/totp/setup",
                "/api/auth/totp/verify",
                "/api/auth/totp/disable",
                "/api/auth/totp/recovery-codes/regenerate",
            ] {
                assert_eq!(
                    req_json(addr, "POST", path, Some(tok), Some(json!({ "code": "000000" }))).await.0,
                    StatusCode::FORBIDDEN,
                    "API token não pode acessar {path}"
                );
            }
        }

        // 4) POST /api/auth/totp/setup retorna 409 Conflict se 2FA já estiver ativo e preserva o 2FA ativo.
        let (s_set, setup_v) = req_json(addr, "POST", "/api/auth/totp/setup", Some(&owner_sess), None).await;
        assert_eq!(s_set, StatusCode::OK);
        let secret = setup_v["secret"].as_str().unwrap().to_string();
        let code = totp::totp_at(&secret, now_unix_secs().max(0) as u64).unwrap();
        assert_eq!(
            req_json(addr, "POST", "/api/auth/totp/verify", Some(&owner_sess), Some(json!({ "code": code }))).await.0,
            StatusCode::OK
        );

        assert_eq!(
            req_json(addr, "POST", "/api/auth/totp/setup", Some(&owner_sess), None).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            req_json(addr, "POST", "/api/auth/totp/verify", Some(&owner_sess), Some(json!({ "code": code }))).await.0,
            StatusCode::CONFLICT
        );
        let (_, me_after) = req_json(addr, "GET", "/api/auth/me", Some(&owner_sess), None).await;
        assert_eq!(me_after["user"]["totp_enabled"], true);

        // 5) Rate limit TOTP em auth_login: 5 tentativas erradas bloqueiam com 429 Too Many Requests.
        let hash_pw = totp::hash_password("SenhaForte#123").unwrap();
        let pw_user = ctx.db.create_user("pw@empresa.com", "PW User", &hash_pw, "developer").unwrap();
        let sec_pw = totp::generate_secret_base32().unwrap();
        ctx.db.set_user_totp_secret(pw_user.id, &sec_pw).unwrap();
        ctx.db.enable_user_totp(pw_user.id).unwrap();

        for i in 0..5 {
            let (s_try, _) = req_json(
                addr,
                "POST",
                "/api/auth/login",
                None,
                Some(json!({ "email": "pw@empresa.com", "password": "SenhaForte#123", "totp_code": "000000" })),
            )
            .await;
            let expected = if i < 4 { StatusCode::UNAUTHORIZED } else { StatusCode::TOO_MANY_REQUESTS };
            assert_eq!(s_try, expected, "tentativa {i}");
        }
    }

    const NEXT_PKG: &str =
        r#"{"dependencies":{"next":"15.0.0"},"scripts":{"build":"next build","start":"next start"}}"#;
    const EXPRESS_PKG: &str = r#"{"dependencies":{"express":"4.19.0"}}"#;

    fn gh_repo_json(full: &str, pushed: &str) -> serde_json::Value {
        let (owner, name) = full.split_once('/').unwrap();
        json!({
            "full_name": full,
            "name": name,
            "owner": { "login": owner },
            "private": false,
            "default_branch": "main",
            "html_url": format!("https://github.com/{full}"),
            "pushed_at": pushed,
        })
    }

    /// Mock do GitHub em loopback: token de instalação, repositórios, branches e contents.
    async fn spawn_github_mock() -> SocketAddr {
        use base64::Engine as _;
        async fn handle(req: Request) -> Response {
            let path = req.uri().path().strip_prefix("/gh").unwrap_or("").to_string();
            let query = req.uri().query().unwrap_or("").to_string();
            let bearer = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default();
            // JWT do App: em que conta o App está instalado (acme = 7, other = 99, resto = não instalado).
            if let Some(repo) = path.strip_prefix("/repos/").and_then(|r| r.strip_suffix("/installation")) {
                if !bearer.starts_with("Bearer ey") {
                    return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "JWT" }))).into_response();
                }
                return match repo.split('/').next() {
                    Some("acme") => Json(json!({ "id": 7 })).into_response(),
                    Some("other") => Json(json!({ "id": 99 })).into_response(),
                    _ => (StatusCode::NOT_FOUND, Json(json!({ "message": "Not Found" }))).into_response(),
                };
            }
            // Token de usuário: o octo só enxerga a instalação 7 (acme), e nela não lê acme/hidden.
            if bearer != "Bearer ghu_mock" {
                return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Bad credentials" }))).into_response();
            }
            let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
            let body = match path.as_str() {
                "/user/installations" => Some(json!({ "total_count": 1,
                    "installations": [{ "id": 7, "account": { "login": "acme", "type": "Organization" } }] })),
                "/user/installations/7/repositories" => {
                    let page = query.split('&').find_map(|kv| kv.strip_prefix("page=")).unwrap_or("1");
                    let repos = if page == "1" {
                        (0..100)
                            .map(|i| gh_repo_json(&format!("acme/lib-{i:03}"), &format!("2026-01-01T00:00:{i:02}Z")))
                            .collect::<Vec<_>>()
                    } else {
                        vec![
                            gh_repo_json("acme/docker-app", "2026-06-01T00:00:00Z"),
                            gh_repo_json("acme/next-app", "2026-03-01T00:00:00Z"),
                            gh_repo_json("acme/express-app", "2026-02-01T00:00:00Z"),
                        ]
                    };
                    Some(json!({ "total_count": 103, "repositories": repos }))
                }
                "/repos/acme/docker-app" => Some(json!({ "default_branch": "main" })),
                "/repos/acme/next-app" => Some(json!({ "default_branch": "main" })),
                "/repos/acme/next-app/branches" => Some(json!([
                    { "name": "feature-x", "protected": false },
                    { "name": "main", "protected": true }
                ])),
                "/repos/acme/docker-app/contents" => {
                    Some(json!([{ "name": "Dockerfile", "type": "file", "size": 20 }]))
                }
                "/repos/acme/next-app/contents" => {
                    Some(json!([{ "name": "package.json", "type": "file", "size": 120 }]))
                }
                "/repos/acme/express-app/contents" => {
                    Some(json!([{ "name": "package.json", "type": "file", "size": 40 }]))
                }
                "/repos/acme/next-app/contents/package.json" => {
                    Some(json!({ "content": b64(NEXT_PKG), "encoding": "base64" }))
                }
                "/repos/acme/express-app/contents/package.json" => {
                    Some(json!({ "content": b64(EXPRESS_PKG), "encoding": "base64" }))
                }
                _ => None,
            };
            match body {
                Some(v) => (StatusCode::OK, Json(v)).into_response(),
                None => (StatusCode::NOT_FOUND, Json(json!({ "message": "Not Found" }))).into_response(),
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, Router::new().fallback(handle)).await;
        });
        addr
    }

    /// GitHub App de teste + um developer logado; `conectado` grava o GitHub dele (token `ghu_mock`).
    fn gh_app_e_dev(ctx: &Ctx, email: &str, conectado: bool) -> (i64, String) {
        let gh = match ctx.db.github_apps().unwrap().into_iter().next() {
            Some(g) => g,
            None => ctx
                .db
                .create_github_app(
                    1,
                    "cais-test",
                    "Cais Test",
                    TEST_PKCS8_PEM,
                    "whsec",
                    "cid",
                    "csec",
                    "https://github.com/apps/cais-test",
                )
                .unwrap(),
        };
        let u = ctx.db.create_user_invited(email, "Dev", "developer", "active", None).unwrap();
        let dev = format!("cais_sess_test_{}", u.id);
        ctx.db.create_session(u.id, &token_hash(&dev), now_unix_secs() + 86_400).unwrap();
        if conectado {
            let exp = Some(now_unix_secs() + 3600);
            ctx.db.upsert_github_user_token(u.id, gh.id, "octo", "ghu_mock", exp, "ghr_mock", None).unwrap();
        }
        (gh.id, dev)
    }

    #[tokio::test]
    async fn github_import_repos_e_branches() {
        let (addr, ctx, _shutdown) = spawn_api().await;
        let mock = spawn_github_mock().await;
        let api = format!("http://{mock}/gh");
        let (gh, dev) = gh_app_e_dev(&ctx, "dev@cais.local", true);
        let base = format!("/api/integrations/github/{gh}");

        // Duas páginas (100 + 3) da instalação da pessoa, push mais recente primeiro; q ignora caixa.
        let (s, all) = req_json(addr, "GET", &format!("{base}/repos?api_base={api}"), Some(&dev), None).await;
        assert_eq!(s, StatusCode::OK, "{all}");
        let list = all.as_array().unwrap();
        assert_eq!(list.len(), 103);
        assert_eq!(list[0]["full_name"], "acme/docker-app");
        assert_eq!(list[0]["owner"], "acme");
        let (s, one) = req_json(addr, "GET", &format!("{base}/repos?q=DOCKER&api_base={api}"), Some(&dev), None).await;
        assert_eq!(s, StatusCode::OK, "{one}");
        assert_eq!(one.as_array().unwrap().len(), 1);
        assert_eq!(one[0]["full_name"], "acme/docker-app");

        // Default primeiro, mesmo quando o GitHub lista outra branch antes.
        let (s, br) =
            req_json(addr, "GET", &format!("{base}/branches?repo=acme/next-app&api_base={api}"), Some(&dev), None)
                .await;
        assert_eq!(s, StatusCode::OK, "{br}");
        assert_eq!(br[0]["name"], "main");
        assert_eq!(br[0]["protected"], true);
        assert_eq!(br[1]["name"], "feature-x");
    }

    #[tokio::test]
    async fn github_import_detect_dockerfile_next_e_422() {
        let (addr, ctx, _shutdown) = spawn_api().await;
        let mock = spawn_github_mock().await;
        let api = format!("http://{mock}/gh");
        // Developer: o rbac libera o POST detect (só lê o repo da própria pessoa).
        let (gh, dev) = gh_app_e_dev(&ctx, "dev@cais.local", true);
        let path = format!("/api/integrations/github/{gh}/detect?api_base={api}");
        let body = |repo: &str| Some(json!({ "repo": repo, "ref": "main" }));

        let (s, d) = req_json(addr, "POST", &path, Some(&dev), body("acme/docker-app")).await;
        assert_eq!(s, StatusCode::OK, "{d}");
        assert_eq!(d["kind"], "dockerfile");
        assert!(d["port"].is_null());

        let (s, d) = req_json(addr, "POST", &path, Some(&dev), body("acme/next-app")).await;
        assert_eq!(s, StatusCode::OK, "{d}");
        assert_eq!(d["kind"], "next");
        assert_eq!(d["port"], 3000);

        // Sem next, vite nem start: a detecção não tem stack e responde 422.
        let (s, d) = req_json(addr, "POST", &path, Some(&dev), body("acme/express-app")).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{d}");
        assert!(d["error"].is_string());
    }

    #[tokio::test]
    async fn github_import_pede_conexao_valida_entrada_e_502() {
        let (addr, ctx, _shutdown) = spawn_api().await;
        let mock = spawn_github_mock().await;
        let api = format!("http://{mock}/gh");
        let (gh, dev) = gh_app_e_dev(&ctx, "dev@cais.local", true);
        let (_, sem_gh) = gh_app_e_dev(&ctx, "novo@cais.local", false);
        let base = format!("/api/integrations/github/{gh}");

        // Token de admin de emergência não tem GitHub próprio: 400.
        let (s, d) = req_json(addr, "GET", &format!("{base}/repos?api_base={api}"), Some(ADMIN_TOKEN), None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{d}");
        // Quem ainda não conectou: 409 com `connect`, para a tela oferecer o botão.
        let (s, d) = req_json(addr, "GET", &format!("{base}/repos?api_base={api}"), Some(&sem_gh), None).await;
        assert_eq!((s, d["connect"].as_bool()), (StatusCode::CONFLICT, Some(true)), "{d}");

        // Token revogado no GitHub (401): a conexão sai do banco e a resposta pede para conectar de novo.
        let u = ctx.db.create_user_invited("revogado@cais.local", "Rev", "developer", "active", None).unwrap();
        let rev = format!("cais_sess_test_{}", u.id);
        ctx.db.create_session(u.id, &token_hash(&rev), now_unix_secs() + 86_400).unwrap();
        let exp = Some(now_unix_secs() + 3600);
        ctx.db.upsert_github_user_token(u.id, gh, "rev", "ghu_revogado", exp, "ghr", None).unwrap();
        let (s, d) = req_json(addr, "GET", &format!("{base}/repos?api_base={api}"), Some(&rev), None).await;
        assert_eq!(s, StatusCode::CONFLICT, "{d}");
        assert!(ctx.db.github_user_token(u.id, gh).unwrap().is_none(), "conexão revogada sai do banco");

        // Repo inválido: 400 antes de qualquer chamada ao GitHub.
        let (s, d) =
            req_json(addr, "GET", &format!("{base}/branches?repo=acme/../x&api_base={api}"), Some(&dev), None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{d}");

        // root_dir com ".." também é 400.
        let body = json!({ "repo": "acme/next-app", "ref": "main", "root_dir": "../x" });
        let (s, d) = req_json(addr, "POST", &format!("{base}/detect?api_base={api}"), Some(&dev), Some(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{d}");

        // GitHub responde 404: 502 com o status, sem token.
        let (s, d) =
            req_json(addr, "GET", &format!("{base}/branches?repo=acme/missing&api_base={api}"), Some(&dev), None).await;
        assert_eq!(s, StatusCode::BAD_GATEWAY, "{d}");
        assert!(d["error"].as_str().unwrap().contains("GitHub respondeu HTTP 404"));
        assert!(!d.to_string().contains("ghu_mock"));
    }

    #[test]
    fn par_repo_conferido_barra_troca_concorrente() {
        let db = Db::open(":memory:").unwrap();
        let spec =
            crate::db::AppSpec { source_kind: "git", source: "https://github.com/acme/a", ..crate::db::test_spec("a") };
        let mut a = db.upsert_app(&spec).unwrap();
        assert!(mesmo_repo_conferido(&a, None).is_ok(), "sem GitHub App não há o que conferir");
        a.github_app_id = Some(1);
        let conferido = (Some(1), "https://github.com/acme/a".to_string());
        assert!(mesmo_repo_conferido(&a, Some(&conferido)).is_ok());
        // Outro PATCH trocou o repo depois da checagem: a escrita falha.
        a.source = "https://github.com/other/secret".into();
        assert!(mesmo_repo_conferido(&a, Some(&conferido)).is_err());
        // Outro PATCH ligou o App num app que foi conferido sem ele.
        assert!(mesmo_repo_conferido(&a, Some(&(None, a.source.clone()))).is_err());
    }

    #[tokio::test]
    async fn github_import_so_publica_repo_que_a_pessoa_enxerga() {
        let (addr, ctx, _shutdown) = spawn_api().await;
        let mock = spawn_github_mock().await;
        let api = format!("http://{mock}/gh");
        let (gh, dev) = gh_app_e_dev(&ctx, "dev@cais.local", true);
        let (_, sem_gh) = gh_app_e_dev(&ctx, "novo@cais.local", false);
        let apps = format!("/api/apps?api_base={api}");
        let app = |name: &str, repo: &str| {
            Some(json!({ "name": name, "git_url": format!("https://github.com/{repo}"), "port": 3000,
                "github_app_id": gh }))
        };

        let (s, v) = req_json(addr, "POST", &apps, Some(&dev), app("meu", "acme/next-app")).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let id = v["id"].as_i64().unwrap();

        // App instalado na conta de outra pessoa: saber o nome do repo não basta.
        let (s, v) = req_json(addr, "POST", &apps, Some(&dev), app("alheio", "other/secret")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        // Mesma instalação, mas a pessoa não lê esse repo no GitHub.
        let (s, v) = req_json(addr, "POST", &apps, Some(&dev), app("oculto", "acme/hidden")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        // App não instalado na conta dona: 409.
        let (s, v) = req_json(addr, "POST", &apps, Some(&dev), app("solto", "nobody/x")).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        // Sem GitHub conectado: 409.
        let (s, v) = req_json(addr, "POST", &apps, Some(&sem_gh), app("novo", "acme/next-app")).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert!(ctx.db.apps().unwrap().iter().all(|a| ["meu"].contains(&a.name.as_str())), "nada além de meu");

        // Trocar o repo pelo PATCH passa pela mesma checagem e não grava nada.
        let body = Some(json!({ "git_url": "https://github.com/other/secret" }));
        let (s, v) = req_json(addr, "PATCH", &format!("/api/apps/{id}?api_base={api}"), Some(&dev), body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        assert_eq!(ctx.db.app(id).unwrap().unwrap().source, "https://github.com/acme/next-app");

        // Token de admin de emergência: basta o App estar instalado na conta dona.
        let (s, v) = req_json(addr, "POST", &apps, Some(ADMIN_TOKEN), app("do-admin", "acme/docker-app")).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}
