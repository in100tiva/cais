//! API HTTP: apps, deploys e logs ao vivo (SSE). Tudo sob /api exige o token de admin.

use crate::db::{App, AppSpec, Deployment};
use crate::deploy::{self, Ctx};
use crate::hook;
use axum::extract::{Path, Request, State};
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
use std::time::Duration;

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
    let stored = ctx.db.setting(TOKEN_HASH_KEY).ok().flatten();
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
}

/// O que a API devolve de um app: os valores das variáveis nunca saem, só os nomes.
#[derive(Serialize)]
struct AppView {
    #[serde(flatten)]
    app: App,
    env_keys: Vec<String>,
    has_git_token: bool,
}

fn view(app: App) -> AppView {
    let env_keys = app.env.keys().cloned().collect();
    let has_git_token = app.git_token.is_some();
    AppView { app, env_keys, has_git_token }
}

// ---------- configuração da instância ----------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    /// Domínio público que recebe o webhook do GitHub (ex.: cais.exemplo.com.br). null desliga.
    hook_domain: Option<String>,
}

fn settings_view(ctx: &Ctx) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = ctx.db.setting(HOOK_DOMAIN_KEY)?;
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
    // Vazio = desligado (o proxy deixa de rotear o webhook).
    ctx.db.set_setting(HOOK_DOMAIN_KEY, &domain)?;
    settings_view(&ctx)
}

// ---------- webhook do GitHub (público, autenticado pela assinatura) ----------

/// Teto do corpo de uma entrega. O GitHub manda até 25 MB, mas um push comum tem poucos KB;
/// o corpo é lido inteiro ANTES de a assinatura poder ser conferida, então o teto é o que
/// limita a memória gasta com pedidos anônimos.
const HOOK_BODY_MAX: usize = 5 << 20;
/// Entregas processadas ao mesmo tempo (cada uma pode segurar até HOOK_BODY_MAX).
// shortcut: teto global, sem limite por IP; quem enche as 8 vagas atrasa entregas legítimas.
// Evoluir para limite por IP de origem se houver abuso.
static HOOK_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

fn plain(status: StatusCode, msg: &str) -> Response {
    (status, msg.to_string()).into_response()
}

/// Prazo total para receber o corpo de uma entrega (a vaga fica presa durante a leitura).
const HOOK_READ_TIMEOUT: Duration = Duration::from_secs(15);

async fn github_hook(State(ctx): State<Ctx>, req: Request) -> Response {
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
    // A vaga é tomada ANTES de ler o corpo e vale até o fim do pedido: no máximo
    // 8 x HOOK_BODY_MAX em memória, e um corpo enviado a conta-gotas solta a vaga em 15 s.
    // (Receber o corpo já pronto como parâmetro leria tudo antes de chegar aqui.)
    let Ok(_slot) = HOOK_SLOTS.try_acquire() else {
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
    // A assinatura é conferida sobre os bytes exatos recebidos, antes de qualquer leitura do JSON.
    if !hook::verify_signature(secret.as_bytes(), &body, header("x-hub-signature-256")) {
        return plain(StatusCode::UNAUTHORIZED, "assinatura inválida");
    }
    let (repo, branch, sha, default_branch) = match hook::parse_event(header("x-github-event"), &body) {
        Ok(hook::Event::Push { repo, branch, sha, default_branch }) => (repo, branch, sha, default_branch),
        Ok(hook::Event::Ping) => return plain(StatusCode::OK, "pong"),
        Ok(hook::Event::Ignored(why)) => return plain(StatusCode::OK, why),
        // Prévia de pull request roda código de quem abriu o PR: só entra com isolamento próprio.
        Ok(hook::Event::PullRequest { .. }) => {
            return plain(StatusCode::OK, "prévias de pull request ainda não são suportadas");
        }
        Err(e) => return plain(StatusCode::BAD_REQUEST, &e),
    };
    let apps = match ctx.db.apps() {
        Ok(apps) => apps,
        Err(e) => return ApiError::from(e).into_response(),
    };
    // O app acompanha um branch: o configurado, ou o padrão do repositório quando não há.
    // O deploy publica a PONTA do branch, não o commit do aviso: uma entrega antiga reenviada
    // não consegue fazer o app voltar no tempo.
    let tracked = apps.iter().filter(|a| {
        a.auto_deploy
            && a.source_kind == "git"
            && hook::repo_of_git_url(&a.source).as_deref() == Some(repo.as_str())
            && match &a.git_ref {
                // App fixado em tag nunca segue push de branch (nem de um branch homônimo).
                Some(r) => !r.starts_with(deploy::TAG_PREFIX) && *r == branch,
                None => default_branch,
            }
    });
    let mut queued = Vec::new();
    for app in tracked {
        match ctx.db.enqueue(app.id, Some(&sha)) {
            Ok(id) => queued.push(json!({ "app": app.name, "deployment_id": id })),
            // O app está sendo removido, ou foi removido entre a listagem e aqui (a chave
            // estrangeira recusa o INSERT): não é erro da entrega, os outros apps seguem.
            Err(rusqlite::Error::QueryReturnedNoRows) => continue,
            Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation => continue,
            Err(e) => return ApiError::from(e).into_response(),
        }
    }
    if queued.is_empty() {
        return plain(StatusCode::OK, "nenhum app com auto_deploy acompanha este branch");
    }
    ctx.wake.notify_one();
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
    if let Some(domain) = &input.domain {
        deploy::validate_domain(domain).map_err(bad)?;
        // Com imagem pronta a porta tem de ser informada; com git ela pode vir do Dockerfile
        // que o cais gera (e o deploy confere de novo).
        if input.port.is_none() && kind == "image" {
            return Err(bad("domain exige port (a porta interna do container)".into()));
        }
        if ctx.db.setting(HOOK_DOMAIN_KEY)?.as_deref() == Some(domain.as_str()) {
            return Err(ApiError(StatusCode::CONFLICT, "este domínio é o endereço do webhook do cais".into()));
        }
    }
    if let Some(token) = input.git_token.as_deref().filter(|t| !t.is_empty()) {
        if kind != "git" {
            return Err(bad("git_token só vale junto com git_url".into()));
        }
        crate::gitfetch::validate_token(token).map_err(bad)?;
    }
    // O app vai ficar com token? (campo ausente mantém o que já está gravado)
    let keeps_token = match input.git_token.as_deref() {
        Some(token) => !token.is_empty(),
        None => ctx.db.apps()?.iter().any(|a| a.name == input.name && a.git_token.is_some()),
    };
    // Mesma regra que o deploy aplica ao montar o fetch: com token, a URL tem de ser
    // exatamente a do repositório no GitHub, que é o que garante que o token só vai para ele.
    // Conferir aqui evita salvar um app que nunca conseguiria subir.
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
    ctx.wake.notify_one();
    Ok((StatusCode::ACCEPTED, Json(json!({ "deployment_id": deployment_id }))).into_response())
}

fn being_removed() -> ApiError {
    ApiError(StatusCode::CONFLICT, "o app está sendo removido; aguarde a remoção terminar".into())
}

/// Remove o app. A rota some do proxy na hora; containers e imagens saem pela fila, depois
/// de qualquer deploy que já esteja rodando.
async fn delete_app(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Response, ApiError> {
    ctx.db.app(id)?.ok_or_else(|| not_found("app"))?;
    let deployment_id = ctx.db.enqueue_destroy(id)?;
    ctx.wake.notify_one();
    Ok((StatusCode::ACCEPTED, Json(json!({ "deployment_id": deployment_id }))).into_response())
}

async fn get_deployment(State(ctx): State<Ctx>, Path(id): Path<i64>) -> Result<Json<Deployment>, ApiError> {
    Ok(Json(ctx.db.deployment(id)?.ok_or_else(|| not_found("deploy"))?))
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
    let api = Router::new()
        .route("/apps", get(list_apps).post(upsert_app))
        .route("/apps/{id}", axum::routing::delete(delete_app))
        .route("/apps/{id}/deploy", post(deploy_app))
        .route("/deployments/{id}", get(get_deployment))
        .route("/deployments/{id}/logs", get(deployment_logs))
        .route("/settings", get(get_settings).put(put_settings))
        .layer(middleware::from_fn_with_state(ctx.clone(), auth));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        // Fora do middleware de token: quem autentica aqui é a assinatura HMAC da entrega.
        .route(HOOK_PATH, post(github_hook))
        .nest("/api", api)
        .with_state(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_compare() {
        let h = token_hash("abc");
        assert_eq!(h.len(), 64);
        assert!(constant_time_eq(token_hash("abc").as_bytes(), h.as_bytes()));
        assert!(!constant_time_eq(token_hash("abd").as_bytes(), h.as_bytes()));
        assert!(!constant_time_eq(b"", h.as_bytes()));
    }
}
