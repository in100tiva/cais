//! Integração GitHub App: Manifest Flow (2 cliques), tokens de instalação efêmeros (`ghs_`),
//! commit status checks e comentários idempotentes de PR preview.

use crate::buildplan::PROBE_FILES;
use crate::jwt_ring::sign_rs256_jwt;
use crate::vault::SecretString;
use base64::Engine as _;
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const GH_API_BASE: &str = "https://api.github.com";
pub const PR_COMMENT_MARKER: &str = "<!-- cais-preview -->";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubAppCredentials {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub pem: String,
    pub webhook_secret: String,
    pub client_id: String,
    pub client_secret: String,
    pub html_url: String,
}

/// Manifest do GitHub App. O GitHub não aceita `webhook_secret` aqui: ele gera o secret e o devolve na conversão.
pub fn manifest_json(app_name: &str, base_url: &str) -> serde_json::Value {
    let base = base_url.trim_end_matches('/');
    json!({
        "name": app_name,
        "url": base,
        "hook_attributes": {
            "url": format!("{base}/hooks/github"),
            "active": true,
        },
        "redirect_url": format!("{base}/api/integrations/github/callback"),
        "callback_urls": [format!("{base}/api/integrations/github/callback")],
        "public": false,
        // Depois de instalar, a pessoa volta ao /new; a conexão (com PKCE) é pelo link de autorizar,
        // porque a URL de instalação do GitHub não aceita code_challenge.
        "setup_url": format!("{base}/new"),
        "setup_on_update": true,
        "default_permissions": {
            "contents": "read",
            "metadata": "read",
            "pull_requests": "write",
            "statuses": "write"
        },
        "default_events": ["push", "pull_request"],
    })
}

pub fn manifest_auto_submit_html(state: &str, manifest: &serde_json::Value) -> String {
    let manifest_str = html_escape(&manifest.to_string());
    let state_esc = url_escape(state);
    format!(
        "<!doctype html><html><body onload=\"document.forms[0].submit()\">\
         <form method=\"post\" action=\"https://github.com/settings/apps/new?state={state_esc}\">\
         <input type=\"hidden\" name=\"manifest\" value=\"{manifest_str}\"/>\
         <noscript><button type=\"submit\">Continuar no GitHub</button></noscript>\
         </form></body></html>"
    )
}

/// Troca o `code` temporário do Manifest Flow pelas credenciais do GitHub App (SEM header `Authorization`).
pub async fn exchange_manifest_code(code: &str, api_base: Option<&str>) -> Result<GithubAppCredentials, String> {
    let code = code.trim();
    if code.is_empty() || !code.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
        return Err("código do GitHub App Manifest inválido".to_string());
    }
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let url = format!("{base}/app-manifests/{code}/conversions");

    let resp = shared_client()?
        .post(&url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais")
        .send()
        .await
        .map_err(|e| format!("erro ao converter GitHub App Manifest: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = text.chars().take(300).collect();
        return Err(format!("GitHub manifest conversion retornou {status}: {snippet}"));
    }
    let raw: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("JSON inválido do GitHub: {e}"))?;
    Ok(GithubAppCredentials {
        id: raw["id"].as_i64().ok_or("manifest sem id")?,
        slug: raw["slug"].as_str().unwrap_or_default().to_string(),
        name: raw["name"].as_str().unwrap_or_default().to_string(),
        pem: raw["pem"].as_str().ok_or("manifest sem pem")?.to_string(),
        webhook_secret: raw["webhook_secret"].as_str().unwrap_or_default().to_string(),
        client_id: raw["client_id"].as_str().unwrap_or_default().to_string(),
        client_secret: raw["client_secret"].as_str().unwrap_or_default().to_string(),
        html_url: raw["html_url"].as_str().unwrap_or_default().to_string(),
    })
}

/// Emite um Installation Access Token (`ghs_...`, validade 1h) apenas em memória via `SecretString`.
pub async fn create_installation_token(
    app_id: i64,
    pem: &str,
    installation_id: i64,
    api_base: Option<&str>,
) -> Result<(SecretString, String), String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let jwt = sign_rs256_jwt(pem, &app_id.to_string(), now, 540)?;
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let url = format!("{base}/app/installations/{installation_id}/access_tokens");

    let resp = shared_client()?
        .post(&url)
        .bearer_auth(&jwt)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais")
        .send()
        .await
        .map_err(|e| format!("erro ao gerar token de instalação GitHub: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = text.chars().take(300).collect();
        return Err(format!("GitHub access_tokens retornou {status}: {snippet}"));
    }
    let val: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("JSON inválido do GitHub: {e}"))?;
    let tok = val["token"].as_str().ok_or("resposta sem token")?.to_string();
    let exp = val["expires_at"].as_str().unwrap_or_default().to_string();
    Ok((SecretString::new(tok), exp))
}

#[allow(clippy::too_many_arguments)]
pub async fn post_commit_status(
    token: &str,
    repo: &str,
    sha: &str,
    state: &str,
    target_url: Option<&str>,
    description: &str,
    context: &str,
    api_base: Option<&str>,
) -> Result<(), String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let url = format!("{base}/repos/{repo}/statuses/{sha}");
    let mut body = json!({
        "state": state,
        "description": description.chars().take(140).collect::<String>(),
        "context": context,
    });
    if let Some(u) = target_url {
        body["target_url"] = json!(u);
    }
    gh_json::<serde_json::Value>(Method::POST, &url, token, Some(body)).await?;
    Ok(())
}

/// Atualiza comentário existente marcado por `<!-- cais-preview -->` ou cria um novo no PR.
pub async fn upsert_pr_comment(
    token: &str,
    repo: &str,
    pr_number: u64,
    body: &str,
    api_base: Option<&str>,
) -> Result<(), String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let marked =
        if body.contains(PR_COMMENT_MARKER) { body.to_string() } else { format!("{PR_COMMENT_MARKER}\n{body}") };

    let list_url = format!("{base}/repos/{repo}/issues/{pr_number}/comments?per_page=100");
    let comments: Vec<serde_json::Value> = gh_json(Method::GET, &list_url, token, None).await?;
    if let Some(existing_id) = comments
        .iter()
        .find(|c| c["body"].as_str().is_some_and(|b| b.contains(PR_COMMENT_MARKER)))
        .and_then(|c| c["id"].as_i64())
    {
        let patch_url = format!("{base}/repos/{repo}/issues/comments/{existing_id}");
        gh_json::<serde_json::Value>(Method::PATCH, &patch_url, token, Some(json!({ "body": marked }))).await?;
    } else {
        gh_json::<serde_json::Value>(Method::POST, &list_url, token, Some(json!({ "body": marked }))).await?;
    }
    Ok(())
}

async fn gh_json<T: for<'de> Deserialize<'de>>(
    method: Method,
    url: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> Result<T, String> {
    let mut req = shared_client()?
        .request(method, url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais");
    if let Some(payload) = body {
        req = req.json(&payload);
    }
    let resp = req.send().await.map_err(|e| format!("erro GitHub API: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = text.chars().take(300).collect();
        return Err(format!("GitHub API retornou {status}: {snippet}"));
    }
    serde_json::from_str(&text).map_err(|e| format!("JSON GitHub inválido: {e}"))
}

/// Formato `owner/name` aceito pelo GitHub; `.` e `..` passam no padrão mas viram caminho na URL.
pub fn is_valid_full_name(s: &str) -> bool {
    let Some((owner, name)) = s.split_once('/') else {
        return false;
    };
    (1..=39).contains(&owner.len())
        && owner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && (1..=100).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && name != "."
        && name != ".."
}

/// Repositório da instalação, na forma que a API do Cais devolve.
#[derive(Debug, Clone, Serialize)]
pub struct RepoInfo {
    pub full_name: String,
    pub name: String,
    pub owner: String,
    pub private: bool,
    pub default_branch: String,
    pub html_url: String,
    pub pushed_at: Option<String>,
}

#[derive(Deserialize)]
struct RawOwner {
    login: String,
}

#[derive(Deserialize)]
struct RawRepo {
    full_name: String,
    name: String,
    owner: RawOwner,
    private: bool,
    default_branch: String,
    html_url: String,
    pushed_at: Option<String>,
}

impl From<RawRepo> for RepoInfo {
    fn from(r: RawRepo) -> Self {
        Self {
            full_name: r.full_name,
            name: r.name,
            owner: r.owner.login,
            private: r.private,
            default_branch: r.default_branch,
            html_url: r.html_url,
            pushed_at: r.pushed_at,
        }
    }
}

#[derive(Deserialize)]
struct InstallationRepos {
    repositories: Vec<RawRepo>,
}

/// Repositórios de UMA instalação que o usuário enxerga (token de usuário): até 3 páginas de 100.
pub async fn list_user_installation_repos(
    token: &str,
    installation_id: i64,
    api_base: Option<&str>,
) -> Result<Vec<RepoInfo>, String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let route = format!("/user/installations/{installation_id}/repositories");
    let mut repos: Vec<RepoInfo> = Vec::new();
    for page in 1..=3 {
        let url = format!("{base}{route}?per_page=100&page={page}");
        let res: InstallationRepos = gh_get(token, &url, &route).await?;
        let n = res.repositories.len();
        repos.extend(res.repositories.into_iter().map(RepoInfo::from));
        if n < 100 {
            break;
        }
    }
    Ok(repos)
}

#[derive(Deserialize)]
struct RepoInstallation {
    id: i64,
}

/// Instalação do App na conta dona do repo (JWT do App); `None` = o App não está instalado lá. Cada
/// repo usa a instalação da conta dona dele, não uma instalação única da instância.
pub async fn repo_installation_id(
    app_id: i64,
    pem: &str,
    repo: &str,
    api_base: Option<&str>,
) -> Result<Option<i64>, String> {
    if !is_valid_full_name(repo) {
        return Err(format!("repo inválido: {repo}"));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let jwt = sign_rs256_jwt(pem, &app_id.to_string(), now, 540)?;
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let resp = shared_client()?
        .get(format!("{base}/repos/{repo}/installation"))
        .bearer_auth(&jwt)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais")
        .send()
        .await
        .map_err(|e| format!("erro GitHub API em /repos/{repo}/installation: {e}"))?;
    match resp.status().as_u16() {
        200 => resp
            .json::<RepoInstallation>()
            .await
            .map(|r| Some(r.id))
            .map_err(|e| format!("JSON GitHub inválido em /repos/{repo}/installation: {e}")),
        404 => Ok(None),
        s => Err(format!("GitHub respondeu HTTP {s} em /repos/{repo}/installation")),
    }
}

/// Token de instalação (1 h, só em memória) da conta dona do repo.
pub async fn repo_installation_token(
    app_id: i64,
    pem: &str,
    repo: &str,
    api_base: Option<&str>,
) -> Result<SecretString, String> {
    let inst = repo_installation_id(app_id, pem, repo, api_base)
        .await?
        .ok_or_else(|| format!("o GitHub App não está instalado na conta dona de {repo}"))?;
    create_installation_token(app_id, pem, inst, api_base).await.map(|(tok, _)| tok)
}

/// O usuário enxerga o repo pelo App? O token de usuário só lê o que é dele E está no App.
pub async fn user_can_read_repo(token: &str, repo: &str, api_base: Option<&str>) -> Result<bool, String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let resp = shared_client()?
        .get(format!("{base}/repos/{repo}"))
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais")
        .send()
        .await
        .map_err(|e| format!("erro GitHub API em /repos/{repo}: {e}"))?;
    // Repo privado fora do alcance do token é 404. O 403 é rate limit ou SAML da org: erro, com o motivo.
    match resp.status().as_u16() {
        200 => Ok(true),
        404 => Ok(false),
        s => {
            let motivo =
                resp.json::<serde_json::Value>().await.ok().and_then(|v| v["message"].as_str().map(String::from));
            Err(format!("GitHub respondeu HTTP {s} em /repos/{repo}: {}", motivo.unwrap_or_default()))
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BranchInfo {
    pub name: String,
    pub protected: bool,
}

#[derive(Deserialize)]
struct RepoMeta {
    default_branch: String,
}

/// Branches do repositório com o default primeiro; o resto segue a ordem do GitHub.
pub async fn list_branches(token: &str, repo: &str, api_base: Option<&str>) -> Result<Vec<BranchInfo>, String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let meta: RepoMeta = gh_get(token, &format!("{base}/repos/{repo}"), &format!("/repos/{repo}")).await?;
    let mut branches: Vec<BranchInfo> = Vec::new();
    // Mesmo teto dos repositórios: até 300 branches.
    for page in 1..=3 {
        let url = format!("{base}/repos/{repo}/branches?per_page=100&page={page}");
        let batch: Vec<BranchInfo> = gh_get(token, &url, &format!("/repos/{repo}/branches")).await?;
        let last = batch.len() < 100;
        branches.extend(batch);
        if last {
            break;
        }
    }
    branches.sort_by_key(|b| b.name != meta.default_branch);
    Ok(branches)
}

/// Entrada de `contents`: só o necessário para decidir o que baixar.
#[derive(Debug, Deserialize)]
pub struct DirEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub size: u64,
}

#[derive(Deserialize)]
struct FileContent {
    #[serde(default)]
    content: String,
}

/// Teto por arquivo do detect; acima disso o conteúdo vai vazio e o arquivo continua presente.
const PROBE_MAX_BYTES: u64 = 1024 * 1024;

fn contents_path(repo: &str, dir: &str) -> String {
    if dir.is_empty() {
        return format!("/repos/{repo}/contents");
    }
    // Cada segmento escapado: `safe_subpath` barra `..`, mas espaço, `?` e `#` mudariam a URL.
    let dir = dir.split('/').map(url_escape).collect::<Vec<_>>().join("/");
    format!("/repos/{repo}/contents/{dir}")
}

/// Lista a pasta `dir` (raiz se vazio) do repositório em `git_ref`. `dir` já passou por `safe_subpath`.
pub async fn list_dir(
    token: &str,
    repo: &str,
    git_ref: &str,
    dir: &str,
    api_base: Option<&str>,
) -> Result<Vec<DirEntry>, String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let url = format!("{base}{}?ref={}", contents_path(repo, dir), url_escape(git_ref));
    gh_get(token, &url, &contents_path(repo, dir)).await
}

/// Baixa, da listagem, só os arquivos de `PROBE_FILES` (base64 decodificado). Acima de 1 MiB, conteúdo vazio.
pub async fn fetch_probe_files(
    token: &str,
    repo: &str,
    git_ref: &str,
    dir: &str,
    entries: &[DirEntry],
    api_base: Option<&str>,
) -> Result<HashMap<String, String>, String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let mut out = HashMap::new();
    for e in entries.iter().filter(|e| e.kind == "file" && PROBE_FILES.contains(&e.name.as_str())) {
        if e.size > PROBE_MAX_BYTES {
            out.insert(e.name.clone(), String::new());
            continue;
        }
        let route = format!("{}/{}", contents_path(repo, dir), e.name);
        let url = format!("{base}{route}?ref={}", url_escape(git_ref));
        let f: FileContent = gh_get(token, &url, &route).await?;
        let raw: String = f.content.split_whitespace().collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw)
            .map_err(|err| format!("conteúdo base64 inválido do GitHub: {err}"))?;
        out.insert(e.name.clone(), String::from_utf8_lossy(&bytes).into_owned());
    }
    Ok(out)
}

// ---- Token de usuário do GitHub App: cada pessoa só enxerga as instalações e repos dela ----

const GH_OAUTH_BASE: &str = "https://github.com";

/// Link de autorização do App com PKCE (S256). Sem `redirect_uri`: o GitHub usa o primeiro callback
/// do App (`/api/integrations/github/callback`).
pub fn user_authorize_url(client_id: &str, state: &str, code_challenge: &str) -> String {
    format!(
        "{GH_OAUTH_BASE}/login/oauth/authorize?client_id={}&state={}&code_challenge={}&code_challenge_method=S256",
        url_escape(client_id),
        url_escape(state),
        url_escape(code_challenge)
    )
}

/// Link para instalar o App em outra conta/org (ou ajustar os repos liberados).
pub fn install_url(html_url: &str, state: Option<&str>) -> String {
    let base = format!("{}/installations/new", html_url.trim_end_matches('/'));
    match state {
        Some(s) => format!("{base}?state={}", url_escape(s)),
        None => base,
    }
}

pub struct UserTokens {
    pub access: String,
    pub expires_in: Option<i64>,
    pub refresh: String,
    pub refresh_expires_in: Option<i64>,
}

#[derive(Debug)]
pub enum RefreshError {
    /// O refresh token morreu (vencido, revogado ou já usado): a pessoa precisa reconectar.
    Dead,
    /// Rede ou GitHub fora: tentar de novo depois, sem apagar nada.
    Transient(String),
}

#[derive(Deserialize)]
struct UserTokenResponse {
    access_token: Option<String>,
    expires_in: Option<i64>,
    refresh_token: Option<String>,
    refresh_token_expires_in: Option<i64>,
    error: Option<String>,
}

/// POST em `/login/oauth/access_token`. O GitHub responde 200 com `{"error": ...}` quando recusa.
async fn user_token_request(oauth_base: Option<&str>, form: &[(&str, &str)]) -> Result<UserTokens, (bool, String)> {
    let base = oauth_base.unwrap_or(GH_OAUTH_BASE).trim_end_matches('/');
    let resp = shared_client()
        .map_err(|e| (false, e))?
        .post(format!("{base}/login/oauth/access_token"))
        .header("Accept", "application/json")
        .header("User-Agent", "cais")
        .form(form)
        .send()
        .await
        .map_err(|e| (false, format!("erro ao pedir token de usuário ao GitHub: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        return Err((false, format!("GitHub respondeu HTTP {} no token de usuário", status.as_u16())));
    }
    let body: UserTokenResponse =
        resp.json().await.map_err(|e| (false, format!("JSON inválido no token de usuário: {e}")))?;
    if let Some(err) = body.error {
        return Err((err == "bad_refresh_token", format!("GitHub recusou o token de usuário ({err})")));
    }
    let access =
        body.access_token.filter(|t| !t.is_empty()).ok_or((false, "GitHub não devolveu access_token".into()))?;
    Ok(UserTokens {
        access,
        expires_in: body.expires_in,
        refresh: body.refresh_token.unwrap_or_default(),
        refresh_expires_in: body.refresh_token_expires_in,
    })
}

/// Troca o `code` da autorização do usuário pelo token de usuário do App. O `code_verifier` amarra o
/// code a quem iniciou o fluxo: um code vazado não serve em outra sessão.
pub async fn exchange_user_code(
    client_id: &str,
    client_secret: &str,
    code: &str,
    code_verifier: &str,
    oauth_base: Option<&str>,
) -> Result<UserTokens, String> {
    let code = code.trim();
    if code.is_empty() || !code.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
        return Err("código de autorização do GitHub inválido".to_string());
    }
    let form =
        [("client_id", client_id), ("client_secret", client_secret), ("code", code), ("code_verifier", code_verifier)];
    user_token_request(oauth_base, &form).await.map_err(|(_, e)| e)
}

/// Renova o token vencido. O refresh token é de uso único: o novo substitui o antigo.
pub async fn refresh_user_token(
    client_id: &str,
    client_secret: &str,
    refresh: &str,
    oauth_base: Option<&str>,
) -> Result<UserTokens, RefreshError> {
    let form = [
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh),
    ];
    user_token_request(oauth_base, &form)
        .await
        .map_err(|(dead, e)| if dead { RefreshError::Dead } else { RefreshError::Transient(e) })
}

#[derive(Deserialize)]
struct GhUser {
    login: String,
}

pub async fn fetch_user_login(token: &str, api_base: Option<&str>) -> Result<String, String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let u: GhUser = gh_get(token, &format!("{base}/user"), "/user").await?;
    Ok(u.login)
}

#[derive(Debug, Serialize)]
pub struct UserInstallation {
    pub id: i64,
    pub account_login: String,
    pub account_type: String,
}

#[derive(Deserialize)]
struct UserInstallationsPage {
    installations: Vec<RawUserInstallation>,
}

#[derive(Deserialize)]
struct RawUserInstallation {
    id: i64,
    account: RawAccount,
}

#[derive(Deserialize)]
struct RawAccount {
    login: String,
    #[serde(rename = "type")]
    kind: String,
}

/// Instalações do App que ESTE usuário acessa (contas e orgs dele), até 300.
pub async fn list_user_installations(token: &str, api_base: Option<&str>) -> Result<Vec<UserInstallation>, String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let mut out = Vec::new();
    for page in 1..=3 {
        let url = format!("{base}/user/installations?per_page=100&page={page}");
        let res: UserInstallationsPage = gh_get(token, &url, "/user/installations").await?;
        let n = res.installations.len();
        out.extend(res.installations.into_iter().map(|i| UserInstallation {
            id: i.id,
            account_login: i.account.login,
            account_type: i.account.kind,
        }));
        if n < 100 {
            break;
        }
    }
    Ok(out)
}

/// GET autenticado. O erro traz só o status e a rota: nem o token nem o corpo da resposta entram nele.
async fn gh_get<T: for<'de> Deserialize<'de>>(token: &str, url: &str, route: &str) -> Result<T, String> {
    let resp = shared_client()?
        .get(url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais")
        .send()
        .await
        .map_err(|e| format!("erro GitHub API em {route}: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("GitHub respondeu HTTP {} em {route}", status.as_u16()));
    }
    resp.json::<T>().await.map_err(|e| format!("JSON GitHub inválido em {route}: {e}"))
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
                .map_err(|e| format!("erro ao criar cliente HTTP GitHub: {e}"))
        })
        .clone()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")
}

fn url_escape(s: &str) -> String {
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
    use tokio::net::TcpListener;

    #[test]
    fn contents_path_escapa_cada_segmento() {
        assert_eq!(contents_path("o/r", ""), "/repos/o/r/contents");
        assert_eq!(contents_path("o/r", "apps/web"), "/repos/o/r/contents/apps/web");
        assert_eq!(contents_path("o/r", "meu app/x?y#z"), "/repos/o/r/contents/meu%20app/x%3Fy%23z");
    }

    #[test]
    fn manifest_and_html_escape_are_well_formed() {
        let m = manifest_json("cais-prod", "https://cais.exemplo.com/");
        assert_eq!(m["hook_attributes"]["url"], "https://cais.exemplo.com/hooks/github");
        let html = manifest_auto_submit_html("st&1", &m);
        assert!(html.contains("https://github.com/settings/apps/new?state=st%261"));
        assert!(m.get("webhook_secret").is_none(), "GitHub recusa o manifest com webhook_secret");
        assert_eq!(
            (m["setup_url"].as_str(), m["setup_on_update"].as_bool()),
            (Some("https://cais.exemplo.com/new"), Some(true))
        );
        assert!(m.get("request_oauth_on_install").is_none(), "a instalação não carrega PKCE");
    }

    #[tokio::test]
    async fn exchange_manifest_has_no_auth_header_and_upsert_comment_patches_marker() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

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
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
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

                    let resp = if path == "/app-manifests/code-1/conversions" {
                        assert!(!head.to_ascii_lowercase().contains("authorization:"));
                        json!({
                            "id": 99,
                            "slug": "cais-app",
                            "name": "Cais App",
                            "pem": "PEM",
                            "webhook_secret": "wh",
                            "client_id": "cid",
                            "client_secret": "csec",
                            "html_url": "https://github.com/apps/cais-app"
                        })
                        .to_string()
                    } else if method == "GET" && path.contains("/issues/42/comments") {
                        json!([{ "id": 777, "body": format!("{PR_COMMENT_MARKER}\nold") }]).to_string()
                    } else if method == "PATCH" && path == "/repos/org/repo/issues/comments/777" {
                        json!({ "id": 777 }).to_string()
                    } else {
                        json!({ "ok": true }).to_string()
                    };
                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", resp.len());
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let base = format!("http://{addr}");
        let creds = exchange_manifest_code("code-1", Some(&base)).await.unwrap();
        assert_eq!(creds.id, 99);
        upsert_pr_comment("ghs_tok", "org/repo", 42, "Preview: https://pr-42.app.test", Some(&base)).await.unwrap();
    }
}
