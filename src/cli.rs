//! Interface de linha de comando (`cais status|apps|deploy|logs|env|cleanup|install-systemd|upgrade`).

use futures_util::StreamExt;
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

const REPO: &str = "in100tiva/cais";
const DEFAULT_DATA_DIR: &str = "/var/lib/cais";
const DEFAULT_BIN_PATH: &str = "/usr/local/bin/cais";
const SYSTEMD_DIR: &str = "/etc/systemd/system";

#[derive(Debug, PartialEq, Eq)]
enum Cmd {
    Help,
    Status,
    Apps,
    Deploy { target: String },
    Logs { target: String },
    EnvList { app: String },
    EnvSet { key: String, val: String, app: String },
    EnvRm { key: String, app: String },
    Cleanup { force: bool },
    InstallSystemd { dry_run: bool, data_dir: String, bin_path: String },
    Upgrade { version: Option<String>, check: bool },
}

/// Despacha subcomandos de CLI. Retorna `None` quando os argumentos pertencem ao
/// servidor/proxy (`serve`, `proxy` ou vazio) ou a um comando não reconhecido pelo CLI.
pub async fn dispatch(args: &[String]) -> Option<Result<(), crate::Error>> {
    let parsed = match parse_args(args) {
        Ok(Some(cmd)) => cmd,
        Ok(None) => return None,
        Err(e) => return Some(Err(e.into())),
    };
    Some(run_cmd(parsed).await)
}

fn parse_args(args: &[String]) -> Result<Option<Cmd>, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(None);
    };
    let rest = &args[1..];
    match first {
        "-h" | "--help" | "help" => Ok(Some(Cmd::Help)),
        "status" => {
            ensure_no_extra(rest, "status")?;
            Ok(Some(Cmd::Status))
        }
        "apps" => {
            ensure_no_extra(rest, "apps")?;
            Ok(Some(Cmd::Apps))
        }
        "deploy" => Ok(Some(Cmd::Deploy { target: single_arg(rest, "uso: cais deploy <app_name_or_id>")? })),
        "logs" => Ok(Some(Cmd::Logs { target: single_arg(rest, "uso: cais logs <deployment_id_or_app>")? })),
        "env" => parse_env_args(rest).map(Some),
        "cleanup" => {
            let mut force = false;
            for flag in rest {
                match flag.as_str() {
                    "--force" => force = true,
                    other => return Err(format!("opção desconhecida para cleanup: {other}")),
                }
            }
            Ok(Some(Cmd::Cleanup { force }))
        }
        "install-systemd" => parse_install_systemd(rest).map(Some),
        "upgrade" => parse_upgrade(rest).map(Some),
        _ => Ok(None),
    }
}

fn ensure_no_extra(rest: &[String], cmd: &str) -> Result<(), String> {
    if let Some(arg) = rest.first() {
        return Err(format!("argumento inesperado em `{cmd}`: {arg}"));
    }
    Ok(())
}

fn single_arg(rest: &[String], usage: &str) -> Result<String, String> {
    match rest {
        [arg] if !arg.is_empty() => Ok(arg.clone()),
        _ => Err(usage.to_string()),
    }
}

fn parse_env_args(rest: &[String]) -> Result<Cmd, String> {
    match rest {
        [sub, app] if sub == "list" && !app.is_empty() => Ok(Cmd::EnvList { app: app.clone() }),
        [sub, kv, app] if sub == "set" && !app.is_empty() => {
            let (k, v) = kv.split_once('=').ok_or_else(|| "uso: cais env set KEY=VAL <app>".to_string())?;
            if k.is_empty() {
                return Err("nome da variável não pode ser vazio".to_string());
            }
            Ok(Cmd::EnvSet { key: k.to_string(), val: v.to_string(), app: app.clone() })
        }
        [sub, key, app] if sub == "rm" && !key.is_empty() && !app.is_empty() => {
            Ok(Cmd::EnvRm { key: key.clone(), app: app.clone() })
        }
        _ => Err("uso: cais env <list|set KEY=VAL|rm KEY> <app>".to_string()),
    }
}

fn parse_install_systemd(rest: &[String]) -> Result<Cmd, String> {
    let mut dry_run = false;
    let mut data_dir =
        std::env::var("CAIS_DATA").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| DEFAULT_DATA_DIR.into());
    let mut bin_path = std::env::current_exe()
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_else(|| DEFAULT_BIN_PATH.into());

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--dry-run" => dry_run = true,
            "--data-dir" => {
                i += 1;
                data_dir = rest.get(i).filter(|s| !s.is_empty()).cloned().ok_or("--data-dir exige um caminho")?;
            }
            "--bin" => {
                i += 1;
                bin_path = rest.get(i).filter(|s| !s.is_empty()).cloned().ok_or("--bin exige um caminho")?;
            }
            other => return Err(format!("opção desconhecida para install-systemd: {other}")),
        }
        i += 1;
    }
    Ok(Cmd::InstallSystemd { dry_run, data_dir, bin_path })
}

fn parse_upgrade(rest: &[String]) -> Result<Cmd, String> {
    let mut version = None;
    let mut check = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--check" => check = true,
            "--version" => {
                i += 1;
                let v = rest.get(i).filter(|s| !s.is_empty()).ok_or("--version exige vX.Y.Z")?;
                validate_release_tag(v)?;
                version = Some(v.clone());
            }
            other => return Err(format!("opção desconhecida para upgrade: {other}")),
        }
        i += 1;
    }
    Ok(Cmd::Upgrade { version, check })
}

fn validate_release_tag(tag: &str) -> Result<(), String> {
    let ok = !tag.is_empty()
        && tag.len() <= 64
        && !tag.contains("..")
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    ok.then_some(()).ok_or_else(|| format!("versão inválida: {tag}"))
}

async fn run_cmd(cmd: Cmd) -> Result<(), crate::Error> {
    match cmd {
        Cmd::Help => {
            println!("{}", help_text());
            Ok(())
        }
        Cmd::Status => cmd_status(&ApiClient::from_env()?).await,
        Cmd::Apps => cmd_apps(&ApiClient::from_env()?).await,
        Cmd::Deploy { target } => cmd_deploy(&ApiClient::from_env()?, &target).await,
        Cmd::Logs { target } => cmd_logs(&ApiClient::from_env()?, &target).await,
        Cmd::EnvList { app } => cmd_env_list(&ApiClient::from_env()?, &app).await,
        Cmd::EnvSet { key, val, app } => cmd_env_patch(&ApiClient::from_env()?, &app, Some((&key, &val)), None).await,
        Cmd::EnvRm { key, app } => cmd_env_patch(&ApiClient::from_env()?, &app, None, Some(&key)).await,
        Cmd::Cleanup { force } => cmd_cleanup(&ApiClient::from_env()?, force).await,
        Cmd::InstallSystemd { dry_run, data_dir, bin_path } => cmd_install_systemd(dry_run, &data_dir, &bin_path),
        Cmd::Upgrade { version, check } => cmd_upgrade(version.as_deref(), check).await,
    }
}

fn help_text() -> &'static str {
    "cais — plataforma de deploy em um binário só\n\n\
     Uso:\n  \
       cais [serve]                                      Inicia painel + motor de deploy\n  \
       cais proxy                                        Inicia proxy reverso HTTP/HTTPS\n  \
       cais status                                       Mostra saúde, webhook e resumo de apps\n  \
       cais apps                                         Lista apps cadastrados\n  \
       cais deploy <app_name_or_id>                      Enfileira deploy de um app\n  \
       cais logs <deployment_id_or_app>                  Acompanha logs SSE de um deploy\n  \
       cais env <list|set KEY=VAL|rm KEY> <app>          Lista ou altera variáveis de ambiente\n  \
       cais cleanup [--force]                            Limpa imagens/containers órfãos\n  \
       cais install-systemd [--dry-run] [--data-dir P] [--bin P]\n  \
       cais upgrade [--version vX.Y.Z] [--check]         Atualiza binário via GitHub Releases"
}

#[derive(Deserialize)]
struct AppSummary {
    id: i64,
    name: String,
    source_kind: String,
    source: String,
    domain: Option<String>,
    upstream: Option<String>,
    port: Option<u16>,
    #[serde(default)]
    env_keys: Vec<String>,
    #[serde(default)]
    build_env_keys: Vec<String>,
    #[serde(default)]
    build_secret_keys: Vec<String>,
    latest_deployment_id: Option<i64>,
}

#[derive(Deserialize)]
struct SettingsSummary {
    hook_domain: Option<String>,
    hook_url: Option<String>,
}

struct ApiClient {
    http: Client,
    stream_http: Client,
    base_url: String,
    token: String,
}

impl ApiClient {
    fn from_env() -> Result<Self, crate::Error> {
        install_rustls_provider();
        let base_url =
            resolve_base_url(std::env::var("CAIS_URL").ok().as_deref(), std::env::var("CAIS_LISTEN").ok().as_deref());
        let token =
            resolve_token(std::env::var("CAIS_TOKEN").ok().as_deref(), std::env::var("CAIS_DATA").ok().as_deref())?;
        let http =
            Client::builder().connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(30)).build()?;
        let stream_http = Client::builder().connect_timeout(Duration::from_secs(5)).build()?;
        Ok(Self { http, stream_http, base_url, token })
    }

    async fn json_req<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, crate::Error> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(method, &url).bearer_auth(&self.token);
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let msg = resp.text().await.unwrap_or_default();
            return Err(format!("API retornou {status} em {path}: {msg}").into());
        }
        Ok(resp.json::<T>().await?)
    }

    async fn health(&self) -> Result<String, crate::Error> {
        let resp = self.http.get(format!("{}/healthz", self.base_url)).send().await?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!("/healthz retornou {status}: {text}").into());
        }
        Ok(text.trim().to_string())
    }
}

fn install_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn resolve_base_url(cais_url: Option<&str>, cais_listen: Option<&str>) -> String {
    if let Some(u) = cais_url.map(str::trim).filter(|s| !s.is_empty()) {
        return u.trim_end_matches('/').to_string();
    }
    let listen = cais_listen.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("127.0.0.1:8700");
    let host_port = if let Some(rest) = listen.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{rest}")
    } else if let Some(rest) = listen.strip_prefix("[::]:") {
        format!("[::1]:{rest}")
    } else {
        listen.to_string()
    };
    if host_port.starts_with("http://") || host_port.starts_with("https://") {
        host_port.trim_end_matches('/').to_string()
    } else {
        format!("http://{host_port}")
    }
}

fn resolve_token(cais_token: Option<&str>, cais_data: Option<&str>) -> Result<String, String> {
    if let Some(t) = cais_token.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(t.to_string());
    }
    let data_dir = cais_data.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("./data");
    let token_path = Path::new(data_dir).join("admin-token");
    let raw = std::fs::read_to_string(&token_path).map_err(|e| {
        format!("token não informado: defina CAIS_TOKEN ou garanta leitura de {} ({e})", token_path.display())
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("arquivo de token vazio: {}", token_path.display()));
    }
    Ok(trimmed.to_string())
}

async fn resolve_app(api: &ApiClient, target: &str) -> Result<AppSummary, crate::Error> {
    let apps: Vec<AppSummary> = api.json_req(Method::GET, "/api/apps", None).await?;
    if let Some(app) = apps.iter().find(|a| a.name == target) {
        return Ok(AppSummary {
            id: app.id,
            name: app.name.clone(),
            source_kind: app.source_kind.clone(),
            source: app.source.clone(),
            domain: app.domain.clone(),
            upstream: app.upstream.clone(),
            port: app.port,
            env_keys: app.env_keys.clone(),
            build_env_keys: app.build_env_keys.clone(),
            build_secret_keys: app.build_secret_keys.clone(),
            latest_deployment_id: app.latest_deployment_id,
        });
    }
    if let Ok(id) = target.parse::<i64>()
        && let Some(app) = apps.into_iter().find(|a| a.id == id)
    {
        return Ok(app);
    }
    Err(format!("app '{target}' não encontrado").into())
}

async fn cmd_status(api: &ApiClient) -> Result<(), crate::Error> {
    let health = api.health().await?;
    let settings: SettingsSummary = api.json_req(Method::GET, "/api/settings", None).await?;
    let apps: Vec<AppSummary> = api.json_req(Method::GET, "/api/apps", None).await?;
    let live = apps.iter().filter(|a| a.upstream.is_some()).count();

    println!("Painel: {} ({health})", api.base_url);
    match (settings.hook_domain, settings.hook_url) {
        (Some(d), Some(u)) => println!("Webhook: {d} ({u})"),
        _ => println!("Webhook: não configurado"),
    }
    println!("Apps: {} total, {live} ativo(s)", apps.len());
    for app in &apps {
        let domain = app.domain.as_deref().unwrap_or("-");
        let upstream = app.upstream.as_deref().unwrap_or("offline");
        println!("  #{} {} -> {domain} ({upstream})", app.id, app.name);
    }
    Ok(())
}

async fn cmd_apps(api: &ApiClient) -> Result<(), crate::Error> {
    let apps: Vec<AppSummary> = api.json_req(Method::GET, "/api/apps", None).await?;
    if apps.is_empty() {
        println!("Nenhum app cadastrado.");
        return Ok(());
    }
    println!("{:<4} {:<20} {:<8} {:<28} {:<22} FONTE", "ID", "NOME", "ORIGEM", "DOMÍNIO", "UPSTREAM");
    for a in apps {
        let dom = a.domain.as_deref().unwrap_or("-");
        let up = a.upstream.as_deref().unwrap_or("-");
        let port = a.port.map(|p| format!(":{p}")).unwrap_or_default();
        println!("{:<4} {:<20} {:<8} {:<28} {:<22} {}{}", a.id, a.name, a.source_kind, dom, up, a.source, port);
    }
    Ok(())
}

async fn cmd_deploy(api: &ApiClient, target: &str) -> Result<(), crate::Error> {
    let app = resolve_app(api, target).await?;
    let res: serde_json::Value = api.json_req(Method::POST, &format!("/api/apps/{}/deploy", app.id), None).await?;
    let dep_id = res["deployment_id"].as_i64().unwrap_or_default();
    println!("Deploy #{dep_id} enfileirado para {} (id {}).", app.name, app.id);
    Ok(())
}

async fn cmd_logs(api: &ApiClient, target: &str) -> Result<(), crate::Error> {
    let dep_id = if let Ok(id) = target.parse::<i64>() {
        id
    } else {
        let app = resolve_app(api, target).await?;
        if let Some(id) = app.latest_deployment_id {
            id
        } else {
            let deps_url = format!("{}/api/apps/{}/deployments", api.base_url, app.id);
            let resp = api.http.get(deps_url).bearer_auth(&api.token).send().await?;
            if resp.status().is_success() {
                let list: Vec<serde_json::Value> = resp.json().await?;
                list.first()
                    .and_then(|v| v["id"].as_i64())
                    .ok_or_else(|| format!("app '{}' não possui deploys", app.name))?
            } else {
                return Err(format!("informe um deployment_id numérico para '{}'", app.name).into());
            }
        }
    };

    let url = format!("{}/api/deployments/{dep_id}/logs", api.base_url);
    let resp = api.stream_http.get(&url).bearer_auth(&api.token).send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("falha ao abrir logs #{dep_id} ({status}): {body}").into());
    }

    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let mut event_name = String::new();
    let mut data_lines: Vec<String> = Vec::new();

    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        buf.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(nl) = buf.find('\n') {
            let line = buf[..nl].trim_end_matches('\r').to_string();
            buf.drain(..=nl);
            if line.is_empty() {
                if !data_lines.is_empty() {
                    let payload = data_lines.join("\n");
                    data_lines.clear();
                    if event_name == "end" {
                        println!("--- deploy #{dep_id} finalizado: {payload} ---");
                        return Ok(());
                    }
                    println!("{payload}");
                }
                event_name.clear();
            } else if let Some(ev) = line.strip_prefix("event:") {
                event_name = ev.trim().to_string();
            } else if let Some(d) = line.strip_prefix("data:") {
                data_lines.push(d.strip_prefix(' ').unwrap_or(d).to_string());
            }
        }
    }
    Ok(())
}

async fn cmd_env_list(api: &ApiClient, app_target: &str) -> Result<(), crate::Error> {
    let app = resolve_app(api, app_target).await?;
    println!("App {} (#{}) — somente nomes (valores não são expostos pela API):", app.name, app.id);
    println!("  env:           {}", format_key_list(&app.env_keys));
    println!("  build_env:     {}", format_key_list(&app.build_env_keys));
    println!("  build_secrets: {}", format_key_list(&app.build_secret_keys));
    Ok(())
}

fn format_key_list(keys: &[String]) -> String {
    if keys.is_empty() { "(nenhuma)".to_string() } else { keys.join(", ") }
}

async fn cmd_env_patch(
    api: &ApiClient,
    app_target: &str,
    set: Option<(&str, &str)>,
    rm: Option<&str>,
) -> Result<(), crate::Error> {
    let app = resolve_app(api, app_target).await?;
    let mut body = serde_json::Map::new();
    if let Some((k, v)) = set {
        body.insert("set".into(), json!({ k: v }));
    }
    if let Some(k) = rm {
        body.insert("unset".into(), json!([k]));
    }
    let _: serde_json::Value = api
        .json_req(Method::PATCH, &format!("/api/apps/{}/env", app.id), Some(serde_json::Value::Object(body)))
        .await?;
    if let Some((k, _)) = set {
        println!("Variável {k} atualizada em {}. Faça um novo deploy para aplicar.", app.name);
    } else if let Some(k) = rm {
        println!("Variável {k} removida de {}. Faça um novo deploy para aplicar.", app.name);
    }
    Ok(())
}

async fn cmd_cleanup(api: &ApiClient, force: bool) -> Result<(), crate::Error> {
    let res: serde_json::Value = api.json_req(Method::POST, "/api/cleanup", Some(json!({ "force": force }))).await?;
    println!("Cleanup concluído: {res}");
    Ok(())
}

/// Gera os arquivos `(cais.service, cais-proxy.service)` com hardening systemd.
pub fn render_systemd_units(data_dir: &str, bin_path: &str) -> Result<(String, String), String> {
    for (label, val) in [("data_dir", data_dir), ("bin_path", bin_path)] {
        if val.is_empty() || val.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
            return Err(format!("{label} inválido para unit systemd"));
        }
    }
    let main_unit = format!(
        "[Unit]\n\
         Description=Cais — painel e motor de deploy\n\
         After=network-online.target docker.service\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         Environment=CAIS_DATA={data_dir}\n\
         ExecStart={bin_path} serve\n\
         Restart=always\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         LimitNOFILE=16384\n\
         LimitCORE=0\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    let proxy_unit = format!(
        "[Unit]\n\
         Description=Cais Proxy — proxy reverso HTTP/HTTPS\n\
         After=network-online.target cais.service\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         Environment=CAIS_DATA={data_dir}\n\
         Environment=CAIS_ACME_AGREE_TOS=1\n\
         ExecStart={bin_path} proxy\n\
         Restart=always\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         LimitNOFILE=16384\n\
         LimitCORE=0\n\
         AmbientCapabilities=CAP_NET_BIND_SERVICE\n\
         CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    Ok((main_unit, proxy_unit))
}

fn cmd_install_systemd(dry_run: bool, data_dir: &str, bin_path: &str) -> Result<(), crate::Error> {
    let (main_unit, proxy_unit) = render_systemd_units(data_dir, bin_path)?;
    if dry_run {
        println!("# {SYSTEMD_DIR}/cais.service\n{main_unit}\n# {SYSTEMD_DIR}/cais-proxy.service\n{proxy_unit}");
        return Ok(());
    }
    std::fs::create_dir_all(SYSTEMD_DIR)?;
    std::fs::write(Path::new(SYSTEMD_DIR).join("cais.service"), main_unit)?;
    std::fs::write(Path::new(SYSTEMD_DIR).join("cais-proxy.service"), proxy_unit)?;
    let status = std::process::Command::new("systemctl").arg("daemon-reload").status();
    match status {
        Ok(s) if s.success() => {
            println!("Units instalados em {SYSTEMD_DIR}. Rode: systemctl enable --now cais cais-proxy");
        }
        Ok(s) => return Err(format!("systemctl daemon-reload falhou com status {s}").into()),
        Err(e) => {
            println!("Units gravados em {SYSTEMD_DIR} (systemctl indisponível: {e}).");
        }
    }
    Ok(())
}

/// Mapeia `(OS, ARCH)` para o nome do binário publicado nos releases do GitHub.
pub fn resolve_upgrade_target(os: &str, arch: &str) -> Result<&'static str, String> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("cais-linux-x86_64"),
        ("linux", "aarch64") => Ok("cais-linux-aarch64"),
        _ => Err(format!("plataforma sem binário pré-compilado: {os}/{arch}")),
    }
}

/// Faz o parsing de uma linha no formato `sha256sum` (`<64-hex>  <arquivo>`).
pub fn verify_sha256sum_line(line: &str, asset_name: &str) -> Option<[u8; 32]> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut parts = line.split_whitespace();
    let hex = parts.next()?;
    let file = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let clean_file = file.strip_prefix('*').unwrap_or(file);
    if clean_file != asset_name || hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut digest = [0u8; 32];
    for (i, slot) in digest.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(digest)
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    assets: Vec<GithubAsset>,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

async fn cmd_upgrade(version: Option<&str>, check_only: bool) -> Result<(), crate::Error> {
    install_rustls_provider();
    let asset_name = resolve_upgrade_target(std::env::consts::OS, std::env::consts::ARCH)?;
    let api_url = match version {
        Some(tag) => format!("https://api.github.com/repos/{REPO}/releases/tags/{tag}"),
        None => format!("https://api.github.com/repos/{REPO}/releases/latest"),
    };
    let client = Client::builder()
        .user_agent(format!("cais/{}", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .build()?;

    let resp = client.get(&api_url).header("Accept", "application/vnd.github+json").send().await?;
    if resp.status() != StatusCode::OK {
        let s = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("falha ao consultar release ({s}): {body}").into());
    }
    let release: GithubRelease = resp.json().await?;
    let current = env!("CARGO_PKG_VERSION");
    let latest_clean = release.tag_name.strip_prefix('v').unwrap_or(&release.tag_name);

    if check_only {
        println!("Versão atual: v{current} | Disponível: {}", release.tag_name);
        return Ok(());
    }
    if version.is_none() && latest_clean == current {
        println!("cais já está na versão mais recente (v{current}).");
        return Ok(());
    }

    let bin_asset = release
        .assets
        .iter()
        .find(|a| a.name == asset_name && a.browser_download_url.starts_with("https://"))
        .ok_or_else(|| format!("asset '{asset_name}' não encontrado no release {}", release.tag_name))?;
    let sums_asset = release
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS" && a.browser_download_url.starts_with("https://"))
        .ok_or_else(|| format!("SHA256SUMS não encontrado no release {}", release.tag_name))?;

    let sums_text = client.get(&sums_asset.browser_download_url).send().await?.error_for_status()?.text().await?;
    let expected_sha = sums_text
        .lines()
        .find_map(|line| verify_sha256sum_line(line, asset_name))
        .ok_or_else(|| format!("checksum para '{asset_name}' ausente em SHA256SUMS"))?;

    let exe_path = std::env::current_exe()?;
    let parent = exe_path.parent().unwrap_or_else(|| Path::new("/tmp"));
    let tmp_path = parent.join(format!(".cais.upgrade.tmp.{}", std::process::id()));
    let _cleanup = TempPathGuard(tmp_path.clone());

    let bin_resp = client.get(&bin_asset.browser_download_url).send().await?.error_for_status()?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o755);
    }
    let mut file = opts.open(&tmp_path)?;
    let mut hasher = Sha256::new();
    let mut stream = bin_resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        hasher.update(&bytes);
        file.write_all(&bytes)?;
    }
    file.sync_all()?;
    drop(file);

    let got_sha: [u8; 32] = hasher.finalize().into();
    if got_sha != expected_sha {
        return Err(format!("falha na verificação SHA-256 de {asset_name}").into());
    }

    std::fs::rename(&tmp_path, &exe_path)?;
    println!("cais atualizado para {} em {}.", release.tag_name, exe_path.display());
    Ok(())
}

struct TempPathGuard(PathBuf);

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parser_covers_subcommands_flags_and_passthrough() {
        assert_eq!(parse_args(&args(&[])), Ok(None));
        assert_eq!(parse_args(&args(&["serve"])), Ok(None));
        assert_eq!(parse_args(&args(&["proxy"])), Ok(None));
        assert_eq!(parse_args(&args(&["desconhecido"])), Ok(None));

        assert_eq!(parse_args(&args(&["status"])), Ok(Some(Cmd::Status)));
        assert_eq!(parse_args(&args(&["apps"])), Ok(Some(Cmd::Apps)));
        assert_eq!(parse_args(&args(&["deploy", "meu-app"])), Ok(Some(Cmd::Deploy { target: "meu-app".into() })));
        assert_eq!(parse_args(&args(&["logs", "42"])), Ok(Some(Cmd::Logs { target: "42".into() })));
        assert_eq!(parse_args(&args(&["env", "list", "web"])), Ok(Some(Cmd::EnvList { app: "web".into() })));
        assert_eq!(
            parse_args(&args(&["env", "set", "FOO=a=b", "web"])),
            Ok(Some(Cmd::EnvSet { key: "FOO".into(), val: "a=b".into(), app: "web".into() }))
        );
        assert_eq!(
            parse_args(&args(&["env", "rm", "FOO", "web"])),
            Ok(Some(Cmd::EnvRm { key: "FOO".into(), app: "web".into() }))
        );
        assert_eq!(parse_args(&args(&["cleanup"])), Ok(Some(Cmd::Cleanup { force: false })));
        assert_eq!(parse_args(&args(&["cleanup", "--force"])), Ok(Some(Cmd::Cleanup { force: true })));
        assert_eq!(
            parse_args(&args(&["install-systemd", "--dry-run", "--data-dir", "/srv/cais", "--bin", "/opt/cais"])),
            Ok(Some(Cmd::InstallSystemd { dry_run: true, data_dir: "/srv/cais".into(), bin_path: "/opt/cais".into() }))
        );
        assert_eq!(
            parse_args(&args(&["upgrade", "--version", "v0.2.0", "--check"])),
            Ok(Some(Cmd::Upgrade { version: Some("v0.2.0".into()), check: true }))
        );

        assert!(parse_args(&args(&["env", "set", "=val", "web"])).is_err());
        assert!(parse_args(&args(&["upgrade", "--version", "../evil"])).is_err());
        assert!(parse_args(&args(&["cleanup", "--nope"])).is_err());
    }

    #[test]
    fn render_systemd_units_has_required_hardening_and_rejects_injection() {
        let (main_u, proxy_u) = render_systemd_units("/var/lib/cais", "/usr/local/bin/cais").unwrap();
        for u in [&main_u, &proxy_u] {
            assert!(u.contains("NoNewPrivileges=yes"));
            assert!(u.contains("LimitNOFILE=16384"));
            assert!(u.contains("LimitCORE=0"));
            assert!(u.contains("Environment=CAIS_DATA=/var/lib/cais"));
        }
        assert!(main_u.contains("ExecStart=/usr/local/bin/cais serve"));
        assert!(proxy_u.contains("ExecStart=/usr/local/bin/cais proxy"));
        assert!(proxy_u.contains("Environment=CAIS_ACME_AGREE_TOS=1"));
        assert!(render_systemd_units("/var/lib/cais\nEvil=1", "/usr/local/bin/cais").is_err());
    }

    #[test]
    fn verify_sha256sum_line_parses_gnu_and_bsd_formats_and_rejects_bad() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let got = verify_sha256sum_line(&format!("{hex}  cais-linux-x86_64"), "cais-linux-x86_64").unwrap();
        assert_eq!(got[0], 0x01);
        assert_eq!(got[31], 0xef);

        // Formato binário com `*`
        assert_eq!(verify_sha256sum_line(&format!("{hex} *cais-linux-x86_64"), "cais-linux-x86_64"), Some(got));
        assert!(verify_sha256sum_line(&format!("{hex}  cais-linux-aarch64"), "cais-linux-x86_64").is_none());
        assert!(verify_sha256sum_line("deadbeef  cais-linux-x86_64", "cais-linux-x86_64").is_none());
        assert!(verify_sha256sum_line("# comentario", "cais-linux-x86_64").is_none());
    }

    #[test]
    fn resolve_upgrade_target_maps_supported_linux_arches() {
        assert_eq!(resolve_upgrade_target("linux", "x86_64"), Ok("cais-linux-x86_64"));
        assert_eq!(resolve_upgrade_target("linux", "aarch64"), Ok("cais-linux-aarch64"));
        assert!(resolve_upgrade_target("windows", "x86_64").is_err());
        assert!(resolve_upgrade_target("linux", "riscv64").is_err());
    }

    #[test]
    fn url_and_token_resolution_helpers() {
        assert_eq!(resolve_base_url(Some("https://cais.local/"), Some("0.0.0.0:8700")), "https://cais.local");
        assert_eq!(resolve_base_url(None, Some("0.0.0.0:9000")), "http://127.0.0.1:9000");
        assert_eq!(resolve_base_url(None, None), "http://127.0.0.1:8700");
        assert_eq!(resolve_token(Some(" tok123 "), None).unwrap(), "tok123");
    }
}
