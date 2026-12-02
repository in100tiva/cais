//! Modo agente remoto (`cais agent`) e cliente tipado `AgentClient` para execução em nós multi-server.

use crate::api::token_hash;
use crate::deploy::{self, CleanupReport, ContainerAction};
use crate::scheduler;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployImageReq {
    pub app_name: String,
    pub deployment_id: i64,
    pub image: String,
    pub port: Option<u16>,
    pub host_port: Option<u16>,
    pub env: BTreeMap<String, String>,
    pub health_path: String,
    pub health_timeout_secs: u64,
    pub health_status_max: u16,
    pub drain_secs: u64,
    pub memory_mb: Option<u64>,
    pub cpus: Option<f64>,
    pub pids_limit: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployImageResp {
    pub container: String,
    pub upstream: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerControlReq {
    pub container: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCleanupReq {
    #[serde(default)]
    pub force: bool,
}

#[derive(Clone)]
struct AgentState {
    token_hash: String,
    docker: String,
    data_dir: PathBuf,
}

pub async fn run_agent(listen: &str, token: &str, docker: &str, data_dir: &Path) -> Result<(), crate::Error> {
    if token.trim().is_empty() {
        return Err("CAIS_AGENT_TOKEN é obrigatório para iniciar `cais agent`".into());
    }
    ensure_dir_700(data_dir)?;
    let state = AgentState {
        token_hash: token_hash(token.trim()),
        docker: docker.to_string(),
        data_dir: data_dir.to_path_buf(),
    };
    let app = agent_router(state);
    let listener = TcpListener::bind(listen).await?;
    println!("cais agent ouvindo em http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}

fn agent_router(state: AgentState) -> Router {
    Router::new()
        .route("/agent/health", get(agent_health))
        .route("/agent/metrics", get(agent_metrics))
        .route("/agent/deploy-image", post(agent_deploy_image))
        .route("/agent/container-control", post(agent_container_control))
        .route("/agent/cleanup", post(agent_cleanup))
        .layer(middleware::from_fn_with_state(state.clone(), agent_auth))
        .with_state(state)
}

async fn agent_auth(State(state): State<AgentState>, req: Request, next: Next) -> Response {
    let presented =
        req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    match presented {
        Some(t) if constant_time_eq(token_hash(t).as_bytes(), state.token_hash.as_bytes()) => next.run(req).await,
        _ => {
            (StatusCode::UNAUTHORIZED, Json(json!({ "error": "token do agente ausente ou inválido" }))).into_response()
        }
    }
}

async fn agent_health(State(state): State<AgentState>) -> Json<serde_json::Value> {
    let out = Command::new(&state.docker).args(["version", "--format", "{{.Server.Version}}"]).output().await;
    let docker_ver =
        out.ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    Json(json!({ "ok": true, "docker_version": docker_ver }))
}

async fn agent_metrics(State(state): State<AgentState>) -> Json<scheduler::HostMetrics> {
    Json(scheduler::collect_host_metrics(&state.data_dir).await)
}

async fn agent_deploy_image(
    State(state): State<AgentState>,
    Json(req): Json<DeployImageReq>,
) -> Result<Json<DeployImageResp>, (StatusCode, Json<serde_json::Value>)> {
    deploy::validate_name(&req.app_name).map_err(bad_req)?;
    deploy::validate_image(&req.image).map_err(bad_req)?;
    deploy::validate_health_path(&req.health_path).map_err(bad_req)?;
    deploy::validate_resource_limits(
        req.health_timeout_secs,
        req.health_status_max,
        req.drain_secs,
        req.memory_mb,
        req.cpus,
        req.pids_limit,
    )
    .map_err(bad_req)?;
    for (k, v) in &req.env {
        deploy::validate_env(k, v).map_err(bad_req)?;
    }

    run_docker(&state.docker, &["pull", &req.image]).await.map_err(srv_err)?;
    let container = deploy::container_name(&req.app_name, req.deployment_id);

    // Ao reutilizar porta publicada (ou reexecutar mesmo deployment_id), para/remove containers antigos do app.
    let filter = format!("label=cais.app={}", req.app_name);
    let existing = run_docker(&state.docker, &["ps", "-a", "--filter", &filter, "--format", "{{.Names}}"])
        .await
        .map_err(srv_err)?;
    let cur_dep = req.deployment_id.to_string();
    for old in existing.lines().map(str::trim) {
        let Some(old_id) = container_dep_id(&req.app_name, old) else {
            continue;
        };
        if req.port.is_some() || old == container {
            let _ = run_docker(&state.docker, &["stop", old]).await;
            let _ = run_docker(&state.docker, &["rm", "-f", old]).await;
            if old_id != cur_dep {
                let _ = tokio::fs::remove_dir_all(state.data_dir.join("secrets").join(old_id)).await;
            }
        }
    }

    let secrets_dir = state.data_dir.join("secrets").join(&cur_dep);
    let (single_env, secret_mounts) =
        deploy::prepare_runtime_env(&state.data_dir, req.deployment_id, &req.env).await.map_err(srv_err)?;

    let env_root = state.data_dir.join("agent-env");
    if let Err(e) = ensure_dir_700(&env_root) {
        let _ = tokio::fs::remove_dir_all(&secrets_dir).await;
        return Err(srv_err(e));
    }
    let env_dir = env_root.join(&req.app_name);
    if let Err(e) = ensure_dir_700(&env_dir) {
        let _ = tokio::fs::remove_dir_all(&secrets_dir).await;
        return Err(srv_err(e));
    }

    let mut env_guard = None;
    let env_file_path = if !single_env.is_empty() {
        let p = env_dir.join(format!("{}.env", req.deployment_id));
        if let Err(e) = write_secret_file(&p, &deploy::env_file_content(&single_env)) {
            let _ = std::fs::remove_file(&p);
            let _ = tokio::fs::remove_dir_all(&secrets_dir).await;
            return Err(srv_err(e));
        }
        let path_str = p.to_string_lossy().into_owned();
        env_guard = Some(RemoveFileOnDrop(p));
        Some(path_str)
    } else {
        None
    };

    let upstream = req.host_port.or(req.port).map(|p| format!("127.0.0.1:{p}"));
    let mut args = vec!["run".to_string(), "-d".into(), "--name".into(), container.clone()];
    args.extend(["--restart".into(), "unless-stopped".into(), "--label".into(), format!("cais.app={}", req.app_name)]);
    args.extend(["--security-opt".into(), "no-new-privileges:true".into(), "--ulimit".into(), "core=0:0".into()]);
    args.extend(["--pids-limit".into(), req.pids_limit.to_string()]);
    if let Some(m) = req.memory_mb {
        args.extend(["--memory".into(), format!("{m}m")]);
    }
    if let Some(c) = req.cpus {
        args.extend(["--cpus".into(), format!("{c}")]);
    }
    if let Some(ref p) = env_file_path {
        args.extend(["--env-file".into(), p.clone()]);
    }
    for (host_path, key) in &secret_mounts {
        args.extend(["-v".into(), format!("{host_path}:/run/secrets/{key}:ro")]);
    }
    if let (Some(hp), Some(cp)) = (req.host_port.or(req.port), req.port) {
        args.extend(["-p".into(), format!("127.0.0.1:{hp}:{cp}")]);
    }
    args.push(req.image.clone());

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let res = run_docker(&state.docker, &arg_refs).await;
    drop(env_guard);
    if let Err(e) = res {
        let _ = tokio::fs::remove_dir_all(&secrets_dir).await;
        return Err(srv_err(e));
    }
    Ok(Json(DeployImageResp { container, upstream }))
}

async fn agent_container_control(
    State(state): State<AgentState>,
    Json(req): Json<ContainerControlReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !req.container.starts_with("cais-")
        || !req.container.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(bad_req("nome de container inválido para agente".into()));
    }
    let action = match req.action.as_str() {
        "start" => ContainerAction::Start,
        "stop" => ContainerAction::Stop,
        "restart" => ContainerAction::Restart,
        _ => return Err(bad_req("ação suportada: start, stop ou restart".into())),
    };
    let verb = match action {
        ContainerAction::Start => "start",
        ContainerAction::Stop => "stop",
        ContainerAction::Restart => "restart",
    };
    run_docker(&state.docker, &[verb, &req.container]).await.map_err(srv_err)?;
    Ok(Json(json!({ "ok": true, "container": req.container, "action": verb })))
}

async fn agent_cleanup(
    State(state): State<AgentState>,
    Json(req): Json<AgentCleanupReq>,
) -> Result<Json<CleanupReport>, (StatusCode, Json<serde_json::Value>)> {
    let _ = req.force;
    let containers_pruned = run_docker(&state.docker, &["container", "prune", "-f", "--filter", "label=cais.app"])
        .await
        .unwrap_or_default();
    let images_pruned = run_docker(&state.docker, &["image", "prune", "-f"]).await.unwrap_or_default();
    let builder_pruned = run_docker(&state.docker, &["builder", "prune", "-f"]).await.unwrap_or_default();
    Ok(Json(CleanupReport {
        ran: true,
        disk_used_pct: None,
        threshold_pct: None,
        containers_pruned,
        images_pruned,
        builder_pruned,
    }))
}

#[derive(Clone)]
pub struct AgentClient {
    base_url: String,
    token: String,
    http: Client,
}

impl AgentClient {
    pub fn new(base_url: &str, token: &str) -> Result<Self, String> {
        let base = base_url.trim().trim_end_matches('/');
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            return Err("agent_url deve começar com http:// ou https://".to_string());
        }
        Ok(Self { base_url: base.to_string(), token: token.trim().to_string(), http: shared_client()? })
    }

    pub async fn health(&self) -> Result<serde_json::Value, String> {
        self.call(reqwest::Method::GET, "/agent/health", None::<&()>).await
    }

    pub async fn metrics(&self) -> Result<serde_json::Value, String> {
        self.call(reqwest::Method::GET, "/agent/metrics", None::<&()>).await
    }

    pub async fn deploy_image(&self, req: &DeployImageReq) -> Result<DeployImageResp, String> {
        self.call(reqwest::Method::POST, "/agent/deploy-image", Some(req)).await
    }

    pub async fn container_control(&self, container: &str, action: &str) -> Result<(), String> {
        let body = ContainerControlReq { container: container.into(), action: action.into() };
        let _: serde_json::Value = self.call(reqwest::Method::POST, "/agent/container-control", Some(&body)).await?;
        Ok(())
    }

    pub async fn cleanup(&self, force: bool) -> Result<serde_json::Value, String> {
        self.call(reqwest::Method::POST, "/agent/cleanup", Some(&AgentCleanupReq { force })).await
    }

    async fn call<B: Serialize + ?Sized, T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, String> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self.http.request(method, &url).bearer_auth(&self.token);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.map_err(|e| format!("erro chamando agente {path}: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let snip: String = text.chars().take(240).collect();
            return Err(format!("agente {path} retornou {status}: {snip}"));
        }
        serde_json::from_str(&text).map_err(|e| format!("JSON inválido do agente: {e}"))
    }
}

async fn run_docker(docker: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(docker).args(args).output().await.map_err(|e| format!("falha ao rodar docker: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

struct RemoveFileOnDrop(PathBuf);

impl Drop for RemoveFileOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn container_dep_id<'a>(app: &str, name: &'a str) -> Option<&'a str> {
    name.strip_prefix("cais-")
        .and_then(|r| r.strip_prefix(app))
        .and_then(|r| r.strip_prefix('-'))
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

fn ensure_dir_700(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|e| format!("falha ao criar diretório {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("falha ao proteger diretório {}: {e}", path.display()))?;
    }
    Ok(())
}

fn write_secret_file(path: &Path, content: &str) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| e.to_string())?;
    f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn shared_client() -> Result<Client, String> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
            Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(60))
                .build()
                .map_err(|e| format!("erro criando HTTP client de agente: {e}"))
        })
        .clone()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn bad_req(msg: String) -> (StatusCode, Json<serde_json::Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg })))
}

fn srv_err(msg: String) -> (StatusCode, Json<serde_json::Value>) {
    (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": msg })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn agent_auth_rejects_invalid_and_serves_health_and_metrics() {
        let dir = std::env::temp_dir().join(format!("cais-agent-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let state =
            AgentState { token_hash: token_hash("agent-secret-99"), docker: "docker".into(), data_dir: dir.clone() };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = agent_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let bad_client = AgentClient::new(&format!("http://{addr}"), "errado").unwrap();
        assert!(bad_client.health().await.is_err());

        let client = AgentClient::new(&format!("http://{addr}"), "agent-secret-99").unwrap();
        let h = client.health().await.unwrap();
        assert_eq!(h["ok"], true);
        let m = client.metrics().await.unwrap();
        assert!(m.get("memory_total_mb").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn deploy_image_scrubs_env_file_handles_multiline_and_replaces_old_container() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("cais-agent-deploy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fake_docker = dir.join("docker");
        let log_file = dir.join("docker.log");
        let state_file = dir.join("containers.txt");
        let captured_env = dir.join("captured.env");
        let script = format!(
            "#!/bin/sh\nset -e\necho \"$*\" >> \"{}\"\ncase \"$1\" in\n  pull) exit 0 ;;\n  ps)\n    if [ -f \"{}\" ]; then cat \"{}\"; fi\n    exit 0\n    ;;\n  stop|rm) exit 0 ;;\n  run)\n    cname=\"\"\n    efile=\"\"\n    img=\"\"\n    prev=\"\"\n    for a in \"$@\"; do\n      if [ \"$prev\" = \"--name\" ]; then cname=\"$a\"; fi\n      if [ \"$prev\" = \"--env-file\" ]; then efile=\"$a\"; fi\n      prev=\"$a\"\n      img=\"$a\"\n    done\n    if [ -n \"$efile\" ] && [ -f \"$efile\" ]; then cp \"$efile\" \"{}\"; fi\n    if [ \"$img\" = \"bad/image:1\" ]; then echo \"boom\" >&2; exit 1; fi\n    echo \"$cname\" > \"{}\"\n    exit 0\n    ;;\nesac\n",
            log_file.display(),
            state_file.display(),
            state_file.display(),
            captured_env.display(),
            state_file.display()
        );
        std::fs::write(&fake_docker, script).unwrap();
        std::fs::set_permissions(&fake_docker, std::fs::Permissions::from_mode(0o755)).unwrap();

        let state = AgentState {
            token_hash: token_hash("agent-secret-99"),
            docker: fake_docker.to_string_lossy().into_owned(),
            data_dir: dir.clone(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = agent_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = AgentClient::new(&format!("http://{addr}"), "agent-secret-99").unwrap();
        let env = BTreeMap::from([
            ("API_KEY".to_string(), "segredo-99".to_string()),
            ("CERT_PEM".to_string(), "linha1\nlinha2".to_string()),
        ]);

        // 1o deploy com porta publicada e env multilinha
        let req1 = DeployImageReq {
            app_name: "web".into(),
            deployment_id: 1,
            image: "ghcr.io/cais/web:v1".into(),
            port: Some(8080),
            host_port: None,
            env: env.clone(),
            health_path: "/".into(),
            health_timeout_secs: 30,
            health_status_max: 399,
            drain_secs: 5,
            memory_mb: Some(256),
            cpus: Some(1.0),
            pids_limit: 64,
        };
        let r1 = client.deploy_image(&req1).await.unwrap();
        assert_eq!(r1.container, "cais-web-1");
        assert!(!dir.join("agent-env/web/1.env").exists(), ".env deve ser apagado após docker run");
        assert_eq!(std::fs::metadata(dir.join("agent-env")).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(dir.join("agent-env/web")).unwrap().permissions().mode() & 0o777, 0o700);
        let env_snap = std::fs::read_to_string(&captured_env).unwrap();
        assert!(env_snap.contains("API_KEY=segredo-99"));
        assert!(env_snap.contains("CERT_PEM_FILE=/run/secrets/CERT_PEM"));
        assert!(!env_snap.contains("linha1"));
        assert!(dir.join("secrets/1/CERT_PEM").exists());

        // 2o deploy reutilizando porta para e remove cais-web-1 antes de subir cais-web-2
        let mut req2 = req1.clone();
        req2.deployment_id = 2;
        let r2 = client.deploy_image(&req2).await.unwrap();
        assert_eq!(r2.container, "cais-web-2");
        assert!(!dir.join("agent-env/web/2.env").exists());
        assert!(!dir.join("secrets/1").exists(), "secrets do deploy substituído devem ser limpos");
        let log = std::fs::read_to_string(&log_file).unwrap();
        let stop_pos = log.find("stop cais-web-1").expect("stop antigo deve ocorrer");
        let rm_pos = log.find("rm -f cais-web-1").expect("rm antigo deve ocorrer");
        let run2_pos = log.find("run -d --name cais-web-2").expect("run novo deve ocorrer");
        assert!(stop_pos < run2_pos && rm_pos < run2_pos);

        // 3o deploy falhando em docker run também limpa .env e secrets/3
        let mut req3 = req1;
        req3.deployment_id = 3;
        req3.image = "bad/image:1".into();
        assert!(client.deploy_image(&req3).await.is_err());
        assert!(!dir.join("agent-env/web/3.env").exists(), ".env deve ser apagado mesmo em erro");
        assert!(!dir.join("secrets/3").exists(), "secrets do deploy com falha devem ser apagados");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
