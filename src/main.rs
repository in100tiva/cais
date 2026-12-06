//! cais — plataforma de deploy em um binário só.
//!
//! `cais`        painel: API, fila e motor de deploy sobre Docker.
//! `cais proxy`  proxy reverso com HTTPS automático, lendo as rotas do mesmo banco.
//!
//! São dois processos do mesmo binário de propósito: reiniciar ou atualizar o painel não
//! derruba os sites.

/// Log para stderr que nunca entra em pânico. O `eprintln!` entra quando o stderr quebra
/// (pipe fechado, disco cheio), e numa tarefa de fundo isso a mataria em silêncio.
macro_rules! log {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

mod agent;
mod api;
mod backups;
mod buildplan;
mod cli;
mod compose;
mod cron;
mod databases;
mod db;
mod deploy;
mod gitfetch;
mod hook;
mod integrations;
mod jwt_ring;
mod mcp;
mod notify;
mod oauth;
mod proxy;
mod rbac;
mod s3;
mod scheduler;
mod secrets;
mod templates;
mod tls;
mod totp;
mod vault;

use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::watch;

type Error = Box<dyn std::error::Error + Send + Sync>;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Endereço de escuta opcional: "off" desliga.
fn listen_env(key: &str, default: &str) -> Option<String> {
    Some(env_or(key, default)).filter(|v| v != "off")
}

fn acquire_data_lock(data_dir: &Path) -> Result<std::fs::File, Error> {
    let lock_path = data_dir.join(".cais.lock");
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    file.try_lock().map_err(|e| {
        format!(
            "outra instância do cais já está rodando em {} (trava {} ocupada: {e})",
            data_dir.display(),
            lock_path.display()
        )
    })?;
    Ok(file)
}

#[cfg(unix)]
async fn shutdown_signal(shutdown_tx: watch::Sender<bool>) {
    let mut sigterm = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(s) => Some(s),
        Err(e) => {
            log!("cais: falha ao registrar SIGTERM ({e}); seguindo apenas com SIGINT");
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
    let _ = shutdown_tx.send(true);
}

#[cfg(not(unix))]
async fn shutdown_signal(shutdown_tx: watch::Sender<bool>) {
    let _ = tokio::signal::ctrl_c().await;
    let _ = shutdown_tx.send(true);
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(res) = cli::dispatch(&args).await {
        return res;
    }
    let data_dir = PathBuf::from(env_or("CAIS_DATA", "./data"));
    std::fs::create_dir_all(&data_dir)?;
    // O banco guarda segredos dos apps: só o dono do processo pode entrar no diretório.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    match args.first().map(String::as_str) {
        None | Some("serve") => serve(data_dir).await,
        Some("proxy") => run_proxy(data_dir).await,
        Some("agent") => run_agent_cmd(data_dir).await,
        Some(other) => {
            Err(format!("comando desconhecido: {other} (use `cais`, `cais proxy`, `cais agent` ou `cais help`)").into())
        }
    }
}

async fn run_agent_cmd(data_dir: PathBuf) -> Result<(), Error> {
    let listen = env_or("CAIS_AGENT_LISTEN", "0.0.0.0:8701");
    let token = env_or("CAIS_AGENT_TOKEN", "");
    let docker = env_or("CAIS_DOCKER", "docker");
    agent::run_agent(&listen, &token, &docker, &data_dir).await
}

struct DbDns01Solver {
    db: db::Db,
}

impl DbDns01Solver {
    fn cf_dns01(&self) -> Result<integrations::cloudflare::CloudflareDns01, Error> {
        let integ = self
            .db
            .integration_by_kind("cloudflare")?
            .filter(|i| i.enabled)
            .ok_or("integração Cloudflare não está conectada/ativa para desafio DNS-01")?;
        let cfg: serde_json::Value = serde_json::from_str(&integ.config_json)
            .map_err(|e| format!("configuração Cloudflare inválida no banco: {e}"))?;
        let token = cfg.get("token").and_then(|v| v.as_str()).ok_or("token Cloudflare ausente na integração")?;
        let client = match cfg.get("api_base").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            Some(base) => integrations::cloudflare::CloudflareClient::with_base(token, base)?,
            None => integrations::cloudflare::CloudflareClient::new(token)?,
        };
        Ok(integrations::cloudflare::CloudflareDns01::new(client))
    }
}

impl tls::Dns01Solver for DbDns01Solver {
    fn present(&self, fqdn: &str, value: &str) -> tls::BoxFuture<'_, Result<(), Error>> {
        let fqdn = fqdn.to_string();
        let value = value.to_string();
        Box::pin(async move {
            let solver = self.cf_dns01()?;
            solver.present_txt(&fqdn, &value).await.map_err(|e| e.into())
        })
    }

    fn cleanup(&self, fqdn: &str, value: &str) -> tls::BoxFuture<'_, Result<(), Error>> {
        let fqdn = fqdn.to_string();
        let value = value.to_string();
        Box::pin(async move {
            let solver = self.cf_dns01()?;
            solver.cleanup_txt(&fqdn, &value).await.map_err(|e| e.into())
        })
    }
}

async fn run_proxy(data_dir: PathBuf) -> Result<(), Error> {
    let https = listen_env("CAIS_PROXY_HTTPS", "0.0.0.0:443");
    // Emitir certificado implica aceitar os termos da autoridade certificadora em nome de
    // quem opera o servidor: isso precisa ser uma escolha explícita, nunca o padrão.
    if https.is_some() && env_or("CAIS_ACME_AGREE_TOS", "") != "1" {
        return Err("HTTPS automático usa o Let's Encrypt. Leia os termos em https://letsencrypt.org/repository/ \
                    e defina CAIS_ACME_AGREE_TOS=1 para aceitar, ou CAIS_PROXY_HTTPS=off para rodar só HTTP."
            .into());
    }
    let acme_url = match env_or("CAIS_ACME_URL", "production").as_str() {
        "production" => instant_acme::LetsEncrypt::Production.url().to_string(),
        "staging" => instant_acme::LetsEncrypt::Staging.url().to_string(),
        url => url.to_string(),
    };
    let cfg = proxy::Config {
        http: listen_env("CAIS_PROXY_HTTP", "0.0.0.0:80"),
        https,
        acme_url,
        acme_ca: std::env::var_os("CAIS_ACME_CA").map(PathBuf::from),
        data_dir: data_dir.clone(),
        panel: env_or("CAIS_LISTEN", "127.0.0.1:8700")
            .parse()
            .map_err(|e| format!("CAIS_LISTEN precisa ser IP:porta para o proxy achar o painel: {e}"))?,
    };
    let db_path = std::fs::canonicalize(&data_dir).unwrap_or_else(|_| data_dir.clone()).join("cais.db");
    log!("proxy: banco em {} (CAIS_DATA precisa ser o mesmo do painel)", db_path.display());
    let db = db::Db::open(&data_dir.join("cais.db").to_string_lossy())?;
    let cf_active = db.integration_by_kind("cloudflare")?.is_some_and(|i| i.enabled);
    let dns01: Option<Arc<dyn tls::Dns01Solver>> = if cf_active {
        log!("proxy: desafio ACME DNS-01 Cloudflare habilitado");
        Some(Arc::new(DbDns01Solver { db: db.clone() }))
    } else {
        None
    };
    proxy::run_with_solver(db, cfg, dns01).await
}

/// Avisa quando a faixa de portas do cais colide com a faixa efêmera do kernel: uma conexão
/// de saída poderia ocupar a porta de um container bem na hora de ele subir.
#[cfg(target_os = "linux")]
fn warn_port_range() {
    let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap_or_default();
    let mut bounds = range.split_whitespace().filter_map(|n| n.parse::<u32>().ok());
    if let (Some(low), Some(high)) = (bounds.next(), bounds.next())
        && low <= 29999
        && high >= 20000
    {
        log!(
            "cais: AVISO: a faixa efêmera do kernel ({low}-{high}) cobre as portas 20000-29999 usadas pelos apps. Rode: sysctl -w net.ipv4.ip_local_reserved_ports=20000-29999"
        );
    }
}

async fn serve(data_dir: PathBuf) -> Result<(), Error> {
    let listen = env_or("CAIS_LISTEN", "127.0.0.1:8700");
    // Trava exclusiva em arquivo + bind ANTES de abrir o banco: impede duas instâncias no mesmo CAIS_DATA.
    let _lock_file = acquire_data_lock(&data_dir)?;
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    let addr = listener.local_addr()?;

    let vault = vault::NativeVault::open(&data_dir)?;
    let db = db::Db::open_with_vault(&data_dir.join("cais.db").to_string_lossy(), vault)?;
    let interrupted = db.fail_interrupted()?;
    if !interrupted.is_empty() {
        if !interrupted.failed.is_empty() {
            log!(
                "cais: {} deploy(s) interrompido(s) pelo último desligamento foram marcados como falha",
                interrupted.failed.len()
            );
        }
        if !interrupted.needs_cleanup.is_empty() {
            log!(
                "cais: {} deploy(s) já trocado(s) antes do desligamento concluído(s); limpando sobras",
                interrupted.needs_cleanup.len()
            );
        }
    }
    #[cfg(target_os = "linux")]
    warn_port_range();

    let new_secret = |file_name: &str| -> Result<(vault::SecretString, PathBuf), Error> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
        let secret = vault::SecretString::new(api::hex(&raw));
        let path = data_dir.join(file_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        writeln!(file, "{}", secret.expose())?;
        file.sync_all()?;
        Ok((secret, path))
    };
    if db.setting(api::TOKEN_HASH_KEY)?.is_none() {
        let (token, path) = new_secret("admin-token")?;
        db.set_setting(api::TOKEN_HASH_KEY, &api::token_hash(token.expose()))?;
        log!("cais: token de admin gravado em {}. Guarde no cofre e apague o arquivo.", path.display());
    }
    if db.setting(api::HOOK_SECRET_KEY)?.is_none() {
        let (secret, path) = new_secret("hook-secret")?;
        db.set_setting(api::HOOK_SECRET_KEY, &secret.into_string())?;
        log!("cais: segredo do webhook gravado em {}. Cole no campo Secret do webhook no GitHub.", path.display());
    }

    let admin_token_hash = Arc::new(RwLock::new(db.setting(api::TOKEN_HASH_KEY)?));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker_count: usize = env_or("CAIS_WORKERS", "3").parse().unwrap_or(3).clamp(1, 16);
    let notify_throttle = notify::NotifyThrottle::new(std::time::Duration::from_secs(120));

    let ctx = deploy::Ctx {
        db,
        wake: Arc::new(tokio::sync::Notify::new()),
        data_dir,
        docker: env_or("CAIS_DOCKER", "docker"),
        cancellations: Arc::new(Mutex::new(HashMap::new())),
        shutdown: shutdown_rx,
        admin_token_hash,
        notify_throttle: notify_throttle.clone(),
    };
    // A recuperação termina antes de os workers pegarem o próximo deploy da fila.
    let worker_ctx = ctx.clone();
    let workers_handle = tokio::spawn(async move {
        backups::resume_paused(&worker_ctx).await;
        deploy::recover_interrupted(&worker_ctx, &interrupted).await;
        deploy::workers(worker_ctx, worker_count).await;
    });
    let sched_ctx = ctx.clone();
    let scheduler_handle = tokio::spawn(async move {
        scheduler::run(sched_ctx, notify_throttle).await;
    });
    let rot_ctx = ctx.clone();
    let rotation_handle = tokio::spawn(async move {
        deploy::watch_keyhybrid_rotations(rot_ctx).await;
    });

    if !addr.ip().is_loopback() {
        log!(
            "cais: AVISO: escutando em {addr} sem TLS. Quem tem o token controla o Docker (root). Prefira 127.0.0.1 + túnel SSH."
        );
    }
    println!("cais ouvindo em http://{addr} ({worker_count} workers)");
    axum::serve(listener, api::router(ctx).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal(shutdown_tx))
        .await?;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let _ = tokio::join!(workers_handle, scheduler_handle, rotation_handle);
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_data_lock_blocks_second_instance_until_released() {
        let dir = std::env::temp_dir().join(format!("cais-lock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock1 = acquire_data_lock(&dir).unwrap();
        assert!(acquire_data_lock(&dir).is_err());
        drop(lock1);
        assert!(acquire_data_lock(&dir).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
