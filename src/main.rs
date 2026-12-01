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

mod api;
mod buildplan;
mod db;
mod deploy;
mod gitfetch;
mod hook;
mod proxy;
mod tls;

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

type Error = Box<dyn std::error::Error + Send + Sync>;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Endereço de escuta opcional: "off" desliga.
fn listen_env(key: &str, default: &str) -> Option<String> {
    Some(env_or(key, default)).filter(|v| v != "off")
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let data_dir = PathBuf::from(env_or("CAIS_DATA", "./data"));
    std::fs::create_dir_all(&data_dir)?;
    // O banco guarda segredos dos apps: só o dono do processo pode entrar no diretório.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    match std::env::args().nth(1).as_deref() {
        None | Some("serve") => serve(data_dir).await,
        Some("proxy") => run_proxy(data_dir).await,
        Some(other) => Err(format!("comando desconhecido: {other} (use `cais` ou `cais proxy`)").into()),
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
    // O caminho absoluto no log denuncia o erro clássico: proxy e painel com CAIS_DATA
    // diferentes (o proxy criaria um banco vazio e responderia 404 para tudo).
    let db_path = std::fs::canonicalize(&data_dir).unwrap_or_else(|_| data_dir.clone()).join("cais.db");
    log!("proxy: banco em {} (CAIS_DATA precisa ser o mesmo do painel)", db_path.display());
    let db = db::Db::open(&data_dir.join("cais.db").to_string_lossy())?;
    proxy::run(db, cfg).await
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
    // O bind vem ANTES de tocar no banco: uma segunda instância na mesma porta morre aqui,
    // sem marcar como falho o deploy em andamento da instância viva.
    // shortcut: não protege contra outra instância com CAIS_LISTEN diferente no mesmo
    // CAIS_DATA. Evoluir para um arquivo de trava no diretório de dados.
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    let addr = listener.local_addr()?;

    let db = db::Db::open(&data_dir.join("cais.db").to_string_lossy())?;
    let interrupted = db.fail_interrupted()?;
    if !interrupted.is_empty() {
        log!(
            "cais: {} deploy(s) interrompido(s) pelo último desligamento foram marcados como falha",
            interrupted.len()
        );
    }
    #[cfg(target_os = "linux")]
    warn_port_range();

    // Segredos gerados no primeiro start vão para arquivos 0600, nunca para stdout (que
    // acabaria no journal do systemd). O banco só é gravado depois que o arquivo existe,
    // para não perder o valor.
    let new_secret = |file_name: &str| -> Result<(String, PathBuf), Error> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
        let secret = api::hex(&raw);
        let path = data_dir.join(file_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        writeln!(file, "{secret}")?;
        file.sync_all()?;
        Ok((secret, path))
    };
    if db.setting(api::TOKEN_HASH_KEY)?.is_none() {
        let (token, path) = new_secret("admin-token")?;
        db.set_setting(api::TOKEN_HASH_KEY, &api::token_hash(&token))?;
        log!("cais: token de admin gravado em {}. Guarde no cofre e apague o arquivo.", path.display());
    }
    // O segredo do webhook fica em claro no banco (é preciso dele para conferir o HMAC de
    // cada entrega), protegido pelo diretório de dados 0700.
    if db.setting(api::HOOK_SECRET_KEY)?.is_none() {
        let (secret, path) = new_secret("hook-secret")?;
        db.set_setting(api::HOOK_SECRET_KEY, &secret)?;
        log!("cais: segredo do webhook gravado em {}. Cole no campo Secret do webhook no GitHub.", path.display());
    }

    let ctx = deploy::Ctx {
        db,
        wake: Arc::new(tokio::sync::Notify::new()),
        data_dir,
        docker: env_or("CAIS_DOCKER", "docker"),
    };
    // A recuperação termina antes de o worker pegar o próximo deploy da fila.
    let worker_ctx = ctx.clone();
    tokio::spawn(async move {
        deploy::recover_interrupted(&worker_ctx, &interrupted).await;
        deploy::worker(worker_ctx).await;
    });

    if !addr.ip().is_loopback() {
        log!(
            "cais: AVISO: escutando em {addr} sem TLS. Quem tem o token controla o Docker (root). Prefira 127.0.0.1 + túnel SSH."
        );
    }
    println!("cais ouvindo em http://{addr}");
    axum::serve(listener, api::router(ctx)).await?;
    Ok(())
}
