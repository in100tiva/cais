//! Motor de deploy: validação das entradas, chamadas ao Docker e o worker da fila.

use crate::buildplan::{DetectOpts, PROBE_FILES, dockerignore, safe_subpath, should_use_railpack};
use crate::db::{App, Db, InterruptedRecovery};
use crate::notify::NotifyThrottle;
use crate::vault::SecretScrubber;
use base64::Engine as _;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Notify, watch};

/// Limite para passos que baixam ou compilam (clone, pull, build).
const LONG: Duration = Duration::from_secs(30 * 60);
/// Limite para comandos que deveriam ser instantâneos (run, stop, start, rm, logs).
const SHORT: Duration = Duration::from_secs(120);
/// Tempo para o proxy (outro processo) reler a tabela de rotas depois de uma gravação.
const ROUTE_PICKUP: Duration = Duration::from_millis(if cfg!(test) { 0 } else { 1500 });
/// Pausa entre tentativas de remoção de app (cobre um restart do daemon do Docker).
const DESTROY_RETRY: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 30 });
/// Linhas maiores são quebradas em pedaços, nunca carregadas inteiras na memória.
const MAX_LINE: u64 = 8 * 1024;
/// Teto de linhas gravadas por fluxo (stdout ou stderr) de cada comando.
const MAX_LINES: usize = 20_000;
/// Tamanho do lote e intervalo máximo de flush para `deployment_logs`.
const LOG_BATCH_MAX: usize = 64;
const LOG_FLUSH_MS: u64 = 100;

#[derive(Clone)]
pub struct Ctx {
    pub db: Db,
    pub wake: Arc<Notify>,
    pub data_dir: PathBuf,
    /// Binário do Docker (configurável para testes). Podman não é suportado para apps com
    /// `port`: a checagem de versão do deploy só vale para o Docker Engine.
    pub docker: String,
    pub cancellations: Arc<Mutex<HashMap<i64, watch::Sender<bool>>>>,
    pub shutdown: watch::Receiver<bool>,
    pub admin_token_hash: Arc<RwLock<Option<String>>>,
    pub notify_throttle: NotifyThrottle,
}

#[cfg(test)]
pub fn test_ctx(db: Db, data_dir: PathBuf) -> (Ctx, watch::Sender<bool>) {
    let (tx, rx) = watch::channel(false);
    let ctx = Ctx {
        db,
        wake: Arc::new(Notify::new()),
        data_dir,
        docker: "docker".into(),
        cancellations: Arc::new(Mutex::new(HashMap::new())),
        shutdown: rx,
        admin_token_hash: Arc::new(RwLock::new(None)),
        notify_throttle: NotifyThrottle::new(Duration::from_secs(60)),
    };
    (ctx, tx)
}

// ---------- validação (fronteira de confiança: tudo aqui vira argumento de processo) ----------

pub fn validate_name(s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= 40
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-');
    ok.then_some(()).ok_or_else(|| "nome: use a-z, 0-9 e hífen (máx. 40, sem hífen nas pontas)".into())
}

pub fn validate_image(s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= 255
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b));
    ok.then_some(()).ok_or_else(|| "imagem inválida (ex.: nginx:1.27 ou ghcr.io/org/app@sha256:...)".into())
}

/// Só https: bloqueia transportes do git que executam comandos (ext::, ssh com opções, file://).
pub fn validate_git_url(s: &str) -> Result<(), String> {
    let ok = s.len() <= 500
        && s.strip_prefix("https://").is_some_and(|rest| {
            !rest.is_empty()
                && rest.as_bytes()[0].is_ascii_alphanumeric()
                && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/~".contains(&b))
        });
    ok.then_some(()).ok_or_else(|| "git_url: só https://host/caminho, sem credenciais nem query".into())
}

pub fn validate_git_ref(s: &str) -> Result<(), String> {
    let name = s.strip_prefix(TAG_PREFIX).unwrap_or(s);
    crate::gitfetch::validate_ref_name(name)
}

/// Valida variável de runtime: permite `\n` e `\r` (montados via `/run/secrets/`),
/// mas continua rejeitando byte nulo e nomes inválidos.
pub fn validate_env(key: &str, value: &str) -> Result<(), String> {
    let key_ok = !key.is_empty()
        && key.len() <= 200
        && !key.as_bytes()[0].is_ascii_digit()
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !key_ok {
        return Err(format!("variável de ambiente inválida: {key:?}"));
    }
    if value.contains('\0') {
        return Err(format!("o valor de {key} contém byte nulo (não suportado)"));
    }
    Ok(())
}

/// Variáveis de build entram via `--secret id=env` lido linha a linha no Dockerfile: não aceitam quebras de linha.
pub fn validate_build_var(key: &str, value: &str) -> Result<(), String> {
    validate_env(key, value)?;
    if value.contains(['\n', '\r']) {
        return Err(format!("o valor de {key} em build contém quebra de linha (não suportado)"));
    }
    Ok(())
}

pub fn validate_health_path(path: &str) -> Result<(), String> {
    let ok = path.starts_with('/') && path.len() <= 256 && !path.chars().any(|c| c.is_control() || c.is_whitespace());
    ok.then_some(()).ok_or_else(|| "health_path deve começar com '/' e não conter controle ou espaços".into())
}

pub fn validate_resource_limits(
    health_timeout_secs: u64,
    health_status_max: u16,
    drain_secs: u64,
    memory_mb: Option<u64>,
    cpus: Option<f64>,
    pids_limit: u32,
) -> Result<(), String> {
    if !(1..=3600).contains(&health_timeout_secs) {
        return Err("health_timeout_secs deve estar entre 1 e 3600".into());
    }
    if !(200..=599).contains(&health_status_max) {
        return Err("health_status_max deve estar entre 200 e 599".into());
    }
    if drain_secs > 300 {
        return Err("drain_secs deve ser no máximo 300".into());
    }
    if let Some(mb) = memory_mb
        && mb < 16
    {
        return Err("memory_mb deve ser no mínimo 16".into());
    }
    if let Some(c) = cpus
        && (!c.is_finite() || c <= 0.0)
    {
        return Err("cpus deve ser um número finito maior que 0".into());
    }
    if pids_limit < 16 {
        return Err("pids_limit deve ser no mínimo 16".into());
    }
    Ok(())
}

pub fn validate_domain(s: &str) -> Result<(), String> {
    crate::tls::valid_name(s).then_some(()).ok_or_else(|| {
        "domínio inválido: use minúsculas, ex.: app.exemplo.com.br (sem http://, porta ou curinga)".into()
    })
}

pub fn validate_build_pack(bp: &str) -> Result<(), String> {
    matches!(bp, "auto" | "dockerfile" | "compose" | "railpack" | "static" | "image")
        .then_some(())
        .ok_or_else(|| format!("build_pack inválido: {bp:?}"))
}

pub fn validate_cmd_hook(cmd: &str) -> Result<(), String> {
    let t = cmd.trim();
    if t.is_empty() || cmd.len() > 1024 || cmd.contains('\0') {
        return Err("comando de hook deve ter entre 1 e 1024 caracteres sem bytes nulos".into());
    }
    Ok(())
}

/// Rótulo dos volumes criados pelo cais: é por ele que os órfãos são encontrados.
pub const VOLUME_LABEL: &str = "cais.volume=1";
/// Ponto de montagem do volume nos containers auxiliares (ajuste de dono).
const HELPER_MOUNT: &str = "/cais-volume";

/// Nome que o usuário dá ao volume DENTRO do app. Não é o nome no Docker (ver
/// `docker_volume_name`), então `cais-` fica reservado: sem isso `cais-db-x-data` daria a um
/// app o disco de um banco gerenciado.
pub fn validate_volume_name(s: &str) -> Result<(), String> {
    validate_docker_volume_ref(s)?;
    if s.len() > 64 {
        return Err("nome de volume inválido (máximo de 64 caracteres)".into());
    }
    if s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("cais-")) {
        return Err("nome de volume inválido: o prefixo 'cais-' é reservado".into());
    }
    Ok(())
}

/// Forma de um nome de volume aceito como argumento do Docker: começa por letra ou número,
/// então nunca é um caminho do host (`/etc`), uma opção (`-v`) nem carrega `:` de modo.
pub fn validate_docker_volume_ref(s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    ok.then_some(()).ok_or_else(|| "nome de volume inválido".into())
}

/// Nome do volume no Docker, isolado por app. O id vem antes do nome e termina em `-`, então
/// dois apps diferentes nunca chegam ao mesmo nome, digite o usuário o que digitar.
pub fn docker_volume_name(app_id: i64, name: &str) -> String {
    format!("cais-vol-{app_id}-{name}")
}

/// Volume anterior à migração 8: o nome no Docker é o que o usuário digitou.
pub fn is_legacy_volume(vol: &crate::db::AppVolume) -> bool {
    vol.docker_name != docker_volume_name(vol.app_id, &vol.name)
}

/// O vínculo pode ser montado, copiado e restaurado? Só não pode o legado cujo nome é o
/// volume de um banco gerenciado ou o volume isolado de outro app. A consulta é ao que
/// existe de fato, não ao prefixo: o template antigo criava `cais-<app>-vol-<n>`, e um app
/// chamado `db-main` tem um volume legado legítimo que começa por `cais-db-`.
pub fn volume_is_usable(db: &Db, vol: &crate::db::AppVolume) -> bool {
    !is_legacy_volume(vol) || !db.volume_name_is_foreign(&vol.docker_name, vol.app_id).unwrap_or(true)
}

/// `Config.User` da imagem na forma em que pode ir como argumento do `chown`, ou `None` quando
/// não há o que ajustar (root) ou o valor não é um `usuario[:grupo]` simples.
pub fn chown_target(image_user: &str) -> Option<String> {
    let user = image_user.trim();
    let part_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && !s.starts_with('-')
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    };
    let (name, group) = match user.split_once(':') {
        Some((n, g)) => (n, Some(g)),
        None => (user, None),
    };
    if !part_ok(name) || group.is_some_and(|g| !part_ok(g)) || matches!(name, "0" | "root") {
        return None;
    }
    Some(user.to_string())
}

/// Container auxiliar que entrega a raiz do volume ao usuário da imagem. Roda o `chown` da
/// própria imagem (é ela quem sabe o que "node" quer dizer), como root só com CAP_CHOWN, sem
/// rede e sem shell. Não é recursivo: custa o mesmo num volume de 1 MB ou de 100 GB.
pub fn chown_volume_args(image: &str, docker_name: &str, target: &str) -> Vec<String> {
    [
        "run",
        "--rm",
        "--network",
        "none",
        "--user",
        "0:0",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "CHOWN",
        "--security-opt=no-new-privileges",
        "--pids-limit",
        "64",
        "--memory",
        "128m",
        "--entrypoint",
        "chown",
        "-v",
        &format!("{docker_name}:{HELPER_MOUNT}"),
        image,
        "--",
        target,
        HELPER_MOUNT,
    ]
    .map(String::from)
    .to_vec()
}

pub fn validate_container_path(s: &str) -> Result<(), String> {
    let ok = s.starts_with('/')
        && s.len() <= 255
        && !s.contains("..")
        && !s.contains(':')
        && !s.contains('\0')
        && !s.chars().any(char::is_control);
    ok.then_some(()).ok_or_else(|| "caminho no container inválido (use caminho absoluto sem '..' nem ':')".into())
}

pub fn validate_watch_path(s: &str) -> Result<(), String> {
    let t = s.trim();
    let ok = !t.is_empty() && t.len() <= 200 && !t.contains("..") && !t.contains('\0');
    ok.then_some(()).ok_or_else(|| "watch_path inválido".into())
}

// ---------- portas locais ----------

/// Faixa de portas de loopback que o cais reserva para os containers. Fica abaixo da faixa
/// efêmera padrão do Linux (32768-60999) para o kernel não entregá-las a conexões de saída.
const PORT_FIRST: u16 = 20000;
const PORT_LAST: u16 = 29999;

/// O Docker é quem arbitra: ele faz o bind antes de programar a rede. Estes são os dois
/// textos de erro (porta de outro container / porta de outro processo).
fn is_port_conflict(error: &str) -> bool {
    error.contains("port is already allocated") || error.contains("address already in use")
}

pub const INTERNAL_NETWORK: &str = "cais-internal";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    Loopback,
    Bridge,
}

/// Antes do Docker 28, `-p 127.0.0.1:...` podia ser alcançado por vizinhos na mesma rede
/// (moby#45610): o app ficaria exposto por fora do proxy.
fn loopback_publish_is_private(server_version: &str) -> bool {
    server_version.trim().split('.').next().and_then(|m| m.parse::<u32>().ok()).is_some_and(|major| major >= 28)
}

/// Resolve o modo de rede conforme `CAIS_NETWORK_MODE=auto|loopback|bridge` e a versão do Docker.
pub fn resolve_network_mode(env_val: Option<&str>, server_version: &str) -> Result<NetworkMode, String> {
    let mode = env_val.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("auto");
    match mode.to_ascii_lowercase().as_str() {
        "auto" => {
            if loopback_publish_is_private(server_version) {
                Ok(NetworkMode::Loopback)
            } else {
                Ok(NetworkMode::Bridge)
            }
        }
        "loopback" => {
            if loopback_publish_is_private(server_version) {
                Ok(NetworkMode::Loopback)
            } else {
                Err(format!(
                    "CAIS_NETWORK_MODE=loopback exige Docker Engine 28+ (servidor respondeu {:?}; use auto ou bridge)",
                    server_version.trim()
                ))
            }
        }
        "bridge" => Ok(NetworkMode::Bridge),
        other => Err(format!("CAIS_NETWORK_MODE inválido: {other:?} (use auto, loopback ou bridge)")),
    }
}

async fn http_ready_addr(
    ctx: &Ctx,
    container: &str,
    addr: SocketAddr,
    host: &str,
    app: &App,
    cancel: &mut watch::Receiver<bool>,
    check_docker: bool,
) -> Result<(), String> {
    let wait_secs = if cfg!(test) { app.health_timeout_secs.min(3) } else { app.health_timeout_secs };
    let wait = Duration::from_secs(wait_secs.max(1));
    let deadline = tokio::time::Instant::now() + wait;
    let path = if app.health_path.is_empty() { "/" } else { app.health_path.as_str() };
    loop {
        if *cancel.borrow() {
            return Err("deploy cancelado pelo usuário".into());
        }
        if *ctx.shutdown.borrow() {
            return Err("interrompido pelo desligamento do cais".into());
        }
        let attempt = tokio::time::timeout(Duration::from_secs(5), async {
            let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
                .await
                .ok()?;
            let mut reader = BufReader::new(s);
            let mut line = String::new();
            (&mut reader).take(1024).read_line(&mut line).await.ok()?;
            line.split(' ').nth(1)?.trim().parse::<u16>().ok()
        })
        .await;
        match attempt {
            Ok(Some(status)) if (200..=app.health_status_max).contains(&status) => return Ok(()),
            _ if check_docker && !is_healthy(ctx, container).await => {
                return Err("o container parou ou reiniciou durante a inicialização".into());
            }
            _ if tokio::time::Instant::now() >= deadline => {
                return Err(format!(
                    "o app não respondeu HTTP ({path}) na porta {} em {} s",
                    addr.port(),
                    wait.as_secs()
                ));
            }
            _ => {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                    _ = wait_true(cancel) => return Err("deploy cancelado pelo usuário".into()),
                }
            }
        }
    }
}

// ---------- montagem de comandos (funções puras, testadas) ----------

pub fn container_name(app: &str, deployment_id: i64) -> String {
    format!("cais-{app}-{deployment_id}")
}

/// Um container pertence ao app só se o nome for exatamente `cais-<app>-<número>`.
fn container_dep_id<'a>(app: &str, name: &'a str) -> Option<&'a str> {
    name.strip_prefix("cais-")
        .and_then(|r| r.strip_prefix(app))
        .and_then(|r| r.strip_prefix('-'))
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

fn is_container_of(app: &str, name: &str) -> bool {
    container_dep_id(app, name).is_some()
}

/// Conteúdo do --env-file. As variáveis vão por arquivo (0600) e nunca pelo ambiente do
/// cliente docker: assim PATH, DOCKER_HOST etc. do app não mudam o comportamento do próprio
/// `docker run`, e os valores não aparecem em argv nem no log.
pub fn env_file_content(env: &BTreeMap<String, String>) -> String {
    env.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}

/// `host_port`: porta loopback (quando em modo loopback); `bridge_network`: rede isolada
/// (ex.: `cais-internal` em Docker < 28, sem publicar `-p` no host).
#[cfg(test)]
pub fn run_args(
    app: &App,
    image: &str,
    container: &str,
    env_file: Option<&str>,
    secret_mounts: &[(String, String)],
    host_port: Option<u16>,
    bridge_network: Option<&str>,
) -> Vec<String> {
    run_args_with_mounts(app, image, container, env_file, secret_mounts, &[], host_port, bridge_network)
}

#[allow(clippy::too_many_arguments)]
pub fn run_args_with_mounts(
    app: &App,
    image: &str,
    container: &str,
    env_file: Option<&str>,
    secret_mounts: &[(String, String)],
    extra_mounts: &[(String, String, bool)],
    host_port: Option<u16>,
    bridge_network: Option<&str>,
) -> Vec<String> {
    // --init: o processo do app deixa de ser o PID 1. Como PID 1, o Node ignora SIGTERM se o
    // app não tratar o sinal, e cada troca de container esperaria 10 s até o SIGKILL.
    let mut a: Vec<String> = [
        "run",
        "-d",
        "--init",
        "--name",
        container,
        "--restart",
        "unless-stopped",
        "--security-opt=no-new-privileges",
        "--ulimit",
        "core=0:0",
    ]
    .map(String::from)
    .to_vec();
    a.extend(["--pids-limit".into(), app.pids_limit.to_string()]);
    a.extend(["--log-opt".into(), "max-size=20m".into(), "--log-opt".into(), "max-file=3".into()]);
    if let Some(mb) = app.memory_mb {
        a.extend(["--memory".into(), format!("{mb}m")]);
    }
    if let Some(cpus) = app.cpus {
        a.extend(["--cpus".into(), format!("{cpus}")]);
    }
    a.push("--label".into());
    a.push(format!("cais.app={}", app.name));
    if let Some(net) = bridge_network {
        a.push("--network".into());
        a.push(net.into());
    } else if let (Some(host), Some(port)) = (host_port, app.port) {
        // Só loopback: `-p` em 0.0.0.0 fura o firewall (ufw). A exposição pública é do proxy.
        a.push("-p".into());
        a.push(format!("127.0.0.1:{host}:{port}"));
    }
    if let Some(path) = env_file {
        a.push("--env-file".into());
        a.push(path.into());
    }
    for (host_path, key) in secret_mounts {
        a.push("-v".into());
        a.push(format!("{host_path}:/run/secrets/{key}:ro"));
    }
    for (src, dst, ro) in extra_mounts {
        a.push("-v".into());
        if *ro {
            a.push(format!("{src}:{dst}:ro"));
        } else {
            a.push(format!("{src}:{dst}"));
        }
    }
    a.push(image.into());
    a
}

/// Argumentos de `docker build`. As variáveis de build entram como SEGREDO do BuildKit
/// (`--secret id=env`): ficam disponíveis no build sem ir para argv nem para as camadas.
#[cfg(test)]
pub fn build_args(tag: &str, dir: &str, dep: i64, env_file: Option<&str>) -> Vec<String> {
    build_args_opts(tag, dir, dep, env_file, false)
}

pub fn build_args_opts(tag: &str, dir: &str, dep: i64, env_file: Option<&str>, no_cache: bool) -> Vec<String> {
    let mut a: Vec<String> = ["build", "-t", tag].map(String::from).to_vec();
    if no_cache {
        a.push("--no-cache".into());
    }
    // Sempre: o conteúdo do segredo não entra na chave de cache do BuildKit. O Dockerfile
    // gerado (e o do repositório, se quiser as variáveis no build) declara `ARG CAIS_DEPLOY`
    // antes do RUN que monta o segredo; mudar o valor refaz o passo quando só as variáveis
    // mudaram. Dockerfile que não declara o ARG só recebe um aviso e mantém o cache.
    a.extend(["--build-arg".to_string(), format!("CAIS_DEPLOY={dep}")]);
    if let Some(path) = env_file {
        a.extend(["--secret".to_string(), format!("id=env,src={path}")]);
    }
    a.push(dir.into());
    a
}

// ---------- leitura e escrita no checkout (conteúdo não confiável) ----------

/// Teto de leitura de um arquivo do repositório.
const REPO_FILE_MAX: u64 = 20 << 20;

/// Lê um arquivo de nome FIXO do checkout. Só arquivo regular (nunca segue link: o repositório
/// pode trazer `package.json` como link para /dev/zero ou para um arquivo do servidor) e com
/// o teto aplicado durante a leitura, não depois.
fn read_repo_file(dir: &Path, name: &str) -> Option<String> {
    use std::io::Read;
    let path = dir.join(name);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > REPO_FILE_MAX {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path).ok()?.take(REPO_FILE_MAX).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Cria um arquivo novo no checkout. `create_new` recusa nome já existente, inclusive um link
/// commitado com esse nome (que desviaria a escrita para fora do checkout).
fn write_repo_file(dir: &Path, name: &str, content: &str) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(name))
        .map_err(|e| format!("não consegui criar {name} no checkout: {e}"))?;
    file.write_all(content.as_bytes()).map_err(|e| format!("não consegui gravar {name}: {e}"))
}

/// Extrai a 1ª porta numérica declarada em `EXPOSE <porta>[/proto]` de um Dockerfile.
pub(crate) fn extract_dockerfile_expose(dockerfile: &str) -> Option<u16> {
    for raw in dockerfile.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(kw) = tokens.next() else { continue };
        if !kw.eq_ignore_ascii_case("EXPOSE") {
            continue;
        }
        for tok in tokens {
            if tok.starts_with('#') {
                break;
            }
            let num = tok.split('/').next().unwrap_or(tok);
            if let Ok(port) = num.parse::<u16>()
                && port > 0
            {
                return Some(port);
            }
        }
    }
    None
}

enum CheckoutOutcome {
    DockerBuild { ctx_dir: PathBuf, port: Option<u16> },
    Railpack { ctx_dir: PathBuf },
}

fn railpack_available() -> bool {
    std::process::Command::new("railpack")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn matches_watch_paths(changed: &[&str], watch_paths: &[String]) -> bool {
    if watch_paths.is_empty() {
        return true;
    }
    changed.iter().any(|file| {
        let f = file.trim().trim_start_matches("./").trim_start_matches('/');
        watch_paths.iter().any(|rule| {
            let r = rule.trim().trim_start_matches("./").trim_start_matches('/').trim_end_matches("/**");
            if let Some((prefix, suffix)) = r.split_once('*') {
                let p = prefix.trim_end_matches('*');
                let s = suffix.trim_start_matches('*');
                f.starts_with(p) && f.ends_with(s)
            } else {
                let r = r.trim_end_matches('/');
                f == r || f.starts_with(&format!("{r}/"))
            }
        })
    })
}

fn prepare_checkout_ctx(ctx: &Ctx, dep: i64, app: &App, dir: &Path) -> Result<CheckoutOutcome, String> {
    // `.git` sai sempre: guarda o histórico e a URL de origem, e um Dockerfile com `COPY . .`
    // o levaria para a imagem.
    let git_dir = dir.join(".git");
    if std::fs::symlink_metadata(&git_dir).is_ok() {
        std::fs::remove_dir_all(&git_dir).map_err(|e| format!("não consegui remover .git: {e}"))?;
    }

    let build_ctx = match app.base_directory.as_deref() {
        Some(sub) => {
            let clean = safe_subpath(sub)?;
            if clean.is_empty() { dir.to_path_buf() } else { dir.join(clean) }
        }
        None => dir.to_path_buf(),
    };
    if !build_ctx.is_dir() {
        return Err(format!(
            "base_directory {:?} não existe no repositório",
            app.base_directory.as_deref().unwrap_or("")
        ));
    }

    if app.build_pack == "railpack" {
        should_use_railpack("railpack", None, railpack_available())?;
        return Ok(CheckoutOutcome::Railpack { ctx_dir: build_ctx });
    }

    // Vale também para repositório com Dockerfile: o risco é do app, não de quem gera a imagem.
    let probe = |name: &str| PROBE_FILES.contains(&name).then(|| read_repo_file(&build_ctx, name)).flatten();
    if let Some(reason) = crate::buildplan::local_data_hint(&probe)
        && !ctx.db.app_volumes(app.id).unwrap_or_default().iter().any(|v| !v.read_only)
    {
        ctx.db.log(
            dep,
            &format!(
                "[cais] aviso: {reason}, e este app não tem volume gravável. O que ele gravar no container some a cada deploy: crie um volume em Volumes e Arquivos e aponte o caminho dos dados para ele."
            ),
        );
    }

    if app.build_pack != "static" {
        match std::fs::symlink_metadata(build_ctx.join("Dockerfile")) {
            Ok(meta) if meta.is_file() => {
                let exposed = if app.domain.is_some() && app.port.is_none() {
                    read_repo_file(&build_ctx, "Dockerfile").and_then(|df| extract_dockerfile_expose(&df))
                } else {
                    None
                };
                if let Some(p) = exposed {
                    ctx.db.log(dep, &format!("[cais] porta {p} detectada via EXPOSE no Dockerfile"));
                }
                return Ok(CheckoutOutcome::DockerBuild { ctx_dir: build_ctx, port: exposed });
            }
            Ok(_) => return Err("o Dockerfile do repositório não é um arquivo comum (link ou pasta)".into()),
            Err(_) => {
                if app.build_pack == "dockerfile" {
                    return Err("build_pack 'dockerfile' selecionado, mas nenhum Dockerfile foi encontrado".into());
                }
            }
        }
    }

    if std::fs::symlink_metadata(build_ctx.join("Dockerfile.dockerignore")).is_ok() {
        return Err("o repositório tem Dockerfile.dockerignore mas não tem Dockerfile: adicione um Dockerfile".into());
    }

    let read = |name: &str| PROBE_FILES.contains(&name).then(|| read_repo_file(&build_ctx, name)).flatten();
    let opts = DetectOpts { build_pack: &app.build_pack, publish_directory: app.publish_directory.as_deref() };
    let plan = match crate::buildplan::detect_with_opts(&read, &app.name, &opts) {
        Ok(p) => p,
        Err(err) => {
            if should_use_railpack(&app.build_pack, Some(&err), railpack_available())? {
                ctx.db.log(dep, "[cais] usando fallback Railpack para gerar plano de build");
                return Ok(CheckoutOutcome::Railpack { ctx_dir: build_ctx });
            }
            return Err(err);
        }
    };

    ctx.db.log(dep, &format!("[cais] repositório sem Dockerfile: gerando um para {}", plan.kind));
    for note in &plan.notes {
        ctx.db.log(dep, &format!("[cais] {note}"));
    }
    write_repo_file(&build_ctx, "Dockerfile", &plan.dockerfile)?;
    for (name, content) in &plan.extra_files {
        write_repo_file(&build_ctx, name, content)?;
    }
    if std::fs::symlink_metadata(build_ctx.join(".dockerignore")).is_err() {
        write_repo_file(&build_ctx, ".dockerignore", &dockerignore())?;
    }
    Ok(CheckoutOutcome::DockerBuild { ctx_dir: build_ctx, port: Some(plan.port) })
}

/// Prepara o checkout para o build. Devolve a porta sugerida quando o Dockerfile foi gerado ou extraída de `EXPOSE`.
#[cfg(test)]
fn prepare_checkout(ctx: &Ctx, dep: i64, app: &App, dir: &Path) -> Result<Option<u16>, String> {
    match prepare_checkout_ctx(ctx, dep, app, dir)? {
        CheckoutOutcome::DockerBuild { port, .. } => Ok(port),
        CheckoutOutcome::Railpack { .. } => Ok(None),
    }
}

// ---------- execução de processos e redação de segredos ----------

pub(crate) fn build_scrubber_with(
    app: &App,
    extra_env: &BTreeMap<String, String>,
    extra_secrets: &[&str],
) -> SecretScrubber {
    let mut secrets: Vec<&str> = Vec::new();
    if let Some(tok) = app.git_token.as_deref() {
        secrets.push(tok);
    }
    for s in extra_secrets {
        secrets.push(s);
    }
    for map in [extra_env, &app.env, &app.build_env, &app.build_secrets] {
        for v in map.values() {
            secrets.push(v.as_str());
            if v.contains(['\n', '\r']) {
                for line in v.lines() {
                    secrets.push(line);
                }
            }
        }
    }
    SecretScrubber::new(secrets)
}

pub(crate) fn build_scrubber(app: &App) -> SecretScrubber {
    build_scrubber_with(app, &BTreeMap::new(), &[])
}

/// Lê bytes, redige segredos em cada linha (inclusive no `tail` retornado) e grava em lote
/// no banco a cada 100 ms ou 64 linhas, mais flush final no EOF.
pub(crate) async fn pump<R: AsyncRead + Unpin>(reader: R, db: &Db, dep: i64, scrubber: &SecretScrubber) -> String {
    const TAIL: usize = 4;
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let mut count = 0usize;
    let mut tail = std::collections::VecDeque::with_capacity(TAIL);
    let mut batch = Vec::with_capacity(LOG_BATCH_MAX);
    let mut tick = tokio::time::interval(Duration::from_millis(LOG_FLUSH_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    let mut eof = false;

    loop {
        let remaining = MAX_LINE.saturating_sub(buf.len() as u64);
        if remaining > 0 {
            let mut limited = (&mut reader).take(remaining);
            tokio::select! {
                res = limited.read_until(b'\n', &mut buf) => {
                    match res {
                        Ok(0) | Err(_) => {
                            if buf.is_empty() {
                                break;
                            }
                            eof = true;
                        }
                        Ok(_) => {}
                    }
                }
                _ = tick.tick() => {
                    if !batch.is_empty() {
                        db.log_batch(dep, &batch);
                        batch.clear();
                    }
                    continue;
                }
            }
        }
        count += 1;
        let text = String::from_utf8_lossy(&buf);
        let text = scrubber.scrub(&text);
        let line = text.trim_end_matches(['\n', '\r']);
        if !line.trim().is_empty() {
            if tail.len() == TAIL {
                tail.pop_front();
            }
            tail.push_back(line.trim().to_string());
        }
        if count <= MAX_LINES {
            batch.push(line.to_string());
            if batch.len() >= LOG_BATCH_MAX {
                db.log_batch(dep, &batch);
                batch.clear();
            }
        } else if count == MAX_LINES + 1 {
            batch.push(format!("[cais] saída truncada: mais de {MAX_LINES} linhas neste comando"));
            db.log_batch(dep, &batch);
            batch.clear();
        }
        buf.clear();
        if eof {
            break;
        }
    }
    if !batch.is_empty() {
        db.log_batch(dep, &batch);
    }
    Vec::from(tail).join(" | ")
}

pub(crate) async fn wait_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await
}

async fn exec(
    ctx: &Ctx,
    dep: i64,
    mut cmd: Command,
    what: &str,
    scrubber: &SecretScrubber,
    limit: Duration,
    mut cancel: Option<watch::Receiver<bool>>,
) -> Result<String, String> {
    if cancel.as_ref().is_some_and(|c| *c.borrow()) {
        return Err("deploy cancelado pelo usuário".into());
    }
    if *ctx.shutdown.borrow() {
        return Err("interrompido pelo desligamento do cais".into());
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("não consegui executar {what}: {e}"))?;
    let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let mut shutdown = ctx.shutdown.clone();
    let cancel_fut = async {
        match cancel.as_mut() {
            Some(rx) => wait_true(rx).await,
            None => std::future::pending::<()>().await,
        }
    };
    let shutdown_fut = wait_true(&mut shutdown);

    tokio::select! {
        waited = tokio::time::timeout(limit, async {
            tokio::join!(pump(out, &ctx.db, dep, scrubber), pump(err, &ctx.db, dep, scrubber), child.wait())
        }) => {
            match waited {
                Ok((stdout_last, _, Ok(s))) if s.success() => Ok(stdout_last),
                Ok((_, why, Ok(s))) => Err(format!("{what} terminou com {s}: {why}")),
                Ok((_, _, Err(e))) => Err(format!("{what}: {e}")),
                Err(_) => {
                    let _ = child.kill().await;
                    Err(format!("{what} passou do limite de {} s e foi encerrado", limit.as_secs()))
                }
            }
        }
        _ = cancel_fut => {
            let _ = child.kill().await;
            Err("deploy cancelado pelo usuário".into())
        }
        _ = shutdown_fut => {
            let _ = child.kill().await;
            Err("interrompido pelo desligamento do cais".into())
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    ctx: &Ctx,
    dep: i64,
    bin: &str,
    args: &[String],
    envs: &[(&str, &str)],
    scrubber: &SecretScrubber,
    limit: Duration,
    cancel: Option<watch::Receiver<bool>>,
) -> Result<(), String> {
    ctx.db.log(dep, &scrubber.scrub(&format!("$ {bin} {}", args.join(" "))));
    let mut cmd = Command::new(bin);
    cmd.args(args).envs(envs.iter().copied());
    exec(ctx, dep, cmd, &format!("{bin} {}", args[0]), scrubber, limit, cancel).await.map(drop)
}

/// Roda um passo do plano de git. O ambiente é zerado e só passa o que está na lista
/// permitida: variáveis como GIT_SSL_NO_VERIFY ou GIT_CURL_VERBOSE herdadas do serviço
/// entregariam o token a um intermediário ou ao log.
async fn run_git(
    ctx: &Ctx,
    dep: i64,
    step: &crate::gitfetch::GitStep,
    token: &str,
    scrubber: &SecretScrubber,
    cancel: Option<watch::Receiver<bool>>,
) -> Result<String, String> {
    ctx.db.log(dep, &scrubber.scrub(&format!("$ {}", crate::gitfetch::redact(&step.log_line, token))));
    let mut cmd = Command::new("git");
    cmd.env_clear();
    for key in crate::gitfetch::ENV_ALLOW {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    // Mensagens em inglês: o cais reconhece alguns erros pelo texto ("couldn't find remote ref").
    cmd.env("LC_ALL", "C");
    cmd.args(&step.args).envs(step.env.iter().map(|(k, v)| (k, v)));
    exec(ctx, dep, cmd, &format!("git {}", step.name), scrubber, LONG, cancel).await
}

/// `git_ref` de tag é sempre explícito: `refs/tags/<nome>`. Um nome simples é só branch.
pub const TAG_PREFIX: &str = "refs/tags/";

fn pr_number_from_ref(git_ref: Option<&str>) -> Option<u64> {
    let r = git_ref?.trim();
    r.strip_prefix("refs/pull/")?.strip_suffix("/head")?.parse::<u64>().ok().filter(|&n| n > 0)
}

fn pr_target_number(ctx: &Ctx, app: &App) -> Option<u64> {
    if let Ok(Some(prev)) = ctx.db.pr_preview_by_preview_app(app.id)
        && prev.pr_number > 0
    {
        return Some(prev.pr_number as u64);
    }
    pr_number_from_ref(app.git_ref.as_deref())
}

/// Busca o código do app em `dir`. Sem recuo de branch para tag: um branch criado com o
/// nome de uma tag não pode tomar o lugar dela. Aceita token efêmero `ghs_` em memória via GitHub App.
pub(crate) async fn fetch_source(
    ctx: &Ctx,
    dep: i64,
    app: &App,
    dir: &Path,
    scrubber: &SecretScrubber,
    cancel: watch::Receiver<bool>,
) -> Result<(), String> {
    use crate::gitfetch::{Target, fetch_plan, fetch_plan_ephemeral};
    use crate::vault::SecretString;

    let mut ephemeral_tok: Option<SecretString> = None;
    if app.git_token.is_none()
        && let Some(gh_id) = app.github_app_id
        && let Ok(Some(gh)) = ctx.db.github_app(gh_id)
        && let Some(inst_id) = gh.installation_id
    {
        let (tok, _) =
            crate::integrations::github_app::create_installation_token(gh.app_id, &gh.pem, inst_id, None).await?;
        ephemeral_tok = Some(tok);
    }
    let (token, is_ephemeral): (Option<&str>, bool) = match (&app.git_token, &ephemeral_tok) {
        (Some(t), _) => (Some(t.as_str()), false),
        (None, Some(s)) => (Some(s.expose()), true),
        (None, None) => (None, false),
    };
    let merged_scrubber;
    let active_scrubber = if let Some(s) = ephemeral_tok.as_ref() {
        merged_scrubber = build_scrubber_with(app, &app.env, &[s.expose()]);
        &merged_scrubber
    } else {
        scrubber
    };
    let target = if let Some(pr_num) = pr_target_number(ctx, app) {
        Target::PullRequest(pr_num)
    } else {
        match app.git_ref.as_deref() {
            None => Target::DefaultBranch,
            Some(r) => match r.strip_prefix(TAG_PREFIX) {
                Some(tag) => Target::Tag(tag),
                None => Target::Branch(r),
            },
        }
    };
    let plan = if is_ephemeral {
        fetch_plan_ephemeral(&app.source, target, token, &dir.to_string_lossy())?
    } else {
        fetch_plan(&app.source, target, token, &dir.to_string_lossy())?
    };
    let _ = tokio::fs::remove_dir_all(dir).await;
    for step in &plan {
        match run_git(ctx, dep, step, token.unwrap_or(""), active_scrubber, Some(cancel.clone())).await {
            Ok(out) if step.name == "rev-parse" && out.len() == 40 && out.bytes().all(|b| b.is_ascii_hexdigit()) => {
                let _ = ctx.db.set_commit(dep, &out);
            }
            Ok(_) => {}
            Err(e) if e.contains("could not read Username") || e.contains("Authentication failed") => {
                let hint = if token.is_some() {
                    "o GitHub recusou o token (expirado ou sem permissão de leitura neste repositório)"
                } else {
                    "repositório privado ou inexistente: confira a URL ou cadastre um token de leitura (git_token) ou GitHub App no app"
                };
                return Err(format!("{hint}. Detalhe: {e}"));
            }
            Err(e)
                if e.contains("couldn't find remote ref")
                    && !app.git_ref.as_deref().unwrap_or("").starts_with(TAG_PREFIX) =>
            {
                return Err(format!("{e}. Se git_ref é uma tag, escreva refs/tags/<nome>"));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(crate) async fn docker(
    ctx: &Ctx,
    dep: i64,
    args: &[&str],
    scrubber: &SecretScrubber,
    limit: Duration,
    cancel: Option<watch::Receiver<bool>>,
) -> Result<(), String> {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    run(ctx, dep, &ctx.docker, &args, &[], scrubber, limit, cancel).await
}

/// Roda o docker sem gravar no log e devolve o stdout, ou o motivo da falha.
pub(crate) async fn docker_output(ctx: &Ctx, args: &[&str]) -> Result<String, String> {
    let fut = Command::new(&ctx.docker).args(args).stdin(Stdio::null()).kill_on_drop(true).output();
    match tokio::time::timeout(SHORT, fut).await {
        Ok(Ok(o)) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(Ok(o)) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("sem resposta em {} s", SHORT.as_secs())),
    }
}

/// "Saudável" = rodando e sem nenhum restart. Só `State.Running` não serve: com
/// `--restart unless-stopped` um container em crash-loop também aparece como rodando.
async fn is_healthy(ctx: &Ctx, container: &str) -> bool {
    docker_output(ctx, &["inspect", "-f", "{{.State.Status}} {{.RestartCount}}", container])
        .await
        .is_ok_and(|s| s.trim() == "running 0")
}

/// Containers deste app segundo o próprio Docker (a etiqueta é a fonte da verdade, não o
/// banco: assim sobras de um deploy interrompido também são encontradas).
async fn app_containers(ctx: &Ctx, app: &str, include_stopped: bool) -> Result<Vec<String>, String> {
    let filter = format!("label=cais.app={app}");
    let mut args = vec!["ps", "--filter", filter.as_str(), "--format", "{{.Names}}"];
    if include_stopped {
        args.push("-a");
    }
    let out = docker_output(ctx, &args)
        .await
        .map_err(|e| format!("não consegui listar os containers (o Docker está rodando?): {e}"))?;
    Ok(out.lines().map(str::trim).filter(|n| is_container_of(app, n)).map(String::from).collect())
}

// ---------- o deploy ----------

struct TempDockerConfig(PathBuf);

impl Drop for TempDockerConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl TempDockerConfig {
    async fn prepare(data_dir: &Path, dep: i64, registry: &crate::db::Registry) -> Result<Self, String> {
        let dir = data_dir.join("tmp").join(format!("docker-cfg-{dep}"));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.map_err(|e| format!("falha ao criar DOCKER_CONFIG temporário: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).await;
        }
        let creds = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", registry.username, registry.password).as_bytes());
        let json = serde_json::json!({
            "auths": {
                &registry.url: { "auth": creds }
            }
        })
        .to_string();
        write_mode_file(&dir.join("config.json"), json.as_bytes(), 0o600).await?;
        Ok(Self(dir))
    }

    fn path_str(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

async fn check_watch_paths_skip(ctx: &Ctx, dep: i64, app: &App, dir: &Path) -> bool {
    if app.watch_paths.is_empty() || app.container.is_none() {
        return false;
    }
    let prev_sha = ctx
        .db
        .app_deployments(app.id, 15)
        .ok()
        .and_then(|deps| deps.into_iter().find(|d| d.id != dep && d.status == "succeeded" && d.kind == "deploy"))
        .and_then(|d| d.commit_sha);
    let Some(prev) = prev_sha else {
        return false;
    };
    let out = Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "diff", "--name-only", &format!("{prev}..HEAD")])
        .stdin(Stdio::null())
        .output()
        .await;
    let Ok(out) = out else { return false };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let files: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    !files.is_empty() && !matches_watch_paths(&files, &app.watch_paths)
}

enum BuildOutcome {
    Ready { image: String, port: Option<u16> },
    SkippedWatchPaths,
}

async fn build_with_railpack(
    ctx: &Ctx,
    dep: i64,
    ctx_dir: &Path,
    tag: &str,
    docker_envs: &[(&str, &str)],
    scrubber: &SecretScrubber,
    cancel: watch::Receiver<bool>,
) -> Result<(), String> {
    let plan_dir = ctx.data_dir.join("tmp").join(format!("railpack-{dep}"));
    let _ = tokio::fs::remove_dir_all(&plan_dir).await;
    tokio::fs::create_dir_all(&plan_dir).await.map_err(|e| e.to_string())?;
    let plan_path = plan_dir.join("railpack-plan.json");
    let info_path = plan_dir.join("railpack-info.json");
    let prep_args = vec![
        "prepare".to_string(),
        ctx_dir.to_string_lossy().into_owned(),
        "--plan-out".into(),
        plan_path.to_string_lossy().into_owned(),
        "--info-out".into(),
        info_path.to_string_lossy().into_owned(),
    ];
    let res = run(ctx, dep, "railpack", &prep_args, &[], scrubber, LONG, Some(cancel.clone())).await;
    if res.is_ok() && plan_path.exists() {
        let bx_args = vec![
            "buildx".to_string(),
            "build".into(),
            "-t".into(),
            tag.to_string(),
            "--load".into(),
            "-f".into(),
            plan_path.to_string_lossy().into_owned(),
            ctx_dir.to_string_lossy().into_owned(),
        ];
        let mut envs = vec![("DOCKER_BUILDKIT", "1")];
        envs.extend_from_slice(docker_envs);
        let built = run(ctx, dep, &ctx.docker, &bx_args, &envs, scrubber, LONG, Some(cancel)).await;
        let _ = tokio::fs::remove_dir_all(&plan_dir).await;
        return built;
    }
    let _ = tokio::fs::remove_dir_all(&plan_dir).await;
    run(
        ctx,
        dep,
        "railpack",
        &["build".into(), ctx_dir.to_string_lossy().into_owned(), "--name".into(), tag.to_string()],
        docker_envs,
        scrubber,
        LONG,
        Some(cancel),
    )
    .await
}

/// Devolve a imagem construída/baixada ou indicação de skip por `watch_paths`.
async fn build_image(
    ctx: &Ctx,
    dep: i64,
    app: &App,
    build_env_file: Option<&str>,
    registry: Option<&crate::db::Registry>,
    scrubber: &SecretScrubber,
    cancel: watch::Receiver<bool>,
) -> Result<BuildOutcome, String> {
    let _reg_cfg = match registry {
        Some(reg) => Some(TempDockerConfig::prepare(&ctx.data_dir, dep, reg).await?),
        None => None,
    };
    let docker_cfg_env: Vec<(&str, String)> = _reg_cfg.iter().map(|c| ("DOCKER_CONFIG", c.path_str())).collect();
    let docker_envs: Vec<(&str, &str)> = docker_cfg_env.iter().map(|(k, v)| (*k, v.as_str())).collect();

    if app.source_kind == "image" {
        let pull_args = vec!["pull".to_string(), app.source.clone()];
        run(ctx, dep, &ctx.docker, &pull_args, &docker_envs, scrubber, LONG, Some(cancel)).await?;
        let _ = ctx.db.set_image_tag(dep, &app.source);
        return Ok(BuildOutcome::Ready { image: app.source.clone(), port: None });
    }
    let dir = ctx.data_dir.join("builds").join(dep.to_string());
    tokio::fs::create_dir_all(dir.parent().unwrap()).await.map_err(|e| e.to_string())?;
    let tag = format!("cais/{}:{dep}", app.name);
    let result = async {
        fetch_source(ctx, dep, app, &dir, scrubber, cancel.clone()).await?;
        if check_watch_paths_skip(ctx, dep, app, &dir).await {
            return Ok(BuildOutcome::SkippedWatchPaths);
        }
        let outcome = prepare_checkout_ctx(ctx, dep, app, &dir)?;
        let _ = ctx.db.set_image_tag(dep, &tag);
        match outcome {
            CheckoutOutcome::DockerBuild { ctx_dir, port } => {
                if (app.domain.is_some() || !ctx.db.app_domains(app.id).unwrap_or_default().is_empty())
                    && app.port.is_none()
                    && port.is_none()
                {
                    return Err("app com domínio precisa de port (a porta interna do container)".into());
                }
                let args =
                    build_args_opts(&tag, &ctx_dir.to_string_lossy(), dep, build_env_file, app.disable_build_cache);
                // DOCKER_BUILDKIT=1: sem BuildKit o `--secret` e o `RUN --mount` não existem.
                let mut envs = vec![("DOCKER_BUILDKIT", "1")];
                envs.extend_from_slice(&docker_envs);
                run(ctx, dep, &ctx.docker, &args, &envs, scrubber, LONG, Some(cancel)).await?;
                Ok(BuildOutcome::Ready { image: tag.clone(), port })
            }
            CheckoutOutcome::Railpack { ctx_dir } => {
                build_with_railpack(ctx, dep, &ctx_dir, &tag, &docker_envs, scrubber, cancel).await?;
                Ok(BuildOutcome::Ready { image: tag.clone(), port: None })
            }
        }
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    result
}

pub(crate) async fn write_mode_file(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let _ = tokio::fs::remove_file(path).await;
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts.open(path).await.map_err(|e| format!("não consegui criar arquivo {}: {e}", path.display()))?;
    file.write_all(content).await.map_err(|e| format!("não consegui gravar arquivo {}: {e}", path.display()))?;
    file.sync_all().await.map_err(|e| format!("não consegui sincronizar arquivo {}: {e}", path.display()))
}

pub(crate) async fn write_env_file(path: &Path, content: &str) -> Result<(), String> {
    write_mode_file(path, content.as_bytes(), 0o600).await
}

pub(crate) async fn prepare_runtime_env(
    data_dir: &Path,
    dep: i64,
    env: &BTreeMap<String, String>,
) -> Result<(BTreeMap<String, String>, Vec<(String, String)>), String> {
    let mut single_env = BTreeMap::new();
    let mut multiline = Vec::new();
    for (k, v) in env {
        if v.contains(['\n', '\r']) {
            multiline.push((k.clone(), v.clone()));
        } else {
            single_env.insert(k.clone(), v.clone());
        }
    }
    let mut mounts = Vec::new();
    if multiline.is_empty() {
        return Ok((single_env, mounts));
    }

    let secrets_root = data_dir.join("secrets");
    let secrets_dir = secrets_root.join(dep.to_string());
    let _ = tokio::fs::remove_dir_all(&secrets_dir).await;
    tokio::fs::create_dir_all(&secrets_dir)
        .await
        .map_err(|e| format!("não consegui criar diretório de segredos: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(&secrets_root, std::fs::Permissions::from_mode(0o700)).await;
        let _ = tokio::fs::set_permissions(&secrets_dir, std::fs::Permissions::from_mode(0o700)).await;
    }

    for (key, value) in multiline {
        let host_path = secrets_dir.join(&key);
        // 0444 permite leitura por usuários não-root no container (ex.: UID 1000/101),
        // enquanto CAIS_DATA (0700) e secrets/{dep} (0700) isolam o acesso no host.
        write_mode_file(&host_path, value.as_bytes(), 0o444).await?;
        let abs = std::fs::canonicalize(&host_path)
            .map_err(|e| format!("não consegui resolver caminho absoluto do segredo {key}: {e}"))?;
        mounts.push((abs.to_string_lossy().into_owned(), key.clone()));
        let file_var = format!("{key}_FILE");
        if !env.contains_key(&file_var) && !single_env.contains_key(&file_var) {
            single_env.insert(file_var, format!("/run/secrets/{key}"));
        }
    }
    Ok((single_env, mounts))
}

/// O que entra em `-v` no container do app: os volumes (pelo nome no Docker) e os arquivos inline.
#[derive(Default)]
struct ExtraMounts {
    mounts: Vec<(String, String, bool)>,
    volumes: Vec<crate::db::AppVolume>,
}

impl ExtraMounts {
    /// Volume gravável marcado como exclusivo: um processo por vez.
    fn exclusive_volume(&self) -> Option<&crate::db::AppVolume> {
        self.volumes.iter().find(|v| v.exclusive && !v.read_only)
    }
}

/// Cria o volume só se não existir: assim os rótulos (dono e marca do cais) entram na criação
/// e um volume que já tem dados nunca é tocado.
///
/// Um volume que já existe só é montado se foi criado para este vínculo (`provisioned`). O
/// SQLite reaproveita o id de um app apagado e o nome do app também pode se repetir, então nem
/// `cais-vol-<id>-<nome>` nem o rótulo `cais.app` provam de quem são os dados: o que sobrou
/// de um app apagado fica órfão até alguém decidir, e nunca é herdado em silêncio.
async fn ensure_docker_volume(ctx: &Ctx, app: &App, vol: &crate::db::AppVolume) -> Result<(), String> {
    let docker_name = vol.docker_name.as_str();
    match docker_output(ctx, &["volume", "inspect", "-f", "{{.Name}}", docker_name]).await {
        Ok(_) if vol.provisioned => return Ok(()),
        Ok(_) => {
            return Err(format!(
                "já existe no Docker um volume '{docker_name}' que não foi criado para este vínculo (sobrou de um app ou vínculo apagado). Apague-o em \"Volumes sem app\" ou use outro nome de volume."
            ));
        }
        Err(e) if e.to_ascii_lowercase().contains("no such volume") => {}
        // Sem saber se o volume existe não dá para marcá-lo como deste vínculo.
        Err(e) => return Err(format!("não consegui consultar o volume '{docker_name}': {e}")),
    }
    // A marca vem antes da criação, com o volume comprovadamente ausente: se o cais cair entre
    // as duas, o próximo deploy cria o volume. Na ordem inversa sobraria um volume vazio, criado
    // pelo cais, recusado para sempre.
    ctx.db.set_volume_provisioned(vol.id).map_err(|e| e.to_string())?;
    let owner = format!("cais.app={}", app.name);
    docker_output(ctx, &["volume", "create", "--label", VOLUME_LABEL, "--label", &owner, docker_name])
        .await
        .map_err(|e| format!("não consegui criar o volume '{docker_name}': {e}"))?;
    Ok(())
}

async fn prepare_extra_mounts(ctx: &Ctx, app: &App, extra_secrets: &mut Vec<String>) -> Result<ExtraMounts, String> {
    let mut mounts = Vec::new();
    let volumes = ctx.db.app_volumes(app.id).map_err(|e| e.to_string())?;
    for vol in &volumes {
        // App em nó remoto roda em outro Docker: nada de criar volume neste servidor.
        if app.node_id.is_some() {
            break;
        }
        validate_docker_volume_ref(&vol.docker_name)?;
        validate_container_path(&vol.container_path)?;
        if !volume_is_usable(&ctx.db, vol) {
            return Err(format!(
                "o volume '{}' aponta para um volume gerenciado pelo cais ('{}'): remova o vínculo e crie um volume novo",
                vol.name, vol.docker_name
            ));
        }
        ensure_docker_volume(ctx, app, vol).await?;
        mounts.push((vol.docker_name.clone(), vol.container_path.clone(), vol.read_only));
    }

    let files = ctx.db.app_inline_files(app.id).map_err(|e| e.to_string())?;
    if !files.is_empty() {
        let files_dir = ctx.data_dir.join("files").join(&app.name);
        let _ = tokio::fs::remove_dir_all(&files_dir).await;
        tokio::fs::create_dir_all(&files_dir).await.map_err(|e| format!("falha ao criar pasta files: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(&files_dir, std::fs::Permissions::from_mode(0o700)).await;
        }
        for f in files {
            validate_container_path(&f.container_path)?;
            extra_secrets.push(f.content.clone());
            let host_file = files_dir.join(format!("file-{}", f.id));
            write_mode_file(&host_file, f.content.as_bytes(), f.mode).await?;
            let abs = std::fs::canonicalize(&host_file).map_err(|e| e.to_string())?;
            mounts.push((abs.to_string_lossy().into_owned(), f.container_path, true));
        }
    }
    Ok(ExtraMounts { mounts, volumes })
}

/// Deploy e rollback de app com volume leem; backup e restauração de volume escrevem. Assim a
/// cópia nunca vê um container novo gravando no volume, e a restauração nunca troca o conteúdo
/// debaixo de um container que acabou de subir.
// shortcut: uma trava só para todos os volumes — um backup longo segura o deploy de qualquer
// app com volume. Trocar por trava por volume quando isso atrasar deploy de verdade.
pub(crate) static VOLUME_OPS: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

/// A trava de leitura de `VOLUME_OPS`, só para quem monta volume: deploy de app sem volume
/// nunca espera um backup.
async fn volume_ops_guard(volumes: &[crate::db::AppVolume]) -> Option<tokio::sync::RwLockReadGuard<'static, ()>> {
    if volumes.is_empty() { None } else { Some(VOLUME_OPS.read().await) }
}

/// Entrega a raiz de cada volume gravável ao usuário da imagem. Sem isso o volume nasce do
/// root e o app que roda sem root (o padrão dos Dockerfiles gerados) leva EACCES ao criar o
/// banco. Falhar aqui não derruba o deploy: imagens sem `chown` (distroless) seguem como antes.
async fn ensure_volume_ownership(ctx: &Ctx, dep: i64, image: &str, volumes: &[crate::db::AppVolume]) {
    let writable: Vec<_> = volumes.iter().filter(|v| !v.read_only).collect();
    if writable.is_empty() {
        return;
    }
    let Ok(image_user) = docker_output(ctx, &["image", "inspect", "-f", "{{.Config.User}}", image]).await else {
        return;
    };
    let Some(target) = chown_target(&image_user) else { return };
    for vol in writable {
        let args = chown_volume_args(image, &vol.docker_name, &target);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        match docker_output(ctx, &refs).await {
            Ok(_) => ctx.db.log(dep, &format!("[cais] volume '{}': {} pertence a {target}", vol.name, vol.container_path)),
            Err(e) => ctx.db.log(
                dep,
                &format!(
                    "[cais] aviso: não consegui entregar o volume '{}' ao usuário {target} ({e}). Se o app não gravar em {}, crie o diretório com esse dono no Dockerfile.",
                    vol.name, vol.container_path
                ),
            ),
        }
    }
}

/// Avisos que não impedem o deploy mas evitam surpresa com os dados.
fn log_volume_warnings(ctx: &Ctx, dep: i64, app: &App, volumes: &[crate::db::AppVolume], zero_downtime: bool) {
    for vol in volumes {
        if let Ok(others) = ctx.db.volume_sharers(&vol.docker_name, app.id)
            && !others.is_empty()
        {
            ctx.db.log(
                dep,
                &format!(
                    "[cais] aviso: o volume '{}' também está montado em {}. Volumes novos são isolados por app; recrie este para separar os dados.",
                    vol.name,
                    others.join(", ")
                ),
            );
        }
        if zero_downtime && !vol.read_only && !vol.exclusive {
            ctx.db.log(
                dep,
                &format!(
                    "[cais] aviso: na troca sem queda a versão nova e a antiga gravam juntas no volume '{}'. Se o app migra o banco ao iniciar, marque o volume como exclusivo.",
                    vol.name
                ),
            );
        }
    }
}

async fn connect_project_network(ctx: &Ctx, app: &App, container: &str) {
    if let Ok(slug) = ctx.db.environment_project_slug(app.environment_id) {
        let proj_net = crate::compose::project_network_name(&slug);
        if ensure_network(ctx, &proj_net).await.is_ok() {
            let _ = docker_output(ctx, &["network", "connect", &proj_net, container]).await;
        }
    }
}

async fn resolve_network_for_app(ctx: &Ctx, app: &App, has_domains: bool) -> Result<NetworkMode, String> {
    if app.port.is_some() || has_domains || app.source_kind == "git" {
        let version = docker_output(ctx, &["version", "--format", "{{.Server.Version}}"])
            .await
            .map_err(|e| format!("não consegui falar com o Docker: {e}"))?;
        let mode = resolve_network_mode(std::env::var("CAIS_NETWORK_MODE").ok().as_deref(), &version)?;
        if app.host_port.is_some() && mode == NetworkMode::Bridge {
            return Err("host_port não é suportado no modo bridge (Docker < 28)".into());
        }
        Ok(mode)
    } else {
        Ok(NetworkMode::Loopback)
    }
}

async fn prune_excess_images(ctx: &Ctx, app: &App, keep_image: Option<&str>) {
    if let Ok(tags) = ctx.db.succeeded_images_to_prune(app.id, app.images_to_keep, keep_image) {
        for tag in tags {
            let _ = docker_output(ctx, &["rmi", &tag]).await;
        }
    }
}

/// Desfaz um deploy que não deu certo: remove o container novo, religa os que foram parados
/// e apaga a imagem recém-construída.
async fn rollback(
    ctx: &Ctx,
    dep: i64,
    app: &App,
    new: &str,
    image: &str,
    stopped: &[String],
    scrubber: &SecretScrubber,
) {
    let _ = docker(ctx, dep, &["logs", "--tail", "50", new], scrubber, SHORT, None).await;
    let _ = docker(ctx, dep, &["rm", "-f", new], scrubber, SHORT, None).await;
    for old in stopped {
        ctx.db.log(dep, &format!("revertendo: religando {old}"));
    }
    restart_stopped(ctx, app, stopped).await;
    if app.source_kind == "git" {
        let _ = docker_output(ctx, &["rmi", image]).await;
    }
}

/// Religa os containers parados para a troca. Na rede bridge o container pode voltar com outro
/// IP, então o endereço do que estava no ar é lido de novo e regravado para o proxy.
async fn restart_stopped(ctx: &Ctx, app: &App, stopped: &[String]) {
    for old in stopped {
        let _ = docker_output(ctx, &["start", old]).await;
        if app.container.as_deref() == Some(old.as_str())
            && let Ok(upstream) = inspect_live_upstream(ctx, old, app.port, app.upstream.as_deref()).await
        {
            let _ = ctx.db.set_app_upstream(app.id, upstream.as_deref());
        }
    }
}

pub(crate) async fn resolve_external_secrets(
    ctx: &Ctx,
    app: &App,
    dep: Option<i64>,
    allow_offline_cache: bool,
) -> Result<(BTreeMap<String, String>, Vec<String>), String> {
    use crate::secrets::{FetchBatchResult, ProviderKind, build_provider};

    if app.secret_mode == "native" {
        return Ok((BTreeMap::new(), Vec::new()));
    }
    let provider_id = app
        .secret_provider_id
        .ok_or_else(|| format!("secret_mode '{}' exige secret_provider_id configurado", app.secret_mode))?;
    let row = ctx
        .db
        .secret_provider(provider_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("provedor de secrets #{provider_id} não encontrado"))?;
    if !row.enabled {
        return Err(format!("provedor de secrets '{}' está desabilitado", row.name));
    }
    let kind = ProviderKind::parse(&row.kind)?;
    let provider = build_provider(&row.id.to_string(), kind, &row.config_json)?;
    let ns = app.secret_namespace.as_deref().unwrap_or("");
    let cache_key = if ns.is_empty() { format!("app:{}", app.name) } else { ns.to_string() };

    if app.secret_mode == "zero_exposure" {
        let inj = provider.resolve_proxy(ns, None).await?;
        let mut vars = BTreeMap::new();
        vars.insert("KH_PROXY_URL".into(), inj.proxy_url.clone());
        vars.insert("KEYHYBRID_PROXY_URL".into(), inj.proxy_url);
        vars.insert("OPENAI_BASE_URL".into(), inj.openai_base_url);
        let tok = inj.token.expose().to_string();
        vars.insert("KH_TOKEN".into(), tok.clone());
        vars.insert("KEYHYBRID_TOKEN".into(), tok.clone());
        if let Some(ns_val) = inj.headers.get("X-KeyHybrid-Namespace") {
            vars.insert("KEYHYBRID_NAMESPACE".into(), ns_val.expose().to_string());
        }
        if let Some(d) = dep {
            ctx.db
                .log(d, &format!("[cais] secrets em modo zero_exposure via {} (nenhuma chave real exposta)", row.name));
        }
        return Ok((vars, vec![tok]));
    }

    // Modo `pull`: busca lote, atualiza cache offline cifrado e aplica política offline.
    let cached = ctx.db.secret_offline_cache(row.id, &cache_key).map_err(|e| e.to_string())?;
    let if_none_match = allow_offline_cache.then(|| cached.as_ref().and_then(|c| c.revision.clone())).flatten();

    match provider.fetch_batch(ns, &[], if_none_match.as_deref()).await {
        Ok(FetchBatchResult::NotModified) => {
            let bundle = cached.ok_or_else(|| "provedor retornou 304 sem cache local".to_string())?;
            let map: BTreeMap<String, String> =
                serde_json::from_str(&bundle.bundle_json).map_err(|e| format!("cache offline inválido: {e}"))?;
            let secrets = map.values().cloned().collect();
            Ok((map, secrets))
        }
        Ok(FetchBatchResult::Secrets { values, etag, .. }) => {
            let mut map = BTreeMap::new();
            let mut scrub = Vec::with_capacity(values.len());
            for (k, v) in values {
                let plain = v.expose().to_string();
                scrub.push(plain.clone());
                map.insert(k, plain);
            }
            let json = serde_json::to_string(&map).map_err(|e| e.to_string())?;
            let _ = ctx.db.upsert_secret_offline_cache(row.id, &cache_key, &json, etag.as_deref());
            if let Some(d) = dep {
                ctx.db.log(d, &format!("[cais] {} secret(s) sincronizado(s) de {}", map.len(), row.name));
            }
            Ok((map, scrub))
        }
        Err(err) => {
            if allow_offline_cache
                && app.secret_offline_policy == "cache"
                && let Some(bundle) = cached
            {
                let map: BTreeMap<String, String> =
                    serde_json::from_str(&bundle.bundle_json).map_err(|e| format!("cache offline inválido: {e}"))?;
                if let Some(d) = dep {
                    ctx.db.log(
                        d,
                        &format!("[cais] aviso: provedor '{}' offline ({err}); usando cache cifrado local", row.name),
                    );
                }
                let secrets = map.values().cloned().collect();
                return Ok((map, secrets));
            }
            Err(format!("falha ao buscar secrets de '{}' (política {}): {err}", row.name, app.secret_offline_policy))
        }
    }
}

async fn purge_cf_zone_if_configured(db: &Db, dep: i64, zone_id: &str) {
    let Ok(Some(integ)) = db.integration_by_kind("cloudflare") else { return };
    if !integ.enabled {
        return;
    }
    let Ok(cfg) = serde_json::from_str::<serde_json::Value>(&integ.config_json) else { return };
    let Some(token) = cfg.get("token").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else { return };
    let client = match cfg.get("api_base").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        Some(base) => crate::integrations::cloudflare::CloudflareClient::with_base(token, base),
        None => crate::integrations::cloudflare::CloudflareClient::new(token),
    };
    match client {
        Ok(cf) => match cf.purge_cache(zone_id, None).await {
            Ok(()) => db.log(dep, &format!("[cais] cache Cloudflare purgado (zona {zone_id})")),
            Err(e) => db.log(dep, &format!("[cais] aviso: purge_cache Cloudflare falhou: {e}")),
        },
        Err(e) => db.log(dep, &format!("[cais] aviso: cliente Cloudflare indisponível para purge: {e}")),
    }
}

async fn deploy(
    ctx: &Ctx,
    dep: i64,
    app: &App,
    fence_token: i64,
    mut cancel: watch::Receiver<bool>,
) -> Result<(), String> {
    // Revalida o que veio do banco: o deploy não confia que a linha passou pela API.
    validate_name(&app.name)?;
    validate_build_pack(&app.build_pack)?;
    for wp in &app.watch_paths {
        validate_watch_path(wp)?;
    }
    if let Some(cmd) = app.pre_deploy_cmd.as_deref() {
        validate_cmd_hook(cmd)?;
    }
    if let Some(cmd) = app.post_deploy_cmd.as_deref() {
        validate_cmd_hook(cmd)?;
    }
    if let Some(sub) = app.base_directory.as_deref() {
        safe_subpath(sub)?;
    }
    if let Some(sub) = app.publish_directory.as_deref() {
        safe_subpath(sub)?;
    }

    let is_fork_preview = ctx.db.pr_preview_by_preview_app(app.id).ok().flatten().is_some_and(|p| p.from_fork);
    let mut extra_secrets = Vec::new();
    let (shared_env, merged_env, app_build_env, app_build_secrets) = if is_fork_preview {
        ctx.db.log(dep, "[cais] preview de PR de fork: segredos, volumes, build_secrets e provedor externo zerados");
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new())
    } else {
        let shared = ctx.db.shared_env_map_for_app(app.environment_id).unwrap_or_default();
        let (ext_env, ext_scrub) = resolve_external_secrets(ctx, app, Some(dep), true).await?;
        extra_secrets.extend(ext_scrub);
        let mut merged = shared.clone();
        for (k, v) in ext_env {
            merged.insert(k, v);
        }
        for (k, v) in &app.env {
            merged.insert(k.clone(), v.clone());
        }
        (shared, merged, app.build_env.clone(), app.build_secrets.clone())
    };
    for (key, value) in &merged_env {
        validate_env(key, value)?;
    }
    for (key, value) in &app_build_env {
        validate_build_var(key, value)?;
    }
    for (key, value) in &app_build_secrets {
        validate_build_var(key, value)?;
    }
    validate_health_path(&app.health_path)?;
    validate_resource_limits(
        app.health_timeout_secs,
        app.health_status_max,
        app.drain_secs,
        app.memory_mb,
        app.cpus,
        app.pids_limit,
    )?;
    if let Some(domain) = &app.domain {
        validate_domain(domain)?;
    }

    let registry = app.registry_id.and_then(|rid| ctx.db.registry(rid).ok().flatten());
    let extra = if is_fork_preview {
        ExtraMounts::default()
    } else {
        prepare_extra_mounts(ctx, app, &mut extra_secrets).await?
    };
    let extra_mounts = &extra.mounts;
    let mut extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();
    if let Some(ref reg) = registry {
        extra_refs.push(reg.password.as_str());
    }
    let scrubber = build_scrubber_with(app, &shared_env, &extra_refs);

    // Nó remoto via `cais agent`
    if let Some(node_id) = app.node_id {
        if app.source_kind != "image" {
            return Err("deploy em nó remoto via `cais agent` exige source_kind 'image'".into());
        }
        validate_image(&app.source)?;
        let node = ctx
            .db
            .node(node_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("nó remoto #{node_id} não encontrado"))?;
        let _ = ctx.db.set_deploy_stage(dep, "starting");
        if !extra.volumes.is_empty() {
            ctx.db.log(
                dep,
                "[cais] aviso: volumes não são montados em nó remoto. Os dados gravados no container somem a cada deploy.",
            );
        }
        ctx.db.log(dep, &format!("[cais] enviando deploy de imagem '{}' para nó '{}'", app.source, node.name));
        let client = crate::agent::AgentClient::new(&node.agent_url, &node.token)?;
        let resp = client
            .deploy_image(&crate::agent::DeployImageReq {
                app_name: app.name.clone(),
                deployment_id: dep,
                image: app.source.clone(),
                port: app.port,
                host_port: app.host_port,
                env: merged_env.clone(),
                health_path: app.health_path.clone(),
                health_timeout_secs: app.health_timeout_secs,
                health_status_max: app.health_status_max,
                drain_secs: app.drain_secs,
                memory_mb: app.memory_mb,
                cpus: app.cpus,
                pids_limit: app.pids_limit,
            })
            .await?;
        if !ctx
            .db
            .set_app_live_fenced(app.id, &resp.container, resp.upstream.as_deref(), fence_token)
            .map_err(|e| e.to_string())?
        {
            return Err("deploy superado por um deploy mais recente (fencing token expirado)".into());
        }
        let _ = ctx.db.update_node_status(node.id, "online", None);
        let _ = ctx.db.set_deploy_stage(dep, "cleaning");
        if !is_fork_preview
            && app.cf_purge_on_deploy
            && let Some(zone_id) = app.cf_zone_id.as_deref()
        {
            purge_cf_zone_if_configured(&ctx.db, dep, zone_id).await;
        }
        ctx.db.log(dep, &format!("deploy remoto concluído em {}: {}", node.name, resp.container));
        return Ok(());
    }

    if app.build_pack == "compose" || app.source_kind == "compose" {
        if app.source_kind == "git" {
            validate_git_url(&app.source)?;
            if let Some(r) = &app.git_ref {
                validate_git_ref(r)?;
            }
        }
        let res = crate::compose::deploy(ctx, dep, app, &merged_env, fence_token, &scrubber, cancel).await;
        if res.is_ok()
            && !is_fork_preview
            && app.cf_purge_on_deploy
            && let Some(zone_id) = app.cf_zone_id.as_deref()
        {
            purge_cf_zone_if_configured(&ctx.db, dep, zone_id).await;
        }
        return res;
    }

    match app.source_kind.as_str() {
        "image" => validate_image(&app.source)?,
        _ => {
            validate_git_url(&app.source)?;
            if let Some(r) = &app.git_ref {
                validate_git_ref(r)?;
            }
        }
    }

    let app_domains = ctx.db.app_domains(app.id).unwrap_or_default();
    let has_domains = app.domain.is_some() || !app_domains.is_empty();
    let net_mode = resolve_network_for_app(ctx, app, has_domains).await?;

    let new = container_name(&app.name, dep);
    if docker_output(ctx, &["container", "inspect", "-f", "{{.Id}}", &new]).await.is_ok() {
        return Err(format!("já existe um container {new} que este deploy não criou; remova-o e tente de novo"));
    }

    let _ = ctx.db.set_deploy_stage(dep, "building");
    // Separação estrita: apenas build_env + build_secrets vão para o build, nunca app.env.
    let mut build_vars = app_build_env;
    for (k, v) in &app_build_secrets {
        build_vars.insert(k.clone(), v.clone());
    }
    let build_env_path = ctx.data_dir.join(format!("env-build-{dep}"));
    let build_env_file = (!build_vars.is_empty()).then(|| build_env_path.to_string_lossy().into_owned());
    let built = async {
        if build_env_file.is_some() {
            write_env_file(&build_env_path, &env_file_content(&build_vars)).await?;
        }
        build_image(ctx, dep, app, build_env_file.as_deref(), registry.as_ref(), &scrubber, cancel.clone()).await
    }
    .await;
    let _ = tokio::fs::remove_file(&build_env_path).await;
    let (image, planned_port) = match built? {
        BuildOutcome::Ready { image, port } => (image, port),
        BuildOutcome::SkippedWatchPaths => {
            ctx.db.log(dep, "[cais] deploy ignorado: nenhuma alteração corresponde a watch_paths");
            return Ok(());
        }
    };

    let mut app = app.clone();
    app.port = app.port.or(planned_port);
    let app = &app;
    if has_domains && app.port.is_none() {
        if app.source_kind == "git" {
            let _ = docker_output(ctx, &["rmi", &image]).await;
        }
        return Err("app com domínio precisa de port (a porta interna do container)".into());
    }
    if app.port.is_some()
        && net_mode == NetworkMode::Bridge
        && let Err(e) = ensure_network(ctx, INTERNAL_NETWORK).await
    {
        if app.source_kind == "git" {
            let _ = docker_output(ctx, &["rmi", &image]).await;
        }
        return Err(e);
    }

    let _ = ctx.db.set_deploy_stage(dep, "starting");
    let secrets_dir = ctx.data_dir.join("secrets").join(dep.to_string());
    let (single_env, secret_mounts) = match prepare_runtime_env(&ctx.data_dir, dep, &merged_env).await {
        Ok(res) => res,
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&secrets_dir).await;
            if app.source_kind == "git" {
                let _ = docker_output(ctx, &["rmi", &image]).await;
            }
            return Err(e);
        }
    };
    let env_path = ctx.data_dir.join(format!("env-{dep}"));
    let env_file = (!single_env.is_empty()).then(|| env_path.to_string_lossy().into_owned());
    if env_file.is_some()
        && let Err(e) = write_env_file(&env_path, &env_file_content(&single_env)).await
    {
        let _ = tokio::fs::remove_file(&env_path).await;
        let _ = tokio::fs::remove_dir_all(&secrets_dir).await;
        if app.source_kind == "git" {
            let _ = docker_output(ctx, &["rmi", &image]).await;
        }
        return Err(e);
    }

    let _volume_ops = volume_ops_guard(&extra.volumes).await;
    ensure_volume_ownership(ctx, dep, &image, &extra.volumes).await;
    let exclusive_volume = extra.exclusive_volume().map(|v| v.name.clone());
    let zero_downtime = app.port.is_some() && app.host_port.is_none() && exclusive_volume.is_none();
    log_volume_warnings(ctx, dep, app, &extra.volumes, zero_downtime);

    let mut stopped = Vec::new();
    if app.host_port.is_some() || exclusive_volume.is_some() {
        let why = match &exclusive_volume {
            Some(name) if app.host_port.is_none() => format!("volume exclusivo '{name}'"),
            _ => "porta fixa no host".to_string(),
        };
        let running = match app_containers(ctx, &app.name, false).await {
            Ok(running) => running,
            Err(e) => {
                let _ = tokio::fs::remove_file(&env_path).await;
                let _ = tokio::fs::remove_dir_all(&secrets_dir).await;
                if app.source_kind == "git" {
                    let _ = docker_output(ctx, &["rmi", &image]).await;
                }
                return Err(e);
            }
        };
        for old in running {
            ctx.db.log(dep, &format!("{why}: parando {old} antes de subir o novo"));
            // Sem cancelamento: um `stop` interrompido no meio deixa o container morrendo
            // sozinho depois, sem ninguém para religar. E se ele não parou, o novo não sobe:
            // dois processos no mesmo volume é justamente o que esta etapa evita.
            let res = docker(ctx, dep, &["stop", &old], &scrubber, SHORT, None).await;
            stopped.push(old);
            if let Err(e) = res {
                restart_stopped(ctx, app, &stopped).await;
                let _ = tokio::fs::remove_file(&env_path).await;
                let _ = tokio::fs::remove_dir_all(&secrets_dir).await;
                if app.source_kind == "git" {
                    let _ = docker_output(ctx, &["rmi", &image]).await;
                }
                return Err(format!("não consegui parar o container atual: {e}"));
            }
        }
    }

    // A porta local é reservada mesmo sem troca sem queda: o volume exclusivo muda a ordem
    // (para antes, sobe depois), não a forma como o proxy alcança o container.
    let rolling_loopback = app.port.is_some() && app.host_port.is_none() && net_mode == NetworkMode::Loopback;
    let bridge_network = (app.port.is_some() && net_mode == NetworkMode::Bridge).then_some(INTERNAL_NETWORK);
    let mut host_port = app.host_port;

    let started = async {
        let mut tries = 0;
        loop {
            if rolling_loopback {
                host_port = Some(ctx.db.claim_next_port(PORT_FIRST, PORT_LAST).map_err(|e| e.to_string())?);
            }
            let args = run_args_with_mounts(
                app,
                &image,
                &new,
                env_file.as_deref(),
                &secret_mounts,
                extra_mounts,
                host_port,
                bridge_network,
            );
            match run(ctx, dep, &ctx.docker, &args, &[], &scrubber, SHORT, Some(cancel.clone())).await {
                Err(e) if rolling_loopback && tries < 20 && is_port_conflict(&e) => {
                    tries += 1;
                    ctx.db.log(dep, "porta local ocupada: tentando a próxima");
                    let _ = docker_output(ctx, &["rm", "-f", &new]).await;
                }
                other => break other,
            }
        }
    }
    .await;
    let _ = tokio::fs::remove_file(&env_path).await;

    let mut failure = started.err();
    if failure.is_none() {
        connect_project_network(ctx, app, &new).await;
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
            _ = wait_true(&mut cancel) => {
                failure = Some("deploy cancelado pelo usuário".into());
            }
        }
        if failure.is_none() && !is_healthy(ctx, &new).await {
            failure = Some("o container novo parou ou reiniciou logo após iniciar".into());
        }
    }
    if failure.is_none()
        && let Some(pre) = app.pre_deploy_cmd.as_deref()
    {
        ctx.db.log(dep, "[cais] executando pre_deploy_cmd...");
        if let Err(e) =
            docker(ctx, dep, &["exec", &new, "/bin/sh", "-c", pre], &scrubber, LONG, Some(cancel.clone())).await
        {
            failure = Some(format!("pre_deploy_cmd falhou: {e}"));
        }
    }
    let target_upstream: Option<SocketAddr> = if failure.is_none() {
        if net_mode == NetworkMode::Bridge {
            if let Some(port) = app.port {
                match container_network_ip(ctx, &new, INTERNAL_NETWORK).await {
                    Ok(ip) => Some(SocketAddr::new(ip, port)),
                    Err(e) => {
                        failure = Some(e);
                        None
                    }
                }
            } else {
                None
            }
        } else {
            host_port.map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
        }
    } else {
        None
    };
    if let (None, Some(target_addr)) = (&failure, target_upstream) {
        let host =
            app.domain.as_deref().or_else(|| app_domains.first().map(|d| d.domain.as_str())).unwrap_or("127.0.0.1");
        failure = http_ready_addr(ctx, &new, target_addr, host, app, &mut cancel, true).await.err();
    }
    if failure.is_none() {
        if *cancel.borrow() {
            failure = Some("deploy cancelado pelo usuário".into());
        } else {
            let upstream = target_upstream.map(|addr| addr.to_string());
            match ctx.db.set_app_live_fenced(app.id, &new, upstream.as_deref(), fence_token) {
                Ok(true) => {
                    ctx.cancellations.lock().unwrap_or_else(|e| e.into_inner()).remove(&dep);
                    let _ = ctx.db.set_deploy_stage(dep, "live_switched");
                }
                Ok(false) => {
                    failure = Some("deploy superado por um deploy mais recente (fencing token expirado)".into());
                }
                Err(e) => {
                    failure = Some(format!("erro de banco: {e}"));
                }
            }
        }
    }
    if let Some(error) = failure {
        rollback(ctx, dep, app, &new, &image, &stopped, &scrubber).await;
        let _ = tokio::fs::remove_dir_all(&secrets_dir).await;
        return Err(error);
    }

    if let Some(post) = app.post_deploy_cmd.as_deref() {
        ctx.db.log(dep, "[cais] executando post_deploy_cmd...");
        if let Err(e) = docker(ctx, dep, &["exec", &new, "/bin/sh", "-c", post], &scrubber, LONG, None).await {
            ctx.db.log(dep, &format!("[cais] aviso: post_deploy_cmd falhou: {e}"));
        }
    }

    let _ = ctx.db.set_deploy_stage(dep, "cleaning");
    let others: Vec<String> =
        app_containers(ctx, &app.name, true).await.unwrap_or_default().into_iter().filter(|c| *c != new).collect();
    let drain = Duration::from_secs(if cfg!(test) { 0 } else { app.drain_secs });
    if zero_downtime && !others.is_empty() {
        ctx.db.log(
            dep,
            &format!("rota trocada; aguardando {} s os pedidos em andamento no container antigo", drain.as_secs()),
        );
        tokio::time::sleep(drain).await;
    } else if has_domains {
        tokio::time::sleep(ROUTE_PICKUP).await;
    }
    for old in others {
        let _ = docker_output(ctx, &["stop", &old]).await;
        let _ = docker(ctx, dep, &["rm", "-f", &old], &scrubber, SHORT, None).await;
        if let Some(old_dep) = container_dep_id(&app.name, &old) {
            let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("secrets").join(old_dep)).await;
        }
    }
    prune_excess_images(ctx, app, Some(&image)).await;
    if !is_fork_preview
        && app.cf_purge_on_deploy
        && let Some(zone_id) = app.cf_zone_id.as_deref()
    {
        purge_cf_zone_if_configured(&ctx.db, dep, zone_id).await;
    }
    ctx.db.log(dep, &format!("deploy concluído: {new}"));
    Ok(())
}

/// Rollback 1-clique para a imagem já construída de um deploy anterior bem-sucedido (`images_to_keep`).
pub async fn rollback_to_deployment(ctx: &Ctx, app_id: i64, target_dep_id: i64) -> Result<String, String> {
    let app = ctx.db.app(app_id).map_err(|e| e.to_string())?.ok_or_else(|| "app não encontrado".to_string())?;
    let target = ctx
        .db
        .deployment(target_dep_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "deploy alvo não encontrado".to_string())?;
    if target.app_id != app_id || target.status != "succeeded" {
        return Err("rollback permitido apenas para deploys concluídos do mesmo app".into());
    }
    let image = target.image_tag.ok_or_else(|| "este deploy não possui imagem armazenada para rollback".to_string())?;
    docker_output(ctx, &["image", "inspect", "-f", "{{.Id}}", &image])
        .await
        .map_err(|_| format!("imagem '{image}' não está mais disponível no host"))?;

    let is_fork_preview = ctx.db.pr_preview_by_preview_app(app.id).ok().flatten().is_some_and(|p| p.from_fork);
    let mut extra_secrets = Vec::new();
    let (shared_env, merged_env, extra) = if is_fork_preview {
        (BTreeMap::new(), BTreeMap::new(), ExtraMounts::default())
    } else {
        let shared = ctx.db.shared_env_map_for_app(app.environment_id).unwrap_or_default();
        let (ext_env, ext_scrub) = resolve_external_secrets(ctx, &app, None, true).await?;
        extra_secrets.extend(ext_scrub);
        let mut merged = shared.clone();
        for (k, v) in ext_env {
            merged.insert(k, v);
        }
        for (k, v) in &app.env {
            merged.insert(k.clone(), v.clone());
        }
        let mounts = prepare_extra_mounts(ctx, &app, &mut extra_secrets).await?;
        (shared, merged, mounts)
    };
    let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();
    let scrubber = build_scrubber_with(&app, &shared_env, &extra_refs);

    let app_domains = ctx.db.app_domains(app.id).unwrap_or_default();
    let net_mode = resolve_network_for_app(ctx, &app, app.domain.is_some() || !app_domains.is_empty()).await?;
    if app.port.is_some() && net_mode == NetworkMode::Bridge {
        ensure_network(ctx, INTERNAL_NETWORK).await?;
    }

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() % 100_000_000) as i64;
    let rb_id = 900_000_000 + now_ms;
    let new = container_name(&app.name, rb_id);
    let (single_env, secret_mounts) = prepare_runtime_env(&ctx.data_dir, rb_id, &merged_env).await?;
    let env_path = ctx.data_dir.join(format!("env-{rb_id}"));
    let env_file = (!single_env.is_empty()).then(|| env_path.to_string_lossy().into_owned());
    if let Some(ref p) = env_file {
        write_env_file(Path::new(p), &env_file_content(&single_env)).await?;
    }

    let _volume_ops = volume_ops_guard(&extra.volumes).await;
    // Como no deploy: um volume criado agora (o anterior foi apagado) nasce do root.
    ensure_volume_ownership(ctx, target_dep_id, &image, &extra.volumes).await;

    // Volume exclusivo: a versão atual sai antes de a anterior voltar, como no deploy.
    let mut stopped = Vec::new();
    if extra.exclusive_volume().is_some() {
        let abort = |e: String| async {
            let _ = tokio::fs::remove_file(&env_path).await;
            let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("secrets").join(rb_id.to_string())).await;
            e
        };
        let running = match app_containers(ctx, &app.name, false).await {
            Ok(running) => running,
            Err(e) => return Err(abort(e).await),
        };
        for old in running {
            let res = docker_output(ctx, &["stop", &old]).await;
            stopped.push(old);
            if let Err(e) = res {
                restart_stopped(ctx, &app, &stopped).await;
                return Err(abort(format!("não consegui parar o container atual: {e}")).await);
            }
        }
    }

    let rolling_loopback = app.port.is_some() && app.host_port.is_none() && net_mode == NetworkMode::Loopback;
    let bridge_network = (app.port.is_some() && net_mode == NetworkMode::Bridge).then_some(INTERNAL_NETWORK);
    let mut host_port = app.host_port;
    let mut tries = 0;
    let run_res = loop {
        if rolling_loopback {
            // Sem `?`: com o container antigo já parado, todo erro tem de passar pelo desfazer.
            match ctx.db.claim_next_port(PORT_FIRST, PORT_LAST) {
                Ok(port) => host_port = Some(port),
                Err(e) => break Err(e.to_string()),
            }
        }
        let args = run_args_with_mounts(
            &app,
            &image,
            &new,
            env_file.as_deref(),
            &secret_mounts,
            &extra.mounts,
            host_port,
            bridge_network,
        );
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        match docker_output(ctx, &refs).await {
            Err(e) if rolling_loopback && tries < 20 && is_port_conflict(&e) => {
                tries += 1;
                let _ = docker_output(ctx, &["rm", "-f", &new]).await;
            }
            other => break other,
        }
    };
    let _ = tokio::fs::remove_file(&env_path).await;

    // Daqui até o container novo responder, qualquer falha desfaz tudo e religa o que foi parado.
    let started: Result<Option<SocketAddr>, String> = async {
        run_res.map_err(|e| scrubber.scrub(&e))?;
        connect_project_network(ctx, &app, &new).await;
        let upstream: Option<SocketAddr> = if net_mode == NetworkMode::Bridge {
            match app.port {
                Some(p) => Some(SocketAddr::new(container_network_ip(ctx, &new, INTERNAL_NETWORK).await?, p)),
                None => None,
            }
        } else {
            host_port.map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
        };
        if let Some(addr) = upstream {
            let host =
                app.domain.as_deref().or_else(|| app_domains.first().map(|d| d.domain.as_str())).unwrap_or("127.0.0.1");
            let (_tx, mut dummy_cancel) = watch::channel(false);
            http_ready_addr(ctx, &new, addr, host, &app, &mut dummy_cancel, true).await?;
        }
        Ok(upstream)
    }
    .await;
    let upstream = match started {
        Ok(upstream) => upstream,
        Err(e) => {
            let _ = docker_output(ctx, &["rm", "-f", &new]).await;
            let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("secrets").join(rb_id.to_string())).await;
            restart_stopped(ctx, &app, &stopped).await;
            return Err(e);
        }
    };

    let up_str = upstream.map(|a| a.to_string());
    if let Err(e) = ctx.db.bump_fence_and_set_live(app.id, &new, up_str.as_deref()) {
        // O banco segue apontando para o antigo: ele volta e o novo sai.
        let _ = docker_output(ctx, &["rm", "-f", &new]).await;
        let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("secrets").join(rb_id.to_string())).await;
        restart_stopped(ctx, &app, &stopped).await;
        return Err(e.to_string());
    }
    let drain = Duration::from_secs(if cfg!(test) { 0 } else { app.drain_secs });
    tokio::time::sleep(drain).await;
    for old in app_containers(ctx, &app.name, true).await.unwrap_or_default().into_iter().filter(|c| *c != new) {
        let _ = docker_output(ctx, &["stop", &old]).await;
        let _ = docker_output(ctx, &["rm", "-f", &old]).await;
        if let Some(old_dep) = container_dep_id(&app.name, &old) {
            let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("secrets").join(old_dep)).await;
        }
    }
    Ok(new)
}

/// Remove o app: containers (parados com SIGTERM primeiro), imagens construídas, secrets e registro.
async fn destroy(ctx: &Ctx, dep: i64, app: &App) -> Result<(), String> {
    if app.build_pack == "compose" || app.source_kind == "compose" {
        return crate::compose::destroy(ctx, dep, app, &ctx.db).await;
    }
    validate_name(&app.name)?;
    let scrubber = build_scrubber(app);
    for container in app_containers(ctx, &app.name, true).await? {
        let image = docker_output(ctx, &["inspect", "-f", "{{.Image}}", &container]).await;
        let _ = docker_output(ctx, &["stop", &container]).await;
        docker(ctx, dep, &["rm", "-f", &container], &scrubber, SHORT, None).await?;
        if let Ok(id) = image {
            let _ = docker_output(ctx, &["rmi", id.trim()]).await;
        }
        if let Some(old_dep) = container_dep_id(&app.name, &container) {
            let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("secrets").join(old_dep)).await;
        }
    }
    let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("files").join(&app.name)).await;
    let reference = format!("reference=cais/{}", app.name);
    let built = docker_output(ctx, &["images", "--filter", &reference, "--format", "{{.Repository}}:{{.Tag}}"]).await;
    for image in built.unwrap_or_default().lines().filter(|i| i.starts_with(&format!("cais/{}:", app.name))) {
        let _ = docker_output(ctx, &["rmi", image]).await;
    }
    // Tenta podar o cache do BuildKit do app sem falhar em daemons que não aceitam o filtro.
    let _ = docker_output(ctx, &["builder", "prune", "-f", "--filter", &format!("id=cais-{}-", app.name)]).await;
    ctx.db.delete_app(app.id).map_err(|e| format!("erro de banco: {e}"))
}

pub(crate) async fn ensure_network(ctx: &Ctx, network: &str) -> Result<(), String> {
    if docker_output(ctx, &["network", "inspect", network]).await.is_ok() {
        return Ok(());
    }
    match docker_output(ctx, &["network", "create", "--driver", "bridge", network]).await {
        Ok(_) => Ok(()),
        Err(_) if docker_output(ctx, &["network", "inspect", network]).await.is_ok() => Ok(()),
        Err(e) => Err(format!("não consegui criar a rede interna {network}: {e}")),
    }
}

pub(crate) async fn container_network_ip(ctx: &Ctx, container: &str, network: &str) -> Result<IpAddr, String> {
    let fmt = format!(
        "{{{{with (index .NetworkSettings.Networks \"{network}\")}}}}{{{{if .IPAddress}}}}{{{{.IPAddress}}}}{{{{else}}}}{{{{.GlobalIPv6Address}}}}{{{{end}}}}{{{{end}}}}"
    );
    let out = docker_output(ctx, &["inspect", "-f", &fmt, container]).await?;
    let ip = out.trim();
    ip.parse::<IpAddr>().map_err(|_| format!("container {container} não recebeu IP válido na rede {network} ({ip:?})"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerAction {
    Start,
    Stop,
    Restart,
}

fn parse_first_port_token(out: &str) -> Option<u16> {
    out.split_whitespace().find_map(|tok| tok.split('/').next()?.parse::<u16>().ok().filter(|&p| p > 0))
}

async fn inspect_live_upstream(
    ctx: &Ctx,
    container: &str,
    app_port: Option<u16>,
    prev_upstream: Option<&str>,
) -> Result<Option<String>, String> {
    if let Ok(ip) = container_network_ip(ctx, container, INTERNAL_NETWORK).await {
        let port = match app_port {
            Some(p) => Some(p),
            None => {
                let exposed = docker_output(
                    ctx,
                    &["inspect", "-f", "{{range $p, $_ := .Config.ExposedPorts}}{{$p}} {{end}}", container],
                )
                .await
                .ok()
                .and_then(|o| parse_first_port_token(&o));
                exposed.or_else(|| prev_upstream.and_then(|u| u.parse::<SocketAddr>().ok()).map(|a| a.port()))
            }
        };
        return Ok(port.map(|p| SocketAddr::new(ip, p).to_string()));
    }

    if let Some(port) = app_port {
        let fmt = format!("{{{{(index (index .NetworkSettings.Ports \"{port}/tcp\") 0).HostPort}}}}");
        let out = docker_output(ctx, &["inspect", "-f", &fmt, container]).await?;
        let host_port: u16 =
            out.trim().parse().map_err(|_| format!("não consegui descobrir a porta publicada de {container}"))?;
        return Ok(Some(format!("127.0.0.1:{host_port}")));
    }

    let out = docker_output(
        ctx,
        &[
            "inspect",
            "-f",
            "{{range $p, $b := .NetworkSettings.Ports}}{{if $b}}{{(index $b 0).HostPort}} {{end}}{{end}}",
            container,
        ],
    )
    .await?;
    Ok(parse_first_port_token(&out).map(|host_port| format!("127.0.0.1:{host_port}")))
}

/// Executa `start`, `stop` ou `restart` sobre o container live de `app` e devolve o novo `upstream`.
pub async fn control_container(ctx: &Ctx, app: &App, action: ContainerAction) -> Result<Option<String>, String> {
    if let Some(node_id) = app.node_id {
        let Some(container) = app.container.as_deref() else {
            return Err("app ainda não possui container; faça um deploy primeiro".into());
        };
        let node = ctx
            .db
            .node(node_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("nó remoto #{node_id} não encontrado"))?;
        let verb = match action {
            ContainerAction::Start => "start",
            ContainerAction::Stop => "stop",
            ContainerAction::Restart => "restart",
        };
        crate::agent::AgentClient::new(&node.agent_url, &node.token)?.container_control(container, verb).await?;
        return Ok(if matches!(action, ContainerAction::Stop) { None } else { app.upstream.clone() });
    }
    if app.build_pack == "compose" || app.source_kind == "compose" {
        return crate::compose::control(ctx, app, action).await;
    }
    validate_name(&app.name)?;
    let Some(container) = app.container.as_deref() else {
        return Err("app ainda não possui container; faça um deploy primeiro".into());
    };
    if !is_container_of(&app.name, container) {
        return Err("container registrado não pertence a este app".into());
    }
    match action {
        ContainerAction::Stop => {
            docker_output(ctx, &["stop", container]).await?;
            Ok(None)
        }
        ContainerAction::Start => {
            docker_output(ctx, &["start", container]).await?;
            inspect_live_upstream(ctx, container, app.port, app.upstream.as_deref()).await
        }
        ContainerAction::Restart => {
            docker_output(ctx, &["restart", container]).await?;
            inspect_live_upstream(ctx, container, app.port, app.upstream.as_deref()).await
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanupReport {
    pub ran: bool,
    pub disk_used_pct: Option<u8>,
    pub threshold_pct: Option<u8>,
    pub containers_pruned: String,
    pub images_pruned: String,
    pub builder_pruned: String,
}

pub(crate) fn parse_df_used_pct(output: &str) -> Option<u8> {
    let line = output.lines().nth(1)?;
    line.split_whitespace().find_map(|tok| tok.strip_suffix('%').and_then(|n| n.parse::<u8>().ok()))
}

async fn disk_used_pct(path: &Path) -> Option<u8> {
    let out = Command::new("df").arg("-P").arg(path).stdin(Stdio::null()).output().await.ok()?;
    if !out.status.success() {
        return None;
    }
    parse_df_used_pct(&String::from_utf8_lossy(&out.stdout))
}

/// Remove containers órfãos do cais, imagens sem uso e cache do BuildKit quando o disco
/// atinge `disk_threshold_pct` ou quando `force == true`.
pub async fn docker_cleanup(ctx: &Ctx, disk_threshold_pct: Option<u8>, force: bool) -> Result<CleanupReport, String> {
    let used = disk_used_pct(&ctx.data_dir).await;
    let should_run = force
        || match (used, disk_threshold_pct) {
            (Some(u), Some(t)) => u >= t,
            (None, Some(_)) => true,
            _ => false,
        };
    if !should_run {
        return Ok(CleanupReport {
            ran: false,
            disk_used_pct: used,
            threshold_pct: disk_threshold_pct,
            containers_pruned: String::new(),
            images_pruned: String::new(),
            builder_pruned: String::new(),
        });
    }
    let containers_pruned = docker_output(ctx, &["container", "prune", "-f", "--filter", "label=cais.app"]).await?;
    let images_pruned = docker_output(ctx, &["image", "prune", "-f"]).await?;
    let builder_pruned = docker_output(ctx, &["builder", "prune", "-f"]).await?;
    Ok(CleanupReport {
        ran: true,
        disk_used_pct: used,
        threshold_pct: disk_threshold_pct,
        containers_pruned: containers_pruned.trim().to_string(),
        images_pruned: images_pruned.trim().to_string(),
        builder_pruned: builder_pruned.trim().to_string(),
    })
}

/// Ao iniciar: desfaz deploys interrompidos antes da troca e finaliza limpeza dos que já estavam live.
pub async fn recover_interrupted(ctx: &Ctx, interrupted: &InterruptedRecovery) {
    for &(dep, app_id) in &interrupted.failed {
        let _ = tokio::fs::remove_file(ctx.data_dir.join(format!("env-{dep}"))).await;
        let _ = tokio::fs::remove_file(ctx.data_dir.join(format!("env-build-{dep}"))).await;
        let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("builds").join(dep.to_string())).await;
        let Ok(Some(app)) = ctx.db.app(app_id) else {
            let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("secrets").join(dep.to_string())).await;
            continue;
        };
        let new = container_name(&app.name, dep);
        if validate_name(&app.name).is_err() || app.container.as_deref() == Some(new.as_str()) {
            continue;
        }
        let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("secrets").join(dep.to_string())).await;
        let _ = docker_output(ctx, &["rm", "-f", &new]).await;
        if let Some(live) = app.container.filter(|c| is_container_of(&app.name, c)) {
            let _ = docker_output(ctx, &["start", &live]).await;
            log!("cais: deploy {dep} interrompido: removi {new} e religuei {live}");
        }
    }

    for &(dep, app_id) in &interrupted.needs_cleanup {
        let _ = tokio::fs::remove_file(ctx.data_dir.join(format!("env-{dep}"))).await;
        let _ = tokio::fs::remove_file(ctx.data_dir.join(format!("env-build-{dep}"))).await;
        let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("builds").join(dep.to_string())).await;
        let Ok(Some(app)) = ctx.db.app(app_id) else { continue };
        if validate_name(&app.name).is_err() {
            continue;
        }
        let live = app.container.as_deref().unwrap_or("");
        let Ok(containers) = app_containers(ctx, &app.name, true).await else { continue };
        for old in containers.into_iter().filter(|c| c != live) {
            let old_image = docker_output(ctx, &["inspect", "-f", "{{.Image}}", &old]).await;
            let _ = docker_output(ctx, &["stop", &old]).await;
            let _ = docker_output(ctx, &["rm", "-f", &old]).await;
            if let Ok(id) = old_image {
                let _ = docker_output(ctx, &["rmi", id.trim()]).await;
            }
            if let Some(old_dep) = container_dep_id(&app.name, &old) {
                let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("secrets").join(old_dep)).await;
            }
        }
        log!("cais: deploy {dep} concluído antes do reinício: limpeza de containers antigos finalizada");
    }
}

struct CancelGuard {
    map: Arc<Mutex<HashMap<i64, watch::Sender<bool>>>>,
    id: i64,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.id);
    }
}

async fn finalize_deployment(db: &Db, dep_id: i64, result: &Result<(), String>, cancelled: bool) {
    if let Err(e) = result {
        db.log(dep_id, &format!("ERRO: {e}"));
    }
    if result.is_err() && cancelled {
        let msg = result.as_ref().err().map(String::as_str).unwrap_or("deploy cancelado pelo usuário");
        while let Err(e) = db.finish_cancelled(dep_id, msg) {
            log!("cais: não consegui gravar o cancelamento do deploy {dep_id}: {e}; tentando de novo");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    } else {
        let error = result.as_ref().err().map(String::as_str);
        while let Err(e) = db.finish(dep_id, error) {
            log!("cais: não consegui gravar o resultado do deploy {dep_id}: {e}; tentando de novo");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

/// Worker da fila: múltiplos workers rodam em paralelo sem disputar o mesmo app.
pub async fn worker(ctx: Ctx) {
    loop {
        if *ctx.shutdown.borrow() {
            return;
        }
        match ctx.db.claim_next() {
            Ok(Some(d)) => {
                let (cancel_tx, cancel_rx) = watch::channel(false);
                ctx.cancellations.lock().unwrap_or_else(|e| e.into_inner()).insert(d.id, cancel_tx);
                let _guard = CancelGuard { map: Arc::clone(&ctx.cancellations), id: d.id };

                let (result, app_name) = match ctx.db.app(d.app_id) {
                    Ok(Some(app)) if d.kind == "destroy" => {
                        let name = app.name.clone();
                        let mut tries = 0;
                        let r = loop {
                            match destroy(&ctx, d.id, &app).await {
                                Err(e) if tries < 5 => {
                                    tries += 1;
                                    ctx.db.log(
                                        d.id,
                                        &format!(
                                            "remoção falhou ({e}); tentativa {tries} de 5 em {} s",
                                            DESTROY_RETRY.as_secs()
                                        ),
                                    );
                                    tokio::time::sleep(DESTROY_RETRY).await;
                                }
                                Err(e) => {
                                    log!(
                                        "cais: a REMOÇÃO do app {} falhou de vez: {e}. Os containers podem continuar de pé; repita o DELETE /api/apps/{}",
                                        app.name,
                                        app.id
                                    );
                                    break Err(e);
                                }
                                ok => break ok,
                            }
                        };
                        (r, Some(name))
                    }
                    Ok(Some(app)) => {
                        let name = app.name.clone();
                        (deploy(&ctx, d.id, &app, d.fence_token, cancel_rx.clone()).await, Some(name))
                    }
                    Ok(None) => (Err("o app foi removido".to_string()), None),
                    Err(e) => (Err(e.to_string()), None),
                };
                let cancelled = *cancel_rx.borrow();
                finalize_deployment(&ctx.db, d.id, &result, cancelled).await;
                let _ = ctx.db.prune_logs(d.app_id);
                if d.kind == "deploy"
                    && let Some(ref name) = app_name
                {
                    notify_pr_preview_result(&ctx.db, d.app_id, result.is_ok()).await;
                    if !cancelled {
                        notify_production_status(&ctx.db, d.id, d.app_id, result.is_ok()).await;
                    }
                    match &result {
                        Ok(()) => {
                            crate::scheduler::dispatch_event(
                                &ctx.db,
                                &ctx.notify_throttle,
                                "deploy_succeeded",
                                &format!("Deploy #{}, {name} concluído", d.id),
                                "Aplicação publicada com sucesso.",
                                Some(name),
                                "info",
                            )
                            .await;
                        }
                        Err(e) if !cancelled => {
                            crate::scheduler::dispatch_event(
                                &ctx.db,
                                &ctx.notify_throttle,
                                "deploy_failed",
                                &format!("Deploy #{}, {name} falhou", d.id),
                                e,
                                Some(name),
                                "critical",
                            )
                            .await;
                        }
                        _ => {}
                    }
                }
            }
            Ok(None) => {
                let mut shutdown = ctx.shutdown.clone();
                tokio::select! {
                    _ = tokio::time::timeout(Duration::from_secs(5), ctx.wake.notified()) => {}
                    _ = wait_true(&mut shutdown) => return,
                }
            }
            Err(e) => {
                log!("cais: erro lendo a fila: {e}");
                let mut shutdown = ctx.shutdown.clone();
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    _ = wait_true(&mut shutdown) => return,
                }
            }
        }
    }
}

/// Destino do status de produção: commit publicado, repositório e GitHub App do app.
struct CommitStatusTarget {
    app_name: String,
    repo: String,
    sha: String,
    url: Option<String>,
    github_app: crate::db::GithubAppRow,
    installation_id: i64,
}

/// None quando não há o que marcar: sem GitHub App instalado, sem commit ou preview de PR (tem status próprio).
fn commit_status_target(db: &Db, dep_id: i64, app_id: i64) -> rusqlite::Result<Option<CommitStatusTarget>> {
    if db.pr_preview_by_preview_app(app_id)?.is_some() {
        return Ok(None);
    }
    let Some(app) = db.app(app_id)? else { return Ok(None) };
    let Some(sha) = db.deployment(dep_id)?.and_then(|d| d.commit_sha) else { return Ok(None) };
    let Some(repo) = crate::hook::repo_of_git_url(&app.source) else { return Ok(None) };
    let Some(gh_id) = app.github_app_id else { return Ok(None) };
    let Some(github_app) = db.github_app(gh_id)? else { return Ok(None) };
    let Some(installation_id) = github_app.installation_id else { return Ok(None) };
    let domain = match app.domain {
        Some(d) => Some(d),
        None => db.app_domains(app_id)?.into_iter().next().map(|d| d.domain),
    };
    let url = domain.map(|d| format!("https://{d}"));
    Ok(Some(CommitStatusTarget { app_name: app.name, repo, sha, url, github_app, installation_id }))
}

/// Marca o commit no GitHub com o resultado do deploy de produção. Falha aqui não muda o deploy: vai para o log dele.
async fn notify_production_status(db: &Db, dep_id: i64, app_id: i64, succeeded: bool) {
    let sent = async {
        let Some(t) = commit_status_target(db, dep_id, app_id).map_err(|e| e.to_string())? else { return Ok(()) };
        let gh = &t.github_app;
        let (tok, _) =
            crate::integrations::github_app::create_installation_token(gh.app_id, &gh.pem, t.installation_id, None)
                .await?;
        let (state, desc) =
            if succeeded { ("success", "Publicado no Cais") } else { ("failure", "Deploy no Cais falhou") };
        crate::integrations::github_app::post_commit_status(
            tok.expose(),
            &t.repo,
            &t.sha,
            state,
            t.url.as_deref(),
            desc,
            &format!("cais/{}", t.app_name),
            None,
        )
        .await
    };
    if let Err::<(), String>(e) = sent.await {
        db.log(dep_id, &format!("[cais] status do commit no GitHub não enviado: {e}"));
    }
}

async fn notify_pr_preview_result(db: &Db, preview_app_id: i64, succeeded: bool) {
    let Ok(Some(prev)) = db.pr_preview_by_preview_app(preview_app_id) else { return };
    let status_label = if succeeded { "running" } else { "failed" };
    let _ = db.upsert_pr_preview(
        prev.app_id,
        prev.pr_number,
        &prev.branch,
        &prev.sha,
        prev.from_fork,
        prev.subdomain.as_deref(),
        prev.cf_record_id.as_deref(),
        prev.preview_app_id,
        status_label,
    );
    let Ok(Some(parent)) = db.app(prev.app_id) else { return };
    let Some(gh_id) = parent.github_app_id else { return };
    let Ok(Some(gh)) = db.github_app(gh_id) else { return };
    let Some(inst_id) = gh.installation_id else { return };
    let Some(repo) = crate::hook::repo_of_git_url(&parent.source) else { return };
    let Ok((tok, _)) =
        crate::integrations::github_app::create_installation_token(gh.app_id, &gh.pem, inst_id, None).await
    else {
        return;
    };
    let preview_url = prev.subdomain.as_deref().map(|s| format!("https://{s}"));
    let (gh_state, desc) = if succeeded {
        ("success", "Preview Cais publicado com sucesso")
    } else {
        ("failure", "Deploy do preview Cais falhou")
    };
    let _ = crate::integrations::github_app::post_commit_status(
        tok.expose(),
        &repo,
        &prev.sha,
        gh_state,
        preview_url.as_deref(),
        desc,
        "cais/preview",
        None,
    )
    .await;
    if succeeded && let Some(ref url) = preview_url {
        let body = format!(
            "{}\n**Cais Preview PR #{}** ({}): [{}]({}) — commit `{}`",
            crate::integrations::github_app::PR_COMMENT_MARKER,
            prev.pr_number,
            prev.branch,
            url,
            url,
            prev.sha.chars().take(7).collect::<String>()
        );
        let _ =
            crate::integrations::github_app::upsert_pr_comment(tok.expose(), &repo, prev.pr_number as u64, &body, None)
                .await;
    }
}

/// Processa um evento `secret.updated` do KeyHybrid SSE disparando rolling deploy em apps `pull`.
pub(crate) fn handle_keyhybrid_rotation_event(
    ctx: &Ctx,
    provider_id: i64,
    ev: &crate::secrets::RotationEvent,
) -> usize {
    if ev.event != "secret.updated" {
        return 0;
    }
    let Ok(apps) = ctx.db.apps() else { return 0 };
    let mut triggered = 0usize;
    for app in apps {
        if app.secret_provider_id == Some(provider_id)
            && app.secret_mode == "pull"
            && (app.secret_namespace.as_deref().unwrap_or("").is_empty()
                || app.secret_namespace.as_deref() == Some(ev.namespace.as_str()))
            && ctx.db.enqueue(app.id, None).is_ok()
        {
            triggered += 1;
        }
    }
    if triggered > 0 {
        ctx.wake.notify_waiters();
    }
    triggered
}

/// Loop em background ouvindo SSE `secret.updated` de provedores KeyHybrid habilitados.
pub async fn watch_keyhybrid_rotations(ctx: Ctx) {
    let mut active: HashMap<i64, (String, tokio::task::AbortHandle)> = HashMap::new();
    let mut shutdown = ctx.shutdown.clone();
    loop {
        if *shutdown.borrow() {
            break;
        }
        if let Ok(providers) = ctx.db.secret_providers() {
            let mut desired = HashMap::new();
            for p in providers {
                if p.enabled && p.kind == "keyhybrid" {
                    desired.insert(p.id, p.config_json);
                }
            }
            active.retain(|id, (cfg, handle)| {
                let keep = desired.get(id) == Some(cfg);
                if !keep {
                    handle.abort();
                }
                keep
            });
            for (id, cfg_json) in desired {
                if active.contains_key(&id) {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&cfg_json) else { continue };
                let ep = val.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
                let tok = val.get("token").and_then(|v| v.as_str()).unwrap_or("");
                let ca = val.get("ca_pem").and_then(|v| v.as_str());
                let proxy_base = val.get("container_proxy_base").and_then(|v| v.as_str());
                let Ok(kh) = crate::secrets::KeyHybridProvider::new(&id.to_string(), ep, tok, ca, proxy_base) else {
                    continue;
                };
                let c = ctx.clone();
                let handle = tokio::spawn(async move {
                    let mut task_shutdown = c.shutdown.clone();
                    loop {
                        if *task_shutdown.borrow() {
                            break;
                        }
                        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
                        let kh_c = kh.clone();
                        let watch_fut = kh_c.watch_rotation(None, tx);
                        tokio::pin!(watch_fut);
                        loop {
                            tokio::select! {
                                _ = wait_true(&mut task_shutdown) => return,
                                Some(ev) = rx.recv() => {
                                    let n = handle_keyhybrid_rotation_event(&c, id, &ev);
                                    if n > 0 {
                                        log!("cais: rotação SSE KeyHybrid ({}/{}) disparou {n} redeploy(s)", ev.namespace, ev.alias);
                                    }
                                }
                                res = &mut watch_fut => {
                                    if let Err(e) = res {
                                        log!("cais: SSE KeyHybrid #{id} desconectado ({e}); reconectando em 5s");
                                    }
                                    break;
                                }
                            }
                        }
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                            _ = wait_true(&mut task_shutdown) => return,
                        }
                    }
                })
                .abort_handle();
                active.insert(id, (cfg_json, handle));
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(10)) => {}
            _ = wait_true(&mut shutdown) => break,
        }
    }
    for (_, (_, handle)) in active {
        handle.abort();
    }
}

/// Inicia `count` workers concorrentes (entre 1 e 16) até o sinal de shutdown.
pub async fn workers(ctx: Ctx, count: usize) {
    let n = count.clamp(1, 16);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..n {
        set.spawn(worker(ctx.clone()));
    }
    while set.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(host_port: Option<u16>) -> App {
        App {
            id: 1,
            name: "site".into(),
            source_kind: "image".into(),
            source: "nginx:1.27".into(),
            git_ref: None,
            port: Some(80),
            host_port,
            env: BTreeMap::from([("TOKEN".to_string(), "segredo".to_string())]),
            container: None,
            domain: None,
            upstream: None,
            git_token: None,
            auto_deploy: false,
            build_env: BTreeMap::new(),
            build_secrets: BTreeMap::new(),
            health_path: "/".into(),
            health_timeout_secs: 60,
            health_status_max: 399,
            drain_secs: 5,
            memory_mb: None,
            cpus: None,
            pids_limit: 256,
            live_fence: 0,
            environment_id: Some(1),
            build_pack: "auto".into(),
            base_directory: None,
            publish_directory: None,
            watch_paths: vec![],
            pre_deploy_cmd: None,
            post_deploy_cmd: None,
            disable_build_cache: false,
            images_to_keep: 5,
            compose_yaml: None,
            registry_id: None,
            secret_provider_id: None,
            secret_namespace: None,
            secret_mode: "native".into(),
            secret_offline_policy: "cache".into(),
            cf_zone_id: None,
            cf_tunnel_enabled: false,
            cf_access_enabled: false,
            cf_purge_on_deploy: true,
            github_app_id: None,
            pr_previews_enabled: false,
            node_id: None,
        }
    }

    #[test]
    fn status_de_producao_so_com_app_instalado_e_commit_e_nunca_em_preview() {
        use crate::db::{AppPatch, AppSpec, PatchField, test_spec};
        let db = Db::open(":memory:").unwrap();
        let gh =
            |inst| db.create_github_app(1, "cais", "cais", "pem", "wh", "cid", "cs", "https://g", inst).unwrap().id;
        let spec = |name| AppSpec {
            source_kind: "git",
            source: "https://github.com/dono/repo",
            domain: Some("app.exemplo.com"),
            ..test_spec(name)
        };
        let app = db.upsert_app(&spec("app")).unwrap();
        let dep = db.enqueue(app.id, Some("abc123")).unwrap();
        assert!(commit_status_target(&db, dep, app.id).unwrap().is_none(), "sem GitHub App");

        let liga = |id| {
            let patch = AppPatch { github_app_id: PatchField::Value(id), ..Default::default() };
            db.patch_app_checked(app.id, &patch, |_| Ok(())).unwrap();
        };
        liga(gh(Some(99)));
        let t = commit_status_target(&db, dep, app.id).unwrap().expect("deve marcar o commit");
        assert_eq!((t.repo.as_str(), t.sha.as_str(), t.installation_id), ("dono/repo", "abc123", 99));
        assert_eq!(t.url.as_deref(), Some("https://app.exemplo.com"));

        let pai = db.upsert_app(&test_spec("pai")).unwrap();
        db.upsert_pr_preview(pai.id, 7, "b", "abc123", false, None, None, Some(app.id), "running").unwrap();
        assert!(commit_status_target(&db, dep, app.id).unwrap().is_none(), "preview tem status próprio");
    }

    #[test]
    fn ports_rotate_within_the_range_and_wrap() {
        let db = Db::open(":memory:").unwrap();
        assert_eq!(db.claim_next_port(PORT_FIRST, PORT_LAST).unwrap(), PORT_FIRST);
        assert_eq!(db.claim_next_port(PORT_FIRST, PORT_LAST).unwrap(), PORT_FIRST + 1);
        db.set_setting("next_port", &PORT_LAST.to_string()).unwrap();
        assert_eq!(db.claim_next_port(PORT_FIRST, PORT_LAST).unwrap(), PORT_LAST);
        assert_eq!(db.claim_next_port(PORT_FIRST, PORT_LAST).unwrap(), PORT_FIRST);
        db.set_setting("next_port", "80").unwrap();
        assert_eq!(db.claim_next_port(PORT_FIRST, PORT_LAST).unwrap(), PORT_FIRST);
        let other = db.upsert_app(&crate::db::test_spec("outro")).unwrap();
        db.set_app_live(other.id, "cais-outro-1", Some(&format!("127.0.0.1:{}", PORT_FIRST + 1))).unwrap();
        assert_eq!(db.claim_next_port(PORT_FIRST, PORT_LAST).unwrap(), PORT_FIRST + 2);
    }

    #[tokio::test]
    async fn pump_returns_the_daemon_error_not_just_the_help_line() {
        let db = Db::open(":memory:").unwrap();
        let app = db.upsert_app(&crate::db::test_spec("a")).unwrap();
        let dep = db.enqueue(app.id, None).unwrap();
        let stderr = b"docker: Error response from daemon: failed to set up container networking: driver failed programming external connectivity on endpoint cais-a-1: Bind for 127.0.0.1:20000 failed: port is already allocated\n\nRun 'docker run --help' for more information\n";
        let scrubber = SecretScrubber::new([]);
        assert!(is_port_conflict(&pump(stderr.as_slice(), &db, dep, &scrubber).await));
    }

    #[test]
    fn recognizes_docker_port_conflicts_and_old_versions() {
        assert!(is_port_conflict(
            "docker run terminou com exit status: 125: Bind for 127.0.0.1:20001 failed: port is already allocated"
        ));
        assert!(is_port_conflict("failed to bind host port 127.0.0.1:20001/tcp: address already in use"));
        assert!(!is_port_conflict("Conflict. The container name \"/cais-x-1\" is already in use by container"));
        for ok in ["28.0.0", "29.6.1\n", "30.0.0-rc1"] {
            assert!(loopback_publish_is_private(ok), "{ok}");
        }
        for old in ["27.5.1", "20.10.24", "", "abc"] {
            assert!(!loopback_publish_is_private(old), "{old}");
        }
    }

    fn vol(app_id: i64, name: &str, docker_name: &str) -> crate::db::AppVolume {
        crate::db::AppVolume {
            id: 1,
            app_id,
            name: name.into(),
            container_path: "/data".into(),
            read_only: false,
            created_at: String::new(),
            docker_name: docker_name.into(),
            exclusive: false,
            provisioned: false,
        }
    }

    #[test]
    fn nome_de_volume_nunca_vira_caminho_do_host_opcao_nem_nome_reservado() {
        for ok in ["dados", "uploads_2", "a.b", "Banco-1", &"a".repeat(64)] {
            validate_volume_name(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        let longo = "a".repeat(65);
        for bad in [
            "",
            "-v",
            "--privileged",
            "/etc",
            "/var/run/docker.sock",
            "../x",
            "./x",
            ".oculto",
            "a/b",
            "a:b",
            "a:/etc:rw",
            "a b",
            "a\nb",
            "$(id)",
            "a;b",
            "cais-db-pg",
            "cais-vol-2-dados",
            "CAIS-vol-2-dados",
            "Cais-x",
            longo.as_str(),
        ] {
            assert!(validate_volume_name(bad).is_err(), "aceitou {bad:?}");
        }
        // A referência usada no Docker aceita o prefixo do cais, mas nunca a forma perigosa.
        validate_docker_volume_ref("cais-vol-2-dados").unwrap();
        for bad in ["", "-v", "/etc", "a:b", "a/b", &"a".repeat(129)] {
            assert!(validate_docker_volume_ref(bad).is_err(), "aceitou {bad:?}");
        }
    }

    #[test]
    fn nome_no_docker_e_unico_por_app_mesmo_com_nomes_feitos_para_colidir() {
        // Escala: 2000 apps com os mesmos nomes, incluindo os que imitam o id de outro app.
        let nomes = ["dados", "1-dados", "2-dados", "12-dados", "1", "1-1"];
        let mut vistos = std::collections::HashSet::new();
        for app_id in 1..=2000i64 {
            for nome in nomes {
                validate_volume_name(nome).unwrap();
                let docker = docker_volume_name(app_id, nome);
                validate_docker_volume_ref(&docker).unwrap();
                assert!(vistos.insert(docker.clone()), "colisão em {docker}");
            }
        }
        assert_eq!(vistos.len(), 2000 * nomes.len());
        assert_ne!(docker_volume_name(1, "2-dados"), docker_volume_name(12, "dados"));
    }

    #[test]
    fn volume_legado_nao_alcanca_o_que_o_cais_gerencia_para_outro_dono() {
        let db = Db::open(":memory:").unwrap();
        let a = db.upsert_app(&crate::db::test_spec("db-main")).unwrap();
        let b = db.upsert_app(&crate::db::test_spec("blog")).unwrap();
        let do_blog = db.create_volume(b.id, "dados", "/data", false, false).unwrap().unwrap();
        let creds = crate::db::DatabaseCredentials {
            username: "u".into(),
            password: "p".into(),
            database: "d".into(),
            internal_host: "h".into(),
            internal_port: 5432,
        };
        db.create_database(None, "pg", "postgres", "16", false, "cais-db-pg-data", "rede", None, &creds).unwrap();

        assert!(volume_is_usable(&db, &do_blog) && !is_legacy_volume(&do_blog));
        // Legado comum: continua montando o volume de nome global que já tinha os dados.
        let legado = vol(a.id, "dados", "dados");
        assert!(is_legacy_volume(&legado) && volume_is_usable(&db, &legado));
        // Volume do template antigo num app chamado `db-main`: parece reservado, mas é dele.
        assert!(volume_is_usable(&db, &vol(a.id, "cais-db-main-vol-0", "cais-db-main-vol-0")));
        // Legado que aponta para o banco gerenciado ou para o volume isolado de outro app.
        for alvo in ["cais-db-pg-data", do_blog.docker_name.as_str()] {
            assert!(!volume_is_usable(&db, &vol(a.id, alvo, alvo)), "{alvo}");
        }
    }

    #[test]
    fn chown_so_recebe_usuario_simples_e_roda_sem_rede_sem_shell_e_sem_recursao() {
        for ok in ["node", "1000", "1000:1000", "node:node", "app_user", " nextjs\n"] {
            assert!(chown_target(ok).is_some(), "{ok:?}");
        }
        for bad in [
            "",
            "0",
            "root",
            "0:0",
            "root:root",
            "-R",
            "--reference=/etc/passwd",
            "node:-R",
            "node;id",
            "node id",
            "$(id)",
            "a:b:c",
            "node:",
            ":node",
            "../x",
        ] {
            assert_eq!(chown_target(bad), None, "{bad:?}");
        }

        let args = chown_volume_args("img:1", "cais-vol-1-dados", "node:node");
        let has = |a: &str, b: &str| args.windows(2).any(|w| w[0] == a && w[1] == b);
        assert!(has("--network", "none") && has("--cap-drop", "ALL") && has("--cap-add", "CHOWN"));
        assert!(has("--user", "0:0") && has("--entrypoint", "chown"));
        assert!(has("-v", "cais-vol-1-dados:/cais-volume"));
        assert!(args.iter().any(|a| a == "--security-opt=no-new-privileges"));
        assert!(!args.iter().any(|a| a == "-R" || a == "--recursive" || a == "sh" || a == "--privileged"));
        // Depois do `--` só vêm o dono e o ponto de montagem: nada ali é lido como opção.
        let sep = args.iter().rposition(|a| a == "--").unwrap();
        assert_eq!(args[sep + 1..], ["node:node".to_string(), "/cais-volume".to_string()]);
        assert_eq!(args[sep - 1], "img:1");
    }

    #[test]
    fn so_volume_gravavel_e_exclusivo_troca_o_deploy_para_parar_antes_de_subir() {
        let mk = |exclusive, read_only| crate::db::AppVolume { exclusive, read_only, ..vol(1, "d", "cais-vol-1-d") };
        let em = |v: Vec<crate::db::AppVolume>| ExtraMounts { mounts: vec![], volumes: v };
        assert!(em(vec![mk(false, false)]).exclusive_volume().is_none());
        assert!(em(vec![mk(true, true)]).exclusive_volume().is_none(), "só leitura não disputa escrita");
        assert!(em(vec![mk(false, false), mk(true, false)]).exclusive_volume().is_some());
    }

    /// Roda só com Docker de verdade: `CAIS_DOCKER_TESTS=1` ou no GitHub Actions.
    fn real_docker() -> bool {
        let wanted = std::env::var("CAIS_DOCKER_TESTS").is_ok_and(|v| v == "1")
            || std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true");
        wanted
            && std::process::Command::new("docker")
                .arg("info")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
    }

    /// Apaga o que o teste criou no Docker, passe ou falhe.
    struct DockerCleanup {
        containers: Vec<String>,
        volumes: Vec<String>,
        images: Vec<String>,
    }

    impl Drop for DockerCleanup {
        fn drop(&mut self) {
            let run = |args: &[&str]| {
                let _ = std::process::Command::new("docker")
                    .args(args)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            };
            for c in &self.containers {
                run(&["rm", "-f", c]);
            }
            for v in &self.volumes {
                run(&["volume", "rm", v]);
            }
            for i in &self.images {
                run(&["rmi", i]);
            }
        }
    }

    #[tokio::test]
    async fn docker_real_volume_isolado_gravavel_sem_root_e_backup_consistente_ida_e_volta() {
        if !real_docker() {
            eprintln!("pulado: sem Docker (defina CAIS_DOCKER_TESTS=1)");
            return;
        }
        use std::io::Write;
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let tag = format!("{}{}", std::process::id(), nanos % 1_000_000);
        let dir = std::env::temp_dir().join(format!("cais-vol-it-{tag}"));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(":memory:").unwrap();
        let (ctx, _tx) = test_ctx(db.clone(), dir.clone());
        let app_a = db.upsert_app(&crate::db::test_spec(&format!("vola{tag}"))).unwrap();
        let app_b = db.upsert_app(&crate::db::test_spec(&format!("volb{tag}"))).unwrap();
        // Nome único por execução: o teste nunca toca um volume que já existia na máquina.
        let nome = format!("it{tag}");
        let va = db.create_volume(app_a.id, &nome, "/data", false, true).unwrap().unwrap();
        let vb = db.create_volume(app_b.id, &nome, "/data", false, false).unwrap().unwrap();
        assert_ne!(va.docker_name, vb.docker_name, "mesmo nome em dois apps = dois volumes");

        let image = format!("cais-it-{tag}");
        let container = format!("cais-it-run-{tag}");
        let _cleanup = DockerCleanup {
            containers: vec![container.clone()],
            volumes: vec![va.docker_name.clone(), vb.docker_name.clone()],
            images: vec![image.clone()],
        };

        // Imagem que roda sem root, como os Dockerfiles gerados pelo cais.
        let mut build = std::process::Command::new("docker")
            .args(["build", "-q", "-t", &image, "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        build.stdin.take().unwrap().write_all(b"FROM alpine:3.20\nRUN adduser -D -u 1234 app\nUSER app\n").unwrap();
        assert!(build.wait().unwrap().success(), "docker build falhou");

        ensure_docker_volume(&ctx, &app_a, &va).await.unwrap();
        ensure_docker_volume(&ctx, &app_b, &vb).await.unwrap();
        // Segundo deploy do mesmo vínculo: o volume já é dele.
        let va = db.volume(va.id).unwrap().unwrap();
        assert!(va.provisioned);
        ensure_docker_volume(&ctx, &app_a, &va).await.unwrap();
        // App apagado e recriado (mesmo id, mesmo nome): o vínculo novo não herda o volume
        // que sobrou; o deploy falha até alguém apagar o órfão.
        let recriado = crate::db::AppVolume { provisioned: false, ..va.clone() };
        let err = ensure_docker_volume(&ctx, &app_a, &recriado).await.unwrap_err();
        assert!(err.contains("Volumes sem app"), "{err}");
        // Docker sem resposta: sem saber se o volume existe, o vínculo não vira "deste app".
        let mut sem_docker = ctx.clone();
        sem_docker.docker = "/bin/false".into();
        let novo = db.create_volume(app_b.id, "outro", "/outro", false, false).unwrap().unwrap();
        assert!(ensure_docker_volume(&sem_docker, &app_b, &novo).await.is_err());
        assert!(!db.volume(novo.id).unwrap().unwrap().provisioned);
        let label =
            docker_output(&ctx, &["volume", "inspect", "-f", "{{index .Labels \"cais.app\"}}", &va.docker_name])
                .await
                .unwrap();
        assert_eq!(label.trim(), app_a.name);

        let mount_a = format!("{}:/data", va.docker_name);
        let mount_b = format!("{}:/data", vb.docker_name);
        // O problema que o chown resolve: volume novo é do root e o app sem root não grava.
        assert!(
            docker_output(&ctx, &["run", "--rm", "-v", &mount_a, &image, "touch", "/data/x"]).await.is_err(),
            "volume novo já era gravável sem root"
        );
        let dep = db.enqueue(app_a.id, None).unwrap();
        ensure_volume_ownership(&ctx, dep, &image, std::slice::from_ref(&va)).await;
        let quem = docker_output(
            &ctx,
            &["run", "--rm", "-v", &mount_a, &image, "sh", "-c", "echo segredo-a > /data/x.db && id -u"],
        )
        .await
        .expect("app sem root deve gravar no volume depois do chown");
        assert_eq!(quem.trim(), "1234");

        // Isolamento: o outro app, com o mesmo nome de volume, não enxerga o arquivo.
        let outro =
            docker_output(&ctx, &["run", "--rm", "-v", &mount_b, "alpine:3.20", "ls", "-A", "/data"]).await.unwrap();
        assert_eq!(outro.trim(), "", "volume do app B veio com dado do app A");

        // Backup com o app no ar: congela, copia, descongela.
        docker_output(&ctx, &["run", "-d", "--name", &container, "-v", &mount_a, &image, "sleep", "300"])
            .await
            .unwrap();
        let tgz = dir.join("vol.tar.gz");
        crate::backups::dump_volume(&ctx, &va.docker_name, &tgz).await.unwrap();
        assert!(std::fs::metadata(&tgz).unwrap().len() > 0);
        let estado =
            docker_output(&ctx, &["inspect", "-f", "{{.State.Running}} {{.State.Paused}}", &container]).await.unwrap();
        assert_eq!(estado.trim(), "true false", "o app tem de voltar a rodar depois do backup");
        let sobras = std::fs::read_dir(dir.join("paused")).map(|d| d.count()).unwrap_or(0);
        assert_eq!(sobras, 0, "marcador de pausa esquecido");

        // Estraga o dado, restaura e confere conteúdo e dono.
        docker_output(&ctx, &["rm", "-f", &container]).await.unwrap();
        docker_output(&ctx, &["run", "--rm", "-v", &mount_a, "alpine:3.20", "sh", "-c", "echo lixo > /data/x.db"])
            .await
            .unwrap();
        crate::backups::untar_volume(&ctx, &va.docker_name, &tgz).await.unwrap();
        let volta = docker_output(
            &ctx,
            &["run", "--rm", "-v", &mount_a, &image, "sh", "-c", "cat /data/x.db && touch /data/depois"],
        )
        .await
        .expect("depois de restaurar o app sem root continua lendo e gravando");
        assert_eq!(volta.trim(), "segredo-a");

        // Troca interrompida no meio (cais ou servidor caiu): o conteúdo antigo ficou em
        // `.cais-old` e parte do novo já estava no lugar. A restauração seguinte devolve o antigo
        // antes de começar; como o arquivo desta é ruim, o volume termina como era antes de tudo.
        let meio = "rm -rf /data/* && mkdir /data/.cais-old && echo antigo > /data/.cais-old/x.db && echo novo > /data/meio && : > /data/.cais-swap";
        docker_output(&ctx, &["run", "--rm", "-v", &mount_a, "alpine:3.20", "sh", "-c", meio]).await.unwrap();
        let ruim = dir.join("ruim.tar.gz");
        std::fs::write(&ruim, b"nao e gzip").unwrap();
        assert!(crate::backups::untar_volume(&ctx, &va.docker_name, &ruim).await.is_err());
        let depois = docker_output(
            &ctx,
            &["run", "--rm", "-v", &mount_a, "alpine:3.20", "sh", "-c", "ls -A /data && cat /data/x.db"],
        )
        .await
        .unwrap();
        assert_eq!(depois.split_whitespace().collect::<Vec<_>>(), ["x.db", "antigo"], "{depois}");
        // Queda ainda antes, com o antigo pela metade em `.cais-old` e sem a marca de que o novo
        // começou a entrar: o que ficou na raiz é dado antigo e não pode ser apagado na volta.
        let cedo = "mkdir /data/.cais-old && mv /data/x.db /data/.cais-old/ && echo resto > /data/y.db";
        docker_output(&ctx, &["run", "--rm", "-v", &mount_a, "alpine:3.20", "sh", "-c", cedo]).await.unwrap();
        assert!(crate::backups::untar_volume(&ctx, &va.docker_name, &ruim).await.is_err());
        let depois =
            docker_output(&ctx, &["run", "--rm", "-v", &mount_a, "alpine:3.20", "sh", "-c", "ls -A /data | sort"])
                .await
                .unwrap();
        assert_eq!(depois.split_whitespace().collect::<Vec<_>>(), ["x.db", "y.db"], "{depois}");

        // Os dois volumes carregam a marca usada para achar órfãos.
        let filtro = format!("label={VOLUME_LABEL}");
        let lista = docker_output(&ctx, &["volume", "ls", "--filter", &filtro, "--format", "{{.Name}}"]).await.unwrap();
        assert!(lista.lines().any(|l| l == va.docker_name) && lista.lines().any(|l| l == vb.docker_name));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Remove os containers do app piloto (pela etiqueta) e o volume dele.
    struct PilotCleanup {
        app: String,
        volume: String,
    }

    impl Drop for PilotCleanup {
        fn drop(&mut self) {
            let filter = format!("label=cais.app={}", self.app);
            let ids = std::process::Command::new("docker")
                .args(["ps", "-aq", "--filter", &filter])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            for id in ids.split_whitespace() {
                let _ = std::process::Command::new("docker").args(["rm", "-f", id]).output();
            }
            let _ = std::process::Command::new("docker").args(["volume", "rm", &self.volume]).output();
        }
    }

    /// App piloto pelo caminho inteiro do deploy: imagem pública que roda sem root, volume
    /// exclusivo, dois deploys e um rollback. O dado gravado pelo app tem de atravessar tudo.
    #[tokio::test]
    async fn docker_real_app_piloto_mantem_os_dados_entre_deploys_e_no_rollback() {
        if !real_docker() {
            eprintln!("pulado: sem Docker (defina CAIS_DOCKER_TESTS=1)");
            return;
        }
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let tag = format!("{}{}", std::process::id(), nanos % 1_000_000);
        let dir = std::env::temp_dir().join(format!("cais-piloto-{tag}"));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(":memory:").unwrap();
        let (ctx, _tx) = test_ctx(db.clone(), dir.clone());
        let name = format!("piloto{tag}");
        let spec = crate::db::AppSpec {
            source: "nginxinc/nginx-unprivileged:1.27-alpine",
            port: Some(8080),
            drain_secs: 0,
            ..crate::db::test_spec(&name)
        };
        let app_id = db.upsert_app(&spec).unwrap().id;
        let vol = db.create_volume(app_id, "dados", "/data", false, true).unwrap().unwrap();
        let _cleanup = PilotCleanup { app: name.clone(), volume: vol.docker_name.clone() };

        // Um deploy como o worker faz: tira da fila, executa e fecha.
        let run_deploy = || async {
            let dep_id = db.enqueue(app_id, None).unwrap();
            let claimed = db.claim_next().unwrap().expect("deploy na fila");
            assert_eq!(claimed.id, dep_id);
            let app = db.app(app_id).unwrap().unwrap();
            let (_cancel_tx, cancel_rx) = watch::channel(false);
            let res = deploy(&ctx, dep_id, &app, claimed.fence_token, cancel_rx).await;
            let log: Vec<String> = db.logs_after(dep_id, 0).unwrap().into_iter().map(|(_, l)| l).collect();
            db.finish(dep_id, res.as_ref().err().map(String::as_str)).unwrap();
            res.unwrap_or_else(|e| panic!("deploy falhou: {e}\n{}", log.join("\n")));
            (dep_id, db.app(app_id).unwrap().unwrap().container.expect("container no ar"), log.join("\n"))
        };
        let ctx_ref = &ctx;
        let running = |c: String| async move {
            docker_output(ctx_ref, &["inspect", "-f", "{{.State.Running}}", &c]).await.is_ok_and(|s| s.trim() == "true")
        };

        // Deploy 1: o app sobe sem root e grava no volume.
        let (dep1, c1, _) = run_deploy().await;
        let gravou = docker_output(&ctx, &["exec", &c1, "sh", "-c", "id -u && echo pedido-1 > /data/pedidos.db"]).await;
        let uid = gravou.expect("o app sem root tem de conseguir gravar no volume");
        assert_ne!(uid.trim(), "0", "o piloto deveria rodar sem root");

        // Deploy 2: o antigo para antes de o novo subir, e o dado continua lá.
        let (_dep2, c2, log2) = run_deploy().await;
        assert_ne!(c1, c2);
        assert!(log2.contains("volume exclusivo"), "o deploy não tratou o volume como exclusivo:\n{log2}");
        assert!(!running(c1.clone()).await, "o container antigo continuou rodando no mesmo volume");
        assert!(running(c2.clone()).await);
        let lido = docker_output(&ctx, &["exec", &c2, "cat", "/data/pedidos.db"]).await.unwrap();
        assert_eq!(lido.trim(), "pedido-1", "o dado sumiu no deploy");
        docker_output(&ctx, &["exec", &c2, "sh", "-c", "echo pedido-2 >> /data/pedidos.db"]).await.unwrap();

        // Rollback: volta a versão anterior do código, não a versão anterior dos dados.
        let c3 = rollback_to_deployment(&ctx, app_id, dep1).await.expect("rollback");
        assert!(running(c3.clone()).await && !running(c2.clone()).await);
        let lido = docker_output(&ctx, &["exec", &c3, "cat", "/data/pedidos.db"]).await.unwrap();
        assert_eq!(lido.trim(), "pedido-1\npedido-2", "o rollback perdeu dado");
        let app = db.app(app_id).unwrap().unwrap();
        assert_eq!(app.container.as_deref(), Some(c3.as_str()));
        assert!(app.upstream.is_some(), "o proxy precisa do endereço do container no ar");

        // Só um container do app montando o volume, do começo ao fim.
        let filtro = format!("volume={}", vol.docker_name);
        let usando = docker_output(&ctx, &["ps", "-q", "--filter", &filtro]).await.unwrap();
        assert_eq!(usando.lines().filter(|l| !l.trim().is_empty()).count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn domains() {
        validate_domain("app.exemplo.com.br").unwrap();
        for bad in ["https://app.com", "app.com:443", "App.com", "*.app.com", "localhost", "10.0.0.1", "a b.com", ""] {
            assert!(validate_domain(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_inputs_that_could_become_flags_or_commands() {
        for bad in ["", "-x", "Site", "a b", "a;b", "x-"] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
        for bad in ["", "-v", "--privileged", "nginx; rm -rf /", "a b", "$(id)"] {
            assert!(validate_image(bad).is_err(), "{bad}");
        }
        for bad in [
            "ext::sh -c id",
            "file:///etc",
            "ssh://-oProxyCommand=id/x",
            "https://",
            "https://-evil",
            "https://user:pw@host/repo",
            "https://host/repo?x=1",
            "--upload-pack=id",
        ] {
            assert!(validate_git_url(bad).is_err(), "{bad}");
        }
        for bad in ["", "-b", "a..b", "a b", "x;y", "HEAD", "refs/tags/", "a//b", "a.lock"] {
            assert!(validate_git_ref(bad).is_err(), "{bad}");
        }
        for bad in ["", "1A", "A=B", "A B", "A-B"] {
            assert!(validate_env(bad, "v").is_err(), "{bad}");
        }
        // Runtime env permite \n e \r (vira /run/secrets/), mas ainda recusa \0.
        validate_env("PEM_KEY", "linha1\nlinha2\r\nfim").unwrap();
        assert!(validate_env("A", "a\0b").is_err());
        for bad in ["a\nPATH=/x", "a\rb", "a\0b"] {
            assert!(validate_build_var("A", bad).is_err(), "{bad:?}");
        }
        for bad in ["", "health", "/a b", "/a\nb", "/a\x00b"] {
            assert!(validate_health_path(bad).is_err(), "{bad:?}");
        }
        validate_health_path("/healthz").unwrap();
        assert!(validate_resource_limits(0, 399, 5, None, None, 256).is_err());
        assert!(validate_resource_limits(60, 199, 5, None, None, 256).is_err());
        assert!(validate_resource_limits(60, 399, 5, Some(8), None, 256).is_err());
        assert!(validate_resource_limits(60, 399, 5, None, Some(0.0), 256).is_err());
        assert!(validate_resource_limits(60, 399, 5, None, Some(f64::NAN), 256).is_err());
        assert!(validate_resource_limits(60, 399, 5, None, None, 8).is_err());
        validate_resource_limits(30, 399, 5, Some(256), Some(1.5), 128).unwrap();
    }

    #[test]
    fn accepts_normal_inputs() {
        validate_name("agentes-server").unwrap();
        validate_image("ghcr.io/org/app:1.2").unwrap();
        validate_image("nginx@sha256:abc123").unwrap();
        validate_git_url("https://github.com/org/repo.git").unwrap();
        validate_git_ref("feature/x-1").unwrap();
        validate_git_ref("refs/tags/v1.2.3").unwrap();
        validate_env("NEXT_PUBLIC_URL", "https://x.y/?a=b c").unwrap();
        validate_env("PATH", "/app/bin:/usr/bin").unwrap();
    }

    #[test]
    fn run_args_include_hardening_cgroups_mounts_and_loopback_only() {
        let mut a = app(Some(8080));
        a.memory_mb = Some(512);
        a.cpus = Some(1.5);
        a.pids_limit = 128;
        let mounts = vec![("/abs/secrets/7/PEM".to_string(), "PEM".to_string())];
        let args = run_args(&a, "nginx:1.27", "cais-site-7", Some("/d/env-7"), &mounts, Some(8080), None);
        assert!(!args.iter().any(|x| x.contains("segredo") || x == "-e" || x == "TOKEN"));
        assert!(args.contains(&"--security-opt=no-new-privileges".to_string()));
        assert!(args.windows(2).any(|w| w == ["--ulimit", "core=0:0"]));
        assert!(args.windows(2).any(|w| w == ["--pids-limit", "128"]));
        assert!(args.windows(2).any(|w| w == ["--log-opt", "max-size=20m"]));
        assert!(args.windows(2).any(|w| w == ["--log-opt", "max-file=3"]));
        assert!(args.windows(2).any(|w| w == ["--memory", "512m"]));
        assert!(args.windows(2).any(|w| w == ["--cpus", "1.5"]));
        assert!(args.windows(2).any(|w| w == ["--env-file", "/d/env-7"]));
        assert!(args.windows(2).any(|w| w == ["-v", "/abs/secrets/7/PEM:/run/secrets/PEM:ro"]));
        assert!(args.windows(2).any(|w| w == ["-p", "127.0.0.1:8080:80"]));
        assert_eq!(args.last().unwrap(), "nginx:1.27");

        let bare = run_args(&app(None), "nginx:1.27", "c", None, &[], None, None);
        assert!(!bare.contains(&"-p".to_string()) && !bare.contains(&"--env-file".to_string()));
        assert!(!bare.contains(&"--memory".to_string()) && !bare.contains(&"--cpus".to_string()));
        assert!(bare.windows(2).any(|w| w == ["--pids-limit", "256"]));

        // Modo bridge (Docker < 28): usa --network cais-internal e NUNCA publica -p no host.
        let bridge = run_args(&app(None), "nginx:1.27", "cais-site-8", None, &[], None, Some(INTERNAL_NETWORK));
        assert!(bridge.windows(2).any(|w| w == ["--network", INTERNAL_NETWORK]));
        assert!(!bridge.contains(&"-p".to_string()));
    }

    #[test]
    fn resolves_network_mode_safely_and_extracts_expose_and_df() {
        assert_eq!(resolve_network_mode(None, "28.0.0").unwrap(), NetworkMode::Loopback);
        assert_eq!(resolve_network_mode(Some("auto"), "27.5.1").unwrap(), NetworkMode::Bridge);
        assert_eq!(resolve_network_mode(Some("bridge"), "29.0.0").unwrap(), NetworkMode::Bridge);
        assert!(resolve_network_mode(Some("loopback"), "27.5.1").is_err());
        assert!(resolve_network_mode(Some("host"), "28.0.0").is_err());

        assert_eq!(extract_dockerfile_expose("FROM node:24\n# EXPOSE 9999\nexpose 3000/tcp 8080\n"), Some(3000));
        assert_eq!(extract_dockerfile_expose("FROM node:24\nEXPOSE $PORT\nEXPOSE 8080/udp\n"), Some(8080));
        assert_eq!(extract_dockerfile_expose("FROM node:24\nCMD [\"node\",\"s.js\"]\n"), None);

        let df_out = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 720 280 72% /\n";
        assert_eq!(parse_df_used_pct(df_out), Some(72));

        // prepare_checkout extrai EXPOSE do Dockerfile do repo quando app.domain está definido.
        let dir = std::env::temp_dir().join(format!("cais-expose-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Dockerfile"), "FROM node:24-slim\nEXPOSE 4000/tcp\n").unwrap();
        let db = Db::open(":memory:").unwrap();
        let (ctx, _tx) = test_ctx(db, dir.clone());
        let mut a = app(None);
        a.port = None;
        a.domain = Some("a.exemplo.com".into());
        assert_eq!(prepare_checkout(&ctx, 1, &a, &dir).unwrap(), Some(4000));
        std::fs::write(dir.join("Dockerfile"), "FROM node:24-slim\nCMD [\"node\",\"s.js\"]\n").unwrap();
        assert_eq!(prepare_checkout(&ctx, 1, &a, &dir).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn prepare_runtime_env_splits_multiline_to_0444_files_and_injects_file_var() {
        let dir = std::env::temp_dir().join(format!("cais-secrets-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let env = BTreeMap::from([
            ("PORT_APP".to_string(), "3000".to_string()),
            ("CERT".to_string(), "-----BEGIN-----\nabc\n-----END-----".to_string()),
            ("OTHER".to_string(), "line1\r\nline2".to_string()),
            ("OTHER_FILE".to_string(), "/custom/other".to_string()),
        ]);
        let (single, mounts) = prepare_runtime_env(&dir, 42, &env).await.unwrap();
        assert_eq!(single.get("PORT_APP").map(String::as_str), Some("3000"));
        assert_eq!(single.get("CERT_FILE").map(String::as_str), Some("/run/secrets/CERT"));
        assert_eq!(single.get("OTHER_FILE").map(String::as_str), Some("/custom/other"));
        assert!(!single.contains_key("CERT") && !single.contains_key("OTHER"));
        assert_eq!(mounts.len(), 2);

        let cert_file = dir.join("secrets/42/CERT");
        assert_eq!(std::fs::read_to_string(&cert_file).unwrap(), "-----BEGIN-----\nabc\n-----END-----");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&cert_file).unwrap().permissions().mode() & 0o777, 0o444);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cancel_after_live_cutover_does_not_overwrite_succeeded_status() {
        let db = Db::open(":memory:").unwrap();
        let app = db.upsert_app(&crate::db::test_spec("cutover")).unwrap();
        let d_ok = db.enqueue(app.id, None).unwrap();
        db.claim_next().unwrap();
        // Mesmo que o canal de cancelamento seja sinalizado durante o drain pós-troca,
        // um resultado Ok(()) nunca deve virar 'cancelled'.
        finalize_deployment(&db, d_ok, &Ok(()), true).await;
        assert_eq!(db.deployment(d_ok).unwrap().unwrap().status, "succeeded");

        let d_cancel = db.enqueue(app.id, None).unwrap();
        db.claim_next().unwrap();
        finalize_deployment(&db, d_cancel, &Err("deploy cancelado pelo usuário".into()), true).await;
        assert_eq!(db.deployment(d_cancel).unwrap().unwrap().status, "cancelled");
    }

    #[tokio::test]
    async fn http_ready_handles_short_keepalive_response_and_custom_health_path() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let n = sock.read(&mut req_buf).await.unwrap();
            let req = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req.starts_with("GET /readyz HTTP/1.1\r\n"));
            // Resposta < 64 bytes e mantém conexão aberta (keep-alive): read_line não pode travar!
            sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let db = Db::open(":memory:").unwrap();
        let (ctx, _tx) = test_ctx(db, std::env::temp_dir());
        let mut a = app(Some(port));
        a.health_path = "/readyz".into();
        a.health_timeout_secs = 2;
        a.health_status_max = 299;
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        tokio::time::timeout(
            Duration::from_secs(2),
            http_ready_addr(
                &ctx,
                "c",
                SocketAddr::from(([127, 0, 0, 1], port)),
                "127.0.0.1",
                &a,
                &mut cancel_rx,
                false,
            ),
        )
        .await
        .expect("não deve travar em keep-alive")
        .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_container_restores_upstream_when_app_port_is_none() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cais-ctrl-portless-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Caso 1: loopback com app.port = None (Git app com porta detectada no build).
        let docker_loopback = dir.join("docker-lb");
        std::fs::write(
            &docker_loopback,
            "#!/bin/sh\ncase \"$1\" in\n  start|restart) exit 0 ;;\n  inspect)\n    case \"$3\" in\n      *Networks*) exit 1 ;;\n      *NetworkSettings.Ports*) echo \"20011 \" ;;\n      *) exit 1 ;;\n    esac\n    ;;\n  *) exit 1 ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&docker_loopback, std::fs::Permissions::from_mode(0o755)).unwrap();

        let db = Db::open(":memory:").unwrap();
        let (mut ctx, _tx) = test_ctx(db, dir.clone());
        ctx.docker = docker_loopback.to_string_lossy().into_owned();
        let mut a = app(None);
        a.port = None;
        a.container = Some("cais-site-1".into());
        a.upstream = Some("127.0.0.1:20011".into());
        assert_eq!(
            control_container(&ctx, &a, ContainerAction::Start).await.unwrap().as_deref(),
            Some("127.0.0.1:20011")
        );
        assert_eq!(
            control_container(&ctx, &a, ContainerAction::Restart).await.unwrap().as_deref(),
            Some("127.0.0.1:20011")
        );

        // Caso 2: bridge IPv6 com app.port = None via ExposedPorts e fallback para upstream anterior.
        let docker_bridge_v6 = dir.join("docker-v6");
        std::fs::write(
            &docker_bridge_v6,
            "#!/bin/sh\ncase \"$1\" in\n  start|restart) exit 0 ;;\n  inspect)\n    case \"$3\" in\n      *Networks*) echo \"fd00:ca15::2\" ;;\n      *ExposedPorts*) echo \"3000/tcp \" ;;\n      *) exit 1 ;;\n    esac\n    ;;\n  *) exit 1 ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&docker_bridge_v6, std::fs::Permissions::from_mode(0o755)).unwrap();
        ctx.docker = docker_bridge_v6.to_string_lossy().into_owned();
        assert_eq!(
            control_container(&ctx, &a, ContainerAction::Restart).await.unwrap().as_deref(),
            Some("[fd00:ca15::2]:3000")
        );

        // Caso 3: bridge sem ExposedPorts usa a porta de app.upstream anterior com o novo IP.
        let docker_bridge_prev = dir.join("docker-prev");
        std::fs::write(
            &docker_bridge_prev,
            "#!/bin/sh\ncase \"$1\" in\n  start|restart) exit 0 ;;\n  inspect)\n    case \"$3\" in\n      *Networks*) echo \"172.18.0.9\" ;;\n      *ExposedPorts*) echo \"\" ;;\n      *) exit 1 ;;\n    esac\n    ;;\n  *) exit 1 ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&docker_bridge_prev, std::fs::Permissions::from_mode(0o755)).unwrap();
        ctx.docker = docker_bridge_prev.to_string_lossy().into_owned();
        a.upstream = Some("172.18.0.2:4000".into());
        assert_eq!(
            control_container(&ctx, &a, ContainerAction::Start).await.unwrap().as_deref(),
            Some("172.18.0.9:4000")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_file_has_one_verbatim_line_per_variable() {
        let env = BTreeMap::from([("A".to_string(), "x=y #z".to_string()), ("B".to_string(), String::new())]);
        assert_eq!(env_file_content(&env), "A=x=y #z\nB=\n");
    }

    #[test]
    fn container_ownership_is_exact() {
        assert!(is_container_of("site", "cais-site-12"));
        for other in ["cais-site-2-5", "cais-site-", "cais-site-x", "cais-sites-1", "site-1", "cais-site-1 "] {
            assert!(!is_container_of("site", other), "{other}");
        }
        assert!(is_container_of("site-2", "cais-site-2-5"));
    }

    #[test]
    fn build_args_pass_env_only_as_a_buildkit_secret() {
        let a = build_args("cais/site:7", "/d/builds/7", 7, Some("/d/env-7"));
        assert_eq!(
            a,
            [
                "build",
                "-t",
                "cais/site:7",
                "--build-arg",
                "CAIS_DEPLOY=7",
                "--secret",
                "id=env,src=/d/env-7",
                "/d/builds/7"
            ]
        );
        assert_eq!(build_args("t", "/d", 7, None), ["build", "-t", "t", "--build-arg", "CAIS_DEPLOY=7", "/d"]);
    }

    #[tokio::test]
    async fn the_token_never_reaches_the_log_or_the_error() {
        let db = Db::open(":memory:").unwrap();
        let mut a = db.upsert_app(&crate::db::test_spec("a")).unwrap();
        let dep = db.enqueue(a.id, None).unwrap();
        let token = "ghp_0123456789abcdefghijABCDEFGHIJ012345";
        a.git_token = Some(token.into());
        let scrubber = build_scrubber(&a);
        let stderr = format!("fatal: unable to access 'https://x-access-token:{token}@github.com/o/r/'\n");
        let tail = pump(stderr.as_bytes(), &db, dep, &scrubber).await;
        let logged: String = db.logs_after(dep, 0).unwrap().into_iter().map(|(_, l)| l).collect();
        assert!(!tail.contains(token) && !logged.contains(token), "{tail} / {logged}");
        assert!(logged.contains("unable to access"));
    }

    #[test]
    fn checkout_files_are_never_read_or_written_through_links() {
        let dir = std::env::temp_dir().join(format!("cais-checkout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("package.json"), "{}").unwrap();
        assert_eq!(read_repo_file(&dir, "package.json").as_deref(), Some("{}"));
        assert_eq!(read_repo_file(&dir, "sub"), None);
        assert_eq!(read_repo_file(&dir, "nao-existe"), None);
        assert!(write_repo_file(&dir, "package.json", "x").is_err());
        write_repo_file(&dir, "Dockerfile", "FROM scratch\n").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hostname", dir.join(".nvmrc")).unwrap();
            assert_eq!(read_repo_file(&dir, ".nvmrc"), None);
            std::os::unix::fs::symlink("/tmp/cais-fora-do-checkout", dir.join("cais.nginx.conf")).unwrap();
            assert!(write_repo_file(&dir, "cais.nginx.conf", "x").is_err());
            assert!(!Path::new("/tmp/cais-fora-do-checkout").exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pump_survives_invalid_utf8_and_caps_line_length() {
        let db = Db::open(":memory:").unwrap();
        let app = db.upsert_app(&crate::db::test_spec("a")).unwrap();
        let dep = db.enqueue(app.id, None).unwrap();
        let mut input = b"ok\n\xff\xfe ruim\r\n".to_vec();
        input.extend(std::iter::repeat_n(b'x', MAX_LINE as usize + 10));
        input.extend(b"\nfim");
        let scrubber = SecretScrubber::new([]);
        pump(input.as_slice(), &db, dep, &scrubber).await;
        let lines: Vec<String> = db.logs_after(dep, 0).unwrap().into_iter().map(|(_, l)| l).collect();
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert_eq!(lines[0], "ok");
        assert!(lines[1].ends_with(" ruim"));
        assert_eq!(lines[2].len(), MAX_LINE as usize);
        assert_eq!(lines[3], "x".repeat(10));
        assert_eq!(lines[4], "fim");
    }

    #[test]
    fn watch_paths_and_disable_cache_and_hook_validations_work() {
        let wp = vec!["apps/web/**".to_string(), "packages/ui/*.ts".to_string(), "Dockerfile".to_string()];
        assert!(matches_watch_paths(&["apps/web/src/index.tsx"], &wp));
        assert!(matches_watch_paths(&["./packages/ui/button.ts"], &wp));
        assert!(matches_watch_paths(&["Dockerfile"], &wp));
        assert!(!matches_watch_paths(&["apps/api/main.rs", "README.md"], &wp));
        assert!(matches_watch_paths(&["anything.txt"], &[]));

        let no_cache = build_args_opts("t", "/d", 9, None, true);
        assert!(no_cache.contains(&"--no-cache".to_string()));
        assert!(validate_build_pack("railpack").is_ok() && validate_build_pack("evil").is_err());
        assert!(validate_container_path("/app/data").is_ok() && validate_container_path("../etc").is_err());
        assert!(validate_volume_name("data_vol-1").is_ok() && validate_volume_name("bad:vol").is_err());
        assert!(validate_cmd_hook("npm run migrate").is_ok() && validate_cmd_hook("a\0b").is_err());
    }

    #[tokio::test]
    async fn external_secrets_zero_exposure_pull_offline_cache_and_rotation_work() {
        use axum::{
            Json, Router,
            extract::State,
            http::HeaderMap,
            routing::{get, post},
        };
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        #[derive(Clone)]
        struct KhMockState {
            fail: Arc<AtomicBool>,
            reveal_calls: Arc<AtomicUsize>,
        }

        let state = KhMockState { fail: Arc::new(AtomicBool::new(false)), reveal_calls: Arc::new(AtomicUsize::new(0)) };
        let app_mock = Router::new()
            .route("/api/keyhybrid/health", get(|| async { Json(serde_json::json!({"ok":true})) }))
            .route(
                "/api/keyhybrid/reveal",
                post(|State(st): State<KhMockState>, headers: HeaderMap| async move {
                    if st.fail.load(Ordering::Relaxed) {
                        return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "offline").into_response();
                    }
                    st.reveal_calls.fetch_add(1, Ordering::Relaxed);
                    if headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some("\"v1\"") {
                        return axum::http::StatusCode::NOT_MODIFIED.into_response();
                    }
                    (
                        axum::http::StatusCode::OK,
                        [(axum::http::header::ETAG, "\"v1\"")],
                        Json(serde_json::json!({
                            "secrets": { "STRIPE_KEY": "sk_live_secreto_12345" },
                            "versions": { "STRIPE_KEY": 1 }
                        })),
                    )
                        .into_response()
                }),
            )
            .with_state(state.clone());
        use axum::response::IntoResponse;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app_mock).await;
        });

        let dir = std::env::temp_dir().join(format!("cais-deploy-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(":memory:").unwrap();
        let sp = db
            .create_secret_provider(
                "kh",
                "keyhybrid",
                &serde_json::json!({
                    "endpoint": format!("http://{addr}"),
                    "token": "kh_st_0123456789abcde_fedcba9876543210"
                })
                .to_string(),
                true,
            )
            .unwrap();
        let (ctx, _tx) = test_ctx(db, dir.clone());

        // 1) Zero-Exposure Proxy: não chama /reveal e injeta apenas URL proxy + token escopado.
        let mut a_zero = app(None);
        a_zero.name = "zero-app".into();
        a_zero.secret_provider_id = Some(sp.id);
        a_zero.secret_namespace = Some("app/prod".into());
        a_zero.secret_mode = "zero_exposure".into();
        let (vars_z, _) = resolve_external_secrets(&ctx, &a_zero, None, true).await.unwrap();
        assert_eq!(state.reveal_calls.load(Ordering::Relaxed), 0);
        assert_eq!(vars_z.get("OPENAI_BASE_URL").map(String::as_str), Some(format!("http://{addr}/v1").as_str()));
        assert_eq!(vars_z.get("KH_TOKEN").map(String::as_str), Some("kh_st_0123456789abcde_fedcba9876543210"));
        assert!(!vars_z.contains_key("STRIPE_KEY"));

        // 2) Modo pull + cache ETag (304) + fallback offline vs fail_closed.
        let mut a_pull = app(None);
        a_pull.name = "pull-app".into();
        a_pull.secret_provider_id = Some(sp.id);
        a_pull.secret_namespace = Some("app/prod".into());
        a_pull.secret_mode = "pull".into();
        let (vars_p1, scrub_p1) = resolve_external_secrets(&ctx, &a_pull, None, true).await.unwrap();
        assert_eq!(vars_p1.get("STRIPE_KEY").map(String::as_str), Some("sk_live_secreto_12345"));
        assert!(scrub_p1.contains(&"sk_live_secreto_12345".to_string()));

        // Segunda chamada usa If-None-Match="v1" -> 304 Not Modified usando cache offline cifrado.
        let (vars_p2, _) = resolve_external_secrets(&ctx, &a_pull, None, true).await.unwrap();
        assert_eq!(vars_p2.get("STRIPE_KEY").map(String::as_str), Some("sk_live_secreto_12345"));

        // Com provedor offline: policy='cache' devolve cache; policy='fail_closed' falha.
        state.fail.store(true, Ordering::Relaxed);
        let (vars_cached, _) = resolve_external_secrets(&ctx, &a_pull, None, true).await.unwrap();
        assert_eq!(vars_cached.get("STRIPE_KEY").map(String::as_str), Some("sk_live_secreto_12345"));
        a_pull.secret_offline_policy = "fail_closed".into();
        assert!(resolve_external_secrets(&ctx, &a_pull, None, true).await.is_err());

        // 3) Rotação SSE aciona rolling deploy apenas para apps em modo 'pull' no namespace correspondente.
        let persisted_pull = ctx
            .db
            .upsert_patch_checked(
                "persisted-pull",
                &crate::db::AppPatch {
                    name: Some("persisted-pull"),
                    source_kind: Some("image"),
                    source: Some("nginx"),
                    secret_provider_id: crate::db::PatchField::Value(sp.id),
                    secret_namespace: crate::db::PatchField::Value("app/prod"),
                    secret_mode: crate::db::PatchField::Value("pull"),
                    ..Default::default()
                },
                |_| Ok(()),
            )
            .unwrap();
        let persisted_zero = ctx
            .db
            .upsert_patch_checked(
                "persisted-zero",
                &crate::db::AppPatch {
                    name: Some("persisted-zero"),
                    source_kind: Some("image"),
                    source: Some("nginx"),
                    secret_provider_id: crate::db::PatchField::Value(sp.id),
                    secret_namespace: crate::db::PatchField::Value("app/prod"),
                    secret_mode: crate::db::PatchField::Value("zero_exposure"),
                    ..Default::default()
                },
                |_| Ok(()),
            )
            .unwrap();
        let ev = crate::secrets::RotationEvent {
            event: "secret.updated".into(),
            namespace: "app/prod".into(),
            alias: "STRIPE_KEY".into(),
            version: 2,
            action: "updated".into(),
            timestamp: "2026-12-01T23:45:00Z".into(),
        };
        assert_eq!(handle_keyhybrid_rotation_event(&ctx, sp.id, &ev), 1);
        assert!(ctx.db.latest_deployment_id(persisted_pull.id).unwrap().is_some());
        assert!(ctx.db.latest_deployment_id(persisted_zero.id).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fork_pr_preview_deploy_isolates_all_secrets_even_if_configured() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("cais-fork-isol-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let captured_env = dir.join("captured-env");
        let fake_docker = dir.join("docker");
        std::fs::write(
            &fake_docker,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"container\" ]; then\n  exit 1\nfi\nif [ \"$1\" = \"run\" ]; then\n  for a in \"$@\"; do\n    case \"$prev\" in --env-file) cp \"$a\" \"{}\" ;; esac\n    prev=\"$a\"\n  done\n  echo cid-fork\n  exit 0\nfi\nif [ \"$1\" = \"inspect\" ]; then\n  echo \"running 0\"\n  exit 0\nfi\nif [ \"$1\" = \"version\" ]; then\n  echo \"28.0.0\"\n  exit 0\nfi\nexit 0\n",
                captured_env.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_docker, std::fs::Permissions::from_mode(0o755)).unwrap();

        let db = Db::open(":memory:").unwrap();
        db.upsert_shared_env("global", "GLOBAL_SECRET", "prod-global-secret", true).unwrap();
        let parent = db
            .upsert_patch_checked(
                "parent-app",
                &crate::db::AppPatch {
                    name: Some("parent-app"),
                    source_kind: Some("git"),
                    source: Some("https://github.com/org/repo.git"),
                    ..Default::default()
                },
                |_| Ok(()),
            )
            .unwrap();
        let preview_app = db
            .upsert_patch_checked(
                "pr-9-parent-app",
                &crate::db::AppPatch {
                    name: Some("pr-9-parent-app"),
                    source_kind: Some("image"),
                    source: Some("nginx:1.27"),
                    env: crate::db::PatchField::Value(&BTreeMap::from([(
                        "LEAK_CHECK".into(),
                        "should-not-pass".into(),
                    )])),
                    ..Default::default()
                },
                |_| Ok(()),
            )
            .unwrap();
        db.upsert_pr_preview(
            parent.id,
            9,
            "fork-pr-9",
            "0123456789abcdef0123456789abcdef01234567",
            true,
            None,
            None,
            Some(preview_app.id),
            "queued",
        )
        .unwrap();
        let dep = db.enqueue(preview_app.id, None).unwrap();
        let claimed = db.claim_next().unwrap().unwrap();
        let (mut ctx, _tx) = test_ctx(db, dir.clone());
        ctx.docker = fake_docker.to_string_lossy().into_owned();
        let (_c_tx, c_rx) = watch::channel(false);

        deploy(&ctx, dep, &preview_app, claimed.fence_token, c_rx).await.unwrap();
        assert!(!captured_env.exists(), "preview de fork não deve gerar --env-file com segredos");
        let logs: String = ctx.db.logs_after(dep, 0).unwrap().into_iter().map(|(_, l)| l).collect();
        assert!(logs.contains("preview de PR de fork: segredos, volumes, build_secrets e provedor externo zerados"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
