//! Motor de deploy: validação das entradas, chamadas ao Docker e o worker da fila.

use crate::db::{App, Db};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::Notify;

/// Limite para passos que baixam ou compilam (clone, pull, build).
// shortcut: limites fixos. Evoluir para limite por app + rota de cancelamento.
const LONG: Duration = Duration::from_secs(30 * 60);
/// Limite para comandos que deveriam ser instantâneos (run, stop, start, rm, logs).
const SHORT: Duration = Duration::from_secs(120);
/// Quanto esperar o app responder HTTP depois de subir (Next.js frio leva alguns segundos).
// shortcut: fixo e sempre em "/". Evoluir para caminho e prazo configuráveis por app.
const HEALTH_WAIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 60 });
/// Tempo para o proxy reler a rota (1 s) e os pedidos em andamento no container antigo terminarem.
const DRAIN: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 5 });
/// Tempo para o proxy (outro processo) reler a tabela de rotas depois de uma gravação.
const ROUTE_PICKUP: Duration = Duration::from_millis(if cfg!(test) { 0 } else { 1500 });
/// Pausa entre tentativas de remoção de app (cobre um restart do daemon do Docker).
const DESTROY_RETRY: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 30 });
/// Linhas maiores são quebradas em pedaços, nunca carregadas inteiras na memória.
const MAX_LINE: u64 = 8 * 1024;
/// Teto de linhas gravadas por fluxo (stdout ou stderr) de cada comando.
const MAX_LINES: usize = 20_000;

#[derive(Clone)]
pub struct Ctx {
    pub db: Db,
    pub wake: Arc<Notify>,
    pub data_dir: PathBuf,
    /// Binário do Docker (configurável para testes). Podman não é suportado para apps com
    /// `port`: a checagem de versão do deploy só vale para o Docker Engine.
    pub docker: String,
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
    let ok = !s.is_empty()
        && s.len() <= 200
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b));
    ok.then_some(()).ok_or_else(|| "git_ref inválido (branch ou tag)".into())
}

pub fn validate_env(key: &str, value: &str) -> Result<(), String> {
    let key_ok = !key.is_empty()
        && key.len() <= 200
        && !key.as_bytes()[0].is_ascii_digit()
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !key_ok {
        return Err(format!("variável de ambiente inválida: {key:?}"));
    }
    // shortcut: o --env-file do Docker é uma variável por linha, então valor com quebra de
    // linha (ex.: chave PEM) é recusado. Evoluir para codificar em base64 ou montar arquivo.
    if value.contains(['\n', '\r', '\0']) {
        return Err(format!("o valor de {key} contém quebra de linha ou byte nulo (não suportado)"));
    }
    Ok(())
}

pub fn validate_domain(s: &str) -> Result<(), String> {
    crate::tls::valid_name(s).then_some(()).ok_or_else(|| {
        "domínio inválido: use minúsculas, ex.: app.exemplo.com.br (sem http://, porta ou curinga)".into()
    })
}

// ---------- portas locais ----------

/// Faixa de portas de loopback que o cais reserva para os containers. Fica abaixo da faixa
/// efêmera padrão do Linux (32768-60999) para o kernel não entregá-las a conexões de saída.
const PORT_FIRST: u16 = 20000;
const PORT_LAST: u16 = 29999;

/// Porta fixada pelo cais, não efêmera do Docker: a efêmera muda a cada restart do container
/// e, depois de um reboot, dois apps podem trocar de porta (o proxy serviria um no domínio
/// do outro). A fixada faz parte da configuração do container e sobrevive a reboot.
/// Rodízio: uma porta liberada só volta a ser usada depois de dar a volta na faixa, então uma
/// rota desatualizada cai em porta fechada (502), nunca no container de outro app.
/// Pula as portas que a rota ou a porta fixa de qualquer app ainda aponta: o Docker só
/// protege a porta de container RODANDO, e a de um app parado ou em crash-loop não pode ir
/// para outro app (o domínio do primeiro passaria a servir o segundo).
fn next_port(db: &Db) -> Result<u16, String> {
    let stored = db.setting("next_port").map_err(|e| e.to_string())?;
    let mut port =
        stored.and_then(|s| s.parse().ok()).filter(|p| (PORT_FIRST..=PORT_LAST).contains(p)).unwrap_or(PORT_FIRST);
    for _ in PORT_FIRST..=PORT_LAST {
        let next = if port == PORT_LAST { PORT_FIRST } else { port + 1 };
        if !db.port_claimed(port).map_err(|e| e.to_string())? {
            db.set_setting("next_port", &next.to_string()).map_err(|e| e.to_string())?;
            return Ok(port);
        }
        port = next;
    }
    Err(format!("nenhuma porta local livre na faixa {PORT_FIRST}-{PORT_LAST}"))
}

/// O Docker é quem arbitra: ele faz o bind antes de programar a rede. Estes são os dois
/// textos de erro (porta de outro container / porta de outro processo).
fn is_port_conflict(error: &str) -> bool {
    error.contains("port is already allocated") || error.contains("address already in use")
}

/// Antes do Docker 28, `-p 127.0.0.1:...` podia ser alcançado por vizinhos na mesma rede
/// (moby#45610): o app ficaria exposto por fora do proxy.
fn loopback_publish_is_private(server_version: &str) -> bool {
    server_version.trim().split('.').next().and_then(|m| m.parse::<u32>().ok()).is_some_and(|major| major >= 28)
}

/// Espera o app responder HTTP de verdade. Só "container rodando" não basta: o docker-proxy
/// aceita a conexão TCP antes de o app estar escutando.
async fn http_ready(ctx: &Ctx, container: &str, port: u16, host: &str) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let deadline = tokio::time::Instant::now() + HEALTH_WAIT;
    loop {
        let attempt = tokio::time::timeout(Duration::from_secs(5), async {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.ok()?;
            s.write_all(format!("GET / HTTP/1.0\r\nHost: {host}\r\n\r\n").as_bytes()).await.ok()?;
            let mut head = Vec::new();
            (&mut s).take(64).read_to_end(&mut head).await.ok()?;
            // "HTTP/1.1 200 OK": qualquer resposta abaixo de 500 prova que o app está servindo.
            String::from_utf8_lossy(&head).split(' ').nth(1)?.parse::<u16>().ok()
        })
        .await;
        match attempt {
            Ok(Some(status)) if status < 500 => return Ok(()),
            _ if !is_healthy(ctx, container).await => {
                return Err("o container parou ou reiniciou durante a inicialização".into());
            }
            _ if tokio::time::Instant::now() >= deadline => {
                return Err(format!("o app não respondeu HTTP na porta {port} em {} s", HEALTH_WAIT.as_secs()));
            }
            _ => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
}

// ---------- montagem de comandos (funções puras, testadas) ----------

pub fn container_name(app: &str, deployment_id: i64) -> String {
    format!("cais-{app}-{deployment_id}")
}

/// Um container pertence ao app só se o nome for exatamente `cais-<app>-<número>`.
fn is_container_of(app: &str, name: &str) -> bool {
    name.strip_prefix("cais-")
        .and_then(|r| r.strip_prefix(app))
        .and_then(|r| r.strip_prefix('-'))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

/// Conteúdo do --env-file. As variáveis vão por arquivo (0600) e nunca pelo ambiente do
/// cliente docker: assim PATH, DOCKER_HOST etc. do app não mudam o comportamento do próprio
/// `docker run`, e os valores não aparecem em argv nem no log.
pub fn env_file_content(env: &BTreeMap<String, String>) -> String {
    env.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}

/// `host_port`: a porta fixa do app ou a que o cais reservou para este deploy.
pub fn run_args(
    app: &App,
    image: &str,
    container: &str,
    env_file: Option<&str>,
    host_port: Option<u16>,
) -> Vec<String> {
    // --init: o processo do app deixa de ser o PID 1. Como PID 1, o Node ignora SIGTERM se o
    // app não tratar o sinal, e cada troca de container esperaria 10 s até o SIGKILL.
    let mut a: Vec<String> =
        ["run", "-d", "--init", "--name", container, "--restart", "unless-stopped"].map(String::from).to_vec();
    a.push("--label".into());
    a.push(format!("cais.app={}", app.name));
    if let (Some(host), Some(port)) = (host_port, app.port) {
        // Só loopback: `-p` em 0.0.0.0 fura o firewall (ufw). A exposição pública é do proxy.
        a.push("-p".into());
        a.push(format!("127.0.0.1:{host}:{port}"));
    }
    if let Some(path) = env_file {
        a.push("--env-file".into());
        a.push(path.into());
    }
    a.push(image.into());
    a
}

/// Argumentos de `docker build`. As variáveis do app entram como SEGREDO do BuildKit
/// (`--secret id=env`): ficam disponíveis no build (NEXT_PUBLIC_*, VITE_*) sem ir para argv
/// nem para as camadas da imagem.
pub fn build_args(tag: &str, dir: &str, dep: i64, env_file: Option<&str>) -> Vec<String> {
    let mut a: Vec<String> = ["build", "-t", tag].map(String::from).to_vec();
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

/// Prepara o checkout para o build. Devolve a porta sugerida quando o Dockerfile foi gerado.
fn prepare_checkout(ctx: &Ctx, dep: i64, app: &App, dir: &Path) -> Result<Option<u16>, String> {
    // `.git` sai sempre: guarda o histórico e a URL de origem, e um Dockerfile com `COPY . .`
    // o levaria para a imagem. O `.dockerignore` não é garantia (o repositório pode trazer o seu).
    let git_dir = dir.join(".git");
    if std::fs::symlink_metadata(&git_dir).is_ok() {
        std::fs::remove_dir_all(&git_dir).map_err(|e| format!("não consegui remover .git: {e}"))?;
    }
    match std::fs::symlink_metadata(dir.join("Dockerfile")) {
        Ok(meta) if meta.is_file() => return Ok(None),
        Ok(_) => return Err("o Dockerfile do repositório não é um arquivo comum (link ou pasta)".into()),
        Err(_) => {}
    }
    // Sem Dockerfile: o cais gera um para as stacks que conhece.
    // Um `Dockerfile.dockerignore` (de qualquer tipo, inclusive link) teria precedência sobre
    // o `.dockerignore` gerado.
    if std::fs::symlink_metadata(dir.join("Dockerfile.dockerignore")).is_ok() {
        return Err(
            "o repositório tem Dockerfile.dockerignore mas não tem Dockerfile: adicione um Dockerfile na raiz".into()
        );
    }
    // Só os nomes fixos que o gerador declara: nenhum caminho vem do conteúdo do repositório.
    let read = |name: &str| crate::buildplan::PROBE_FILES.contains(&name).then(|| read_repo_file(dir, name)).flatten();
    let plan = crate::buildplan::detect(&read, &app.name)?;
    ctx.db.log(dep, &format!("[cais] repositório sem Dockerfile: gerando um para {}", plan.kind));
    for note in &plan.notes {
        ctx.db.log(dep, &format!("[cais] {note}"));
    }
    write_repo_file(dir, "Dockerfile", &plan.dockerfile)?;
    for (name, content) in &plan.extra_files {
        write_repo_file(dir, name, content)?;
    }
    if std::fs::symlink_metadata(dir.join(".dockerignore")).is_err() {
        write_repo_file(dir, ".dockerignore", &crate::buildplan::dockerignore())?;
    }
    Ok(Some(plan.port))
}

// ---------- execução de processos ----------

/// Lê bytes, não String: saída não-UTF-8 não pode encerrar a leitura, senão o pipe fecha e o
/// processo filho morre com SIGPIPE. Continua drenando mesmo depois do teto de linhas.
/// Devolve as últimas linhas não vazias lidas (no stderr, é a mensagem de erro do comando).
/// Várias e não só a última: o `docker run` encerra o erro com uma linha de ajuda
/// ("Run 'docker run --help' for more information") DEPOIS da mensagem do daemon.
/// `secret`: token que nunca pode ir para o log nem para a mensagem de erro; é apagado de
/// cada linha ANTES de gravar (o log é transmitido ao vivo pela API). Vazio = nada a apagar.
async fn pump<R: AsyncRead + Unpin>(reader: R, db: &Db, dep: i64, secret: &str) -> String {
    const TAIL: usize = 4;
    let mut reader = BufReader::new(reader);
    let (mut buf, mut count) = (Vec::new(), 0usize);
    let mut tail = std::collections::VecDeque::with_capacity(TAIL);
    loop {
        buf.clear();
        match (&mut reader).take(MAX_LINE).read_until(b'\n', &mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        count += 1;
        let text = String::from_utf8_lossy(&buf);
        let text = crate::gitfetch::redact(&text, secret);
        let line = text.trim_end_matches(['\n', '\r']);
        if !line.trim().is_empty() {
            if tail.len() == TAIL {
                tail.pop_front();
            }
            tail.push_back(line.trim().to_string());
        }
        if count <= MAX_LINES {
            db.log(dep, line);
        } else if count == MAX_LINES + 1 {
            db.log(dep, &format!("[cais] saída truncada: mais de {MAX_LINES} linhas neste comando"));
        }
    }
    Vec::from(tail).join(" | ")
}

/// Roda um comando já montado, gravando stdout/stderr no log do deploy, com limite de tempo.
/// `what` identifica o passo nas mensagens de erro (ex.: "docker run", "git fetch").
/// Devolve as últimas linhas do stdout.
async fn exec(
    ctx: &Ctx,
    dep: i64,
    mut cmd: Command,
    what: &str,
    secret: &str,
    limit: Duration,
) -> Result<String, String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("não consegui executar {what}: {e}"))?;
    let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let waited = tokio::time::timeout(limit, async {
        tokio::join!(pump(out, &ctx.db, dep, secret), pump(err, &ctx.db, dep, secret), child.wait())
    })
    .await;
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

async fn run(
    ctx: &Ctx,
    dep: i64,
    bin: &str,
    args: &[String],
    envs: &[(&str, &str)],
    limit: Duration,
) -> Result<(), String> {
    ctx.db.log(dep, &format!("$ {bin} {}", args.join(" ")));
    let mut cmd = Command::new(bin);
    cmd.args(args).envs(envs.iter().copied());
    exec(ctx, dep, cmd, &format!("{bin} {}", args[0]), "", limit).await.map(drop)
}

/// Roda um passo do plano de git. O ambiente é zerado e só passa o que está na lista
/// permitida: variáveis como GIT_SSL_NO_VERIFY ou GIT_CURL_VERBOSE herdadas do serviço
/// entregariam o token a um intermediário ou ao log.
async fn run_git(ctx: &Ctx, dep: i64, step: &crate::gitfetch::GitStep, token: &str) -> Result<String, String> {
    ctx.db.log(dep, &format!("$ {}", step.log_line));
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
    exec(ctx, dep, cmd, &format!("git {}", step.name), token, LONG).await
}

/// `git_ref` de tag é sempre explícito: `refs/tags/<nome>`. Um nome simples é só branch.
pub const TAG_PREFIX: &str = "refs/tags/";

/// Busca o código do app em `dir`. Sem recuo de branch para tag: um branch criado com o
/// nome de uma tag não pode tomar o lugar dela.
async fn fetch_source(ctx: &Ctx, dep: i64, app: &App, dir: &Path) -> Result<(), String> {
    use crate::gitfetch::{Target, fetch_plan};
    let token = app.git_token.as_deref();
    let target = match app.git_ref.as_deref() {
        None => Target::DefaultBranch,
        Some(r) => match r.strip_prefix(TAG_PREFIX) {
            Some(tag) => Target::Tag(tag),
            None => Target::Branch(r),
        },
    };
    let _ = tokio::fs::remove_dir_all(dir).await;
    for step in &fetch_plan(&app.source, target, token, &dir.to_string_lossy())? {
        match run_git(ctx, dep, step, token.unwrap_or("")).await {
            // O commit gravado no deploy é o que o checkout resolveu (a ponta do branch), não
            // o que o aviso do webhook citou.
            Ok(out) if step.name == "rev-parse" && out.len() == 40 && out.bytes().all(|b| b.is_ascii_hexdigit()) => {
                let _ = ctx.db.set_commit(dep, &out);
            }
            Ok(_) => {}
            Err(e) if e.contains("could not read Username") || e.contains("Authentication failed") => {
                let hint = if token.is_some() {
                    "o GitHub recusou o token (expirado ou sem permissão de leitura neste repositório)"
                } else {
                    "repositório privado ou inexistente: confira a URL ou cadastre um token de leitura (git_token) no app"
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

async fn docker(ctx: &Ctx, dep: i64, args: &[&str], limit: Duration) -> Result<(), String> {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    run(ctx, dep, &ctx.docker, &args, &[], limit).await
}

/// Roda o docker sem gravar no log e devolve o stdout, ou o motivo da falha.
async fn docker_output(ctx: &Ctx, args: &[&str]) -> Result<String, String> {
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

/// Devolve a imagem e, quando o Dockerfile foi gerado pelo cais, a porta que ele usa.
async fn build_image(ctx: &Ctx, dep: i64, app: &App, env_file: Option<&str>) -> Result<(String, Option<u16>), String> {
    if app.source_kind == "image" {
        docker(ctx, dep, &["pull", &app.source], LONG).await?;
        return Ok((app.source.clone(), None));
    }
    let dir = ctx.data_dir.join("builds").join(dep.to_string());
    tokio::fs::create_dir_all(dir.parent().unwrap()).await.map_err(|e| e.to_string())?;
    let tag = format!("cais/{}:{dep}", app.name);
    let result = async {
        fetch_source(ctx, dep, app, &dir).await?;
        let port = prepare_checkout(ctx, dep, app, &dir)?;
        let args = build_args(&tag, &dir.to_string_lossy(), dep, env_file);
        // DOCKER_BUILDKIT=1: sem BuildKit o `--secret` e o `RUN --mount` não existem; melhor
        // falhar de forma clara do que construir sem as variáveis.
        run(ctx, dep, &ctx.docker, &args, &[("DOCKER_BUILDKIT", "1")], LONG).await?;
        Ok(port)
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    result.map(|port| (tag, port))
}

async fn write_env_file(path: &Path, content: &str) -> Result<(), String> {
    let _ = tokio::fs::remove_file(path).await;
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(path).await.map_err(|e| format!("não consegui criar o env-file: {e}"))?;
    tokio::io::AsyncWriteExt::write_all(&mut file, content.as_bytes())
        .await
        .map_err(|e| format!("não consegui gravar o env-file: {e}"))
}

/// Desfaz um deploy que não deu certo: remove o container novo, religa os que foram parados
/// e apaga a imagem recém-construída.
async fn rollback(ctx: &Ctx, dep: i64, app: &App, new: &str, image: &str, stopped: &[String]) {
    let _ = docker(ctx, dep, &["logs", "--tail", "50", new], SHORT).await;
    let _ = docker(ctx, dep, &["rm", "-f", new], SHORT).await;
    for old in stopped {
        ctx.db.log(dep, &format!("revertendo: religando {old}"));
        let _ = docker(ctx, dep, &["start", old], SHORT).await;
    }
    if app.source_kind == "git" {
        let _ = docker_output(ctx, &["rmi", image]).await;
    }
}

async fn deploy(ctx: &Ctx, dep: i64, app: &App) -> Result<(), String> {
    // Revalida o que veio do banco: o deploy não confia que a linha passou pela API.
    validate_name(&app.name)?;
    match app.source_kind.as_str() {
        "image" => validate_image(&app.source)?,
        _ => {
            validate_git_url(&app.source)?;
            if let Some(r) = &app.git_ref {
                validate_git_ref(r)?;
            }
        }
    }
    for (key, value) in &app.env {
        validate_env(key, value)?;
    }
    if let Some(domain) = &app.domain {
        validate_domain(domain)?;
    }
    // A porta pode vir depois, do Dockerfile gerado (app git, com ou sem domínio); app com
    // domínio sempre publica uma.
    if app.port.is_some() || app.domain.is_some() || app.source_kind == "git" {
        let version = docker_output(ctx, &["version", "--format", "{{.Server.Version}}"])
            .await
            .map_err(|e| format!("não consegui falar com o Docker: {e}"))?;
        if !loopback_publish_is_private(&version) {
            return Err(format!(
                "o servidor de containers respondeu versão {:?}: o cais exige Docker Engine 28 ou mais novo para apps com port (antes disso uma porta publicada em 127.0.0.1 pode ser alcançada por vizinhos de rede; Podman não é suportado).",
                version.trim()
            ));
        }
    }

    // Nome já em uso = container de outra instalação (banco recriado, ids reiniciados).
    // Recusa antes de qualquer efeito: o rollback só pode apagar o que este deploy criou.
    let new = container_name(&app.name, dep);
    if docker_output(ctx, &["container", "inspect", "-f", "{{.Id}}", &new]).await.is_ok() {
        return Err(format!("já existe um container {new} que este deploy não criou; remova-o e tente de novo"));
    }

    // As variáveis vão por arquivo 0600, para o build (segredo do BuildKit) e para o run.
    let env_path = ctx.data_dir.join(format!("env-{dep}"));
    let env_file = (!app.env.is_empty()).then(|| env_path.to_string_lossy().into_owned());
    let built = async {
        if env_file.is_some() {
            write_env_file(&env_path, &env_file_content(&app.env)).await?;
        }
        build_image(ctx, dep, app, env_file.as_deref()).await
    }
    .await;
    let (image, planned_port) = match built {
        Ok(built) => built,
        Err(e) => {
            let _ = tokio::fs::remove_file(&env_path).await;
            return Err(e);
        }
    };
    // Porta do app: a configurada, ou a do Dockerfile que o cais gerou.
    let mut app = app.clone();
    app.port = app.port.or(planned_port);
    let app = &app;
    if app.domain.is_some() && app.port.is_none() {
        let _ = tokio::fs::remove_file(&env_path).await;
        let _ = docker_output(ctx, &["rmi", &image]).await;
        return Err("app com domínio precisa de port (a porta interna do container)".into());
    }

    // Porta fixa no host não permite dois containers ao mesmo tempo: para os atuais antes
    // (sem apagar, para poder religar se o novo falhar).
    let mut stopped = Vec::new();
    if app.host_port.is_some() {
        let running = match app_containers(ctx, &app.name, false).await {
            Ok(running) => running,
            Err(e) => {
                let _ = tokio::fs::remove_file(&env_path).await;
                // Só imagem construída aqui: uma imagem puxada pode estar em uso pelo container no ar.
                if app.source_kind == "git" {
                    let _ = docker_output(ctx, &["rmi", &image]).await;
                }
                return Err(e);
            }
        };
        for old in running {
            ctx.db.log(dep, &format!("porta fixa no host: parando {old} antes de subir o novo"));
            let _ = docker(ctx, dep, &["stop", &old], SHORT).await;
            stopped.push(old);
        }
    }

    // Sem porta fixa, o cais reserva uma porta local nova a cada deploy: o container novo sobe
    // ao lado do antigo e o proxy troca a rota só quando o novo responde (zero queda).
    let rolling = app.port.is_some() && app.host_port.is_none();
    let mut host_port = app.host_port;

    let started = async {
        let mut tries = 0;
        loop {
            if rolling {
                host_port = Some(next_port(&ctx.db)?);
            }
            let args = run_args(app, &image, &new, env_file.as_deref(), host_port);
            match run(ctx, dep, &ctx.docker, &args, &[], SHORT).await {
                Err(e) if rolling && tries < 20 && is_port_conflict(&e) => {
                    tries += 1;
                    ctx.db.log(dep, "porta local ocupada: tentando a próxima");
                    // O `run -d` que falha deixa o container criado; sem remover, o nome fica preso.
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
        tokio::time::sleep(Duration::from_secs(3)).await;
        if !is_healthy(ctx, &new).await {
            failure = Some("o container novo parou ou reiniciou logo após iniciar".into());
        }
    }
    if let (None, Some(domain), Some(port)) = (&failure, &app.domain, host_port) {
        failure = http_ready(ctx, &new, port, domain).await.err();
    }
    if failure.is_none() {
        // Ponto de troca: a partir desta gravação o proxy manda o tráfego para o container novo.
        let upstream = host_port.map(|p| format!("127.0.0.1:{p}"));
        failure = ctx.db.set_app_live(app.id, &new, upstream.as_deref()).err().map(|e| format!("erro de banco: {e}"));
    }
    if let Some(error) = failure {
        rollback(ctx, dep, app, &new, &image, &stopped).await;
        return Err(error);
    }

    // Sucesso: remove todo outro container do app (o anterior e sobras de deploys
    // interrompidos) e as imagens que ficaram sem uso. `rmi` sem -f recusa imagem em uso.
    let others: Vec<String> =
        app_containers(ctx, &app.name, true).await.unwrap_or_default().into_iter().filter(|c| *c != new).collect();
    if rolling && !others.is_empty() {
        ctx.db.log(
            dep,
            &format!("rota trocada; aguardando {} s os pedidos em andamento no container antigo", DRAIN.as_secs()),
        );
        tokio::time::sleep(DRAIN).await;
    } else if app.domain.is_some() {
        // Primeiro deploy: o proxy relê as rotas a cada 1 s. Esperar aqui faz "deploy
        // concluído" significar que o domínio já responde.
        tokio::time::sleep(ROUTE_PICKUP).await;
    }
    for old in others {
        let old_image = docker_output(ctx, &["inspect", "-f", "{{.Image}}", &old]).await;
        // `stop` antes do `rm`: SIGTERM e 10 s para o app terminar o que estiver respondendo.
        let _ = docker_output(ctx, &["stop", &old]).await;
        let _ = docker(ctx, dep, &["rm", "-f", &old], SHORT).await;
        if let Ok(id) = old_image {
            let _ = docker_output(ctx, &["rmi", id.trim()]).await;
        }
    }
    ctx.db.log(dep, &format!("deploy concluído: {new}"));
    Ok(())
}

/// Remove o app: containers (parados com SIGTERM primeiro), imagens construídas e o registro.
/// Idempotente: pode ser repetida depois de uma interrupção.
async fn destroy(ctx: &Ctx, dep: i64, app: &App) -> Result<(), String> {
    validate_name(&app.name)?;
    for container in app_containers(ctx, &app.name, true).await? {
        let image = docker_output(ctx, &["inspect", "-f", "{{.Image}}", &container]).await;
        let _ = docker_output(ctx, &["stop", &container]).await;
        docker(ctx, dep, &["rm", "-f", &container], SHORT).await?;
        if let Ok(id) = image {
            let _ = docker_output(ctx, &["rmi", id.trim()]).await;
        }
    }
    // Imagens de builds anteriores que não estavam em uso por nenhum container.
    let reference = format!("reference=cais/{}", app.name);
    let built = docker_output(ctx, &["images", "--filter", &reference, "--format", "{{.Repository}}:{{.Tag}}"]).await;
    for image in built.unwrap_or_default().lines().filter(|i| i.starts_with(&format!("cais/{}:", app.name))) {
        let _ = docker_output(ctx, &["rmi", image]).await;
    }
    ctx.db.delete_app(app.id).map_err(|e| format!("erro de banco: {e}"))
}

/// Ao iniciar: desfaz o que um deploy interrompido deixou pela metade. Se a troca não chegou
/// a ser gravada, remove o container novo e religa o que o banco diz estar no ar. Sem isso,
/// um deploy de porta fixa interrompido depois do `docker stop` deixaria o app fora do ar
/// para sempre (o `--restart unless-stopped` não religa container parado manualmente).
pub async fn recover_interrupted(ctx: &Ctx, interrupted: &[(i64, i64)]) {
    for &(dep, app_id) in interrupted {
        // Sobras em disco do deploy interrompido: as variáveis em claro e o checkout.
        let _ = tokio::fs::remove_file(ctx.data_dir.join(format!("env-{dep}"))).await;
        let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("builds").join(dep.to_string())).await;
        let Ok(Some(app)) = ctx.db.app(app_id) else { continue };
        let new = container_name(&app.name, dep);
        if validate_name(&app.name).is_err() || app.container.as_deref() == Some(new.as_str()) {
            continue; // a troca já tinha sido gravada: o container novo é o que vale
        }
        let _ = docker_output(ctx, &["rm", "-f", &new]).await;
        if let Some(live) = app.container.filter(|c| is_container_of(&app.name, c)) {
            let _ = docker_output(ctx, &["start", &live]).await;
            log!("cais: deploy {dep} interrompido: removi {new} e religuei {live}");
        }
    }
}

/// Worker único: um deploy por vez, em ordem de chegada.
// shortcut: builds em série. Evoluir para N workers (com trava por app) quando a fila acumular.
pub async fn worker(ctx: Ctx) {
    loop {
        match ctx.db.claim_next() {
            Ok(Some(d)) => {
                let result = match ctx.db.app(d.app_id) {
                    Ok(Some(app)) if d.kind == "destroy" => {
                        // Remover é idempotente e o app já saiu do proxy: uma falha passageira
                        // do Docker não pode deixar os containers de pé sem ninguém ver.
                        // Tentativas limitadas, para não prender a fila.
                        let mut tries = 0;
                        loop {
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
                        }
                    }
                    Ok(Some(app)) => deploy(&ctx, d.id, &app).await,
                    Ok(None) => Err("o app foi removido".to_string()),
                    Err(e) => Err(e.to_string()),
                };
                if let Err(e) = &result {
                    ctx.db.log(d.id, &format!("ERRO: {e}"));
                }
                // Insiste até gravar: um deploy preso em 'running' travaria quem acompanha o log.
                let error = result.as_ref().err().map(String::as_str);
                while let Err(e) = ctx.db.finish(d.id, error) {
                    log!("cais: não consegui gravar o resultado do deploy {}: {e}; tentando de novo", d.id);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                let _ = ctx.db.prune_logs(d.app_id);
            }
            Ok(None) => {
                // O timeout cobre um aviso perdido; o normal é acordar pelo Notify.
                let _ = tokio::time::timeout(Duration::from_secs(5), ctx.wake.notified()).await;
            }
            Err(e) => {
                log!("cais: erro lendo a fila: {e}");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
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
        }
    }

    #[test]
    fn ports_rotate_within_the_range_and_wrap() {
        let db = Db::open(":memory:").unwrap();
        assert_eq!(next_port(&db).unwrap(), PORT_FIRST);
        assert_eq!(next_port(&db).unwrap(), PORT_FIRST + 1);
        db.set_setting("next_port", &PORT_LAST.to_string()).unwrap();
        assert_eq!(next_port(&db).unwrap(), PORT_LAST);
        assert_eq!(next_port(&db).unwrap(), PORT_FIRST);
        // Valor corrompido ou fora da faixa volta ao início em vez de publicar porta estranha.
        db.set_setting("next_port", "80").unwrap();
        assert_eq!(next_port(&db).unwrap(), PORT_FIRST);
        // Porta que a rota de outro app ainda aponta é pulada, mesmo se o container parou.
        let other = db.upsert_app(&crate::db::test_spec("outro")).unwrap();
        db.set_app_live(other.id, "cais-outro-1", Some(&format!("127.0.0.1:{}", PORT_FIRST + 1))).unwrap();
        assert_eq!(next_port(&db).unwrap(), PORT_FIRST + 2);
    }

    #[tokio::test]
    async fn pump_returns_the_daemon_error_not_just_the_help_line() {
        let db = Db::open(":memory:").unwrap();
        let app = db.upsert_app(&crate::db::test_spec("a")).unwrap();
        let dep = db.enqueue(app.id, None).unwrap();
        // Saída real do `docker run` em conflito de porta no Docker 28+.
        let stderr = b"docker: Error response from daemon: failed to set up container networking: driver failed programming external connectivity on endpoint cais-a-1: Bind for 127.0.0.1:20000 failed: port is already allocated\n\nRun 'docker run --help' for more information\n";
        assert!(is_port_conflict(&pump(stderr.as_slice(), &db, dep, "").await));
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
        for bad in ["", "-b", "a..b", "a b", "x;y"] {
            assert!(validate_git_ref(bad).is_err(), "{bad}");
        }
        for bad in ["", "1A", "A=B", "A B", "A-B"] {
            assert!(validate_env(bad, "v").is_err(), "{bad}");
        }
        // Uma quebra de linha no valor injetaria outra variável no env-file.
        for bad in ["a\nPATH=/x", "a\rb", "a\0b"] {
            assert!(validate_env("A", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn accepts_normal_inputs() {
        validate_name("agentes-server").unwrap();
        validate_image("ghcr.io/org/app:1.2").unwrap();
        validate_image("nginx@sha256:abc123").unwrap();
        validate_git_url("https://github.com/org/repo.git").unwrap();
        validate_git_ref("feature/x-1").unwrap();
        validate_env("NEXT_PUBLIC_URL", "https://x.y/?a=b c").unwrap();
        validate_env("PATH", "/app/bin:/usr/bin").unwrap();
    }

    #[test]
    fn run_args_carry_no_env_keys_or_values_and_bind_loopback_only() {
        let args = run_args(&app(Some(8080)), "nginx:1.27", "cais-site-7", Some("/d/env-7"), Some(8080));
        assert!(!args.iter().any(|a| a.contains("segredo") || a == "-e" || a == "TOKEN"));
        assert!(args.windows(2).any(|w| w == ["--env-file", "/d/env-7"]));
        assert!(args.windows(2).any(|w| w == ["-p", "127.0.0.1:8080:80"]));
        assert_eq!(args.last().unwrap(), "nginx:1.27");
        let bare = run_args(&app(None), "nginx:1.27", "c", None, None);
        assert!(!bare.contains(&"-p".to_string()) && !bare.contains(&"--env-file".to_string()));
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
        let app = db.upsert_app(&crate::db::test_spec("a")).unwrap();
        let dep = db.enqueue(app.id, None).unwrap();
        let token = "ghp_0123456789abcdefghijABCDEFGHIJ012345";
        let stderr = format!("fatal: unable to access 'https://x-access-token:{token}@github.com/o/r/'\n");
        let tail = pump(stderr.as_bytes(), &db, dep, token).await;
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
        // Pasta com nome de arquivo e arquivo inexistente: nada lido.
        assert_eq!(read_repo_file(&dir, "sub"), None);
        assert_eq!(read_repo_file(&dir, "nao-existe"), None);
        // Escrever por cima do que o repositório trouxe é recusado (create_new).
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
        pump(input.as_slice(), &db, dep, "").await;
        let lines: Vec<String> = db.logs_after(dep, 0).unwrap().into_iter().map(|(_, l)| l).collect();
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert_eq!(lines[0], "ok");
        assert!(lines[1].ends_with(" ruim"));
        assert_eq!(lines[2].len(), MAX_LINE as usize);
        assert_eq!(lines[3], "x".repeat(10));
        assert_eq!(lines[4], "fim");
    }
}
