//! Execução e restauração de backups (`database`, `volume`, `cais_db`), envio S3/R2 ou local,
//! retenção por quantidade/idade e verificação de integridade SQLite (`PRAGMA integrity_check`).

use crate::db::{BackupRun, BackupTarget};
use crate::deploy::Ctx;
use crate::s3::S3Config;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::process::Command;

const DUMP_TIMEOUT: Duration = Duration::from_secs(20 * 60);

struct CleanupDir(PathBuf);

impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn s3_config_from_target(t: &BackupTarget) -> S3Config {
    let endpoint = t
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://s3.{}.amazonaws.com", t.region));
    S3Config {
        endpoint,
        region: t.region.clone(),
        bucket: t.bucket.clone(),
        access_key: t.access_key.clone(),
        secret_key: t.secret_key.clone(),
        prefix: t.prefix.clone(),
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Tamanho e SHA-256 de um arquivo, lido em blocos: um backup de 20 GB não passa pela memória.
fn sha256_file(path: &Path) -> Result<(u64, String), String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("falha abrindo {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("falha lendo {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    let mut out = String::with_capacity(64);
    for b in hasher.finalize() {
        out.push_str(&format!("{b:02x}"));
    }
    Ok((size, out))
}

async fn sha256_file_async(path: &Path) -> Result<(u64, String), String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || sha256_file(&path)).await.map_err(|e| e.to_string())?
}

// ---------- cópia consistente de volume ----------

/// Imagem dos containers auxiliares de backup e restauração.
const HELPER_IMAGE: &str = "alpine:3.20";

static HELPER_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Roda um container auxiliar (`docker run --rm --name ... <args>`) e espera ele terminar.
/// O nome é o que permite derrubá-lo: matar o cliente `docker` não para o container, e um
/// `tar` que continuasse mexendo no volume depois do erro estragaria o que vem a seguir.
async fn run_helper(
    ctx: &Ctx,
    args: &[String],
    stdin: Stdio,
    stdout: Stdio,
    limit: Duration,
    what: &str,
) -> Result<(), String> {
    let seq = HELPER_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = format!("cais-bkp-{}-{seq}", std::process::id());
    let mut cmd = Command::new(&ctx.docker);
    cmd.args(["run", "--rm", "--name", &name]).args(args);
    cmd.stdin(stdin).stdout(stdout).stderr(Stdio::piped()).kill_on_drop(true);
    let child = cmd.spawn().map_err(|e| format!("falha ao iniciar {what}: {e}"))?;
    let waited = tokio::time::timeout(limit, child.wait_with_output())
        .await
        .map_err(|_| format!("{what} excedeu tempo limite"))
        .and_then(|r| r.map_err(|e| format!("{what} falhou: {e}")));
    let out = match waited {
        Ok(out) => out,
        Err(e) => {
            return Err(match remove_helper(ctx, &name).await {
                Ok(()) => e,
                Err(rm) => format!("{e}; e o container auxiliar {name} não saiu ({rm}): remova-o à mão"),
            });
        }
    };
    if !out.status.success() {
        return Err(format!("{what} falhou: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

/// Derruba o container auxiliar e só volta quando ele não existe mais.
async fn remove_helper(ctx: &Ctx, name: &str) -> Result<(), String> {
    let mut last = String::new();
    for attempt in 0..3 {
        match crate::deploy::docker_output(ctx, &["rm", "-f", name]).await {
            Ok(_) => return Ok(()),
            Err(e) if e.to_ascii_lowercase().contains("no such container") => return Ok(()),
            Err(e) => last = e,
        }
        if attempt < 2 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    Err(last)
}

fn is_container_id(s: &str) -> bool {
    (12..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Ids dos containers em execução que montam o volume.
async fn containers_using_volume(ctx: &Ctx, docker_name: &str) -> Result<Vec<String>, String> {
    let filter = format!("volume={docker_name}");
    let out = crate::deploy::docker_output(
        ctx,
        &["ps", "-q", "--no-trunc", "--filter", &filter, "--filter", "status=running"],
    )
    .await
    .map_err(|e| format!("não consegui listar os containers que usam o volume: {e}"))?;
    Ok(out.lines().map(str::trim).filter(|id| is_container_id(id)).map(String::from).collect())
}

/// O volume guarda banco em arquivo? Só nesse caso vale congelar o app: um volume só de
/// uploads é copiado no ar, sem pausa, por maior que seja. Na dúvida (a busca falhou) a
/// resposta é sim: pausar à toa custa segundos, copiar um banco em movimento custa o backup.
async fn volume_has_sqlite(ctx: &Ctx, docker_name: &str) -> bool {
    // `pipefail`: sem ele o `head` esconderia um `find` que falhou e a resposta seria "não".
    const FIND: &str = "set -o pipefail; find /vol -type f \\( -name '*-wal' -o -name '*-journal' -o -name '*.sqlite' -o -name '*.sqlite3' -o -name '*.db' \\) | head -n 1";
    let found = crate::deploy::docker_output(
        ctx,
        &["run", "--rm", "--network", "none", "-v", &format!("{docker_name}:/vol:ro"), HELPER_IMAGE, "sh", "-c", FIND],
    )
    .await;
    !matches!(found, Ok(out) if out.trim().is_empty())
}

/// Descongela um container. `true` quando ele não está mais pausado, inclusive porque nunca
/// esteve ou já não existe; `false` só quando o Docker não respondeu e vale tentar de novo.
async fn unpause(ctx: &Ctx, id: &str) -> bool {
    match crate::deploy::docker_output(ctx, &["unpause", id]).await {
        Ok(_) => true,
        Err(e) => {
            let e = e.to_ascii_lowercase();
            e.contains("not paused") || e.contains("no such container")
        }
    }
}

/// Containers congelados (`docker pause`) durante a cópia. Com os processos parados, o banco,
/// o `-wal` e o `-shm` não mudam enquanto o `tar` lê: a cópia equivale a uma queda de energia,
/// estado do qual o SQLite se recupera sozinho. Cada id fica num arquivo em `paused/` até o
/// descongelamento, para que um cais que caia no meio não deixe um app parado para sempre.
struct Frozen {
    docker: String,
    dir: PathBuf,
    ids: Vec<String>,
}

impl Frozen {
    /// Congela todos ou nenhum: se um container não pausar, os já pausados voltam e a cópia
    /// não acontece. Um backup "com sucesso" tirado com o app gravando é pior que um backup
    /// que falhou e avisou.
    async fn freeze(ctx: &Ctx, ids: Vec<String>) -> Result<Frozen, String> {
        let dir = ctx.data_dir.join("paused");
        let _ = tokio::fs::create_dir_all(&dir).await;
        let mut frozen = Frozen { docker: ctx.docker.clone(), dir, ids: Vec::new() };
        for id in ids {
            // O marcador vem antes da pausa: se o cais cair entre os dois, sobra um marcador
            // de container que nunca pausou, e descongelar o que não está pausado é inofensivo.
            // Sem marcador não há pausa: um cais que caísse deixaria o app congelado sem
            // ninguém saber que precisa descongelar.
            if let Err(e) = tokio::fs::write(frozen.dir.join(&id), b"").await {
                frozen.thaw(ctx).await;
                return Err(format!("não consegui registrar a pausa do container {id}: {e}"));
            }
            // O id entra na lista antes da pausa: se esta tarefa for cancelada durante o
            // `pause`, o Drop ainda o descongela.
            frozen.ids.push(id.clone());
            if let Err(e) = crate::deploy::docker_output(ctx, &["pause", &id]).await {
                let low = e.to_ascii_lowercase();
                // Parou ou sumiu entre a listagem e a pausa: não grava mais, não há o que congelar.
                if low.contains("is not running") || low.contains("no such container") {
                    frozen.ids.pop();
                    let _ = tokio::fs::remove_file(frozen.dir.join(&id)).await;
                    continue;
                }
                // O id fica na lista: o `pause` pode ter chegado ao Docker mesmo com erro.
                frozen.thaw(ctx).await;
                return Err(format!("não consegui pausar o container {id} para copiar o volume: {e}"));
            }
        }
        Ok(frozen)
    }

    /// Descongela. O marcador só some quando o container saiu mesmo da pausa: se o Docker
    /// não respondeu, ele fica para a próxima tentativa (próximo backup ou próximo início).
    async fn thaw(mut self, ctx: &Ctx) {
        for id in std::mem::take(&mut self.ids) {
            for attempt in 0..3 {
                if unpause(ctx, &id).await {
                    let _ = tokio::fs::remove_file(self.dir.join(&id)).await;
                    break;
                }
                if attempt < 2 {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else {
                    log!("cais: não consegui descongelar o container {id}; tento de novo no próximo backup");
                }
            }
        }
    }
}

impl Drop for Frozen {
    /// Só roda com ids se a tarefa foi cancelada antes do `thaw`: descongela sem esperar. O
    /// marcador fica: sem saber se deu certo, a próxima passada de `resume_paused` confere.
    fn drop(&mut self) {
        for id in &self.ids {
            let _ = std::process::Command::new(&self.docker)
                .args(["unpause", id])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
}

/// Descongela o que um backup interrompido deixou pausado. Roda ao iniciar e antes de cada
/// cópia de volume; o marcador de um container que o Docker não descongelou continua lá.
pub async fn resume_paused(ctx: &Ctx) {
    let dir = ctx.data_dir.join("paused");
    let Ok(mut entries) = tokio::fs::read_dir(&dir).await else { return };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_container_id(&name) || unpause(ctx, &name).await {
            let _ = tokio::fs::remove_file(entry.path()).await;
        }
    }
}

fn local_backup_path(data_dir: &Path, target: &BackupTarget, key: &str) -> Result<PathBuf, String> {
    let b = target.bucket.trim();
    let bucket_ok =
        !b.is_empty() && !b.contains("..") && b.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c));
    if !bucket_ok {
        return Err("nome de bucket inválido para armazenamento local".into());
    }
    let root = data_dir.join("backups").join(b);
    let rel = key.trim_start_matches('/');
    if rel.is_empty() || rel.contains("..") || rel.contains('\0') {
        return Err("chave de objeto inválida para armazenamento local".into());
    }
    Ok(root.join(rel))
}

async fn upload_artifact(
    data_dir: &Path,
    target: &BackupTarget,
    object_key: &str,
    artifact_path: &Path,
) -> Result<(), String> {
    if target.kind == "local" {
        let dest = local_backup_path(data_dir, target, object_key)?;
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| e.to_string())?;
        }
        tokio::fs::copy(artifact_path, &dest).await.map_err(|e| format!("falha ao gravar backup local: {e}"))?;
        return Ok(());
    }
    let cfg = s3_config_from_target(target);
    cfg.put_file_streaming(object_key, artifact_path, "application/gzip").await
}

async fn download_artifact(
    data_dir: &Path,
    target: &BackupTarget,
    object_key: &str,
    dest: &Path,
) -> Result<(), String> {
    if target.kind == "local" {
        let src = local_backup_path(data_dir, target, object_key)?;
        tokio::fs::copy(&src, dest).await.map_err(|e| format!("falha ao ler backup local {}: {e}", src.display()))?;
        return Ok(());
    }
    let cfg = s3_config_from_target(target);
    cfg.get_to_file(object_key, dest).await.map(drop)
}

async fn delete_artifact(data_dir: &Path, target: &BackupTarget, object_key: &str) -> Result<(), String> {
    if target.kind == "local" {
        let path = local_backup_path(data_dir, target, object_key)?;
        let _ = tokio::fs::remove_file(&path).await;
        return Ok(());
    }
    let cfg = s3_config_from_target(target);
    cfg.delete_object(object_key).await
}

pub async fn run_schedule(ctx: &Ctx, schedule_id: i64) -> Result<BackupRun, String> {
    let sched = ctx
        .db
        .backup_schedule(schedule_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "agendamento de backup não encontrado".to_string())?;
    execute_backup(ctx, Some(&sched), &sched.source_kind, sched.source_id, sched.target_id).await
}

pub async fn run_adhoc(
    ctx: &Ctx,
    source_kind: &str,
    source_id: Option<i64>,
    target_id: i64,
) -> Result<BackupRun, String> {
    execute_backup(ctx, None, source_kind, source_id, target_id).await
}

async fn execute_backup(
    ctx: &Ctx,
    sched: Option<&crate::db::BackupSchedule>,
    source_kind: &str,
    source_id: Option<i64>,
    target_id: i64,
) -> Result<BackupRun, String> {
    let target = ctx
        .db
        .backup_target(target_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "destino de backup não encontrado".to_string())?;

    let (source_name, ext) = match source_kind {
        "cais_db" => ("cais_db".to_string(), "sqlite.gz"),
        "database" => {
            let db_id = source_id.ok_or_else(|| "source_id obrigatório para backup de banco".to_string())?;
            let db = ctx
                .db
                .database(db_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "banco gerenciado não encontrado".to_string())?;
            let ext = if db.kind == "redis" { "tar.gz" } else { "sql.gz" };
            (db.name, ext)
        }
        "volume" => {
            let vol_id = source_id.ok_or_else(|| "source_id obrigatório para backup de volume".to_string())?;
            let vol =
                ctx.db.volume(vol_id).map_err(|e| e.to_string())?.ok_or_else(|| "volume não encontrado".to_string())?;
            if !crate::deploy::volume_is_usable(&ctx.db, &vol) {
                return Err(format!("o volume '{}' aponta para um volume gerenciado pelo cais", vol.name));
            }
            // Vínculo sem volume criado: um volume com esse nome é sobra de outro app.
            if !vol.provisioned {
                return Err(format!("o volume '{}' ainda não foi criado: faça o primeiro deploy do app", vol.name));
            }
            // O nome no Docker identifica um volume só; o nome dado pelo usuário se repete
            // entre apps, e a restauração iria para o volume errado.
            (vol.docker_name, "tar.gz")
        }
        other => return Err(format!("tipo de backup não suportado: {other}")),
    };

    let ts = now_unix();
    let object_key = format!("{source_kind}/{source_name}-{ts}.{ext}");
    let run = ctx
        .db
        .start_backup_run(sched.map(|s| s.id), Some(target.id), source_kind, &source_name, &object_key)
        .map_err(|e| e.to_string())?;

    let tmp_dir = ctx.data_dir.join("tmp").join(format!("backup-{}", run.id));
    tokio::fs::create_dir_all(&tmp_dir).await.map_err(|e| e.to_string())?;
    let _guard = CleanupDir(tmp_dir.clone());
    let artifact_path = tmp_dir.join(format!("payload.{ext}"));

    let res: Result<(u64, String), String> = async {
        match source_kind {
            "cais_db" => {
                let raw_bak = tmp_dir.join("cais-online.sqlite");
                ctx.db.online_backup(&raw_bak).map_err(|e| format!("falha no backup online SQLite: {e}"))?;
                compress_file_gz(&raw_bak, &artifact_path)?;
            }
            "database" => {
                let db_id = source_id.expect("validado acima");
                let db = ctx
                    .db
                    .database(db_id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "banco desapareceu".to_string())?;
                dump_database(ctx, &db, &artifact_path).await?;
            }
            "volume" => {
                let vol_id = source_id.expect("validado acima");
                let vol = ctx
                    .db
                    .volume(vol_id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "volume desapareceu".to_string())?;
                dump_volume(ctx, &vol.docker_name, &artifact_path).await?;
            }
            _ => unreachable!(),
        }

        let (size, checksum) = sha256_file_async(&artifact_path).await?;
        upload_artifact(&ctx.data_dir, &target, &object_key, &artifact_path).await?;
        Ok((size, checksum))
    }
    .await;

    match res {
        Ok((size, checksum)) => {
            let _ = ctx.db.finish_backup_run(run.id, size, &checksum, None);
            if let Some(s) = sched
                && let Ok(pruned) = ctx.db.prune_backup_runs_for_schedule(s.id, s.retain_count, s.retain_days)
            {
                for (tid, old_key) in pruned {
                    let tgt = match tid {
                        Some(id) if id != target.id => ctx.db.backup_target(id).ok().flatten(),
                        _ => Some(target.clone()),
                    };
                    if let Some(t) = tgt {
                        let _ = delete_artifact(&ctx.data_dir, &t, &old_key).await;
                    }
                }
            }
            ctx.db.backup_run(run.id).map_err(|e| e.to_string())?.ok_or_else(|| "backup_run ausente".into())
        }
        Err(err) => {
            let _ = ctx.db.finish_backup_run(run.id, 0, "", Some(&err));
            Err(err)
        }
    }
}

fn compress_file_gz(src: &Path, dst: &Path) -> Result<(), String> {
    let mut input = std::fs::File::open(src).map_err(|e| format!("falha abrindo {}: {e}", src.display()))?;
    let out = std::fs::File::create(dst).map_err(|e| format!("falha criando {}: {e}", dst.display()))?;
    let mut gz = GzEncoder::new(out, Compression::default());
    std::io::copy(&mut input, &mut gz).map_err(|e| format!("falha comprimindo backup: {e}"))?;
    gz.finish().map_err(|e| format!("falha finalizando gzip: {e}"))?;
    Ok(())
}

async fn dump_database(ctx: &Ctx, db: &crate::db::ManagedDatabase, dest_gz: &Path) -> Result<(), String> {
    if db.kind == "redis" {
        return dump_volume(ctx, &db.volume_name, dest_gz).await;
    }
    let container = db.container.as_deref().ok_or_else(|| "banco precisa estar em execução para backup".to_string())?;
    let mut cmd = Command::new(&ctx.docker);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    match db.kind.as_str() {
        "postgres" => {
            cmd.env("PGPASSWORD", &db.credentials.password);
            cmd.args([
                "exec",
                "-e",
                "PGPASSWORD",
                container,
                "pg_dump",
                "-U",
                &db.credentials.username,
                "-d",
                &db.credentials.database,
                "--no-owner",
                "--no-acl",
            ]);
        }
        "mysql" | "mariadb" => {
            let bin = if db.kind == "mariadb" { "mariadb-dump" } else { "mysqldump" };
            cmd.env("MYSQL_PWD", &db.credentials.password);
            cmd.args([
                "exec",
                "-e",
                "MYSQL_PWD",
                container,
                bin,
                "--single-transaction",
                "-u",
                &db.credentials.username,
                &db.credentials.database,
            ]);
        }
        "mongodb" => {
            let uri = crate::databases::connection_url(db);
            cmd.env("CAIS_DB_URI", uri);
            cmd.args([
                "exec",
                "-e",
                "CAIS_DB_URI",
                container,
                "sh",
                "-c",
                "mongodump --uri=\"$CAIS_DB_URI\" --archive",
            ]);
        }
        other => return Err(format!("dump não suportado para {other}")),
    }

    let out = tokio::time::timeout(DUMP_TIMEOUT, cmd.output())
        .await
        .map_err(|_| "dump excedeu tempo limite".to_string())?
        .map_err(|e| format!("falha ao rodar dump: {e}"))?;
    if !out.status.success() {
        return Err(format!("dump falhou: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let file = std::fs::File::create(dest_gz).map_err(|e| e.to_string())?;
    let mut gz = GzEncoder::new(file, Compression::default());
    gz.write_all(&out.stdout).map_err(|e| e.to_string())?;
    gz.finish().map_err(|e| e.to_string())?;
    Ok(())
}

/// Argumentos do container que exporta o volume: só leitura e sem rede. A pasta de espera de
/// uma restauração interrompida fica de fora: ela não é dado do app.
fn dump_volume_args(volume_name: &str) -> Vec<String> {
    [
        "--network",
        "none",
        "-v",
        &format!("{volume_name}:/vol:ro"),
        HELPER_IMAGE,
        "tar",
        "czf",
        "-",
        "--exclude=./.cais-restore",
        "--exclude=./.cais-old",
        "--exclude=./.cais-trash",
        "--exclude=./.cais-swap",
        "-C",
        "/vol",
        ".",
    ]
    .map(String::from)
    .to_vec()
}

/// Exporta o volume para `dest_tgz`. Volume com banco em arquivo é copiado com os containers
/// que o montam congelados; a saída do `tar` vai direto para o disco, nunca para a memória.
pub(crate) async fn dump_volume(ctx: &Ctx, volume_name: &str, dest_tgz: &Path) -> Result<(), String> {
    crate::deploy::validate_docker_volume_ref(volume_name)?;
    // Sozinho no volume: nenhum deploy sobe ou troca container enquanto a cópia acontece, e
    // dois backups não descongelam o container um do outro.
    let _alone = crate::deploy::VOLUME_OPS.write().await;
    // Sobra de um descongelamento que o Docker não atendeu: nova tentativa antes de seguir.
    resume_paused(ctx).await;
    let frozen = if volume_has_sqlite(ctx, volume_name).await {
        // Sem saber quem usa o volume não há como garantir a cópia: o backup falha, em vez
        // de sair "com sucesso" de um banco em movimento.
        Some(Frozen::freeze(ctx, containers_using_volume(ctx, volume_name).await?).await?)
    } else {
        None
    };
    let res = tar_volume(ctx, volume_name, dest_tgz).await;
    if let Some(frozen) = frozen {
        frozen.thaw(ctx).await;
    }
    res
}

async fn tar_volume(ctx: &Ctx, volume_name: &str, dest_tgz: &Path) -> Result<(), String> {
    let file = std::fs::File::create(dest_tgz).map_err(|e| format!("falha criando {}: {e}", dest_tgz.display()))?;
    // O stdout do container é o próprio arquivo de destino: nada passa pela memória.
    run_helper(ctx, &dump_volume_args(volume_name), Stdio::null(), Stdio::from(file), DUMP_TIMEOUT, "backup de volume")
        .await
}

/// Restaura o conteúdo de um volume. Os apps que o montam param antes e voltam depois: um
/// processo com o banco aberto continuaria gravando no arquivo antigo, já apagado.
async fn restore_volume(ctx: &Ctx, run: &BackupRun, archive: &Path) -> Result<String, String> {
    let docker_name = run.source_name.as_str();
    crate::deploy::validate_docker_volume_ref(docker_name)?;
    // Arquivo truncado ou corrompido é recusado aqui, antes de parar qualquer app.
    verify_gzip(archive).await?;

    // Sozinho no volume até o fim: espera os deploys que já estão trocando container e segura
    // os próximos, que só sobem o container novo depois de o conteúdo restaurado estar no lugar.
    let _alone = crate::deploy::VOLUME_OPS.write().await;

    // Só restaura em volume que ainda pertence a um app e foi criado para o vínculo: o nome
    // gravado no backup nunca vira, sozinho, o alvo de uma escrita no Docker. Lido já com a
    // trava: o que vale é o cadastro de agora, não o de antes de esperar um deploy.
    let mut links = ctx.db.volumes_by_docker_name(docker_name).map_err(|e| e.to_string())?;
    links.retain(|v| v.provisioned && crate::deploy::volume_is_usable(&ctx.db, v));
    if links.is_empty() {
        return Err(format!(
            "o volume '{docker_name}' não está mais vinculado a nenhum app; vincule-o antes de restaurar"
        ));
    }

    // Primeiro confere todos os apps, só depois para algum: sair no meio deixaria app parado.
    let mut apps = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for link in &links {
        if !seen.insert(link.app_id) {
            continue;
        }
        let Some(app) = ctx.db.app(link.app_id).map_err(|e| e.to_string())? else { continue };
        if ctx.db.has_active_deployment(app.id).map_err(|e| e.to_string())? {
            return Err(format!("há um deploy em andamento para '{}'; restaure depois que ele terminar", app.name));
        }
        apps.push(app);
    }

    let mut stopped = Vec::new();
    let mut res = Ok(());
    for app in apps {
        let Some(container) = app.container.as_deref() else { continue };
        match crate::deploy::docker_output(ctx, &["inspect", "-f", "{{.State.Running}}", container]).await {
            Ok(state) if state.trim() == "true" => {}
            Ok(_) => continue,
            Err(e) if e.to_ascii_lowercase().contains("no such") => continue,
            // Sem resposta do Docker não dá para dizer que o app está parado: não restaura.
            Err(e) => {
                res = Err(format!("não consegui ver se '{}' está rodando: {e}", app.name));
                break;
            }
        }
        let stop = crate::deploy::control_container(ctx, &app, crate::deploy::ContainerAction::Stop).await;
        // Entra na lista mesmo se o `stop` falhou: ele pode ter parado pela metade.
        stopped.push(app);
        if let Err(e) = stop {
            res = Err(format!("não consegui parar o app antes de restaurar: {e}"));
            break;
        }
    }
    // Container fora do cadastro (subido à mão, sobra de deploy) ainda com o volume montado
    // continuaria gravando durante a troca: a restauração não acontece.
    if res.is_ok() {
        res = match containers_using_volume(ctx, docker_name).await {
            Ok(ids) if ids.is_empty() => Ok(()),
            Ok(ids) => Err(format!(
                "ainda há container rodando com o volume montado ({}); pare-o antes de restaurar",
                ids.iter().map(|id| &id[..12]).collect::<Vec<_>>().join(", ")
            )),
            Err(e) => Err(e),
        };
    }
    if res.is_ok() {
        res = untar_volume(ctx, docker_name, archive).await;
    }

    // Religa mesmo se a restauração falhou: app parado é sempre pior.
    for app in stopped {
        match crate::deploy::control_container(ctx, &app, crate::deploy::ContainerAction::Start).await {
            Ok(upstream) => {
                let _ = ctx.db.set_app_upstream(app.id, upstream.as_deref());
            }
            Err(e) => log!("cais: não consegui religar '{}' depois de restaurar o volume: {e}", app.name),
        }
    }
    res.map(|()| format!("volume '{docker_name}' restaurado a partir do backup #{}", run.id))
}

/// Lê o `.tar.gz` até o fim: o gzip confere tamanho e CRC, então arquivo cortado ou
/// corrompido falha aqui. Em blocos, sem carregar o arquivo na memória.
async fn verify_gzip(archive: &Path) -> Result<(), String> {
    let path = archive.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path).map_err(|e| format!("falha abrindo o backup baixado: {e}"))?;
        let mut gz = GzDecoder::new(std::io::BufReader::new(file));
        std::io::copy(&mut gz, &mut std::io::sink())
            .map(drop)
            .map_err(|e| format!("o arquivo de backup está corrompido ou incompleto: {e}"))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Troca o conteúdo do volume pelo do backup sem nunca apagar o antigo antes de o novo estar
/// no lugar. O backup é extraído em `.cais-restore`; o conteúdo antigo é movido (não apagado)
/// para `.cais-old`; o novo entra; `.cais-old` vira `.cais-trash` num `mv` só, e é esse `mv`
/// que confirma a troca. Só então o antigo é apagado.
///
/// Extração que falha (arquivo ruim, disco cheio, tempo esgotado) deixa o volume como estava.
/// Queda no meio da troca deixa o conteúdo antigo inteiro em `.cais-old`, e a restauração
/// seguinte o devolve ao lugar antes de começar. `.cais-swap` marca que o novo já começou a
/// entrar: sem ele, o que está na raiz ainda é conteúdo antigo e não é apagado na volta.
/// Custa o espaço do backup extraído.
const RESTORE_SCRIPT: &str = "set -e
stage=/vol/.cais-restore
old=/vol/.cais-old
trash=/vol/.cais-trash
top() { find /vol -mindepth 1 -maxdepth 1 ! -name .cais-restore ! -name .cais-old ! -name .cais-trash ! -name .cais-swap \"$@\"; }
rm -rf \"$trash\"
if [ -d \"$old\" ]; then
  if [ -e /vol/.cais-swap ]; then top -exec rm -rf {} +; rm -f /vol/.cais-swap; fi
  find \"$old\" -mindepth 1 -maxdepth 1 -exec mv {} /vol/ \\;
  rmdir \"$old\"
fi
rm -f /vol/.cais-swap
rm -rf \"$stage\"
mkdir \"$stage\"
if ! tar xzf - -C \"$stage\"; then rm -rf \"$stage\"; exit 1; fi
rm -rf \"$stage/.cais-restore\" \"$stage/.cais-old\" \"$stage/.cais-trash\"
mkdir \"$old\"
top -exec mv {} \"$old\"/ \\;
: > /vol/.cais-swap
find \"$stage\" -mindepth 1 -maxdepth 1 -exec mv {} /vol/ \\;
rmdir \"$stage\"
mv \"$old\" \"$trash\"
rm -f /vol/.cais-swap
rm -rf \"$trash\"";

pub(crate) async fn untar_volume(ctx: &Ctx, docker_name: &str, archive: &Path) -> Result<(), String> {
    let file = std::fs::File::open(archive).map_err(|e| format!("falha abrindo o backup baixado: {e}"))?;
    let args =
        ["-i", "--network", "none", "-v", &format!("{docker_name}:/vol"), HELPER_IMAGE, "sh", "-c", RESTORE_SCRIPT]
            .map(String::from);
    run_helper(ctx, &args, Stdio::from(file), Stdio::null(), DUMP_TIMEOUT, "restauração de volume").await
}

/// Restaura um `BackupRun` baixando do S3/R2/local, verificando checksum e aplicando conforme `source_kind`.
pub async fn restore_run(ctx: &Ctx, run_id: i64) -> Result<String, String> {
    let run = ctx
        .db
        .backup_run(run_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "execução de backup não encontrada".to_string())?;
    let target_id = run.target_id.ok_or_else(|| "destino original do backup foi removido".to_string())?;
    let target = ctx
        .db
        .backup_target(target_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "destino do backup não encontrado".to_string())?;

    let tmp_dir = ctx.data_dir.join("tmp").join(format!("restore-{}", run.id));
    tokio::fs::create_dir_all(&tmp_dir).await.map_err(|e| e.to_string())?;
    let _guard = CleanupDir(tmp_dir.clone());
    let downloaded = tmp_dir.join("artifact.bin");
    download_artifact(&ctx.data_dir, &target, &run.object_key, &downloaded).await?;

    if !run.checksum.is_empty() {
        let (_, actual) = sha256_file_async(&downloaded).await?;
        if actual != run.checksum {
            return Err(format!("checksum inválido no arquivo baixado (esperado {}, obtido {actual})", run.checksum));
        }
    }

    match run.source_kind.as_str() {
        "cais_db" => {
            let target_db = ctx.data_dir.join("cais.db");
            verify_and_stage_sqlite_restore(&downloaded, &target_db)?;
            Ok("cais.db restaurado e validado com PRAGMA integrity_check; reinicie o serviço para reabrir o novo arquivo".into())
        }
        "database" => {
            let db = ctx
                .db
                .databases()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|d| d.name == run.source_name)
                .ok_or_else(|| format!("banco '{}' não encontrado para restore", run.source_name))?;
            crate::databases::import_restore(ctx, db.id, &downloaded).await
        }
        "volume" => restore_volume(ctx, &run, &downloaded).await,
        other => Err(format!("restore não suportado para {other}")),
    }
}

/// Descomprime backup SQLite em arquivo temporário, valida `PRAGMA integrity_check == "ok"`,
/// remove `-wal`/`-shm` antigos no destino e publica atomicamente.
pub fn verify_and_stage_sqlite_restore(archive_or_sqlite: &Path, target_db: &Path) -> Result<(), String> {
    let raw = std::fs::read(archive_or_sqlite).map_err(|e| format!("falha ao ler arquivo de restore: {e}"))?;
    let decoded = if raw.starts_with(&[0x1f, 0x8b]) {
        let mut dec = GzDecoder::new(&raw[..]);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).map_err(|e| format!("arquivo gzip de restore corrompido: {e}"))?;
        out
    } else {
        raw
    };

    let parent = target_db.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let staging = parent.join(format!(".cais-restore-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&staging);
    std::fs::write(&staging, &decoded).map_err(|e| format!("falha gravando staging de restore: {e}"))?;

    let integrity: String = {
        let conn = Connection::open(&staging).map_err(|e| format!("arquivo SQLite de restore inválido: {e}"))?;
        conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| format!("PRAGMA integrity_check falhou: {e}"))?
    };
    if !integrity.eq_ignore_ascii_case("ok") {
        let _ = std::fs::remove_file(&staging);
        return Err(format!("PRAGMA integrity_check reprovou o backup: {integrity}"));
    }

    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", target_db.display()));
        let _ = std::fs::remove_file(sidecar);
    }
    std::fs::rename(&staging, target_db).map_err(|e| format!("falha ao substituir {}: {e}", target_db.display()))?;

    let verify_conn = Connection::open(target_db).map_err(|e| format!("falha ao reabrir SQLite restaurado: {e}"))?;
    let post_check: String = verify_conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|e| format!("rechecagem após restore falhou: {e}"))?;
    if !post_check.eq_ignore_ascii_case("ok") {
        return Err(format!("rechecagem integrity_check após restore falhou: {post_check}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use crate::deploy::test_ctx;

    #[tokio::test]
    async fn cais_db_online_backup_and_restore_remove_wal_shm_and_verify_integrity() {
        let dir = std::env::temp_dir().join(format!("cais-backups-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("cais.db");
        let db = Db::open(&db_path.to_string_lossy()).unwrap();
        let target = db.create_backup_target("local", "local", None, "local", "daily", "", "k", "s").unwrap();
        let sched = db.create_backup_schedule("self", "cais_db", None, target.id, "0 2 * * *", 2, 30, true).unwrap();
        let (ctx, _tx) = test_ctx(db.clone(), dir.clone());

        let run = run_schedule(&ctx, sched.id).await.unwrap();
        assert_eq!(run.status, "succeeded");
        assert!(run.size_bytes > 0 && run.checksum.len() == 64);

        // Simula sidecars -wal / -shm antigos no destino e restaura verificando integridade.
        let restore_target = dir.join("restored.db");
        std::fs::write(format!("{}-wal", restore_target.display()), b"stale-wal").unwrap();
        std::fs::write(format!("{}-shm", restore_target.display()), b"stale-shm").unwrap();
        let bak_file = local_backup_path(&dir, &target, &run.object_key).unwrap();
        verify_and_stage_sqlite_restore(&bak_file, &restore_target).unwrap();
        assert!(!Path::new(&format!("{}-wal", restore_target.display())).exists());
        assert!(!Path::new(&format!("{}-shm", restore_target.display())).exists());
        let restored_conn = Connection::open(&restore_target).unwrap();
        let check: String = restored_conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(check, "ok");

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cais-backups-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Docker de mentira que anota cada chamada em `docker.log` e sempre responde com sucesso.
    #[cfg(unix)]
    fn fake_docker(dir: &Path) -> String {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("docker");
        std::fs::write(&bin, format!("#!/bin/sh\necho \"$@\" >> {}/docker.log\nexit 0\n", dir.display())).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin.to_string_lossy().into_owned()
    }

    #[test]
    fn checksum_em_blocos_bate_com_o_calculo_em_memoria_e_aguenta_arquivo_grande() {
        let dir = temp_dir("sha");
        let vazio = dir.join("vazio");
        std::fs::write(&vazio, b"").unwrap();
        let (n, h) = sha256_file(&vazio).unwrap();
        assert_eq!((n, h.as_str()), (0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

        // 48 MiB escritos e lidos em blocos: tamanho fora de múltiplo do buffer de propósito.
        let grande = dir.join("grande");
        let bloco: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        let mut esperado = Sha256::new();
        let mut f = std::fs::File::create(&grande).unwrap();
        for _ in 0..48 {
            f.write_all(&bloco).unwrap();
            esperado.update(&bloco);
        }
        f.write_all(b"fim").unwrap();
        esperado.update(b"fim");
        drop(f);
        let hex: String = esperado.finalize().iter().map(|b| format!("{b:02x}")).collect();
        let inicio = std::time::Instant::now();
        let (n, h) = sha256_file(&grande).unwrap();
        assert_eq!((n, h), (48 * 1024 * 1024 + 3, hex));
        assert!(inicio.elapsed() < Duration::from_secs(60), "checksum lento demais: {:?}", inicio.elapsed());
        assert!(sha256_file(&dir.join("nao-existe")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn copia_dos_arquivos_com_o_app_congelado_abre_integra_e_com_tudo_que_foi_confirmado() {
        // O app (esta conexão) tem escritas confirmadas que só existem no -wal. Copiar
        // banco + -wal com o processo parado é o que o backup de volume faz sob `docker pause`.
        let dir = temp_dir("frozen");
        let origem = dir.join("app.db");
        let app = Connection::open(&origem).unwrap();
        app.pragma_update(None, "journal_mode", "WAL").unwrap();
        app.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        app.execute_batch("CREATE TABLE pedidos (id INTEGER PRIMARY KEY, valor TEXT NOT NULL);").unwrap();
        for i in 0..2000 {
            app.execute("INSERT INTO pedidos (valor) VALUES (?1)", [format!("pedido-{i}")]).unwrap();
        }
        let wal = PathBuf::from(format!("{}-wal", origem.display()));
        assert!(std::fs::metadata(&wal).unwrap().len() > 0, "o teste precisa de dados só no -wal");

        let copia = dir.join("copia");
        std::fs::create_dir_all(&copia).unwrap();
        std::fs::copy(&origem, copia.join("app.db")).unwrap();
        std::fs::copy(&wal, copia.join("app.db-wal")).unwrap();

        let restaurado = Connection::open(copia.join("app.db")).unwrap();
        let check: String = restaurado.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(check, "ok");
        let total: i64 = restaurado.query_row("SELECT COUNT(*) FROM pedidos", [], |r| r.get(0)).unwrap();
        assert_eq!(total, 2000, "pedido confirmado não pode sumir do backup");

        // Sem o -wal (cópia só do .db, como um backup ingênuo faria) os pedidos somem.
        let ingenuo = dir.join("ingenuo.db");
        std::fs::copy(&origem, &ingenuo).unwrap();
        let perdido = Connection::open(&ingenuo).unwrap();
        let sobrou = perdido.query_row("SELECT COUNT(*) FROM pedidos", [], |r| r.get::<_, i64>(0)).unwrap_or(0);
        assert!(sobrou < 2000, "o cenário deixou de exercitar o -wal");
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn copia_de_volume_monta_so_leitura_sem_rede_e_recusa_nome_perigoso() {
        let args = dump_volume_args("cais-vol-1-dados");
        assert!(args.iter().any(|a| a == "cais-vol-1-dados:/vol:ro"));
        assert!(args.windows(2).any(|w| w[0] == "--network" && w[1] == "none"));
        assert!(!args.iter().any(|a| a == "--privileged"));
        for (ok, id) in [
            (true, "0123456789ab"),
            (true, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
            (false, ""),
            (false, "abc"),
            (false, "-f"),
            (false, "--all"),
            (false, "../../etc/passwd"),
            (false, "0123456789zz"),
        ] {
            assert_eq!(is_container_id(id), ok, "{id:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn congelar_marca_antes_de_pausar_e_o_inicio_descongela_o_que_ficou_para_tras() {
        let dir = temp_dir("freeze");
        let (mut ctx, _tx) = test_ctx(Db::open(":memory:").unwrap(), dir.clone());
        ctx.docker = fake_docker(&dir);
        let log = || std::fs::read_to_string(dir.join("docker.log")).unwrap_or_default();
        let id = "0123456789abcdef";

        let frozen = Frozen::freeze(&ctx, vec![id.to_string()]).await.unwrap();
        assert!(dir.join("paused").join(id).exists(), "sem marcador, uma queda deixa o app pausado");
        assert!(log().contains(&format!("pause {id}")));
        frozen.thaw(&ctx).await;
        assert!(log().contains(&format!("unpause {id}")));
        assert!(!dir.join("paused").join(id).exists());

        // O cais caiu no meio de um backup: sobrou o marcador. Nome estranho não vira argumento.
        std::fs::write(dir.join("paused").join("fedcba9876543210"), b"").unwrap();
        std::fs::write(dir.join("paused").join("--all"), b"").unwrap();
        resume_paused(&ctx).await;
        let depois = log();
        assert!(depois.contains("unpause fedcba9876543210"));
        assert!(!depois.contains("--all"), "nome de arquivo virou argumento do docker");
        assert_eq!(std::fs::read_dir(dir.join("paused")).unwrap().count(), 0);

        // Tarefa cancelada antes do descongelamento: o Drop descongela.
        drop(Frozen::freeze(&ctx, vec!["aaaaaaaaaaaa".into()]).await.unwrap());
        for _ in 0..50 {
            if log().contains("unpause aaaaaaaaaaaa") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(log().contains("unpause aaaaaaaaaaaa"));

        // Um container não pausa: nada de cópia pela metade. Os já pausados voltam e o erro sobe.
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::remove_dir_all(dir.join("paused"));
        let teimoso = dir.join("docker-teimoso");
        std::fs::write(
            &teimoso,
            format!(
                "#!/bin/sh\necho \"$@\" >> {d}/docker.log\nif [ \"$1 $2\" = \"pause cccccccccccc\" ]; then echo 'cannot pause' >&2; exit 1; fi\nif [ \"$1 $2\" = \"pause dddddddddddd\" ]; then echo 'Container dddddddddddd is not running' >&2; exit 1; fi\nexit 0\n",
                d = dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&teimoso, std::fs::Permissions::from_mode(0o755)).unwrap();
        ctx.docker = teimoso.to_string_lossy().into_owned();
        // Container que parou sozinho entre a listagem e a pausa não impede a cópia.
        let ok = Frozen::freeze(&ctx, vec!["bbbbbbbbbbbb".into(), "dddddddddddd".into()]).await.unwrap();
        assert_eq!(ok.ids, ["bbbbbbbbbbbb"]);
        ok.thaw(&ctx).await;
        let err = Frozen::freeze(&ctx, vec!["bbbbbbbbbbbb".into(), "cccccccccccc".into()]).await.err().unwrap();
        assert!(err.contains("cccccccccccc"), "{err}");
        let fim = log();
        assert!(fim.matches("unpause bbbbbbbbbbbb").count() == 2 && fim.contains("unpause cccccccccccc"), "{fim}");
        assert_eq!(std::fs::read_dir(dir.join("paused")).unwrap().count(), 0, "marcador esquecido");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sem_marcador_nao_pausa_e_auxiliar_que_estoura_o_tempo_e_derrubado() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("helper");
        let (mut ctx, _tx) = test_ctx(Db::open(":memory:").unwrap(), dir.clone());
        ctx.docker = fake_docker(&dir);
        let log = || std::fs::read_to_string(dir.join("docker.log")).unwrap_or_default();

        // `paused` é um arquivo: o marcador não grava. Pausar assim deixaria o app congelado
        // sem registro se o cais caísse.
        std::fs::write(dir.join("paused"), b"").unwrap();
        let err = Frozen::freeze(&ctx, vec!["aaaaaaaaaaaa".into()]).await.err().unwrap();
        assert!(err.contains("registrar a pausa"), "{err}");
        assert!(!log().contains("pause"), "pausou sem marcador: {}", log());
        std::fs::remove_file(dir.join("paused")).unwrap();

        // O container auxiliar não termina: ele é removido pelo nome antes de o erro voltar,
        // para não continuar mexendo no volume com o app já religado.
        let lento = dir.join("docker-lento");
        std::fs::write(
            &lento,
            format!(
                "#!/bin/sh\necho \"$@\" >> {d}/docker.log\nif [ \"$1\" = run ]; then sleep 5; fi\nexit 0\n",
                d = dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&lento, std::fs::Permissions::from_mode(0o755)).unwrap();
        ctx.docker = lento.to_string_lossy().into_owned();
        let args = dump_volume_args("cais-vol-1-dados");
        assert!(args.iter().any(|a| a == "--exclude=./.cais-restore"));
        let err = run_helper(&ctx, &args, Stdio::null(), Stdio::null(), Duration::from_millis(300), "backup de volume")
            .await
            .unwrap_err();
        assert!(err.contains("tempo limite"), "{err}");
        let depois = log();
        let nome = depois
            .lines()
            .find_map(|l| l.strip_prefix("run --rm --name "))
            .and_then(|l| l.split(' ').next())
            .expect("o auxiliar precisa de nome")
            .to_string();
        assert!(nome.starts_with("cais-bkp-"), "{nome}");
        assert!(depois.contains(&format!("rm -f {nome}")), "{depois}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn copia_de_volume_espera_o_deploy_que_esta_trocando_o_container() {
        let dir = temp_dir("lock");
        let (mut ctx, _tx) = test_ctx(Db::open(":memory:").unwrap(), dir.clone());
        ctx.docker = fake_docker(&dir);
        let log = || std::fs::read_to_string(dir.join("docker.log")).unwrap_or_default();

        // O deploy segura a leitura enquanto troca o container; a cópia só começa depois.
        let deploy = crate::deploy::VOLUME_OPS.read().await;
        let destino = dir.join("v.tgz");
        let copia = {
            let (ctx, destino) = (ctx.clone(), destino.clone());
            tokio::spawn(async move { dump_volume(&ctx, "cais-vol-1-dados", &destino).await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(log().is_empty(), "a cópia começou com o deploy no meio: {}", log());
        drop(deploy);
        copia.await.unwrap().unwrap();
        assert!(log().contains("cais-vol-1-dados:/vol:ro"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restaurar_volume_so_escreve_em_volume_que_ainda_pertence_a_um_app() {
        let dir = temp_dir("restore");
        let db = Db::open(":memory:").unwrap();
        let (mut ctx, _tx) = test_ctx(db.clone(), dir.clone());
        ctx.docker = fake_docker(&dir);
        let arquivo = dir.join("b.tar.gz");
        let mut gz = GzEncoder::new(std::fs::File::create(&arquivo).unwrap(), Compression::default());
        gz.write_all(b"conteudo").unwrap();
        gz.finish().unwrap();
        let run = |source: &str| BackupRun {
            id: 1,
            schedule_id: None,
            target_id: None,
            source_kind: "volume".into(),
            source_name: source.into(),
            object_key: "k".into(),
            size_bytes: 1,
            checksum: String::new(),
            status: "succeeded".into(),
            error: None,
            started_at: String::new(),
            finished_at: None,
        };
        let log = || std::fs::read_to_string(dir.join("docker.log")).unwrap_or_default();

        // Nome que não é de nenhum app, nome de banco gerenciado e nome em forma de opção.
        for alvo in ["cais-vol-99-dados", "cais-db-pg", "-v", "/etc", "a:/etc"] {
            assert!(restore_volume(&ctx, &run(alvo), &arquivo).await.is_err(), "restaurou em {alvo}");
        }
        assert!(!log().contains("/vol"), "nenhum volume pode ter sido montado: {}", log());

        let app = db.upsert_app(&crate::db::test_spec("loja")).unwrap();
        let vol = db.create_volume(app.id, "dados", "/data", false, true).unwrap().unwrap();
        // Vínculo sem volume criado: um volume com esse nome é sobra de outro app.
        assert!(restore_volume(&ctx, &run(&vol.docker_name), &arquivo).await.is_err());
        assert!(!log().contains("/vol"), "{}", log());
        db.set_volume_provisioned(vol.id).unwrap();
        restore_volume(&ctx, &run(&vol.docker_name), &arquivo).await.unwrap();
        assert!(log().contains(&format!("{}:/vol", vol.docker_name)));

        // Arquivo cortado: recusado antes de qualquer coisa ser apagada do volume.
        let antes = log();
        let cortado = dir.join("cortado.tar.gz");
        let inteiro = std::fs::read(&arquivo).unwrap();
        std::fs::write(&cortado, &inteiro[..inteiro.len() - 4]).unwrap();
        let err = restore_volume(&ctx, &run(&vol.docker_name), &cortado).await.unwrap_err();
        assert!(err.contains("corrompido"), "{err}");
        assert_eq!(log(), antes, "volume tocado com backup inválido");

        // Container que o cais não conhece ainda monta o volume: nada é trocado sob ele.
        use std::os::unix::fs::PermissionsExt;
        let intruso = dir.join("docker-intruso");
        std::fs::write(
            &intruso,
            format!(
                "#!/bin/sh\necho \"$@\" >> {d}/docker.log\nif [ \"$1\" = ps ]; then echo 0123456789abcdef; fi\nexit 0\n",
                d = dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&intruso, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut ctx_intruso = ctx.clone();
        ctx_intruso.docker = intruso.to_string_lossy().into_owned();
        let antes = log().matches(":/vol").count();
        let err = restore_volume(&ctx_intruso, &run(&vol.docker_name), &arquivo).await.unwrap_err();
        assert!(err.contains("0123456789ab"), "{err}");
        assert_eq!(log().matches(":/vol").count(), antes, "restaurou com outro container no volume");

        // Deploy em andamento: a restauração espera, em vez de trocar o banco sob o deploy.
        db.enqueue(app.id, None).unwrap();
        db.claim_next().unwrap();
        let err = restore_volume(&ctx, &run(&vol.docker_name), &arquivo).await.unwrap_err();
        assert!(err.contains("deploy em andamento"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
