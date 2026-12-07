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

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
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

        let bytes = tokio::fs::read(&artifact_path).await.map_err(|e| e.to_string())?;
        let size = bytes.len() as u64;
        let checksum = hex_sha256(&bytes);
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

async fn dump_volume(ctx: &Ctx, volume_name: &str, dest_tgz: &Path) -> Result<(), String> {
    let mut cmd = Command::new(&ctx.docker);
    cmd.args([
        "run",
        "--rm",
        "-v",
        &format!("{volume_name}:/vol:ro"),
        "alpine:3.20",
        "tar",
        "czf",
        "-",
        "-C",
        "/vol",
        ".",
    ]);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let out = tokio::time::timeout(DUMP_TIMEOUT, cmd.output())
        .await
        .map_err(|_| "backup de volume excedeu tempo limite".to_string())?
        .map_err(|e| format!("falha ao exportar volume: {e}"))?;
    if !out.status.success() {
        return Err(format!("tar do volume falhou: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    tokio::fs::write(dest_tgz, &out.stdout).await.map_err(|e| e.to_string())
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
        let bytes = tokio::fs::read(&downloaded).await.map_err(|e| e.to_string())?;
        let actual = hex_sha256(&bytes);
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
        "volume" => {
            let bytes = tokio::fs::read(&downloaded).await.map_err(|e| e.to_string())?;
            let mut cmd = Command::new(&ctx.docker);
            cmd.args([
                "run",
                "--rm",
                "-i",
                "-v",
                &format!("{}:/vol", run.source_name),
                "alpine:3.20",
                "sh",
                "-c",
                "rm -rf /vol/* /vol/.[!.]* && tar xzf - -C /vol",
            ]);
            cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
            let mut child = cmd.spawn().map_err(|e| format!("falha ao iniciar restore de volume: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                stdin.write_all(&bytes).await.map_err(|e| e.to_string())?;
                let _ = stdin.shutdown().await;
            }
            let out = tokio::time::timeout(DUMP_TIMEOUT, child.wait_with_output())
                .await
                .map_err(|_| "restore de volume excedeu tempo limite".to_string())?
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!("restore do volume falhou: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            Ok(format!("volume '{}' restaurado a partir do backup #{}", run.source_name, run.id))
        }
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
}
