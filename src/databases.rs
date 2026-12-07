//! Provisionamento 1-clique de bancos gerenciados (`postgres`, `pgvector`, `redis`, `mysql`,
//! `mariadb`, `mongodb`), rede privada `cais-proj-{slug}`, auto-wiring e restore.

use crate::compose::project_network_name;
use crate::db::{DatabaseCredentials, ManagedDatabase};
use crate::deploy::{Ctx, docker_output, ensure_network, validate_name, write_env_file, write_mode_file};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

const ALPHANUM: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

pub fn generate_password(len: usize) -> Result<String, String> {
    let mut raw = vec![0u8; len];
    getrandom::fill(&mut raw).map_err(|e| format!("sem entropia para senha de banco: {e}"))?;
    Ok(raw.into_iter().map(|b| ALPHANUM[b as usize % ALPHANUM.len()] as char).collect())
}

fn validate_version(version: &str) -> Result<String, String> {
    let v = version.trim();
    if v.is_empty() {
        return Ok(String::new());
    }
    let ok = v.len() <= 32 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !ok {
        return Err("versão de banco inválida".into());
    }
    Ok(v.to_string())
}

/// Retorna `(imagem_docker, porta_interna, usuario_padrao)` para o engine solicitado.
pub fn resolve_image(kind: &str, version: &str, pgvector: bool) -> Result<(String, u16, &'static str), String> {
    let ver = validate_version(version)?;
    match kind {
        "postgres" => {
            if pgvector {
                let tag = if ver.is_empty() || ver == "latest" {
                    "pg17".to_string()
                } else if ver.starts_with("pg") {
                    ver
                } else {
                    format!("pg{ver}")
                };
                Ok((format!("pgvector/pgvector:{tag}"), 5432, "postgres"))
            } else {
                let tag = if ver.is_empty() { "17-alpine".to_string() } else { ver };
                Ok((format!("postgres:{tag}"), 5432, "postgres"))
            }
        }
        "redis" => {
            let tag = if ver.is_empty() { "7-alpine".to_string() } else { ver };
            Ok((format!("redis:{tag}"), 6379, "default"))
        }
        "mysql" => {
            let tag = if ver.is_empty() { "8.4".to_string() } else { ver };
            Ok((format!("mysql:{tag}"), 3306, "app"))
        }
        "mariadb" => {
            let tag = if ver.is_empty() { "11".to_string() } else { ver };
            Ok((format!("mariadb:{tag}"), 3306, "app"))
        }
        "mongodb" => {
            let tag = if ver.is_empty() { "8".to_string() } else { ver };
            Ok((format!("mongo:{tag}"), 27017, "root"))
        }
        other => Err(format!("tipo de banco não suportado: {other}")),
    }
}

pub fn connection_url(db: &ManagedDatabase) -> String {
    let c = &db.credentials;
    match db.kind.as_str() {
        "postgres" => {
            format!("postgresql://{}:{}@{}:{}/{}", c.username, c.password, c.internal_host, c.internal_port, c.database)
        }
        "redis" => format!("redis://:{}@{}:{}", c.password, c.internal_host, c.internal_port),
        "mysql" | "mariadb" => {
            format!("mysql://{}:{}@{}:{}/{}", c.username, c.password, c.internal_host, c.internal_port, c.database)
        }
        "mongodb" => format!(
            "mongodb://{}:{}@{}:{}/{}?authSource=admin",
            c.username, c.password, c.internal_host, c.internal_port, c.database
        ),
        _ => String::new(),
    }
}

pub fn wire_env_key(kind: &str) -> &'static str {
    if kind == "redis" { "REDIS_URL" } else { "DATABASE_URL" }
}

fn data_mount_path(kind: &str) -> &'static str {
    match kind {
        "postgres" => "/var/lib/postgresql/data",
        "redis" => "/data",
        "mysql" | "mariadb" => "/var/lib/mysql",
        "mongodb" => "/data/db",
        _ => "/data",
    }
}

/// Cria, registra (com credenciais cifradas pelo NativeVault) e inicia um banco gerenciado.
pub async fn create_and_start(
    ctx: &Ctx,
    environment_id: Option<i64>,
    name: &str,
    kind: &str,
    version: &str,
    pgvector: bool,
    expose_public: bool,
) -> Result<ManagedDatabase, String> {
    validate_name(name)?;
    let (image, internal_port, default_user) = resolve_image(kind, version, pgvector)?;
    let proj_slug = ctx.db.environment_project_slug(environment_id).map_err(|e| e.to_string())?;
    let network = project_network_name(&proj_slug);
    let container = format!("cais-db-{name}");
    let volume_name = format!("cais-db-{name}-data");

    let password = generate_password(28)?;
    let db_name = if kind == "redis" { String::new() } else { name.replace('-', "_") };
    let creds = DatabaseCredentials {
        username: default_user.to_string(),
        password,
        database: db_name,
        internal_host: container.clone(),
        internal_port,
    };

    let public_port =
        if expose_public { Some(ctx.db.claim_next_port(20000, 29999).map_err(|e| e.to_string())?) } else { None };

    let rec = ctx
        .db
        .create_database(
            environment_id,
            name,
            kind,
            if version.trim().is_empty() { "latest" } else { version.trim() },
            pgvector,
            &volume_name,
            &network,
            public_port,
            &creds,
        )
        .map_err(|e| format!("falha ao registrar banco: {e}"))?;

    if let Err(e) = spawn_database_container(ctx, &rec, &image).await {
        let _ = ctx.db.set_database_runtime(rec.id, None, "error", public_port);
        return Err(e);
    }

    let _ = ctx.db.set_database_runtime(rec.id, Some(&container), "running", public_port);
    ctx.db.database(rec.id).map_err(|e| e.to_string())?.ok_or_else(|| "banco desapareceu após criação".into())
}

async fn spawn_database_container(ctx: &Ctx, db: &ManagedDatabase, image: &str) -> Result<(), String> {
    ensure_network(ctx, &db.network_name).await?;
    let container = format!("cais-db-{}", db.name);
    let _ = docker_output(ctx, &["rm", "-f", &container]).await;
    docker_output(ctx, &["volume", "create", &db.volume_name]).await?;
    docker_output(ctx, &["pull", image]).await?;

    let mut args = vec![
        "run".to_string(),
        "-d".into(),
        "--name".into(),
        container.clone(),
        "--restart".into(),
        "unless-stopped".into(),
        "--security-opt=no-new-privileges".into(),
        "--network".into(),
        db.network_name.clone(),
        "--label".into(),
        format!("cais.db={}", db.name),
        "-v".into(),
        format!("{}:{}", db.volume_name, data_mount_path(&db.kind)),
    ];

    if let Some(pp) = db.public_port {
        args.push("-p".into());
        args.push(format!("{pp}:{}", db.credentials.internal_port));
    }

    let env_path = ctx.data_dir.join(format!("db-env-{}", db.id));
    let mut cleanup_env = false;

    if db.kind == "redis" {
        let dir = ctx.data_dir.join("db-files").join(&db.name);
        tokio::fs::create_dir_all(&dir).await.map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).await;
        }
        let conf_path = dir.join("redis.conf");
        let conf = format!("requirepass {}\nappendonly yes\n", db.credentials.password);
        write_mode_file(&conf_path, conf.as_bytes(), 0o444).await?;
        let abs = std::fs::canonicalize(&conf_path).map_err(|e| e.to_string())?;
        args.extend(["-v".into(), format!("{}:/usr/local/etc/redis/redis.conf:ro", abs.display())]);
        args.push(image.to_string());
        args.extend(["redis-server".into(), "/usr/local/etc/redis/redis.conf".into()]);
    } else {
        let mut envs: BTreeMap<String, String> = BTreeMap::new();
        match db.kind.as_str() {
            "postgres" => {
                envs.insert("POSTGRES_USER".into(), db.credentials.username.clone());
                envs.insert("POSTGRES_PASSWORD".into(), db.credentials.password.clone());
                envs.insert("POSTGRES_DB".into(), db.credentials.database.clone());
            }
            "mysql" => {
                envs.insert("MYSQL_ROOT_PASSWORD".into(), db.credentials.password.clone());
                envs.insert("MYSQL_USER".into(), db.credentials.username.clone());
                envs.insert("MYSQL_PASSWORD".into(), db.credentials.password.clone());
                envs.insert("MYSQL_DATABASE".into(), db.credentials.database.clone());
            }
            "mariadb" => {
                envs.insert("MARIADB_ROOT_PASSWORD".into(), db.credentials.password.clone());
                envs.insert("MARIADB_USER".into(), db.credentials.username.clone());
                envs.insert("MARIADB_PASSWORD".into(), db.credentials.password.clone());
                envs.insert("MARIADB_DATABASE".into(), db.credentials.database.clone());
            }
            "mongodb" => {
                envs.insert("MONGO_INITDB_ROOT_USERNAME".into(), db.credentials.username.clone());
                envs.insert("MONGO_INITDB_ROOT_PASSWORD".into(), db.credentials.password.clone());
                envs.insert("MONGO_INITDB_DATABASE".into(), db.credentials.database.clone());
            }
            _ => {}
        }
        let content: String = envs.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
        write_env_file(&env_path, &content).await?;
        cleanup_env = true;
        args.extend(["--env-file".into(), env_path.to_string_lossy().into_owned()]);
        args.push(image.to_string());
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let res = docker_output(ctx, &arg_refs).await;
    if cleanup_env {
        let _ = tokio::fs::remove_file(&env_path).await;
    }
    res.map(drop)
}

pub async fn start(ctx: &Ctx, id: i64) -> Result<ManagedDatabase, String> {
    let db = ctx.db.database(id).map_err(|e| e.to_string())?.ok_or_else(|| "banco não encontrado".to_string())?;
    if let Some(ref c) = db.container
        && docker_output(ctx, &["start", c]).await.is_ok()
    {
        let _ = ctx.db.set_database_runtime(id, Some(c), "running", db.public_port);
        return ctx.db.database(id).map_err(|e| e.to_string())?.ok_or_else(|| "banco não encontrado".into());
    }
    let (image, _, _) = resolve_image(&db.kind, &db.version, db.pgvector)?;
    spawn_database_container(ctx, &db, &image).await?;
    let c = format!("cais-db-{}", db.name);
    let _ = ctx.db.set_database_runtime(id, Some(&c), "running", db.public_port);
    ctx.db.database(id).map_err(|e| e.to_string())?.ok_or_else(|| "banco não encontrado".into())
}

pub async fn stop(ctx: &Ctx, id: i64) -> Result<ManagedDatabase, String> {
    let db = ctx.db.database(id).map_err(|e| e.to_string())?.ok_or_else(|| "banco não encontrado".to_string())?;
    if let Some(ref c) = db.container {
        let _ = docker_output(ctx, &["stop", c]).await;
    }
    let _ = ctx.db.set_database_runtime(id, db.container.as_deref(), "stopped", db.public_port);
    ctx.db.database(id).map_err(|e| e.to_string())?.ok_or_else(|| "banco não encontrado".into())
}

pub async fn delete(ctx: &Ctx, id: i64) -> Result<bool, String> {
    let Some(db) = ctx.db.database(id).map_err(|e| e.to_string())? else {
        return Ok(false);
    };
    if let Some(ref c) = db.container {
        let _ = docker_output(ctx, &["rm", "-f", c]).await;
    }
    let _ = docker_output(ctx, &["volume", "rm", "-f", &db.volume_name]).await;
    let _ = tokio::fs::remove_dir_all(ctx.data_dir.join("db-files").join(&db.name)).await;
    ctx.db.delete_database(id).map_err(|e| e.to_string())
}

/// Conecta um banco a um app (`DATABASE_URL`/`REDIS_URL` no cofre do app + mesma rede privada Docker).
pub async fn wire_to_app(ctx: &Ctx, db_id: i64, app_id: i64) -> Result<(String, String), String> {
    let db = ctx.db.database(db_id).map_err(|e| e.to_string())?.ok_or_else(|| "banco não encontrado".to_string())?;
    let app = ctx.db.app(app_id).map_err(|e| e.to_string())?.ok_or_else(|| "app não encontrado".to_string())?;

    let env_key = wire_env_key(&db.kind).to_string();
    let url = connection_url(&db);
    ctx.db
        .patch_env(app_id, &BTreeMap::from([(env_key.clone(), url)]), &[])
        .map_err(|e| format!("falha ao gravar variável no app: {e}"))?;

    ensure_network(ctx, &db.network_name).await?;
    if let Some(ref db_cont) = db.container {
        let _ = docker_output(ctx, &["network", "connect", &db.network_name, db_cont]).await;
    }
    if let Some(ref app_cont) = app.container {
        let _ = docker_output(ctx, &["network", "connect", &db.network_name, app_cont]).await;
    }
    Ok((env_key, format!("{}:{}", db.credentials.internal_host, db.credentials.internal_port)))
}

/// `docker exec -i <container> psql|mysql|mariadb` com a senha só no ambiente (nunca no argv).
/// `None` para engines sem cliente SQL (redis, mongodb).
fn sql_client_command(ctx: &Ctx, db: &ManagedDatabase, container: &str) -> Option<Command> {
    let mut cmd = Command::new(&ctx.docker);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    match db.kind.as_str() {
        "postgres" => {
            cmd.env("PGPASSWORD", &db.credentials.password);
            cmd.args([
                "exec",
                "-i",
                "-e",
                "PGPASSWORD",
                container,
                "psql",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                &db.credentials.username,
                "-d",
                &db.credentials.database,
            ]);
        }
        "mysql" | "mariadb" => {
            let bin = if db.kind == "mariadb" { "mariadb" } else { "mysql" };
            cmd.env("MYSQL_PWD", &db.credentials.password);
            cmd.args([
                "exec",
                "-i",
                "-e",
                "MYSQL_PWD",
                container,
                bin,
                "-u",
                &db.credentials.username,
                &db.credentials.database,
            ]);
        }
        _ => return None,
    }
    Some(cmd)
}

const MAX_SQL_OUTPUT: usize = 64 * 1024;
const MAX_SQL_STDERR: usize = 16 * 1024;
const SQL_TIMEOUT: Duration = Duration::from_secs(120);

/// Corta `s` em até `max` bytes sem partir um caractere UTF-8.
pub fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Roda SQL no banco gerenciado e devolve a saída do cliente (psql/mysql/mariadb).
pub async fn run_sql(ctx: &Ctx, db_id: i64, sql: &str) -> Result<String, String> {
    let db = ctx.db.database(db_id).map_err(|e| e.to_string())?.ok_or_else(|| "banco não encontrado".to_string())?;
    if sql.trim().is_empty() {
        return Err("informe o SQL".into());
    }
    let container = db.container.as_deref().ok_or_else(|| "o banco não está rodando".to_string())?;
    let Some(mut cmd) = sql_client_command(ctx, &db, container) else {
        return Err(format!("consulta SQL só vale para postgres, mysql e mariadb (este banco é {})", db.kind));
    };
    let mut child = cmd.spawn().map_err(|e| format!("falha ao executar docker exec: {e}"))?;
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    // Escrita, leituras e espera andam juntas e sob o mesmo prazo: escrever tudo antes de ler
    // travaria com SQL grande e saída grande (os dois pipes cheios).
    let run = async {
        let write = async move {
            if let Some(mut stdin) = stdin {
                // BrokenPipe é normal se o cliente sai antes (erro de SQL): o stderr explica.
                let _ = stdin.write_all(sql.as_bytes()).await;
                let _ = stdin.shutdown().await;
            }
        };
        let read_out = async {
            let mut kept = Vec::new();
            if let Some(mut out) = stdout {
                let mut chunk = [0u8; 8192];
                while let Ok(n) = out.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    kept.extend_from_slice(&chunk[..n]);
                    if kept.len() > MAX_SQL_OUTPUT {
                        // Passou do teto: encerra o cliente em vez de guardar a saída inteira na memória.
                        let _ = child.start_kill();
                        break;
                    }
                }
            }
            kept
        };
        let (_, out, err) = tokio::join!(write, read_out, drain_capped(stderr, MAX_SQL_STDERR));
        (out, err, child.wait().await)
    };
    // kill_on_drop: estourou o prazo, o `docker exec` morre junto com o child.
    let (out, err, status) =
        tokio::time::timeout(SQL_TIMEOUT, run).await.map_err(|_| "consulta excedeu 120 s".to_string())?;
    let truncated = out.len() > MAX_SQL_OUTPUT;
    if !truncated && !status.map_err(|e| e.to_string())?.success() {
        return Err(format!("SQL falhou: {}", String::from_utf8_lossy(&err).trim()));
    }
    let stdout = String::from_utf8_lossy(&out);
    if stdout.trim().is_empty() {
        return Ok("(sem saída)".into());
    }
    if truncated {
        return Ok(format!(
            "{}\n… (saída cortada em 64 KiB: o cliente foi encerrado e os comandos depois deste ponto podem não ter rodado)",
            truncate_utf8(&stdout, MAX_SQL_OUTPUT)
        ));
    }
    Ok(stdout.into_owned())
}

/// Lê o pipe até o fim, mas guarda só os primeiros `cap` bytes: o resto é descartado sem ocupar
/// memória e o processo nunca trava com o pipe cheio.
async fn drain_capped<R: tokio::io::AsyncRead + Unpin>(reader: Option<R>, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let Some(mut reader) = reader else {
        return kept;
    };
    let mut chunk = [0u8; 8192];
    while let Ok(n) = reader.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        kept.extend_from_slice(&chunk[..n.min(cap.saturating_sub(kept.len()))]);
    }
    kept
}

/// Importa um dump SQL/tar/archive para o banco em execução (sem passar senha no argv).
pub async fn import_restore(ctx: &Ctx, db_id: i64, dump_path: &Path) -> Result<String, String> {
    let db = ctx.db.database(db_id).map_err(|e| e.to_string())?.ok_or_else(|| "banco não encontrado".to_string())?;
    let container = db.container.as_deref().ok_or_else(|| "o banco não está rodando".to_string())?;
    let bytes = tokio::fs::read(dump_path).await.map_err(|e| format!("falha ao ler dump: {e}"))?;
    let plain = maybe_gunzip(&bytes, dump_path)?;

    let mut cmd = match sql_client_command(ctx, &db, container) {
        Some(cmd) => cmd,
        None => {
            let mut cmd = Command::new(&ctx.docker);
            cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
            cmd
        }
    };
    match db.kind.as_str() {
        "postgres" | "mysql" | "mariadb" => {}
        "mongodb" => {
            let uri = connection_url(&db);
            cmd.env("CAIS_DB_URI", uri);
            cmd.args([
                "exec",
                "-i",
                "-e",
                "CAIS_DB_URI",
                container,
                "sh",
                "-c",
                "mongorestore --uri=\"$CAIS_DB_URI\" --archive --drop",
            ]);
        }
        "redis" => {
            return Err("restore direto de Redis deve ser feito via restore de volume/RDB".into());
        }
        other => return Err(format!("restore não suportado para {other}")),
    }

    let mut child = cmd.spawn().map_err(|e| format!("falha ao executar docker exec: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&plain).await.map_err(|e| format!("falha enviando dump ao container: {e}"))?;
        let _ = stdin.shutdown().await;
    }
    let out = tokio::time::timeout(Duration::from_secs(10 * 60), child.wait_with_output())
        .await
        .map_err(|_| "restore excedeu 10 minutos".to_string())?
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("restore falhou: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(format!("restore concluído em {} ({} bytes)", db.name, plain.len()))
}

fn maybe_gunzip(bytes: &[u8], path: &Path) -> Result<Vec<u8>, String> {
    let is_gz = path.extension().is_some_and(|e| e == "gz") || bytes.starts_with(&[0x1f, 0x8b]);
    if !is_gz {
        return Ok(bytes.to_vec());
    }
    use std::io::Read;
    let mut dec = flate2::read::GzDecoder::new(bytes);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).map_err(|e| format!("falha ao descomprimir .gz: {e}"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_images_including_pgvector_and_generates_alnum_passwords() {
        assert_eq!(resolve_image("postgres", "", false).unwrap(), ("postgres:17-alpine".into(), 5432, "postgres"));
        assert_eq!(resolve_image("postgres", "17", true).unwrap(), ("pgvector/pgvector:pg17".into(), 5432, "postgres"));
        assert_eq!(resolve_image("redis", "7.4", false).unwrap(), ("redis:7.4".into(), 6379, "default"));
        assert!(resolve_image("postgres", "17;rm -rf /", false).is_err());

        let pw = generate_password(28).unwrap();
        assert_eq!(pw.len(), 28);
        assert!(pw.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn truncate_utf8_never_splits_a_char() {
        assert_eq!(truncate_utf8("abc", 10), "abc");
        // "é" ocupa 2 bytes: cortar no byte 2 cairia no meio dele.
        assert_eq!(truncate_utf8("aéb", 2), "a");
        assert_eq!(truncate_utf8("aéb", 3), "aé");
    }

    #[tokio::test]
    async fn run_sql_pipes_sql_to_the_client_and_rejects_non_sql_engines() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("cais-run-sql-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake_docker = dir.join("docker");
        // Docker falso: o "cliente SQL" devolve o próprio stdin, e confere que a senha não veio no argv.
        std::fs::write(
            &fake_docker,
            "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = \"segredo123\" ] && exit 9; done\ncat\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_docker, std::fs::Permissions::from_mode(0o755)).unwrap();

        let (mut ctx, _tx) = crate::deploy::test_ctx(crate::db::Db::open(":memory:").unwrap(), dir.clone());
        ctx.docker = fake_docker.display().to_string();
        let creds = |db: &str| DatabaseCredentials {
            username: "app".into(),
            password: "segredo123".into(),
            database: db.into(),
            internal_host: "h".into(),
            internal_port: 5432,
        };
        let pg = ctx.db.create_database(None, "pg1", "postgres", "17", false, "v1", "n1", None, &creds("pg1")).unwrap();
        let rd = ctx.db.create_database(None, "rd1", "redis", "7", false, "v2", "n2", None, &creds("")).unwrap();

        assert_eq!(run_sql(&ctx, pg.id, "select 1;").await.unwrap_err(), "o banco não está rodando");
        ctx.db.set_database_runtime(pg.id, Some("cais-db-pg1"), "running", None).unwrap();
        ctx.db.set_database_runtime(rd.id, Some("cais-db-rd1"), "running", None).unwrap();

        assert_eq!(run_sql(&ctx, pg.id, "select 1;").await.unwrap(), "select 1;");
        assert_eq!(run_sql(&ctx, pg.id, "   ").await.unwrap_err(), "informe o SQL");
        assert!(run_sql(&ctx, rd.id, "select 1;").await.unwrap_err().contains("postgres, mysql e mariadb"));
        assert_eq!(run_sql(&ctx, 9999, "select 1;").await.unwrap_err(), "banco não encontrado");

        let big = "x".repeat(MAX_SQL_OUTPUT + 10);
        let out = run_sql(&ctx, pg.id, &big).await.unwrap();
        assert!(out.contains("(saída cortada em 64 KiB"));

        // Saída sem fim (um `select` enorme): para no teto e encerra o cliente, sem esperar o prazo.
        let endless = dir.join("docker-yes");
        std::fs::write(&endless, "#!/bin/sh\nexec yes linha\n").unwrap();
        std::fs::set_permissions(&endless, std::fs::Permissions::from_mode(0o755)).unwrap();
        ctx.docker = endless.display().to_string();
        let out = tokio::time::timeout(std::time::Duration::from_secs(10), run_sql(&ctx, pg.id, "select 1;"))
            .await
            .expect("o teto de saída tem que encerrar o cliente")
            .unwrap();
        assert!(out.starts_with("linha\nlinha") && out.contains("(saída cortada em 64 KiB"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
