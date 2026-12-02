//! SQLite embutido: schema, migrations, cofre de segredos e fila de deploys.

use crate::vault::NativeVault;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    vault: NativeVault,
}

const SENSITIVE_SETTINGS: &[&str] = &["hook_secret", "cloudflare_token"];

const MIGRATIONS: &[&str] = &[
    "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
     CREATE TABLE apps (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        source_kind TEXT NOT NULL CHECK (source_kind IN ('image','git')),
        source TEXT NOT NULL,
        git_ref TEXT,
        port INTEGER,
        host_port INTEGER,
        env TEXT NOT NULL DEFAULT '{}',
        container TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     CREATE TABLE deployments (
        id INTEGER PRIMARY KEY,
        app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
        status TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','failed')),
        error TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        started_at TEXT,
        finished_at TEXT
     );
     CREATE INDEX deployments_status ON deployments(status, id);
     CREATE TABLE deployment_logs (
        id INTEGER PRIMARY KEY,
        deployment_id INTEGER NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
        line TEXT NOT NULL,
        at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     CREATE INDEX deployment_logs_dep ON deployment_logs(deployment_id, id);",
    // 2: domínio público do app e o endereço local (upstream) do container no ar.
    "ALTER TABLE apps ADD COLUMN domain TEXT;
     ALTER TABLE apps ADD COLUMN upstream TEXT;
     CREATE UNIQUE INDEX apps_domain ON apps(domain) WHERE domain IS NOT NULL;",
    // 3: deploy a cada push (token do repositório privado, commit exato) e remoção de app
    // pela mesma fila dos deploys.
    "ALTER TABLE apps ADD COLUMN git_token TEXT;
     ALTER TABLE apps ADD COLUMN auto_deploy INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE deployments ADD COLUMN kind TEXT NOT NULL DEFAULT 'deploy' CHECK (kind IN ('deploy','destroy'));
     ALTER TABLE deployments ADD COLUMN commit_sha TEXT;",
    // 4: vault DEKs por app, build vs runtime, healthcheck/cgroups, fencing tokens e estágios.
    "CREATE TABLE vault_deks (
        scope TEXT PRIMARY KEY,
        encrypted_dek TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     ALTER TABLE apps ADD COLUMN build_env TEXT NOT NULL DEFAULT '{}';
     ALTER TABLE apps ADD COLUMN build_secrets TEXT NOT NULL DEFAULT '{}';
     ALTER TABLE apps ADD COLUMN health_path TEXT NOT NULL DEFAULT '/';
     ALTER TABLE apps ADD COLUMN health_timeout_secs INTEGER NOT NULL DEFAULT 60;
     ALTER TABLE apps ADD COLUMN health_status_max INTEGER NOT NULL DEFAULT 399;
     ALTER TABLE apps ADD COLUMN drain_secs INTEGER NOT NULL DEFAULT 5;
     ALTER TABLE apps ADD COLUMN memory_mb INTEGER;
     ALTER TABLE apps ADD COLUMN cpus REAL;
     ALTER TABLE apps ADD COLUMN pids_limit INTEGER NOT NULL DEFAULT 256;
     ALTER TABLE apps ADD COLUMN live_fence INTEGER NOT NULL DEFAULT 0;
     CREATE TABLE deployments_new (
        id INTEGER PRIMARY KEY,
        app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
        kind TEXT NOT NULL DEFAULT 'deploy' CHECK (kind IN ('deploy','destroy')),
        commit_sha TEXT,
        status TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','failed','cancelled')),
        stage TEXT NOT NULL DEFAULT 'queued',
        fence_token INTEGER NOT NULL DEFAULT 0,
        image_tag TEXT,
        error TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        started_at TEXT,
        finished_at TEXT
     );
     INSERT INTO deployments_new (id, app_id, kind, commit_sha, status, stage, error, created_at, started_at, finished_at)
     SELECT id, app_id, kind, commit_sha, status, status, error, created_at, started_at, finished_at FROM deployments;
     DROP TABLE deployments;
     ALTER TABLE deployments_new RENAME TO deployments;
     CREATE INDEX deployments_status ON deployments(status, id);",
];

#[derive(Debug, Clone, Serialize)]
pub struct App {
    pub id: i64,
    pub name: String,
    pub source_kind: String,
    pub source: String,
    pub git_ref: Option<String>,
    pub port: Option<u16>,
    pub host_port: Option<u16>,
    /// Nunca sai pela API: só as chaves são expostas (ver `api::AppView`).
    #[serde(skip)]
    pub env: BTreeMap<String, String>,
    pub container: Option<String>,
    /// Domínio público roteado pelo proxy (ex.: app.exemplo.com.br).
    pub domain: Option<String>,
    /// Endereço local do container no ar (ex.: 127.0.0.1:20001); gravado pelo deploy.
    pub upstream: Option<String>,
    /// Token de leitura do repositório privado. Nunca sai pela API nem vai para log.
    #[serde(skip)]
    pub git_token: Option<String>,
    /// Faz deploy sozinho a cada push no branch do app (webhook do GitHub).
    pub auto_deploy: bool,
    /// Variáveis não secretas disponíveis apenas no build. Nunca saem pela API.
    #[serde(skip)]
    pub build_env: BTreeMap<String, String>,
    /// Segredos disponíveis apenas no build (cifrados em repouso). Nunca saem pela API.
    #[serde(skip)]
    pub build_secrets: BTreeMap<String, String>,
    pub health_path: String,
    pub health_timeout_secs: u64,
    pub health_status_max: u16,
    pub drain_secs: u64,
    pub memory_mb: Option<u64>,
    pub cpus: Option<f64>,
    pub pids_limit: u32,
    pub live_fence: i64,
}

/// Campo tri-estado para updates parciais não-destrutivos (`POST` existente e `PATCH`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PatchField<T> {
    #[default]
    Absent,
    Null,
    Value(T),
}

impl<T> PatchField<T> {
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> PatchField<U> {
        match self {
            Self::Absent => PatchField::Absent,
            Self::Null => PatchField::Null,
            Self::Value(v) => PatchField::Value(f(v)),
        }
    }

    pub fn as_deref(&self) -> PatchField<&T::Target>
    where
        T: std::ops::Deref,
    {
        match self {
            Self::Absent => PatchField::Absent,
            Self::Null => PatchField::Null,
            Self::Value(v) => PatchField::Value(v.deref()),
        }
    }

    pub fn as_ref(&self) -> PatchField<&T> {
        match self {
            Self::Absent => PatchField::Absent,
            Self::Null => PatchField::Null,
            Self::Value(v) => PatchField::Value(v),
        }
    }

    #[cfg(test)]
    pub fn from_nullable(opt: Option<T>) -> Self {
        match opt {
            Some(v) => Self::Value(v),
            None => Self::Null,
        }
    }

    #[cfg(test)]
    pub fn from_keep_none(opt: Option<T>) -> Self {
        match opt {
            Some(v) => Self::Value(v),
            None => Self::Absent,
        }
    }

    pub fn deserialize_with<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error>
    where
        T: Deserialize<'de>,
    {
        match Option::<T>::deserialize(deserializer)? {
            Some(v) => Ok(Self::Value(v)),
            None => Ok(Self::Null),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for PatchField<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::deserialize_with(deserializer)
    }
}

/// Especificação completa de app usada em testes (`None` mantém segredos e limpa opcionais).
#[cfg(test)]
pub struct AppSpec<'a> {
    pub name: &'a str,
    pub source_kind: &'a str,
    pub source: &'a str,
    pub git_ref: Option<&'a str>,
    pub port: Option<u16>,
    pub host_port: Option<u16>,
    pub domain: Option<&'a str>,
    pub env: Option<&'a BTreeMap<String, String>>,
    /// Como `env`: None mantém o token gravado; Some("") apaga.
    pub git_token: Option<&'a str>,
    pub auto_deploy: bool,
    pub build_env: Option<&'a BTreeMap<String, String>>,
    pub build_secrets: Option<&'a BTreeMap<String, String>>,
    pub health_path: &'a str,
    pub health_timeout_secs: u64,
    pub health_status_max: u16,
    pub drain_secs: u64,
    pub memory_mb: Option<u64>,
    pub cpus: Option<f64>,
    pub pids_limit: u32,
}

/// Patch parcial por ID (`PATCH /api/apps/{id}`).
pub struct AppPatch<'a> {
    pub name: Option<&'a str>,
    pub source_kind: Option<&'a str>,
    pub source: Option<&'a str>,
    pub git_ref: PatchField<&'a str>,
    pub port: PatchField<u16>,
    pub host_port: PatchField<u16>,
    pub domain: PatchField<&'a str>,
    pub env: PatchField<&'a BTreeMap<String, String>>,
    pub git_token: PatchField<&'a str>,
    pub auto_deploy: PatchField<bool>,
    pub build_env: PatchField<&'a BTreeMap<String, String>>,
    pub build_secrets: PatchField<&'a BTreeMap<String, String>>,
    pub health_path: PatchField<&'a str>,
    pub health_timeout_secs: PatchField<u64>,
    pub health_status_max: PatchField<u16>,
    pub drain_secs: PatchField<u64>,
    pub memory_mb: PatchField<u64>,
    pub cpus: PatchField<f64>,
    pub pids_limit: PatchField<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Deployment {
    pub id: i64,
    pub app_id: i64,
    /// "deploy" ou "destroy" (remoção do app e dos seus containers).
    pub kind: String,
    /// Commit publicado. Enquanto o deploy espera na fila é o sha citado pelo aviso do webhook
    /// (só uma pista); depois do fetch passa a ser o commit realmente baixado.
    pub commit_sha: Option<String>,
    pub status: String,
    pub stage: String,
    pub fence_token: i64,
    pub image_tag: Option<String>,
    pub error: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InterruptedRecovery {
    pub failed: Vec<(i64, i64)>,
    pub needs_cleanup: Vec<(i64, i64)>,
}

impl InterruptedRecovery {
    pub fn is_empty(&self) -> bool {
        self.failed.is_empty() && self.needs_cleanup.is_empty()
    }
}

type R<T> = rusqlite::Result<T>;

fn vault_err(msg: String) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(msg)))
}

enum TargetApp<'a> {
    ByName(&'a str),
    ById(i64),
}

fn hook_domain_conflict_err() -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error { code: rusqlite::ErrorCode::ConstraintViolation, extended_code: 2067 },
        Some("hook_domain".to_string()),
    )
}

fn resolve_opt<T>(patch: PatchField<T>, existing: Option<T>) -> Option<T> {
    match patch {
        PatchField::Absent => existing,
        PatchField::Null => None,
        PatchField::Value(v) => Some(v),
    }
}

fn resolve_clearable_str(patch: PatchField<&str>, existing: Option<String>) -> Option<String> {
    match patch {
        PatchField::Absent => existing,
        PatchField::Null | PatchField::Value("") => None,
        PatchField::Value(v) => Some(v.to_string()),
    }
}

fn resolve_default<T>(patch: PatchField<T>, existing: Option<T>, default: T) -> T {
    match patch {
        PatchField::Absent => existing.unwrap_or(default),
        PatchField::Null => default,
        PatchField::Value(v) => v,
    }
}

fn resolve_map(
    patch: PatchField<&BTreeMap<String, String>>,
    existing: Option<BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    match patch {
        PatchField::Absent => existing.unwrap_or_default(),
        PatchField::Null => BTreeMap::new(),
        PatchField::Value(m) => m.clone(),
    }
}

#[cfg(test)]
pub fn test_spec(name: &str) -> AppSpec<'_> {
    AppSpec {
        name,
        source_kind: "image",
        source: "nginx",
        git_ref: None,
        port: None,
        host_port: None,
        domain: None,
        env: None,
        git_token: None,
        auto_deploy: false,
        build_env: None,
        build_secrets: None,
        health_path: "/",
        health_timeout_secs: 60,
        health_status_max: 399,
        drain_secs: 5,
        memory_mb: None,
        cpus: None,
        pids_limit: 256,
    }
}

/// Remoção na fila ou rodando (subconsulta sobre `deployments d`, a completar com o app).
const DESTROY_PENDING: &str =
    "SELECT 1 FROM deployments d WHERE d.kind = 'destroy' AND d.status IN ('queued','running')";

const APP_SELECT_COLS: &str = "a.id, a.name, a.source_kind, a.source, a.git_ref, a.port, a.host_port, a.env, a.container, a.domain, a.upstream, a.git_token, a.auto_deploy, a.build_env, a.build_secrets, a.health_path, a.health_timeout_secs, a.health_status_max, a.drain_secs, a.memory_mb, a.cpus, a.pids_limit, a.live_fence, vd.encrypted_dek";
const DEP_COLS: &str =
    "id, app_id, status, error, created_at, started_at, finished_at, kind, commit_sha, stage, fence_token, image_tag";

fn decrypt_app_field(dek: Option<&[u8; 32]>, app_name: &str, field: &str, raw: &str) -> R<String> {
    if NativeVault::is_encrypted(raw) {
        let dek = dek.ok_or_else(|| vault_err(format!("DEK ausente em vault_deks para app:{app_name}")))?;
        NativeVault::decrypt_with_dek(dek, &format!("cais:v1:app:{app_name}:{field}"), raw).map_err(vault_err)
    } else {
        Ok(raw.to_string())
    }
}

fn row_app(vault: &NativeVault, r: &rusqlite::Row) -> R<App> {
    let name: String = r.get(1)?;
    let raw_env: String = r.get(7)?;
    let raw_git_token: Option<String> = r.get(11)?;
    let raw_build_env: String = r.get(13)?;
    let raw_build_secrets: String = r.get(14)?;
    let wrapped_dek: Option<String> = r.get(23)?;

    let needs_dek = NativeVault::is_encrypted(&raw_env)
        || NativeVault::is_encrypted(&raw_build_secrets)
        || raw_git_token.as_deref().is_some_and(NativeVault::is_encrypted);
    let dek = if needs_dek {
        let wrapped = wrapped_dek.ok_or_else(|| vault_err(format!("DEK ausente em vault_deks para app:{name}")))?;
        Some(Zeroizing::new(vault.unwrap_dek(&format!("app:{name}"), &wrapped).map_err(vault_err)?))
    } else {
        None
    };

    let env_plain = Zeroizing::new(decrypt_app_field(dek.as_deref(), &name, "env", &raw_env)?);
    let bs_plain = Zeroizing::new(decrypt_app_field(dek.as_deref(), &name, "build_secrets", &raw_build_secrets)?);
    let git_token = match raw_git_token {
        Some(raw) => Some(decrypt_app_field(dek.as_deref(), &name, "git_token", &raw)?),
        None => None,
    };

    let health_timeout_secs = u64::try_from(r.get::<_, i64>(16)?).unwrap_or(60).max(1);
    let health_status_max = u16::try_from(r.get::<_, i64>(17)?).unwrap_or(399);
    let drain_secs = u64::try_from(r.get::<_, i64>(18)?).unwrap_or(5);
    let memory_mb = r.get::<_, Option<i64>>(19)?.and_then(|v| u64::try_from(v).ok());
    let pids_limit = u32::try_from(r.get::<_, i64>(21)?).unwrap_or(256).max(16);

    Ok(App {
        id: r.get(0)?,
        name,
        source_kind: r.get(2)?,
        source: r.get(3)?,
        git_ref: r.get(4)?,
        port: r.get(5)?,
        host_port: r.get(6)?,
        env: serde_json::from_str(&env_plain).unwrap_or_default(),
        container: r.get(8)?,
        domain: r.get(9)?,
        upstream: r.get(10)?,
        git_token,
        auto_deploy: r.get(12)?,
        build_env: serde_json::from_str(&raw_build_env).unwrap_or_default(),
        build_secrets: serde_json::from_str(&bs_plain).unwrap_or_default(),
        health_path: r.get(15)?,
        health_timeout_secs,
        health_status_max,
        drain_secs,
        memory_mb,
        cpus: r.get(20)?,
        pids_limit,
        live_fence: r.get(22)?,
    })
}

fn row_dep(r: &rusqlite::Row) -> R<Deployment> {
    Ok(Deployment {
        id: r.get(0)?,
        app_id: r.get(1)?,
        status: r.get(2)?,
        error: r.get(3)?,
        created_at: r.get(4)?,
        started_at: r.get(5)?,
        finished_at: r.get(6)?,
        kind: r.get(7)?,
        commit_sha: r.get(8)?,
        stage: r.get(9)?,
        fence_token: r.get(10)?,
        image_tag: r.get(11)?,
    })
}

impl Db {
    pub fn open_with_vault(path: &str, vault: NativeVault) -> R<Db> {
        Db::migrate(Connection::open(path)?, vault)
    }

    pub fn open(path: &str) -> R<Db> {
        let vault = if path == ":memory:" {
            NativeVault::ephemeral()
        } else {
            let parent =
                Path::new(path).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
            NativeVault::open(parent).map_err(vault_err)?
        };
        Self::open_with_vault(path, vault)
    }

    fn migrate(mut conn: Connection, vault: NativeVault) -> R<Db> {
        // Painel e proxy abrem o mesmo arquivo e podem iniciar no mesmo instante.
        conn.pragma_update(None, "busy_timeout", 10_000)?;
        // A troca para WAL (só no primeiro start) devolve BUSY sem consultar o busy_timeout
        // quando o outro processo está fazendo a mesma coisa: insiste por até 5 s.
        let mut tries = 0;
        while let Err(e) = conn.pragma_update(None, "journal_mode", "WAL") {
            tries += 1;
            if tries > 200 || e.sqlite_error_code() != Some(rusqlite::ErrorCode::DatabaseBusy) {
                return Err(e);
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        // Mantém foreign_keys OFF durante migrations que reconstroem tabelas pai (ex.: deployments)
        // para não apagar deployment_logs em cascata ou bloquear DROP TABLE.
        conn.pragma_update(None, "foreign_keys", "OFF")?;
        loop {
            // IMMEDIATE pega a trava de escrita ANTES de ler a versão: o segundo processo
            // espera e já enxerga a migration aplicada, em vez de tentar aplicá-la de novo.
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            let Some(sql) = MIGRATIONS.get(version as usize) else { break };
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", version + 1)?;
            tx.commit()?;
        }
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Ok(Db { conn: Arc::new(Mutex::new(conn)), vault })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // Um panic com o lock tomado não corrompe o SQLite; seguimos com a conexão.
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn setting(&self, key: &str) -> R<Option<String>> {
        let raw: Option<String> =
            self.conn().query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0)).optional()?;
        match raw {
            Some(val) if SENSITIVE_SETTINGS.contains(&key) && NativeVault::is_encrypted(&val) => {
                self.vault.decrypt_setting(key, &val).map(Some).map_err(vault_err)
            }
            other => Ok(other),
        }
    }

    pub fn set_setting(&self, key: &str, value: &str) -> R<()> {
        let stored = if SENSITIVE_SETTINGS.contains(&key) {
            self.vault.encrypt_setting(key, value).map_err(vault_err)?
        } else {
            value.to_string()
        };
        self.conn().execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, stored],
        )?;
        Ok(())
    }

    /// Define `hook_domain` atomicamente em `Immediate`, retornando `false` se algum app já usa o domínio.
    pub fn set_hook_domain(&self, domain: Option<&str>) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let clean = domain.filter(|d| !d.is_empty());
        if let Some(d) = clean {
            let used: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM apps WHERE domain = ?1)", [d], |r| r.get(0))?;
            if used {
                return Ok(false);
            }
        }
        tx.execute(
            "INSERT INTO settings (key, value) VALUES ('hook_domain', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [clean.unwrap_or("")],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Cria ou atualiza pelo nome em `Immediate` (helper para testes).
    #[cfg(test)]
    pub fn upsert_app(&self, s: &AppSpec) -> R<App> {
        let patch = AppPatch {
            name: Some(s.name),
            source_kind: Some(s.source_kind),
            source: Some(s.source),
            git_ref: PatchField::from_nullable(s.git_ref),
            port: PatchField::from_nullable(s.port),
            host_port: PatchField::from_nullable(s.host_port),
            domain: PatchField::from_nullable(s.domain),
            env: PatchField::from_keep_none(s.env),
            git_token: PatchField::from_keep_none(s.git_token),
            auto_deploy: PatchField::Value(s.auto_deploy),
            build_env: PatchField::from_keep_none(s.build_env),
            build_secrets: PatchField::from_keep_none(s.build_secrets),
            health_path: PatchField::Value(s.health_path),
            health_timeout_secs: PatchField::Value(s.health_timeout_secs),
            health_status_max: PatchField::Value(s.health_status_max),
            drain_secs: PatchField::Value(s.drain_secs),
            memory_mb: PatchField::from_nullable(s.memory_mb),
            cpus: PatchField::from_nullable(s.cpus),
            pids_limit: PatchField::Value(s.pids_limit),
        };
        self.upsert_patch_checked(s.name, &patch, |_| Ok(()))
    }

    pub fn upsert_patch_checked(
        &self,
        name: &str,
        patch: &AppPatch,
        validate: impl FnOnce(&App) -> Result<(), String>,
    ) -> R<App> {
        Ok(self.write_app_tx(TargetApp::ByName(name), patch, validate)?.expect("upsert sempre retorna app"))
    }

    pub fn patch_app_checked(
        &self,
        id: i64,
        patch: &AppPatch,
        validate: impl FnOnce(&App) -> Result<(), String>,
    ) -> R<Option<App>> {
        self.write_app_tx(TargetApp::ById(id), patch, validate)
    }

    fn write_app_tx(
        &self,
        target: TargetApp<'_>,
        p: &AppPatch<'_>,
        validate: impl FnOnce(&App) -> Result<(), String>,
    ) -> R<Option<App>> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing = match target {
            TargetApp::ByName(name) => tx
                .query_row(
                    &format!(
                        "SELECT {APP_SELECT_COLS} FROM apps a
                         LEFT JOIN vault_deks vd ON vd.scope = 'app:' || a.name
                         WHERE a.name = ?1"
                    ),
                    [name],
                    |r| row_app(&self.vault, r),
                )
                .optional()?,
            TargetApp::ById(id) => {
                let row = tx
                    .query_row(
                        &format!(
                            "SELECT {APP_SELECT_COLS} FROM apps a
                             LEFT JOIN vault_deks vd ON vd.scope = 'app:' || a.name
                             WHERE a.id = ?1"
                        ),
                        [id],
                        |r| row_app(&self.vault, r),
                    )
                    .optional()?;
                if row.is_none() {
                    return Ok(None);
                }
                row
            }
        };

        if let Some(ref cur) = existing {
            let doomed: bool =
                tx.query_row(&format!("SELECT EXISTS ({DESTROY_PENDING} AND d.app_id = ?1)"), [cur.id], |r| r.get(0))?;
            if doomed {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            if let Some(new_name) = p.name
                && new_name != cur.name
            {
                return Err(rusqlite::Error::InvalidParameterName("o nome do app não pode ser alterado".into()));
            }
        }

        let name = existing
            .as_ref()
            .map(|a| a.name.clone())
            .or_else(|| p.name.map(str::to_string))
            .ok_or_else(|| rusqlite::Error::InvalidParameterName("nome do app obrigatório".into()))?;
        let source_kind = p
            .source_kind
            .map(str::to_string)
            .or_else(|| existing.as_ref().map(|a| a.source_kind.clone()))
            .ok_or_else(|| rusqlite::Error::InvalidParameterName("origem obrigatória".into()))?;
        let source = p
            .source
            .map(str::to_string)
            .or_else(|| existing.as_ref().map(|a| a.source.clone()))
            .ok_or_else(|| rusqlite::Error::InvalidParameterName("fonte obrigatória".into()))?;

        let git_ref = resolve_clearable_str(p.git_ref, existing.as_ref().and_then(|a| a.git_ref.clone()));
        let port = resolve_opt(p.port, existing.as_ref().and_then(|a| a.port));
        let host_port = resolve_opt(p.host_port, existing.as_ref().and_then(|a| a.host_port));
        let domain = resolve_clearable_str(p.domain, existing.as_ref().and_then(|a| a.domain.clone()));
        let git_token = resolve_clearable_str(p.git_token, existing.as_ref().and_then(|a| a.git_token.clone()));
        let auto_deploy = resolve_default(p.auto_deploy, existing.as_ref().map(|a| a.auto_deploy), false);
        let env = resolve_map(p.env, existing.as_ref().map(|a| a.env.clone()));
        let build_env = resolve_map(p.build_env, existing.as_ref().map(|a| a.build_env.clone()));
        let build_secrets = resolve_map(p.build_secrets, existing.as_ref().map(|a| a.build_secrets.clone()));
        let health_path = resolve_default(
            p.health_path.map(str::to_string),
            existing.as_ref().map(|a| a.health_path.clone()),
            "/".to_string(),
        );
        let health_timeout_secs =
            resolve_default(p.health_timeout_secs, existing.as_ref().map(|a| a.health_timeout_secs), 60);
        let health_status_max =
            resolve_default(p.health_status_max, existing.as_ref().map(|a| a.health_status_max), 399);
        let drain_secs = resolve_default(p.drain_secs, existing.as_ref().map(|a| a.drain_secs), 5);
        let memory_mb = resolve_opt(p.memory_mb, existing.as_ref().and_then(|a| a.memory_mb));
        let cpus = resolve_opt(p.cpus, existing.as_ref().and_then(|a| a.cpus));
        let pids_limit = resolve_default(p.pids_limit, existing.as_ref().map(|a| a.pids_limit), 256);

        let mut candidate = App {
            id: existing.as_ref().map(|a| a.id).unwrap_or(0),
            name,
            source_kind,
            source,
            git_ref,
            port,
            host_port,
            env,
            container: existing.as_ref().and_then(|a| a.container.clone()),
            domain,
            upstream: existing.as_ref().and_then(|a| a.upstream.clone()),
            git_token,
            auto_deploy,
            build_env,
            build_secrets,
            health_path,
            health_timeout_secs,
            health_status_max,
            drain_secs,
            memory_mb,
            cpus,
            pids_limit,
            live_fence: existing.as_ref().map(|a| a.live_fence).unwrap_or(0),
        };

        validate(&candidate).map_err(rusqlite::Error::InvalidParameterName)?;

        if let Some(ref d) = candidate.domain {
            let hook_domain: Option<String> = tx
                .query_row("SELECT value FROM settings WHERE key = 'hook_domain'", [], |r| r.get(0))
                .optional()?
                .filter(|s: &String| !s.is_empty());
            if hook_domain.as_deref() == Some(d.as_str()) {
                return Err(hook_domain_conflict_err());
            }
        }

        let scope = format!("app:{}", candidate.name);
        let wrapped_dek: Option<String> =
            tx.query_row("SELECT encrypted_dek FROM vault_deks WHERE scope = ?1", [&scope], |r| r.get(0)).optional()?;
        let dek = Zeroizing::new(match wrapped_dek {
            Some(w) => self.vault.unwrap_dek(&scope, &w).map_err(vault_err)?,
            None => {
                let dek = NativeVault::generate_dek().map_err(vault_err)?;
                let wrapped = self.vault.wrap_dek(&scope, &dek).map_err(vault_err)?;
                tx.execute("INSERT INTO vault_deks (scope, encrypted_dek) VALUES (?1, ?2)", params![scope, wrapped])?;
                dek
            }
        });

        let env_json = Zeroizing::new(serde_json::to_string(&candidate.env).expect("mapa de strings sempre serializa"));
        let env_enc = NativeVault::encrypt_with_dek(&dek, &format!("cais:v1:app:{}:env", candidate.name), &env_json)
            .map_err(vault_err)?;
        let build_env_json = serde_json::to_string(&candidate.build_env).expect("mapa de strings sempre serializa");
        let bs_json =
            Zeroizing::new(serde_json::to_string(&candidate.build_secrets).expect("mapa de strings sempre serializa"));
        let bs_enc =
            NativeVault::encrypt_with_dek(&dek, &format!("cais:v1:app:{}:build_secrets", candidate.name), &bs_json)
                .map_err(vault_err)?;
        let git_token_enc = candidate
            .git_token
            .as_deref()
            .map(|t| NativeVault::encrypt_with_dek(&dek, &format!("cais:v1:app:{}:git_token", candidate.name), t))
            .transpose()
            .map_err(vault_err)?;

        let (id, container, upstream, live_fence): (i64, Option<String>, Option<String>, i64) = tx.query_row(
            "INSERT INTO apps (
                name, source_kind, source, git_ref, port, host_port, domain, env, git_token, auto_deploy,
                build_env, build_secrets, health_path, health_timeout_secs, health_status_max, drain_secs,
                memory_mb, cpus, pids_limit
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
             ON CONFLICT(name) DO UPDATE SET
                source_kind = excluded.source_kind,
                source = excluded.source,
                git_ref = excluded.git_ref,
                port = excluded.port,
                host_port = excluded.host_port,
                domain = excluded.domain,
                env = excluded.env,
                git_token = excluded.git_token,
                auto_deploy = excluded.auto_deploy,
                build_env = excluded.build_env,
                build_secrets = excluded.build_secrets,
                health_path = excluded.health_path,
                health_timeout_secs = excluded.health_timeout_secs,
                health_status_max = excluded.health_status_max,
                drain_secs = excluded.drain_secs,
                memory_mb = excluded.memory_mb,
                cpus = excluded.cpus,
                pids_limit = excluded.pids_limit
             RETURNING id, container, upstream, live_fence",
            params![
                candidate.name,
                candidate.source_kind,
                candidate.source,
                candidate.git_ref,
                candidate.port,
                candidate.host_port,
                candidate.domain,
                env_enc,
                git_token_enc,
                candidate.auto_deploy,
                build_env_json,
                bs_enc,
                candidate.health_path,
                candidate.health_timeout_secs as i64,
                candidate.health_status_max as i64,
                candidate.drain_secs as i64,
                candidate.memory_mb.map(|v| v as i64),
                candidate.cpus,
                candidate.pids_limit as i64,
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        tx.commit()?;

        candidate.id = id;
        candidate.container = container;
        candidate.upstream = upstream;
        candidate.live_fence = live_fence;
        Ok(Some(candidate))
    }

    /// Atualiza apenas chaves específicas em `apps.env` atomicamente (cifrado em repouso).
    pub fn patch_env(&self, id: i64, set: &BTreeMap<String, String>, unset: &[String]) -> R<Option<App>> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut app) = tx
            .query_row(
                &format!(
                    "SELECT {APP_SELECT_COLS} FROM apps a
                     LEFT JOIN vault_deks vd ON vd.scope = 'app:' || a.name
                     WHERE a.id = ?1"
                ),
                [id],
                |r| row_app(&self.vault, r),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let doomed: bool =
            tx.query_row(&format!("SELECT EXISTS ({DESTROY_PENDING} AND d.app_id = ?1)"), [id], |r| r.get(0))?;
        if doomed {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }

        for k in unset {
            app.env.remove(k);
        }
        for (k, v) in set {
            app.env.insert(k.clone(), v.clone());
        }

        let scope = format!("app:{}", app.name);
        let wrapped_dek: Option<String> =
            tx.query_row("SELECT encrypted_dek FROM vault_deks WHERE scope = ?1", [&scope], |r| r.get(0)).optional()?;
        let dek = Zeroizing::new(match wrapped_dek {
            Some(w) => self.vault.unwrap_dek(&scope, &w).map_err(vault_err)?,
            None => {
                let dek = NativeVault::generate_dek().map_err(vault_err)?;
                let wrapped = self.vault.wrap_dek(&scope, &dek).map_err(vault_err)?;
                tx.execute("INSERT INTO vault_deks (scope, encrypted_dek) VALUES (?1, ?2)", params![scope, wrapped])?;
                dek
            }
        });
        let env_json = Zeroizing::new(serde_json::to_string(&app.env).expect("mapa de strings sempre serializa"));
        let env_enc = NativeVault::encrypt_with_dek(&dek, &format!("cais:v1:app:{}:env", app.name), &env_json)
            .map_err(vault_err)?;
        tx.execute("UPDATE apps SET env = ?2 WHERE id = ?1", params![id, env_enc])?;
        tx.commit()?;
        Ok(Some(app))
    }

    /// Apaga o app, sua DEK no cofre e, em cascata, seus deploys e logs.
    pub fn delete_app(&self, id: i64) -> R<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        if let Some(name) =
            tx.query_row("SELECT name FROM apps WHERE id = ?1", [id], |r| r.get::<_, String>(0)).optional()?
        {
            tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("app:{name}")])?;
            tx.execute("DELETE FROM apps WHERE id = ?1", [id])?;
        }
        tx.commit()
    }

    /// Tabela de rotas do proxy: domínio -> upstream, só de apps que estão no ar.
    pub fn routes(&self) -> R<Vec<(String, String)>> {
        let conn = self.conn();
        let mut st =
            conn.prepare("SELECT domain, upstream FROM apps WHERE domain IS NOT NULL AND upstream IS NOT NULL")?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    }

    /// Muda a cada escrita de OUTRA conexão no arquivo: o proxy usa para saber quando reler.
    pub fn data_version(&self) -> R<i64> {
        self.conn().query_row("PRAGMA data_version", [], |r| r.get(0))
    }

    pub fn apps(&self) -> R<Vec<App>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {APP_SELECT_COLS} FROM apps a
             LEFT JOIN vault_deks vd ON vd.scope = 'app:' || a.name
             ORDER BY a.name"
        ))?;
        st.query_map([], |r| row_app(&self.vault, r))?.collect()
    }

    pub fn app(&self, id: i64) -> R<Option<App>> {
        self.conn()
            .query_row(
                &format!(
                    "SELECT {APP_SELECT_COLS} FROM apps a
                     LEFT JOIN vault_deks vd ON vd.scope = 'app:' || a.name
                     WHERE a.id = ?1"
                ),
                [id],
                |r| row_app(&self.vault, r),
            )
            .optional()
    }

    /// Ponto de troca do deploy com fencing token monotônico: impede que um worker atrasado
    /// sobrescreva um deploy mais novo. Retorna `false` se `live_fence >= fence_token`.
    pub fn set_app_live_fenced(&self, id: i64, container: &str, upstream: Option<&str>, fence_token: i64) -> R<bool> {
        let changed = self.conn().execute(
            "UPDATE apps SET container = ?2, upstream = ?3, live_fence = ?4 WHERE id = ?1 AND live_fence < ?4",
            params![id, container, upstream, fence_token],
        )?;
        Ok(changed > 0)
    }

    /// Helper sem fencing mantido para compatibilidade com testes de rota/config.
    #[cfg(test)]
    pub fn set_app_live(&self, id: i64, container: &str, upstream: Option<&str>) -> R<()> {
        self.conn()
            .execute("UPDATE apps SET container = ?2, upstream = ?3 WHERE id = ?1", params![id, container, upstream])?;
        Ok(())
    }

    pub fn set_app_upstream(&self, id: i64, upstream: Option<&str>) -> R<()> {
        self.conn().execute("UPDATE apps SET upstream = ?2 WHERE id = ?1", params![id, upstream])?;
        Ok(())
    }

    pub fn has_active_deployment(&self, app_id: i64) -> R<bool> {
        self.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM deployments WHERE app_id = ?1 AND (status = 'running' OR (kind = 'destroy' AND status = 'queued')))",
            [app_id],
            |r| r.get(0),
        )
    }

    pub fn latest_deployment_id(&self, app_id: i64) -> R<Option<i64>> {
        self.conn().query_row("SELECT MAX(id) FROM deployments WHERE app_id = ?1", [app_id], |r| r.get(0))
    }

    pub fn latest_deployment_ids(&self) -> R<HashMap<i64, i64>> {
        let conn = self.conn();
        let mut st = conn.prepare("SELECT app_id, MAX(id) FROM deployments GROUP BY app_id")?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    }

    pub fn app_deployments(&self, app_id: i64, limit: usize) -> R<Vec<Deployment>> {
        let conn = self.conn();
        let mut st =
            conn.prepare(&format!("SELECT {DEP_COLS} FROM deployments WHERE app_id = ?1 ORDER BY id DESC LIMIT ?2"))?;
        st.query_map(params![app_id, limit as i64], row_dep)?.collect()
    }

    /// Enfileira um deploy. Verifica existência do app dentro da transação `Immediate` (zero TOCTOU).
    pub fn enqueue(&self, app_id: i64, commit: Option<&str>) -> R<i64> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM apps WHERE id = ?1)", [app_id], |r| r.get(0))?;
        if !exists {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        let doomed: bool =
            tx.query_row(&format!("SELECT EXISTS ({DESTROY_PENDING} AND d.app_id = ?1)"), [app_id], |r| r.get(0))?;
        if doomed {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM deployments WHERE app_id = ?1 AND status = 'queued' AND kind = 'deploy'",
                [app_id],
                |r| r.get(0),
            )
            .optional()?;
        let id = match existing {
            Some(id) => {
                tx.execute("UPDATE deployments SET commit_sha = ?2 WHERE id = ?1", params![id, commit])?;
                id
            }
            None => {
                tx.execute(
                    "INSERT INTO deployments (app_id, status, commit_sha) VALUES (?1, 'queued', ?2)",
                    params![app_id, commit],
                )?;
                tx.last_insert_rowid()
            }
        };
        tx.commit()?;
        Ok(id)
    }

    /// Enfileira a remoção do app dentro de transação `Immediate`. Retorna `QueryReturnedNoRows` se o app não existir.
    pub fn enqueue_destroy(&self, app_id: i64) -> R<i64> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM apps WHERE id = ?1)", [app_id], |r| r.get(0))?;
        if !exists {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        tx.execute("UPDATE apps SET domain = NULL, upstream = NULL, auto_deploy = 0 WHERE id = ?1", [app_id])?;
        tx.execute(
            "UPDATE deployments SET status = 'cancelled', stage = 'cancelled', finished_at = datetime('now'),
                error = 'cancelado: o app foi removido'
             WHERE app_id = ?1 AND status = 'queued' AND kind = 'deploy'",
            [app_id],
        )?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM deployments WHERE app_id = ?1 AND status IN ('queued','running') AND kind = 'destroy'",
                [app_id],
                |r| r.get(0),
            )
            .optional()?;
        let id = match existing {
            Some(id) => id,
            None => {
                tx.execute(
                    "INSERT INTO deployments (app_id, status, kind) VALUES (?1, 'queued', 'destroy')",
                    [app_id],
                )?;
                tx.last_insert_rowid()
            }
        };
        tx.commit()?;
        Ok(id)
    }

    /// Pega o deploy queued mais antigo cujo app não tenha nenhum outro deploy running,
    /// incrementa o fencing token monotônico e marca como running (`stage = 'claimed'`).
    pub fn claim_next(&self) -> R<Option<Deployment>> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let next_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM deployments
                 WHERE status = 'queued'
                   AND app_id NOT IN (SELECT app_id FROM deployments WHERE status = 'running')
                 ORDER BY id LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(dep_id) = next_id else {
            return Ok(None);
        };
        let prev_seq: i64 = tx
            .query_row("SELECT value FROM settings WHERE key = 'deploy_fence_seq'", [], |r| r.get::<_, String>(0))
            .optional()?
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let seq = prev_seq + 1;
        tx.execute(
            "INSERT INTO settings (key, value) VALUES ('deploy_fence_seq', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [seq.to_string()],
        )?;
        let dep = tx.query_row(
            &format!(
                "UPDATE deployments
                 SET status = 'running', stage = 'claimed', fence_token = ?2, started_at = datetime('now')
                 WHERE id = ?1
                 RETURNING {DEP_COLS}"
            ),
            params![dep_id, seq],
            row_dep,
        )?;
        tx.commit()?;
        Ok(Some(dep))
    }

    pub fn set_deploy_stage(&self, id: i64, stage: &str) -> R<()> {
        self.conn().execute("UPDATE deployments SET stage = ?2 WHERE id = ?1", params![id, stage])?;
        Ok(())
    }

    pub fn set_image_tag(&self, id: i64, tag: &str) -> R<()> {
        self.conn().execute("UPDATE deployments SET image_tag = ?2 WHERE id = ?1", params![id, tag])?;
        Ok(())
    }

    pub fn set_commit(&self, id: i64, sha: &str) -> R<()> {
        self.conn().execute("UPDATE deployments SET commit_sha = ?2 WHERE id = ?1", params![id, sha])?;
        Ok(())
    }

    pub fn finish(&self, id: i64, error: Option<&str>) -> R<()> {
        let (status, stage) = if error.is_some() { ("failed", "failed") } else { ("succeeded", "succeeded") };
        self.conn().execute(
            "UPDATE deployments SET status = ?2, stage = ?3, error = ?4, finished_at = datetime('now')
             WHERE id = ?1 AND status = 'running'",
            params![id, status, stage, error],
        )?;
        Ok(())
    }

    pub fn finish_cancelled(&self, id: i64, reason: &str) -> R<()> {
        self.conn().execute(
            "UPDATE deployments SET status = 'cancelled', stage = 'cancelled', error = ?2, finished_at = datetime('now')
             WHERE id = ?1 AND status = 'running'",
            params![id, reason],
        )?;
        Ok(())
    }

    /// Cancela deploy `queued` imediatamente ou retorna status atual (`Some("running")` etc.).
    pub fn cancel_deployment(&self, id: i64) -> R<Option<String>> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let status: Option<String> =
            tx.query_row("SELECT status FROM deployments WHERE id = ?1", [id], |r| r.get(0)).optional()?;
        let Some(current) = status else {
            return Ok(None);
        };
        if current == "queued" {
            tx.execute(
                "UPDATE deployments
                 SET status = 'cancelled', stage = 'cancelled', finished_at = datetime('now'),
                     error = 'cancelado pelo usuário'
                 WHERE id = ?1 AND status = 'queued'",
                [id],
            )?;
            tx.commit()?;
            return Ok(Some("queued".to_string()));
        }
        Ok(Some(current))
    }

    /// Reserva atomicamente a próxima porta local livre na faixa `[first, last]`.
    pub fn claim_next_port(&self, first: u16, last: u16) -> R<u16> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored: Option<String> =
            tx.query_row("SELECT value FROM settings WHERE key = 'next_port'", [], |r| r.get(0)).optional()?;
        let mut port = stored.and_then(|s| s.parse().ok()).filter(|p| (first..=last).contains(p)).unwrap_or(first);
        for _ in first..=last {
            let next = if port == last { first } else { port + 1 };
            let claimed: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM apps WHERE host_port = ?1 OR upstream = '127.0.0.1:' || ?1)",
                [port],
                |r| r.get(0),
            )?;
            if !claimed {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('next_port', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    [next.to_string()],
                )?;
                tx.commit()?;
                return Ok(port);
            }
            port = next;
        }
        Err(vault_err(format!("nenhuma porta local livre na faixa {first}-{last}")))
    }

    /// Ao iniciar: classifica deploys `running` de um processo morto.
    /// Deploys que já trocaram o tráfego (`live_switched` ou `cleaning`) viram `succeeded` + `needs_cleanup`.
    pub fn fail_interrupted(&self) -> R<InterruptedRecovery> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Uma remoção interrompida volta para a fila: remover é idempotente.
        tx.execute(
            "UPDATE deployments SET status = 'queued', stage = 'queued', started_at = NULL
             WHERE status = 'running' AND kind = 'destroy'",
            [],
        )?;
        let needs_cleanup = {
            let mut st = tx.prepare(
                "UPDATE deployments
                 SET status = 'succeeded', stage = 'succeeded', finished_at = datetime('now')
                 WHERE status = 'running' AND kind = 'deploy' AND stage IN ('live_switched', 'cleaning')
                 RETURNING id, app_id",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<R<Vec<_>>>()?
        };
        let failed = {
            let mut st = tx.prepare(
                "UPDATE deployments
                 SET status = 'failed', stage = 'failed', finished_at = datetime('now'),
                     error = 'interrompido: o cais reiniciou durante o deploy'
                 WHERE status = 'running'
                 RETURNING id, app_id",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<R<Vec<_>>>()?
        };
        tx.commit()?;
        Ok(InterruptedRecovery { failed, needs_cleanup })
    }

    pub fn deployment(&self, id: i64) -> R<Option<Deployment>> {
        self.conn().query_row(&format!("SELECT {DEP_COLS} FROM deployments WHERE id = ?1"), [id], row_dep).optional()
    }

    pub fn log_batch(&self, deployment_id: i64, lines: &[String]) {
        if lines.is_empty() {
            return;
        }
        let mut conn = self.conn();
        let Ok(tx) = conn.transaction() else { return };
        if let Ok(mut st) = tx.prepare_cached("INSERT INTO deployment_logs (deployment_id, line) VALUES (?1, ?2)") {
            for line in lines {
                let _ = st.execute(params![deployment_id, line]);
            }
        }
        let _ = tx.commit();
    }

    pub fn log(&self, deployment_id: i64, line: &str) {
        self.log_batch(deployment_id, &[line.to_string()]);
    }

    /// Mantém os logs só dos 20 deploys mais recentes do app (o histórico de status fica).
    pub fn prune_logs(&self, app_id: i64) -> R<usize> {
        self.conn().execute(
            "DELETE FROM deployment_logs WHERE deployment_id IN (
                SELECT id FROM deployments WHERE app_id = ?1 ORDER BY id DESC LIMIT -1 OFFSET 20)",
            [app_id],
        )
    }

    pub fn logs_after(&self, deployment_id: i64, cursor: i64) -> R<Vec<(i64, String)>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, line FROM deployment_logs
             WHERE deployment_id = ?1 AND id > ?2 ORDER BY id LIMIT 500",
        )?;
        st.query_map(params![deployment_id, cursor], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db_with_apps(n: usize) -> (Db, Vec<i64>) {
        let db = Db::open(":memory:").unwrap();
        let ids = (0..n).map(|i| db.upsert_app(&test_spec(&format!("app{i}"))).unwrap().id).collect();
        (db, ids)
    }

    #[test]
    fn claim_is_fifo_and_never_returns_two_running_for_same_app() {
        let (db, apps) = db_with_apps(2);
        let d0 = db.enqueue(apps[0], None).unwrap();
        let d1 = db.enqueue(apps[1], None).unwrap();
        let c0 = db.claim_next().unwrap().unwrap();
        assert_eq!((c0.id, c0.stage.as_str(), c0.fence_token), (d0, "claimed", 1));
        // Novo deploy do app[0] não pode ser claimed enquanto d0 ainda está running.
        let d0_next = db.enqueue(apps[0], None).unwrap();
        let c1 = db.claim_next().unwrap().unwrap();
        assert_eq!((c1.id, c1.fence_token), (d1, 2));
        assert!(db.claim_next().unwrap().is_none());

        db.finish(d0, None).unwrap();
        let c0_next = db.claim_next().unwrap().unwrap();
        assert_eq!((c0_next.id, c0_next.fence_token), (d0_next, 3));
    }

    #[test]
    fn enqueue_coalesces_only_while_queued() {
        let (db, apps) = db_with_apps(1);
        let first = db.enqueue(apps[0], None).unwrap();
        assert_eq!(db.enqueue(apps[0], None).unwrap(), first);
        db.claim_next().unwrap();
        assert_ne!(db.enqueue(apps[0], None).unwrap(), first);
    }

    #[test]
    fn interrupted_deploys_classify_live_switched_separately_from_failed() {
        let (db, apps) = db_with_apps(3);
        let failed_dep = db.enqueue(apps[0], None).unwrap();
        let switched_dep = db.enqueue(apps[1], None).unwrap();
        let queued_dep = db.enqueue(apps[2], None).unwrap();
        db.claim_next().unwrap();
        db.claim_next().unwrap();
        db.set_deploy_stage(switched_dep, "live_switched").unwrap();

        let rec = db.fail_interrupted().unwrap();
        assert_eq!(rec.failed, [(failed_dep, apps[0])]);
        assert_eq!(rec.needs_cleanup, [(switched_dep, apps[1])]);
        assert_eq!(db.deployment(failed_dep).unwrap().unwrap().status, "failed");
        assert_eq!(db.deployment(switched_dep).unwrap().unwrap().status, "succeeded");
        assert_eq!(db.deployment(queued_dep).unwrap().unwrap().status, "queued");
    }

    #[test]
    fn fencing_token_rejects_stale_live_switch() {
        let (db, apps) = db_with_apps(1);
        assert!(db.set_app_live_fenced(apps[0], "cais-app0-1", Some("127.0.0.1:20000"), 2).unwrap());
        assert!(!db.set_app_live_fenced(apps[0], "cais-app0-0", Some("127.0.0.1:20001"), 2).unwrap());
        assert!(!db.set_app_live_fenced(apps[0], "cais-app0-0", Some("127.0.0.1:20001"), 1).unwrap());
        let app = db.app(apps[0]).unwrap().unwrap();
        assert_eq!((app.container.as_deref(), app.live_fence), (Some("cais-app0-1"), 2));
        assert!(db.set_app_live_fenced(apps[0], "cais-app0-2", Some("127.0.0.1:20002"), 3).unwrap());
    }

    #[test]
    fn secrets_and_sensitive_settings_are_encrypted_in_sqlite_with_legacy_upgrade() {
        let dir = std::env::temp_dir().join(format!("cais-db-enc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cais.db").to_string_lossy().into_owned();

        let db = Db::open(&path).unwrap();
        let env = BTreeMap::from([("DB_PASS".to_string(), "super-secret-db-pass".to_string())]);
        let build_secrets = BTreeMap::from([("NPM_TOKEN".to_string(), "npm_super_secret".to_string())]);
        let app = db
            .upsert_app(&AppSpec {
                git_token: Some("ghp_1234567890abcdef123456"),
                env: Some(&env),
                build_secrets: Some(&build_secrets),
                ..test_spec("seguro")
            })
            .unwrap();
        assert_eq!(app.env, env);
        assert_eq!(app.build_secrets, build_secrets);
        assert_eq!(app.git_token.as_deref(), Some("ghp_1234567890abcdef123456"));

        db.set_setting("hook_secret", "whsec_segredo_hook").unwrap();
        assert_eq!(db.setting("hook_secret").unwrap().as_deref(), Some("whsec_segredo_hook"));

        // Verifica via SQLite cru que nada sensível está em texto claro.
        {
            let raw = Connection::open(&path).unwrap();
            let (raw_env, raw_bs, raw_tok): (String, String, String) = raw
                .query_row("SELECT env, build_secrets, git_token FROM apps WHERE name = 'seguro'", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .unwrap();
            assert!(raw_env.starts_with("enc:v1:") && !raw_env.contains("super-secret-db-pass"));
            assert!(raw_bs.starts_with("enc:v1:") && !raw_bs.contains("npm_super_secret"));
            assert!(raw_tok.starts_with("enc:v1:") && !raw_tok.contains("ghp_1234567890"));

            let raw_hook: String =
                raw.query_row("SELECT value FROM settings WHERE key = 'hook_secret'", [], |r| r.get(0)).unwrap();
            assert!(raw_hook.starts_with("enc:v1:") && !raw_hook.contains("whsec_segredo_hook"));

            // Simula dado legado em claro: leitura funciona e próxima gravação recifra.
            raw.execute(
                "INSERT INTO apps (name, source_kind, source, env, git_token)
                 VALUES ('legado', 'image', 'nginx', '{\"OLD\":\"plain\"}', 'ghp_legado_plain')",
                [],
            )
            .unwrap();
            raw.execute("UPDATE settings SET value = 'hook_legado_plain' WHERE key = 'hook_secret'", []).unwrap();
        }

        assert_eq!(db.setting("hook_secret").unwrap().as_deref(), Some("hook_legado_plain"));
        db.set_setting("hook_secret", "hook_legado_plain").unwrap();
        let legacy_app = db.apps().unwrap().into_iter().find(|a| a.name == "legado").unwrap();
        assert_eq!(legacy_app.env.get("OLD").map(String::as_str), Some("plain"));
        assert_eq!(legacy_app.git_token.as_deref(), Some("ghp_legado_plain"));

        db.upsert_app(&test_spec("legado")).unwrap();
        let raw = Connection::open(&path).unwrap();
        let (re_env, re_tok): (String, String) = raw
            .query_row("SELECT env, git_token FROM apps WHERE name = 'legado'", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert!(re_env.starts_with("enc:v1:") && re_tok.starts_with("enc:v1:"));
        let re_hook: String =
            raw.query_row("SELECT value FROM settings WHERE key = 'hook_secret'", [], |r| r.get(0)).unwrap();
        assert!(re_hook.starts_with("enc:v1:"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upsert_keeps_current_container_and_migrations_are_idempotent() {
        let (db, apps) = db_with_apps(1);
        db.set_app_live(apps[0], "cais-app0-1", Some("127.0.0.1:20000")).unwrap();
        let env = BTreeMap::from([("A".to_string(), "1".to_string())]);
        let app = db
            .upsert_app(&AppSpec { source: "nginx:2", port: Some(80), env: Some(&env), ..test_spec("app0") })
            .unwrap();
        assert_eq!(app.id, apps[0]);
        assert_eq!(app.container.as_deref(), Some("cais-app0-1"));
        assert_eq!(app.upstream.as_deref(), Some("127.0.0.1:20000"));
        assert_eq!(app.env, env);
        let kept = db.upsert_app(&AppSpec { source: "nginx:3", ..test_spec("app0") }).unwrap();
        assert_eq!((kept.env, kept.source.as_str()), (env, "nginx:3"));
        let empty = BTreeMap::new();
        let cleared = db.upsert_app(&AppSpec { env: Some(&empty), ..test_spec("app0") }).unwrap();
        assert!(cleared.env.is_empty());
    }

    #[test]
    fn routes_list_only_live_apps_with_domain_and_domains_are_unique() {
        let (db, apps) = db_with_apps(2);
        db.upsert_app(&AppSpec { domain: Some("a.exemplo.com"), ..test_spec("app0") }).unwrap();
        assert!(db.routes().unwrap().is_empty());
        db.set_app_live(apps[0], "cais-app0-1", Some("127.0.0.1:20000")).unwrap();
        db.set_app_live(apps[1], "cais-app1-2", Some("127.0.0.1:20001")).unwrap();
        assert_eq!(db.routes().unwrap(), [("a.exemplo.com".to_string(), "127.0.0.1:20000".to_string())]);
        assert!(db.upsert_app(&AppSpec { domain: Some("a.exemplo.com"), ..test_spec("app1") }).is_err());
        db.upsert_app(&test_spec("app0")).unwrap();
        assert!(db.routes().unwrap().is_empty());
    }

    #[test]
    fn pushes_coalesce_to_the_newest_commit_and_destroy_cancels_queued_deploys() {
        let (db, apps) = db_with_apps(1);
        let first = db.enqueue(apps[0], Some("aaa")).unwrap();
        assert_eq!(db.enqueue(apps[0], Some("bbb")).unwrap(), first);
        assert_eq!(db.deployment(first).unwrap().unwrap().commit_sha.as_deref(), Some("bbb"));
        let destroy = db.enqueue_destroy(apps[0]).unwrap();
        assert_eq!(db.enqueue_destroy(apps[0]).unwrap(), destroy);
        assert_eq!(db.deployment(first).unwrap().unwrap().status, "cancelled");
        assert!(matches!(db.enqueue(apps[0], None), Err(rusqlite::Error::QueryReturnedNoRows)));
        assert!(matches!(db.upsert_app(&test_spec("app0")), Err(rusqlite::Error::QueryReturnedNoRows)));
        let doomed = db.app(apps[0]).unwrap().unwrap();
        assert_eq!((doomed.domain, doomed.upstream, doomed.auto_deploy), (None, None, false));
        let claimed = db.claim_next().unwrap().unwrap();
        assert_eq!((claimed.id, claimed.kind.as_str()), (destroy, "destroy"));
        assert!(db.fail_interrupted().unwrap().is_empty());
        assert_eq!(db.deployment(destroy).unwrap().unwrap().status, "queued");
        db.delete_app(apps[0]).unwrap();
        assert!(db.deployment(destroy).unwrap().is_none());
    }

    #[test]
    fn git_token_follows_the_same_keep_or_clear_rule_as_env() {
        let (db, _) = db_with_apps(1);
        let set = db.upsert_app(&AppSpec { git_token: Some("tok"), auto_deploy: true, ..test_spec("app0") }).unwrap();
        assert_eq!((set.git_token.as_deref(), set.auto_deploy), (Some("tok"), true));
        let kept = db.upsert_app(&AppSpec { auto_deploy: true, ..test_spec("app0") }).unwrap();
        assert_eq!(kept.git_token.as_deref(), Some("tok"));
        let cleared = db.upsert_app(&AppSpec { git_token: Some(""), ..test_spec("app0") }).unwrap();
        assert_eq!((cleared.git_token, cleared.auto_deploy), (None, false));
        assert!(!serde_json::to_string(&set).unwrap().contains("tok"));
    }

    #[test]
    fn zero_toctou_hooks_domains_and_missing_app_enqueue() {
        let (db, apps) = db_with_apps(1);
        assert!(matches!(db.enqueue(9999, None), Err(rusqlite::Error::QueryReturnedNoRows)));
        assert!(matches!(db.enqueue_destroy(9999), Err(rusqlite::Error::QueryReturnedNoRows)));

        db.upsert_app(&AppSpec { domain: Some("app.exemplo.com"), ..test_spec("app0") }).unwrap();
        assert!(!db.set_hook_domain(Some("app.exemplo.com")).unwrap());
        assert!(db.set_hook_domain(Some("hooks.exemplo.com")).unwrap());

        let err = db.upsert_app(&AppSpec { domain: Some("hooks.exemplo.com"), ..test_spec("app0") }).unwrap_err();
        assert!(
            matches!(err, rusqlite::Error::SqliteFailure(e, Some(m)) if e.code == rusqlite::ErrorCode::ConstraintViolation && m == "hook_domain")
        );

        let set = BTreeMap::from([("A".to_string(), "1".to_string()), ("B".to_string(), "2".to_string())]);
        let patched = db.patch_env(apps[0], &set, &[]).unwrap().unwrap();
        assert_eq!(patched.env, set);
        let patched2 = db.patch_env(apps[0], &BTreeMap::new(), &["A".to_string()]).unwrap().unwrap();
        assert_eq!(patched2.env, BTreeMap::from([("B".to_string(), "2".to_string())]));
        assert!(db.patch_env(9999, &set, &[]).unwrap().is_none());
    }

    #[test]
    fn concurrent_first_start_on_the_same_file() {
        let dir = std::env::temp_dir().join(format!("cais-db-race-{}", std::process::id()));
        for round in 0..8 {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("cais.db").to_string_lossy().into_owned();
            let vault = NativeVault::open(&dir).unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(4));
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let (path, vault, barrier) = (path.clone(), vault.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        Db::open_with_vault(&path, vault).map(|db| db.apps().map(|a| a.len()))
                    })
                })
                .collect();
            for h in handles {
                let result = h.join().unwrap();
                assert!(matches!(result, Ok(Ok(0))), "rodada {round}: {result:?}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrades_database_with_deployments_and_logs_from_v1_to_v4() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATIONS[0]).unwrap();
        conn.execute_batch(
            "INSERT INTO apps (name, source_kind, source) VALUES ('velho', 'image', 'nginx');
             INSERT INTO deployments (app_id, status) VALUES (1, 'succeeded');
             INSERT INTO deployment_logs (deployment_id, line) VALUES (1, 'log antigo');",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        let db = Db::migrate(conn, NativeVault::ephemeral()).unwrap();
        let app = &db.apps().unwrap()[0];
        assert_eq!((app.name.as_str(), &app.domain, &app.upstream, app.pids_limit), ("velho", &None, &None, 256));
        let dep = db.deployment(1).unwrap().unwrap();
        assert_eq!((dep.status.as_str(), dep.stage.as_str(), dep.fence_token), ("succeeded", "succeeded", 0));
        assert_eq!(db.logs_after(1, 0).unwrap(), [(1, "log antigo".to_string())]);
        // Garante que FK cascade continua ativo após reconstrução de deployments.
        db.delete_app(app.id).unwrap();
        assert!(db.deployment(1).unwrap().is_none());
        assert!(db.logs_after(1, 0).unwrap().is_empty());
    }

    #[test]
    fn prune_keeps_logs_of_the_20_newest_deploys_and_batches_work() {
        let (db, apps) = db_with_apps(1);
        let mut ids = Vec::new();
        for _ in 0..22 {
            let id = db.enqueue(apps[0], None).unwrap();
            db.claim_next().unwrap();
            db.log_batch(id, &["l1".to_string(), "l2".to_string()]);
            db.finish(id, None).unwrap();
            ids.push(id);
        }
        assert_eq!(db.prune_logs(apps[0]).unwrap(), 4);
        assert!(db.logs_after(ids[1], 0).unwrap().is_empty());
        assert_eq!(db.logs_after(ids[2], 0).unwrap().len(), 2);
    }

    #[test]
    fn cancel_deployment_and_claim_next_port_behave_atomically() {
        let (db, apps) = db_with_apps(1);
        let q = db.enqueue(apps[0], None).unwrap();
        assert_eq!(db.cancel_deployment(q).unwrap().as_deref(), Some("queued"));
        assert_eq!(db.deployment(q).unwrap().unwrap().status, "cancelled");
        assert_eq!(db.cancel_deployment(q).unwrap().as_deref(), Some("cancelled"));
        assert!(db.cancel_deployment(9999).unwrap().is_none());

        let r = db.enqueue(apps[0], None).unwrap();
        db.claim_next().unwrap();
        assert_eq!(db.cancel_deployment(r).unwrap().as_deref(), Some("running"));

        assert_eq!(db.claim_next_port(20000, 20002).unwrap(), 20000);
        assert_eq!(db.claim_next_port(20000, 20002).unwrap(), 20001);
        assert_eq!(db.claim_next_port(20000, 20002).unwrap(), 20002);
        assert_eq!(db.claim_next_port(20000, 20002).unwrap(), 20000);
    }
}
