//! SQLite embutido: schema, migrations, cofre de segredos e fila de deploys.

use crate::vault::NativeVault;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    vault: NativeVault,
}

const SENSITIVE_SETTINGS: &[&str] = &["hook_secret", "cloudflare_token"];
pub const ALLOWED_LANGUAGES: &[&str] = &["pt-BR", "en", "zh-CN", "hi", "es", "fr"];
/// Base dos domínios automáticos (`<app>.<base>`). Vazio ou ausente = desligado.
pub const APPS_BASE_DOMAIN_KEY: &str = "apps_base_domain";

pub fn is_valid_language(lang: &str) -> bool {
    ALLOWED_LANGUAGES.contains(&lang)
}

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
    // 5: PaaS completo — projetos, ambientes, múltiplos domínios, TLS custom, volumes,
    // arquivos inline, env compartilhada, registries, bancos gerenciados, backups S3/R2,
    // cron tasks, notificações, uptime checks, multiusuário/RBAC/TOTP/tokens e auditoria.
    "CREATE TABLE projects (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        slug TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     CREATE TABLE environments (
        id INTEGER PRIMARY KEY,
        project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        slug TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(project_id, name),
        UNIQUE(project_id, slug)
     );
     INSERT OR IGNORE INTO projects (id, name, slug, description) VALUES (1, 'Default', 'default', 'Projeto padrão');
     INSERT OR IGNORE INTO environments (id, project_id, name, slug) VALUES (1, 1, 'production', 'production');
     INSERT OR IGNORE INTO settings (key, value) VALUES ('language', 'pt-BR');

     CREATE TABLE registries (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        url TEXT NOT NULL,
        username TEXT NOT NULL,
        password_enc TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE apps_new (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        source_kind TEXT NOT NULL CHECK (source_kind IN ('image','git','compose')),
        source TEXT NOT NULL,
        git_ref TEXT,
        port INTEGER,
        host_port INTEGER,
        env TEXT NOT NULL DEFAULT '{}',
        container TEXT,
        domain TEXT,
        upstream TEXT,
        git_token TEXT,
        auto_deploy INTEGER NOT NULL DEFAULT 0,
        build_env TEXT NOT NULL DEFAULT '{}',
        build_secrets TEXT NOT NULL DEFAULT '{}',
        health_path TEXT NOT NULL DEFAULT '/',
        health_timeout_secs INTEGER NOT NULL DEFAULT 60,
        health_status_max INTEGER NOT NULL DEFAULT 399,
        drain_secs INTEGER NOT NULL DEFAULT 5,
        memory_mb INTEGER,
        cpus REAL,
        pids_limit INTEGER NOT NULL DEFAULT 256,
        live_fence INTEGER NOT NULL DEFAULT 0,
        environment_id INTEGER REFERENCES environments(id) ON DELETE SET NULL,
        build_pack TEXT NOT NULL DEFAULT 'auto' CHECK (build_pack IN ('auto','dockerfile','compose','railpack','static','image')),
        base_directory TEXT,
        publish_directory TEXT,
        watch_paths TEXT NOT NULL DEFAULT '[]',
        pre_deploy_cmd TEXT,
        post_deploy_cmd TEXT,
        disable_build_cache INTEGER NOT NULL DEFAULT 0,
        images_to_keep INTEGER NOT NULL DEFAULT 5,
        compose_yaml TEXT,
        registry_id INTEGER REFERENCES registries(id) ON DELETE SET NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     INSERT INTO apps_new (
        id, name, source_kind, source, git_ref, port, host_port, env, container, domain, upstream,
        git_token, auto_deploy, build_env, build_secrets, health_path, health_timeout_secs,
        health_status_max, drain_secs, memory_mb, cpus, pids_limit, live_fence, environment_id, created_at
     )
     SELECT
        id, name, source_kind, source, git_ref, port, host_port, env, container, domain, upstream,
        git_token, auto_deploy, build_env, build_secrets, health_path, health_timeout_secs,
        health_status_max, drain_secs, memory_mb, cpus, pids_limit, live_fence, 1, created_at
     FROM apps;
     DROP TABLE apps;
     ALTER TABLE apps_new RENAME TO apps;
     CREATE UNIQUE INDEX apps_domain ON apps(domain) WHERE domain IS NOT NULL;

     CREATE TABLE app_domains (
        id INTEGER PRIMARY KEY,
        app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
        domain TEXT NOT NULL UNIQUE,
        is_primary INTEGER NOT NULL DEFAULT 0,
        redirect_www TEXT CHECK (redirect_www IS NULL OR redirect_www IN ('to_www','to_apex')),
        basic_auth_hash TEXT,
        maintenance_mode INTEGER NOT NULL DEFAULT 0,
        port_override INTEGER,
        gzip INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     CREATE INDEX app_domains_app ON app_domains(app_id, id);

     CREATE TABLE ssl_certificates (
        id INTEGER PRIMARY KEY,
        domain TEXT NOT NULL UNIQUE,
        pem_enc TEXT NOT NULL,
        not_after INTEGER NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE volumes (
        id INTEGER PRIMARY KEY,
        app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        container_path TEXT NOT NULL,
        read_only INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(app_id, container_path)
     );

     CREATE TABLE inline_files (
        id INTEGER PRIMARY KEY,
        app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
        container_path TEXT NOT NULL,
        content_enc TEXT NOT NULL,
        mode INTEGER NOT NULL DEFAULT 420,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(app_id, container_path)
     );

     CREATE TABLE shared_envs (
        id INTEGER PRIMARY KEY,
        scope TEXT NOT NULL,
        key TEXT NOT NULL,
        value_enc TEXT NOT NULL,
        is_secret INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(scope, key)
     );

     CREATE TABLE databases (
        id INTEGER PRIMARY KEY,
        environment_id INTEGER REFERENCES environments(id) ON DELETE SET NULL,
        name TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL CHECK (kind IN ('postgres','redis','mysql','mariadb','mongodb')),
        version TEXT NOT NULL DEFAULT 'latest',
        pgvector INTEGER NOT NULL DEFAULT 0,
        container TEXT,
        volume_name TEXT NOT NULL,
        network_name TEXT NOT NULL,
        public_port INTEGER,
        credentials_enc TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'stopped' CHECK (status IN ('stopped','running','error')),
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE backup_targets (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL CHECK (kind IN ('s3','r2','local')),
        endpoint TEXT,
        region TEXT NOT NULL DEFAULT 'auto',
        bucket TEXT NOT NULL,
        prefix TEXT NOT NULL DEFAULT '',
        access_key_enc TEXT NOT NULL,
        secret_key_enc TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE backup_schedules (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        source_kind TEXT NOT NULL CHECK (source_kind IN ('database','volume','cais_db')),
        source_id INTEGER,
        target_id INTEGER NOT NULL REFERENCES backup_targets(id) ON DELETE CASCADE,
        cron_expr TEXT NOT NULL,
        retain_count INTEGER NOT NULL DEFAULT 7,
        retain_days INTEGER NOT NULL DEFAULT 30,
        enabled INTEGER NOT NULL DEFAULT 1,
        last_run_at INTEGER,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE backup_runs (
        id INTEGER PRIMARY KEY,
        schedule_id INTEGER REFERENCES backup_schedules(id) ON DELETE SET NULL,
        target_id INTEGER REFERENCES backup_targets(id) ON DELETE SET NULL,
        source_kind TEXT NOT NULL,
        source_name TEXT NOT NULL,
        object_key TEXT NOT NULL,
        size_bytes INTEGER NOT NULL DEFAULT 0,
        checksum TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL CHECK (status IN ('running','succeeded','failed')),
        error TEXT,
        started_at TEXT NOT NULL DEFAULT (datetime('now')),
        finished_at TEXT
     );
     CREATE INDEX backup_runs_started ON backup_runs(id DESC);

     CREATE TABLE scheduled_tasks (
        id INTEGER PRIMARY KEY,
        app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        command TEXT NOT NULL,
        cron_expr TEXT NOT NULL,
        timeout_secs INTEGER NOT NULL DEFAULT 300,
        enabled INTEGER NOT NULL DEFAULT 1,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        first_failure_at INTEGER,
        last_run_at INTEGER,
        last_status TEXT,
        last_output TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(app_id, name)
     );

     CREATE TABLE notification_channels (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL CHECK (kind IN ('telegram','discord','slack','ntfy','resend','smtp','webhook')),
        config_enc TEXT NOT NULL,
        events TEXT NOT NULL DEFAULT '[\"deploy_failed\",\"uptime_down\",\"backup_failed\",\"disk_high\"]',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE uptime_checks (
        id INTEGER PRIMARY KEY,
        app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('http','tcp')),
        target TEXT NOT NULL,
        expected_status INTEGER NOT NULL DEFAULT 200,
        interval_secs INTEGER NOT NULL DEFAULT 60,
        timeout_secs INTEGER NOT NULL DEFAULT 10,
        enabled INTEGER NOT NULL DEFAULT 1,
        last_status TEXT NOT NULL DEFAULT 'unknown',
        last_latency_ms INTEGER,
        last_checked_at INTEGER,
        last_error TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE uptime_history (
        id INTEGER PRIMARY KEY,
        check_id INTEGER NOT NULL REFERENCES uptime_checks(id) ON DELETE CASCADE,
        ok INTEGER NOT NULL,
        status_code INTEGER,
        latency_ms INTEGER NOT NULL,
        error TEXT,
        checked_at INTEGER NOT NULL
     );
     CREATE INDEX uptime_history_check ON uptime_history(check_id, checked_at DESC);

     CREATE TABLE users (
        id INTEGER PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('owner','admin','member')),
        totp_secret_enc TEXT,
        totp_enabled INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE sessions (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at INTEGER NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     CREATE INDEX sessions_expires ON sessions(expires_at);

     CREATE TABLE api_tokens (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        prefix TEXT NOT NULL,
        scope TEXT NOT NULL CHECK (scope IN ('read','deploy','write','admin')),
        last_used_at TEXT,
        expires_at INTEGER,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE audit_logs (
        id INTEGER PRIMARY KEY,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        ip TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     CREATE INDEX audit_logs_created ON audit_logs(id DESC);",
    // 6: Suíte Cloudflare Gratuita, Cofres de Secrets (KeyHybrid 1ª classe), GitHub Apps,
    // Previews de PR e Multi-Server (cais agent + Tailscale).
    "CREATE TABLE integrations (
        id INTEGER PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind IN ('cloudflare','github_app','tailscale','keyhybrid')),
        name TEXT NOT NULL,
        config_enc TEXT NOT NULL DEFAULT '{}',
        state_json TEXT NOT NULL DEFAULT '{}',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE cloudflare_zones_cache (
        zone_id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL,
        name TEXT NOT NULL,
        plan TEXT NOT NULL DEFAULT 'free',
        record_count INTEGER NOT NULL DEFAULT 0,
        synced_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE cloudflare_dns_records (
        id INTEGER PRIMARY KEY,
        zone_id TEXT NOT NULL,
        cf_record_id TEXT NOT NULL,
        app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE,
        preview_id INTEGER,
        rtype TEXT NOT NULL,
        name TEXT NOT NULL,
        content TEXT NOT NULL,
        proxied INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     CREATE INDEX cloudflare_dns_app ON cloudflare_dns_records(app_id, preview_id);

     CREATE TABLE secret_providers (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL,
        config_enc TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE secret_offline_cache (
        provider_id INTEGER NOT NULL REFERENCES secret_providers(id) ON DELETE CASCADE,
        scope_key TEXT NOT NULL,
        bundle_enc TEXT NOT NULL,
        revision TEXT,
        fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (provider_id, scope_key)
     );

     CREATE TABLE github_apps (
        id INTEGER PRIMARY KEY,
        app_id INTEGER NOT NULL,
        slug TEXT NOT NULL,
        name TEXT NOT NULL,
        pem_enc TEXT NOT NULL,
        webhook_secret_enc TEXT NOT NULL,
        client_id TEXT NOT NULL DEFAULT '',
        client_secret_enc TEXT NOT NULL DEFAULT '',
        html_url TEXT NOT NULL,
        installation_id INTEGER,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE pr_previews (
        id INTEGER PRIMARY KEY,
        app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
        pr_number INTEGER NOT NULL,
        branch TEXT NOT NULL,
        sha TEXT NOT NULL,
        from_fork INTEGER NOT NULL DEFAULT 0,
        subdomain TEXT,
        cf_record_id TEXT,
        preview_app_id INTEGER REFERENCES apps(id) ON DELETE SET NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(app_id, pr_number)
     );

     CREATE TABLE nodes (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        address TEXT NOT NULL,
        agent_url TEXT NOT NULL,
        token_enc TEXT NOT NULL,
        tailscale_ip TEXT,
        role TEXT NOT NULL DEFAULT 'deployment' CHECK (role IN ('deployment','build','both')),
        status TEXT NOT NULL DEFAULT 'unknown',
        last_seen_at TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     ALTER TABLE apps ADD COLUMN secret_provider_id INTEGER REFERENCES secret_providers(id) ON DELETE SET NULL;
     ALTER TABLE apps ADD COLUMN secret_namespace TEXT;
     ALTER TABLE apps ADD COLUMN secret_mode TEXT NOT NULL DEFAULT 'native' CHECK (secret_mode IN ('native','pull','zero_exposure'));
     ALTER TABLE apps ADD COLUMN secret_offline_policy TEXT NOT NULL DEFAULT 'cache';
     ALTER TABLE apps ADD COLUMN cf_zone_id TEXT;
     ALTER TABLE apps ADD COLUMN cf_tunnel_enabled INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE apps ADD COLUMN cf_access_enabled INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE apps ADD COLUMN cf_purge_on_deploy INTEGER NOT NULL DEFAULT 1;
     ALTER TABLE apps ADD COLUMN github_app_id INTEGER REFERENCES github_apps(id) ON DELETE SET NULL;
     ALTER TABLE apps ADD COLUMN pr_previews_enabled INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE apps ADD COLUMN node_id INTEGER REFERENCES nodes(id) ON DELETE SET NULL;",
    // 7: OAuth2 (GitHub/Google), cargos estilo Vercel (owner/admin/developer/intern),
    // status de convite, identidades vinculadas e códigos de recuperação 2FA.
    "CREATE TABLE users_v7 (
        id INTEGER PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        password_hash TEXT NOT NULL DEFAULT '',
        role TEXT NOT NULL CHECK (role IN ('owner','admin','developer','intern')),
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('invited','active')),
        avatar_url TEXT,
        totp_secret_enc TEXT,
        totp_enabled INTEGER NOT NULL DEFAULT 0,
        last_login_at TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     INSERT INTO users_v7 (id, email, name, password_hash, role, status, totp_secret_enc, totp_enabled, created_at)
     SELECT
        id,
        email,
        name,
        COALESCE(password_hash, ''),
        CASE
            WHEN role = 'member' THEN 'developer'
            WHEN role IN ('owner','admin','developer','intern') THEN role
            ELSE 'intern'
        END,
        'active',
        totp_secret_enc,
        totp_enabled,
        created_at
     FROM users;
     DROP TABLE users;
     ALTER TABLE users_v7 RENAME TO users;

     CREATE TABLE user_identities (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        provider TEXT NOT NULL CHECK (provider IN ('github','google')),
        provider_user_id TEXT NOT NULL,
        email TEXT NOT NULL,
        avatar_url TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(provider, provider_user_id),
        UNIQUE(user_id, provider)
     );

     CREATE TABLE oauth_providers (
        provider TEXT PRIMARY KEY CHECK (provider IN ('github','google')),
        client_id TEXT NOT NULL,
        client_secret_enc TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
     );

     CREATE TABLE user_recovery_codes (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL,
        used_at TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
     );
     CREATE INDEX user_recovery_codes_user ON user_recovery_codes(user_id);",
    // 8: volume com nome próprio no Docker. Antes o nome digitado ERA o nome no Docker, e dois
    // apps com o mesmo nome montavam o mesmo volume. As linhas antigas guardam o nome antigo em
    // docker_name (os dados continuam onde estão); as novas nascem `cais-vol-<app_id>-<nome>`.
    // `exclusive`: o deploy para o container antigo antes de subir o novo.
    "ALTER TABLE volumes ADD COLUMN docker_name TEXT NOT NULL DEFAULT '';
     UPDATE volumes SET docker_name = name;
     ALTER TABLE volumes ADD COLUMN exclusive INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE volumes ADD COLUMN provisioned INTEGER NOT NULL DEFAULT 0;
     UPDATE volumes SET provisioned = 1;
     CREATE INDEX volumes_docker_name ON volumes(docker_name);",
    // 9: token de usuário do GitHub App, um por usuário e App: cada pessoa vê só os repos dela.
    // `*_expires_at` em unix segundos; NULL = o App não expira tokens.
    "CREATE TABLE github_user_tokens (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        github_app_id INTEGER NOT NULL REFERENCES github_apps(id) ON DELETE CASCADE,
        github_login TEXT NOT NULL,
        access_enc TEXT NOT NULL,
        access_expires_at INTEGER,
        refresh_enc TEXT NOT NULL DEFAULT '',
        refresh_expires_at INTEGER,
        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (user_id, github_app_id)
     );",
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
    pub environment_id: Option<i64>,
    pub build_pack: String,
    pub base_directory: Option<String>,
    pub publish_directory: Option<String>,
    pub watch_paths: Vec<String>,
    pub pre_deploy_cmd: Option<String>,
    pub post_deploy_cmd: Option<String>,
    pub disable_build_cache: bool,
    pub images_to_keep: u32,
    pub compose_yaml: Option<String>,
    pub registry_id: Option<i64>,
    pub secret_provider_id: Option<i64>,
    pub secret_namespace: Option<String>,
    pub secret_mode: String,
    pub secret_offline_policy: String,
    pub cf_zone_id: Option<String>,
    pub cf_tunnel_enabled: bool,
    pub cf_access_enabled: bool,
    pub cf_purge_on_deploy: bool,
    pub github_app_id: Option<i64>,
    pub pr_previews_enabled: bool,
    pub node_id: Option<i64>,
}

/// Rota rica exposta pelo DB para o proxy (`proxy.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRoute {
    pub domain: String,
    pub upstream: String,
    pub redirect_www: Option<String>,
    pub basic_auth_hash: Option<String>,
    pub maintenance_mode: bool,
    pub gzip: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Project {
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub description: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Environment {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub slug: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppDomain {
    pub id: i64,
    pub app_id: i64,
    pub domain: String,
    pub is_primary: bool,
    pub redirect_www: Option<String>,
    pub has_basic_auth: bool,
    pub maintenance_mode: bool,
    pub port_override: Option<u16>,
    pub gzip: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SslCertificateInfo {
    pub id: i64,
    pub domain: String,
    pub not_after: u64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppVolume {
    pub id: i64,
    pub app_id: i64,
    pub name: String,
    pub container_path: String,
    pub read_only: bool,
    pub created_at: String,
    /// Nome do volume no Docker. Nunca vem do usuário: ver `deploy::docker_volume_name`.
    pub docker_name: String,
    /// O deploy para o container antigo antes de subir o novo (um só processo no volume).
    pub exclusive: bool,
    /// O volume no Docker foi criado para este vínculo (ou já era dele antes da migração 8).
    /// Falso = se já existe um volume com esse nome, ele sobrou de outro app e não é montado.
    #[serde(skip)]
    pub provisioned: bool,
}

const VOLUME_COLS: &str =
    "id, app_id, name, container_path, read_only, created_at, docker_name, exclusive, provisioned";

fn row_volume(r: &rusqlite::Row) -> R<AppVolume> {
    Ok(AppVolume {
        id: r.get(0)?,
        app_id: r.get(1)?,
        name: r.get(2)?,
        container_path: r.get(3)?,
        read_only: r.get::<_, i64>(4)? != 0,
        created_at: r.get(5)?,
        docker_name: r.get(6)?,
        exclusive: r.get::<_, i64>(7)? != 0,
        provisioned: r.get::<_, i64>(8)? != 0,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct InlineFile {
    pub id: i64,
    pub app_id: i64,
    pub container_path: String,
    #[serde(skip)]
    pub content: String,
    pub mode: u32,
    pub size_bytes: usize,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SharedEnv {
    pub id: i64,
    pub scope: String,
    pub key: String,
    #[serde(skip)]
    pub value: String,
    pub is_secret: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Registry {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub username: String,
    #[serde(skip)]
    pub password: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DatabaseCredentials {
    pub username: String,
    pub password: String,
    pub database: String,
    pub internal_host: String,
    pub internal_port: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManagedDatabase {
    pub id: i64,
    pub environment_id: Option<i64>,
    pub name: String,
    pub kind: String,
    pub version: String,
    pub pgvector: bool,
    pub container: Option<String>,
    pub volume_name: String,
    pub network_name: String,
    pub public_port: Option<u16>,
    pub status: String,
    #[serde(skip)]
    pub credentials: DatabaseCredentials,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupTarget {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub endpoint: Option<String>,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    #[serde(skip)]
    pub access_key: String,
    #[serde(skip)]
    pub secret_key: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupSchedule {
    pub id: i64,
    pub name: String,
    pub source_kind: String,
    pub source_id: Option<i64>,
    pub target_id: i64,
    pub cron_expr: String,
    pub retain_count: u32,
    pub retain_days: u32,
    pub enabled: bool,
    pub last_run_at: Option<i64>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupRun {
    pub id: i64,
    pub schedule_id: Option<i64>,
    pub target_id: Option<i64>,
    pub source_kind: String,
    pub source_name: String,
    pub object_key: String,
    pub size_bytes: u64,
    pub checksum: String,
    pub status: String,
    pub error: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScheduledTask {
    pub id: i64,
    pub app_id: i64,
    pub name: String,
    pub command: String,
    pub cron_expr: String,
    pub timeout_secs: u64,
    pub enabled: bool,
    pub consecutive_failures: u32,
    pub first_failure_at: Option<i64>,
    pub last_run_at: Option<i64>,
    pub last_status: Option<String>,
    pub last_output: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotificationChannel {
    pub id: i64,
    pub name: String,
    pub kind: String,
    #[serde(skip)]
    pub config_json: String,
    pub events: Vec<String>,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UptimeCheck {
    pub id: i64,
    pub app_id: Option<i64>,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub expected_status: u16,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub enabled: bool,
    pub last_status: String,
    pub last_latency_ms: Option<i64>,
    pub last_checked_at: Option<i64>,
    pub last_error: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UptimeSample {
    pub id: i64,
    pub check_id: i64,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub latency_ms: i64,
    pub error: Option<String>,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub name: String,
    #[serde(skip)]
    pub password_hash: String,
    pub role: String,
    pub status: String,
    pub avatar_url: Option<String>,
    #[serde(skip)]
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub last_login_at: Option<String>,
    pub created_at: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize)]
pub struct UserIdentity {
    pub id: i64,
    pub user_id: i64,
    pub provider: String,
    pub provider_user_id: String,
    pub email: String,
    pub avatar_url: Option<String>,
    pub created_at: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize)]
pub struct OAuthProviderConfig {
    pub provider: String,
    pub client_id: String,
    #[serde(skip)]
    pub client_secret: String,
    pub has_client_secret: bool,
    pub enabled: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiToken {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    pub prefix: String,
    pub scope: String,
    pub last_used_at: Option<String>,
    pub expires_at: Option<i64>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLog {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub ip: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Integration {
    pub id: i64,
    pub kind: String,
    pub name: String,
    #[serde(skip)]
    pub config_json: String,
    pub state_json: String,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareZoneCache {
    pub zone_id: String,
    pub account_id: String,
    pub name: String,
    pub plan: String,
    pub record_count: u32,
    pub synced_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CloudflareDnsRecord {
    pub id: i64,
    pub zone_id: String,
    pub cf_record_id: String,
    pub app_id: Option<i64>,
    pub preview_id: Option<i64>,
    pub rtype: String,
    pub name: String,
    pub content: String,
    pub proxied: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecretProviderRow {
    pub id: i64,
    pub name: String,
    pub kind: String,
    #[serde(skip)]
    pub config_json: String,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct SecretOfflineCache {
    pub bundle_json: String,
    pub revision: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GithubAppRow {
    pub id: i64,
    pub app_id: i64,
    pub slug: String,
    pub name: String,
    #[serde(skip)]
    pub pem: String,
    #[serde(skip)]
    pub webhook_secret: String,
    pub client_id: String,
    #[serde(skip)]
    pub client_secret: String,
    pub html_url: String,
    pub installation_id: Option<i64>,
    pub created_at: String,
}

/// Token de usuário do GitHub App, já decifrado. Nunca serializar.
pub struct GithubUserToken {
    pub login: String,
    pub access: String,
    pub access_expires_at: Option<i64>,
    pub refresh: String,
    pub refresh_expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrPreview {
    pub id: i64,
    pub app_id: i64,
    pub pr_number: i64,
    pub branch: String,
    pub sha: String,
    pub from_fork: bool,
    pub subdomain: Option<String>,
    pub cf_record_id: Option<String>,
    pub preview_app_id: Option<i64>,
    pub status: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeRow {
    pub id: i64,
    pub name: String,
    pub address: String,
    pub agent_url: String,
    #[serde(skip)]
    pub token: String,
    pub tailscale_ip: Option<String>,
    pub role: String,
    pub status: String,
    pub last_seen_at: Option<String>,
    pub created_at: String,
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
#[derive(Default)]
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
    pub environment_id: PatchField<i64>,
    pub build_pack: PatchField<&'a str>,
    pub base_directory: PatchField<&'a str>,
    pub publish_directory: PatchField<&'a str>,
    pub watch_paths: PatchField<&'a [String]>,
    pub pre_deploy_cmd: PatchField<&'a str>,
    pub post_deploy_cmd: PatchField<&'a str>,
    pub disable_build_cache: PatchField<bool>,
    pub images_to_keep: PatchField<u32>,
    pub compose_yaml: PatchField<&'a str>,
    pub registry_id: PatchField<i64>,
    pub secret_provider_id: PatchField<i64>,
    pub secret_namespace: PatchField<&'a str>,
    pub secret_mode: PatchField<&'a str>,
    pub secret_offline_policy: PatchField<&'a str>,
    pub cf_zone_id: PatchField<&'a str>,
    pub cf_tunnel_enabled: PatchField<bool>,
    pub cf_access_enabled: PatchField<bool>,
    pub cf_purge_on_deploy: PatchField<bool>,
    pub github_app_id: PatchField<i64>,
    pub pr_previews_enabled: PatchField<bool>,
    pub node_id: PatchField<i64>,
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

/// Cria `<app>.<base>` com os defaults do POST de domínio, na mesma transação do INSERT do app.
/// Colisão ou nome inválido só registram aviso: a criação do app não pode falhar por isso.
fn insert_auto_app_domain(tx: &rusqlite::Transaction<'_>, app_id: i64, app_name: &str) -> R<()> {
    let base: Option<String> = tx
        .query_row("SELECT value FROM settings WHERE key = ?1", [APPS_BASE_DOMAIN_KEY], |r| r.get(0))
        .optional()?
        .filter(|s: &String| !s.is_empty());
    let Some(base) = base else { return Ok(()) };
    let domain = format!("{app_name}.{base}");
    let ja_tem: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM app_domains WHERE app_id = ?1 AND lower(domain) = lower(?2))",
        params![app_id, domain],
        |r| r.get(0),
    )?;
    if ja_tem {
        return Ok(());
    }
    if let Err(e) = crate::deploy::validate_domain(&domain) {
        log!("cais: domínio automático de {app_name} não criado: {e}");
        return Ok(());
    }
    // O dono já escolheu esse mesmo domínio no próprio app: não duplicar.
    let proprio: Option<String> = tx.query_row("SELECT domain FROM apps WHERE id = ?1", [app_id], |r| r.get(0))?;
    if proprio.is_some_and(|d| d.eq_ignore_ascii_case(&domain)) {
        return Ok(());
    }
    let taken: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM apps WHERE domain = ?1 AND id != ?2)
            OR EXISTS(SELECT 1 FROM app_domains WHERE domain = ?1)
            OR EXISTS(SELECT 1 FROM settings WHERE key = 'hook_domain' AND value = ?1)",
        params![domain, app_id],
        |r| r.get(0),
    )?;
    if taken {
        log!("cais: domínio automático {domain} já está em uso; app {app_name} criado sem ele");
        return Ok(());
    }
    tx.execute(
        "INSERT INTO app_domains (app_id, domain, is_primary, gzip, maintenance_mode) VALUES (?1, ?2, 0, 1, 0)",
        params![app_id, domain],
    )?;
    Ok(())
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

const APP_SELECT_COLS: &str = "a.id, a.name, a.source_kind, a.source, a.git_ref, a.port, a.host_port, a.env, a.container, a.domain, a.upstream, a.git_token, a.auto_deploy, a.build_env, a.build_secrets, a.health_path, a.health_timeout_secs, a.health_status_max, a.drain_secs, a.memory_mb, a.cpus, a.pids_limit, a.live_fence, a.environment_id, a.build_pack, a.base_directory, a.publish_directory, a.watch_paths, a.pre_deploy_cmd, a.post_deploy_cmd, a.disable_build_cache, a.images_to_keep, a.compose_yaml, a.registry_id, a.secret_provider_id, a.secret_namespace, a.secret_mode, a.secret_offline_policy, a.cf_zone_id, a.cf_tunnel_enabled, a.cf_access_enabled, a.cf_purge_on_deploy, a.github_app_id, a.pr_previews_enabled, a.node_id, vd.encrypted_dek";
const DEP_COLS: &str =
    "id, app_id, status, error, created_at, started_at, finished_at, kind, commit_sha, stage, fence_token, image_tag";

fn ensure_dek(tx: &rusqlite::Transaction<'_>, vault: &NativeVault, scope: &str) -> R<Zeroizing<[u8; 32]>> {
    let wrapped: Option<String> =
        tx.query_row("SELECT encrypted_dek FROM vault_deks WHERE scope = ?1", [scope], |r| r.get(0)).optional()?;
    Ok(Zeroizing::new(match wrapped {
        Some(w) => vault.unwrap_dek(scope, &w).map_err(vault_err)?,
        None => {
            let dek = NativeVault::generate_dek().map_err(vault_err)?;
            let w = vault.wrap_dek(scope, &dek).map_err(vault_err)?;
            tx.execute("INSERT INTO vault_deks (scope, encrypted_dek) VALUES (?1, ?2)", params![scope, w])?;
            dek
        }
    }))
}

fn encrypt_tx(
    tx: &rusqlite::Transaction<'_>,
    vault: &NativeVault,
    scope: &str,
    aad: &str,
    plaintext: &str,
) -> R<String> {
    let dek = ensure_dek(tx, vault, scope)?;
    NativeVault::encrypt_with_dek(&dek, aad, plaintext).map_err(vault_err)
}

fn decrypt_scoped(vault: &NativeVault, scope: &str, wrapped_dek: Option<&str>, aad: &str, raw: &str) -> R<String> {
    if NativeVault::is_encrypted(raw) {
        let wrapped = wrapped_dek.ok_or_else(|| vault_err(format!("DEK ausente em vault_deks para {scope}")))?;
        let dek = Zeroizing::new(vault.unwrap_dek(scope, wrapped).map_err(vault_err)?);
        NativeVault::decrypt_with_dek(&dek, aad, raw).map_err(vault_err)
    } else {
        Ok(raw.to_string())
    }
}

fn decrypt_app_field(dek: Option<&[u8; 32]>, app_name: &str, field: &str, raw: &str) -> R<String> {
    if NativeVault::is_encrypted(raw) {
        let dek = dek.ok_or_else(|| vault_err(format!("DEK ausente em vault_deks para app:{app_name}")))?;
        NativeVault::decrypt_with_dek(dek, &format!("cais:v1:app:{app_name}:{field}"), raw).map_err(vault_err)
    } else {
        Ok(raw.to_string())
    }
}

fn resolve_upstream_port(upstream: &str, port_override: Option<u16>) -> String {
    let Some(po) = port_override else {
        return upstream.to_string();
    };
    if let Ok(mut addr) = upstream.parse::<SocketAddr>() {
        addr.set_port(po);
        return addr.to_string();
    }
    if let Some((host, _)) = upstream.rsplit_once(':') {
        return format!("{host}:{po}");
    }
    upstream.to_string()
}

fn row_app(vault: &NativeVault, r: &rusqlite::Row) -> R<App> {
    let name: String = r.get(1)?;
    let raw_env: String = r.get(7)?;
    let raw_git_token: Option<String> = r.get(11)?;
    let raw_build_env: String = r.get(13)?;
    let raw_build_secrets: String = r.get(14)?;
    let wrapped_dek: Option<String> = r.get(45)?;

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
    let raw_watch_paths: String = r.get(27)?;
    let watch_paths: Vec<String> = serde_json::from_str(&raw_watch_paths).unwrap_or_default();
    let disable_build_cache: bool = r.get::<_, i64>(30)? != 0;
    let images_to_keep = u32::try_from(r.get::<_, i64>(31)?).unwrap_or(5).max(1);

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
        environment_id: r.get(23)?,
        build_pack: r.get(24)?,
        base_directory: r.get(25)?,
        publish_directory: r.get(26)?,
        watch_paths,
        pre_deploy_cmd: r.get(28)?,
        post_deploy_cmd: r.get(29)?,
        disable_build_cache,
        images_to_keep,
        compose_yaml: r.get(32)?,
        registry_id: r.get(33)?,
        secret_provider_id: r.get(34)?,
        secret_namespace: r.get(35)?,
        secret_mode: r.get(36)?,
        secret_offline_policy: r.get(37)?,
        cf_zone_id: r.get(38)?,
        cf_tunnel_enabled: r.get::<_, i64>(39)? != 0,
        cf_access_enabled: r.get::<_, i64>(40)? != 0,
        cf_purge_on_deploy: r.get::<_, i64>(41)? != 0,
        github_app_id: r.get(42)?,
        pr_previews_enabled: r.get::<_, i64>(43)? != 0,
        node_id: r.get(44)?,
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
        if key == "language" && !is_valid_language(value) {
            return Err(rusqlite::Error::InvalidParameterName(format!(
                "idioma não suportado: {value} (use pt-BR, en, zh-CN, hi, es ou fr)"
            )));
        }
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
            let used: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM apps WHERE domain = ?1)
                     OR EXISTS(SELECT 1 FROM app_domains WHERE domain = ?1)",
                [d],
                |r| r.get(0),
            )?;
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
            ..Default::default()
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
        let creating = existing.is_none();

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
        let environment_id = match p.environment_id {
            PatchField::Absent => existing.as_ref().map_or(Some(1), |a| a.environment_id),
            PatchField::Null => None,
            PatchField::Value(id) => Some(id),
        };
        let build_pack = resolve_default(
            p.build_pack.map(str::to_string),
            existing.as_ref().map(|a| a.build_pack.clone()),
            "auto".to_string(),
        );
        let base_directory =
            resolve_clearable_str(p.base_directory, existing.as_ref().and_then(|a| a.base_directory.clone()));
        let publish_directory =
            resolve_clearable_str(p.publish_directory, existing.as_ref().and_then(|a| a.publish_directory.clone()));
        let watch_paths = match p.watch_paths {
            PatchField::Absent => existing.as_ref().map(|a| a.watch_paths.clone()).unwrap_or_default(),
            PatchField::Null => Vec::new(),
            PatchField::Value(v) => v.to_vec(),
        };
        let pre_deploy_cmd =
            resolve_clearable_str(p.pre_deploy_cmd, existing.as_ref().and_then(|a| a.pre_deploy_cmd.clone()));
        let post_deploy_cmd =
            resolve_clearable_str(p.post_deploy_cmd, existing.as_ref().and_then(|a| a.post_deploy_cmd.clone()));
        let disable_build_cache =
            resolve_default(p.disable_build_cache, existing.as_ref().map(|a| a.disable_build_cache), false);
        let images_to_keep = resolve_default(p.images_to_keep, existing.as_ref().map(|a| a.images_to_keep), 5).max(1);
        let compose_yaml =
            resolve_clearable_str(p.compose_yaml, existing.as_ref().and_then(|a| a.compose_yaml.clone()));
        let registry_id = resolve_opt(p.registry_id, existing.as_ref().and_then(|a| a.registry_id));
        let secret_provider_id =
            resolve_opt(p.secret_provider_id, existing.as_ref().and_then(|a| a.secret_provider_id));
        let secret_namespace =
            resolve_clearable_str(p.secret_namespace, existing.as_ref().and_then(|a| a.secret_namespace.clone()));
        let secret_mode = resolve_default(
            p.secret_mode.map(str::to_string),
            existing.as_ref().map(|a| a.secret_mode.clone()),
            "native".to_string(),
        );
        let secret_offline_policy = resolve_default(
            p.secret_offline_policy.map(str::to_string),
            existing.as_ref().map(|a| a.secret_offline_policy.clone()),
            "cache".to_string(),
        );
        let cf_zone_id = resolve_clearable_str(p.cf_zone_id, existing.as_ref().and_then(|a| a.cf_zone_id.clone()));
        let cf_tunnel_enabled =
            resolve_default(p.cf_tunnel_enabled, existing.as_ref().map(|a| a.cf_tunnel_enabled), false);
        let cf_access_enabled =
            resolve_default(p.cf_access_enabled, existing.as_ref().map(|a| a.cf_access_enabled), false);
        let cf_purge_on_deploy =
            resolve_default(p.cf_purge_on_deploy, existing.as_ref().map(|a| a.cf_purge_on_deploy), true);
        let github_app_id = resolve_opt(p.github_app_id, existing.as_ref().and_then(|a| a.github_app_id));
        let pr_previews_enabled =
            resolve_default(p.pr_previews_enabled, existing.as_ref().map(|a| a.pr_previews_enabled), false);
        let node_id = resolve_opt(p.node_id, existing.as_ref().and_then(|a| a.node_id));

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
            environment_id,
            build_pack,
            base_directory,
            publish_directory,
            watch_paths,
            pre_deploy_cmd,
            post_deploy_cmd,
            disable_build_cache,
            images_to_keep,
            compose_yaml,
            registry_id,
            secret_provider_id,
            secret_namespace,
            secret_mode,
            secret_offline_policy,
            cf_zone_id,
            cf_tunnel_enabled,
            cf_access_enabled,
            cf_purge_on_deploy,
            github_app_id,
            pr_previews_enabled,
            node_id,
        };

        validate(&candidate).map_err(rusqlite::Error::InvalidParameterName)?;

        if !matches!(candidate.secret_mode.as_str(), "native" | "pull" | "zero_exposure") {
            return Err(rusqlite::Error::InvalidParameterName(
                "secret_mode inválido (use native, pull ou zero_exposure)".into(),
            ));
        }
        if !matches!(candidate.secret_offline_policy.as_str(), "cache" | "fail_closed" | "fail") {
            return Err(rusqlite::Error::InvalidParameterName(
                "secret_offline_policy inválido (use cache ou fail_closed)".into(),
            ));
        }

        if let Some(env_id) = candidate.environment_id {
            let exists: bool =
                tx.query_row("SELECT EXISTS(SELECT 1 FROM environments WHERE id = ?1)", [env_id], |r| r.get(0))?;
            if !exists {
                return Err(rusqlite::Error::InvalidParameterName("ambiente não encontrado".into()));
            }
        }
        if let Some(reg_id) = candidate.registry_id {
            let exists: bool =
                tx.query_row("SELECT EXISTS(SELECT 1 FROM registries WHERE id = ?1)", [reg_id], |r| r.get(0))?;
            if !exists {
                return Err(rusqlite::Error::InvalidParameterName("registry não encontrado".into()));
            }
        }
        if let Some(sp_id) = candidate.secret_provider_id {
            let exists: bool =
                tx.query_row("SELECT EXISTS(SELECT 1 FROM secret_providers WHERE id = ?1)", [sp_id], |r| r.get(0))?;
            if !exists {
                return Err(rusqlite::Error::InvalidParameterName("provedor de secrets não encontrado".into()));
            }
        }
        if let Some(gh_id) = candidate.github_app_id {
            let exists: bool =
                tx.query_row("SELECT EXISTS(SELECT 1 FROM github_apps WHERE id = ?1)", [gh_id], |r| r.get(0))?;
            if !exists {
                return Err(rusqlite::Error::InvalidParameterName("GitHub App não encontrado".into()));
            }
        }
        if let Some(nid) = candidate.node_id {
            let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM nodes WHERE id = ?1)", [nid], |r| r.get(0))?;
            if !exists {
                return Err(rusqlite::Error::InvalidParameterName("nó de servidor não encontrado".into()));
            }
        }

        if let Some(ref d) = candidate.domain {
            let hook_domain: Option<String> = tx
                .query_row("SELECT value FROM settings WHERE key = 'hook_domain'", [], |r| r.get(0))
                .optional()?
                .filter(|s: &String| !s.is_empty());
            if hook_domain.as_deref() == Some(d.as_str()) {
                return Err(hook_domain_conflict_err());
            }
            let used_elsewhere: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM app_domains WHERE domain = ?1 AND app_id != ?2)",
                params![d, candidate.id],
                |r| r.get(0),
            )?;
            if used_elsewhere {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error { code: rusqlite::ErrorCode::ConstraintViolation, extended_code: 2067 },
                    Some("app_domains.domain".to_string()),
                ));
            }
        }

        let scope = format!("app:{}", candidate.name);
        let dek = ensure_dek(&tx, &self.vault, &scope)?;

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
        let watch_paths_json =
            serde_json::to_string(&candidate.watch_paths).expect("vetor de strings sempre serializa");

        let (id, container, upstream, live_fence): (i64, Option<String>, Option<String>, i64) = tx.query_row(
            "INSERT INTO apps (
                name, source_kind, source, git_ref, port, host_port, domain, env, git_token, auto_deploy,
                build_env, build_secrets, health_path, health_timeout_secs, health_status_max, drain_secs,
                memory_mb, cpus, pids_limit, environment_id, build_pack, base_directory, publish_directory,
                watch_paths, pre_deploy_cmd, post_deploy_cmd, disable_build_cache, images_to_keep,
                compose_yaml, registry_id, secret_provider_id, secret_namespace, secret_mode,
                secret_offline_policy, cf_zone_id, cf_tunnel_enabled, cf_access_enabled,
                cf_purge_on_deploy, github_app_id, pr_previews_enabled, node_id
             )
             VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30,
                ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41
             )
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
                pids_limit = excluded.pids_limit,
                environment_id = excluded.environment_id,
                build_pack = excluded.build_pack,
                base_directory = excluded.base_directory,
                publish_directory = excluded.publish_directory,
                watch_paths = excluded.watch_paths,
                pre_deploy_cmd = excluded.pre_deploy_cmd,
                post_deploy_cmd = excluded.post_deploy_cmd,
                disable_build_cache = excluded.disable_build_cache,
                images_to_keep = excluded.images_to_keep,
                compose_yaml = excluded.compose_yaml,
                registry_id = excluded.registry_id,
                secret_provider_id = excluded.secret_provider_id,
                secret_namespace = excluded.secret_namespace,
                secret_mode = excluded.secret_mode,
                secret_offline_policy = excluded.secret_offline_policy,
                cf_zone_id = excluded.cf_zone_id,
                cf_tunnel_enabled = excluded.cf_tunnel_enabled,
                cf_access_enabled = excluded.cf_access_enabled,
                cf_purge_on_deploy = excluded.cf_purge_on_deploy,
                github_app_id = excluded.github_app_id,
                pr_previews_enabled = excluded.pr_previews_enabled,
                node_id = excluded.node_id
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
                candidate.environment_id,
                candidate.build_pack,
                candidate.base_directory,
                candidate.publish_directory,
                watch_paths_json,
                candidate.pre_deploy_cmd,
                candidate.post_deploy_cmd,
                i64::from(candidate.disable_build_cache),
                candidate.images_to_keep as i64,
                candidate.compose_yaml,
                candidate.registry_id,
                candidate.secret_provider_id,
                candidate.secret_namespace,
                candidate.secret_mode,
                candidate.secret_offline_policy,
                candidate.cf_zone_id,
                i64::from(candidate.cf_tunnel_enabled),
                i64::from(candidate.cf_access_enabled),
                i64::from(candidate.cf_purge_on_deploy),
                candidate.github_app_id,
                i64::from(candidate.pr_previews_enabled),
                candidate.node_id,
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        if creating {
            insert_auto_app_domain(&tx, id, &candidate.name)?;
        }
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

        let env_json = Zeroizing::new(serde_json::to_string(&app.env).expect("mapa de strings sempre serializa"));
        let env_enc = encrypt_tx(
            &tx,
            &self.vault,
            &format!("app:{}", app.name),
            &format!("cais:v1:app:{}:env", app.name),
            &env_json,
        )?;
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

    /// Rotas ricas do proxy (combinando `app_domains` e fallback legado `apps.domain`).
    pub fn proxy_routes(&self) -> R<Vec<ProxyRoute>> {
        let conn = self.conn();
        let mut routes = Vec::new();
        let mut seen = HashSet::new();

        {
            let mut st = conn.prepare(
                "SELECT d.domain, a.upstream, d.redirect_www, d.basic_auth_hash, d.maintenance_mode, d.port_override, d.gzip
                 FROM app_domains d
                 JOIN apps a ON a.id = d.app_id
                 WHERE a.upstream IS NOT NULL OR d.maintenance_mode != 0
                 ORDER BY d.is_primary DESC, d.id ASC",
            )?;
            let rows = st.query_map([], |r| {
                let domain: String = r.get(0)?;
                let base_upstream: Option<String> = r.get(1)?;
                let redirect_www: Option<String> = r.get(2)?;
                let basic_auth_hash: Option<String> = r.get(3)?;
                let maintenance_mode: bool = r.get::<_, i64>(4)? != 0;
                let port_override = r.get::<_, Option<i64>>(5)?.and_then(|v| u16::try_from(v).ok());
                let gzip: bool = r.get::<_, i64>(6)? != 0;
                Ok(ProxyRoute {
                    domain,
                    upstream: base_upstream
                        .as_deref()
                        .map(|u| resolve_upstream_port(u, port_override))
                        .unwrap_or_default(),
                    redirect_www,
                    basic_auth_hash,
                    maintenance_mode,
                    gzip,
                })
            })?;
            for item in rows {
                let r = item?;
                seen.insert(r.domain.to_ascii_lowercase());
                routes.push(r);
            }
        }

        {
            let mut st = conn.prepare(
                "SELECT domain, upstream FROM apps WHERE domain IS NOT NULL AND upstream IS NOT NULL ORDER BY id ASC",
            )?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for item in rows {
                let (domain, upstream) = item?;
                if seen.insert(domain.to_ascii_lowercase()) {
                    routes.push(ProxyRoute {
                        domain,
                        upstream,
                        redirect_www: None,
                        basic_auth_hash: None,
                        maintenance_mode: false,
                        gzip: true,
                    });
                }
            }
        }

        Ok(routes)
    }

    /// Tabela de rotas do proxy: domínio -> upstream, só de apps que estão no ar.
    #[cfg(test)]
    pub fn routes(&self) -> R<Vec<(String, String)>> {
        Ok(self
            .proxy_routes()?
            .into_iter()
            .filter(|r| !r.upstream.is_empty())
            .map(|r| (r.domain, r.upstream))
            .collect())
    }

    /// Certificados TLS customizados decifrados para o `tls.rs`: `(domain, pem, not_after)`.
    pub fn custom_certificates(&self) -> R<Vec<(String, String, u64)>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT s.id, s.domain, s.pem_enc, s.not_after, vd.encrypted_dek
             FROM ssl_certificates s
             LEFT JOIN vault_deks vd ON vd.scope = 'ssl:' || s.id
             ORDER BY s.domain ASC",
        )?;
        st.query_map([], |r| {
            let id: i64 = r.get(0)?;
            let domain: String = r.get(1)?;
            let pem_enc: String = r.get(2)?;
            let not_after = u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0);
            let wrapped: Option<String> = r.get(4)?;
            let pem = decrypt_scoped(
                &self.vault,
                &format!("ssl:{id}"),
                wrapped.as_deref(),
                &format!("cais:v1:ssl:{id}:pem"),
                &pem_enc,
            )?;
            Ok((domain, pem, not_after))
        })?
        .collect()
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

    /// Domínio que abre cada app: o principal de `app_domains`, senão o primeiro cadastrado.
    pub fn primary_domains(&self) -> R<HashMap<i64, String>> {
        let conn = self.conn();
        // Os principais vêm antes de todos os outros: o primeiro de cada app é o que vale.
        let mut st = conn.prepare("SELECT app_id, domain FROM app_domains ORDER BY is_primary DESC, id ASC")?;
        let mut mapa = HashMap::new();
        for linha in st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))? {
            let (app_id, dominio) = linha?;
            mapa.entry(app_id).or_insert(dominio);
        }
        Ok(mapa)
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
                "SELECT EXISTS(SELECT 1 FROM apps WHERE host_port = ?1 OR upstream = '127.0.0.1:' || ?1)
                     OR EXISTS(SELECT 1 FROM databases WHERE public_port = ?1)",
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

    /// Backup online consistente da base SQLite (seguro com WAL ativo).
    pub fn online_backup(&self, dest: &Path) -> R<()> {
        let conn = self.conn();
        let mut dst = Connection::open(dest)?;
        let backup = rusqlite::backup::Backup::new(&conn, &mut dst)?;
        backup.run_to_completion(128, std::time::Duration::from_millis(5), None)
    }

    /// Tags de imagem antigas de deploys concluídos além do limite `keep` (preservando `exclude_tag`).
    pub fn succeeded_images_to_prune(&self, app_id: i64, keep: u32, exclude_tag: Option<&str>) -> R<Vec<String>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT DISTINCT image_tag FROM deployments
             WHERE app_id = ?1 AND kind = 'deploy' AND status = 'succeeded' AND image_tag IS NOT NULL
             ORDER BY id DESC LIMIT -1 OFFSET ?2",
        )?;
        let rows = st.query_map(params![app_id, i64::from(keep.max(1))], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for item in rows {
            let tag = item?;
            if exclude_tag != Some(tag.as_str()) {
                out.push(tag);
            }
        }
        Ok(out)
    }

    /// Incrementa `deploy_fence_seq` atomicamente e promove um novo container em `apps`.
    pub fn bump_fence_and_set_live(&self, app_id: i64, container: &str, upstream: Option<&str>) -> R<i64> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        let updated = tx.execute(
            "UPDATE apps SET container = ?2, upstream = ?3, live_fence = ?4 WHERE id = ?1 AND live_fence < ?4",
            params![app_id, container, upstream, seq],
        )?;
        if updated == 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        tx.commit()?;
        Ok(seq)
    }

    // ---- Projetos & Ambientes ----

    pub fn projects(&self) -> R<Vec<Project>> {
        let conn = self.conn();
        let mut st = conn.prepare("SELECT id, name, slug, description, created_at FROM projects ORDER BY id ASC")?;
        st.query_map([], |r| {
            Ok(Project {
                id: r.get(0)?,
                name: r.get(1)?,
                slug: r.get(2)?,
                description: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?
        .collect()
    }

    pub fn project(&self, id: i64) -> R<Option<Project>> {
        self.conn()
            .query_row("SELECT id, name, slug, description, created_at FROM projects WHERE id = ?1", [id], |r| {
                Ok(Project {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    slug: r.get(2)?,
                    description: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })
            .optional()
    }

    pub fn create_project(&self, name: &str, slug: &str, description: &str) -> R<Project> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let proj = tx.query_row(
            "INSERT INTO projects (name, slug, description) VALUES (?1, ?2, ?3)
             RETURNING id, name, slug, description, created_at",
            params![name, slug, description],
            |r| {
                Ok(Project {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    slug: r.get(2)?,
                    description: r.get(3)?,
                    created_at: r.get(4)?,
                })
            },
        )?;
        tx.execute(
            "INSERT INTO environments (project_id, name, slug) VALUES (?1, 'production', 'production')",
            [proj.id],
        )?;
        tx.commit()?;
        Ok(proj)
    }

    pub fn project_environments(&self, project_id: i64) -> R<Vec<Environment>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, project_id, name, slug, created_at FROM environments WHERE project_id = ?1 ORDER BY id ASC",
        )?;
        st.query_map([project_id], |r| {
            Ok(Environment {
                id: r.get(0)?,
                project_id: r.get(1)?,
                name: r.get(2)?,
                slug: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?
        .collect()
    }

    pub fn create_environment(&self, project_id: i64, name: &str, slug: &str) -> R<Environment> {
        self.conn().query_row(
            "INSERT INTO environments (project_id, name, slug) VALUES (?1, ?2, ?3)
             RETURNING id, project_id, name, slug, created_at",
            params![project_id, name, slug],
            |r| {
                Ok(Environment {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    name: r.get(2)?,
                    slug: r.get(3)?,
                    created_at: r.get(4)?,
                })
            },
        )
    }

    pub fn environment_project_slug(&self, environment_id: Option<i64>) -> R<String> {
        let Some(env_id) = environment_id else {
            return Ok("default".to_string());
        };
        let slug: Option<String> = self
            .conn()
            .query_row(
                "SELECT p.slug FROM environments e JOIN projects p ON p.id = e.project_id WHERE e.id = ?1",
                [env_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(slug.unwrap_or_else(|| "default".to_string()))
    }

    // ---- Múltiplos Domínios & Certificados Custom ----

    pub fn app_domains(&self, app_id: i64) -> R<Vec<AppDomain>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, app_id, domain, is_primary, redirect_www, basic_auth_hash IS NOT NULL,
                    maintenance_mode, port_override, gzip, created_at
             FROM app_domains WHERE app_id = ?1 ORDER BY is_primary DESC, id ASC",
        )?;
        st.query_map([app_id], |r| {
            Ok(AppDomain {
                id: r.get(0)?,
                app_id: r.get(1)?,
                domain: r.get(2)?,
                is_primary: r.get::<_, i64>(3)? != 0,
                redirect_www: r.get(4)?,
                has_basic_auth: r.get::<_, i64>(5)? != 0,
                maintenance_mode: r.get::<_, i64>(6)? != 0,
                port_override: r.get::<_, Option<i64>>(7)?.and_then(|v| u16::try_from(v).ok()),
                gzip: r.get::<_, i64>(8)? != 0,
                created_at: r.get(9)?,
            })
        })?
        .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_app_domain(
        &self,
        app_id: i64,
        domain: &str,
        is_primary: bool,
        redirect_www: Option<&str>,
        basic_auth_hash: Option<&str>,
        maintenance_mode: bool,
        port_override: Option<u16>,
        gzip: bool,
    ) -> R<AppDomain> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM apps WHERE id = ?1)", [app_id], |r| r.get(0))?;
        if !exists {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        let hook_domain: Option<String> = tx
            .query_row("SELECT value FROM settings WHERE key = 'hook_domain'", [], |r| r.get(0))
            .optional()?
            .filter(|s: &String| !s.is_empty());
        if hook_domain.as_deref() == Some(domain) {
            return Err(hook_domain_conflict_err());
        }
        let conflict: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM apps WHERE domain = ?1 AND id != ?2)
                 OR EXISTS(SELECT 1 FROM app_domains WHERE domain = ?1 AND app_id != ?2)",
            params![domain, app_id],
            |r| r.get(0),
        )?;
        if conflict {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error { code: rusqlite::ErrorCode::ConstraintViolation, extended_code: 2067 },
                Some("domain".to_string()),
            ));
        }
        if is_primary {
            tx.execute("UPDATE app_domains SET is_primary = 0 WHERE app_id = ?1", [app_id])?;
        }
        let row = tx.query_row(
            "INSERT INTO app_domains (app_id, domain, is_primary, redirect_www, basic_auth_hash, maintenance_mode, port_override, gzip)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(domain) DO UPDATE SET
                is_primary = excluded.is_primary,
                redirect_www = excluded.redirect_www,
                basic_auth_hash = COALESCE(excluded.basic_auth_hash, app_domains.basic_auth_hash),
                maintenance_mode = excluded.maintenance_mode,
                port_override = excluded.port_override,
                gzip = excluded.gzip
             RETURNING id, app_id, domain, is_primary, redirect_www, basic_auth_hash IS NOT NULL,
                       maintenance_mode, port_override, gzip, created_at",
            params![
                app_id,
                domain,
                i64::from(is_primary),
                redirect_www,
                basic_auth_hash,
                i64::from(maintenance_mode),
                port_override.map(i64::from),
                i64::from(gzip),
            ],
            |r| {
                Ok(AppDomain {
                    id: r.get(0)?,
                    app_id: r.get(1)?,
                    domain: r.get(2)?,
                    is_primary: r.get::<_, i64>(3)? != 0,
                    redirect_www: r.get(4)?,
                    has_basic_auth: r.get::<_, i64>(5)? != 0,
                    maintenance_mode: r.get::<_, i64>(6)? != 0,
                    port_override: r.get::<_, Option<i64>>(7)?.and_then(|v| u16::try_from(v).ok()),
                    gzip: r.get::<_, i64>(8)? != 0,
                    created_at: r.get(9)?,
                })
            },
        )?;
        tx.commit()?;
        Ok(row)
    }

    pub fn delete_app_domain(&self, app_id: i64, domain_id: i64) -> R<bool> {
        let changed =
            self.conn().execute("DELETE FROM app_domains WHERE id = ?1 AND app_id = ?2", params![domain_id, app_id])?;
        Ok(changed > 0)
    }

    pub fn app_domain_exists(&self, domain: &str) -> R<bool> {
        // Os mesmos hosts que `proxy_routes` atende: app_domains e o campo antigo apps.domain.
        self.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM app_domains WHERE lower(domain) = lower(?1))
                OR EXISTS(SELECT 1 FROM apps WHERE lower(domain) = lower(?1))",
            [domain],
            |r| r.get(0),
        )
    }

    pub fn ssl_certificates(&self) -> R<Vec<SslCertificateInfo>> {
        let conn = self.conn();
        let mut st = conn.prepare("SELECT id, domain, not_after, created_at FROM ssl_certificates ORDER BY domain")?;
        st.query_map([], |r| {
            Ok(SslCertificateInfo {
                id: r.get(0)?,
                domain: r.get(1)?,
                not_after: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                created_at: r.get(3)?,
            })
        })?
        .collect()
    }

    pub fn upsert_ssl_certificate(&self, domain: &str, pem: &str, not_after: u64) -> R<SslCertificateInfo> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, created_at): (i64, String) = tx.query_row(
            "INSERT INTO ssl_certificates (domain, pem_enc, not_after) VALUES (?1, '', ?2)
             ON CONFLICT(domain) DO UPDATE SET not_after = excluded.not_after
             RETURNING id, created_at",
            params![domain, not_after as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let enc = encrypt_tx(&tx, &self.vault, &format!("ssl:{id}"), &format!("cais:v1:ssl:{id}:pem"), pem)?;
        tx.execute("UPDATE ssl_certificates SET pem_enc = ?2 WHERE id = ?1", params![id, enc])?;
        tx.commit()?;
        Ok(SslCertificateInfo { id, domain: domain.to_string(), not_after, created_at })
    }

    // ---- Volumes & Arquivos Inline ----

    pub fn app_volumes(&self, app_id: i64) -> R<Vec<AppVolume>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!("SELECT {VOLUME_COLS} FROM volumes WHERE app_id = ?1 ORDER BY id"))?;
        st.query_map([app_id], row_volume)?.collect()
    }

    pub fn volume(&self, id: i64) -> R<Option<AppVolume>> {
        self.conn().query_row(&format!("SELECT {VOLUME_COLS} FROM volumes WHERE id = ?1"), [id], row_volume).optional()
    }

    /// Cria o vínculo com o nome no Docker já isolado por app. `None` quando o app já tem um
    /// volume com esse nome: o INSERT e a checagem são uma instrução só, sem janela de corrida.
    pub fn create_volume(
        &self,
        app_id: i64,
        name: &str,
        container_path: &str,
        read_only: bool,
        exclusive: bool,
    ) -> R<Option<AppVolume>> {
        let docker_name = crate::deploy::docker_volume_name(app_id, name);
        self.conn()
            .query_row(
                &format!(
                    "INSERT INTO volumes (app_id, name, container_path, read_only, docker_name, exclusive)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6
                     WHERE NOT EXISTS (SELECT 1 FROM volumes WHERE docker_name = ?5
                                       OR (app_id = ?1 AND (name = ?2 OR container_path = ?3)))
                     RETURNING {VOLUME_COLS}"
                ),
                params![app_id, name, container_path, i64::from(read_only), docker_name, i64::from(exclusive)],
                row_volume,
            )
            .optional()
    }

    /// Marca que o volume no Docker foi criado para este vínculo.
    pub fn set_volume_provisioned(&self, vol_id: i64) -> R<()> {
        self.conn().execute("UPDATE volumes SET provisioned = 1 WHERE id = ?1", [vol_id])?;
        Ok(())
    }

    pub fn delete_volume(&self, app_id: i64, vol_id: i64) -> R<bool> {
        let changed =
            self.conn().execute("DELETE FROM volumes WHERE id = ?1 AND app_id = ?2", params![vol_id, app_id])?;
        Ok(changed > 0)
    }

    /// Todos os vínculos que apontam para o mesmo volume do Docker. Mais de um só acontece com
    /// volumes anteriores à migração 8, quando o nome digitado era o nome no Docker.
    /// Vínculo como os de antes da migração 8: o nome no Docker é o nome digitado.
    #[cfg(test)]
    pub fn insert_legacy_volume(&self, app_id: i64, name: &str, container_path: &str) -> R<()> {
        self.conn().execute(
            "INSERT INTO volumes (app_id, name, container_path, docker_name, provisioned) VALUES (?1, ?2, ?3, ?2, 1)",
            params![app_id, name, container_path],
        )?;
        Ok(())
    }

    /// O nome é o volume de um banco gerenciado ou o volume isolado (não legado) de outro app?
    pub fn volume_name_is_foreign(&self, docker_name: &str, app_id: i64) -> R<bool> {
        self.conn().query_row(
            "SELECT EXISTS (SELECT 1 FROM databases WHERE volume_name = ?1)
                 OR EXISTS (SELECT 1 FROM volumes WHERE docker_name = ?1 AND app_id <> ?2
                            AND docker_name = 'cais-vol-' || app_id || '-' || name)",
            params![docker_name, app_id],
            |r| r.get(0),
        )
    }

    /// Nomes dos OUTROS apps que montam o mesmo volume do Docker.
    pub fn volume_sharers(&self, docker_name: &str, app_id: i64) -> R<Vec<String>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT DISTINCT a.name FROM volumes v JOIN apps a ON a.id = v.app_id
             WHERE v.docker_name = ?1 AND v.app_id <> ?2 ORDER BY a.name",
        )?;
        st.query_map(params![docker_name, app_id], |r| r.get(0))?.collect()
    }

    /// Nomes no Docker dos volumes em uso por algum app. Vínculo que ainda não teve o volume
    /// criado para ele não conta: um volume com esse nome é sobra de outro app, e precisa
    /// aparecer em "Volumes sem app" para poder ser apagado.
    pub fn volume_docker_names(&self) -> R<std::collections::HashSet<String>> {
        let conn = self.conn();
        let mut st = conn.prepare("SELECT DISTINCT docker_name FROM volumes WHERE provisioned = 1")?;
        st.query_map([], |r| r.get(0))?.collect()
    }

    pub fn app_inline_files(&self, app_id: i64) -> R<Vec<InlineFile>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT f.id, f.app_id, f.container_path, f.content_enc, f.mode, f.created_at, a.name, vd.encrypted_dek
             FROM inline_files f
             JOIN apps a ON a.id = f.app_id
             LEFT JOIN vault_deks vd ON vd.scope = 'app:' || a.name
             WHERE f.app_id = ?1 ORDER BY f.id",
        )?;
        st.query_map([app_id], |r| {
            let container_path: String = r.get(2)?;
            let raw: String = r.get(3)?;
            let app_name: String = r.get(6)?;
            let wrapped: Option<String> = r.get(7)?;
            let content = decrypt_scoped(
                &self.vault,
                &format!("app:{app_name}"),
                wrapped.as_deref(),
                &format!("cais:v1:app:{app_name}:inline_file:{container_path}"),
                &raw,
            )?;
            let size_bytes = content.len();
            Ok(InlineFile {
                id: r.get(0)?,
                app_id: r.get(1)?,
                container_path,
                content,
                mode: u32::try_from(r.get::<_, i64>(4)?).unwrap_or(0o644),
                size_bytes,
                created_at: r.get(5)?,
            })
        })?
        .collect()
    }

    pub fn upsert_inline_file(&self, app_id: i64, container_path: &str, content: &str, mode: u32) -> R<InlineFile> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let app_name: Option<String> =
            tx.query_row("SELECT name FROM apps WHERE id = ?1", [app_id], |r| r.get(0)).optional()?;
        let Some(app_name) = app_name else {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        };
        let enc = encrypt_tx(
            &tx,
            &self.vault,
            &format!("app:{app_name}"),
            &format!("cais:v1:app:{app_name}:inline_file:{container_path}"),
            content,
        )?;
        let (id, created_at): (i64, String) = tx.query_row(
            "INSERT INTO inline_files (app_id, container_path, content_enc, mode) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(app_id, container_path) DO UPDATE SET content_enc = excluded.content_enc, mode = excluded.mode
             RETURNING id, created_at",
            params![app_id, container_path, enc, i64::from(mode)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        tx.commit()?;
        Ok(InlineFile {
            id,
            app_id,
            container_path: container_path.to_string(),
            content: content.to_string(),
            mode,
            size_bytes: content.len(),
            created_at,
        })
    }

    pub fn delete_inline_file(&self, app_id: i64, file_id: i64) -> R<bool> {
        let changed =
            self.conn().execute("DELETE FROM inline_files WHERE id = ?1 AND app_id = ?2", params![file_id, app_id])?;
        Ok(changed > 0)
    }

    // ---- Shared Envs & Registries ----

    pub fn shared_envs(&self, scope: Option<&str>) -> R<Vec<SharedEnv>> {
        let conn = self.conn();
        let sql = if scope.is_some() {
            "SELECT s.id, s.scope, s.key, s.value_enc, s.is_secret, s.created_at, vd.encrypted_dek
             FROM shared_envs s LEFT JOIN vault_deks vd ON vd.scope = 'shared_env:' || s.id
             WHERE s.scope = ?1 ORDER BY s.key"
        } else {
            "SELECT s.id, s.scope, s.key, s.value_enc, s.is_secret, s.created_at, vd.encrypted_dek
             FROM shared_envs s LEFT JOIN vault_deks vd ON vd.scope = 'shared_env:' || s.id
             ORDER BY s.scope, s.key"
        };
        let mut st = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row| {
            let id: i64 = r.get(0)?;
            let raw: String = r.get(3)?;
            let wrapped: Option<String> = r.get(6)?;
            let value = decrypt_scoped(
                &self.vault,
                &format!("shared_env:{id}"),
                wrapped.as_deref(),
                &format!("cais:v1:shared_env:{id}:value"),
                &raw,
            )?;
            Ok(SharedEnv {
                id,
                scope: r.get(1)?,
                key: r.get(2)?,
                value,
                is_secret: r.get::<_, i64>(4)? != 0,
                created_at: r.get(5)?,
            })
        };
        if let Some(sc) = scope { st.query_map([sc], map_row)?.collect() } else { st.query_map([], map_row)?.collect() }
    }

    /// Resolve variáveis compartilhadas aplicáveis ao app em ordem de precedência:
    /// `global` < `project:{project_id}` < `env:{environment_id}`.
    pub fn shared_env_map_for_app(&self, environment_id: Option<i64>) -> R<BTreeMap<String, String>> {
        let mut scopes = vec!["global".to_string()];
        if let Some(env_id) = environment_id {
            if let Ok(Some(proj_id)) = self
                .conn()
                .query_row("SELECT project_id FROM environments WHERE id = ?1", [env_id], |r| r.get::<_, i64>(0))
                .optional()
            {
                scopes.push(format!("project:{proj_id}"));
            }
            scopes.push(format!("env:{env_id}"));
        }
        let mut merged = BTreeMap::new();
        for sc in scopes {
            for item in self.shared_envs(Some(&sc))? {
                merged.insert(item.key, item.value);
            }
        }
        Ok(merged)
    }

    pub fn upsert_shared_env(&self, scope: &str, key: &str, value: &str, is_secret: bool) -> R<SharedEnv> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, created_at): (i64, String) = tx.query_row(
            "INSERT INTO shared_envs (scope, key, value_enc, is_secret) VALUES (?1, ?2, '', ?3)
             ON CONFLICT(scope, key) DO UPDATE SET is_secret = excluded.is_secret
             RETURNING id, created_at",
            params![scope, key, i64::from(is_secret)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let enc = encrypt_tx(
            &tx,
            &self.vault,
            &format!("shared_env:{id}"),
            &format!("cais:v1:shared_env:{id}:value"),
            value,
        )?;
        tx.execute("UPDATE shared_envs SET value_enc = ?2 WHERE id = ?1", params![id, enc])?;
        tx.commit()?;
        Ok(SharedEnv {
            id,
            scope: scope.to_string(),
            key: key.to_string(),
            value: value.to_string(),
            is_secret,
            created_at,
        })
    }

    pub fn delete_shared_env(&self, id: i64) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("shared_env:{id}")])?;
        let changed = tx.execute("DELETE FROM shared_envs WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    pub fn registries(&self) -> R<Vec<Registry>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT r.id, r.name, r.url, r.username, r.password_enc, r.created_at, vd.encrypted_dek
             FROM registries r LEFT JOIN vault_deks vd ON vd.scope = 'registry:' || r.id
             ORDER BY r.name",
        )?;
        st.query_map([], |r| self.row_registry(r))?.collect()
    }

    pub fn registry(&self, id: i64) -> R<Option<Registry>> {
        self.conn()
            .query_row(
                "SELECT r.id, r.name, r.url, r.username, r.password_enc, r.created_at, vd.encrypted_dek
                 FROM registries r LEFT JOIN vault_deks vd ON vd.scope = 'registry:' || r.id
                 WHERE r.id = ?1",
                [id],
                |r| self.row_registry(r),
            )
            .optional()
    }

    fn row_registry(&self, r: &rusqlite::Row) -> R<Registry> {
        let id: i64 = r.get(0)?;
        let raw: String = r.get(4)?;
        let wrapped: Option<String> = r.get(6)?;
        let password = decrypt_scoped(
            &self.vault,
            &format!("registry:{id}"),
            wrapped.as_deref(),
            &format!("cais:v1:registry:{id}:password"),
            &raw,
        )?;
        Ok(Registry { id, name: r.get(1)?, url: r.get(2)?, username: r.get(3)?, password, created_at: r.get(5)? })
    }

    pub fn create_registry(&self, name: &str, url: &str, username: &str, password: &str) -> R<Registry> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, created_at): (i64, String) = tx.query_row(
            "INSERT INTO registries (name, url, username, password_enc) VALUES (?1, ?2, ?3, '')
             RETURNING id, created_at",
            params![name, url, username],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let enc = encrypt_tx(
            &tx,
            &self.vault,
            &format!("registry:{id}"),
            &format!("cais:v1:registry:{id}:password"),
            password,
        )?;
        tx.execute("UPDATE registries SET password_enc = ?2 WHERE id = ?1", params![id, enc])?;
        tx.commit()?;
        Ok(Registry {
            id,
            name: name.to_string(),
            url: url.to_string(),
            username: username.to_string(),
            password: password.to_string(),
            created_at,
        })
    }

    pub fn delete_registry(&self, id: i64) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("registry:{id}")])?;
        let changed = tx.execute("DELETE FROM registries WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    // ---- Bancos Gerenciados ----

    pub fn databases(&self) -> R<Vec<ManagedDatabase>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT d.id, d.environment_id, d.name, d.kind, d.version, d.pgvector, d.container,
                    d.volume_name, d.network_name, d.public_port, d.credentials_enc, d.status,
                    d.created_at, vd.encrypted_dek
             FROM databases d LEFT JOIN vault_deks vd ON vd.scope = 'database:' || d.id
             ORDER BY d.id DESC",
        )?;
        st.query_map([], |r| self.row_database(r))?.collect()
    }

    pub fn database(&self, id: i64) -> R<Option<ManagedDatabase>> {
        self.conn()
            .query_row(
                "SELECT d.id, d.environment_id, d.name, d.kind, d.version, d.pgvector, d.container,
                        d.volume_name, d.network_name, d.public_port, d.credentials_enc, d.status,
                        d.created_at, vd.encrypted_dek
                 FROM databases d LEFT JOIN vault_deks vd ON vd.scope = 'database:' || d.id
                 WHERE d.id = ?1",
                [id],
                |r| self.row_database(r),
            )
            .optional()
    }

    fn row_database(&self, r: &rusqlite::Row) -> R<ManagedDatabase> {
        let id: i64 = r.get(0)?;
        let raw_creds: String = r.get(10)?;
        let wrapped: Option<String> = r.get(13)?;
        let plain = Zeroizing::new(decrypt_scoped(
            &self.vault,
            &format!("database:{id}"),
            wrapped.as_deref(),
            &format!("cais:v1:database:{id}:credentials"),
            &raw_creds,
        )?);
        let credentials: DatabaseCredentials = serde_json::from_str(&plain).unwrap_or_default();
        Ok(ManagedDatabase {
            id,
            environment_id: r.get(1)?,
            name: r.get(2)?,
            kind: r.get(3)?,
            version: r.get(4)?,
            pgvector: r.get::<_, i64>(5)? != 0,
            container: r.get(6)?,
            volume_name: r.get(7)?,
            network_name: r.get(8)?,
            public_port: r.get::<_, Option<i64>>(9)?.and_then(|v| u16::try_from(v).ok()),
            status: r.get(11)?,
            credentials,
            created_at: r.get(12)?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_database(
        &self,
        environment_id: Option<i64>,
        name: &str,
        kind: &str,
        version: &str,
        pgvector: bool,
        volume_name: &str,
        network_name: &str,
        public_port: Option<u16>,
        creds: &DatabaseCredentials,
    ) -> R<ManagedDatabase> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, created_at): (i64, String) = tx.query_row(
            "INSERT INTO databases (environment_id, name, kind, version, pgvector, volume_name, network_name, public_port, credentials_enc, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '', 'stopped')
             RETURNING id, created_at",
            params![
                environment_id,
                name,
                kind,
                version,
                i64::from(pgvector),
                volume_name,
                network_name,
                public_port.map(i64::from),
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let creds_json = Zeroizing::new(serde_json::to_string(creds).expect("DatabaseCredentials sempre serializa"));
        let enc = encrypt_tx(
            &tx,
            &self.vault,
            &format!("database:{id}"),
            &format!("cais:v1:database:{id}:credentials"),
            &creds_json,
        )?;
        tx.execute("UPDATE databases SET credentials_enc = ?2 WHERE id = ?1", params![id, enc])?;
        tx.commit()?;
        Ok(ManagedDatabase {
            id,
            environment_id,
            name: name.to_string(),
            kind: kind.to_string(),
            version: version.to_string(),
            pgvector,
            container: None,
            volume_name: volume_name.to_string(),
            network_name: network_name.to_string(),
            public_port,
            status: "stopped".to_string(),
            credentials: creds.clone(),
            created_at,
        })
    }

    pub fn set_database_runtime(
        &self,
        id: i64,
        container: Option<&str>,
        status: &str,
        public_port: Option<u16>,
    ) -> R<()> {
        self.conn().execute(
            "UPDATE databases SET container = ?2, status = ?3, public_port = ?4 WHERE id = ?1",
            params![id, container, status, public_port.map(i64::from)],
        )?;
        Ok(())
    }

    pub fn delete_database(&self, id: i64) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("database:{id}")])?;
        let changed = tx.execute("DELETE FROM databases WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    // ---- Backups (Targets, Schedules, Runs) ----

    pub fn backup_targets(&self) -> R<Vec<BackupTarget>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT b.id, b.name, b.kind, b.endpoint, b.region, b.bucket, b.prefix,
                    b.access_key_enc, b.secret_key_enc, b.created_at, vd.encrypted_dek
             FROM backup_targets b LEFT JOIN vault_deks vd ON vd.scope = 'backup_target:' || b.id
             ORDER BY b.name",
        )?;
        st.query_map([], |r| self.row_backup_target(r))?.collect()
    }

    pub fn backup_target(&self, id: i64) -> R<Option<BackupTarget>> {
        self.conn()
            .query_row(
                "SELECT b.id, b.name, b.kind, b.endpoint, b.region, b.bucket, b.prefix,
                        b.access_key_enc, b.secret_key_enc, b.created_at, vd.encrypted_dek
                 FROM backup_targets b LEFT JOIN vault_deks vd ON vd.scope = 'backup_target:' || b.id
                 WHERE b.id = ?1",
                [id],
                |r| self.row_backup_target(r),
            )
            .optional()
    }

    fn row_backup_target(&self, r: &rusqlite::Row) -> R<BackupTarget> {
        let id: i64 = r.get(0)?;
        let ak_raw: String = r.get(7)?;
        let sk_raw: String = r.get(8)?;
        let wrapped: Option<String> = r.get(10)?;
        let scope = format!("backup_target:{id}");
        let access_key =
            decrypt_scoped(&self.vault, &scope, wrapped.as_deref(), &format!("cais:v1:{scope}:access_key"), &ak_raw)?;
        let secret_key =
            decrypt_scoped(&self.vault, &scope, wrapped.as_deref(), &format!("cais:v1:{scope}:secret_key"), &sk_raw)?;
        Ok(BackupTarget {
            id,
            name: r.get(1)?,
            kind: r.get(2)?,
            endpoint: r.get(3)?,
            region: r.get(4)?,
            bucket: r.get(5)?,
            prefix: r.get(6)?,
            access_key,
            secret_key,
            created_at: r.get(9)?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_backup_target(
        &self,
        name: &str,
        kind: &str,
        endpoint: Option<&str>,
        region: &str,
        bucket: &str,
        prefix: &str,
        access_key: &str,
        secret_key: &str,
    ) -> R<BackupTarget> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, created_at): (i64, String) = tx.query_row(
            "INSERT INTO backup_targets (name, kind, endpoint, region, bucket, prefix, access_key_enc, secret_key_enc)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', '')
             RETURNING id, created_at",
            params![name, kind, endpoint, region, bucket, prefix],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let scope = format!("backup_target:{id}");
        let ak_enc = encrypt_tx(&tx, &self.vault, &scope, &format!("cais:v1:{scope}:access_key"), access_key)?;
        let sk_enc = encrypt_tx(&tx, &self.vault, &scope, &format!("cais:v1:{scope}:secret_key"), secret_key)?;
        tx.execute(
            "UPDATE backup_targets SET access_key_enc = ?2, secret_key_enc = ?3 WHERE id = ?1",
            params![id, ak_enc, sk_enc],
        )?;
        tx.commit()?;
        Ok(BackupTarget {
            id,
            name: name.to_string(),
            kind: kind.to_string(),
            endpoint: endpoint.map(str::to_string),
            region: region.to_string(),
            bucket: bucket.to_string(),
            prefix: prefix.to_string(),
            access_key: access_key.to_string(),
            secret_key: secret_key.to_string(),
            created_at,
        })
    }

    pub fn delete_backup_target(&self, id: i64) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("backup_target:{id}")])?;
        let changed = tx.execute("DELETE FROM backup_targets WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    pub fn backup_schedules(&self) -> R<Vec<BackupSchedule>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, name, source_kind, source_id, target_id, cron_expr, retain_count, retain_days,
                    enabled, last_run_at, created_at
             FROM backup_schedules ORDER BY id DESC",
        )?;
        st.query_map([], row_backup_schedule)?.collect()
    }

    pub fn backup_schedule(&self, id: i64) -> R<Option<BackupSchedule>> {
        self.conn()
            .query_row(
                "SELECT id, name, source_kind, source_id, target_id, cron_expr, retain_count, retain_days,
                        enabled, last_run_at, created_at
                 FROM backup_schedules WHERE id = ?1",
                [id],
                row_backup_schedule,
            )
            .optional()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_backup_schedule(
        &self,
        name: &str,
        source_kind: &str,
        source_id: Option<i64>,
        target_id: i64,
        cron_expr: &str,
        retain_count: u32,
        retain_days: u32,
        enabled: bool,
    ) -> R<BackupSchedule> {
        self.conn().query_row(
            "INSERT INTO backup_schedules (name, source_kind, source_id, target_id, cron_expr, retain_count, retain_days, enabled)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             RETURNING id, name, source_kind, source_id, target_id, cron_expr, retain_count, retain_days,
                       enabled, last_run_at, created_at",
            params![
                name,
                source_kind,
                source_id,
                target_id,
                cron_expr,
                i64::from(retain_count),
                i64::from(retain_days),
                i64::from(enabled),
            ],
            row_backup_schedule,
        )
    }

    pub fn mark_backup_schedule_ran(&self, id: i64, unix_secs: i64) -> R<()> {
        self.conn().execute("UPDATE backup_schedules SET last_run_at = ?2 WHERE id = ?1", params![id, unix_secs])?;
        Ok(())
    }

    pub fn delete_backup_schedule(&self, id: i64) -> R<bool> {
        let changed = self.conn().execute("DELETE FROM backup_schedules WHERE id = ?1", [id])?;
        Ok(changed > 0)
    }

    pub fn backup_runs(&self, limit: usize) -> R<Vec<BackupRun>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, schedule_id, target_id, source_kind, source_name, object_key, size_bytes,
                    checksum, status, error, started_at, finished_at
             FROM backup_runs ORDER BY id DESC LIMIT ?1",
        )?;
        st.query_map([limit as i64], row_backup_run)?.collect()
    }

    pub fn backup_run(&self, id: i64) -> R<Option<BackupRun>> {
        self.conn()
            .query_row(
                "SELECT id, schedule_id, target_id, source_kind, source_name, object_key, size_bytes,
                        checksum, status, error, started_at, finished_at
                 FROM backup_runs WHERE id = ?1",
                [id],
                row_backup_run,
            )
            .optional()
    }

    pub fn start_backup_run(
        &self,
        schedule_id: Option<i64>,
        target_id: Option<i64>,
        source_kind: &str,
        source_name: &str,
        object_key: &str,
    ) -> R<BackupRun> {
        self.conn().query_row(
            "INSERT INTO backup_runs (schedule_id, target_id, source_kind, source_name, object_key, status)
             VALUES (?1, ?2, ?3, ?4, ?5, 'running')
             RETURNING id, schedule_id, target_id, source_kind, source_name, object_key, size_bytes,
                       checksum, status, error, started_at, finished_at",
            params![schedule_id, target_id, source_kind, source_name, object_key],
            row_backup_run,
        )
    }

    pub fn finish_backup_run(&self, id: i64, size_bytes: u64, checksum: &str, error: Option<&str>) -> R<()> {
        let status = if error.is_some() { "failed" } else { "succeeded" };
        self.conn().execute(
            "UPDATE backup_runs SET size_bytes = ?2, checksum = ?3, status = ?4, error = ?5, finished_at = datetime('now')
             WHERE id = ?1",
            params![id, size_bytes as i64, checksum, status, error],
        )?;
        Ok(())
    }

    /// Retorna runs bem-sucedidos excedentes à política de retenção (`retain_count` ou `retain_days`) e os remove da tabela.
    pub fn prune_backup_runs_for_schedule(
        &self,
        schedule_id: i64,
        retain_count: u32,
        retain_days: u32,
    ) -> R<Vec<(Option<i64>, String)>> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut to_delete = Vec::new();
        {
            let mut st = tx.prepare(
                "SELECT id, target_id, object_key,
                        (julianday('now') - julianday(started_at)) AS age_days
                 FROM backup_runs
                 WHERE schedule_id = ?1 AND status = 'succeeded'
                 ORDER BY id DESC",
            )?;
            let rows = st.query_map([schedule_id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, String>(2)?, r.get::<_, f64>(3)?))
            })?;
            for (idx, item) in rows.enumerate() {
                let (run_id, target_id, key, age_days) = item?;
                let over_count = idx >= retain_count as usize;
                let over_days = retain_days > 0 && age_days > f64::from(retain_days);
                if over_count || over_days {
                    to_delete.push((run_id, target_id, key));
                }
            }
        }
        let mut out = Vec::with_capacity(to_delete.len());
        for (run_id, target_id, key) in to_delete {
            tx.execute("DELETE FROM backup_runs WHERE id = ?1", [run_id])?;
            out.push((target_id, key));
        }
        tx.commit()?;
        Ok(out)
    }

    // ---- Scheduled Tasks ----

    pub fn app_tasks(&self, app_id: i64) -> R<Vec<ScheduledTask>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, app_id, name, command, cron_expr, timeout_secs, enabled, consecutive_failures,
                    first_failure_at, last_run_at, last_status, last_output, created_at
             FROM scheduled_tasks WHERE app_id = ?1 ORDER BY id",
        )?;
        st.query_map([app_id], row_task)?.collect()
    }

    pub fn enabled_tasks(&self) -> R<Vec<ScheduledTask>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, app_id, name, command, cron_expr, timeout_secs, enabled, consecutive_failures,
                    first_failure_at, last_run_at, last_status, last_output, created_at
             FROM scheduled_tasks WHERE enabled = 1 ORDER BY id",
        )?;
        st.query_map([], row_task)?.collect()
    }

    pub fn create_task(
        &self,
        app_id: i64,
        name: &str,
        command: &str,
        cron_expr: &str,
        timeout_secs: u64,
    ) -> R<ScheduledTask> {
        self.conn().query_row(
            "INSERT INTO scheduled_tasks (app_id, name, command, cron_expr, timeout_secs)
             VALUES (?1, ?2, ?3, ?4, ?5)
             RETURNING id, app_id, name, command, cron_expr, timeout_secs, enabled, consecutive_failures,
                       first_failure_at, last_run_at, last_status, last_output, created_at",
            params![app_id, name, command, cron_expr, timeout_secs as i64],
            row_task,
        )
    }

    pub fn delete_task(&self, app_id: i64, task_id: i64) -> R<bool> {
        let changed = self
            .conn()
            .execute("DELETE FROM scheduled_tasks WHERE id = ?1 AND app_id = ?2", params![task_id, app_id])?;
        Ok(changed > 0)
    }

    /// Registra execução de task agendada e aplica auto-disable após 10 falhas seguidas em 24h.
    /// Retorna `true` se a task acabou de ser desativada automaticamente.
    pub fn record_task_run(&self, id: i64, now_unix: i64, ok: bool, output: &str) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some((prev_fails, first_fail)): Option<(u32, Option<i64>)> = tx
            .query_row("SELECT consecutive_failures, first_failure_at FROM scheduled_tasks WHERE id = ?1", [id], |r| {
                Ok((u32::try_from(r.get::<_, i64>(0)?).unwrap_or(0), r.get(1)?))
            })
            .optional()?
        else {
            return Ok(false);
        };
        let (fails, new_first, enabled, status, auto_disabled) = if ok {
            (0, None, true, "ok", false)
        } else {
            let within_24h = first_fail.is_some_and(|t| now_unix.saturating_sub(t) <= 86_400);
            let fails = if within_24h { prev_fails + 1 } else { 1 };
            let new_first = if within_24h { first_fail } else { Some(now_unix) };
            let auto_disabled = fails >= 10;
            (fails, new_first, !auto_disabled, "failed", auto_disabled)
        };
        tx.execute(
            "UPDATE scheduled_tasks
             SET consecutive_failures = ?2, first_failure_at = ?3, enabled = ?4,
                 last_run_at = ?5, last_status = ?6, last_output = ?7
             WHERE id = ?1",
            params![id, i64::from(fails), new_first, i64::from(enabled), now_unix, status, output],
        )?;
        tx.commit()?;
        Ok(auto_disabled)
    }

    // ---- Notification Channels ----

    pub fn notification_channels(&self) -> R<Vec<NotificationChannel>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT n.id, n.name, n.kind, n.config_enc, n.events, n.enabled, n.created_at, vd.encrypted_dek
             FROM notification_channels n LEFT JOIN vault_deks vd ON vd.scope = 'notify:' || n.id
             ORDER BY n.id",
        )?;
        st.query_map([], |r| self.row_notification(r))?.collect()
    }

    pub fn notification_channel(&self, id: i64) -> R<Option<NotificationChannel>> {
        self.conn()
            .query_row(
                "SELECT n.id, n.name, n.kind, n.config_enc, n.events, n.enabled, n.created_at, vd.encrypted_dek
                 FROM notification_channels n LEFT JOIN vault_deks vd ON vd.scope = 'notify:' || n.id
                 WHERE n.id = ?1",
                [id],
                |r| self.row_notification(r),
            )
            .optional()
    }

    fn row_notification(&self, r: &rusqlite::Row) -> R<NotificationChannel> {
        let id: i64 = r.get(0)?;
        let raw_cfg: String = r.get(3)?;
        let raw_events: String = r.get(4)?;
        let wrapped: Option<String> = r.get(7)?;
        let config_json = decrypt_scoped(
            &self.vault,
            &format!("notify:{id}"),
            wrapped.as_deref(),
            &format!("cais:v1:notify:{id}:config"),
            &raw_cfg,
        )?;
        Ok(NotificationChannel {
            id,
            name: r.get(1)?,
            kind: r.get(2)?,
            config_json,
            events: serde_json::from_str(&raw_events).unwrap_or_default(),
            enabled: r.get::<_, i64>(5)? != 0,
            created_at: r.get(6)?,
        })
    }

    pub fn create_notification_channel(
        &self,
        name: &str,
        kind: &str,
        config_json: &str,
        events: &[String],
        enabled: bool,
    ) -> R<NotificationChannel> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let events_json = serde_json::to_string(events).expect("vetor sempre serializa");
        let (id, created_at): (i64, String) = tx.query_row(
            "INSERT INTO notification_channels (name, kind, config_enc, events, enabled)
             VALUES (?1, ?2, '', ?3, ?4)
             RETURNING id, created_at",
            params![name, kind, events_json, i64::from(enabled)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let enc =
            encrypt_tx(&tx, &self.vault, &format!("notify:{id}"), &format!("cais:v1:notify:{id}:config"), config_json)?;
        tx.execute("UPDATE notification_channels SET config_enc = ?2 WHERE id = ?1", params![id, enc])?;
        tx.commit()?;
        Ok(NotificationChannel {
            id,
            name: name.to_string(),
            kind: kind.to_string(),
            config_json: config_json.to_string(),
            events: events.to_vec(),
            enabled,
            created_at,
        })
    }

    pub fn delete_notification_channel(&self, id: i64) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("notify:{id}")])?;
        let changed = tx.execute("DELETE FROM notification_channels WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    // ---- Uptime Checks & Ring-Buffer (7 dias) ----

    pub fn uptime_checks(&self) -> R<Vec<UptimeCheck>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, app_id, name, kind, target, expected_status, interval_secs, timeout_secs,
                    enabled, last_status, last_latency_ms, last_checked_at, last_error, created_at
             FROM uptime_checks ORDER BY id",
        )?;
        st.query_map([], row_uptime)?.collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_uptime_check(
        &self,
        app_id: Option<i64>,
        name: &str,
        kind: &str,
        target: &str,
        expected_status: u16,
        interval_secs: u64,
        timeout_secs: u64,
    ) -> R<UptimeCheck> {
        self.conn().query_row(
            "INSERT INTO uptime_checks (app_id, name, kind, target, expected_status, interval_secs, timeout_secs)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             RETURNING id, app_id, name, kind, target, expected_status, interval_secs, timeout_secs,
                       enabled, last_status, last_latency_ms, last_checked_at, last_error, created_at",
            params![app_id, name, kind, target, i64::from(expected_status), interval_secs as i64, timeout_secs as i64],
            row_uptime,
        )
    }

    pub fn delete_uptime_check(&self, id: i64) -> R<bool> {
        let changed = self.conn().execute("DELETE FROM uptime_checks WHERE id = ?1", [id])?;
        Ok(changed > 0)
    }

    /// Grava resultado de check e mantém janela de 7 dias no `uptime_history`.
    /// Retorna `(prev_status, new_status)` para detecção de transição UP <-> DOWN.
    pub fn record_uptime_sample(
        &self,
        check_id: i64,
        ok: bool,
        status_code: Option<u16>,
        latency_ms: i64,
        error: Option<&str>,
        checked_at: i64,
    ) -> R<Option<(String, String)>> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev: Option<String> =
            tx.query_row("SELECT last_status FROM uptime_checks WHERE id = ?1", [check_id], |r| r.get(0)).optional()?;
        let Some(prev_status) = prev else {
            return Ok(None);
        };
        let new_status = if ok { "up" } else { "down" };
        tx.execute(
            "UPDATE uptime_checks
             SET last_status = ?2, last_latency_ms = ?3, last_checked_at = ?4, last_error = ?5
             WHERE id = ?1",
            params![check_id, new_status, latency_ms, checked_at, error],
        )?;
        tx.execute(
            "INSERT INTO uptime_history (check_id, ok, status_code, latency_ms, error, checked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![check_id, i64::from(ok), status_code.map(i64::from), latency_ms, error, checked_at],
        )?;
        let cutoff = checked_at.saturating_sub(7 * 86_400);
        tx.execute("DELETE FROM uptime_history WHERE check_id = ?1 AND checked_at < ?2", params![check_id, cutoff])?;
        tx.commit()?;
        Ok(Some((prev_status, new_status.to_string())))
    }

    pub fn uptime_history(&self, check_id: i64, limit: usize) -> R<Vec<UptimeSample>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, check_id, ok, status_code, latency_ms, error, checked_at
             FROM uptime_history WHERE check_id = ?1 ORDER BY checked_at DESC, id DESC LIMIT ?2",
        )?;
        st.query_map(params![check_id, limit as i64], |r| {
            Ok(UptimeSample {
                id: r.get(0)?,
                check_id: r.get(1)?,
                ok: r.get::<_, i64>(2)? != 0,
                status_code: r.get::<_, Option<i64>>(3)?.and_then(|v| u16::try_from(v).ok()),
                latency_ms: r.get(4)?,
                error: r.get(5)?,
                checked_at: r.get(6)?,
            })
        })?
        .collect()
    }

    // ---- Users, Identidades OAuth, 2FA/Recovery, Sessions & API Tokens ----

    pub fn users(&self) -> R<Vec<User>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT u.id, u.email, u.name, u.password_hash, u.role, u.status, u.avatar_url,
                    u.totp_secret_enc, u.totp_enabled, u.last_login_at, u.created_at, vd.encrypted_dek
             FROM users u LEFT JOIN vault_deks vd ON vd.scope = 'user:' || u.id
             ORDER BY u.id",
        )?;
        st.query_map([], |r| self.row_user(r))?.collect()
    }

    pub fn user_by_email(&self, email: &str) -> R<Option<User>> {
        self.conn()
            .query_row(
                "SELECT u.id, u.email, u.name, u.password_hash, u.role, u.status, u.avatar_url,
                        u.totp_secret_enc, u.totp_enabled, u.last_login_at, u.created_at, vd.encrypted_dek
                 FROM users u LEFT JOIN vault_deks vd ON vd.scope = 'user:' || u.id
                 WHERE lower(u.email) = lower(?1)",
                [email.trim()],
                |r| self.row_user(r),
            )
            .optional()
    }

    #[allow(dead_code)]
    pub fn user_by_id(&self, id: i64) -> R<Option<User>> {
        self.conn()
            .query_row(
                "SELECT u.id, u.email, u.name, u.password_hash, u.role, u.status, u.avatar_url,
                        u.totp_secret_enc, u.totp_enabled, u.last_login_at, u.created_at, vd.encrypted_dek
                 FROM users u LEFT JOIN vault_deks vd ON vd.scope = 'user:' || u.id
                 WHERE u.id = ?1",
                [id],
                |r| self.row_user(r),
            )
            .optional()
    }

    #[allow(dead_code)]
    pub fn has_users(&self) -> R<bool> {
        self.conn().query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |r| r.get(0))
    }

    #[allow(dead_code)]
    pub fn count_owners(&self) -> R<usize> {
        let count: i64 = self.conn().query_row("SELECT COUNT(*) FROM users WHERE role = 'owner'", [], |r| r.get(0))?;
        Ok(count.max(0) as usize)
    }

    fn row_user(&self, r: &rusqlite::Row) -> R<User> {
        let id: i64 = r.get(0)?;
        let raw_totp: Option<String> = r.get(7)?;
        let wrapped: Option<String> = r.get(11)?;
        let totp_secret = match raw_totp {
            Some(raw) if !raw.is_empty() => Some(decrypt_scoped(
                &self.vault,
                &format!("user:{id}"),
                wrapped.as_deref(),
                &format!("cais:v1:user:{id}:totp_secret"),
                &raw,
            )?),
            _ => None,
        };
        Ok(User {
            id,
            email: r.get(1)?,
            name: r.get(2)?,
            password_hash: r.get(3)?,
            role: r.get(4)?,
            status: r.get(5)?,
            avatar_url: r.get(6)?,
            totp_secret,
            totp_enabled: r.get::<_, i64>(8)? != 0,
            last_login_at: r.get(9)?,
            created_at: r.get(10)?,
        })
    }

    fn create_user_internal(
        &self,
        email: &str,
        name: &str,
        password_hash: &str,
        role: &str,
        status: &str,
        avatar_url: Option<&str>,
    ) -> R<User> {
        let email_norm = email.trim().to_ascii_lowercase();
        let db_role = if role == "member" { "developer" } else { role };
        self.conn().query_row(
            "INSERT INTO users (email, name, password_hash, role, status, avatar_url)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             RETURNING id, email, name, password_hash, role, status, avatar_url, totp_enabled, last_login_at, created_at",
            params![email_norm, name.trim(), password_hash, db_role, status, avatar_url],
            |r| {
                Ok(User {
                    id: r.get(0)?,
                    email: r.get(1)?,
                    name: r.get(2)?,
                    password_hash: r.get(3)?,
                    role: r.get(4)?,
                    status: r.get(5)?,
                    avatar_url: r.get(6)?,
                    totp_secret: None,
                    totp_enabled: r.get::<_, i64>(7)? != 0,
                    last_login_at: r.get(8)?,
                    created_at: r.get(9)?,
                })
            },
        )
    }

    pub fn create_user(&self, email: &str, name: &str, password_hash: &str, role: &str) -> R<User> {
        self.create_user_internal(email, name, password_hash, role, "active", None)
    }

    #[allow(dead_code)]
    pub fn create_user_invited(
        &self,
        email: &str,
        name: &str,
        role: &str,
        status: &str,
        avatar_url: Option<&str>,
    ) -> R<User> {
        self.create_user_internal(email, name, "", role, status, avatar_url)
    }

    #[allow(dead_code)]
    pub fn update_user(&self, id: i64, role: Option<&str>, name: Option<&str>) -> R<Option<User>> {
        let db_role = role.map(|r| if r == "member" { "developer" } else { r });
        let clean_name = name.map(str::trim).filter(|s| !s.is_empty());
        let changed = self.conn().execute(
            "UPDATE users
             SET role = COALESCE(?2, role),
                 name = COALESCE(?3, name)
             WHERE id = ?1",
            params![id, db_role, clean_name],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        self.user_by_id(id)
    }

    #[allow(dead_code)]
    pub fn delete_user(&self, id: i64) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("user:{id}")])?;
        let changed = tx.execute("DELETE FROM users WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    #[allow(dead_code)]
    pub fn touch_oauth_login(&self, user_id: i64, name: Option<&str>, avatar_url: Option<&str>) -> R<()> {
        let clean_name = name.map(str::trim).filter(|s| !s.is_empty());
        let clean_avatar = avatar_url.map(str::trim).filter(|s| !s.is_empty());
        self.conn().execute(
            "UPDATE users
             SET status = 'active',
                 name = COALESCE(?2, name),
                 avatar_url = COALESCE(?3, avatar_url),
                 last_login_at = datetime('now')
             WHERE id = ?1",
            params![user_id, clean_name, clean_avatar],
        )?;
        Ok(())
    }

    pub fn set_user_totp_secret(&self, user_id: i64, secret_b32: &str) -> R<()> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1)", [user_id], |r| r.get(0))?;
        if !exists {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        let enc = encrypt_tx(
            &tx,
            &self.vault,
            &format!("user:{user_id}"),
            &format!("cais:v1:user:{user_id}:totp_secret"),
            secret_b32,
        )?;
        tx.execute("UPDATE users SET totp_secret_enc = ?2, totp_enabled = 0 WHERE id = ?1", params![user_id, enc])?;
        tx.commit()
    }

    pub fn enable_user_totp(&self, user_id: i64) -> R<bool> {
        let changed = self
            .conn()
            .execute("UPDATE users SET totp_enabled = 1 WHERE id = ?1 AND totp_secret_enc IS NOT NULL", [user_id])?;
        Ok(changed > 0)
    }

    #[allow(dead_code)]
    pub fn disable_user_totp(&self, user_id: i64) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed =
            tx.execute("UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL WHERE id = ?1", [user_id])?;
        tx.execute("DELETE FROM user_recovery_codes WHERE user_id = ?1", [user_id])?;
        tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("user:{user_id}")])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    #[allow(dead_code)]
    pub fn replace_recovery_codes(&self, user_id: i64, code_hashes: &[String]) -> R<()> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1)", [user_id], |r| r.get(0))?;
        if !exists {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        tx.execute("DELETE FROM user_recovery_codes WHERE user_id = ?1", [user_id])?;
        for code_hash in code_hashes {
            tx.execute(
                "INSERT INTO user_recovery_codes (user_id, code_hash) VALUES (?1, ?2)",
                params![user_id, code_hash],
            )?;
        }
        tx.commit()
    }

    #[allow(dead_code)]
    pub fn recovery_codes_remaining(&self, user_id: i64) -> R<usize> {
        let count: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ?1 AND used_at IS NULL",
            [user_id],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    #[allow(dead_code)]
    pub fn consume_recovery_code(&self, user_id: i64, code_hash: &str) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id: Option<i64> = tx
            .query_row(
                "SELECT id FROM user_recovery_codes
                 WHERE user_id = ?1 AND code_hash = ?2 AND used_at IS NULL
                 ORDER BY id LIMIT 1",
                params![user_id, code_hash],
                |r| r.get(0),
            )
            .optional()?;
        let Some(row_id) = id else {
            return Ok(false);
        };
        let changed = tx.execute(
            "UPDATE user_recovery_codes SET used_at = datetime('now') WHERE id = ?1 AND used_at IS NULL",
            [row_id],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    #[allow(dead_code)]
    pub fn find_user_by_identity(&self, provider: &str, provider_user_id: &str) -> R<Option<User>> {
        self.conn()
            .query_row(
                "SELECT u.id, u.email, u.name, u.password_hash, u.role, u.status, u.avatar_url,
                        u.totp_secret_enc, u.totp_enabled, u.last_login_at, u.created_at, vd.encrypted_dek
                 FROM user_identities ui
                 JOIN users u ON u.id = ui.user_id
                 LEFT JOIN vault_deks vd ON vd.scope = 'user:' || u.id
                 WHERE ui.provider = ?1 AND ui.provider_user_id = ?2",
                params![provider, provider_user_id],
                |r| self.row_user(r),
            )
            .optional()
    }

    #[allow(dead_code)]
    pub fn upsert_user_identity(
        &self,
        user_id: i64,
        provider: &str,
        provider_user_id: &str,
        email: &str,
        avatar_url: Option<&str>,
    ) -> R<()> {
        let email_norm = email.trim().to_ascii_lowercase();
        self.conn().execute(
            "INSERT INTO user_identities (user_id, provider, provider_user_id, email, avatar_url)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(user_id, provider) DO UPDATE SET
                 provider_user_id = excluded.provider_user_id,
                 email = excluded.email,
                 avatar_url = excluded.avatar_url",
            params![user_id, provider, provider_user_id, email_norm, avatar_url],
        )?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn user_identities(&self, user_id: i64) -> R<Vec<UserIdentity>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, user_id, provider, provider_user_id, email, avatar_url, created_at
             FROM user_identities WHERE user_id = ?1 ORDER BY provider",
        )?;
        st.query_map([user_id], |r| {
            Ok(UserIdentity {
                id: r.get(0)?,
                user_id: r.get(1)?,
                provider: r.get(2)?,
                provider_user_id: r.get(3)?,
                email: r.get(4)?,
                avatar_url: r.get(5)?,
                created_at: r.get(6)?,
            })
        })?
        .collect()
    }

    #[allow(dead_code)]
    pub fn providers_for_user(&self, user_id: i64) -> R<Vec<String>> {
        let conn = self.conn();
        let mut st = conn.prepare("SELECT provider FROM user_identities WHERE user_id = ?1 ORDER BY provider")?;
        st.query_map([user_id], |r| r.get(0))?.collect()
    }

    #[allow(dead_code)]
    pub fn all_user_providers_map(&self) -> R<HashMap<i64, Vec<String>>> {
        let conn = self.conn();
        let mut st = conn.prepare("SELECT user_id, provider FROM user_identities ORDER BY user_id, provider")?;
        let mut map: HashMap<i64, Vec<String>> = HashMap::new();
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (uid, prov) = row?;
            map.entry(uid).or_default().push(prov);
        }
        Ok(map)
    }

    #[allow(dead_code)]
    fn row_oauth_provider(&self, r: &rusqlite::Row) -> R<OAuthProviderConfig> {
        let provider: String = r.get(0)?;
        let raw_secret: String = r.get(2)?;
        let wrapped: Option<String> = r.get(5)?;
        let client_secret = if raw_secret.is_empty() {
            String::new()
        } else {
            decrypt_scoped(
                &self.vault,
                &format!("oauth:{provider}"),
                wrapped.as_deref(),
                &format!("cais:v1:oauth:{provider}:client_secret"),
                &raw_secret,
            )?
        };
        let has_client_secret = !client_secret.is_empty();
        Ok(OAuthProviderConfig {
            provider,
            client_id: r.get(1)?,
            client_secret,
            has_client_secret,
            enabled: r.get::<_, i64>(3)? != 0,
            updated_at: r.get(4)?,
        })
    }

    #[allow(dead_code)]
    pub fn oauth_providers(&self) -> R<Vec<OAuthProviderConfig>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT o.provider, o.client_id, o.client_secret_enc, o.enabled, o.updated_at, vd.encrypted_dek
             FROM oauth_providers o
             LEFT JOIN vault_deks vd ON vd.scope = 'oauth:' || o.provider
             ORDER BY o.provider",
        )?;
        st.query_map([], |r| self.row_oauth_provider(r))?.collect()
    }

    #[allow(dead_code)]
    pub fn oauth_provider(&self, provider: &str) -> R<Option<OAuthProviderConfig>> {
        self.conn()
            .query_row(
                "SELECT o.provider, o.client_id, o.client_secret_enc, o.enabled, o.updated_at, vd.encrypted_dek
                 FROM oauth_providers o
                 LEFT JOIN vault_deks vd ON vd.scope = 'oauth:' || o.provider
                 WHERE o.provider = ?1",
                [provider],
                |r| self.row_oauth_provider(r),
            )
            .optional()
    }

    #[allow(dead_code)]
    pub fn upsert_oauth_provider(
        &self,
        provider: &str,
        client_id: &str,
        client_secret: Option<&str>,
        enabled: bool,
    ) -> R<OAuthProviderConfig> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let new_secret = client_secret.map(str::trim).filter(|s| !s.is_empty());
        let enabled_int = i64::from(enabled);
        let client_id_clean = client_id.trim();

        if let Some(secret) = new_secret {
            let enc = encrypt_tx(
                &tx,
                &self.vault,
                &format!("oauth:{provider}"),
                &format!("cais:v1:oauth:{provider}:client_secret"),
                secret,
            )?;
            tx.execute(
                "INSERT INTO oauth_providers (provider, client_id, client_secret_enc, enabled)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(provider) DO UPDATE SET
                     client_id = excluded.client_id,
                     client_secret_enc = excluded.client_secret_enc,
                     enabled = excluded.enabled,
                     updated_at = datetime('now')",
                params![provider, client_id_clean, enc, enabled_int],
            )?;
        } else {
            tx.execute(
                "INSERT INTO oauth_providers (provider, client_id, client_secret_enc, enabled)
                 VALUES (?1, ?2, '', ?3)
                 ON CONFLICT(provider) DO UPDATE SET
                     client_id = excluded.client_id,
                     enabled = excluded.enabled,
                     updated_at = datetime('now')",
                params![provider, client_id_clean, enabled_int],
            )?;
        }
        tx.commit()?;
        drop(conn);
        self.oauth_provider(provider)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
    }

    pub fn create_session(&self, user_id: i64, token_hash: &str, expires_at: i64) -> R<()> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (?1, ?2, ?3)",
            params![user_id, token_hash, expires_at],
        )?;
        tx.commit()
    }

    pub fn lookup_session(&self, token_hash: &str, now_unix: i64) -> R<Option<User>> {
        self.conn()
            .query_row(
                "SELECT u.id, u.email, u.name, u.password_hash, u.role, u.status, u.avatar_url,
                        u.totp_secret_enc, u.totp_enabled, u.last_login_at, u.created_at, vd.encrypted_dek
                 FROM sessions s
                 JOIN users u ON u.id = s.user_id
                 LEFT JOIN vault_deks vd ON vd.scope = 'user:' || u.id
                 WHERE s.token_hash = ?1 AND s.expires_at > ?2",
                params![token_hash, now_unix],
                |r| self.row_user(r),
            )
            .optional()
    }

    pub fn delete_session(&self, token_hash: &str) -> R<()> {
        self.conn().execute("DELETE FROM sessions WHERE token_hash = ?1", [token_hash])?;
        Ok(())
    }

    pub fn create_api_token(
        &self,
        user_id: i64,
        name: &str,
        token_hash: &str,
        prefix: &str,
        scope: &str,
        expires_at: Option<i64>,
    ) -> R<ApiToken> {
        self.conn().query_row(
            "INSERT INTO api_tokens (user_id, name, token_hash, prefix, scope, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             RETURNING id, user_id, name, prefix, scope, last_used_at, expires_at, created_at",
            params![user_id, name, token_hash, prefix, scope, expires_at],
            |r| {
                Ok(ApiToken {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    name: r.get(2)?,
                    prefix: r.get(3)?,
                    scope: r.get(4)?,
                    last_used_at: r.get(5)?,
                    expires_at: r.get(6)?,
                    created_at: r.get(7)?,
                })
            },
        )
    }

    pub fn api_tokens(&self, user_id: Option<i64>) -> R<Vec<ApiToken>> {
        let conn = self.conn();
        let sql = if user_id.is_some() {
            "SELECT id, user_id, name, prefix, scope, last_used_at, expires_at, created_at
             FROM api_tokens WHERE user_id = ?1 ORDER BY id DESC"
        } else {
            "SELECT id, user_id, name, prefix, scope, last_used_at, expires_at, created_at
             FROM api_tokens ORDER BY id DESC"
        };
        let mut st = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row| {
            Ok(ApiToken {
                id: r.get(0)?,
                user_id: r.get(1)?,
                name: r.get(2)?,
                prefix: r.get(3)?,
                scope: r.get(4)?,
                last_used_at: r.get(5)?,
                expires_at: r.get(6)?,
                created_at: r.get(7)?,
            })
        };
        if let Some(uid) = user_id {
            st.query_map([uid], map_row)?.collect()
        } else {
            st.query_map([], map_row)?.collect()
        }
    }

    pub fn lookup_api_token(&self, token_hash: &str, now_unix: i64) -> R<Option<(User, String, i64)>> {
        let conn = self.conn();
        let found: Option<(User, String, i64)> = conn
            .query_row(
                "SELECT u.id, u.email, u.name, u.password_hash, u.role, u.status, u.avatar_url,
                        u.totp_secret_enc, u.totp_enabled, u.last_login_at, u.created_at,
                        vd.encrypted_dek, t.scope, t.id
                 FROM api_tokens t
                 JOIN users u ON u.id = t.user_id
                 LEFT JOIN vault_deks vd ON vd.scope = 'user:' || u.id
                 WHERE t.token_hash = ?1 AND (t.expires_at IS NULL OR t.expires_at > ?2)",
                params![token_hash, now_unix],
                |r| Ok((self.row_user(r)?, r.get(12)?, r.get(13)?)),
            )
            .optional()?;
        if let Some((_, _, tid)) = &found {
            let _ = conn.execute("UPDATE api_tokens SET last_used_at = datetime('now') WHERE id = ?1", [tid]);
        }
        Ok(found)
    }

    pub fn delete_api_token(&self, id: i64) -> R<bool> {
        let changed = self.conn().execute("DELETE FROM api_tokens WHERE id = ?1", [id])?;
        Ok(changed > 0)
    }

    pub fn record_audit(&self, actor: &str, action: &str, target: &str, detail: &str, ip: Option<&str>) -> R<()> {
        self.conn().execute(
            "INSERT INTO audit_logs (actor, action, target, detail, ip) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![actor, action, target, detail, ip],
        )?;
        Ok(())
    }

    pub fn audit_logs(&self, limit: usize) -> R<Vec<AuditLog>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, actor, action, target, detail, ip, created_at FROM audit_logs ORDER BY id DESC LIMIT ?1",
        )?;
        st.query_map([limit as i64], |r| {
            Ok(AuditLog {
                id: r.get(0)?,
                actor: r.get(1)?,
                action: r.get(2)?,
                target: r.get(3)?,
                detail: r.get(4)?,
                ip: r.get(5)?,
                created_at: r.get(6)?,
            })
        })?
        .collect()
    }

    // ---- Integrações (Cloudflare, GitHub App, Tailscale, KeyHybrid) ----

    pub fn integrations(&self) -> R<Vec<Integration>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT i.id, i.kind, i.name, i.config_enc, i.state_json, i.enabled, i.created_at, i.updated_at, vd.encrypted_dek
             FROM integrations i
             LEFT JOIN vault_deks vd ON vd.scope = 'integration:' || i.id
             ORDER BY i.id ASC",
        )?;
        st.query_map([], |r| row_integration(&self.vault, r))?.collect()
    }

    pub fn integration_by_kind(&self, kind: &str) -> R<Option<Integration>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT i.id, i.kind, i.name, i.config_enc, i.state_json, i.enabled, i.created_at, i.updated_at, vd.encrypted_dek
             FROM integrations i
             LEFT JOIN vault_deks vd ON vd.scope = 'integration:' || i.id
             WHERE i.kind = ?1
             ORDER BY i.id DESC LIMIT 1",
            [kind],
            |r| row_integration(&self.vault, r),
        )
        .optional()
    }

    pub fn upsert_integration(
        &self,
        kind: &str,
        name: &str,
        config_json: &str,
        state_json: &str,
        enabled: bool,
    ) -> R<Integration> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM integrations WHERE kind = ?1 AND (kind != 'github_app' OR name = ?2) ORDER BY id DESC LIMIT 1",
                params![kind, name],
                |r| r.get(0),
            )
            .optional()?;
        let id = if let Some(id) = existing_id {
            tx.execute(
                "UPDATE integrations SET name = ?2, state_json = ?3, enabled = ?4, updated_at = datetime('now') WHERE id = ?1",
                params![id, name, state_json, i64::from(enabled)],
            )?;
            id
        } else {
            tx.query_row(
                "INSERT INTO integrations (kind, name, config_enc, state_json, enabled)
                 VALUES (?1, ?2, '', ?3, ?4)
                 RETURNING id",
                params![kind, name, state_json, i64::from(enabled)],
                |r| r.get(0),
            )?
        };
        let enc = encrypt_tx(
            &tx,
            &self.vault,
            &format!("integration:{id}"),
            &format!("cais:v1:integration:{id}:config"),
            config_json,
        )?;
        tx.execute(
            "UPDATE integrations SET config_enc = ?2, updated_at = datetime('now') WHERE id = ?1",
            params![id, enc],
        )?;
        let out = tx.query_row(
            "SELECT i.id, i.kind, i.name, i.config_enc, i.state_json, i.enabled, i.created_at, i.updated_at, vd.encrypted_dek
             FROM integrations i
             LEFT JOIN vault_deks vd ON vd.scope = 'integration:' || i.id
             WHERE i.id = ?1",
            [id],
            |r| row_integration(&self.vault, r),
        )?;
        tx.commit()?;
        Ok(out)
    }

    pub fn delete_integrations_by_kind(&self, kind: &str) -> R<usize> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids: Vec<i64> = {
            let mut st = tx.prepare("SELECT id FROM integrations WHERE kind = ?1")?;
            st.query_map([kind], |r| r.get(0))?.collect::<R<Vec<_>>>()?
        };
        for id in &ids {
            tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("integration:{id}")])?;
        }
        let changed = tx.execute("DELETE FROM integrations WHERE kind = ?1", [kind])?;
        tx.commit()?;
        Ok(changed)
    }

    // ---- Cloudflare Zonas & Registros DNS ----

    pub fn replace_cloudflare_zones(&self, zones: &[CloudflareZoneCache]) -> R<()> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM cloudflare_zones_cache", [])?;
        {
            let mut st = tx.prepare(
                "INSERT INTO cloudflare_zones_cache (zone_id, account_id, name, plan, record_count, synced_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, datetime('now'))",
            )?;
            for z in zones {
                st.execute(params![z.zone_id, z.account_id, z.name, z.plan, i64::from(z.record_count)])?;
            }
        }
        tx.commit()
    }

    pub fn cloudflare_zones(&self) -> R<Vec<CloudflareZoneCache>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT zone_id, account_id, name, plan, record_count, synced_at FROM cloudflare_zones_cache ORDER BY name ASC",
        )?;
        st.query_map([], |r| {
            Ok(CloudflareZoneCache {
                zone_id: r.get(0)?,
                account_id: r.get(1)?,
                name: r.get(2)?,
                plan: r.get(3)?,
                record_count: u32::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                synced_at: r.get(5)?,
            })
        })?
        .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_cloudflare_dns_record(
        &self,
        zone_id: &str,
        cf_record_id: &str,
        app_id: Option<i64>,
        preview_id: Option<i64>,
        rtype: &str,
        name: &str,
        content: &str,
        proxied: bool,
    ) -> R<CloudflareDnsRecord> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM cloudflare_dns_records WHERE zone_id = ?1 AND name = ?2 AND rtype = ?3 ORDER BY id DESC LIMIT 1",
                params![zone_id, name, rtype],
                |r| r.get(0),
            )
            .optional()?;
        let id = if let Some(id) = existing {
            tx.execute(
                "UPDATE cloudflare_dns_records
                 SET cf_record_id = ?2, app_id = ?3, preview_id = ?4, content = ?5, proxied = ?6
                 WHERE id = ?1",
                params![id, cf_record_id, app_id, preview_id, content, i64::from(proxied)],
            )?;
            id
        } else {
            tx.query_row(
                "INSERT INTO cloudflare_dns_records (zone_id, cf_record_id, app_id, preview_id, rtype, name, content, proxied)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 RETURNING id",
                params![zone_id, cf_record_id, app_id, preview_id, rtype, name, content, i64::from(proxied)],
                |r| r.get(0),
            )?
        };
        let out = tx.query_row(
            "SELECT id, zone_id, cf_record_id, app_id, preview_id, rtype, name, content, proxied, created_at
             FROM cloudflare_dns_records WHERE id = ?1",
            [id],
            row_cf_dns,
        )?;
        tx.commit()?;
        Ok(out)
    }

    #[cfg(test)]
    pub fn cloudflare_dns_records(&self, app_id: Option<i64>, preview_id: Option<i64>) -> R<Vec<CloudflareDnsRecord>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, zone_id, cf_record_id, app_id, preview_id, rtype, name, content, proxied, created_at
             FROM cloudflare_dns_records
             WHERE (?1 IS NULL OR app_id = ?1) AND (?2 IS NULL OR preview_id = ?2)
             ORDER BY id DESC",
        )?;
        st.query_map(params![app_id, preview_id], row_cf_dns)?.collect()
    }

    pub fn delete_cloudflare_dns_record_by_cf_id(&self, cf_record_id: &str) -> R<bool> {
        let changed =
            self.conn().execute("DELETE FROM cloudflare_dns_records WHERE cf_record_id = ?1", [cf_record_id])?;
        Ok(changed > 0)
    }

    // ---- Provedores de Secrets & Cache Offline ----

    pub fn create_secret_provider(
        &self,
        name: &str,
        kind: &str,
        config_json: &str,
        enabled: bool,
    ) -> R<SecretProviderRow> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, created_at): (i64, String) = tx.query_row(
            "INSERT INTO secret_providers (name, kind, config_enc, enabled) VALUES (?1, ?2, '', ?3)
             RETURNING id, created_at",
            params![name, kind, i64::from(enabled)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let enc = encrypt_tx(
            &tx,
            &self.vault,
            &format!("secret_provider:{id}"),
            &format!("cais:v1:secret_provider:{id}:config"),
            config_json,
        )?;
        tx.execute("UPDATE secret_providers SET config_enc = ?2 WHERE id = ?1", params![id, enc])?;
        tx.commit()?;
        Ok(SecretProviderRow {
            id,
            name: name.to_string(),
            kind: kind.to_string(),
            config_json: config_json.to_string(),
            enabled,
            created_at,
        })
    }

    pub fn secret_providers(&self) -> R<Vec<SecretProviderRow>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT sp.id, sp.name, sp.kind, sp.config_enc, sp.enabled, sp.created_at, vd.encrypted_dek
             FROM secret_providers sp
             LEFT JOIN vault_deks vd ON vd.scope = 'secret_provider:' || sp.id
             ORDER BY sp.id ASC",
        )?;
        st.query_map([], |r| row_secret_provider(&self.vault, r))?.collect()
    }

    pub fn secret_provider(&self, id: i64) -> R<Option<SecretProviderRow>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT sp.id, sp.name, sp.kind, sp.config_enc, sp.enabled, sp.created_at, vd.encrypted_dek
             FROM secret_providers sp
             LEFT JOIN vault_deks vd ON vd.scope = 'secret_provider:' || sp.id
             WHERE sp.id = ?1",
            [id],
            |r| row_secret_provider(&self.vault, r),
        )
        .optional()
    }

    pub fn delete_secret_provider(&self, id: i64) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("secret_provider:{id}")])?;
        let changed = tx.execute("DELETE FROM secret_providers WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    pub fn upsert_secret_offline_cache(
        &self,
        provider_id: i64,
        scope_key: &str,
        bundle_json: &str,
        revision: Option<&str>,
    ) -> R<()> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let enc = encrypt_tx(
            &tx,
            &self.vault,
            &format!("secret_provider:{provider_id}"),
            &format!("cais:v1:secret_cache:{provider_id}:{scope_key}"),
            bundle_json,
        )?;
        tx.execute(
            "INSERT INTO secret_offline_cache (provider_id, scope_key, bundle_enc, revision, fetched_at)
             VALUES (?1, ?2, ?3, ?4, datetime('now'))
             ON CONFLICT(provider_id, scope_key) DO UPDATE SET
                bundle_enc = excluded.bundle_enc,
                revision = excluded.revision,
                fetched_at = datetime('now')",
            params![provider_id, scope_key, enc, revision],
        )?;
        tx.commit()
    }

    pub fn secret_offline_cache(&self, provider_id: i64, scope_key: &str) -> R<Option<SecretOfflineCache>> {
        let conn = self.conn();
        let row: Option<(String, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT c.bundle_enc, c.revision, vd.encrypted_dek
                 FROM secret_offline_cache c
                 LEFT JOIN vault_deks vd ON vd.scope = 'secret_provider:' || c.provider_id
                 WHERE c.provider_id = ?1 AND c.scope_key = ?2",
                params![provider_id, scope_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            Some((bundle_enc, revision, dek)) => {
                let bundle_json = decrypt_scoped(
                    &self.vault,
                    &format!("secret_provider:{provider_id}"),
                    dek.as_deref(),
                    &format!("cais:v1:secret_cache:{provider_id}:{scope_key}"),
                    &bundle_enc,
                )?;
                Ok(Some(SecretOfflineCache { bundle_json, revision }))
            }
            None => Ok(None),
        }
    }

    // ---- GitHub Apps ----

    #[allow(clippy::too_many_arguments)]
    pub fn create_github_app(
        &self,
        gh_app_id: i64,
        slug: &str,
        name: &str,
        pem: &str,
        webhook_secret: &str,
        client_id: &str,
        client_secret: &str,
        html_url: &str,
        installation_id: Option<i64>,
    ) -> R<GithubAppRow> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, created_at): (i64, String) = tx.query_row(
            "INSERT INTO github_apps (app_id, slug, name, pem_enc, webhook_secret_enc, client_id, client_secret_enc, html_url, installation_id)
             VALUES (?1, ?2, ?3, '', '', ?4, '', ?5, ?6)
             RETURNING id, created_at",
            params![gh_app_id, slug, name, client_id, html_url, installation_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let scope = format!("github_app:{id}");
        let pem_enc = encrypt_tx(&tx, &self.vault, &scope, &format!("cais:v1:github_app:{id}:pem"), pem)?;
        let wh_enc =
            encrypt_tx(&tx, &self.vault, &scope, &format!("cais:v1:github_app:{id}:webhook_secret"), webhook_secret)?;
        let cs_enc =
            encrypt_tx(&tx, &self.vault, &scope, &format!("cais:v1:github_app:{id}:client_secret"), client_secret)?;
        tx.execute(
            "UPDATE github_apps SET pem_enc = ?2, webhook_secret_enc = ?3, client_secret_enc = ?4 WHERE id = ?1",
            params![id, pem_enc, wh_enc, cs_enc],
        )?;
        tx.commit()?;
        Ok(GithubAppRow {
            id,
            app_id: gh_app_id,
            slug: slug.to_string(),
            name: name.to_string(),
            pem: pem.to_string(),
            webhook_secret: webhook_secret.to_string(),
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            html_url: html_url.to_string(),
            installation_id,
            created_at,
        })
    }

    pub fn update_github_app_installation(&self, id: i64, installation_id: i64) -> R<bool> {
        let changed = self
            .conn()
            .execute("UPDATE github_apps SET installation_id = ?2 WHERE id = ?1", params![id, installation_id])?;
        Ok(changed > 0)
    }

    pub fn github_apps(&self) -> R<Vec<GithubAppRow>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT g.id, g.app_id, g.slug, g.name, g.pem_enc, g.webhook_secret_enc, g.client_id, g.client_secret_enc, g.html_url, g.installation_id, g.created_at, vd.encrypted_dek
             FROM github_apps g
             LEFT JOIN vault_deks vd ON vd.scope = 'github_app:' || g.id
             ORDER BY g.id DESC",
        )?;
        st.query_map([], |r| row_github_app(&self.vault, r))?.collect()
    }

    pub fn github_app(&self, id: i64) -> R<Option<GithubAppRow>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT g.id, g.app_id, g.slug, g.name, g.pem_enc, g.webhook_secret_enc, g.client_id, g.client_secret_enc, g.html_url, g.installation_id, g.created_at, vd.encrypted_dek
             FROM github_apps g
             LEFT JOIN vault_deks vd ON vd.scope = 'github_app:' || g.id
             WHERE g.id = ?1",
            [id],
            |r| row_github_app(&self.vault, r),
        )
        .optional()
    }

    pub fn delete_github_app(&self, id: i64) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("github_app:{id}")])?;
        let changed = tx.execute("DELETE FROM github_apps WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    // ---- Token de usuário do GitHub App (DEK do escopo `user:{id}`, que delete_user já apaga) ----

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_github_user_token(
        &self,
        user_id: i64,
        github_app_id: i64,
        login: &str,
        access: &str,
        access_expires_at: Option<i64>,
        refresh: &str,
        refresh_expires_at: Option<i64>,
    ) -> R<()> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let scope = format!("user:{user_id}");
        let aad = format!("cais:v1:user:{user_id}:github_token:{github_app_id}");
        let access_enc = encrypt_tx(&tx, &self.vault, &scope, &format!("{aad}:access"), access)?;
        let refresh_enc = if refresh.is_empty() {
            String::new()
        } else {
            encrypt_tx(&tx, &self.vault, &scope, &format!("{aad}:refresh"), refresh)?
        };
        tx.execute(
            "INSERT INTO github_user_tokens
                (user_id, github_app_id, github_login, access_enc, access_expires_at, refresh_enc, refresh_expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (user_id, github_app_id) DO UPDATE SET
                github_login = excluded.github_login, access_enc = excluded.access_enc,
                access_expires_at = excluded.access_expires_at, refresh_enc = excluded.refresh_enc,
                refresh_expires_at = excluded.refresh_expires_at, updated_at = datetime('now')",
            params![user_id, github_app_id, login, access_enc, access_expires_at, refresh_enc, refresh_expires_at],
        )?;
        tx.commit()
    }

    pub fn github_user_token(&self, user_id: i64, github_app_id: i64) -> R<Option<GithubUserToken>> {
        let conn = self.conn();
        let scope = format!("user:{user_id}");
        let aad = format!("cais:v1:user:{user_id}:github_token:{github_app_id}");
        conn.query_row(
            "SELECT t.github_login, t.access_enc, t.access_expires_at, t.refresh_enc, t.refresh_expires_at, vd.encrypted_dek
             FROM github_user_tokens t
             LEFT JOIN vault_deks vd ON vd.scope = ?3
             WHERE t.user_id = ?1 AND t.github_app_id = ?2",
            params![user_id, github_app_id, scope],
            |r| {
                let dek: Option<String> = r.get(5)?;
                let raw_access: String = r.get(1)?;
                let raw_refresh: String = r.get(3)?;
                let refresh = if raw_refresh.is_empty() {
                    String::new()
                } else {
                    decrypt_scoped(&self.vault, &scope, dek.as_deref(), &format!("{aad}:refresh"), &raw_refresh)?
                };
                Ok(GithubUserToken {
                    login: r.get(0)?,
                    access: decrypt_scoped(&self.vault, &scope, dek.as_deref(), &format!("{aad}:access"), &raw_access)?,
                    access_expires_at: r.get(2)?,
                    refresh,
                    refresh_expires_at: r.get(4)?,
                })
            },
        )
        .optional()
    }

    pub fn delete_github_user_token(&self, user_id: i64, github_app_id: i64) -> R<bool> {
        let changed = self.conn().execute(
            "DELETE FROM github_user_tokens WHERE user_id = ?1 AND github_app_id = ?2",
            params![user_id, github_app_id],
        )?;
        Ok(changed > 0)
    }

    // ---- Previews de Pull Request ----

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_pr_preview(
        &self,
        app_id: i64,
        pr_number: i64,
        branch: &str,
        sha: &str,
        from_fork: bool,
        subdomain: Option<&str>,
        cf_record_id: Option<&str>,
        preview_app_id: Option<i64>,
        status: &str,
    ) -> R<PrPreview> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO pr_previews (app_id, pr_number, branch, sha, from_fork, subdomain, cf_record_id, preview_app_id, status, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, datetime('now'))
             ON CONFLICT(app_id, pr_number) DO UPDATE SET
                branch = excluded.branch,
                sha = excluded.sha,
                from_fork = excluded.from_fork,
                subdomain = COALESCE(excluded.subdomain, pr_previews.subdomain),
                cf_record_id = COALESCE(excluded.cf_record_id, pr_previews.cf_record_id),
                preview_app_id = COALESCE(excluded.preview_app_id, pr_previews.preview_app_id),
                status = excluded.status,
                updated_at = datetime('now')",
            params![
                app_id,
                pr_number,
                branch,
                sha,
                i64::from(from_fork),
                subdomain,
                cf_record_id,
                preview_app_id,
                status
            ],
        )?;
        let out = tx.query_row(
            "SELECT id, app_id, pr_number, branch, sha, from_fork, subdomain, cf_record_id, preview_app_id, status, updated_at
             FROM pr_previews WHERE app_id = ?1 AND pr_number = ?2",
            params![app_id, pr_number],
            row_pr_preview,
        )?;
        tx.commit()?;
        Ok(out)
    }

    /// Grava o domínio base e acerta os domínios automáticos numa transação só: cada `<app>.<antiga>`
    /// vira `<app>.<nova>` na mesma linha (mantém principal, senha, redirect e manutenção) e todo app
    /// sem o automático (preview de PR fica de fora) ganha `<app>.<nova>`, inclusive os criados antes
    /// de a base existir, como na Vercel. Base vazia, ou nome novo já ocupado, apaga o antigo.
    /// Devolve (antigos trocados ou removidos, apps que ganharam).
    /// simplificação: automático é reconhecido pelo nome `<app>.<base>`; um domínio igual cadastrado à
    /// mão também é trocado. Se isso incomodar, marcar a linha (`app_domains.auto`) na criação.
    pub fn set_apps_base_domain(&self, base: &str) -> R<(usize, usize)> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let antiga: Option<String> = tx
            .query_row("SELECT value FROM settings WHERE key = ?1", [APPS_BASE_DOMAIN_KEY], |r| r.get(0))
            .optional()?;
        let mut trocados = 0;
        if let Some(antiga) = antiga.filter(|a| !a.is_empty() && !a.eq_ignore_ascii_case(base)) {
            let velhos: Vec<(i64, String)> = {
                let mut st = tx.prepare(
                    "SELECT d.id, a.name FROM app_domains d JOIN apps a ON a.id = d.app_id
                     WHERE lower(d.domain) = lower(a.name || '.' || ?1)",
                )?;
                st.query_map([&antiga], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?
            };
            for (dominio_id, nome) in velhos {
                let novo = format!("{nome}.{base}");
                let livre = !base.is_empty()
                    && crate::deploy::validate_domain(&novo).is_ok()
                    && !tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM apps WHERE lower(domain) = lower(?1))
                            OR EXISTS(SELECT 1 FROM app_domains WHERE lower(domain) = lower(?1))
                            OR EXISTS(SELECT 1 FROM settings WHERE key = 'hook_domain' AND lower(value) = lower(?1))",
                        [&novo],
                        |r| r.get::<_, bool>(0),
                    )?;
                if livre {
                    tx.execute("UPDATE app_domains SET domain = ?1 WHERE id = ?2", params![novo, dominio_id])?;
                } else {
                    tx.execute("DELETE FROM app_domains WHERE id = ?1", [dominio_id])?;
                    if !base.is_empty() {
                        log!("cais: {novo} já está em uso; o domínio automático antigo de {nome} saiu sem substituto");
                    }
                }
                trocados += 1;
            }
        }
        tx.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![APPS_BASE_DOMAIN_KEY, base],
        )?;
        if base.is_empty() {
            tx.commit()?;
            return Ok((trocados, 0));
        }
        let apps: Vec<(i64, String)> = {
            let mut st = tx.prepare(
                "SELECT id, name FROM apps
                 WHERE id NOT IN (SELECT preview_app_id FROM pr_previews WHERE preview_app_id IS NOT NULL)
                 ORDER BY id",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?
        };
        let contar = |id: i64| -> R<i64> {
            tx.query_row("SELECT COUNT(*) FROM app_domains WHERE app_id = ?1", [id], |r| r.get(0))
        };
        let mut ganharam = 0;
        for (id, name) in apps {
            let antes = contar(id)?;
            insert_auto_app_domain(&tx, id, &name)?;
            if contar(id)? > antes {
                ganharam += 1;
            }
        }
        tx.commit()?;
        Ok((trocados, ganharam))
    }

    pub fn pr_preview_by_preview_app(&self, preview_app_id: i64) -> R<Option<PrPreview>> {
        self.conn()
            .query_row(
                "SELECT id, app_id, pr_number, branch, sha, from_fork, subdomain, cf_record_id, preview_app_id, status, updated_at
                 FROM pr_previews WHERE preview_app_id = ?1",
                [preview_app_id],
                row_pr_preview,
            )
            .optional()
    }

    pub fn pr_previews(&self, app_id: Option<i64>) -> R<Vec<PrPreview>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, app_id, pr_number, branch, sha, from_fork, subdomain, cf_record_id, preview_app_id, status, updated_at
             FROM pr_previews WHERE (?1 IS NULL OR app_id = ?1) ORDER BY id DESC",
        )?;
        st.query_map([app_id], row_pr_preview)?.collect()
    }

    pub fn delete_pr_preview(&self, app_id: i64, pr_number: i64) -> R<Option<PrPreview>> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(
                "SELECT id, app_id, pr_number, branch, sha, from_fork, subdomain, cf_record_id, preview_app_id, status, updated_at
                 FROM pr_previews WHERE app_id = ?1 AND pr_number = ?2",
                params![app_id, pr_number],
                row_pr_preview,
            )
            .optional()?;
        if existing.is_some() {
            tx.execute("DELETE FROM pr_previews WHERE app_id = ?1 AND pr_number = ?2", params![app_id, pr_number])?;
        }
        tx.commit()?;
        Ok(existing)
    }

    // ---- Nós Remotos (Multi-Server / cais agent / Tailscale) ----

    pub fn create_node(
        &self,
        name: &str,
        address: &str,
        agent_url: &str,
        token: &str,
        tailscale_ip: Option<&str>,
        role: &str,
    ) -> R<NodeRow> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, created_at): (i64, String) = tx.query_row(
            "INSERT INTO nodes (name, address, agent_url, token_enc, tailscale_ip, role)
             VALUES (?1, ?2, ?3, '', ?4, ?5)
             RETURNING id, created_at",
            params![name, address, agent_url, tailscale_ip, role],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let enc = encrypt_tx(&tx, &self.vault, &format!("node:{id}"), &format!("cais:v1:node:{id}:token"), token)?;
        tx.execute("UPDATE nodes SET token_enc = ?2 WHERE id = ?1", params![id, enc])?;
        tx.commit()?;
        Ok(NodeRow {
            id,
            name: name.to_string(),
            address: address.to_string(),
            agent_url: agent_url.to_string(),
            token: token.to_string(),
            tailscale_ip: tailscale_ip.map(str::to_string),
            role: role.to_string(),
            status: "unknown".to_string(),
            last_seen_at: None,
            created_at,
        })
    }

    pub fn nodes(&self) -> R<Vec<NodeRow>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT n.id, n.name, n.address, n.agent_url, n.token_enc, n.tailscale_ip, n.role, n.status, n.last_seen_at, n.created_at, vd.encrypted_dek
             FROM nodes n
             LEFT JOIN vault_deks vd ON vd.scope = 'node:' || n.id
             ORDER BY n.id ASC",
        )?;
        st.query_map([], |r| row_node(&self.vault, r))?.collect()
    }

    pub fn node(&self, id: i64) -> R<Option<NodeRow>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT n.id, n.name, n.address, n.agent_url, n.token_enc, n.tailscale_ip, n.role, n.status, n.last_seen_at, n.created_at, vd.encrypted_dek
             FROM nodes n
             LEFT JOIN vault_deks vd ON vd.scope = 'node:' || n.id
             WHERE n.id = ?1",
            [id],
            |r| row_node(&self.vault, r),
        )
        .optional()
    }

    pub fn update_node_status(&self, id: i64, status: &str, last_seen_at: Option<&str>) -> R<bool> {
        let changed = self.conn().execute(
            "UPDATE nodes SET status = ?2, last_seen_at = COALESCE(?3, datetime('now')) WHERE id = ?1",
            params![id, status, last_seen_at],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_node(&self, id: i64) -> R<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM vault_deks WHERE scope = ?1", [format!("node:{id}")])?;
        let changed = tx.execute("DELETE FROM nodes WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }
}

fn row_integration(vault: &NativeVault, r: &rusqlite::Row) -> R<Integration> {
    let id: i64 = r.get(0)?;
    let raw_cfg: String = r.get(3)?;
    let dek: Option<String> = r.get(8)?;
    let config_json = decrypt_scoped(
        vault,
        &format!("integration:{id}"),
        dek.as_deref(),
        &format!("cais:v1:integration:{id}:config"),
        &raw_cfg,
    )?;
    Ok(Integration {
        id,
        kind: r.get(1)?,
        name: r.get(2)?,
        config_json,
        state_json: r.get(4)?,
        enabled: r.get::<_, i64>(5)? != 0,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
    })
}

fn row_cf_dns(r: &rusqlite::Row) -> R<CloudflareDnsRecord> {
    Ok(CloudflareDnsRecord {
        id: r.get(0)?,
        zone_id: r.get(1)?,
        cf_record_id: r.get(2)?,
        app_id: r.get(3)?,
        preview_id: r.get(4)?,
        rtype: r.get(5)?,
        name: r.get(6)?,
        content: r.get(7)?,
        proxied: r.get::<_, i64>(8)? != 0,
        created_at: r.get(9)?,
    })
}

fn row_secret_provider(vault: &NativeVault, r: &rusqlite::Row) -> R<SecretProviderRow> {
    let id: i64 = r.get(0)?;
    let raw_cfg: String = r.get(3)?;
    let dek: Option<String> = r.get(6)?;
    let config_json = decrypt_scoped(
        vault,
        &format!("secret_provider:{id}"),
        dek.as_deref(),
        &format!("cais:v1:secret_provider:{id}:config"),
        &raw_cfg,
    )?;
    Ok(SecretProviderRow {
        id,
        name: r.get(1)?,
        kind: r.get(2)?,
        config_json,
        enabled: r.get::<_, i64>(4)? != 0,
        created_at: r.get(5)?,
    })
}

fn row_github_app(vault: &NativeVault, r: &rusqlite::Row) -> R<GithubAppRow> {
    let id: i64 = r.get(0)?;
    let scope = format!("github_app:{id}");
    let dek: Option<String> = r.get(11)?;
    let raw_pem: String = r.get(4)?;
    let raw_wh: String = r.get(5)?;
    let raw_cs: String = r.get(7)?;
    Ok(GithubAppRow {
        id,
        app_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        pem: decrypt_scoped(vault, &scope, dek.as_deref(), &format!("cais:v1:github_app:{id}:pem"), &raw_pem)?,
        webhook_secret: decrypt_scoped(
            vault,
            &scope,
            dek.as_deref(),
            &format!("cais:v1:github_app:{id}:webhook_secret"),
            &raw_wh,
        )?,
        client_id: r.get(6)?,
        client_secret: decrypt_scoped(
            vault,
            &scope,
            dek.as_deref(),
            &format!("cais:v1:github_app:{id}:client_secret"),
            &raw_cs,
        )?,
        html_url: r.get(8)?,
        installation_id: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn row_pr_preview(r: &rusqlite::Row) -> R<PrPreview> {
    Ok(PrPreview {
        id: r.get(0)?,
        app_id: r.get(1)?,
        pr_number: r.get(2)?,
        branch: r.get(3)?,
        sha: r.get(4)?,
        from_fork: r.get::<_, i64>(5)? != 0,
        subdomain: r.get(6)?,
        cf_record_id: r.get(7)?,
        preview_app_id: r.get(8)?,
        status: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

fn row_node(vault: &NativeVault, r: &rusqlite::Row) -> R<NodeRow> {
    let id: i64 = r.get(0)?;
    let raw_tok: String = r.get(4)?;
    let dek: Option<String> = r.get(10)?;
    let token =
        decrypt_scoped(vault, &format!("node:{id}"), dek.as_deref(), &format!("cais:v1:node:{id}:token"), &raw_tok)?;
    Ok(NodeRow {
        id,
        name: r.get(1)?,
        address: r.get(2)?,
        agent_url: r.get(3)?,
        token,
        tailscale_ip: r.get(5)?,
        role: r.get(6)?,
        status: r.get(7)?,
        last_seen_at: r.get(8)?,
        created_at: r.get(9)?,
    })
}

fn row_backup_schedule(r: &rusqlite::Row) -> R<BackupSchedule> {
    Ok(BackupSchedule {
        id: r.get(0)?,
        name: r.get(1)?,
        source_kind: r.get(2)?,
        source_id: r.get(3)?,
        target_id: r.get(4)?,
        cron_expr: r.get(5)?,
        retain_count: u32::try_from(r.get::<_, i64>(6)?).unwrap_or(7),
        retain_days: u32::try_from(r.get::<_, i64>(7)?).unwrap_or(30),
        enabled: r.get::<_, i64>(8)? != 0,
        last_run_at: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn row_backup_run(r: &rusqlite::Row) -> R<BackupRun> {
    Ok(BackupRun {
        id: r.get(0)?,
        schedule_id: r.get(1)?,
        target_id: r.get(2)?,
        source_kind: r.get(3)?,
        source_name: r.get(4)?,
        object_key: r.get(5)?,
        size_bytes: u64::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
        checksum: r.get(7)?,
        status: r.get(8)?,
        error: r.get(9)?,
        started_at: r.get(10)?,
        finished_at: r.get(11)?,
    })
}

fn row_task(r: &rusqlite::Row) -> R<ScheduledTask> {
    Ok(ScheduledTask {
        id: r.get(0)?,
        app_id: r.get(1)?,
        name: r.get(2)?,
        command: r.get(3)?,
        cron_expr: r.get(4)?,
        timeout_secs: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(300).max(1),
        enabled: r.get::<_, i64>(6)? != 0,
        consecutive_failures: u32::try_from(r.get::<_, i64>(7)?).unwrap_or(0),
        first_failure_at: r.get(8)?,
        last_run_at: r.get(9)?,
        last_status: r.get(10)?,
        last_output: r.get(11)?,
        created_at: r.get(12)?,
    })
}

fn row_uptime(r: &rusqlite::Row) -> R<UptimeCheck> {
    Ok(UptimeCheck {
        id: r.get(0)?,
        app_id: r.get(1)?,
        name: r.get(2)?,
        kind: r.get(3)?,
        target: r.get(4)?,
        expected_status: u16::try_from(r.get::<_, i64>(5)?).unwrap_or(200),
        interval_secs: u64::try_from(r.get::<_, i64>(6)?).unwrap_or(60).max(5),
        timeout_secs: u64::try_from(r.get::<_, i64>(7)?).unwrap_or(10).max(1),
        enabled: r.get::<_, i64>(8)? != 0,
        last_status: r.get(9)?,
        last_latency_ms: r.get(10)?,
        last_checked_at: r.get(11)?,
        last_error: r.get(12)?,
        created_at: r.get(13)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_github_do_usuario_fica_cifrado_e_some_com_o_usuario() {
        let db = Db::open(":memory:").unwrap();
        let gh = db
            .create_github_app(
                1,
                "cais-gh",
                "Cais GH",
                "pem",
                "wh",
                "Iv1.abc",
                "cs",
                "https://github.com/apps/cais-gh",
                None,
            )
            .unwrap();
        let u = db.create_user_invited("dev@cais.local", "Dev", "developer", "active", None).unwrap();
        db.upsert_github_user_token(u.id, gh.id, "octo", "ghu_segredo", Some(10), "ghr_segredo", Some(20)).unwrap();
        let (access_enc, refresh_enc): (String, String) = db
            .conn()
            .query_row("SELECT access_enc, refresh_enc FROM github_user_tokens", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert!(!access_enc.contains("ghu_segredo") && !refresh_enc.contains("ghr_segredo"));
        let t = db.github_user_token(u.id, gh.id).unwrap().unwrap();
        assert_eq!((t.login.as_str(), t.access.as_str(), t.refresh.as_str()), ("octo", "ghu_segredo", "ghr_segredo"));
        assert_eq!((t.access_expires_at, t.refresh_expires_at), (Some(10), Some(20)));
        // App sem expiração: sem refresh, segue legível.
        db.upsert_github_user_token(u.id, gh.id, "octo", "ghu_2", None, "", None).unwrap();
        let t = db.github_user_token(u.id, gh.id).unwrap().unwrap();
        assert_eq!((t.access.as_str(), t.refresh.as_str(), t.access_expires_at), ("ghu_2", "", None));
        assert!(db.delete_user(u.id).unwrap());
        let left: i64 = db.conn().query_row("SELECT COUNT(*) FROM github_user_tokens", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0);
    }

    fn db_with_apps(n: usize) -> (Db, Vec<i64>) {
        let db = Db::open(":memory:").unwrap();
        let ids = (0..n).map(|i| db.upsert_app(&test_spec(&format!("app{i}"))).unwrap().id).collect();
        (db, ids)
    }

    #[test]
    fn migracao_8_preserva_o_volume_legado_e_isola_os_novos() {
        let conn = Connection::open_in_memory().unwrap();
        for sql in &MIGRATIONS[..7] {
            conn.execute_batch(sql).unwrap();
        }
        // Dois apps que, antes do isolamento, dividiam o volume `dados` sem saber. Os apps
        // entram depois da migração, pela API do banco; até lá a chave estrangeira fica solta.
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        conn.execute_batch(
            "INSERT INTO volumes (id, app_id, name, container_path, read_only) VALUES
                (1, 1, 'dados', '/data', 0), (2, 2, 'dados', '/srv', 1);",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 7).unwrap();
        let db = Db::migrate(conn, NativeVault::ephemeral()).unwrap();
        let a = db.upsert_app(&test_spec("loja")).unwrap();
        let b = db.upsert_app(&test_spec("blog")).unwrap();
        assert_eq!((a.id, b.id), (1, 2));

        // Quem já tinha dados continua montando o mesmo volume do Docker: nada some no upgrade.
        let legado = db.volume(1).unwrap().unwrap();
        assert_eq!((legado.docker_name.as_str(), legado.exclusive, legado.read_only), ("dados", false, false));
        assert!(crate::deploy::is_legacy_volume(&legado));
        assert!(legado.provisioned, "o volume que já existia continua sendo do vínculo antigo");
        assert!(db.volume(2).unwrap().unwrap().read_only);
        // E o compartilhamento antigo passa a ser visível.
        assert_eq!(db.volume_sharers("dados", a.id).unwrap(), vec!["blog".to_string()]);

        // Volume novo nasce isolado, mesmo num banco migrado.
        let novo = db.create_volume(a.id, "uploads", "/uploads", false, true).unwrap().unwrap();
        assert_eq!(novo.docker_name, format!("cais-vol-{}-uploads", a.id));
        assert!(novo.exclusive && !crate::deploy::is_legacy_volume(&novo));
        // Vínculo novo ainda não tem volume: se já existir um com esse nome, não é dele.
        assert!(!novo.provisioned);
        db.set_volume_provisioned(novo.id).unwrap();
        assert!(db.volume(novo.id).unwrap().unwrap().provisioned);
        assert!(db.volume_sharers(&novo.docker_name, a.id).unwrap().is_empty());
        assert!(db.create_volume(a.id, "dados", "/outro", false, false).unwrap().is_none(), "nome repetido no app");
    }

    #[test]
    fn volumes_isolados_por_app_em_escala_sem_colisao_nem_lentidao() {
        // 300 apps x 4 volumes com os mesmos nomes: 1200 volumes, nenhum nome repetido no Docker.
        let (db, apps) = db_with_apps(300);
        let nomes = ["dados", "uploads", "1-dados", "cache"];
        let inicio = std::time::Instant::now();
        for app in &apps {
            for nome in nomes {
                let v = db.create_volume(*app, nome, &format!("/{nome}"), false, false).unwrap().unwrap();
                assert_eq!(v.docker_name, format!("cais-vol-{app}-{nome}"));
                // Como depois do primeiro deploy: só vínculo com volume criado conta como "em uso".
                db.set_volume_provisioned(v.id).unwrap();
            }
        }
        let todos = db.volume_docker_names().unwrap();
        assert_eq!(todos.len(), apps.len() * nomes.len());
        for app in &apps {
            let vols = db.app_volumes(*app).unwrap();
            assert_eq!(vols.len(), nomes.len());
            for v in vols {
                assert_eq!(v.app_id, *app);
                assert!(db.volume_sharers(&v.docker_name, *app).unwrap().is_empty(), "{}", v.docker_name);
            }
        }
        assert!(inicio.elapsed() < std::time::Duration::from_secs(60), "lento: {:?}", inicio.elapsed());

        // Repetir o nome no mesmo app não cria nada; o vínculo de um app não sai por outro.
        assert!(db.create_volume(apps[0], "dados", "/x", false, false).unwrap().is_none());
        assert!(db.create_volume(apps[0], "outro", "/dados", false, false).unwrap().is_none(), "caminho repetido");
        let alheio = db.app_volumes(apps[1]).unwrap()[0].id;
        assert!(!db.delete_volume(apps[0], alheio).unwrap(), "app apagou o vínculo de outro app");
        assert!(db.volume(alheio).unwrap().is_some());
        // Desvincular tira o nome da lista de "em uso": é assim que o volume vira órfão.
        assert!(db.delete_volume(apps[1], alheio).unwrap());
        assert_eq!(db.volume_docker_names().unwrap().len(), todos.len() - 1);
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
    fn upgrades_database_with_deployments_and_logs_from_v1_to_v5() {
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
        assert_eq!(
            (app.name.as_str(), &app.domain, &app.upstream, app.pids_limit, app.environment_id, app.images_to_keep),
            ("velho", &None, &None, 256, Some(1), 5)
        );
        assert_eq!(db.setting("language").unwrap().as_deref(), Some("pt-BR"));
        let dep = db.deployment(1).unwrap().unwrap();
        assert_eq!((dep.status.as_str(), dep.stage.as_str(), dep.fence_token), ("succeeded", "succeeded", 0));
        assert_eq!(db.logs_after(1, 0).unwrap(), [(1, "log antigo".to_string())]);
        // Garante que FK cascade continua ativo após reconstrução de deployments e apps.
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

    #[test]
    fn paas_tables_encrypt_all_secrets_and_proxy_routes_and_certs_work() {
        let dir = std::env::temp_dir().join(format!("cais-db-r3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cais.db").to_string_lossy().into_owned();
        let db = Db::open(&path).unwrap();

        let proj = db.create_project("Core", "core", "desc").unwrap();
        let envs = db.project_environments(proj.id).unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(db.environment_project_slug(Some(envs[0].id)).unwrap(), "core");

        let app = db
            .upsert_patch_checked(
                "web",
                &AppPatch {
                    name: Some("web"),
                    source_kind: Some("image"),
                    source: Some("nginx"),
                    environment_id: PatchField::Value(envs[0].id),
                    domain: PatchField::Value("legacy.exemplo.com"),
                    ..Default::default()
                },
                |_| Ok(()),
            )
            .unwrap();
        db.set_app_live_fenced(app.id, "cais-web-1", Some("127.0.0.1:20010"), 1).unwrap();

        db.upsert_shared_env("global", "G_KEY", "segredo_global", true).unwrap();
        db.upsert_shared_env(&format!("project:{}", proj.id), "P_KEY", "segredo_proj", true).unwrap();
        db.upsert_shared_env(&format!("env:{}", envs[0].id), "G_KEY", "override_env", true).unwrap();
        let merged = db.shared_env_map_for_app(Some(envs[0].id)).unwrap();
        assert_eq!(merged.get("G_KEY").map(String::as_str), Some("override_env"));
        assert_eq!(merged.get("P_KEY").map(String::as_str), Some("segredo_proj"));

        db.create_registry("ghcr", "ghcr.io", "bot", "ghp_reg_secret").unwrap();
        let creds = DatabaseCredentials {
            username: "app".into(),
            password: "pg_super_secret_pw".into(),
            database: "appdb".into(),
            internal_host: "pg".into(),
            internal_port: 5432,
        };
        db.create_database(
            Some(envs[0].id),
            "pg1",
            "postgres",
            "17",
            true,
            "vol",
            "cais-proj-core",
            Some(20000),
            &creds,
        )
        .unwrap();
        db.create_backup_target("r2", "r2", Some("https://r2.invalid"), "auto", "bk", "", "ak_secret", "sk_secret")
            .unwrap();
        db.create_notification_channel("ops", "webhook", r#"{"url":"https://hook.invalid/sec"}"#, &[], true).unwrap();
        db.upsert_inline_file(app.id, "/app/cfg.json", r#"{"api":"secret_inline"}"#, 0o600).unwrap();
        db.upsert_ssl_certificate("app.exemplo.com", "PEM-SECRET-BODY", 1_999_999_999).unwrap();

        let u = db.create_user("owner@cais.local", "Owner", "hash", "owner").unwrap();
        db.set_user_totp_secret(u.id, "JBSWY3DPEHPK3PXP").unwrap();
        assert!(db.enable_user_totp(u.id).unwrap());

        db.upsert_app_domain(app.id, "app.exemplo.com", true, Some("to_www"), Some("u:h"), false, Some(8080), true)
            .unwrap();
        let routes = db.proxy_routes().unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].domain, "app.exemplo.com");
        assert_eq!(routes[0].upstream, "127.0.0.1:8080");
        assert_eq!(routes[0].redirect_www.as_deref(), Some("to_www"));
        assert_eq!(routes[0].basic_auth_hash.as_deref(), Some("u:h"));
        assert_eq!(routes[1].domain, "legacy.exemplo.com");

        let certs = db.custom_certificates().unwrap();
        assert_eq!(certs, [("app.exemplo.com".to_string(), "PEM-SECRET-BODY".to_string(), 1_999_999_999)]);

        // Confirma via SQLite cru que nenhum segredo novo ficou em claro no disco.
        let raw = Connection::open(&path).unwrap();
        for (sql, forbidden) in [
            ("SELECT value_enc FROM shared_envs WHERE key = 'P_KEY'", "segredo_proj"),
            ("SELECT password_enc FROM registries WHERE name = 'ghcr'", "ghp_reg_secret"),
            ("SELECT credentials_enc FROM databases WHERE name = 'pg1'", "pg_super_secret_pw"),
            ("SELECT access_key_enc FROM backup_targets WHERE name = 'r2'", "ak_secret"),
            ("SELECT secret_key_enc FROM backup_targets WHERE name = 'r2'", "sk_secret"),
            ("SELECT config_enc FROM notification_channels WHERE name = 'ops'", "hook.invalid"),
            ("SELECT totp_secret_enc FROM users WHERE email = 'owner@cais.local'", "JBSWY3DPEHPK3PXP"),
            ("SELECT pem_enc FROM ssl_certificates WHERE domain = 'app.exemplo.com'", "PEM-SECRET-BODY"),
            ("SELECT content_enc FROM inline_files WHERE container_path = '/app/cfg.json'", "secret_inline"),
        ] {
            let v: String = raw.query_row(sql, [], |r| r.get(0)).unwrap();
            assert!(v.starts_with("enc:v1:") && !v.contains(forbidden), "{sql}: vazou {v}");
        }

        // Online backup seguro em WAL.
        let bak_path = dir.join("online.bak");
        db.online_backup(&bak_path).unwrap();
        let bak_conn = Connection::open(&bak_path).unwrap();
        let check: String = bak_conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(check, "ok");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scheduled_tasks_auto_disable_and_uptime_ring_buffer_and_languages() {
        let (db, apps) = db_with_apps(1);
        assert!(db.set_setting("language", "zh-CN").is_ok());
        assert!(db.set_setting("language", "de").is_err());

        let t = db.create_task(apps[0], "sync", "echo hi", "* * * * *", 30).unwrap();
        for i in 0..9 {
            assert!(!db.record_task_run(t.id, 10_000 + i * 60, false, "err").unwrap());
        }
        assert!(db.record_task_run(t.id, 10_600, false, "err10").unwrap());
        let after = db.app_tasks(apps[0]).unwrap();
        assert!(!after[0].enabled);
        assert_eq!(after[0].consecutive_failures, 10);

        let chk = db.create_uptime_check(Some(apps[0]), "web", "http", "http://127.0.0.1:8080/", 200, 60, 5).unwrap();
        db.record_uptime_sample(chk.id, true, Some(200), 12, None, 1_000_000).unwrap();
        db.record_uptime_sample(chk.id, false, Some(503), 50, Some("503"), 1_000_000 + 8 * 86_400).unwrap();
        let hist = db.uptime_history(chk.id, 10).unwrap();
        assert_eq!(hist.len(), 1);
        assert!(!hist[0].ok);
    }

    #[test]
    fn proxy_routes_keeps_maintenance_domain_when_app_stopped() {
        let db = Db::open(":memory:").unwrap();
        let app = db.upsert_app(&AppSpec { ..test_spec("maint-stopped") }).unwrap();
        db.upsert_app_domain(app.id, "maint-off.example.com", true, None, None, true, None, true).unwrap();
        db.upsert_app_domain(app.id, "normal-off.example.com", false, None, None, false, None, true).unwrap();

        let routes = db.proxy_routes().unwrap();
        let maint =
            routes.iter().find(|r| r.domain == "maint-off.example.com").expect("rota em manutenção deve persistir");
        assert!(maint.maintenance_mode);
        assert_eq!(maint.upstream, "");
        assert!(!routes.iter().any(|r| r.domain == "normal-off.example.com"));
        assert!(db.routes().unwrap().is_empty());
    }

    #[test]
    fn migration_6_encrypts_integration_secrets_and_persists_paas_fields() {
        let dir = std::env::temp_dir().join(format!("cais-db-m6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cais.db").to_string_lossy().into_owned();
        let db = Db::open(&path).unwrap();

        let integ = db
            .upsert_integration(
                "cloudflare",
                "Cloudflare",
                r#"{"token":"cf-secret-token-123"}"#,
                r#"{"tunnel_id":"tun-1"}"#,
                true,
            )
            .unwrap();
        assert_eq!(integ.config_json, r#"{"token":"cf-secret-token-123"}"#);

        let sp = db
            .create_secret_provider(
                "kh-local",
                "keyhybrid",
                r#"{"token":"kh_st_0123456789abcde_fedcba9876543210","socket":"/tmp/kh.sock"}"#,
                true,
            )
            .unwrap();
        db.upsert_secret_offline_cache(sp.id, "app/prod", r#"{"DB_PASS":"segredo-cache"}"#, Some("v2")).unwrap();
        let cached = db.secret_offline_cache(sp.id, "app/prod").unwrap().unwrap();
        assert_eq!(cached.revision.as_deref(), Some("v2"));
        assert!(cached.bundle_json.contains("segredo-cache"));

        let gh = db
            .create_github_app(
                12345,
                "cais-gh",
                "Cais GH",
                "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
                "whsec_top_secret",
                "Iv1.abc",
                "client_secret_xyz",
                "https://github.com/apps/cais-gh",
                Some(999),
            )
            .unwrap();
        assert_eq!(db.github_apps().unwrap().len(), 1);

        let node = db
            .create_node(
                "eu-1",
                "100.64.0.10",
                "http://100.64.0.10:8701",
                "node-bearer-secret",
                Some("100.64.0.10"),
                "both",
            )
            .unwrap();
        assert!(db.update_node_status(node.id, "online", None).unwrap());

        db.replace_cloudflare_zones(&[CloudflareZoneCache {
            zone_id: "z1".into(),
            account_id: "acc1".into(),
            name: "example.com".into(),
            plan: "free".into(),
            record_count: 190,
            synced_at: String::new(),
        }])
        .unwrap();
        assert_eq!(db.cloudflare_zones().unwrap()[0].record_count, 190);

        let app = db
            .upsert_patch_checked(
                "app-m6",
                &AppPatch {
                    name: Some("app-m6"),
                    source_kind: Some("git"),
                    source: Some("https://github.com/org/repo.git"),
                    secret_provider_id: PatchField::Value(sp.id),
                    secret_namespace: PatchField::Value("app/prod"),
                    secret_mode: PatchField::Value("zero_exposure"),
                    cf_zone_id: PatchField::Value("z1"),
                    cf_tunnel_enabled: PatchField::Value(true),
                    cf_access_enabled: PatchField::Value(true),
                    cf_purge_on_deploy: PatchField::Value(true),
                    github_app_id: PatchField::Value(gh.id),
                    pr_previews_enabled: PatchField::Value(true),
                    node_id: PatchField::Value(node.id),
                    ..Default::default()
                },
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(app.secret_mode, "zero_exposure");
        assert_eq!(app.secret_provider_id, Some(sp.id));
        assert!(app.pr_previews_enabled && app.cf_tunnel_enabled && app.cf_access_enabled);
        assert_eq!(app.node_id, Some(node.id));

        let prev = db
            .upsert_pr_preview(
                app.id,
                42,
                "feat/x",
                "0123456789abcdef0123456789abcdef01234567",
                true,
                Some("pr-42-app-m6.example.com"),
                Some("rec1"),
                None,
                "running",
            )
            .unwrap();
        assert!(prev.from_fork);
        db.upsert_cloudflare_dns_record(
            "z1",
            "rec1",
            Some(app.id),
            Some(prev.id),
            "CNAME",
            "pr-42-app-m6.example.com",
            "tun.cfargotunnel.com",
            true,
        )
        .unwrap();
        assert_eq!(db.cloudflare_dns_records(Some(app.id), Some(prev.id)).unwrap().len(), 1);

        // Verifica via SQL cru que nenhum *_enc ficou em texto claro.
        {
            let raw = Connection::open(&path).unwrap();
            let integ_raw: String =
                raw.query_row("SELECT config_enc FROM integrations WHERE id = ?1", [integ.id], |r| r.get(0)).unwrap();
            let sp_raw: String =
                raw.query_row("SELECT config_enc FROM secret_providers WHERE id = ?1", [sp.id], |r| r.get(0)).unwrap();
            let cache_raw: String = raw
                .query_row("SELECT bundle_enc FROM secret_offline_cache WHERE provider_id = ?1", [sp.id], |r| r.get(0))
                .unwrap();
            let (pem_raw, wh_raw, cs_raw): (String, String, String) = raw
                .query_row(
                    "SELECT pem_enc, webhook_secret_enc, client_secret_enc FROM github_apps WHERE id = ?1",
                    [gh.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            let node_raw: String =
                raw.query_row("SELECT token_enc FROM nodes WHERE id = ?1", [node.id], |r| r.get(0)).unwrap();
            for s in [&integ_raw, &sp_raw, &cache_raw, &pem_raw, &wh_raw, &cs_raw, &node_raw] {
                assert!(s.starts_with("enc:v1:"), "esperado enc:v1:, veio {s}");
            }
            assert!(!integ_raw.contains("cf-secret-token-123"));
            assert!(!sp_raw.contains("kh_st_"));
            assert!(!cache_raw.contains("segredo-cache"));
            assert!(!pem_raw.contains("BEGIN RSA PRIVATE KEY"));
            assert!(!wh_raw.contains("whsec_top_secret"));
            assert!(!cs_raw.contains("client_secret_xyz"));
            assert!(!node_raw.contains("node-bearer-secret"));
        }

        // Deleção limpa registros e vault_deks sem falhar por FK.
        assert!(db.delete_secret_provider(sp.id).unwrap());
        assert!(db.delete_github_app(gh.id).unwrap());
        assert!(db.delete_node(node.id).unwrap());
        let reloaded = db.app(app.id).unwrap().unwrap();
        assert_eq!((reloaded.secret_provider_id, reloaded.github_app_id, reloaded.node_id), (None, None, None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrades_database_with_v6_users_and_member_role_to_v7() {
        let conn = Connection::open_in_memory().unwrap();
        for sql in &MIGRATIONS[..6] {
            conn.execute_batch(sql).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO users (id, email, name, password_hash, role, totp_enabled)
             VALUES (10, 'old-owner@cais.local', 'Dono Antigo', 'h1', 'owner', 0),
                    (20, 'old-member@cais.local', 'Membro Antigo', 'h2', 'member', 0);
             INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (20, 'sess-hash', 9999999999);
             INSERT INTO api_tokens (user_id, name, token_hash, prefix, scope) VALUES (20, 'ci', 'tk-hash', 'cais_tk_', 'deploy');",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 6).unwrap();

        let db = Db::migrate(conn, NativeVault::ephemeral()).unwrap();
        let all = db.users().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!((all[0].id, all[0].role.as_str(), all[0].status.as_str()), (10, "owner", "active"));
        assert_eq!((all[1].id, all[1].role.as_str(), all[1].status.as_str()), (20, "developer", "active"));

        // Sessões e API tokens existentes continuam ligados ao usuário migrado.
        let sess_u = db.lookup_session("sess-hash", 100).unwrap().unwrap();
        assert_eq!((sess_u.id, sess_u.role.as_str()), (20, "developer"));
        let (tk_u, tk_scope, _) = db.lookup_api_token("tk-hash", 100).unwrap().unwrap();
        assert_eq!((tk_u.id, tk_u.role.as_str(), tk_scope.as_str()), (20, "developer", "deploy"));

        // CHECK constraint novo rejeita 'member' cru na tabela mas aceita 'intern'.
        let intern = db.create_user_invited("estagiario@cais.local", "Estagiario", "intern", "invited", None).unwrap();
        assert_eq!((intern.role.as_str(), intern.status.as_str()), ("intern", "invited"));
    }

    #[test]
    fn migration_7_oauth_providers_identities_recovery_codes_and_user_crud_work() {
        let dir = std::env::temp_dir().join(format!("cais-db-m7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cais.db").to_string_lossy().into_owned();
        let db = Db::open(&path).unwrap();

        assert!(!db.has_users().unwrap());
        assert_eq!(db.count_owners().unwrap(), 0);

        let owner = db.create_user_invited("Owner@Cais.Local", "Dono", "owner", "active", None).unwrap();
        assert!(db.has_users().unwrap());
        assert_eq!(db.count_owners().unwrap(), 1);
        assert_eq!(owner.email, "owner@cais.local");
        assert_eq!(owner.password_hash, "");

        let invited = db.create_user_invited("dev@cais.local", "Dev", "developer", "invited", None).unwrap();
        assert_eq!(invited.status, "invited");

        // Identidades OAuth e atualização no login
        db.upsert_user_identity(invited.id, "github", "gh-42", "dev@cais.local", Some("https://img/1.png")).unwrap();
        db.touch_oauth_login(invited.id, Some("Dev OAuth"), Some("https://img/1.png")).unwrap();
        let found = db.find_user_by_identity("github", "gh-42").unwrap().unwrap();
        assert_eq!((found.id, found.status.as_str(), found.name.as_str()), (invited.id, "active", "Dev OAuth"));
        assert!(found.last_login_at.is_some());
        assert_eq!(db.providers_for_user(invited.id).unwrap(), vec!["github".to_string()]);
        let idents = db.user_identities(invited.id).unwrap();
        assert_eq!(idents.len(), 1);
        assert_eq!((idents[0].provider.as_str(), idents[0].provider_user_id.as_str()), ("github", "gh-42"));
        let map = db.all_user_providers_map().unwrap();
        assert_eq!(map.get(&invited.id).unwrap(), &vec!["github".to_string()]);

        // Conflito de identidade impede vincular a mesma conta GitHub em outro usuário.
        assert!(db.upsert_user_identity(owner.id, "github", "gh-42", "owner@cais.local", None).is_err());

        // Update & delete user + recovery codes & disable TOTP
        let updated = db.update_user(invited.id, Some("admin"), Some("Dev Promovido")).unwrap().unwrap();
        assert_eq!((updated.role.as_str(), updated.name.as_str()), ("admin", "Dev Promovido"));

        db.set_user_totp_secret(invited.id, "JBSWY3DPEHPK3PXP").unwrap();
        assert!(db.enable_user_totp(invited.id).unwrap());
        db.replace_recovery_codes(invited.id, &["h1".into(), "h2".into()]).unwrap();
        assert_eq!(db.recovery_codes_remaining(invited.id).unwrap(), 2);
        assert!(db.consume_recovery_code(invited.id, "h1").unwrap());
        assert!(!db.consume_recovery_code(invited.id, "h1").unwrap());
        assert_eq!(db.recovery_codes_remaining(invited.id).unwrap(), 1);
        assert!(db.disable_user_totp(invited.id).unwrap());
        let after_disable = db.user_by_id(invited.id).unwrap().unwrap();
        assert!(!after_disable.totp_enabled);
        assert!(after_disable.totp_secret.is_none());
        assert_eq!(db.recovery_codes_remaining(invited.id).unwrap(), 0);

        // OAuth providers cifram client_secret e preservam quando PUT vem sem novo secret
        let p1 = db.upsert_oauth_provider("github", "cid-1", Some("sec-super-123"), true).unwrap();
        assert!(p1.has_client_secret && p1.enabled && p1.client_secret == "sec-super-123");
        let p2 = db.upsert_oauth_provider("github", "cid-2", None, false).unwrap();
        assert_eq!(p2.client_id, "cid-2");
        assert!(!p2.enabled);
        assert!(p2.has_client_secret);
        assert_eq!(p2.client_secret, "sec-super-123");
        let p3 = db.upsert_oauth_provider("github", "cid-2", Some(""), true).unwrap();
        assert_eq!(p3.client_secret, "sec-super-123");
        assert_eq!(db.oauth_providers().unwrap().len(), 1);

        {
            let raw = Connection::open(&path).unwrap();
            let raw_sec: String = raw
                .query_row("SELECT client_secret_enc FROM oauth_providers WHERE provider = 'github'", [], |r| r.get(0))
                .unwrap();
            assert!(raw_sec.starts_with("enc:v1:") && !raw_sec.contains("sec-super-123"));
        }

        assert!(db.delete_user(invited.id).unwrap());
        assert!(db.user_by_id(invited.id).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
