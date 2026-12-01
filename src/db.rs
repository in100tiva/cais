//! SQLite embutido: schema, migrations e a fila de deploys.

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

// shortcut: uma conexão atrás de Mutex, chamadas síncronas curtas dentro do runtime async.
// Evoluir para pool + spawn_blocking quando houver mais de um worker ou consultas lentas.
#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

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
}

/// O que a API define de um app. `env: None` mantém as variáveis já gravadas: a API nunca
/// devolve os valores, então quem atualiza só a imagem não tem como reenviá-los.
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
    pub error: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

type R<T> = rusqlite::Result<T>;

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
    }
}

/// Remoção na fila ou rodando (subconsulta sobre `deployments d`, a completar com o app).
/// Enquanto existir, o app não aceita deploy nem reconfiguração: sem isso, um deploy pedido
/// depois do DELETE rodaria em seguida e recriaria containers de um app já apagado.
const DESTROY_PENDING: &str =
    "SELECT 1 FROM deployments d WHERE d.kind = 'destroy' AND d.status IN ('queued','running')";

const APP_COLS: &str =
    "id, name, source_kind, source, git_ref, port, host_port, env, container, domain, upstream, git_token, auto_deploy";
const DEP_COLS: &str = "id, app_id, status, error, created_at, started_at, finished_at, kind, commit_sha";

fn row_app(r: &rusqlite::Row) -> R<App> {
    let env: String = r.get(7)?;
    Ok(App {
        id: r.get(0)?,
        name: r.get(1)?,
        source_kind: r.get(2)?,
        source: r.get(3)?,
        git_ref: r.get(4)?,
        port: r.get(5)?,
        host_port: r.get(6)?,
        env: serde_json::from_str(&env).unwrap_or_default(),
        container: r.get(8)?,
        domain: r.get(9)?,
        upstream: r.get(10)?,
        git_token: r.get(11)?,
        auto_deploy: r.get(12)?,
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
    })
}

impl Db {
    pub fn open(path: &str) -> R<Db> {
        Db::migrate(Connection::open(path)?)
    }

    fn migrate(mut conn: Connection) -> R<Db> {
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
        conn.pragma_update(None, "foreign_keys", "ON")?;
        loop {
            // IMMEDIATE pega a trava de escrita ANTES de ler a versão: o segundo processo
            // espera e já enxerga a migration aplicada, em vez de tentar aplicá-la de novo.
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            let Some(sql) = MIGRATIONS.get(version as usize) else { break };
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", version + 1)?;
            tx.commit()?;
        }
        Ok(Db(Arc::new(Mutex::new(conn))))
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // Um panic com o lock tomado não corrompe o SQLite; seguimos com a conexão.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn setting(&self, key: &str) -> R<Option<String>> {
        self.conn().query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0)).optional()
    }

    pub fn set_setting(&self, key: &str, value: &str) -> R<()> {
        self.conn().execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Cria ou atualiza (pelo nome). Container e upstream atuais são preservados: só o
    /// deploy os troca. Domínio já usado por outro app devolve erro de UNIQUE.
    pub fn upsert_app(&self, s: &AppSpec) -> R<App> {
        let env = s.env.map(|e| serde_json::to_string(e).expect("mapa de strings sempre serializa"));
        self.conn().query_row(
            &format!(
                "INSERT INTO apps (name, source_kind, source, git_ref, port, host_port, domain, env, git_token, auto_deploy)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, COALESCE(?8, '{{}}'), NULLIF(?9, ''), ?10)
                 ON CONFLICT(name) DO UPDATE SET source_kind = excluded.source_kind,
                    source = excluded.source, git_ref = excluded.git_ref, port = excluded.port,
                    host_port = excluded.host_port, domain = excluded.domain,
                    env = COALESCE(?8, apps.env),
                    git_token = CASE WHEN ?9 IS NULL THEN apps.git_token ELSE NULLIF(?9, '') END,
                    auto_deploy = excluded.auto_deploy
                 WHERE NOT EXISTS ({DESTROY_PENDING} AND d.app_id = apps.id)
                 RETURNING {APP_COLS}"
            ),
            params![s.name, s.source_kind, s.source, s.git_ref, s.port, s.host_port, s.domain, env, s.git_token, s.auto_deploy],
            row_app,
        )
    }

    /// Apaga o app e, em cascata, seus deploys e logs.
    pub fn delete_app(&self, id: i64) -> R<()> {
        self.conn().execute("DELETE FROM apps WHERE id = ?1", [id])?;
        Ok(())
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
        let mut st = conn.prepare(&format!("SELECT {APP_COLS} FROM apps ORDER BY name"))?;
        st.query_map([], row_app)?.collect()
    }

    pub fn app(&self, id: i64) -> R<Option<App>> {
        self.conn().query_row(&format!("SELECT {APP_COLS} FROM apps WHERE id = ?1"), [id], row_app).optional()
    }

    /// Ponto de troca do deploy: a partir daqui o proxy manda o tráfego para o container novo.
    pub fn set_app_live(&self, id: i64, container: &str, upstream: Option<&str>) -> R<()> {
        self.conn()
            .execute("UPDATE apps SET container = ?2, upstream = ?3 WHERE id = ?1", params![id, container, upstream])?;
        Ok(())
    }

    /// Enfileira um deploy. Se o app já tem um deploy esperando na fila, devolve esse
    /// (vários pushes seguidos viram um deploy só) e passa a valer o commit mais recente.
    /// `commit: None` = ponta do branch.
    /// App com remoção pendente devolve `QueryReturnedNoRows` (ver `DESTROY_PENDING`).
    pub fn enqueue(&self, app_id: i64, commit: Option<&str>) -> R<i64> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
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

    /// Enfileira a remoção do app. Deploys que ainda esperavam na fila são cancelados; um que
    /// já esteja rodando termina antes (o worker é único), então nunca disputam containers.
    /// Na MESMA transação o app sai do proxy e para de seguir pushes: ele nunca fica fora do ar
    /// sem um trabalho de remoção na fila.
    pub fn enqueue_destroy(&self, app_id: i64) -> R<i64> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("UPDATE apps SET domain = NULL, upstream = NULL, auto_deploy = 0 WHERE id = ?1", [app_id])?;
        tx.execute(
            "UPDATE deployments SET status = 'failed', finished_at = datetime('now'),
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

    /// Pega o deploy mais antigo da fila e marca como rodando, em uma única instrução atômica.
    pub fn claim_next(&self) -> R<Option<Deployment>> {
        self.conn()
            .query_row(
                &format!(
                    "UPDATE deployments SET status = 'running', started_at = datetime('now')
                     WHERE id = (SELECT id FROM deployments WHERE status = 'queued' ORDER BY id LIMIT 1)
                     RETURNING {DEP_COLS}"
                ),
                [],
                row_dep,
            )
            .optional()
    }

    pub fn set_commit(&self, id: i64, sha: &str) -> R<()> {
        self.conn().execute("UPDATE deployments SET commit_sha = ?2 WHERE id = ?1", params![id, sha])?;
        Ok(())
    }

    pub fn finish(&self, id: i64, error: Option<&str>) -> R<()> {
        let status = if error.is_some() { "failed" } else { "succeeded" };
        self.conn().execute(
            "UPDATE deployments SET status = ?2, error = ?3, finished_at = datetime('now')
             WHERE id = ?1 AND status = 'running'",
            params![id, status, error],
        )?;
        Ok(())
    }

    /// Ao iniciar: um deploy 'running' significa que o processo morreu no meio dele.
    /// Devolve (deploy, app) de cada um, para o motor desfazer o que ficou pela metade.
    pub fn fail_interrupted(&self) -> R<Vec<(i64, i64)>> {
        let conn = self.conn();
        // Uma remoção interrompida volta para a fila: remover é idempotente, e marcá-la como
        // falha deixaria o app sem rota mas com os containers de pé.
        conn.execute(
            "UPDATE deployments SET status = 'queued', started_at = NULL WHERE status = 'running' AND kind = 'destroy'",
            [],
        )?;
        let mut st = conn.prepare(
            "UPDATE deployments SET status = 'failed', finished_at = datetime('now'),
                error = 'interrompido: o cais reiniciou durante o deploy'
             WHERE status = 'running' RETURNING id, app_id",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    }

    /// Porta já apontada pela rota ou fixada por algum app, mesmo com o container parado:
    /// o Docker só segura a porta enquanto o container roda.
    pub fn port_claimed(&self, port: u16) -> R<bool> {
        self.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM apps WHERE host_port = ?1 OR upstream = '127.0.0.1:' || ?1)",
            [port],
            |r| r.get(0),
        )
    }

    pub fn deployment(&self, id: i64) -> R<Option<Deployment>> {
        self.conn().query_row(&format!("SELECT {DEP_COLS} FROM deployments WHERE id = ?1"), [id], row_dep).optional()
    }

    pub fn log(&self, deployment_id: i64, line: &str) {
        // Falha ao gravar log não pode derrubar o deploy.
        let _ = self
            .conn()
            .execute("INSERT INTO deployment_logs (deployment_id, line) VALUES (?1, ?2)", params![deployment_id, line]);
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
    fn claim_is_fifo_and_never_returns_the_same_deploy_twice() {
        let (db, apps) = db_with_apps(2);
        let d0 = db.enqueue(apps[0], None).unwrap();
        let d1 = db.enqueue(apps[1], None).unwrap();
        assert_eq!(db.claim_next().unwrap().unwrap().id, d0);
        assert_eq!(db.claim_next().unwrap().unwrap().id, d1);
        assert!(db.claim_next().unwrap().is_none());
    }

    #[test]
    fn enqueue_coalesces_only_while_queued() {
        let (db, apps) = db_with_apps(1);
        let first = db.enqueue(apps[0], None).unwrap();
        assert_eq!(db.enqueue(apps[0], None).unwrap(), first);
        db.claim_next().unwrap();
        // Já está rodando: um novo pedido precisa virar um novo deploy.
        assert_ne!(db.enqueue(apps[0], None).unwrap(), first);
    }

    #[test]
    fn interrupted_deploys_fail_on_boot_and_queued_ones_survive() {
        let (db, apps) = db_with_apps(2);
        let running = db.enqueue(apps[0], None).unwrap();
        let queued = db.enqueue(apps[1], None).unwrap();
        db.claim_next().unwrap();
        assert_eq!(db.fail_interrupted().unwrap(), [(running, apps[0])]);
        assert_eq!(db.deployment(running).unwrap().unwrap().status, "failed");
        assert_eq!(db.deployment(queued).unwrap().unwrap().status, "queued");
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
        // Atualizar sem mandar env não pode apagar os segredos; mandar {} apaga.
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
        // Tem domínio mas ainda não subiu: sem rota.
        assert!(db.routes().unwrap().is_empty());
        db.set_app_live(apps[0], "cais-app0-1", Some("127.0.0.1:20000")).unwrap();
        db.set_app_live(apps[1], "cais-app1-2", Some("127.0.0.1:20001")).unwrap();
        assert_eq!(db.routes().unwrap(), [("a.exemplo.com".to_string(), "127.0.0.1:20000".to_string())]);
        // Dois apps não podem disputar o mesmo domínio.
        assert!(db.upsert_app(&AppSpec { domain: Some("a.exemplo.com"), ..test_spec("app1") }).is_err());
        // Tirar o domínio remove a rota na hora.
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
        assert_eq!(db.deployment(first).unwrap().unwrap().status, "failed");
        // Com a remoção pendente o app não aceita deploy nem reconfiguração, e já saiu do proxy.
        assert!(matches!(db.enqueue(apps[0], None), Err(rusqlite::Error::QueryReturnedNoRows)));
        assert!(matches!(db.upsert_app(&test_spec("app0")), Err(rusqlite::Error::QueryReturnedNoRows)));
        let doomed = db.app(apps[0]).unwrap().unwrap();
        assert_eq!((doomed.domain, doomed.upstream, doomed.auto_deploy), (None, None, false));
        let claimed = db.claim_next().unwrap().unwrap();
        assert_eq!((claimed.id, claimed.kind.as_str()), (destroy, "destroy"));
        // Reinício no meio da remoção: ela volta para a fila em vez de virar falha.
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
        // O token nunca aparece na serialização que a API devolve.
        assert!(!serde_json::to_string(&set).unwrap().contains("tok"));
    }

    /// Painel e proxy iniciando juntos: nenhum pode morrer com "database is locked" nem
    /// aplicar a mesma migration duas vezes ("duplicate column name").
    #[test]
    fn concurrent_first_start_on_the_same_file() {
        let dir = std::env::temp_dir().join(format!("cais-db-race-{}", std::process::id()));
        for round in 0..8 {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("cais.db").to_string_lossy().into_owned();
            let barrier = Arc::new(std::sync::Barrier::new(4));
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let (path, barrier) = (path.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        Db::open(&path).map(|db| db.apps().map(|a| a.len()))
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
    fn upgrades_a_database_created_before_domains_existed() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATIONS[0]).unwrap();
        conn.execute_batch("INSERT INTO apps (name, source_kind, source) VALUES ('velho', 'image', 'nginx')").unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        let db = Db::migrate(conn).unwrap();
        let app = &db.apps().unwrap()[0];
        assert_eq!((app.name.as_str(), &app.domain, &app.upstream), ("velho", &None, &None));
    }

    #[test]
    fn prune_keeps_logs_of_the_20_newest_deploys() {
        let (db, apps) = db_with_apps(1);
        let mut ids = Vec::new();
        for _ in 0..22 {
            let id = db.enqueue(apps[0], None).unwrap();
            db.claim_next().unwrap();
            db.log(id, "linha");
            db.finish(id, None).unwrap();
            ids.push(id);
        }
        assert_eq!(db.prune_logs(apps[0]).unwrap(), 2);
        assert!(db.logs_after(ids[1], 0).unwrap().is_empty());
        assert_eq!(db.logs_after(ids[2], 0).unwrap().len(), 1);
    }
}
