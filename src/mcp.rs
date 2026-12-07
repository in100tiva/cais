//! Servidor MCP nativo (JSON-RPC 2.0 sobre `POST /mcp`) com RBAC estrito: 9 tools próprias e
//! 7 tools-ponte que rodam rotas da API HTTP com o token de quem chamou.

use crate::backups;
use crate::deploy::{self, Ctx};
use crate::scheduler;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;

/// Versões aceitas no `initialize`, da mais nova para a mais antiga. Cliente da era sem
/// `initialize` (2026-07-28) sonda com `server/discover`, recebe -32601 e volta ao handshake.
const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const INSTRUCTIONS: &str = "Cais: deploy de apps e bancos gerenciados. Fluxo típico: upsert_app → \
create_database (postgres ou mysql) → connect_database → trigger_deploy → get_deploy_logs. \
query_database roda SQL no banco. cais_api alcança o resto da API /api/* com o mesmo RBAC do token.";

const BRIDGE_TOOLS: &[&str] = &[
    "upsert_app",
    "set_app_env",
    "get_app_runtime_logs",
    "create_database",
    "connect_database",
    "query_database",
    "cais_api",
];
const BRIDGE_MAX_BODY: usize = 256 * 1024;
const BRIDGE_MAX_TEXT: usize = 100 * 1024;

#[derive(Debug, Clone)]
pub struct McpPrincipal {
    pub actor: String,
    pub role: String,
    pub scope: String,
}

impl McpPrincipal {
    /// Verifica se o principal pode invocar a tool MCP solicitada conforme matriz RBAC.
    pub fn can_tool(&self, tool: &str) -> bool {
        crate::rbac::can_mcp_tool(&self.role, &self.scope, tool)
    }
}

#[cfg(test)]
pub async fn handle_mcp_request(ctx: &Ctx, principal: &McpPrincipal, body: Value) -> Value {
    let fallback_integrations = default_integrations_summary(ctx);
    handle_mcp_request_with_integrations(ctx, principal, fallback_integrations, None, body).await
}

pub async fn handle_mcp_request_with_integrations(
    ctx: &Ctx,
    principal: &McpPrincipal,
    integrations: Value,
    bridge: Option<&ApiBridge>,
    body: Value,
) -> Value {
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = body.get("method").and_then(|v| v.as_str()) else {
        return rpc_err(id, -32600, "requisição JSON-RPC 2.0 sem `method`");
    };

    match method {
        "initialize" => {
            let requested = body["params"]["protocolVersion"].as_str().unwrap_or("");
            let version = PROTOCOL_VERSIONS.iter().find(|v| **v == requested).copied().unwrap_or(PROTOCOL_VERSIONS[0]);
            rpc_ok(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "cais", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": INSTRUCTIONS,
                }),
            )
        }
        "notifications/initialized" | "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let params = body.get("params").cloned().unwrap_or(Value::Null);
            let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "params.name é obrigatório em tools/call");
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if BRIDGE_TOOLS.contains(&name) {
                return match call_bridge_tool(principal, bridge, name, &args).await {
                    Ok(result) => rpc_ok(id, result),
                    Err((code, msg)) => rpc_err(id, code, &msg),
                };
            }
            match dispatch_tool(ctx, principal, &integrations, name, &args).await {
                Ok(data) => rpc_ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": data.to_string() }],
                        "isError": false,
                    }),
                ),
                Err((code, msg)) => rpc_err(id, code, &msg),
            }
        }
        other => rpc_err(id, -32601, &format!("método MCP desconhecido: {other}")),
    }
}

async fn dispatch_tool(
    ctx: &Ctx,
    principal: &McpPrincipal,
    integrations: &Value,
    name: &str,
    args: &Value,
) -> Result<Value, (i64, String)> {
    const KNOWN_TOOLS: &[&str] = &[
        "list_apps",
        "get_app",
        "trigger_deploy",
        "get_deploy_logs",
        "rollback_app",
        "list_databases",
        "trigger_backup",
        "get_host_health",
        "list_integrations",
    ];
    if !KNOWN_TOOLS.contains(&name) {
        return Err((-32601, format!("tool MCP desconhecida: {name}")));
    }
    if !principal.can_tool(name) {
        return Err((-32003, format!("permissão insuficiente para executar a tool `{name}`")));
    }

    match name {
        "list_apps" => {
            let apps = ctx.db.apps().map_err(internal_err)?;
            let summary: Vec<Value> = apps
                .into_iter()
                .map(|a| {
                    json!({
                        "id": a.id,
                        "name": a.name,
                        "source_kind": a.source_kind,
                        "domain": a.domain,
                        "upstream": a.upstream,
                        "build_pack": a.build_pack,
                        "env_keys": a.env.keys().collect::<Vec<_>>(),
                    })
                })
                .collect();
            Ok(json!({ "apps": summary }))
        }
        "get_app" => {
            let apps = ctx.db.apps().map_err(internal_err)?;
            let app = find_app(&apps, args)?;
            Ok(json!({
                "id": app.id,
                "name": app.name,
                "source_kind": app.source_kind,
                "source": app.source,
                "git_ref": app.git_ref,
                "domain": app.domain,
                "upstream": app.upstream,
                "port": app.port,
                "build_pack": app.build_pack,
                "env_keys": app.env.keys().collect::<Vec<_>>(),
                "build_env_keys": app.build_env.keys().collect::<Vec<_>>(),
                "build_secret_keys": app.build_secrets.keys().collect::<Vec<_>>(),
                "has_git_token": app.git_token.is_some(),
            }))
        }
        "trigger_deploy" => {
            let apps = ctx.db.apps().map_err(internal_err)?;
            let app = find_app(&apps, args)?;
            let dep_id = ctx.db.enqueue(app.id, None).map_err(internal_err)?;
            let _ =
                ctx.db.record_audit(&principal.actor, "mcp.trigger_deploy", &app.name, &format!("dep={dep_id}"), None);
            ctx.wake.notify_waiters();
            Ok(json!({ "app": app.name, "deployment_id": dep_id, "status": "queued" }))
        }
        "get_deploy_logs" => {
            let dep_id = args["deployment_id"].as_i64().ok_or((-32602, "deployment_id inteiro obrigatório".into()))?;
            let cursor = args["cursor"].as_i64().unwrap_or(0);
            let dep =
                ctx.db.deployment(dep_id).map_err(internal_err)?.ok_or((-32004, "deploy não encontrado".into()))?;
            let lines = ctx.db.logs_after(dep_id, cursor).map_err(internal_err)?;
            Ok(json!({
                "deployment_id": dep.id,
                "status": dep.status,
                "stage": dep.stage,
                "lines": lines.into_iter().map(|(id, line)| json!({ "id": id, "line": line })).collect::<Vec<_>>(),
            }))
        }
        "rollback_app" => {
            let app_id = args["app_id"].as_i64().ok_or((-32602, "app_id inteiro obrigatório".into()))?;
            let dep_id = args["deployment_id"].as_i64().ok_or((-32602, "deployment_id inteiro obrigatório".into()))?;
            // Tarefa própria: cliente que desconecta não abandona o rollback no meio.
            let task_ctx = ctx.clone();
            let container =
                tokio::spawn(async move { deploy::rollback_to_deployment(&task_ctx, app_id, dep_id).await })
                    .await
                    .map_err(|e| (-32000, e.to_string()))?
                    .map_err(|e| (-32000, e))?;
            let _ = ctx.db.record_audit(
                &principal.actor,
                "mcp.rollback_app",
                &app_id.to_string(),
                &format!("target_dep={dep_id}"),
                None,
            );
            Ok(json!({ "app_id": app_id, "container": container, "rolled_back_to": dep_id }))
        }
        "list_databases" => {
            let dbs = ctx.db.databases().map_err(internal_err)?;
            let safe: Vec<Value> = dbs
                .into_iter()
                .map(|d| {
                    json!({
                        "id": d.id,
                        "name": d.name,
                        "kind": d.kind,
                        "version": d.version,
                        "status": d.status,
                        "container": d.container,
                        "public_port": d.public_port,
                    })
                })
                .collect();
            Ok(json!({ "databases": safe }))
        }
        "trigger_backup" => {
            let run = if let Some(sched_id) = args["schedule_id"].as_i64() {
                Box::pin(backups::run_schedule(ctx, sched_id)).await.map_err(|e| (-32000, e))?
            } else {
                let target_id =
                    args["target_id"].as_i64().ok_or((-32602, "informe schedule_id ou target_id".into()))?;
                let source_kind = args["source_kind"].as_str().unwrap_or("cais_db");
                let source_id = args["source_id"].as_i64();
                Box::pin(backups::run_adhoc(ctx, source_kind, source_id, target_id)).await.map_err(|e| (-32000, e))?
            };
            let _ = ctx.db.record_audit(
                &principal.actor,
                "mcp.trigger_backup",
                &run.source_name,
                &format!("run={}", run.id),
                None,
            );
            Ok(serde_json::to_value(run).unwrap_or(Value::Null))
        }
        "get_host_health" => {
            let metrics = scheduler::collect_host_metrics(&ctx.data_dir).await;
            Ok(serde_json::to_value(metrics).unwrap_or(Value::Null))
        }
        "list_integrations" => Ok(json!({ "integrations": integrations })),
        other => Err((-32601, format!("tool MCP desconhecida: {other}"))),
    }
}

/// Ponte para a API HTTP do próprio Cais: a tool roda a rota com o token de quem chamou o MCP,
/// então validação, RBAC (`can_http`) e auditoria são exatamente os da API.
pub struct ApiBridge {
    router: axum::Router,
    auth: Vec<(HeaderName, HeaderValue)>,
}

impl ApiBridge {
    pub fn new(router: axum::Router, headers: &HeaderMap) -> Self {
        let auth = [header::AUTHORIZATION, HeaderName::from_static("cf-access-jwt-assertion")]
            .into_iter()
            .filter_map(|name| headers.get(&name).cloned().map(|v| (name, v)))
            .collect();
        Self { router, auth }
    }

    async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> (StatusCode, String) {
        let mut req = Request::builder().method(method).uri(path);
        for (k, v) in &self.auth {
            req = req.header(k, v);
        }
        let body = match body {
            Some(b) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let req = match req.body(body) {
            Ok(r) => r,
            Err(e) => return (StatusCode::BAD_REQUEST, format!("requisição inválida: {e}")),
        };
        let Ok(resp) = self.router.clone().oneshot(req).await;
        let status = resp.status();
        let sse = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/event-stream"));
        // simplificação: stream SSE (log ao vivo) vira um recorte de 3 s; quem precisa do stream
        // inteiro usa a API direto.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(if sse { 3 } else { 600 });
        let mut body = resp.into_body();
        let mut buf = Vec::new();
        while buf.len() < BRIDGE_MAX_BODY {
            match tokio::time::timeout_at(deadline, body.frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        buf.extend_from_slice(&data);
                    }
                }
                _ => break,
            }
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        if !sse {
            return (status, text);
        }
        let lines: Vec<&str> =
            text.lines().filter_map(|l| l.strip_prefix("data:")).map(|l| l.strip_prefix(' ').unwrap_or(l)).collect();
        (status, format!("{}\n(recorte do stream de 3 s)", lines.join("\n")))
    }
}

async fn call_bridge_tool(
    principal: &McpPrincipal,
    bridge: Option<&ApiBridge>,
    name: &str,
    args: &Value,
) -> Result<Value, (i64, String)> {
    if !principal.can_tool(name) {
        return Err((-32003, format!("permissão insuficiente para executar a tool `{name}`")));
    }
    let bridge = bridge.ok_or((-32603, "ponte da API indisponível".to_string()))?;
    let (method, path, body) = bridge_route(name, args)?;
    let (status, text) = bridge.call(method, &path, body.as_ref()).await;
    let ok = status.is_success();
    let text = if ok { text } else { format!("HTTP {}: {text}", status.as_u16()) };
    let cut = crate::databases::truncate_utf8(&text, BRIDGE_MAX_TEXT);
    let text = if cut.len() < text.len() { format!("{cut}\n… (resposta cortada em 100 KiB)") } else { text };
    // Erro da API volta como resultado com isError: o agente lê a mensagem (SQL, validação) e corrige.
    Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": !ok }))
}

fn path_id(args: &Value, key: &str) -> Result<i64, (i64, String)> {
    args[key].as_i64().ok_or_else(|| (-32602, format!("`{key}` (inteiro) é obrigatório")))
}

/// Traduz a tool-ponte em (método, caminho, corpo) da API HTTP.
fn bridge_route(name: &str, args: &Value) -> Result<(Method, String, Option<Value>), (i64, String)> {
    Ok(match name {
        "upsert_app" => (Method::POST, "/api/apps".into(), Some(args.clone())),
        "set_app_env" => {
            let id = path_id(args, "app_id")?;
            let mut body = args.as_object().cloned().unwrap_or_default();
            body.remove("app_id");
            (Method::PATCH, format!("/api/apps/{id}/env"), Some(Value::Object(body)))
        }
        "get_app_runtime_logs" => (Method::GET, format!("/api/apps/{}/logs", path_id(args, "app_id")?), None),
        "create_database" => (Method::POST, "/api/databases".into(), Some(args.clone())),
        "connect_database" => {
            let (db, app) = (path_id(args, "database_id")?, path_id(args, "app_id")?);
            (Method::POST, format!("/api/databases/{db}/wire/{app}"), None)
        }
        "query_database" => (
            Method::POST,
            format!("/api/databases/{}/query", path_id(args, "database_id")?),
            Some(json!({ "sql": args["sql"] })),
        ),
        "cais_api" => {
            let method = match args["method"].as_str().unwrap_or("").to_ascii_uppercase().as_str() {
                "GET" => Method::GET,
                "POST" => Method::POST,
                "PUT" => Method::PUT,
                "PATCH" => Method::PATCH,
                "DELETE" => Method::DELETE,
                _ => return Err((-32602, "`method` deve ser GET, POST, PUT, PATCH ou DELETE".into())),
            };
            let path = args["path"].as_str().unwrap_or("");
            if !path.starts_with("/api/")
                || path.len() > 512
                || path.contains("..")
                || path.contains('#')
                || path.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err((-32602, "`path` deve ser uma rota /api/... sem `..`, `#` ou espaço".into()));
            }
            let body = matches!(method, Method::POST | Method::PUT | Method::PATCH)
                .then(|| args.get("body").cloned().unwrap_or_else(|| json!({})));
            (method, path.to_string(), body)
        }
        other => return Err((-32601, format!("tool MCP desconhecida: {other}"))),
    })
}

fn find_app<'a>(apps: &'a [crate::db::App], args: &Value) -> Result<&'a crate::db::App, (i64, String)> {
    if let Some(id) = args["app_id"].as_i64() {
        return apps.iter().find(|a| a.id == id).ok_or((-32004, format!("app_id {id} não encontrado")));
    }
    if let Some(name) = args["name"].as_str() {
        return apps.iter().find(|a| a.name == name).ok_or((-32004, format!("app '{name}' não encontrado")));
    }
    Err((-32602, "informe `app_id` ou `name`".into()))
}

#[cfg(test)]
fn default_integrations_summary(ctx: &Ctx) -> Value {
    let hook_domain = ctx.db.setting("hook_domain").ok().flatten().filter(|s| !s.is_empty());
    let targets = ctx.db.backup_targets().map(|l| l.len()).unwrap_or(0);
    let channels = ctx.db.notification_channels().map(|l| l.len()).unwrap_or(0);
    let registries = ctx.db.registries().map(|l| l.len()).unwrap_or(0);
    json!({
        "hook_domain": hook_domain,
        "backup_targets_count": targets,
        "notification_channels_count": channels,
        "registries_count": registries,
    })
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({ "name": "list_apps", "description": "Lista apps sem expor valores secretos", "inputSchema": { "type": "object", "properties": {} } }),
        json!({ "name": "get_app", "description": "Detalhes de um app por app_id ou name", "inputSchema": { "type": "object", "properties": { "app_id": { "type": "integer" }, "name": { "type": "string" } } } }),
        json!({ "name": "trigger_deploy", "description": "Enfileira deploy de um app", "inputSchema": { "type": "object", "properties": { "app_id": { "type": "integer" }, "name": { "type": "string" } } } }),
        json!({ "name": "get_deploy_logs", "description": "Lê logs de um deploy após cursor", "inputSchema": { "type": "object", "required": ["deployment_id"], "properties": { "deployment_id": { "type": "integer" }, "cursor": { "type": "integer" } } } }),
        json!({ "name": "rollback_app", "description": "Rollback zero-downtime para um deployment anterior", "inputSchema": { "type": "object", "required": ["app_id", "deployment_id"], "properties": { "app_id": { "type": "integer" }, "deployment_id": { "type": "integer" } } } }),
        json!({ "name": "list_databases", "description": "Lista bancos gerenciados sem expor senhas", "inputSchema": { "type": "object", "properties": {} } }),
        json!({ "name": "trigger_backup", "description": "Dispara backup imediato ou por agendamento", "inputSchema": { "type": "object", "properties": { "schedule_id": { "type": "integer" }, "target_id": { "type": "integer" }, "source_kind": { "type": "string" }, "source_id": { "type": "integer" } } } }),
        json!({ "name": "get_host_health", "description": "Métricas CPU/RAM/Disco/Uptime do host", "inputSchema": { "type": "object", "properties": {} } }),
        json!({ "name": "list_integrations", "description": "Resumo de integrações conectadas", "inputSchema": { "type": "object", "properties": {} } }),
        json!({ "name": "upsert_app", "description": "Cria ou atualiza um app pelo `name` (mesmo corpo de POST /api/apps). De repositório: git_url (https://github.com/dono/repo), git_ref (branch ou refs/tags/...), github_app_id (repo privado pelo GitHub App; liste com cais_api GET /api/integrations/github/apps), build_pack, base_directory e port (porta interna do app). Ou image (imagem Docker pronta). env: variáveis. Depois chame trigger_deploy.", "inputSchema": { "type": "object", "required": ["name"], "properties": { "name": { "type": "string", "description": "minúsculas, números e hífen" }, "git_url": { "type": "string" }, "git_ref": { "type": "string" }, "github_app_id": { "type": "integer" }, "build_pack": { "type": "string", "enum": ["auto", "dockerfile", "compose", "railpack", "static", "image"] }, "base_directory": { "type": "string" }, "image": { "type": "string" }, "port": { "type": "integer" }, "domain": { "type": "string" }, "env": { "type": "object", "additionalProperties": { "type": "string" } }, "auto_deploy": { "type": "boolean" } } } }),
        json!({ "name": "set_app_env", "description": "Define (`set`) ou remove (`unset`) variáveis de ambiente do app. Valem no próximo deploy (trigger_deploy).", "inputSchema": { "type": "object", "required": ["app_id"], "properties": { "app_id": { "type": "integer" }, "set": { "type": "object", "additionalProperties": { "type": "string" } }, "unset": { "type": "array", "items": { "type": "string" } } } } }),
        json!({ "name": "get_app_runtime_logs", "description": "Últimas linhas do log do container do app em execução (recorte de 3 s). Log do build: get_deploy_logs.", "inputSchema": { "type": "object", "required": ["app_id"], "properties": { "app_id": { "type": "integer" } } } }),
        json!({ "name": "create_database", "description": "Cria e liga um banco gerenciado no Cais, numa rede privada. kind: postgres, mysql, mariadb, redis ou mongodb. version opcional (tag da imagem oficial, ex.: 17 no postgres); pgvector=true só no postgres; public_port=true expõe uma porta no host (padrão: só rede interna). A senha nunca volta: use connect_database para pôr a URL no app.", "inputSchema": { "type": "object", "required": ["name", "kind"], "properties": { "name": { "type": "string" }, "kind": { "type": "string", "enum": ["postgres", "mysql", "mariadb", "redis", "mongodb"] }, "version": { "type": "string" }, "pgvector": { "type": "boolean" }, "public_port": { "type": "boolean" } } } }),
        json!({ "name": "connect_database", "description": "Liga um banco a um app: grava DATABASE_URL (REDIS_URL no redis) nas variáveis do app e põe os dois na mesma rede privada. Rode trigger_deploy depois para o app ler a variável.", "inputSchema": { "type": "object", "required": ["database_id", "app_id"], "properties": { "database_id": { "type": "integer" }, "app_id": { "type": "integer" } } } }),
        json!({ "name": "query_database", "description": "Roda SQL num banco postgres, mysql ou mariadb e devolve a saída do cliente: criar tabelas, migrar, consultar. Só owner/admin. Prazo de 120 s e saída até 64 KiB (passou disso, o cliente é encerrado: rode comandos de escrita separados de consultas grandes); no postgres para no primeiro erro.", "inputSchema": { "type": "object", "required": ["database_id", "sql"], "properties": { "database_id": { "type": "integer" }, "sql": { "type": "string" } } } }),
        json!({ "name": "cais_api", "description": "Chama qualquer rota da API do Cais (/api/...) com o mesmo RBAC do token: domínios, volumes, backups, start/stop/restart/delete de app e de banco, restore, templates, uptime. Ex.: {\"method\":\"POST\",\"path\":\"/api/databases/3/stop\"} ou {\"method\":\"GET\",\"path\":\"/api/apps/2/domains\"}.", "inputSchema": { "type": "object", "required": ["method", "path"], "properties": { "method": { "type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"] }, "path": { "type": "string" }, "body": { "type": "object" } } } }),
    ]
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn internal_err<E: std::fmt::Display>(e: E) -> (i64, String) {
    (-32000, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;

    async fn call_tool(ctx: &Ctx, p: &McpPrincipal, name: &str, args: Value) -> Value {
        handle_mcp_request(
            ctx,
            p,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } }),
        )
        .await
    }

    #[tokio::test]
    async fn mcp_lists_tools_enforces_rbac_and_never_leaks_secrets() {
        let db = Db::open(":memory:").unwrap();
        let env = std::collections::BTreeMap::from([("SECRET_KEY".to_string(), "segredo-nao-pode-vazar".to_string())]);
        let app = db.upsert_app(&crate::db::AppSpec { env: Some(&env), ..crate::db::test_spec("web-mcp") }).unwrap();
        let dep_id = db.enqueue(app.id, None).unwrap();
        let (ctx, _tx) = deploy::test_ctx(db, std::env::temp_dir());

        let intern_user = McpPrincipal { actor: "intern".into(), role: "intern".into(), scope: "read".into() };
        let dev_user = McpPrincipal { actor: "dev".into(), role: "developer".into(), scope: "write".into() };
        let admin_user = McpPrincipal { actor: "admin".into(), role: "admin".into(), scope: "admin".into() };
        let owner_user = McpPrincipal { actor: "owner".into(), role: "owner".into(), scope: "admin".into() };
        let deploy_tok = McpPrincipal { actor: "ci".into(), role: "owner".into(), scope: "deploy".into() };

        let list_res =
            handle_mcp_request(&ctx, &intern_user, json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })).await;
        assert_eq!(list_res["result"]["tools"].as_array().unwrap().len(), 16);

        // Estagiário executa apenas leituras operacionais e nunca vaza segredos.
        let list_apps_res = call_tool(&ctx, &intern_user, "list_apps", json!({})).await;
        assert!(list_apps_res.get("result").is_some(), "{list_apps_res}");

        let get_res = call_tool(&ctx, &intern_user, "get_app", json!({ "app_id": app.id })).await;
        let text = get_res["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("SECRET_KEY") && !text.contains("segredo-nao-pode-vazar"));

        assert!(
            call_tool(&ctx, &intern_user, "get_deploy_logs", json!({ "deployment_id": dep_id }))
                .await
                .get("result")
                .is_some()
        );
        assert!(call_tool(&ctx, &intern_user, "list_databases", json!({})).await.get("result").is_some());
        assert!(call_tool(&ctx, &intern_user, "get_host_health", json!({})).await.get("result").is_some());

        // Estagiário bloqueado em integrações, deploy, rollback e backup.
        for denied_tool in ["list_integrations", "trigger_deploy", "rollback_app", "trigger_backup"] {
            let args = match denied_tool {
                "trigger_deploy" => json!({ "name": "web-mcp" }),
                "rollback_app" => json!({ "app_id": app.id, "deployment_id": dep_id }),
                "trigger_backup" => json!({ "target_id": 1 }),
                _ => json!({}),
            };
            let res = call_tool(&ctx, &intern_user, denied_tool, args).await;
            assert_eq!(res["error"]["code"], -32003, "intern deveria falhar em {denied_tool}: {res}");
        }

        // Desenvolvedor executa integrações e trigger_deploy.
        assert!(call_tool(&ctx, &dev_user, "list_integrations", json!({})).await.get("result").is_some());
        let dev_dep = call_tool(&ctx, &dev_user, "trigger_deploy", json!({ "name": "web-mcp" })).await;
        assert!(dev_dep["result"]["content"][0]["text"].as_str().unwrap().contains("queued"));

        // Token deploy só faz deploy/rollback/logs/apps e não faz backup nem integrações.
        assert!(
            call_tool(&ctx, &deploy_tok, "trigger_deploy", json!({ "name": "web-mcp" })).await.get("result").is_some()
        );
        assert_eq!(
            call_tool(&ctx, &deploy_tok, "trigger_backup", json!({ "target_id": 1 })).await["error"]["code"],
            -32003
        );
        assert_eq!(call_tool(&ctx, &deploy_tok, "list_integrations", json!({})).await["error"]["code"], -32003);

        // Admin e owner podem acionar deploy e passam pelo RBAC de backup (target inexistente retorna -32000, não -32003).
        for p in [&admin_user, &owner_user] {
            let ok_dep = call_tool(&ctx, p, "trigger_deploy", json!({ "name": "web-mcp" })).await;
            assert!(ok_dep["result"]["content"][0]["text"].as_str().unwrap().contains("queued"));
            let bkp_res = call_tool(&ctx, p, "trigger_backup", json!({ "target_id": 9999 })).await;
            assert_ne!(bkp_res["error"]["code"], -32003, "admin/owner não pode receber 403 em backup: {bkp_res}");
        }

        // Tool inexistente retorna -32601.
        let unknown = call_tool(&ctx, &owner_user, "nao_existe", json!({})).await;
        assert_eq!(unknown["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn initialize_negotiates_version_and_bridge_routes_are_validated() {
        let (ctx, _tx) = deploy::test_ctx(Db::open(":memory:").unwrap(), std::env::temp_dir());
        let p = McpPrincipal { actor: "o".into(), role: "owner".into(), scope: "admin".into() };
        let init =
            |v: &str| json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": v } });

        let r = handle_mcp_request(&ctx, &p, init("2025-06-18")).await;
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        assert!(r["result"]["instructions"].as_str().unwrap().contains("create_database"));
        assert_eq!(handle_mcp_request(&ctx, &p, init("1999-01-01")).await["result"]["protocolVersion"], "2025-11-25");
        let ping = handle_mcp_request(&ctx, &p, json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" })).await;
        assert_eq!(ping["result"], json!({}));
        // Cliente sem `initialize` sonda com server/discover: o -32601 o faz voltar ao handshake.
        let discover =
            handle_mcp_request(&ctx, &p, json!({ "jsonrpc": "2.0", "id": 3, "method": "server/discover" })).await;
        assert_eq!(discover["error"]["code"], -32601);
        // Fora do HTTP não há ponte: a tool-ponte falha alto em vez de fingir sucesso.
        let no_bridge = call_tool(&ctx, &p, "cais_api", json!({ "method": "GET", "path": "/api/apps" })).await;
        assert_eq!(no_bridge["error"]["code"], -32603);

        for bad in ["/mcp", "/api/../mcp", "/api/apps#x", "/api/a b"] {
            assert!(bridge_route("cais_api", &json!({ "method": "GET", "path": bad })).is_err(), "{bad}");
        }
        assert!(bridge_route("cais_api", &json!({ "method": "TRACE", "path": "/api/apps" })).is_err());
        assert!(bridge_route("set_app_env", &json!({ "set": {} })).is_err());
        let (m, path, body) = bridge_route("connect_database", &json!({ "database_id": 3, "app_id": 7 })).unwrap();
        assert_eq!((m, path.as_str(), body), (Method::POST, "/api/databases/3/wire/7", None));
        let (_, path, body) = bridge_route("set_app_env", &json!({ "app_id": 4, "set": { "A": "1" } })).unwrap();
        assert_eq!((path.as_str(), body), ("/api/apps/4/env", Some(json!({ "set": { "A": "1" } }))));
    }
}
