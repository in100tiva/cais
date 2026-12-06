//! Servidor MCP nativo (JSON-RPC 2.0 sobre `POST /mcp`) com 9 tools enxutas e RBAC estrito.

use crate::backups;
use crate::deploy::{self, Ctx};
use crate::scheduler;
use serde_json::{Value, json};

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
    handle_mcp_request_with_integrations(ctx, principal, fallback_integrations, body).await
}

pub async fn handle_mcp_request_with_integrations(
    ctx: &Ctx,
    principal: &McpPrincipal,
    integrations: Value,
    body: Value,
) -> Value {
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = body.get("method").and_then(|v| v.as_str()) else {
        return rpc_err(id, -32600, "requisição JSON-RPC 2.0 sem `method`");
    };

    match method {
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "cais", "version": env!("CARGO_PKG_VERSION") },
            }),
        ),
        "notifications/initialized" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let params = body.get("params").cloned().unwrap_or(Value::Null);
            let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "params.name é obrigatório em tools/call");
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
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
        assert_eq!(list_res["result"]["tools"].as_array().unwrap().len(), 9);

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
}
