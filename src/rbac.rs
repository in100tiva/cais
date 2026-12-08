//! Controle de acesso baseado em cargos (RBAC) estilo Vercel com matriz CRUD e escopos de token.

use axum::http::Method;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Cargos canônicos do Cais em ordem decrescente de privilégio.
#[allow(dead_code)]
pub const CANONICAL_ROLES: &[&str] = &["owner", "admin", "developer", "intern"];

/// Ações CRUD atômicas usadas na matriz de permissões e na interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Create,
    Read,
    Update,
    Delete,
}

impl Action {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Read => "read",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

/// Recursos protegidos pela matriz RBAC do painel e da API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resource {
    Apps,
    Projects,
    Databases,
    Templates,
    Backups,
    Alerts,
    Registries,
    Integrations,
    Secrets,
    Nodes,
    Tls,
    Settings,
    Oauth,
    Users,
    Tokens,
    Audit,
}

impl Resource {
    pub const ALL: &[Self] = &[
        Self::Apps,
        Self::Projects,
        Self::Databases,
        Self::Templates,
        Self::Backups,
        Self::Alerts,
        Self::Registries,
        Self::Integrations,
        Self::Secrets,
        Self::Nodes,
        Self::Tls,
        Self::Settings,
        Self::Oauth,
        Self::Users,
        Self::Tokens,
        Self::Audit,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apps => "apps",
            Self::Projects => "projects",
            Self::Databases => "databases",
            Self::Templates => "templates",
            Self::Backups => "backups",
            Self::Alerts => "alerts",
            Self::Registries => "registries",
            Self::Integrations => "integrations",
            Self::Secrets => "secrets",
            Self::Nodes => "nodes",
            Self::Tls => "tls",
            Self::Settings => "settings",
            Self::Oauth => "oauth",
            Self::Users => "users",
            Self::Tokens => "tokens",
            Self::Audit => "audit",
        }
    }
}

/// Permissões CRUD booleanas de um cargo sobre um recurso.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrudPerms {
    pub create: bool,
    pub read: bool,
    pub update: bool,
    pub delete: bool,
}

impl CrudPerms {
    const NONE: Self = Self { create: false, read: false, update: false, delete: false };
    const READ: Self = Self { create: false, read: true, update: false, delete: false };
    const READ_UPDATE: Self = Self { create: false, read: true, update: true, delete: false };
    const CRU: Self = Self { create: true, read: true, update: true, delete: false };
    const CRD: Self = Self { create: true, read: true, update: false, delete: true };
    const ALL: Self = Self { create: true, read: true, update: true, delete: true };

    #[allow(dead_code)]
    pub const fn allows(self, action: Action) -> bool {
        match action {
            Action::Create => self.create,
            Action::Read => self.read,
            Action::Update => self.update,
            Action::Delete => self.delete,
        }
    }

    pub fn to_action_names(self) -> Vec<&'static str> {
        let mut out = Vec::with_capacity(4);
        if self.create {
            out.push(Action::Create.as_str());
        }
        if self.read {
            out.push(Action::Read.as_str());
        }
        if self.update {
            out.push(Action::Update.as_str());
        }
        if self.delete {
            out.push(Action::Delete.as_str());
        }
        out
    }
}

/// Metadados legíveis de um cargo para exibição na matriz do painel.
#[derive(Debug, Clone, Serialize)]
pub struct RoleInfo {
    pub role: &'static str,
    pub label: &'static str,
    pub description: &'static str,
}

/// Permissões CRUD agrupadas por cargo para um recurso da matriz.
#[derive(Debug, Clone, Serialize)]
pub struct RoleCrudMap {
    pub owner: CrudPerms,
    pub admin: CrudPerms,
    pub developer: CrudPerms,
    pub intern: CrudPerms,
}

/// Linha da matriz CRUD serializada para `GET /api/rbac/matrix`.
#[derive(Debug, Clone, Serialize)]
pub struct ResourceMatrixEntry {
    pub resource: &'static str,
    pub permissions: RoleCrudMap,
}

/// Matriz completa de cargos e recursos exposta ao painel.
#[derive(Debug, Clone, Serialize)]
pub struct RoleMatrix {
    pub roles: Vec<RoleInfo>,
    pub resources: Vec<ResourceMatrixEntry>,
}

/// Converte um cargo bruto (incluindo legado `"member"`) para o identificador canônico.
pub fn normalize_role(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "owner" => Some("owner"),
        "admin" => Some("admin"),
        "developer" | "member" => Some("developer"),
        "intern" => Some("intern"),
        _ => None,
    }
}

/// Retorna o escopo efetivo padrão de sessão associado a um cargo.
pub fn effective_scope_for_role(role: &str) -> &'static str {
    match normalize_role(role) {
        Some("owner" | "admin") => "admin",
        Some("developer") => "write",
        _ => "read",
    }
}

/// Retorna a matriz CRUD de um cargo canônico sobre um recurso específico.
pub fn crud_for(role: &str, resource: Resource) -> CrudPerms {
    let Some(canon) = normalize_role(role) else {
        return CrudPerms::NONE;
    };
    match canon {
        "owner" => match resource {
            Resource::Audit => CrudPerms::READ,
            _ => CrudPerms::ALL,
        },
        "admin" => match resource {
            Resource::Audit => CrudPerms::READ,
            _ => CrudPerms::ALL,
        },
        "developer" => match resource {
            Resource::Apps | Resource::Projects | Resource::Databases | Resource::Templates | Resource::Alerts => {
                CrudPerms::CRU
            }
            Resource::Backups => CrudPerms::READ_UPDATE,
            Resource::Registries | Resource::Integrations | Resource::Secrets | Resource::Nodes | Resource::Tls => {
                CrudPerms::READ
            }
            Resource::Tokens => CrudPerms::CRD,
            Resource::Settings | Resource::Oauth | Resource::Users | Resource::Audit => CrudPerms::NONE,
        },
        "intern" => match resource {
            Resource::Apps
            | Resource::Projects
            | Resource::Databases
            | Resource::Templates
            | Resource::Backups
            | Resource::Alerts => CrudPerms::READ,
            Resource::Registries
            | Resource::Integrations
            | Resource::Secrets
            | Resource::Nodes
            | Resource::Tls
            | Resource::Settings
            | Resource::Oauth
            | Resource::Users
            | Resource::Tokens
            | Resource::Audit => CrudPerms::NONE,
        },
        _ => CrudPerms::NONE,
    }
}

/// Verifica se um cargo possui determinada ação CRUD em um recurso.
#[allow(dead_code)]
pub fn has_permission(role: &str, resource: Resource, action: Action) -> bool {
    crud_for(role, resource).allows(action)
}

/// Constrói a matriz completa de cargos e recursos para `GET /api/rbac/matrix`.
pub fn role_matrix() -> RoleMatrix {
    let roles = vec![
        RoleInfo {
            role: "owner",
            label: "Proprietário",
            description: "Controle total sobre infraestrutura, equipe, OAuth e auditoria",
        },
        RoleInfo {
            role: "admin",
            label: "Admin",
            description: "Administra infraestrutura, OAuth, auditoria, tokens e equipe (exceto proprietário)",
        },
        RoleInfo {
            role: "developer",
            label: "Desenvolvedor",
            description: "Cria e opera apps, bancos, alertas e backups sob demanda sem excluir recursos críticos",
        },
        RoleInfo {
            role: "intern",
            label: "Estagiário",
            description: "Acesso somente-leitura para acompanhar projetos, apps, logs, bancos, backups e alertas",
        },
    ];
    let resources = Resource::ALL
        .iter()
        .map(|&res| ResourceMatrixEntry {
            resource: res.as_str(),
            permissions: RoleCrudMap {
                owner: crud_for("owner", res),
                admin: crud_for("admin", res),
                developer: crud_for("developer", res),
                intern: crud_for("intern", res),
            },
        })
        .collect();
    RoleMatrix { roles, resources }
}

/// Mapa de ações permitidas por recurso para retorno em `/api/auth/me`.
pub fn permissions_for_role(role: &str) -> BTreeMap<&'static str, Vec<&'static str>> {
    let mut map = BTreeMap::new();
    for &res in Resource::ALL {
        map.insert(res.as_str(), crud_for(role, res).to_action_names());
    }
    map
}

/// Verifica se um usuário autenticado pode abrir terminal WebSocket em containers.
pub fn can_terminal(role: &str, scope: &str) -> bool {
    let Some(canon) = normalize_role(role) else {
        return false;
    };
    matches!(canon, "owner" | "admin" | "developer")
        && matches!(scope.trim().to_ascii_lowercase().as_str(), "admin" | "write")
}

/// Verifica se um ator pode criar/alterar/remover um usuário com base nos cargos envolvidos.
/// Apenas `owner` pode promover para `"owner"` ou modificar/remover outro `"owner"`.
pub fn can_manage_user(actor_role: &str, target_current_role: Option<&str>, target_new_role: &str) -> bool {
    let Some(actor) = normalize_role(actor_role) else {
        return false;
    };
    let Some(new_role) = normalize_role(target_new_role) else {
        return false;
    };
    let cur_role = target_current_role.and_then(normalize_role);
    match actor {
        "owner" => true,
        "admin" => new_role != "owner" && cur_role != Some("owner"),
        _ => false,
    }
}

/// Verifica se um cargo pode emitir um API token com o `requested_scope` informado.
pub fn can_create_token_scope(role: &str, caller_scope: &str, requested_scope: &str) -> bool {
    let Some(canon) = normalize_role(role) else {
        return false;
    };
    let caller = caller_scope.trim().to_ascii_lowercase();
    let req = requested_scope.trim().to_ascii_lowercase();
    if !matches!(req.as_str(), "read" | "deploy" | "write" | "admin") {
        return false;
    }
    match canon {
        "owner" | "admin" if matches!(caller.as_str(), "admin" | "write") => true,
        "developer" if matches!(caller.as_str(), "admin" | "write") => matches!(req.as_str(), "read" | "deploy"),
        _ => false,
    }
}

/// Avalia autorização de execução de uma tool MCP para `(role, scope)`.
pub fn can_mcp_tool(role: &str, scope: &str, tool: &str) -> bool {
    let Some(canon) = normalize_role(role) else {
        return false;
    };
    let scope = scope.trim().to_ascii_lowercase();
    if !matches!(scope.as_str(), "admin" | "write" | "deploy" | "read") {
        return false;
    }

    match tool {
        "list_apps" | "get_app" | "get_deploy_logs" => true,
        "list_databases" | "get_host_health" => scope != "deploy",
        "list_integrations" => matches!(canon, "owner" | "admin" | "developer") && scope != "deploy",
        "trigger_deploy" | "rollback_app" => {
            matches!(canon, "owner" | "admin" | "developer") && matches!(scope.as_str(), "admin" | "write" | "deploy")
        }
        "trigger_backup" => {
            matches!(canon, "owner" | "admin" | "developer") && matches!(scope.as_str(), "admin" | "write")
        }
        // Tools-ponte: a chamada interna passa pelo middleware `auth` com o mesmo token,
        // então quem decide de verdade é `can_http`.
        "upsert_app"
        | "set_app_env"
        | "get_app_runtime_logs"
        | "create_database"
        | "connect_database"
        | "query_database"
        | "cais_api" => true,
        _ => false,
    }
}

/// Avalia autorização HTTP para `(role, scope, method, path)`.
pub fn can_http(role: &str, scope: &str, method: &Method, path: &str) -> bool {
    let Some(canon) = normalize_role(role) else {
        return false;
    };
    let scope = scope.trim().to_ascii_lowercase();
    if !matches!(scope.as_str(), "admin" | "write" | "deploy" | "read") {
        return false;
    }
    let is_read = matches!(*method, Method::GET | Method::HEAD);
    let is_write = matches!(*method, Method::POST | Method::PUT | Method::PATCH | Method::DELETE);
    if !is_read && !is_write {
        return false;
    }

    let clean_path = path.split('?').next().unwrap_or(path);
    let segs: Vec<&str> = clean_path.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();

    // Rotas de conta própria e matriz RBAC: acessíveis a qualquer usuário autenticado.
    if segs == ["api", "auth", "me"] || segs == ["api", "rbac", "matrix"] {
        return is_read;
    }
    if segs == ["api", "auth", "logout"] {
        return *method == Method::POST;
    }
    if segs.len() >= 4 && segs[..3] == ["api", "auth", "totp"] {
        return *method == Method::POST && scope != "deploy";
    }

    // Terminal WebSocket segue regra dedicada.
    if segs.len() == 4 && segs[0] == "api" && segs[1] == "apps" && segs[3] == "terminal" {
        return *method == Method::GET && can_terminal(canon, &scope);
    }

    // Token com escopo restrito "deploy" só pode acionar ações de ciclo de vida e ler status operacional.
    if scope == "deploy" {
        if canon == "intern" {
            return false;
        }
        if *method == Method::POST {
            return is_deploy_action_path(&segs);
        }
        if is_read {
            return is_deploy_read_path(&segs);
        }
        return false;
    }

    // Dono/Admin com escopo admin ou write possui acesso pleno (preservando 404 para rotas inexistentes).
    if matches!(canon, "owner" | "admin") && matches!(scope.as_str(), "admin" | "write") {
        return true;
    }

    // Token com escopo "read" ou cargo "intern" não escreve na infra.
    if scope == "read" || canon == "intern" {
        return is_read && can_read_with_role(canon, &scope, &segs);
    }

    // Cargo "developer" com escopo "write" / "admin".
    if is_read {
        return can_read_with_role(canon, &scope, &segs);
    }
    can_developer_write(method, &segs)
}

fn is_deploy_action_path(segs: &[&str]) -> bool {
    matches!(
        segs,
        ["api", "apps", _, "deploy" | "start" | "stop" | "restart"]
            | ["api", "apps", _, "rollback", _]
            | ["api", "deployments", _, "cancel"]
    )
}

fn is_deploy_read_path(segs: &[&str]) -> bool {
    matches!(
        segs,
        ["api", "apps"]
            | ["api", "apps", _]
            | ["api", "apps", _, "deployments" | "logs" | "previews"]
            | ["api", "deployments", _]
            | ["api", "deployments", _, "logs"]
            | ["api", "projects"]
            | ["api", "projects", _, "environments"]
            | ["api", "metrics", "host"]
    )
}

fn can_read_with_role(canon_role: &str, scope: &str, segs: &[&str]) -> bool {
    // Leitura operacional permitida para todos os cargos autenticados (incluindo Estagiário).
    let operational_read = matches!(
        segs,
        ["api", "metrics", "host"]
            | ["api", "projects"]
            | ["api", "projects", _, "environments"]
            | ["api", "apps"]
            | ["api", "apps", _]
            | ["api", "apps", _, "previews" | "deployments" | "logs" | "domains" | "volumes" | "files" | "tasks"]
            | ["api", "deployments", _]
            | ["api", "deployments", _, "logs"]
            | ["api", "databases"]
            | ["api", "databases", _]
            | ["api", "templates"]
            | ["api", "backups", "targets" | "schedules" | "runs"]
            | ["api", "notifications"]
            | ["api", "uptime"]
            | ["api", "uptime", _, "history"]
    );
    if operational_read {
        return true;
    }

    // Estagiário não acessa recursos de infraestrutura avançada, segredos, tokens nem rotas admin.
    if canon_role == "intern" {
        return false;
    }

    // Desenvolvedor lê integrações, segredos, registries, nodes, shared-envs, TLS customizado e tokens.
    let dev_infra_read =
        matches!(segs, ["api", "shared-envs"] | ["api", "registries"] | ["api", "nodes"] | ["api", "tls", "custom"])
            || segs.starts_with(&["api", "integrations"])
            || segs.starts_with(&["api", "secrets"]);

    if dev_infra_read {
        return true;
    }

    if segs == ["api", "tokens"] {
        return matches!(scope, "admin" | "write") || matches!(canon_role, "owner" | "admin");
    }

    // Rotas administrativas: bloqueadas para developer; owner/admin em scope "read" só leem o que não for config OAuth sensível.
    if matches!(canon_role, "owner" | "admin") {
        return matches!(segs, ["api", "users"] | ["api", "users", _] | ["api", "audit"] | ["api", "settings"]);
    }

    false
}

fn can_developer_write(method: &Method, segs: &[&str]) -> bool {
    match (method, segs) {
        // Projetos e ambientes (sem DELETE)
        (&Method::POST, ["api", "projects"]) | (&Method::POST, ["api", "projects", _, "environments"]) => true,

        // Apps: criar, editar, env, sync segredos, lifecycle (sem DELETE /api/apps/{id})
        (&Method::POST, ["api", "apps"])
        | (&Method::PATCH, ["api", "apps", _])
        | (&Method::PATCH, ["api", "apps", _, "env"])
        | (&Method::POST, ["api", "apps", _, "secrets", "sync"])
        | (&Method::POST, ["api", "apps", _, "deploy" | "start" | "stop" | "restart"])
        | (&Method::POST, ["api", "apps", _, "rollback", _])
        | (&Method::POST, ["api", "deployments", _, "cancel"]) => true,

        // Import pelo GitHub: detectar a stack lê só o repo da própria pessoa (token de usuário).
        (&Method::POST, ["api", "integrations", "github", _, "detect"]) => true,

        // Subrecursos de app: domains, volumes, files, tasks (CRUD completo do escopo do app)
        (&Method::POST, ["api", "apps", _, "domains" | "volumes" | "files" | "tasks"])
        | (&Method::DELETE, ["api", "apps", _, "domains" | "volumes" | "files" | "tasks", _]) => true,

        // Bancos e templates: criar/ligar/desligar/implantar (sem DELETE e sem restore)
        (&Method::POST, ["api", "databases"])
        | (&Method::POST, ["api", "databases", _, "start" | "stop"])
        | (&Method::POST, ["api", "databases", _, "wire", _])
        | (&Method::POST, ["api", "templates", _, "deploy"]) => true,

        // Backups: apenas disparar execução (bloqueado em targets/schedules CRUD e restore)
        (&Method::POST, ["api", "backups", "run"]) | (&Method::POST, ["api", "backups", "schedules", _, "run"]) => true,

        // Alertas: criar/testar (bloqueado em DELETE)
        (&Method::POST, ["api", "notifications"])
        | (&Method::POST, ["api", "notifications", _, "test"])
        | (&Method::POST, ["api", "uptime"]) => true,

        // Tokens pessoais (handler limita scope a "read"|"deploy" e ownership)
        (&Method::POST, ["api", "tokens"]) | (&Method::DELETE, ["api", "tokens", _]) => true,

        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_query_on_database_is_owner_or_admin_only() {
        let q = "/api/databases/1/query";
        assert!(can_http("owner", "admin", &Method::POST, q));
        assert!(can_http("admin", "write", &Method::POST, q));
        assert!(!can_http("developer", "write", &Method::POST, q));
        assert!(!can_http("owner", "deploy", &Method::POST, q));
        assert!(!can_http("owner", "read", &Method::POST, q));
    }

    #[test]
    fn role_normalization_and_effective_scope_work() {
        assert_eq!(normalize_role("owner"), Some("owner"));
        assert_eq!(normalize_role("OWNER"), Some("owner"));
        assert_eq!(normalize_role("admin"), Some("admin"));
        assert_eq!(normalize_role("developer"), Some("developer"));
        assert_eq!(normalize_role("member"), Some("developer"));
        assert_eq!(normalize_role("intern"), Some("intern"));
        assert_eq!(normalize_role("guest"), None);
        assert_eq!(normalize_role(""), None);

        assert_eq!(effective_scope_for_role("owner"), "admin");
        assert_eq!(effective_scope_for_role("admin"), "admin");
        assert_eq!(effective_scope_for_role("developer"), "write");
        assert_eq!(effective_scope_for_role("member"), "write");
        assert_eq!(effective_scope_for_role("intern"), "read");
        assert_eq!(effective_scope_for_role("desconhecido"), "read");
    }

    #[test]
    fn matrix_and_permissions_for_role_serialize_cleanly() {
        let m = role_matrix();
        assert_eq!(m.roles.len(), 4);
        assert_eq!(m.resources.len(), Resource::ALL.len());
        let json = serde_json::to_value(&m).unwrap();
        assert_eq!(json["roles"][0]["role"], "owner");
        assert_eq!(json["roles"][3]["role"], "intern");

        let apps_entry = m.resources.iter().find(|r| r.resource == "apps").unwrap();
        assert!(apps_entry.permissions.owner.delete);
        assert!(apps_entry.permissions.admin.delete);
        assert!(!apps_entry.permissions.developer.delete);
        assert!(apps_entry.permissions.developer.create);
        assert!(apps_entry.permissions.intern.read);
        assert!(!apps_entry.permissions.intern.create);

        let dev_perms = permissions_for_role("developer");
        assert_eq!(dev_perms["apps"], vec!["create", "read", "update"]);
        assert_eq!(dev_perms["integrations"], vec!["read"]);
        assert!(dev_perms["users"].is_empty());

        let intern_perms = permissions_for_role("intern");
        assert_eq!(intern_perms["apps"], vec!["read"]);
        assert!(intern_perms["integrations"].is_empty());
        assert!(intern_perms["tokens"].is_empty());
    }

    #[test]
    fn self_account_routes_work_for_all_roles_even_with_read_scope() {
        for role in ["owner", "admin", "developer", "intern"] {
            assert!(can_http(role, "read", &Method::GET, "/api/auth/me"), "{role}");
            assert!(can_http(role, "read", &Method::GET, "/api/rbac/matrix"), "{role}");
            assert!(can_http(role, "read", &Method::POST, "/api/auth/logout"), "{role}");
            assert!(can_http(role, "read", &Method::POST, "/api/auth/totp/setup"), "{role}");
            assert!(can_http(role, "read", &Method::POST, "/api/auth/totp/verify"), "{role}");
            assert!(can_http(role, "read", &Method::POST, "/api/auth/totp/disable"), "{role}");
            assert!(can_http(role, "read", &Method::POST, "/api/auth/totp/recovery-codes/regenerate"), "{role}");
        }
        assert!(!can_http("unknown", "read", &Method::GET, "/api/auth/me"));
    }

    #[test]
    fn owner_and_admin_http_and_user_management_rules_work() {
        for role in ["owner", "admin"] {
            assert!(can_http(role, "admin", &Method::GET, "/api/users"));
            assert!(can_http(role, "admin", &Method::POST, "/api/users"));
            assert!(can_http(role, "admin", &Method::PATCH, "/api/users/2"));
            assert!(can_http(role, "admin", &Method::DELETE, "/api/users/2"));
            assert!(can_http(role, "admin", &Method::GET, "/api/audit"));
            assert!(can_http(role, "admin", &Method::GET, "/api/auth/oauth/config"));
            assert!(can_http(role, "admin", &Method::PUT, "/api/auth/oauth/config/github"));
            assert!(can_http(role, "admin", &Method::PUT, "/api/settings"));
            assert!(can_http(role, "admin", &Method::POST, "/api/cleanup"));
            assert!(can_http(role, "admin", &Method::DELETE, "/api/apps/1"));
            assert!(can_http(role, "admin", &Method::DELETE, "/api/databases/1"));
            assert!(can_http(role, "admin", &Method::POST, "/api/databases/1/restore"));
            assert!(can_http(role, "admin", &Method::GET, "/api/apps/1/terminal"));
            assert!(can_terminal(role, "admin"));
        }

        // Proteção ao cargo owner
        assert!(can_manage_user("owner", Some("owner"), "admin"));
        assert!(can_manage_user("owner", None, "owner"));
        assert!(!can_manage_user("admin", None, "owner"));
        assert!(!can_manage_user("admin", Some("owner"), "admin"));
        assert!(can_manage_user("admin", Some("developer"), "intern"));
        assert!(!can_manage_user("developer", None, "intern"));
    }

    #[test]
    fn apagar_dados_de_volume_e_ver_orfaos_e_so_para_dono_e_admin() {
        let destrutivas = [
            (Method::DELETE, "/api/apps/1/volumes/3/data"),
            (Method::GET, "/api/volumes/orphans"),
            (Method::DELETE, "/api/volumes/orphans/cais-vol-1-dados"),
        ];
        for (m, p) in &destrutivas {
            for role in ["owner", "admin"] {
                assert!(can_http(role, "admin", m, p), "{role} {m} {p}");
            }
            for (role, scope) in
                [("developer", "write"), ("developer", "admin"), ("intern", "write"), ("intern", "read")]
            {
                assert!(!can_http(role, scope, m, p), "{role}/{scope} {m} {p}");
            }
            // Token de deploy e de leitura não destroem dados, seja de quem for.
            for role in ["owner", "admin", "developer"] {
                assert!(!can_http(role, "deploy", m, p), "{role}/deploy {m} {p}");
                if *m != Method::GET {
                    assert!(!can_http(role, "read", m, p), "{role}/read {m} {p}");
                }
            }
        }
        // Quem edita o app segue podendo criar o volume e tirar o vínculo, sem tocar nos dados.
        assert!(can_http("developer", "write", &Method::POST, "/api/apps/1/volumes"));
        assert!(can_http("developer", "write", &Method::DELETE, "/api/apps/1/volumes/3"));
        assert!(can_http("intern", "read", &Method::GET, "/api/apps/1/volumes"));
    }

    #[test]
    fn developer_rbac_allows_ops_and_blocks_destructive_and_admin_routes() {
        // Permitido
        assert!(can_http("developer", "write", &Method::GET, "/api/apps"));
        assert!(can_http("developer", "write", &Method::POST, "/api/apps"));
        assert!(can_http("developer", "write", &Method::PATCH, "/api/apps/1"));
        assert!(can_http("developer", "write", &Method::PATCH, "/api/apps/1/env"));
        assert!(can_http("developer", "write", &Method::POST, "/api/apps/1/deploy"));
        assert!(can_http("developer", "write", &Method::POST, "/api/apps/1/rollback/2"));
        assert!(can_http("developer", "write", &Method::POST, "/api/apps/1/domains"));
        assert!(can_http("developer", "write", &Method::DELETE, "/api/apps/1/domains/3"));
        assert!(can_http("developer", "write", &Method::POST, "/api/apps/1/volumes"));
        assert!(can_http("developer", "write", &Method::DELETE, "/api/apps/1/volumes/3"));
        assert!(can_http("developer", "write", &Method::POST, "/api/apps/1/files"));
        assert!(can_http("developer", "write", &Method::DELETE, "/api/apps/1/files/3"));
        assert!(can_http("developer", "write", &Method::POST, "/api/apps/1/tasks"));
        assert!(can_http("developer", "write", &Method::DELETE, "/api/apps/1/tasks/3"));
        assert!(can_http("developer", "write", &Method::POST, "/api/projects"));
        assert!(can_http("developer", "write", &Method::POST, "/api/projects/1/environments"));
        assert!(can_http("developer", "write", &Method::GET, "/api/apps/1/terminal"));
        assert!(can_terminal("developer", "write"));

        assert!(can_http("developer", "write", &Method::POST, "/api/databases"));
        assert!(can_http("developer", "write", &Method::POST, "/api/databases/1/start"));
        assert!(can_http("developer", "write", &Method::POST, "/api/databases/1/wire/2"));
        assert!(can_http("developer", "write", &Method::POST, "/api/templates/redis/deploy"));

        assert!(can_http("developer", "write", &Method::GET, "/api/backups/runs"));
        assert!(can_http("developer", "write", &Method::POST, "/api/backups/run"));
        assert!(can_http("developer", "write", &Method::POST, "/api/backups/schedules/1/run"));

        assert!(can_http("developer", "write", &Method::POST, "/api/notifications"));
        assert!(can_http("developer", "write", &Method::POST, "/api/notifications/1/test"));
        assert!(can_http("developer", "write", &Method::POST, "/api/uptime"));

        // Somente leitura em infra sensível
        for p in [
            "/api/integrations",
            "/api/integrations/cloudflare/zones",
            "/api/secrets/providers",
            "/api/registries",
            "/api/nodes",
            "/api/shared-envs",
            "/api/tls/custom",
        ] {
            assert!(can_http("developer", "write", &Method::GET, p), "GET {p}");
            assert!(!can_http("developer", "write", &Method::POST, p), "POST {p}");
            assert!(!can_http("developer", "write", &Method::DELETE, p), "DELETE {p}");
        }

        // Tokens pessoais
        assert!(can_http("developer", "write", &Method::GET, "/api/tokens"));
        assert!(can_http("developer", "write", &Method::POST, "/api/tokens"));
        assert!(can_http("developer", "write", &Method::DELETE, "/api/tokens/4"));
        assert!(can_create_token_scope("developer", "write", "read"));
        assert!(can_create_token_scope("developer", "write", "deploy"));
        assert!(!can_create_token_scope("developer", "write", "write"));
        assert!(!can_create_token_scope("developer", "write", "admin"));

        // Bloqueado em destrutivos, restores e rotas admin
        for (m, p) in [
            (Method::DELETE, "/api/apps/1"),
            (Method::DELETE, "/api/databases/1"),
            (Method::POST, "/api/databases/1/restore"),
            (Method::POST, "/api/backups/targets"),
            (Method::DELETE, "/api/backups/targets/1"),
            (Method::POST, "/api/backups/schedules"),
            (Method::DELETE, "/api/backups/schedules/1"),
            (Method::POST, "/api/backups/runs/1/restore"),
            (Method::DELETE, "/api/notifications/1"),
            (Method::DELETE, "/api/uptime/1"),
            (Method::GET, "/api/users"),
            (Method::POST, "/api/users"),
            (Method::GET, "/api/audit"),
            (Method::GET, "/api/auth/oauth/config"),
            (Method::PUT, "/api/auth/oauth/config/github"),
            (Method::GET, "/api/settings"),
            (Method::PUT, "/api/settings"),
            (Method::POST, "/api/cleanup"),
        ] {
            assert!(!can_http("developer", "write", &m, p), "{m} {p}");
        }
    }

    #[test]
    fn intern_is_strictly_read_only_and_blocked_from_terminal_and_admin() {
        for p in [
            "/api/projects",
            "/api/projects/1/environments",
            "/api/apps",
            "/api/apps/1",
            "/api/apps/1/deployments",
            "/api/apps/1/logs",
            "/api/apps/1/previews",
            "/api/apps/1/domains",
            "/api/apps/1/volumes",
            "/api/apps/1/files",
            "/api/apps/1/tasks",
            "/api/deployments/1",
            "/api/deployments/1/logs",
            "/api/databases",
            "/api/templates",
            "/api/backups/targets",
            "/api/backups/schedules",
            "/api/backups/runs",
            "/api/notifications",
            "/api/uptime",
            "/api/uptime/1/history",
            "/api/metrics/host",
        ] {
            assert!(can_http("intern", "read", &Method::GET, p), "GET {p}");
            assert!(!can_http("intern", "read", &Method::POST, p), "POST {p}");
            assert!(!can_http("intern", "read", &Method::DELETE, p), "DELETE {p}");
        }

        for p in [
            "/api/apps/1/terminal",
            "/api/users",
            "/api/audit",
            "/api/auth/oauth/config",
            "/api/settings",
            "/api/tokens",
            "/api/integrations",
            "/api/secrets/providers",
            "/api/shared-envs",
            "/api/registries",
            "/api/nodes",
            "/api/tls/custom",
        ] {
            assert!(!can_http("intern", "read", &Method::GET, p), "GET bloqueado {p}");
        }
        assert!(!can_terminal("intern", "read"));
        assert!(!can_terminal("intern", "write"));
        assert!(!can_create_token_scope("intern", "read", "read"));
    }

    #[test]
    fn restricted_api_tokens_limit_even_admin_and_owner() {
        // Token "read" de admin não escreve na infra nem abre terminal nem mexe em oauth/users.
        assert!(can_http("admin", "read", &Method::GET, "/api/apps"));
        assert!(!can_http("admin", "read", &Method::POST, "/api/apps"));
        assert!(!can_http("admin", "read", &Method::DELETE, "/api/apps/1"));
        assert!(!can_http("admin", "read", &Method::PUT, "/api/settings"));
        assert!(!can_http("admin", "read", &Method::GET, "/api/apps/1/terminal"));
        assert!(!can_http("admin", "read", &Method::GET, "/api/auth/oauth/config"));
        assert!(!can_terminal("admin", "read"));

        // Token "deploy" de admin só aciona ações de deploy/start/stop/restart/rollback/cancel/logout.
        for p in [
            "/api/apps/1/deploy",
            "/api/apps/1/start",
            "/api/apps/1/stop",
            "/api/apps/1/restart",
            "/api/apps/1/rollback/2",
            "/api/deployments/2/cancel",
            "/api/auth/logout",
        ] {
            assert!(can_http("admin", "deploy", &Method::POST, p), "POST deploy {p}");
        }
        for p in
            ["/api/apps", "/api/databases", "/api/backups/run", "/api/auth/totp/setup", "/api/users", "/api/cleanup"]
        {
            assert!(!can_http("admin", "deploy", &Method::POST, p), "POST bloqueado em deploy {p}");
        }
        assert!(!can_http("admin", "deploy", &Method::DELETE, "/api/apps/1"));
        assert!(!can_http("admin", "deploy", &Method::GET, "/api/apps/1/terminal"));
        assert!(!can_http("admin", "deploy", &Method::GET, "/api/users"));
        assert!(!can_terminal("admin", "deploy"));
    }

    #[test]
    fn mcp_tool_rbac_matches_role_and_scope() {
        assert!(can_mcp_tool("owner", "admin", "trigger_deploy"));
        assert!(can_mcp_tool("owner", "admin", "trigger_backup"));
        assert!(can_mcp_tool("developer", "write", "trigger_deploy"));
        assert!(can_mcp_tool("developer", "write", "rollback_app"));
        assert!(can_mcp_tool("developer", "write", "trigger_backup"));
        assert!(can_mcp_tool("developer", "write", "list_integrations"));

        assert!(can_mcp_tool("admin", "deploy", "trigger_deploy"));
        assert!(can_mcp_tool("admin", "deploy", "rollback_app"));
        assert!(!can_mcp_tool("admin", "deploy", "trigger_backup"));

        assert!(can_mcp_tool("admin", "read", "list_apps"));
        assert!(!can_mcp_tool("admin", "read", "trigger_deploy"));
        assert!(!can_mcp_tool("admin", "read", "trigger_backup"));

        assert!(can_mcp_tool("intern", "read", "list_apps"));
        assert!(can_mcp_tool("intern", "read", "list_databases"));
        assert!(can_mcp_tool("intern", "read", "get_host_health"));
        assert!(!can_mcp_tool("intern", "read", "list_integrations"));
        assert!(!can_mcp_tool("intern", "read", "trigger_deploy"));
        assert!(!can_mcp_tool("intern", "read", "rollback_app"));
        assert!(!can_mcp_tool("intern", "read", "trigger_backup"));
        assert!(!can_mcp_tool("owner", "admin", "tool_inexistente"));
    }
}
