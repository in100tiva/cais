//! Suporte a stacks Docker Compose (repositório Git ou `compose_yaml` inline), com rede privada
//! por projeto (`cais-proj-{slug}`), injeção segura de variáveis sem segredos em argv e extração de rotas.

use crate::db::{App, Db};
use crate::deploy::{
    Ctx, INTERNAL_NETWORK, docker_output, ensure_network, fetch_source, run, validate_name, write_env_file,
    write_mode_file,
};
use crate::vault::SecretScrubber;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::watch;

const COMPOSE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const SHORT_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_COMPOSE_BYTES: usize = 512 * 1024;
const COMPOSE_CANDIDATES: [&str; 4] = ["compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeMetadata {
    pub services: Vec<String>,
    /// `(service_name, host_port_opt, container_port)`
    pub ports: Vec<(String, Option<u16>, u16)>,
}

pub fn project_network_name(project_slug: &str) -> String {
    let clean: String =
        project_slug.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    let trimmed = clean.trim_matches('-');
    format!("cais-proj-{}", if trimmed.is_empty() { "default" } else { trimmed })
}

fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Extrai serviços e declarações de portas (`host:container`, `ip:host:container` ou `container`)
/// de um Docker Compose YAML sem depender de crate YAML extra.
pub fn extract_compose_metadata(yaml: &str) -> Result<ComposeMetadata, String> {
    if yaml.trim().is_empty() || yaml.len() > MAX_COMPOSE_BYTES || yaml.contains('\0') {
        return Err("compose_yaml vazio, nulo ou acima de 512 KiB".into());
    }

    let mut services = Vec::new();
    let mut ports = Vec::new();
    let mut in_services = false;
    let mut svc_indent: Option<usize> = None;
    let mut current_svc: Option<String> = None;
    let mut ports_indent: Option<usize> = None;

    for raw in yaml.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();

        if indent == 0 {
            in_services = trimmed.starts_with("services:") || trimmed == "services:";
            svc_indent = None;
            current_svc = None;
            ports_indent = None;
            continue;
        }
        if !in_services {
            continue;
        }

        if svc_indent.is_none() || indent <= svc_indent.unwrap() {
            if let Some((key, _)) = trimmed.split_once(':') {
                let name = key.trim().trim_matches(['"', '\'']);
                if !valid_service_name(name) {
                    return Err(format!("nome de serviço inválido no Compose: {name:?}"));
                }
                svc_indent = Some(indent);
                current_svc = Some(name.to_string());
                ports_indent = None;
                services.push(name.to_string());
            }
            continue;
        }

        if let Some(p_ind) = ports_indent {
            if indent <= p_ind && !trimmed.starts_with('-') {
                ports_indent = None;
            } else if let Some(rest) = trimmed.strip_prefix('-')
                && let Some(ref svc) = current_svc
            {
                let spec = rest.trim().trim_matches(['"', '\'']);
                if let Some((hp, cp)) = parse_port_spec(spec) {
                    ports.push((svc.clone(), hp, cp));
                }
                continue;
            }
        }

        if trimmed.starts_with("ports:") {
            ports_indent = Some(indent);
        }
    }

    if services.is_empty() {
        return Err("nenhum serviço encontrado em `services:` no Compose".into());
    }
    Ok(ComposeMetadata { services, ports })
}

fn parse_port_spec(spec: &str) -> Option<(Option<u16>, u16)> {
    let base = spec.split('/').next()?.trim();
    let parts: Vec<&str> = base.split(':').collect();
    match parts.as_slice() {
        [c] => {
            let cp = c.parse::<u16>().ok().filter(|&p| p > 0)?;
            Some((None, cp))
        }
        [h, c] => {
            let hp = h.parse::<u16>().ok().filter(|&p| p > 0)?;
            let cp = c.parse::<u16>().ok().filter(|&p| p > 0)?;
            Some((Some(hp), cp))
        }
        [_ip, h, c] => {
            let hp = h.parse::<u16>().ok().filter(|&p| p > 0)?;
            let cp = c.parse::<u16>().ok().filter(|&p| p > 0)?;
            Some((Some(hp), cp))
        }
        _ => None,
    }
}

/// Gera `cais.override.yml` conectando todos os serviços à rede privada do projeto (`cais-proj-{slug}`),
/// injetando `env_file` (sem segredos em argv), mounts de segredos multilinha e labels do Cais.
pub fn render_override_yaml(
    app_name: &str,
    project_net: &str,
    meta: &ComposeMetadata,
    has_env_file: bool,
    secret_mounts: &[(String, String)],
    attach_internal: bool,
) -> String {
    let mut out = String::from("services:\n");
    for svc in &meta.services {
        out.push_str(&format!("  {svc}:\n"));
        out.push_str("    labels:\n");
        out.push_str(&format!("      cais.app: \"{app_name}\"\n"));
        out.push_str(&format!("      cais.service: \"{svc}\"\n"));
        if has_env_file {
            out.push_str("    env_file:\n      - .cais.env\n");
        }
        if !secret_mounts.is_empty() {
            out.push_str("    volumes:\n");
            for (host_path, key) in secret_mounts {
                out.push_str(&format!("      - \"{host_path}:/run/secrets/{key}:ro\"\n"));
            }
        }
        out.push_str("    networks:\n");
        out.push_str("      - cais_project\n");
        if attach_internal {
            out.push_str("      - cais_internal\n");
        }
    }
    out.push_str("networks:\n");
    out.push_str("  cais_project:\n");
    out.push_str("    external: true\n");
    out.push_str(&format!("    name: {project_net}\n"));
    if attach_internal {
        out.push_str("  cais_internal:\n");
        out.push_str("    external: true\n");
        out.push_str(&format!("    name: {INTERNAL_NETWORK}\n"));
    }
    out
}

fn compose_dir(data_dir: &Path, app_name: &str) -> PathBuf {
    data_dir.join("compose").join(app_name)
}

fn find_compose_file(dir: &Path) -> Result<PathBuf, String> {
    for name in COMPOSE_CANDIDATES {
        let p = dir.join(name);
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
            return Ok(p);
        }
    }
    Err("nenhum arquivo docker-compose.yml ou compose.yml encontrado".into())
}

fn project_name(app_name: &str) -> String {
    format!("cais-{app_name}")
}

fn load_compose_metadata(ctx: &Ctx, app: &App) -> ComposeMetadata {
    if let Some(yaml) = app.compose_yaml.as_deref()
        && let Ok(meta) = extract_compose_metadata(yaml)
    {
        return meta;
    }
    let base_dir = compose_dir(&ctx.data_dir, &app.name);
    let repo_dir = base_dir.join("repo");
    let repo_work = match app.base_directory.as_deref().and_then(|s| crate::buildplan::safe_subpath(s).ok()) {
        Some(clean) if !clean.is_empty() => repo_dir.join(clean),
        _ => repo_dir,
    };
    for dir in [base_dir, repo_work] {
        if let Ok(path) = find_compose_file(&dir)
            && let Ok(raw) = std::fs::read_to_string(path)
            && let Ok(meta) = extract_compose_metadata(&raw)
        {
            return meta;
        }
    }
    ComposeMetadata { services: vec![], ports: vec![] }
}

async fn resolve_compose_upstream(
    ctx: &Ctx,
    app: &App,
    project_net: &str,
    meta: &ComposeMetadata,
) -> Option<(String, Option<String>)> {
    let proj = project_name(&app.name);
    let ids = docker_output(ctx, &["compose", "-p", &proj, "ps", "-q"]).await.ok()?;
    let first_id = ids.lines().map(str::trim).find(|l| !l.is_empty())?;
    let name = docker_output(ctx, &["inspect", "-f", "{{.Name}}", first_id])
        .await
        .ok()
        .map(|s| s.trim().trim_start_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| first_id.to_string());

    let prev_port = app.upstream.as_deref().and_then(|u| u.parse::<SocketAddr>().ok()).map(|a| a.port());
    let port = app.port.or_else(|| meta.ports.first().map(|p| p.2)).or(prev_port);
    let upstream = if let Some(p) = port {
        let ip = crate::deploy::container_network_ip(ctx, &name, project_net)
            .await
            .or(crate::deploy::container_network_ip(ctx, &name, INTERNAL_NETWORK).await);
        ip.ok()
            .map(|addr| SocketAddr::new(addr, p).to_string())
            .or_else(|| meta.ports.first().and_then(|(_, hp, _)| hp.map(|h| format!("127.0.0.1:{h}"))))
    } else {
        None
    };
    Some((name, upstream))
}

/// Faz deploy de stack Docker Compose (inline ou git), injeta env/secrets sem vazar no argv e registra upstream.
pub async fn deploy(
    ctx: &Ctx,
    dep: i64,
    app: &App,
    merged_env: &BTreeMap<String, String>,
    fence_token: i64,
    scrubber: &SecretScrubber,
    cancel: watch::Receiver<bool>,
) -> Result<(), String> {
    validate_name(&app.name)?;
    let slug = ctx.db.environment_project_slug(app.environment_id).unwrap_or_else(|_| "default".into());
    let project_net = project_network_name(&slug);
    ensure_network(ctx, &project_net).await?;
    ensure_network(ctx, INTERNAL_NETWORK).await?;

    let base_dir = compose_dir(&ctx.data_dir, &app.name);
    let _ = tokio::fs::remove_dir_all(&base_dir).await;
    tokio::fs::create_dir_all(&base_dir).await.map_err(|e| format!("falha criando pasta compose: {e}"))?;

    let compose_file = if let Some(yaml) = &app.compose_yaml {
        let target = base_dir.join("compose.yml");
        write_mode_file(&target, yaml.as_bytes(), 0o600).await?;
        target
    } else {
        let repo_dir = base_dir.join("repo");
        fetch_source(ctx, dep, app, &repo_dir, scrubber, cancel.clone()).await?;
        let git_dir = repo_dir.join(".git");
        if std::fs::symlink_metadata(&git_dir).is_ok() {
            let _ = tokio::fs::remove_dir_all(&git_dir).await;
        }
        let work_dir = match app.base_directory.as_deref() {
            Some(sub) => {
                let clean = crate::buildplan::safe_subpath(sub)?;
                if clean.is_empty() { repo_dir } else { repo_dir.join(clean) }
            }
            None => repo_dir,
        };
        find_compose_file(&work_dir)?
    };

    let raw_yaml = tokio::fs::read_to_string(&compose_file)
        .await
        .map_err(|e| format!("falha ao ler {}: {e}", compose_file.display()))?;
    let meta = extract_compose_metadata(&raw_yaml)?;
    let stack_dir = compose_file.parent().unwrap_or(&base_dir);

    let (single_env, secret_mounts) = crate::deploy::prepare_runtime_env(&ctx.data_dir, dep, merged_env).await?;
    let env_path = stack_dir.join(".cais.env");
    let has_env = !single_env.is_empty();
    if has_env {
        write_env_file(&env_path, &crate::deploy::env_file_content(&single_env)).await?;
    }

    let attach_internal = app.domain.is_some() || !ctx.db.app_domains(app.id).unwrap_or_default().is_empty();
    let override_yaml = render_override_yaml(&app.name, &project_net, &meta, has_env, &secret_mounts, attach_internal);
    let override_path = stack_dir.join("cais.override.yml");
    write_mode_file(&override_path, override_yaml.as_bytes(), 0o600).await?;

    let _ = ctx.db.set_deploy_stage(dep, "building");
    let proj = project_name(&app.name);
    let cf_str = compose_file.to_string_lossy().into_owned();
    let ov_str = override_path.to_string_lossy().into_owned();

    let mut args = vec!["compose".into(), "-p".into(), proj.clone(), "-f".into(), cf_str, "-f".into(), ov_str];
    if has_env {
        args.extend(["--env-file".into(), env_path.to_string_lossy().into_owned()]);
    }
    args.extend(["up".into(), "-d".into(), "--remove-orphans".into(), "--build".into()]);

    run(ctx, dep, &ctx.docker, &args, &[("DOCKER_BUILDKIT", "1")], scrubber, COMPOSE_TIMEOUT, Some(cancel.clone()))
        .await?;

    let _ = ctx.db.set_deploy_stage(dep, "starting");
    let Some((live_container, upstream)) = resolve_compose_upstream(ctx, app, &project_net, &meta).await else {
        return Err("stack Compose subiu sem nenhum container ativo".into());
    };

    if !ctx
        .db
        .set_app_live_fenced(app.id, &live_container, upstream.as_deref(), fence_token)
        .map_err(|e| e.to_string())?
    {
        return Err("deploy Compose superado por um deploy mais recente (fencing token expirado)".into());
    }
    let _ = ctx.db.set_deploy_stage(dep, "live_switched");

    // Se nenhuma porta foi configurada no app e há domínio, tenta registrar o 1º serviço com porta como fallback.
    if let Some(domain) = &app.domain
        && ctx.db.app_domains(app.id).unwrap_or_default().is_empty()
        && let Some((_, _, port)) = meta.ports.first()
    {
        let _ = ctx.db.upsert_app_domain(app.id, domain, true, None, None, false, Some(*port), true);
    }

    let _ = ctx.db.set_deploy_stage(dep, "cleaning");
    let mut seen_services = BTreeSet::new();
    for svc in &meta.services {
        seen_services.insert(svc.as_str());
    }
    ctx.db.log(dep, &format!("stack Compose ativa ({} serviço(s)): {live_container}", seen_services.len()));
    Ok(())
}

pub async fn control(ctx: &Ctx, app: &App, action: crate::deploy::ContainerAction) -> Result<Option<String>, String> {
    validate_name(&app.name)?;
    let proj = project_name(&app.name);
    let verb = match action {
        crate::deploy::ContainerAction::Start => "start",
        crate::deploy::ContainerAction::Stop => "stop",
        crate::deploy::ContainerAction::Restart => "restart",
    };
    docker_output(ctx, &["compose", "-p", &proj, verb]).await?;
    if matches!(action, crate::deploy::ContainerAction::Stop) {
        return Ok(None);
    }
    let slug = ctx.db.environment_project_slug(app.environment_id).unwrap_or_else(|_| "default".into());
    let project_net = project_network_name(&slug);
    let meta = load_compose_metadata(ctx, app);
    Ok(resolve_compose_upstream(ctx, app, &project_net, &meta).await.and_then(|(_, u)| u))
}

pub async fn destroy(ctx: &Ctx, dep: i64, app: &App, db: &Db) -> Result<(), String> {
    validate_name(&app.name)?;
    let proj = project_name(&app.name);
    let scrubber = crate::deploy::build_scrubber(app);
    let _ = run(
        ctx,
        dep,
        &ctx.docker,
        &["compose".into(), "-p".into(), proj, "down".into(), "--volumes".into(), "--remove-orphans".into()],
        &[],
        &scrubber,
        SHORT_TIMEOUT,
        None,
    )
    .await;
    let _ = tokio::fs::remove_dir_all(compose_dir(&ctx.data_dir, &app.name)).await;
    db.delete_app(app.id).map_err(|e| format!("erro de banco: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_services_ports_and_builds_override_without_inline_secrets() {
        let yaml = r#"
services:
  web:
    build: .
    ports:
      - "127.0.0.1:8080:3000"
      - "8443:8443/tcp"
  worker:
    image: alpine:3.20
"#;
        let meta = extract_compose_metadata(yaml).unwrap();
        assert_eq!(meta.services, ["web", "worker"]);
        assert_eq!(meta.ports, [("web".into(), Some(8080), 3000), ("web".into(), Some(8443), 8443)]);

        let ov = render_override_yaml(
            "minha-stack",
            &project_network_name("Meu Projeto!"),
            &meta,
            true,
            &[("/var/lib/cais/secrets/1/KEY".into(), "KEY".into())],
            true,
        );
        assert!(ov.contains("name: cais-proj-meu-projeto"));
        assert!(ov.contains("env_file:\n      - .cais.env"));
        assert!(ov.contains("/var/lib/cais/secrets/1/KEY:/run/secrets/KEY:ro"));
        assert!(ov.contains("cais_internal"));
    }

    #[test]
    fn rejects_empty_or_invalid_service_names() {
        assert!(extract_compose_metadata("").is_err());
        assert!(extract_compose_metadata("services:\n  bad name:\n    image: nginx\n").is_err());
        assert!(extract_compose_metadata("volumes:\n  data:\n").is_err());
    }

    #[tokio::test]
    async fn control_preserves_upstream_from_compose_yaml_and_saved_file_when_app_port_none() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("cais-compose-ctrl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake_docker = dir.join("docker");
        std::fs::write(
            &fake_docker,
            "#!/bin/sh\nif [ \"$1\" = \"compose\" ]; then\n  case \"$*\" in\n    *\" ps -q\"*) echo cid-1 ;;\n  esac\n  exit 0\nfi\nif [ \"$1\" = \"inspect\" ]; then\n  case \"$3\" in\n    *NetworkSettings*) echo 172.20.0.10 ;;\n    *) echo /cais-web-1 ;;\n  esac\n  exit 0\nfi\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_docker, std::fs::Permissions::from_mode(0o755)).unwrap();

        let db = Db::open(":memory:").unwrap();
        let (mut ctx, _tx) = crate::deploy::test_ctx(db, dir.clone());
        ctx.docker = fake_docker.to_string_lossy().into_owned();

        // Caso 1: inline compose_yaml com app.port = None após Start
        let mut app_inline = ctx
            .db
            .upsert_app(&crate::db::AppSpec {
                name: "stack-inline",
                source_kind: "compose",
                source: "compose",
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
                health_timeout_secs: 30,
                health_status_max: 399,
                drain_secs: 0,
                memory_mb: None,
                cpus: None,
                pids_limit: 256,
            })
            .unwrap();
        app_inline.compose_yaml =
            Some("services:\n  web:\n    image: nginx\n    ports:\n      - \"8080:3000\"\n".into());
        let up1 = control(&ctx, &app_inline, crate::deploy::ContainerAction::Start).await.unwrap();
        assert_eq!(up1.as_deref(), Some("172.20.0.10:3000"));

        // Caso 2: git compose salvo em compose/{name}/repo/{base_directory}
        let mut app_git = ctx
            .db
            .upsert_app(&crate::db::AppSpec {
                name: "stack-git",
                source_kind: "compose",
                source: "https://example.com/repo.git",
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
                health_timeout_secs: 30,
                health_status_max: 399,
                drain_secs: 0,
                memory_mb: None,
                cpus: None,
                pids_limit: 256,
            })
            .unwrap();
        app_git.base_directory = Some("infra".into());
        let saved_dir = compose_dir(&dir, "stack-git").join("repo").join("infra");
        std::fs::create_dir_all(&saved_dir).unwrap();
        std::fs::write(
            saved_dir.join("docker-compose.yml"),
            "services:\n  api:\n    image: node:20\n    ports:\n      - \"4000\"\n",
        )
        .unwrap();
        let up2 = control(&ctx, &app_git, crate::deploy::ContainerAction::Restart).await.unwrap();
        assert_eq!(up2.as_deref(), Some("172.20.0.10:4000"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
