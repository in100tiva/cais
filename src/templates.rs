//! Catálogo embutido de templates 1-clique com expansão segura de segredos e wires.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const CATALOG_JSON: &str = include_str!("../templates/catalog.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateSpec {
    pub slug: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub image: Option<String>,
    pub compose_yaml: Option<String>,
    pub port: Option<u16>,
    pub volumes: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub wires: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct TemplateParams<'a> {
    pub app_name: &'a str,
    pub domain: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenderedTemplate {
    pub slug: String,
    pub name: String,
    pub image: Option<String>,
    pub compose_yaml: Option<String>,
    pub port: Option<u16>,
    pub volumes: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub wires: BTreeMap<String, String>,
}

static CATALOG: OnceLock<Vec<TemplateSpec>> = OnceLock::new();

pub fn catalog() -> &'static [TemplateSpec] {
    CATALOG.get_or_init(|| {
        serde_json::from_str(CATALOG_JSON).unwrap_or_else(|e| panic!("templates/catalog.json inválido: {e}"))
    })
}

pub fn find(slug: &str) -> Option<&'static TemplateSpec> {
    catalog().iter().find(|t| t.slug == slug)
}

pub fn render_template(slug: &str, params: &TemplateParams<'_>) -> Result<RenderedTemplate, String> {
    let spec = find(slug).ok_or_else(|| format!("template '{slug}' não encontrado"))?;
    let app_name = params.app_name.trim();
    if app_name.is_empty() || !app_name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        return Err("app_name inválido para template".to_string());
    }
    let domain = params.domain.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("localhost");

    let mut env = BTreeMap::new();
    for (k, raw_v) in &spec.env {
        let rendered = expand_placeholders(raw_v, app_name, domain, &env)?;
        env.insert(k.clone(), rendered);
    }

    let compose_yaml = match &spec.compose_yaml {
        Some(yaml) => Some(expand_placeholders(yaml, app_name, domain, &env)?),
        None => None,
    };

    let mut wires = BTreeMap::new();
    for (k, raw_v) in &spec.wires {
        wires.insert(k.clone(), expand_placeholders(raw_v, app_name, domain, &env)?);
    }

    Ok(RenderedTemplate {
        slug: spec.slug.clone(),
        name: spec.name.clone(),
        image: spec.image.clone(),
        compose_yaml,
        port: spec.port,
        volumes: spec.volumes.clone(),
        env,
        wires,
    })
}

fn expand_placeholders(
    input: &str,
    app_name: &str,
    domain: &str,
    env: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut out = input.replace("{{APP_NAME}}", app_name).replace("{{DOMAIN}}", domain);
    while out.contains("{{SECRET_HEX_32}}") {
        let secret = random_hex_32()?;
        out = out.replacen("{{SECRET_HEX_32}}", &secret, 1);
    }
    while out.contains("{{SECRET_BASE64_32}}") {
        let secret = random_b64_32()?;
        out = out.replacen("{{SECRET_BASE64_32}}", &secret, 1);
    }
    for (k, v) in env {
        let token = format!("{{{{ENV:{k}}}}}");
        if out.contains(&token) {
            out = out.replace(&token, v);
        }
    }
    Ok(out)
}

fn random_hex_32() -> Result<String, String> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn random_b64_32() -> Result<String, String> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
    Ok(STANDARD.encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_contains_all_10_curated_templates() {
        let list = catalog();
        assert_eq!(list.len(), 10);
        for slug in [
            "postgres-pgvector",
            "redis",
            "n8n",
            "evolution-api",
            "pocketbase",
            "keyhybrid",
            "umami",
            "seaweedfs",
            "ntfy",
            "supabase-minimal",
        ] {
            let t = find(slug).unwrap_or_else(|| panic!("faltando template {slug}"));
            assert!(!t.name.is_empty() && !t.description.is_empty());
            assert!(t.image.is_some() || t.compose_yaml.is_some(), "{slug}");
        }
    }

    #[test]
    fn render_template_expands_unique_secrets_domain_and_wires() {
        let params = TemplateParams { app_name: "meu-pg", domain: Some("pg.exemplo.com") };
        let r1 = render_template("postgres-pgvector", &params).unwrap();
        let r2 = render_template("postgres-pgvector", &params).unwrap();

        let p1 = r1.env.get("POSTGRES_PASSWORD").unwrap();
        let p2 = r2.env.get("POSTGRES_PASSWORD").unwrap();
        assert_eq!(p1.len(), 64);
        assert_ne!(p1, p2);
        assert!(!p1.contains("{{"));

        let wire = r1.wires.get("DATABASE_URL").unwrap();
        assert_eq!(wire, &format!("postgres://postgres:{p1}@meu-pg:5432/app"));

        let supa =
            render_template("supabase-minimal", &TemplateParams { app_name: "supa", domain: Some("supa.local") })
                .unwrap();
        assert!(supa.compose_yaml.as_deref().unwrap().contains("https://supa.local"));
        assert!(!supa.env.get("JWT_SECRET").unwrap().contains("{{"));
        assert!(render_template("inexistente", &params).is_err());
    }
}
