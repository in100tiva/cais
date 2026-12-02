//! Integração GitHub App: Manifest Flow (2 cliques), tokens de instalação efêmeros (`ghs_`),
//! commit status checks e comentários idempotentes de PR preview.

use crate::jwt_ring::sign_rs256_jwt;
use crate::vault::SecretString;
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const GH_API_BASE: &str = "https://api.github.com";
pub const PR_COMMENT_MARKER: &str = "<!-- cais-preview -->";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubAppCredentials {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub pem: String,
    pub webhook_secret: String,
    pub client_id: String,
    pub client_secret: String,
    pub html_url: String,
}

/// Manifest do GitHub App. O GitHub não aceita `webhook_secret` aqui: ele gera o secret e o devolve na conversão.
pub fn manifest_json(app_name: &str, base_url: &str) -> serde_json::Value {
    let base = base_url.trim_end_matches('/');
    json!({
        "name": app_name,
        "url": base,
        "hook_attributes": {
            "url": format!("{base}/hooks/github"),
            "active": true,
        },
        "redirect_url": format!("{base}/api/integrations/github/callback"),
        "callback_urls": [format!("{base}/api/integrations/github/callback")],
        "public": false,
        "default_permissions": {
            "contents": "read",
            "metadata": "read",
            "pull_requests": "write",
            "statuses": "write"
        },
        "default_events": ["push", "pull_request"],
    })
}

pub fn manifest_auto_submit_html(state: &str, manifest: &serde_json::Value) -> String {
    let manifest_str = html_escape(&manifest.to_string());
    let state_esc = url_escape(state);
    format!(
        "<!doctype html><html><body onload=\"document.forms[0].submit()\">\
         <form method=\"post\" action=\"https://github.com/settings/apps/new?state={state_esc}\">\
         <input type=\"hidden\" name=\"manifest\" value=\"{manifest_str}\"/>\
         <noscript><button type=\"submit\">Continuar no GitHub</button></noscript>\
         </form></body></html>"
    )
}

/// Troca o `code` temporário do Manifest Flow pelas credenciais do GitHub App (SEM header `Authorization`).
pub async fn exchange_manifest_code(code: &str, api_base: Option<&str>) -> Result<GithubAppCredentials, String> {
    let code = code.trim();
    if code.is_empty() || !code.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
        return Err("código do GitHub App Manifest inválido".to_string());
    }
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let url = format!("{base}/app-manifests/{code}/conversions");

    let resp = shared_client()?
        .post(&url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais")
        .send()
        .await
        .map_err(|e| format!("erro ao converter GitHub App Manifest: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = text.chars().take(300).collect();
        return Err(format!("GitHub manifest conversion retornou {status}: {snippet}"));
    }
    let raw: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("JSON inválido do GitHub: {e}"))?;
    Ok(GithubAppCredentials {
        id: raw["id"].as_i64().ok_or("manifest sem id")?,
        slug: raw["slug"].as_str().unwrap_or_default().to_string(),
        name: raw["name"].as_str().unwrap_or_default().to_string(),
        pem: raw["pem"].as_str().ok_or("manifest sem pem")?.to_string(),
        webhook_secret: raw["webhook_secret"].as_str().unwrap_or_default().to_string(),
        client_id: raw["client_id"].as_str().unwrap_or_default().to_string(),
        client_secret: raw["client_secret"].as_str().unwrap_or_default().to_string(),
        html_url: raw["html_url"].as_str().unwrap_or_default().to_string(),
    })
}

/// Emite um Installation Access Token (`ghs_...`, validade 1h) apenas em memória via `SecretString`.
pub async fn create_installation_token(
    app_id: i64,
    pem: &str,
    installation_id: i64,
    api_base: Option<&str>,
) -> Result<(SecretString, String), String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let jwt = sign_rs256_jwt(pem, &app_id.to_string(), now, 540)?;
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let url = format!("{base}/app/installations/{installation_id}/access_tokens");

    let resp = shared_client()?
        .post(&url)
        .bearer_auth(&jwt)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais")
        .send()
        .await
        .map_err(|e| format!("erro ao gerar token de instalação GitHub: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = text.chars().take(300).collect();
        return Err(format!("GitHub access_tokens retornou {status}: {snippet}"));
    }
    let val: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("JSON inválido do GitHub: {e}"))?;
    let tok = val["token"].as_str().ok_or("resposta sem token")?.to_string();
    let exp = val["expires_at"].as_str().unwrap_or_default().to_string();
    Ok((SecretString::new(tok), exp))
}

#[allow(clippy::too_many_arguments)]
pub async fn post_commit_status(
    token: &str,
    repo: &str,
    sha: &str,
    state: &str,
    target_url: Option<&str>,
    description: &str,
    context: &str,
    api_base: Option<&str>,
) -> Result<(), String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let url = format!("{base}/repos/{repo}/statuses/{sha}");
    let mut body = json!({
        "state": state,
        "description": description.chars().take(140).collect::<String>(),
        "context": context,
    });
    if let Some(u) = target_url {
        body["target_url"] = json!(u);
    }
    gh_json::<serde_json::Value>(Method::POST, &url, token, Some(body)).await?;
    Ok(())
}

/// Atualiza comentário existente marcado por `<!-- cais-preview -->` ou cria um novo no PR.
pub async fn upsert_pr_comment(
    token: &str,
    repo: &str,
    pr_number: u64,
    body: &str,
    api_base: Option<&str>,
) -> Result<(), String> {
    let base = api_base.unwrap_or(GH_API_BASE).trim_end_matches('/');
    let marked =
        if body.contains(PR_COMMENT_MARKER) { body.to_string() } else { format!("{PR_COMMENT_MARKER}\n{body}") };

    let list_url = format!("{base}/repos/{repo}/issues/{pr_number}/comments?per_page=100");
    let comments: Vec<serde_json::Value> = gh_json(Method::GET, &list_url, token, None).await?;
    if let Some(existing_id) = comments
        .iter()
        .find(|c| c["body"].as_str().is_some_and(|b| b.contains(PR_COMMENT_MARKER)))
        .and_then(|c| c["id"].as_i64())
    {
        let patch_url = format!("{base}/repos/{repo}/issues/comments/{existing_id}");
        gh_json::<serde_json::Value>(Method::PATCH, &patch_url, token, Some(json!({ "body": marked }))).await?;
    } else {
        gh_json::<serde_json::Value>(Method::POST, &list_url, token, Some(json!({ "body": marked }))).await?;
    }
    Ok(())
}

async fn gh_json<T: for<'de> Deserialize<'de>>(
    method: Method,
    url: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> Result<T, String> {
    let mut req = shared_client()?
        .request(method, url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais");
    if let Some(payload) = body {
        req = req.json(&payload);
    }
    let resp = req.send().await.map_err(|e| format!("erro GitHub API: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = text.chars().take(300).collect();
        return Err(format!("GitHub API retornou {status}: {snippet}"));
    }
    serde_json::from_str(&text).map_err(|e| format!("JSON GitHub inválido: {e}"))
}

fn shared_client() -> Result<Client, String> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
            Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| format!("erro ao criar cliente HTTP GitHub: {e}"))
        })
        .clone()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")
}

fn url_escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn manifest_and_html_escape_are_well_formed() {
        let m = manifest_json("cais-prod", "https://cais.exemplo.com/");
        assert_eq!(m["hook_attributes"]["url"], "https://cais.exemplo.com/hooks/github");
        let html = manifest_auto_submit_html("st&1", &m);
        assert!(html.contains("https://github.com/settings/apps/new?state=st%261"));
        assert!(m.get("webhook_secret").is_none(), "GitHub recusa o manifest com webhook_secret");
    }

    #[tokio::test]
    async fn exchange_manifest_has_no_auth_header_and_upsert_comment_patches_marker() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let cl: usize = head
                        .lines()
                        .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")))
                        .and_then(|(_, v)| v.trim().parse().ok())
                        .unwrap_or(0);
                    while buf.len() < head_end + cl {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }

                    let resp = if path == "/app-manifests/code-1/conversions" {
                        assert!(!head.to_ascii_lowercase().contains("authorization:"));
                        json!({
                            "id": 99,
                            "slug": "cais-app",
                            "name": "Cais App",
                            "pem": "PEM",
                            "webhook_secret": "wh",
                            "client_id": "cid",
                            "client_secret": "csec",
                            "html_url": "https://github.com/apps/cais-app"
                        })
                        .to_string()
                    } else if method == "GET" && path.contains("/issues/42/comments") {
                        json!([{ "id": 777, "body": format!("{PR_COMMENT_MARKER}\nold") }]).to_string()
                    } else if method == "PATCH" && path == "/repos/org/repo/issues/comments/777" {
                        json!({ "id": 777 }).to_string()
                    } else {
                        json!({ "ok": true }).to_string()
                    };
                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", resp.len());
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let base = format!("http://{addr}");
        let creds = exchange_manifest_code("code-1", Some(&base)).await.unwrap();
        assert_eq!(creds.id, 99);
        upsert_pr_comment("ghs_tok", "org/repo", 42, "Preview: https://pr-42.app.test", Some(&base)).await.unwrap();
    }
}
