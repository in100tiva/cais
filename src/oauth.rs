//! Cliente OAuth2 + PKCE S256 para autenticação social via GitHub e Google.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Provedor de identidade OAuth2 suportado pelo Cais.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Github,
    Google,
}

impl Provider {
    /// Faz o parsing case-insensitive do identificador do provedor (`"github"` ou `"google"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "github" => Ok(Self::Github),
            "google" => Ok(Self::Google),
            other => Err(format!("provedor OAuth inválido: '{other}' (use github ou google)")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Google => "google",
        }
    }

    pub const fn default_scope(self) -> &'static str {
        match self {
            Self::Github => "read:user user:email",
            Self::Google => "openid email profile",
        }
    }
}

/// Endpoints OAuth2/OIDC configuráveis (defaults oficiais com suporte a override em testes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthEndpoints {
    pub auth_url: String,
    pub token_url: String,
    pub user_url: String,
    pub emails_url: Option<String>,
}

impl OAuthEndpoints {
    /// Retorna os endpoints oficiais de produção do provedor escolhido.
    pub fn defaults(provider: Provider) -> Self {
        match provider {
            Provider::Github => Self {
                auth_url: "https://github.com/login/oauth/authorize".to_string(),
                token_url: "https://github.com/login/oauth/access_token".to_string(),
                user_url: "https://api.github.com/user".to_string(),
                emails_url: Some("https://api.github.com/user/emails".to_string()),
            },
            Provider::Google => Self {
                auth_url: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
                token_url: "https://oauth2.googleapis.com/token".to_string(),
                user_url: "https://openidconnect.googleapis.com/v1/userinfo".to_string(),
                emails_url: None,
            },
        }
    }
}

/// Perfil normalizado retornado após troca do código OAuth e validação estrita de e-mail verificado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthProfile {
    pub provider: Provider,
    pub provider_user_id: String,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub email_verified: bool,
}

/// Gera par PKCE `(code_verifier, code_challenge)` usando 32 bytes aleatórios e método `S256`.
pub fn generate_pkce_pair() -> Result<(String, String), String> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let challenge = pkce_challenge_s256(&verifier);
    Ok((verifier, challenge))
}

/// Deriva o `code_challenge` `S256` a partir de um `code_verifier`.
pub fn pkce_challenge_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Monta a URL de autorização OAuth2 + PKCE (`S256`) pronta para redirecionar o navegador.
pub fn build_authorize_url(
    provider: Provider,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    override_auth_url: Option<&str>,
) -> String {
    let base = override_auth_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| OAuthEndpoints::defaults(provider).auth_url);
    let sep = if base.contains('?') { '&' } else { '?' };
    let params = [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("state", state),
        ("code_challenge", code_challenge),
        ("code_challenge_method", "S256"),
        ("scope", provider.default_scope()),
    ];
    let query: String = params.iter().map(|(k, v)| format!("{k}={}", pct_encode(v))).collect::<Vec<_>>().join("&");
    format!("{base}{sep}{query}")
}

/// Troca `code` por `access_token` (com `code_verifier` PKCE) e busca o perfil com e-mail verificado.
#[allow(clippy::too_many_arguments)]
pub async fn exchange_and_fetch_profile(
    client: &reqwest::Client,
    provider: Provider,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    endpoints_override: Option<&OAuthEndpoints>,
) -> Result<OAuthProfile, String> {
    let defaults = OAuthEndpoints::defaults(provider);
    let ep = endpoints_override.unwrap_or(&defaults);

    let access_token =
        exchange_code_for_token(client, &ep.token_url, client_id, client_secret, code, redirect_uri, code_verifier)
            .await?;

    match provider {
        Provider::Github => fetch_github_profile(client, ep, &access_token).await,
        Provider::Google => fetch_google_profile(client, ep, &access_token).await,
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn exchange_code_for_token(
    client: &reqwest::Client,
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<String, String> {
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
    ];
    let resp = client
        .post(token_url)
        .header("Accept", "application/json")
        .header("User-Agent", "cais-paas")
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("falha ao conectar ao endpoint de token OAuth: {e}"))?;

    let status = resp.status();
    let body = resp.text().await.map_err(|e| format!("falha ao ler resposta do token OAuth: {e}"))?;
    let parsed: TokenResponse = serde_json::from_str(&body)
        .map_err(|e| format!("resposta de token OAuth inválida (HTTP {}): {e}", status.as_u16()))?;

    if !status.is_success() || parsed.error.is_some() {
        let code_err = parsed.error.as_deref().unwrap_or("token_error");
        let desc = parsed.error_description.as_deref().unwrap_or("");
        return Err(format!("falha na troca do código OAuth ({code_err}): {desc}").trim().to_string());
    }

    parsed
        .access_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "provedor OAuth não retornou access_token".to_string())
}

#[derive(Deserialize)]
struct GithubUser {
    id: serde_json::Value,
    login: Option<String>,
    name: Option<String>,
    avatar_url: Option<String>,
}

#[derive(Deserialize)]
struct GithubEmail {
    email: String,
    #[serde(default)]
    primary: bool,
    #[serde(default)]
    verified: bool,
}

async fn fetch_github_profile(
    client: &reqwest::Client,
    ep: &OAuthEndpoints,
    access_token: &str,
) -> Result<OAuthProfile, String> {
    let user_resp = client
        .get(&ep.user_url)
        .bearer_auth(access_token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais-paas")
        .send()
        .await
        .map_err(|e| format!("falha ao consultar usuário GitHub: {e}"))?;
    if !user_resp.status().is_success() {
        return Err(format!("GitHub /user retornou HTTP {}", user_resp.status().as_u16()));
    }
    let gh_user: GithubUser = user_resp.json().await.map_err(|e| format!("JSON inválido em GitHub /user: {e}"))?;
    let provider_user_id = match &gh_user.id {
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s.trim().to_string(),
        _ => String::new(),
    };
    if provider_user_id.is_empty() {
        return Err("GitHub /user sem id válido".to_string());
    }

    let emails_url = ep.emails_url.as_deref().unwrap_or("https://api.github.com/user/emails");
    let emails_resp = client
        .get(emails_url)
        .bearer_auth(access_token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "cais-paas")
        .send()
        .await
        .map_err(|e| format!("falha ao consultar e-mails GitHub: {e}"))?;
    if !emails_resp.status().is_success() {
        return Err(format!("GitHub /user/emails retornou HTTP {}", emails_resp.status().as_u16()));
    }
    let emails: Vec<GithubEmail> =
        emails_resp.json().await.map_err(|e| format!("JSON inválido em GitHub /user/emails: {e}"))?;

    let chosen = emails
        .iter()
        .find(|e| e.verified && e.primary && !e.email.trim().is_empty())
        .or_else(|| emails.iter().find(|e| e.verified && !e.email.trim().is_empty()))
        .ok_or_else(|| "unverified_email: nenhum e-mail verificado encontrado na conta GitHub".to_string())?;

    let email = chosen.email.trim().to_ascii_lowercase();
    let name = first_non_empty([gh_user.name.as_deref(), gh_user.login.as_deref(), email.split('@').next()]);
    let avatar_url = gh_user.avatar_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    Ok(OAuthProfile { provider: Provider::Github, provider_user_id, email, name, avatar_url, email_verified: true })
}

#[derive(Deserialize)]
struct GoogleUserInfo {
    sub: Option<String>,
    email: Option<String>,
    email_verified: Option<bool>,
    name: Option<String>,
    picture: Option<String>,
}

async fn fetch_google_profile(
    client: &reqwest::Client,
    ep: &OAuthEndpoints,
    access_token: &str,
) -> Result<OAuthProfile, String> {
    let resp = client
        .get(&ep.user_url)
        .bearer_auth(access_token)
        .header("User-Agent", "cais-paas")
        .send()
        .await
        .map_err(|e| format!("falha ao consultar userinfo Google: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Google userinfo retornou HTTP {}", resp.status().as_u16()));
    }
    let info: GoogleUserInfo = resp.json().await.map_err(|e| format!("JSON inválido em Google userinfo: {e}"))?;

    let sub = info
        .sub
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Google userinfo sem identificador sub".to_string())?;
    if info.email_verified != Some(true) {
        return Err("unverified_email: e-mail da conta Google não está verificado".to_string());
    }
    let email = info
        .email
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Google userinfo sem e-mail".to_string())?;

    let name = first_non_empty([info.name.as_deref(), email.split('@').next()]);
    let avatar_url = info.picture.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    Ok(OAuthProfile {
        provider: Provider::Google,
        provider_user_id: sub,
        email,
        name,
        avatar_url,
        email_verified: true,
    })
}

fn first_non_empty<'a>(candidates: impl IntoIterator<Item = Option<&'a str>>) -> String {
    candidates.into_iter().flatten().map(str::trim).find(|s| !s.is_empty()).unwrap_or("Usuário").to_string()
}

fn pct_encode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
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
    use axum::extract::{Form, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[test]
    fn provider_parse_pkce_s256_and_authorize_url_work() {
        assert_eq!(Provider::parse("github").unwrap(), Provider::Github);
        assert_eq!(Provider::parse("GOOGLE").unwrap(), Provider::Google);
        assert!(Provider::parse("gitlab").is_err());

        let (verifier, challenge) = generate_pkce_pair().unwrap();
        assert_eq!(verifier.len(), 43);
        assert_eq!(challenge, pkce_challenge_s256(&verifier));
        assert!(!challenge.contains('='));

        let gh_url = build_authorize_url(
            Provider::Github,
            "gh-cid",
            "https://cais.local/api/auth/oauth/github/callback",
            "st-1",
            &challenge,
            None,
        );
        assert!(gh_url.starts_with("https://github.com/login/oauth/authorize?"));
        assert!(gh_url.contains("client_id=gh-cid"));
        assert!(gh_url.contains("code_challenge_method=S256"));
        assert!(gh_url.contains("scope=read%3Auser%20user%3Aemail"));

        let g_url = build_authorize_url(
            Provider::Google,
            "g-cid",
            "https://cais.local/api/auth/oauth/google/callback",
            "st-2",
            &challenge,
            Some("http://127.0.0.1:9999/auth"),
        );
        assert!(g_url.starts_with("http://127.0.0.1:9999/auth?"));
        assert!(g_url.contains("scope=openid%20email%20profile"));
    }

    #[derive(Clone)]
    struct MockCfg {
        gh_emails: Value,
        google_userinfo: Value,
        last_verifier: Arc<Mutex<Option<String>>>,
    }

    async fn spawn_mock_oauth(cfg: MockCfg) -> String {
        let app = Router::new()
            .route(
                "/token",
                post(|State(st): State<MockCfg>, Form(form): Form<HashMap<String, String>>| async move {
                    *st.last_verifier.lock().unwrap() = form.get("code_verifier").cloned();
                    if form.get("code").map(String::as_str) != Some("valid-code") {
                        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "bad_verification_code" })));
                    }
                    (StatusCode::OK, Json(json!({ "access_token": "tok-mock-123", "token_type": "bearer" })))
                }),
            )
            .route(
                "/gh/user",
                get(|headers: HeaderMap| async move {
                    assert_eq!(headers.get("authorization").and_then(|v| v.to_str().ok()), Some("Bearer tok-mock-123"));
                    Json(json!({
                        "id": 987654,
                        "login": "octodev",
                        "name": "Octo Dev",
                        "avatar_url": "https://avatars.example.com/octo.png"
                    }))
                }),
            )
            .route("/gh/emails", get(|State(st): State<MockCfg>| async move { Json(st.gh_emails.clone()) }))
            .route("/google/userinfo", get(|State(st): State<MockCfg>| async move { Json(st.google_userinfo.clone()) }))
            .with_state(cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn test_http_client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    #[tokio::test]
    async fn github_verified_picks_primary_and_rejects_unverified() {
        let last_verifier = Arc::new(Mutex::new(None));
        let base = spawn_mock_oauth(MockCfg {
            gh_emails: json!([
                { "email": "unverified@example.com", "primary": true, "verified": false },
                { "email": "sec@example.com", "primary": false, "verified": true },
                { "email": "Dev@Example.COM", "primary": true, "verified": true }
            ]),
            google_userinfo: json!({}),
            last_verifier: last_verifier.clone(),
        })
        .await;

        let ep = OAuthEndpoints {
            auth_url: format!("{base}/auth"),
            token_url: format!("{base}/token"),
            user_url: format!("{base}/gh/user"),
            emails_url: Some(format!("{base}/gh/emails")),
        };
        let (verifier, _) = generate_pkce_pair().unwrap();
        let client = test_http_client();

        let prof = exchange_and_fetch_profile(
            &client,
            Provider::Github,
            "cid",
            "csec",
            "valid-code",
            "https://cais.local/cb",
            &verifier,
            Some(&ep),
        )
        .await
        .unwrap();

        assert_eq!(last_verifier.lock().unwrap().as_deref(), Some(verifier.as_str()));
        assert_eq!(prof.provider, Provider::Github);
        assert_eq!(prof.provider_user_id, "987654");
        assert_eq!(prof.email, "dev@example.com");
        assert_eq!(prof.name, "Octo Dev");
        assert_eq!(prof.avatar_url.as_deref(), Some("https://avatars.example.com/octo.png"));
        assert!(prof.email_verified);

        // Sem nenhum e-mail verificado -> erro obrigatório.
        let base_unv = spawn_mock_oauth(MockCfg {
            gh_emails: json!([{ "email": "x@example.com", "primary": true, "verified": false }]),
            google_userinfo: json!({}),
            last_verifier: Arc::new(Mutex::new(None)),
        })
        .await;
        let ep_unv = OAuthEndpoints {
            auth_url: format!("{base_unv}/auth"),
            token_url: format!("{base_unv}/token"),
            user_url: format!("{base_unv}/gh/user"),
            emails_url: Some(format!("{base_unv}/gh/emails")),
        };
        let err = exchange_and_fetch_profile(
            &client,
            Provider::Github,
            "cid",
            "csec",
            "valid-code",
            "https://cais.local/cb",
            &verifier,
            Some(&ep_unv),
        )
        .await
        .unwrap_err();
        assert!(err.contains("unverified_email"), "{err}");
    }

    #[tokio::test]
    async fn google_verified_succeeds_and_unverified_is_rejected() {
        let client = test_http_client();
        let (verifier, _) = generate_pkce_pair().unwrap();

        let base_ok = spawn_mock_oauth(MockCfg {
            gh_emails: json!([]),
            google_userinfo: json!({
                "sub": "google-sub-42",
                "email": "Ana@Empresa.com",
                "email_verified": true,
                "name": "Ana Silva",
                "picture": "https://lh3.example.com/ana.jpg"
            }),
            last_verifier: Arc::new(Mutex::new(None)),
        })
        .await;
        let ep_ok = OAuthEndpoints {
            auth_url: format!("{base_ok}/auth"),
            token_url: format!("{base_ok}/token"),
            user_url: format!("{base_ok}/google/userinfo"),
            emails_url: None,
        };
        let prof = exchange_and_fetch_profile(
            &client,
            Provider::Google,
            "gcid",
            "gcsec",
            "valid-code",
            "https://cais.local/cb",
            &verifier,
            Some(&ep_ok),
        )
        .await
        .unwrap();
        assert_eq!(prof.provider, Provider::Google);
        assert_eq!(prof.provider_user_id, "google-sub-42");
        assert_eq!(prof.email, "ana@empresa.com");
        assert_eq!(prof.name, "Ana Silva");
        assert_eq!(prof.avatar_url.as_deref(), Some("https://lh3.example.com/ana.jpg"));
        assert!(prof.email_verified);

        let base_unv = spawn_mock_oauth(MockCfg {
            gh_emails: json!([]),
            google_userinfo: json!({
                "sub": "google-sub-43",
                "email": "fake@empresa.com",
                "email_verified": false,
                "name": "Fake"
            }),
            last_verifier: Arc::new(Mutex::new(None)),
        })
        .await;
        let ep_unv = OAuthEndpoints {
            auth_url: format!("{base_unv}/auth"),
            token_url: format!("{base_unv}/token"),
            user_url: format!("{base_unv}/google/userinfo"),
            emails_url: None,
        };
        let err = exchange_and_fetch_profile(
            &client,
            Provider::Google,
            "gcid",
            "gcsec",
            "valid-code",
            "https://cais.local/cb",
            &verifier,
            Some(&ep_unv),
        )
        .await
        .unwrap_err();
        assert!(err.contains("unverified_email"), "{err}");
    }
}
