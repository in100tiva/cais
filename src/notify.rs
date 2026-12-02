//! Despacho de notificações (Telegram, Discord, Slack, ntfy, Resend, SMTP, Webhook HMAC) + anti-flood.

use crate::hook::hmac_sha256;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelKind {
    Telegram,
    Discord,
    Slack,
    Ntfy,
    Resend,
    Smtp,
    Webhook,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotifyEvent {
    pub kind: String,
    pub title: String,
    pub body: String,
    pub app: Option<String>,
    pub severity: String,
    pub timestamp: u64,
}

#[derive(Clone)]
pub struct NotifyThrottle {
    cooldown: Duration,
    seen: Arc<Mutex<HashMap<String, Instant>>>,
}

impl NotifyThrottle {
    pub fn new(cooldown: Duration) -> Self {
        Self { cooldown, seen: Arc::new(Mutex::new(HashMap::new())) }
    }

    pub fn should_send(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 512 {
            guard.retain(|_, ts| now.duration_since(*ts) < self.cooldown);
        }
        if let Some(prev) = guard.get(key)
            && now.duration_since(*prev) < self.cooldown
        {
            return false;
        }
        guard.insert(key.to_string(), now);
        true
    }
}

pub async fn send_notification(kind: ChannelKind, config_json: &str, event: &NotifyEvent) -> Result<(), String> {
    let cfg: serde_json::Value =
        serde_json::from_str(config_json).map_err(|e| format!("config JSON de notificação inválida: {e}"))?;
    let client = http_client()?;
    let text = format_message(event);

    match kind {
        ChannelKind::Telegram => {
            let token = req_str(&cfg, "bot_token")?;
            let chat_id = req_str(&cfg, "chat_id")?;
            let base = cfg
                .get("api_base")
                .and_then(|v| v.as_str())
                .unwrap_or("https://api.telegram.org")
                .trim_end_matches('/');
            let url = format!("{base}/bot{token}/sendMessage");
            post_json(&client, &url, &json!({ "chat_id": chat_id, "text": text }), None).await
        }
        ChannelKind::Discord => {
            let url = req_str(&cfg, "webhook_url")?;
            post_json(&client, url, &json!({ "content": text }), None).await
        }
        ChannelKind::Slack => {
            let url = req_str(&cfg, "webhook_url")?;
            post_json(&client, url, &json!({ "text": text }), None).await
        }
        ChannelKind::Ntfy => {
            let url = req_str(&cfg, "url").or_else(|_| req_str(&cfg, "topic_url"))?;
            let mut req = client.post(url).header("Title", event.title.replace(['\r', '\n'], " "));
            let prio = match event.severity.as_str() {
                "critical" | "error" => "urgent",
                "warning" => "high",
                _ => "default",
            };
            req = req.header("Priority", prio);
            if let Some(tok) = cfg.get("token").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                req = req.bearer_auth(tok);
            }
            let resp = req.body(text).send().await.map_err(|e| format!("ntfy falhou: {e}"))?;
            check_status(resp, "ntfy").await
        }
        ChannelKind::Resend => {
            let api_key = req_str(&cfg, "api_key")?;
            let from = req_str(&cfg, "from")?;
            let to = req_str(&cfg, "to")?;
            let base =
                cfg.get("api_base").and_then(|v| v.as_str()).unwrap_or("https://api.resend.com").trim_end_matches('/');
            let url = format!("{base}/emails");
            let payload = json!({ "from": from, "to": [to], "subject": event.title, "text": text });
            post_json(&client, &url, &payload, Some(("Authorization", format!("Bearer {api_key}")))).await
        }
        ChannelKind::Smtp => send_smtp(&cfg, event, &text).await,
        ChannelKind::Webhook => {
            let url = req_str(&cfg, "url")?;
            let body = serde_json::to_vec(event).map_err(|e| format!("falha ao serializar evento: {e}"))?;
            let mut req = client.post(url).header("Content-Type", "application/json");
            if let Some(secret) = cfg.get("secret").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                let sig = hmac_sha256(secret.as_bytes(), &body);
                let hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
                req = req.header("X-Cais-Signature-256", format!("sha256={hex}"));
            }
            let resp = req.body(body).send().await.map_err(|e| format!("webhook falhou: {e}"))?;
            check_status(resp, "webhook").await
        }
    }
}

async fn send_smtp(cfg: &serde_json::Value, event: &NotifyEvent, body_text: &str) -> Result<(), String> {
    let host = req_str(cfg, "host")?;
    let port = cfg.get("port").and_then(|v| v.as_u64()).unwrap_or(25) as u16;
    let from = req_str(cfg, "from")?;
    let to = req_str(cfg, "to")?;
    for v in [from, to] {
        if v.chars().any(|c| matches!(c, '\r' | '\n' | '<' | '>')) {
            return Err("endereço SMTP inválido".to_string());
        }
    }
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .map_err(|_| "timeout ao conectar SMTP".to_string())?
        .map_err(|e| format!("erro ao conectar SMTP {host}:{port}: {e}"))?;
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);

    smtp_expect(&mut reader, "220").await?;
    wr.write_all(b"EHLO cais.local\r\n").await.map_err(|e| format!("SMTP EHLO: {e}"))?;
    smtp_expect(&mut reader, "250").await?;
    wr.write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes()).await.map_err(|e| format!("SMTP MAIL FROM: {e}"))?;
    smtp_expect(&mut reader, "250").await?;
    wr.write_all(format!("RCPT TO:<{to}>\r\n").as_bytes()).await.map_err(|e| format!("SMTP RCPT TO: {e}"))?;
    smtp_expect(&mut reader, "250").await?;
    wr.write_all(b"DATA\r\n").await.map_err(|e| format!("SMTP DATA: {e}"))?;
    smtp_expect(&mut reader, "354").await?;

    let safe_title = event.title.replace(['\r', '\n'], " ");
    let msg = format!("From: <{from}>\r\nTo: <{to}>\r\nSubject: {safe_title}\r\n\r\n{body_text}\r\n.\r\n");
    wr.write_all(msg.as_bytes()).await.map_err(|e| format!("SMTP corpo: {e}"))?;
    smtp_expect(&mut reader, "250").await?;
    let _ = wr.write_all(b"QUIT\r\n").await;
    Ok(())
}

async fn smtp_expect(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>, code: &str) -> Result<(), String> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .map_err(|_| "timeout lendo resposta SMTP".to_string())?
            .map_err(|e| format!("erro de leitura SMTP: {e}"))?;
        if n == 0 {
            return Err("conexão SMTP fechada inesperadamente".to_string());
        }
        if !line.starts_with(code) {
            return Err(format!("SMTP retornou erro inesperado (esperado {code}): {}", line.trim()));
        }
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok(());
        }
    }
}

fn format_message(e: &NotifyEvent) -> String {
    let app_part = e.app.as_deref().map(|a| format!(" [{a}]")).unwrap_or_default();
    format!("[{}]{app_part} {}\n{}", e.severity.to_uppercase(), e.title, e.body)
}

fn req_str<'a>(cfg: &'a serde_json::Value, key: &str) -> Result<&'a str, String> {
    cfg.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("campo '{key}' ausente na configuração do canal"))
}

async fn post_json(
    client: &Client,
    url: &str,
    payload: &serde_json::Value,
    extra_header: Option<(&str, String)>,
) -> Result<(), String> {
    let mut req = client.post(url).json(payload);
    if let Some((k, v)) = extra_header {
        req = req.header(k, v);
    }
    let resp = req.send().await.map_err(|e| format!("erro ao enviar notificação: {e}"))?;
    check_status(resp, "canal").await
}

async fn check_status(resp: reqwest::Response, label: &str) -> Result<(), String> {
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let body = resp.text().await.unwrap_or_default();
    let snippet: String = body.chars().take(240).collect();
    Err(format!("{label} retornou {status}: {snippet}"))
}

fn http_client() -> Result<Client, String> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
            Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(15))
                .build()
                .map_err(|e| format!("erro ao criar cliente HTTP: {e}"))
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    async fn spawn_capture() -> (u16, tokio::sync::oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            }
        });
        (port, rx)
    }

    fn sample_event() -> NotifyEvent {
        NotifyEvent {
            kind: "deploy_failed".into(),
            title: "Falha no deploy".into(),
            body: "Exit code 1".into(),
            app: Some("web".into()),
            severity: "error".into(),
            timestamp: 1_700_000_000,
        }
    }

    #[tokio::test]
    async fn sends_webhook_with_hmac_discord_slack_telegram_ntfy_and_resend() {
        let ev = sample_event();

        // Webhook com assinatura X-Cais-Signature-256
        let (port, rx) = spawn_capture().await;
        let secret = "whsec_notify_123";
        send_notification(
            ChannelKind::Webhook,
            &json!({ "url": format!("http://127.0.0.1:{port}/hook"), "secret": secret }).to_string(),
            &ev,
        )
        .await
        .unwrap();
        let raw = rx.await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let expected_sig: String =
            hmac_sha256(secret.as_bytes(), body.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert!(head.to_ascii_lowercase().contains(&format!("x-cais-signature-256: sha256={expected_sig}")));

        // Telegram
        let (port, rx) = spawn_capture().await;
        send_notification(
            ChannelKind::Telegram,
            &json!({ "bot_token": "tok1", "chat_id": "42", "api_base": format!("http://127.0.0.1:{port}") })
                .to_string(),
            &ev,
        )
        .await
        .unwrap();
        let raw = rx.await.unwrap();
        assert!(raw.contains("/bottok1/sendMessage") && raw.contains("\"chat_id\":\"42\""));

        // Discord & Slack & Ntfy & Resend
        for (kind, cfg_fn) in [
            (
                ChannelKind::Discord,
                Box::new(|p: u16| json!({ "webhook_url": format!("http://127.0.0.1:{p}/d") }))
                    as Box<dyn Fn(u16) -> serde_json::Value>,
            ),
            (ChannelKind::Slack, Box::new(|p: u16| json!({ "webhook_url": format!("http://127.0.0.1:{p}/s") }))),
            (
                ChannelKind::Ntfy,
                Box::new(|p: u16| json!({ "url": format!("http://127.0.0.1:{p}/topic"), "token": "tk" })),
            ),
            (ChannelKind::Ntfy, Box::new(|p: u16| json!({ "topic_url": format!("http://127.0.0.1:{p}/topic-alias") }))),
            (
                ChannelKind::Resend,
                Box::new(
                    |p: u16| json!({ "api_key": "re_1", "from": "a@b.c", "to": "x@y.z", "api_base": format!("http://127.0.0.1:{p}") }),
                ),
            ),
        ] {
            let (p, rx) = spawn_capture().await;
            send_notification(kind, &cfg_fn(p).to_string(), &ev).await.unwrap();
            let req_text = rx.await.unwrap();
            assert!(req_text.contains("Falha no deploy"), "{kind:?}: {req_text}");
        }
    }

    #[test]
    fn throttle_blocks_duplicate_keys_within_cooldown() {
        let th = NotifyThrottle::new(Duration::from_secs(60));
        assert!(th.should_send("app:1:down"));
        assert!(!th.should_send("app:1:down"));
        assert!(th.should_send("app:2:down"));
    }
}
