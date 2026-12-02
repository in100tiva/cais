//! Helpers Tailscale Mesh para nós multi-server (`validate_tailscale_ip`, bootstrap script e status local).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Valida que o IP pertence à malha Tailscale (`100.64.0.0/10` CGNAT ou `fd7a:115c:a1e0::/48`).
pub fn validate_tailscale_ip(ip: &str) -> Result<IpAddr, String> {
    let parsed: IpAddr = ip.trim().parse().map_err(|_| format!("IP Tailscale inválido: '{ip}'"))?;
    let valid = match parsed {
        IpAddr::V4(v4) => is_tailscale_v4(v4),
        IpAddr::V6(v6) => is_tailscale_v6(v6),
    };
    if !valid {
        return Err(format!("IP '{parsed}' não pertence às faixas Tailscale (100.64.0.0/10 ou fd7a:115c:a1e0::/48)"));
    }
    Ok(parsed)
}

fn is_tailscale_v4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 100 && (oct[1] & 0b1100_0000) == 64
}

fn is_tailscale_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
}

/// Gera script de bootstrap de nó remoto com validação anti-injeção estrita em todos os parâmetros.
pub fn bootstrap_node_script(
    auth_key: &str,
    hostname: &str,
    tags: &[String],
    control_url: Option<&str>,
) -> Result<String, String> {
    validate_safe_arg("auth_key", auth_key, 256)?;
    if hostname.is_empty()
        || hostname.len() > 63
        || hostname.starts_with('-')
        || hostname.ends_with('-')
        || !hostname.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("hostname inválido (use [a-z0-9-], máx 63)".to_string());
    }

    let mut clean_tags = Vec::with_capacity(tags.len());
    for tag in tags {
        let t = tag.trim();
        let rest = t.strip_prefix("tag:").ok_or_else(|| format!("tag deve começar com 'tag:': {t}"))?;
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(format!("tag Tailscale inválida: {t}"));
        }
        clean_tags.push(t.to_string());
    }

    let login_flag = match control_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(url) => {
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err("control_url deve começar com https:// ou http://".to_string());
            }
            validate_safe_arg("control_url", url, 256)?;
            format!(" --login-server='{url}'")
        }
        None => String::new(),
    };

    let tags_flag =
        if clean_tags.is_empty() { String::new() } else { format!(" --advertise-tags='{}'", clean_tags.join(",")) };

    Ok(format!(
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         curl -fsSL https://tailscale.com/install.sh | sh\n\
         tailscale up --authkey='{auth_key}' --hostname='{hostname}'{tags_flag}{login_flag}\n\
         echo \"Tailscale IP: $(tailscale ip -4 | head -n1)\"\n"
    ))
}

fn validate_safe_arg(label: &str, s: &str, max_len: usize) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= max_len
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'));
    ok.then_some(()).ok_or_else(|| format!("{label} contém caracteres não permitidos"))
}

/// Consulta `tailscale status --json` sem invocar shell.
#[allow(dead_code)]
pub async fn local_status_json() -> Result<serde_json::Value, String> {
    let out = tokio::process::Command::new("tailscale")
        .args(["status", "--json"])
        .output()
        .await
        .map_err(|e| format!("falha ao executar tailscale status --json: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("tailscale status falhou: {}", stderr.trim()));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("JSON inválido do tailscale: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_tailscale_ipv4_and_ipv6_and_rejects_public_or_injection() {
        assert!(validate_tailscale_ip("100.64.0.1").is_ok());
        assert!(validate_tailscale_ip("100.127.255.254").is_ok());
        assert!(validate_tailscale_ip("fd7a:115c:a1e0::1").is_ok());

        assert!(validate_tailscale_ip("100.63.255.1").is_err());
        assert!(validate_tailscale_ip("100.128.0.1").is_err());
        assert!(validate_tailscale_ip("8.8.8.8").is_err());

        let script = bootstrap_node_script(
            "tskey-auth-abc123",
            "worker-01",
            &["tag:cais".into(), "tag:prod".into()],
            Some("https://headscale.exemplo.com"),
        )
        .unwrap();
        assert!(script.contains("--hostname='worker-01'"));
        assert!(script.contains("--advertise-tags='tag:cais,tag:prod'"));
        assert!(script.contains("--login-server='https://headscale.exemplo.com'"));

        assert!(bootstrap_node_script("tskey; rm -rf /", "worker-01", &[], None).is_err());
        assert!(bootstrap_node_script("tskey-1", "Worker_01", &[], None).is_err());
        assert!(bootstrap_node_script("tskey-1", "worker-01", &["badtag".into()], None).is_err());
    }
}
