//! Assinatura e verificação RS256 de JWTs usando `rustls::crypto::ring` (sem dependência C nem crate extra).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
use rustls::{SignatureAlgorithm, SignatureScheme};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessClaims {
    pub sub: Option<String>,
    pub email: Option<String>,
    pub iss: Option<String>,
    pub aud: serde_json::Value,
    pub exp: u64,
    pub iat: Option<u64>,
    pub nbf: Option<u64>,
}

/// Assina um JWT `RS256` a partir de uma chave privada PEM PKCS#8 (`BEGIN PRIVATE KEY`)
/// ou PKCS#1 (`BEGIN RSA PRIVATE KEY`), formato emitido pelo GitHub App Manifest.
pub fn sign_rs256_jwt(pem: &str, issuer: &str, now_unix: u64, ttl_secs: u64) -> Result<String, String> {
    let der =
        PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| format!("PEM de chave privada RSA inválido: {e}"))?;
    let key = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(der)
        .map_err(|e| format!("falha ao carregar chave RSA: {e}"))?;
    if key.algorithm() != SignatureAlgorithm::RSA {
        return Err("chave privada deve ser RSA para RS256".to_string());
    }
    let signer = key
        .choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
        .ok_or_else(|| "chave RSA não suporta RSA_PKCS1_SHA256".to_string())?;

    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = serde_json::json!({
        "iat": now_unix.saturating_sub(60),
        "exp": now_unix.saturating_add(ttl_secs),
        "iss": issuer,
    });
    let payload_bytes = serde_json::to_vec(&claims).map_err(|e| format!("erro ao serializar claims JWT: {e}"))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_bytes);
    let signing_input = format!("{header_b64}.{payload_b64}");

    let sig = signer.sign(signing_input.as_bytes()).map_err(|e| format!("falha ao assinar JWT RS256: {e}"))?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{signing_input}.{sig_b64}"))
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    kid: Option<String>,
}

#[derive(Deserialize)]
struct JwksDoc {
    keys: Vec<JwkEntry>,
}

#[derive(Deserialize)]
struct JwkEntry {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

/// Verifica um JWT RS256 (ex.: Cloudflare Zero Trust Access `Cf-Access-Jwt-Assertion`)
/// contra um documento JWKS JSON, validando `alg`, `kid`, assinatura RSA, `exp`, `nbf`, `aud` e `iss`.
pub fn verify_rs256_jwt_with_jwks(
    token: &str,
    jwks_json: &str,
    expected_aud: &str,
    expected_iss: Option<&str>,
    now_unix: u64,
) -> Result<AccessClaims, String> {
    let mut parts = token.trim().split('.');
    let header_b64 = parts.next().ok_or_else(|| "JWT malformado (header ausente)".to_string())?;
    let payload_b64 = parts.next().ok_or_else(|| "JWT malformado (payload ausente)".to_string())?;
    let sig_b64 = parts.next().ok_or_else(|| "JWT malformado (assinatura ausente)".to_string())?;
    if parts.next().is_some() {
        return Err("JWT malformado (segmentos extras)".to_string());
    }

    let header_raw = b64url_decode(header_b64)?;
    let header: JwtHeader = serde_json::from_slice(&header_raw).map_err(|e| format!("header JWT inválido: {e}"))?;
    if header.alg != "RS256" {
        return Err(format!("algoritmo JWT não suportado: {}", header.alg));
    }
    let kid = header.kid.as_deref().filter(|k| !k.is_empty()).ok_or_else(|| "JWT sem kid no header".to_string())?;

    let jwks: JwksDoc = serde_json::from_str(jwks_json).map_err(|e| format!("JWKS JSON inválido: {e}"))?;
    let jwk = jwks
        .keys
        .iter()
        .find(|k| k.kty == "RSA" && k.kid.as_deref() == Some(kid) && k.alg.as_deref().is_none_or(|a| a == "RS256"))
        .ok_or_else(|| format!("chave pública kid='{kid}' não encontrada no JWKS"))?;

    let n = b64url_decode(jwk.n.as_deref().ok_or_else(|| "JWK RSA sem módulo 'n'".to_string())?)?;
    let e = b64url_decode(jwk.e.as_deref().ok_or_else(|| "JWK RSA sem expoente 'e'".to_string())?)?;
    let pub_der = encode_rsa_public_key_der(&n, &e)?;

    let sig = b64url_decode(sig_b64)?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    let provider = rustls::crypto::ring::default_provider();
    let alg = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::RSA_PKCS1_SHA256)
        .and_then(|(_, algs)| algs.first().copied())
        .ok_or_else(|| "verificação RS256 indisponível".to_string())?;
    alg.verify_signature(&pub_der, signing_input.as_bytes(), &sig)
        .map_err(|_| "assinatura JWT RS256 inválida".to_string())?;

    let payload_raw = b64url_decode(payload_b64)?;
    let claims: AccessClaims =
        serde_json::from_slice(&payload_raw).map_err(|e| format!("payload JWT inválido: {e}"))?;

    if now_unix >= claims.exp {
        return Err("JWT expirado".to_string());
    }
    if let Some(nbf) = claims.nbf
        && now_unix < nbf
    {
        return Err("JWT ainda não válido (nbf)".to_string());
    }
    if !aud_matches(&claims.aud, expected_aud) {
        return Err("claim 'aud' do JWT não corresponde ao esperado".to_string());
    }
    if let Some(iss) = expected_iss
        && claims.iss.as_deref() != Some(iss)
    {
        return Err("claim 'iss' do JWT não corresponde ao esperado".to_string());
    }
    Ok(claims)
}

fn aud_matches(aud: &serde_json::Value, expected: &str) -> bool {
    match aud {
        serde_json::Value::String(s) => s == expected,
        serde_json::Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    }
}

fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).map_err(|_| "base64url inválido no JWT/JWKS".to_string())
}

fn encode_rsa_public_key_der(n: &[u8], e: &[u8]) -> Result<Vec<u8>, String> {
    if n.is_empty() || e.is_empty() {
        return Err("componentes RSA inválidos".to_string());
    }
    let mut seq_body = Vec::with_capacity(n.len() + e.len() + 16);
    push_der_integer(&mut seq_body, n);
    push_der_integer(&mut seq_body, e);

    let mut out = Vec::with_capacity(seq_body.len() + 8);
    out.push(0x30);
    push_der_len(&mut out, seq_body.len());
    out.extend_from_slice(&seq_body);
    Ok(out)
}

fn push_der_integer(out: &mut Vec<u8>, bytes: &[u8]) {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[0u8][..],
    };
    let needs_zero = (trimmed[0] & 0x80) != 0;
    out.push(0x02);
    push_der_len(out, trimmed.len() + usize::from(needs_zero));
    if needs_zero {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Chave RSA-2048 descartável exclusiva para testes unitários (PKCS#1 e PKCS#8 do mesmo par).
    const TEST_RSA_PKCS1_PEM: &str = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAxSvei+3PyxL+CeYViivU2sa+WBL/eSnW/z6f6SdvrfzCh/oZ
LMpNIUhpPEJufniJxygPxigkwHK/h7uK00VmMqBQeF+NDKVi1a4ytWJgZJVgQWt6
d9wbiEAF66K+bpMrYvxNMwleUnWVfznoHByeSbl5ZAHB5Hq4w0Q+gg6HdhJvElnE
Id8/q8jJO7PEa+/HyIP6BuxJsYIs2qq8tO77Gku4urlKNjQwjKLiOCeFB9lL6zHh
VOYBX+7n3LmbKqg02LpN0VN55B6K798KULdG7Rls8NLSncuTeF3iQdbayraPC1x2
ouZ6Lq5VV/oguZqCpEYyVdpm/qpMvmxq+Em5DQIDAQABAoIBADDco0UIBROtPDlV
xIa+P/yLfgYzhw4OuVH9wgE0na9/UPIDn5OC+sRBvpqJV/qNgo9RNT+FGT578U0A
w/GBZEcthWOfQkQdBDYx+i0LGRo0DmuH6AymBkionQ79ALZEUF8yaSs5qh9DNm4V
+phk2zEn/pYy/UrSwtDZK6htU1KF5VrYNcZk/x7q6qGumSqst2cU1E7l7ZlVGiAW
YIwkKGjeakFCutBr6hCpyY947a+rovc4vkJlO4AxjhnoGvTxRo1WPViMlCmbUdkN
ja+DpllCxo9vpWGI1Swc/XP4W10YVTWx4oGFVPfUBIgkW75Ch8B2+XF5WB8FTQ/X
GcYe0d0CgYEA7+MJEjPOUqfnLrPlKZ15gxN8K4HK0L9bDMyjlSiSkVmVQRU7If5K
Urm3S0eW0tyuuGKo+WL2EIyt48ffuqKGduPNsB39Y8xFVBdUcmJ/RD5nnh3nZ3Qw
dW678Q7ATwYqer6x/SlIBUjrX34b/MSQxIpOXF6rM2iCGwSRxhEuTdMCgYEA0mpS
RvyyiAqcfel35aynMbdoMFC7cv/S3fWWiWDgbodG1bj9yRbA3EEaXpGSfYsv1LrG
U0Em+DIEh8E2K0r8MBFxKyQ2mONZ/MFA9HCmGTViQcr0zNsrALROpNCTMO/J6TxV
mwr/8MHe0qqc/tur+IiMAWZwo2qRG9BUNhKWMZ8CgYANi/+2JHDRYCQBEi2t1PPI
wC/x8Ql4EmZc6a2PPdRRGwL/wugs+kROOaitOqS80bOYPBIYy0rkEl27kE0FKCp5
ylGSUY8+tIlxv0OIliFjxDZrynqH8BrQdulsKo4XqFx7xAsfJdaoXb7VDLUd6CfY
wYq9UqdOZud6CR8GVXAM+wKBgQC0J7Qqc1GoiO1UIQE29IxyVMYwF+9mlwLEZ/Fr
zjZabBiKBMnF0mVuL4+USK9ULkfVq9UCk1X6S1j1osfuaVVjEowClA7q+D2j2xLy
N0D/dGWcT1kpzL0U7UwocSyVSblmqPHivZhFWridRtcEnrCvKro0uLDYOfXkCosP
gPp3oQKBgQCNy4ipirxFJVS6Z5mIRwuX/YvV+Ct6Tvk62W3EzNaR9UAFB9pvAmG4
XXmE047wcGWamJ9L+jAaBgi642d9u58yscVRxL0jKZ01smLk8OaR/e+TRfnrvqAH
xAt94uUgPC4DZLFpuNVR7bSjthLSrxpb6mXSgcynq21QUamlXsznlQ==
-----END RSA PRIVATE KEY-----";

    const TEST_RSA_PKCS8_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDFK96L7c/LEv4J
5hWKK9Taxr5YEv95Kdb/Pp/pJ2+t/MKH+hksyk0hSGk8Qm5+eInHKA/GKCTAcr+H
u4rTRWYyoFB4X40MpWLVrjK1YmBklWBBa3p33BuIQAXror5ukyti/E0zCV5SdZV/
OegcHJ5JuXlkAcHkerjDRD6CDod2Em8SWcQh3z+ryMk7s8Rr78fIg/oG7Emxgiza
qry07vsaS7i6uUo2NDCMouI4J4UH2UvrMeFU5gFf7ufcuZsqqDTYuk3RU3nkHorv
3wpQt0btGWzw0tKdy5N4XeJB1trKto8LXHai5nourlVX+iC5moKkRjJV2mb+qky+
bGr4SbkNAgMBAAECggEAMNyjRQgFE608OVXEhr4//It+BjOHDg65Uf3CATSdr39Q
8gOfk4L6xEG+molX+o2Cj1E1P4UZPnvxTQDD8YFkRy2FY59CRB0ENjH6LQsZGjQO
a4foDKYGSKidDv0AtkRQXzJpKzmqH0M2bhX6mGTbMSf+ljL9StLC0NkrqG1TUoXl
Wtg1xmT/Hurqoa6ZKqy3ZxTUTuXtmVUaIBZgjCQoaN5qQUK60GvqEKnJj3jtr6ui
9zi+QmU7gDGOGega9PFGjVY9WIyUKZtR2Q2Nr4OmWULGj2+lYYjVLBz9c/hbXRhV
NbHigYVU99QEiCRbvkKHwHb5cXlYHwVND9cZxh7R3QKBgQDv4wkSM85Sp+cus+Up
nXmDE3wrgcrQv1sMzKOVKJKRWZVBFTsh/kpSubdLR5bS3K64Yqj5YvYQjK3jx9+6
ooZ2482wHf1jzEVUF1RyYn9EPmeeHedndDB1brvxDsBPBip6vrH9KUgFSOtffhv8
xJDEik5cXqszaIIbBJHGES5N0wKBgQDSalJG/LKICpx96XflrKcxt2gwULty/9Ld
9ZaJYOBuh0bVuP3JFsDcQRpekZJ9iy/UusZTQSb4MgSHwTYrSvwwEXErJDaY41n8
wUD0cKYZNWJByvTM2ysAtE6k0JMw78npPFWbCv/wwd7Sqpz+26v4iIwBZnCjapEb
0FQ2EpYxnwKBgA2L/7YkcNFgJAESLa3U88jAL/HxCXgSZlzprY891FEbAv/C6Cz6
RE45qK06pLzRs5g8EhjLSuQSXbuQTQUoKnnKUZJRjz60iXG/Q4iWIWPENmvKeofw
GtB26WwqjheoXHvECx8l1qhdvtUMtR3oJ9jBir1Sp05m53oJHwZVcAz7AoGBALQn
tCpzUaiI7VQhATb0jHJUxjAX72aXAsRn8WvONlpsGIoEycXSZW4vj5RIr1QuR9Wr
1QKTVfpLWPWix+5pVWMSjAKUDur4PaPbEvI3QP90ZZxPWSnMvRTtTChxLJVJuWao
8eK9mEVauJ1G1wSesK8qujS4sNg59eQKiw+A+nehAoGBAI3LiKmKvEUlVLpnmYhH
C5f9i9X4K3pO+TrZbcTM1pH1QAUH2m8CYbhdeYTTjvBwZZqYn0v6MBoGCLrjZ327
nzKxxVHEvSMpnTWyYuTw5pH975NF+eu+oAfEC33i5SA8LgNksWm41VHttKO2EtKv
GlvqZdKBzKerbVBRqaVezOeV
-----END PRIVATE KEY-----";

    fn read_der_tlv(data: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = data[0];
        let (len, hdr_len) = if data[1] < 0x80 {
            (data[1] as usize, 2)
        } else if data[1] == 0x81 {
            (data[2] as usize, 3)
        } else {
            (((data[2] as usize) << 8) | data[3] as usize, 4)
        };
        (tag, &data[hdr_len..hdr_len + len], &data[hdr_len + len..])
    }

    fn test_jwks_from_pem(pem: &str, kid: &str) -> String {
        let der = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
        let key = rustls::crypto::ring::default_provider().key_provider.load_private_key(der).unwrap();
        let spki = key.public_key().unwrap();
        let (_, spki_body, _) = read_der_tlv(spki.as_ref());
        let (_, _alg_id, rest) = read_der_tlv(spki_body);
        let (tag, bit_string, _) = read_der_tlv(rest);
        assert_eq!(tag, 0x03);
        let rsa_pub = &bit_string[1..]; // pula unused-bits = 0x00
        let (_, rsa_body, _) = read_der_tlv(rsa_pub);
        let (_, n, rest2) = read_der_tlv(rsa_body);
        let (_, e, _) = read_der_tlv(rest2);
        let n_trim = n.strip_prefix(&[0]).unwrap_or(n);
        let e_trim = e.strip_prefix(&[0]).unwrap_or(e);
        serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "alg": "RS256",
                "kid": kid,
                "n": URL_SAFE_NO_PAD.encode(n_trim),
                "e": URL_SAFE_NO_PAD.encode(e_trim),
            }]
        })
        .to_string()
    }

    fn sign_custom_jwt(pem: &str, kid: Option<&str>, claims: serde_json::Value) -> String {
        let der = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
        let key = rustls::crypto::ring::default_provider().key_provider.load_private_key(der).unwrap();
        let signer = key.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256]).unwrap();
        let hdr = match kid {
            Some(k) => serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": k }),
            None => serde_json::json!({ "alg": "RS256", "typ": "JWT" }),
        };
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let msg = format!("{h}.{p}");
        let s = URL_SAFE_NO_PAD.encode(signer.sign(msg.as_bytes()).unwrap());
        format!("{msg}.{s}")
    }

    #[test]
    fn signs_pkcs1_and_pkcs8_and_verifies_rs256_jwks_including_failure_cases() {
        let jwks = test_jwks_from_pem(TEST_RSA_PKCS8_PEM, "kid-1");

        // Ambos PKCS#1 e PKCS#8 produzem JWT RS256 válido verificável pela mesma chave pública.
        for pem in [TEST_RSA_PKCS1_PEM, TEST_RSA_PKCS8_PEM] {
            let jwt = sign_rs256_jwt(pem, "12345", 1_700_000_000, 300).unwrap();
            let mut parts = jwt.split('.');
            let h = parts.next().unwrap();
            let p = parts.next().unwrap();
            let s = parts.next().unwrap();
            assert!(parts.next().is_none());

            // Converte em token com kid e aud para validar via verify_rs256_jwt_with_jwks.
            let p_val: serde_json::Value = serde_json::from_slice(&b64url_decode(p).unwrap()).unwrap();
            assert_eq!(p_val["iss"], "12345");
            assert_eq!(p_val["exp"], 1_700_000_300);
            assert!(!h.is_empty() && !s.is_empty());

            // Verifica assinatura diretamente no fluxo JWKS com kid explícito.
            let with_kid = sign_custom_jwt(
                pem,
                Some("kid-1"),
                serde_json::json!({
                    "sub": "user-1",
                    "email": "dev@cais.local",
                    "iss": "https://team.cloudflareaccess.com",
                    "aud": ["aud-tag-1"],
                    "exp": 1_700_000_300u64,
                    "iat": 1_700_000_000u64,
                }),
            );
            let claims = verify_rs256_jwt_with_jwks(
                &with_kid,
                &jwks,
                "aud-tag-1",
                Some("https://team.cloudflareaccess.com"),
                1_700_000_100,
            )
            .unwrap();
            assert_eq!(claims.email.as_deref(), Some("dev@cais.local"));
        }

        // Falhas: expirado, aud inválido, kid ausente, assinatura adulterada.
        let valid = sign_custom_jwt(
            TEST_RSA_PKCS1_PEM,
            Some("kid-1"),
            serde_json::json!({
                "iss": "https://team.cloudflareaccess.com",
                "aud": "aud-tag-1",
                "exp": 1_700_000_300u64,
            }),
        );
        assert!(verify_rs256_jwt_with_jwks(&valid, &jwks, "aud-tag-1", None, 1_700_000_300).is_err());
        assert!(verify_rs256_jwt_with_jwks(&valid, &jwks, "aud-errado", None, 1_700_000_100).is_err());

        let no_kid = sign_custom_jwt(
            TEST_RSA_PKCS1_PEM,
            None,
            serde_json::json!({ "aud": "aud-tag-1", "exp": 1_700_000_300u64 }),
        );
        assert!(verify_rs256_jwt_with_jwks(&no_kid, &jwks, "aud-tag-1", None, 1_700_000_100).is_err());

        let mut tampered = valid.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(verify_rs256_jwt_with_jwks(&tampered, &jwks, "aud-tag-1", None, 1_700_000_100).is_err());
    }
}
