//! Webhook do GitHub: assinatura e leitura dos eventos. Funções puras, sem HTTP.
//! Ordem obrigatória no handler: `verify_signature` sobre os bytes crus do corpo e só
//! depois `parse_event`. Só `Content-Type: application/json` (no modo form o corpo assinado
//! é `payload=<json url-encoded>`, que `parse_event` recusa como JSON inválido).

use serde::Deserialize;
use sha2::{Digest, Sha256};

// ---------- assinatura ----------

/// HMAC-SHA256 (RFC 2104) sobre o sha2 que o cais já usa.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner = Sha256::new().chain_update(block.map(|b| b ^ 0x36)).chain_update(msg).finalize();
    Sha256::new().chain_update(block.map(|b| b ^ 0x5c)).chain_update(inner).finalize().into()
}

/// `header` é o valor de `X-Hub-Signature-256`: exatamente `sha256=` + 64 dígitos hex.
/// Segredo vazio nunca valida: app sem segredo configurado não aceita webhook.
pub fn verify_signature(secret: &[u8], body: &[u8], header: &str) -> bool {
    let Some(hex) = header.strip_prefix("sha256=").map(str::as_bytes) else { return false };
    if secret.is_empty() || hex.len() != 64 {
        return false;
    }
    let mut sent = [0u8; 32];
    for (out, &[hi, lo]) in sent.iter_mut().zip(hex.as_chunks::<2>().0) {
        let (Some(hi), Some(lo)) = ((hi as char).to_digit(16), (lo as char).to_digit(16)) else {
            return false;
        };
        *out = (hi * 16 + lo) as u8;
    }
    // Tempo constante: compara os 32 bytes inteiros, sem sair no primeiro diferente.
    hmac_sha256(secret, body).iter().zip(&sent).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

// ---------- validação (o que sai daqui vira argumento do git e nome de imagem) ----------

/// `owner/name` em minúsculas. Dono: letras, dígitos, `-` e `_` (contas gerenciadas), até 39.
/// Nome: letras, dígitos, `.`, `-` e `_`, até 100.
fn repo_name(full: &str) -> Option<String> {
    let (owner, name) = full.split_once('/')?;
    let owner_ok = (1..=39).contains(&owner.len())
        && owner.as_bytes()[0].is_ascii_alphanumeric()
        && owner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let name_ok = (1..=100).contains(&name.len())
        && name != "."
        && name != ".."
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    (owner_ok && name_ok).then(|| full.to_ascii_lowercase())
}

/// Subconjunto do `git check-ref-format` e do `validate_git_ref` do cais: nunca começa com
/// `-` (viraria opção do git) e não tem espaço, `:`, `~`, `^`, `@{`, `\` nem controle.
/// `HEAD` fica de fora: o git recusa como nome de branch e `clone --branch HEAD` não a seleciona.
// shortcut: branches legítimas com `#`, `+`, `@` ou acento (dependabot, renovate) viram
// `Event::Ignored`, não erro: 4xx apareceria como entrega falha no GitHub para branches que
// nenhum app acompanha. Evoluir o charset junto com o `validate_git_ref` se um app precisar.
fn valid_branch(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && s != "HEAD"
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        && !s.contains("..")
        && !s.ends_with('.')
        && s.split('/').all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

/// SHA-1 completo em hex. Devolve em minúsculas.
fn sha40(s: &str) -> Option<String> {
    (s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

/// `https://github.com/Owner/Repo(.git)(/)` -> `owner/repo`. Qualquer outro host ou formato: None.
pub fn repo_of_git_url(url: &str) -> Option<String> {
    const PREFIX: &str = "https://github.com/";
    let (head, path) = url.split_at_checked(PREFIX.len())?;
    if !head.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    repo_name(path.strip_suffix(".git").unwrap_or(path))
}

// ---------- eventos ----------

// Só para pull request. Preview de PR ainda não está ligado: quem chama ignora `Event::PullRequest`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PrAction {
    /// `opened` ou `reopened`.
    Open,
    /// `synchronize`: a branch do PR recebeu commits.
    Sync,
    /// `closed` (com ou sem merge).
    Close,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Ping,
    Push {
        repo: String,
        branch: String,
        sha: String,
        /// A branch enviada é a `repository.default_branch`. App sem `git_ref` acompanha a branch
        /// padrão, então só dispara com `true`; sem isso todo push de qualquer branch dispararia.
        default_branch: bool,
    },
    /// Preview de PR ainda não está ligado: quem chama ignora esta variante por enquanto.
    PullRequest {
        /// Repositório de destino (base), onde o webhook está configurado.
        repo: String,
        number: u64,
        action: PrAction,
        sha: String,
        /// `None` em fork: o nome não existe no repositório base (ou pior, existe e é outro
        /// código). O código do PR vem de `refs/pull/<number>/head` conferido contra `sha`.
        head_branch: Option<String>,
        /// Código de terceiros: nunca construir com os segredos do app.
        from_fork: bool,
    },
    /// Entrega válida que não gera trabalho. O texto é o motivo (vai na resposta 200).
    Ignored(&'static str),
}

// Sem deny_unknown_fields: o GitHub acrescenta campos.
#[derive(Deserialize)]
struct Repo {
    full_name: String,
    /// Opcional: se faltar (ou vier null), nenhum push conta como branch padrão.
    #[serde(default)]
    default_branch: Option<String>,
}

#[derive(Deserialize)]
struct PushBody {
    #[serde(rename = "ref")]
    git_ref: String,
    after: String,
    #[serde(default)]
    deleted: bool,
    repository: Repo,
}

// PrBody, Pr e PrSide: só para pull request (preview de PR ainda não está ligado).
#[derive(Deserialize)]
struct PrBody {
    action: String,
    number: u64,
    pull_request: Pr,
}

// Só para pull request (preview de PR ainda não está ligado).
#[derive(Deserialize)]
struct Pr {
    head: PrSide,
    base: PrSide,
}

// Só para pull request (preview de PR ainda não está ligado).
#[derive(Deserialize)]
struct PrSide {
    #[serde(rename = "ref")]
    git_ref: String,
    sha: String,
    /// null quando o fork de origem foi apagado.
    repo: Option<Repo>,
}

fn json<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, String> {
    // Só a posição: a mensagem do serde_json repete o valor recebido, sem limite de tamanho
    // ("invalid type: string \"...\", expected a boolean"), e este erro vai na resposta HTTP.
    serde_json::from_slice(body).map_err(|e| format!("payload inválido (linha {}, coluna {})", e.line(), e.column()))
}

/// `event_header` é o valor de `X-GitHub-Event`. Os erros são textos fixos ou, para JSON
/// inválido, só linha e coluna: nunca repetem o valor recebido. Nome de branch fora do charset
/// suportado não é erro, é `Event::Ignored`; `Err` fica para sha, repositório ou JSON malformados.
pub fn parse_event(event_header: &str, body: &[u8]) -> Result<Event, String> {
    match event_header {
        "ping" => Ok(Event::Ping),
        "push" => {
            let p: PushBody = json(body)?;
            let repo = repo_name(&p.repository.full_name).ok_or("repository.full_name inválido")?;
            let Some(branch) = p.git_ref.strip_prefix("refs/heads/") else {
                return Ok(Event::Ignored(if p.git_ref.starts_with("refs/tags/") {
                    "push de tag"
                } else {
                    "ref que não é branch"
                }));
            };
            if p.deleted || (!p.after.is_empty() && p.after.bytes().all(|b| b == b'0')) {
                return Ok(Event::Ignored("branch apagada"));
            }
            if !valid_branch(branch) {
                return Ok(Event::Ignored("nome de branch não suportado"));
            }
            let sha = sha40(&p.after).ok_or("after não é um SHA de 40 dígitos hex")?;
            let default_branch = p.repository.default_branch.as_deref() == Some(branch);
            Ok(Event::Push { repo, branch: branch.to_string(), sha, default_branch })
        }
        // Preview de PR ainda não está ligado: quem chama ignora o resultado deste ramo.
        "pull_request" => {
            let p: PrBody = json(body)?;
            let action = match p.action.as_str() {
                "opened" | "reopened" => PrAction::Open,
                "synchronize" => PrAction::Sync,
                "closed" => PrAction::Close,
                _ => return Ok(Event::Ignored("ação de pull request sem efeito no deploy")),
            };
            let (head, base) = (p.pull_request.head, p.pull_request.base);
            let repo =
                base.repo.as_ref().and_then(|r| repo_name(&r.full_name)).ok_or("base.repo.full_name inválido")?;
            let from_fork = match &head.repo {
                Some(r) => repo_name(&r.full_name).ok_or("head.repo.full_name inválido")? != repo,
                None => true,
            };
            // Em fork o nome da branch nem é olhado: não sai daqui, e um nome fora do charset
            // não pode transformar um `closed` em erro e deixar um preview de pé.
            let head_branch = if from_fork {
                None
            } else if valid_branch(&head.git_ref) {
                Some(head.git_ref)
            } else {
                return Ok(Event::Ignored("nome de branch não suportado"));
            };
            let sha = sha40(&head.sha).ok_or("head.sha não é um SHA de 40 dígitos hex")?;
            Ok(Event::PullRequest { repo, number: p.number, action, sha, head_branch, from_fork })
        }
        _ => Ok(Event::Ignored("evento não tratado")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Vetor da documentação do GitHub ("Testing the webhook payload validation").
    const GH_SECRET: &[u8] = b"It's a Secret to Everybody";
    const GH_BODY: &[u8] = b"Hello, World!";
    const GH_SIG: &str = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    #[test]
    fn hmac_matches_github_and_rfc4231_vectors() {
        assert_eq!(format!("sha256={}", hex(&hmac_sha256(GH_SECRET, GH_BODY))), GH_SIG);
        // RFC 4231, caso 2.
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231, caso 6: chave maior que o bloco (131 bytes) é resumida antes.
        assert_eq!(
            hex(&hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Chave de exatamente 64 e de 65 bytes caem em ramos diferentes e não podem colidir.
        assert_ne!(hmac_sha256(&[7; 64], b"x"), hmac_sha256(&[7; 65], b"x"));
    }

    #[test]
    fn signature_accepts_only_the_exact_form() {
        assert!(verify_signature(GH_SECRET, GH_BODY, GH_SIG));
        assert!(verify_signature(GH_SECRET, GH_BODY, &GH_SIG.to_ascii_uppercase().replace("SHA256=", "sha256=")));

        let hexpart = &GH_SIG[7..];
        let flipped = format!("sha256={}6", &hexpart[..63]);
        let wrong: Vec<String> = vec![
            String::new(),
            "sha256=".into(),
            hexpart.into(),              // sem prefixo
            format!("SHA256={hexpart}"), // prefixo em maiúsculas
            format!("sha1={hexpart}"),
            format!(" {GH_SIG}"),
            format!("{GH_SIG} "),
            format!("{GH_SIG}\n"),
            format!("sha256= {}", &hexpart[1..]),
            format!("sha256={}", &hexpart[..62]),   // curto
            format!("sha256={hexpart}00"),          // longo
            format!("sha256={}zz", &hexpart[..62]), // não-hex
            format!("sha256=+{}", &hexpart[1..]),   // to_digit não pode aceitar sinal
            format!("sha256={}é", &hexpart[..62]),  // 64 bytes, mas não ASCII
            flipped,                                // último dígito trocado
            format!("sha256={}", "0".repeat(64)),
        ];
        for header in &wrong {
            assert!(!verify_signature(GH_SECRET, GH_BODY, header), "{header:?}");
        }
        // Corpo ou segredo diferentes; segredo vazio nunca valida, nem com a assinatura "certa".
        assert!(!verify_signature(GH_SECRET, b"Hello, World?", GH_SIG));
        assert!(!verify_signature(b"outro segredo", GH_BODY, GH_SIG));
        let empty_key_sig = format!("sha256={}", hex(&hmac_sha256(b"", GH_BODY)));
        assert!(!verify_signature(b"", GH_BODY, &empty_key_sig));
    }

    // Payloads montados à mão na estrutura das entregas do GitHub (não capturados de uma
    // entrega real), com campos vizinhos mantidos para provar que campo desconhecido não quebra.
    const PUSH: &str = r#"{
      "ref": "refs/heads/main",
      "before": "6113728f27ae82c7b1a177c8d03f9e96e0adf246",
      "after": "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d",
      "repository": {
        "id": 1296269, "node_id": "MDEwOlJlcG9zaXRvcnkxMjk2MjY5", "name": "Hello-World",
        "full_name": "Octocat/Hello-World", "private": true,
        "owner": {"name": "Octocat", "login": "Octocat", "id": 1},
        "html_url": "https://github.com/Octocat/Hello-World",
        "clone_url": "https://github.com/Octocat/Hello-World.git",
        "ssh_url": "git@github.com:Octocat/Hello-World.git",
        "default_branch": "main", "master_branch": "main"
      },
      "pusher": {"name": "Octocat", "email": "octocat@users.noreply.github.com"},
      "sender": {"login": "Octocat", "id": 1},
      "created": false, "deleted": false, "forced": false, "base_ref": null,
      "compare": "https://github.com/Octocat/Hello-World/compare/6113728f27ae...7fd1a60b01f9",
      "commits": [{"id": "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "tree_id": "f9d2a07e9488b91af2641b26b9407fe22a451433",
        "distinct": true, "message": "fix: \"aspas\" e $(id) na mensagem\n\ncorpo", "timestamp": "2026-11-30T10:00:00-03:00",
        "author": {"name": "Octocat", "email": "o@example.com", "username": "Octocat"},
        "added": [], "removed": [], "modified": ["README.md"]}],
      "head_commit": {"id": "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "message": "fix: \"aspas\" e $(id) na mensagem\n\ncorpo",
        "timestamp": "2026-11-30T10:00:00-03:00", "added": [], "removed": [], "modified": ["README.md"]}
    }"#;

    const PULL_REQUEST: &str = r#"{
      "action": "ACTION",
      "number": 1347,
      "pull_request": {
        "url": "https://api.github.com/repos/Octocat/Hello-World/pulls/1347", "id": 1, "number": 1347,
        "state": "open", "locked": false, "title": "Amazing new feature", "draft": false, "merged": false,
        "user": {"login": "Octocat", "id": 1},
        "head": {
          "label": "HEAD_OWNER:feature/new-topic", "ref": "feature/new-topic",
          "sha": "6dcb09b5b57875f334f61aebed695e2e4193db5e",
          "user": {"login": "HEAD_OWNER", "id": 2},
          "repo": {"id": 2, "name": "Hello-World", "full_name": "HEAD_OWNER/Hello-World", "fork": true,
                   "clone_url": "https://github.com/HEAD_OWNER/Hello-World.git"}
        },
        "base": {
          "label": "Octocat:main", "ref": "main", "sha": "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d",
          "user": {"login": "Octocat", "id": 1},
          "repo": {"id": 1296269, "name": "Hello-World", "full_name": "Octocat/Hello-World", "fork": false,
                   "clone_url": "https://github.com/Octocat/Hello-World.git"}
        }
      },
      "repository": {"id": 1296269, "name": "Hello-World", "full_name": "Octocat/Hello-World"},
      "sender": {"login": "Octocat", "id": 1}
    }"#;

    fn push_with(from: &str, to: &str) -> Result<Event, String> {
        assert!(PUSH.contains(from), "{from}");
        parse_event("push", PUSH.replace(from, to).as_bytes())
    }

    fn pr(action: &str, head_owner: &str) -> Result<Event, String> {
        parse_event("pull_request", PULL_REQUEST.replace("ACTION", action).replace("HEAD_OWNER", head_owner).as_bytes())
    }

    #[test]
    fn ping_and_unknown_events() {
        let ping = br#"{"zen":"Keep it logically awesome.","hook_id":292430182,"hook":{"type":"Repository","id":292430182,"events":["push"]}}"#;
        assert_eq!(parse_event("ping", ping), Ok(Event::Ping));
        assert!(matches!(parse_event("issues", b"{}"), Ok(Event::Ignored(_))));
        assert!(matches!(parse_event("", b"lixo"), Ok(Event::Ignored(_))));
        assert!(matches!(parse_event("PUSH", PUSH.as_bytes()), Ok(Event::Ignored(_))));
    }

    #[test]
    fn push_to_a_branch() {
        let want = Event::Push {
            repo: "octocat/hello-world".into(),
            branch: "main".into(),
            sha: "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d".into(),
            default_branch: true,
        };
        assert_eq!(parse_event("push", PUSH.as_bytes()), Ok(want));
        let nested = push_with("refs/heads/main", "refs/heads/feature/x-1.2_y").unwrap();
        assert!(matches!(nested, Event::Push { branch, default_branch: false, .. } if branch == "feature/x-1.2_y"));
        // Uma branch chamada "refs/tags/v1" continua sendo branch.
        let odd = push_with("refs/heads/main", "refs/heads/refs/tags/v1").unwrap();
        assert!(matches!(odd, Event::Push { branch, .. } if branch == "refs/tags/v1"));
    }

    #[test]
    fn push_default_branch_flag() {
        let flag = |r: Result<Event, String>| match r {
            Ok(Event::Push { default_branch, .. }) => default_branch,
            other => panic!("{other:?}"),
        };
        let field = r#""default_branch": "main""#;
        assert!(flag(parse_event("push", PUSH.as_bytes())));
        assert!(!flag(push_with("refs/heads/main", "refs/heads/feature/x")));
        // Padrão "develop": push em main não é padrão, push em develop é.
        let develop = PUSH.replace(field, r#""default_branch": "develop""#);
        assert!(!flag(parse_event("push", develop.as_bytes())));
        assert!(flag(parse_event("push", develop.replace("refs/heads/main", "refs/heads/develop").as_bytes())));
        // Comparação exata: caixa diferente é outra branch para o git.
        assert!(!flag(push_with(field, r#""default_branch": "Main""#)));
        // Campo opcional: ausente ou null não é erro, só nunca é a branch padrão.
        assert!(!flag(push_with(&format!("{field}, "), "")));
        assert!(!flag(push_with(field, r#""default_branch": null"#)));
        // Tipo errado continua sendo payload inválido.
        assert!(push_with(field, r#""default_branch": 1"#).is_err());
    }

    #[test]
    fn tag_pushes_and_branch_deletions_are_ignored() {
        assert_eq!(push_with("refs/heads/main", "refs/tags/v1.0.0"), Ok(Event::Ignored("push de tag")));
        assert!(matches!(push_with("refs/heads/main", "refs/notes/commits"), Ok(Event::Ignored(_))));
        // Entrega real de `git push --delete`: deleted=true, after zerado, head_commit null.
        let deleted = PUSH
            .replace(
                r#""after": "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d""#,
                r#""after": "0000000000000000000000000000000000000000""#,
            )
            .replace(r#""deleted": false"#, r#""deleted": true"#);
        let deleted = &deleted[..deleted.find(r#""head_commit""#).unwrap()];
        let deleted = format!("{deleted}\"head_commit\": null}}");
        assert_eq!(parse_event("push", deleted.as_bytes()), Ok(Event::Ignored("branch apagada")));
        // Cada sinal sozinho já basta.
        assert_eq!(push_with(r#""deleted": false"#, r#""deleted": true"#), Ok(Event::Ignored("branch apagada")));
        assert_eq!(
            push_with(
                "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d\",\n      \"repository",
                &format!("{}\",\n      \"repository", "0".repeat(40))
            ),
            Ok(Event::Ignored("branch apagada"))
        );
    }

    #[test]
    fn pull_request_actions_and_fork_detection() {
        let same = |action| Event::PullRequest {
            repo: "octocat/hello-world".into(),
            number: 1347,
            action,
            sha: "6dcb09b5b57875f334f61aebed695e2e4193db5e".into(),
            head_branch: Some("feature/new-topic".into()),
            from_fork: false,
        };
        // Mesmo repositório com caixa diferente não é fork.
        assert_eq!(pr("opened", "octocat"), Ok(same(PrAction::Open)));
        assert_eq!(pr("reopened", "Octocat"), Ok(same(PrAction::Open)));
        assert_eq!(pr("synchronize", "Octocat"), Ok(same(PrAction::Sync)));
        assert_eq!(pr("closed", "Octocat"), Ok(same(PrAction::Close)));
        for other in ["labeled", "edited", "ready_for_review", "Opened", ""] {
            assert!(matches!(pr(other, "Octocat"), Ok(Event::Ignored(_))), "{other}");
        }
        // Fork: a branch não sai do módulo (None), mesmo com nome válido.
        assert!(
            matches!(pr("opened", "mallory"), Ok(Event::PullRequest { from_fork: true, head_branch: None, repo, .. }) if repo == "octocat/hello-world")
        );
        // Fork apagado: head.repo vem null. Tratado como fork.
        let start = PULL_REQUEST.find(r#""repo": {"id": 2"#).unwrap();
        let end = start + PULL_REQUEST[start..].find('}').unwrap() + 1;
        let gone = format!("{}\"repo\": null{}", &PULL_REQUEST[..start], &PULL_REQUEST[end..])
            .replace("ACTION", "synchronize");
        assert!(matches!(
            parse_event("pull_request", gone.as_bytes()),
            Ok(Event::PullRequest { from_fork: true, head_branch: None, .. })
        ));
    }

    // PR com a branch de origem trocada (o rótulo `head.label`, campo ignorado, troca junto).
    fn pr_branch(action: &str, head_owner: &str, branch: &str) -> Result<Event, String> {
        let body = PULL_REQUEST.replace("ACTION", action).replace("HEAD_OWNER", head_owner);
        assert!(body.contains("feature/new-topic\","));
        parse_event("pull_request", body.replace("feature/new-topic\",", &format!("{branch}\",")).as_bytes())
    }

    const BAD_BRANCHES: [&str; 28] = [
        "--upload-pack=x",
        "-b",
        "",
        "a b",
        "a..b",
        "a;id",
        "$(id)",
        "`id`",
        "a\\nb",
        "a:b",
        "a~1",
        "a^",
        "a@{1}",
        ".hidden",
        "a/.b",
        "a//b",
        "a/",
        "/a",
        "a.lock",
        "a.lock/b",
        "a.",
        "ramo-ção",
        "a\\u0000b",
        "a|b",
        "a>b",
        "a*",
        "HEAD",
        "dependabot/npm_and_yarn/@types/node-20.1.0",
    ];

    #[test]
    fn unsupported_branch_names_are_ignored_not_errors() {
        let ignored = Ok(Event::Ignored("nome de branch não suportado"));
        let long = "a".repeat(201);
        for bad in BAD_BRANCHES.into_iter().chain([long.as_str()]) {
            assert_eq!(push_with("refs/heads/main", &format!("refs/heads/{bad}")), ignored, "push {bad:?}");
            for action in ["opened", "synchronize", "closed"] {
                assert_eq!(pr_branch(action, "Octocat", bad), ignored, "pr {action} {bad:?}");
            }
        }
        // "HEAD" só é recusado como nome inteiro.
        assert!(
            matches!(push_with("refs/heads/main", "refs/heads/HEAD/x"), Ok(Event::Push { branch, .. }) if branch == "HEAD/x")
        );
        assert!(
            matches!(push_with("refs/heads/main", "refs/heads/head"), Ok(Event::Push { branch, .. }) if branch == "head")
        );
        // Nome ruim não esconde payload malformado quando o sha é que está errado e a branch é boa.
        assert!(
            push_with("\"after\": \"7fd1a60b01f91b314f59955a4e4d4e80d8edf11d\"", "\"after\": \"7fd1a60\"").is_err()
        );
    }

    #[test]
    fn fork_branch_name_is_never_validated_nor_returned() {
        for bad in BAD_BRANCHES.into_iter().chain(["fix/#1", "main"]) {
            for (action, want) in
                [("opened", PrAction::Open), ("synchronize", PrAction::Sync), ("closed", PrAction::Close)]
            {
                let got = pr_branch(action, "mallory", bad);
                assert_eq!(
                    got,
                    Ok(Event::PullRequest {
                        repo: "octocat/hello-world".into(),
                        number: 1347,
                        action: want,
                        sha: "6dcb09b5b57875f334f61aebed695e2e4193db5e".into(),
                        head_branch: None,
                        from_fork: true,
                    }),
                    "{action} {bad:?}"
                );
            }
        }
        // O sha do fork continua validado: é ele que identifica o código.
        let bad_sha = PULL_REQUEST
            .replace("ACTION", "closed")
            .replace("HEAD_OWNER", "mallory")
            .replace("6dcb09b5b57875f334f61aebed695e2e4193db5e", "$(id)");
        assert!(parse_event("pull_request", bad_sha.as_bytes()).is_err());
    }

    #[test]
    fn json_errors_carry_only_the_position() {
        let evil = "EVIL<script>alert(1)</script> --upload-pack=x";
        let huge = "Z".repeat(1_000_000);
        for hostile in [evil, huge.as_str()] {
            let bodies = [
                (
                    "push",
                    format!(
                        r#"{{"ref":"refs/heads/main","after":"x","deleted":"{hostile}","repository":{{"full_name":"a/b"}}}}"#
                    ),
                ),
                (
                    "push",
                    format!(
                        r#"{{"ref":"refs/heads/main","after":"x","repository":{{"full_name":"a/b","default_branch":["{hostile}"]}}}}"#
                    ),
                ),
                ("push", format!(r#"{{"ref":"refs/heads/main","after":"x","repository":"{hostile}"}}"#)),
                ("pull_request", format!(r#"{{"action":"opened","number":"{hostile}","pull_request":{{}}}}"#)),
                ("pull_request", format!(r#"{{"action":"opened","number":1,"pull_request":"{hostile}"}}"#)),
            ];
            for (event, body) in &bodies {
                let err = parse_event(event, body.as_bytes()).unwrap_err();
                assert!(err.starts_with("payload inválido (linha 1, coluna "), "{err}");
                assert!(err.len() < 60, "{}", err.len());
                for piece in ["EVIL", "script", "upload-pack", "ZZ", "invalid type", "expected"] {
                    assert!(!err.contains(piece), "{err}");
                }
            }
        }
        assert_eq!(parse_event("push", b"").unwrap_err(), "payload inválido (linha 1, coluna 0)");
    }

    #[test]
    fn hostile_values_are_errors_and_are_never_echoed() {
        let good_sha = "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d";
        let shas = [
            "",
            "7fd1a60",
            "7fd1a60b01f91b314f59955a4e4d4e80d8edf11",
            "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d0",
            "7fd1a60b01f91b314f59955a4e4d4e80d8edf11g",
            "$(id)a60b01f91b314f59955a4e4d4e80d8edf11d",
            ";rm -rf /;0b01f91b314f59955a4e4d4e80d8edf1",
            "--upload-pack=x1f91b314f59955a4e4d4e80d8edf1",
            "7fd1a60b01f91b314f59955a4e4d4e80d8edf11\\n",
        ];
        for bad in shas {
            let got = push_with(&format!("\"after\": \"{good_sha}\""), &format!("\"after\": \"{bad}\""));
            assert!(got.is_err(), "{bad:?} -> {got:?}");
            let got = pr("opened", "Octocat").and(parse_event(
                "pull_request",
                PULL_REQUEST
                    .replace("ACTION", "opened")
                    .replace("6dcb09b5b57875f334f61aebed695e2e4193db5e", bad)
                    .as_bytes(),
            ));
            assert!(got.is_err(), "pr {bad:?} -> {got:?}");
        }
        // SHA em maiúsculas é normalizado, não recusado.
        let upper =
            push_with(&format!("\"after\": \"{good_sha}\""), &format!("\"after\": \"{}\"", good_sha.to_uppercase()))
                .unwrap();
        assert!(matches!(upper, Event::Push { sha, .. } if sha == good_sha));

        let repos = [
            "",
            "Octocat",
            "/x",
            "x/",
            "a/b/c",
            "-a/b",
            "a/..",
            "a/.",
            "a b/c",
            "a/b c",
            "a/b;id",
            "../../etc",
            "a/$(id)",
            "ação/b",
        ];
        for bad in repos {
            let got = push_with("\"full_name\": \"Octocat/Hello-World\"", &format!("\"full_name\": \"{bad}\""));
            assert!(got.is_err(), "{bad:?} -> {got:?}");
        }
        // O erro vai para a resposta HTTP: não pode repetir o valor hostil.
        let err = pr("opened", "evil owner;").unwrap_err();
        assert!(!err.contains("evil"), "{err}");
        let err = push_with(&format!("\"after\": \"{good_sha}\""), "\"after\": \"--upload-pack=x\"").unwrap_err();
        assert!(!err.contains("upload-pack"), "{err}");
    }

    #[test]
    fn malformed_bodies_are_errors_never_panics() {
        let deep = "[".repeat(100_000);
        let bodies: [&[u8]; 12] = [
            b"",
            b"null",
            b"[]",
            b"{}",
            b"{\"ref\":1}",
            b"\xff\xfe",
            b"payload=%7B%22ref%22%3A%22refs%2Fheads%2Fmain%22%7D",
            br#"{"ref":"refs/heads/main","after":null,"repository":{"full_name":"a/b"}}"#,
            br#"{"ref":"refs/heads/main","after":"7fd1a60b01f91b314f59955a4e4d4e80d8edf11d","repository":null}"#,
            br#"{"ref":"refs/heads/main","after":"7fd1a60b01f91b314f59955a4e4d4e80d8edf11d","repository":{}}"#,
            br#"{"action":"opened","number":-1,"pull_request":{}}"#,
            deep.as_bytes(),
        ];
        for body in bodies {
            for event in ["push", "pull_request"] {
                assert!(
                    parse_event(event, body).is_err(),
                    "{event} {:?}",
                    String::from_utf8_lossy(&body[..body.len().min(40)])
                );
            }
        }
        // Aninhamento absurdo dentro de um campo ignorado: o serde_json pula sem recursão,
        // então o evento ainda é lido e a pilha não estoura.
        let nested = PUSH.replace(
            "\"commits\": [",
            &format!("\"x\": {}{}, \"commits\": [", "[".repeat(100_000), "]".repeat(100_000)),
        );
        assert!(matches!(parse_event("push", nested.as_bytes()), Ok(Event::Push { .. })));
        // PR sem base.repo (não ocorre na prática) é erro, não pânico.
        let no_base =
            PULL_REQUEST.replace("ACTION", "opened").replace(r#""repo": {"id": 1296269"#, r#""x": {"id": 1296269"#);
        assert!(parse_event("pull_request", no_base.as_bytes()).is_err());
    }

    #[test]
    fn git_urls_map_to_repo_names() {
        for url in [
            "https://github.com/Octocat/Hello-World",
            "https://github.com/Octocat/Hello-World.git",
            "https://github.com/octocat/hello-world/",
            "https://github.com/octocat/hello-world.git/",
            "HTTPS://GitHub.com/OCTOCAT/HELLO-WORLD.git",
        ] {
            assert_eq!(repo_of_git_url(url).as_deref(), Some("octocat/hello-world"), "{url}");
        }
        assert_eq!(repo_of_git_url("https://github.com/a_b/x.y_z-1.git").as_deref(), Some("a_b/x.y_z-1"));
        for bad in [
            "",
            "https://github.com/",
            "https://github.com/octocat",
            "https://github.com/octocat/",
            "https://github.com/a/b/c",
            "https://github.com/a/b/tree/main",
            "http://github.com/a/b",
            "https://gitlab.com/a/b",
            "https://github.com.evil.com/a/b",
            "https://evil.com/github.com/a/b",
            "https://x@github.com/a/b",
            "https://github.com:443/a/b",
            "https://github.com/a/b?x=1",
            "https://github.com/a/b#x",
            "https://github.com/a/..",
            "https://github.com/a/.git",
            "https://github.com//b",
            "git@github.com:a/b.git",
            "https://github.com/é/b",
            "https://github.comé/a/b",
        ] {
            assert_eq!(repo_of_git_url(bad), None, "{bad}");
        }
        // O que o push traz em clone_url casa com o full_name do mesmo payload.
        assert!(matches!(parse_event("push", PUSH.as_bytes()), Ok(Event::Push { repo, .. })
            if Some(&repo) == repo_of_git_url("https://github.com/Octocat/Hello-World.git").as_ref()));
    }
}
