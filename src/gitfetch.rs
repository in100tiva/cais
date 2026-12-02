//! Monta (sem executar nada) os comandos git que trazem a ponta de UM ref, rasa, para um diretório
//! vazio. O segredo só existe em `GitStep::env`; `args` e `log_line` podem ir para o log do deploy.
//! Só usa recursos presentes no git 2.34 (GIT_CONFIG_COUNT é do 2.31, GIT_CONFIG_GLOBAL do 2.32).

/// Só pontas de ref. Sem commit avulso: um push constrói a ponta atual da branch acompanhada, e
/// assim um webhook antigo reenviado não consegue voltar o app para trás. `PullRequest(n)` busca
/// `refs/pull/{n}/head` para preview isolado.
pub enum Target<'a> {
    /// HEAD do remoto (o que `git clone` sem `--branch` faria).
    DefaultBranch,
    Branch(&'a str),
    /// Separado de `Branch` para o nome nunca ser ambíguo: cada um pede o seu namespace de ref.
    Tag(&'a str),
    /// Referência imutável de pull request no repositório base (`refs/pull/{n}/head`).
    PullRequest(u64),
}

pub struct GitStep {
    /// "init" | "fetch" | "checkout" | "rev-parse": `args[0]` é "-C" em três dos quatro passos,
    /// então é por aqui que o executor diz qual deles falhou.
    pub name: &'static str,
    pub args: Vec<String>,
    /// Inclui segredos: nunca gravar em log.
    pub env: Vec<(String, String)>,
    pub log_line: String,
}

// Debug manual: um `{:?}` descuidado não pode despejar o env com o token.
impl std::fmt::Debug for GitStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GitStep({})", self.log_line)
    }
}

/// Variáveis do processo pai que o executor pode repassar ao git; ele chama `Command::env_clear()`
/// e copia só estas (as que existirem), depois aplica `GitStep::env`. Lista de permissão e não de
/// bloqueio: variável nova do git (trace, TLS, diretório de objetos) nasce bloqueada.
/// - PATH: o git acha os próprios auxiliares (git-remote-https) e, no Windows, as DLLs.
/// - HOME: pedida por precaução; a config de usuário já é ignorada e o plano passou sem ela
///   no Windows (não medido no Linux).
/// - LANG, LC_ALL: idioma e codificação das mensagens que vão para o log do deploy.
/// - HTTPS_PROXY/https_proxy, NO_PROXY/no_proxy: servidor atrás de proxy de saída (a libcurl lê
///   as duas grafias). HTTP_PROXY e ALL_PROXY ficam de fora: só existe https aqui.
#[cfg(not(windows))]
pub const ENV_ALLOW: &[&str] =
    &["PATH", "HOME", "LANG", "LC_ALL", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"];

/// Igual à lista acima, mais o que o git para Windows exige (medido pelos testes de tests/live.rs):
/// - SystemRoot: sem ela o fetch morre com "Could not resolve host: github.com" (medido).
///
/// TEMP e TMP ficaram de fora: os quatro passos passam sem elas (git 2.56.1.windows.1).
#[cfg(windows)]
pub const ENV_ALLOW: &[&str] =
    &["PATH", "HOME", "LANG", "LC_ALL", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SystemRoot"];

const REDACTED: &str = "[REDACTED]";

fn is_valid_token_charset(t: &str) -> bool {
    (20..=2048).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Só personal access token (clássico `ghp_`, fine-grained `github_pat_`): o token fica guardado
/// e é reusado a cada deploy, e os de instalação/OAuth vencem (o `ghs_` em 1 hora). O GitHub não
/// documenta alfabeto nem tamanho, por isso a folga (`.`, `-`, 20..=2048). A mensagem de erro
/// nunca repete o valor.
pub fn validate_token(t: &str) -> Result<(), String> {
    if ["ghs_", "gho_", "ghu_", "ghr_"].iter().any(|p| t.starts_with(p)) {
        return Err("token: tokens de instalação e OAuth (ghs_, gho_, ghu_, ghr_) expiram e não podem ser guardados; use um personal access token (ghp_... ou github_pat_...)".into());
    }
    let ok = ["ghp_", "github_pat_"].iter().any(|p| t.starts_with(p)) && is_valid_token_charset(t);
    ok.then_some(())
        .ok_or_else(|| "token: esperado um personal access token do GitHub (ghp_... ou github_pat_...)".into())
}

/// Valida token efêmero em memória emitido por GitHub App (`ghs_...`) ou PAT já válido.
/// Nunca deve ser usado para tokens persistidos em banco.
pub fn validate_ephemeral_token(t: &str) -> Result<(), String> {
    if t.starts_with("ghs_") && is_valid_token_charset(t) {
        return Ok(());
    }
    validate_token(t)
}

/// Troca o token e a forma base64 que vai no cabeçalho por um marcador. Token vazio (deploy sem
/// token) devolve o texto como veio, para o executor poder chamar em toda linha sem pensar.
pub fn redact(text: &str, token: &str) -> String {
    if token.is_empty() {
        return text.to_string();
    }
    text.replace(token, REDACTED).replace(&basic(token), REDACTED)
}

fn basic(token: &str) -> String {
    base64(format!("x-access-token:{token}").as_bytes())
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// Mesma regra do `validate_git_url` do cais: só https, sem credenciais, porta, query ou `%`.
fn validate_url(s: &str) -> Result<(), String> {
    let ok = s.len() <= 500
        && s.strip_prefix("https://").is_some_and(|rest| {
            rest.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/~".contains(&b))
        });
    ok.then_some(()).ok_or_else(|| "git_url: só https://host/caminho, sem credenciais nem query".into())
}

/// Com token a url tem de ser exatamente https://github.com/dono/repo: o token é do GitHub e
/// não pode ser oferecido a outro host. shortcut: sem GitHub Enterprise; evoluir com host configurável.
pub fn validate_github_repo(url: &str) -> Result<(), String> {
    let parts: Vec<&str> = url.strip_prefix("https://github.com/").map(|p| p.split('/').collect()).unwrap_or_default();
    let ok = parts.len() == 2 && parts.iter().all(|p| !p.is_empty() && !p.starts_with('.'));
    ok.then_some(()).ok_or_else(|| "token só é aceito com https://github.com/dono/repo".into())
}

/// Vale para branch e para tag: as duas viram o fim de um refspec.
pub fn validate_ref_name(s: &str) -> Result<(), String> {
    let ok = (1..=200).contains(&s.len())
        && s != "HEAD"
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        && !s.contains("..")
        && !s.contains("//")
        && !s.ends_with('.')
        && !s.ends_with('/')
        && s.split('/').all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"));
    ok.then_some(()).ok_or_else(|| "branch ou tag inválida".into())
}

fn validate_dir(s: &str) -> Result<(), String> {
    let ok = !s.is_empty() && s.len() <= 1000 && !s.starts_with('-') && !s.chars().any(char::is_control);
    ok.then_some(()).ok_or_else(|| "diretório de destino inválido".into())
}

fn step(name: &'static str, args: &[&str], config: &[(String, String)], note: &str) -> GitStep {
    let mut env: Vec<(String, String)> = [
        ("GIT_TERMINAL_PROMPT", "0"),
        // Vazio (e não ausente) também impede o recuo para SSH_ASKPASS e core.askPass.
        ("GIT_ASKPASS", ""),
        // Sem config de sistema/usuário: nada de credential helper, filtro LFS, insteadOf ou proxy alheio.
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        // Equivale a protocol.allow=never + protocol.https.allow=always.
        ("GIT_ALLOW_PROTOCOL", "https"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    env.push(("GIT_CONFIG_COUNT".into(), config.len().to_string()));
    for (i, (k, v)) in config.iter().enumerate() {
        env.push((format!("GIT_CONFIG_KEY_{i}"), k.clone()));
        env.push((format!("GIT_CONFIG_VALUE_{i}"), v.clone()));
    }
    GitStep {
        name,
        args: args.iter().map(|s| s.to_string()).collect(),
        env,
        log_line: format!("git {}{note}", args.join(" ")),
    }
}

pub fn fetch_plan(url: &str, target: Target, token: Option<&str>, dir: &str) -> Result<Vec<GitStep>, String> {
    build_fetch_plan(url, target, token, dir, false)
}

/// Plano de fetch aceitando token efêmero em memória (`ghs_` de GitHub App), nunca persistido.
pub fn fetch_plan_ephemeral(url: &str, target: Target, token: Option<&str>, dir: &str) -> Result<Vec<GitStep>, String> {
    build_fetch_plan(url, target, token, dir, true)
}

fn build_fetch_plan(
    url: &str,
    target: Target,
    token: Option<&str>,
    dir: &str,
    allow_ephemeral: bool,
) -> Result<Vec<GitStep>, String> {
    validate_url(url)?;
    validate_dir(dir)?;
    let refspec = match target {
        Target::DefaultBranch => "HEAD".to_string(),
        Target::Branch(b) => validate_ref_name(b).map(|()| format!("refs/heads/{b}"))?,
        Target::Tag(t) => validate_ref_name(t).map(|()| format!("refs/tags/{t}"))?,
        Target::PullRequest(n) if n > 0 => format!("refs/pull/{n}/head"),
        Target::PullRequest(_) => return Err("número de pull request inválido".into()),
    };
    let mut base: Vec<(String, String)> = [
        ("credential.helper", ""),
        // O conteúdo do repositório não é confiável: nenhum hook roda. Links simbólicos são
        // mantidos como links (o build precisa deles: `Dockerfile -> deploy/Dockerfile`,
        // pastas compartilhadas); quem lê o checkout como root usa symlink_metadata/create_new
        // em nomes fixos e nunca segue link (deploy.rs).
        ("core.hooksPath", "/dev/null"),
        // Repositório renomeado passa a falhar; em troca o cabeçalho nunca segue um redirect.
        ("http.followRedirects", "false"),
        ("init.defaultBranch", "main"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let plain = base.clone();
    let mut note = "";
    if let Some(t) = token {
        if allow_ephemeral {
            validate_ephemeral_token(t)?;
        } else {
            validate_token(t)?;
        }
        validate_github_repo(url)?;
        // Chave com a url do repositório (e não só o host): o git envia o cabeçalho para ela e
        // para o que estiver abaixo dela. A mesma chave também casa com o mesmo repositório
        // escrito com usuário (https://x@github.com/...) ou com :443; é o mesmo host e o mesmo
        // repositório, e validate_url recusa as duas grafias.
        base.push((format!("http.{url}.extraHeader"), format!("Authorization: Basic {}", basic(t))));
        note = "  [com token]";
    }
    Ok(vec![
        step("init", &["init", "-q", "--", dir], &plain, ""),
        // Url direto no fetch, sem `remote add`: .git/config fica sem remote. A url (nunca o
        // token, que não faz parte dela) ainda fica em .git/FETCH_HEAD; quem chama apaga o .git
        // antes do build de qualquer forma.
        step(
            "fetch",
            &["-C", dir, "fetch", "--depth", "1", "--no-tags", "--no-recurse-submodules", "--", url, &refspec],
            &base,
            note,
        ),
        // FETCH_HEAD de tag anotada é o objeto da tag; o checkout desce até o commit.
        step("checkout", &["-C", dir, "checkout", "-q", "--detach", "FETCH_HEAD"], &plain, ""),
        // Registra no log o commit que foi de fato para o build.
        step("rev-parse", &["-C", dir, "rev-parse", "HEAD"], &plain, ""),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://github.com/org/repo.git";
    const TOKEN: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";

    fn args(target: Target) -> Vec<Vec<String>> {
        fetch_plan(URL, target, None, "/w/d").unwrap().into_iter().map(|s| s.args).collect()
    }

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn base64_rfc4648_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
        assert_eq!(base64(&[0xfb, 0xff, 0xfe]), "+//+");
    }

    #[test]
    fn exact_args_per_target() {
        let fetch =
            |r: &str| v(&["-C", "/w/d", "fetch", "--depth", "1", "--no-tags", "--no-recurse-submodules", "--", URL, r]);
        let init = v(&["init", "-q", "--", "/w/d"]);
        let head = v(&["-C", "/w/d", "checkout", "-q", "--detach", "FETCH_HEAD"]);
        let rev = v(&["-C", "/w/d", "rev-parse", "HEAD"]);
        assert_eq!(args(Target::DefaultBranch), [init.clone(), fetch("HEAD"), head.clone(), rev.clone()]);
        assert_eq!(
            args(Target::Branch("feature/x-1")),
            [init.clone(), fetch("refs/heads/feature/x-1"), head.clone(), rev.clone()]
        );
        assert_eq!(args(Target::Tag("v1.2.0")), [init, fetch("refs/tags/v1.2.0"), head, rev]);
    }

    #[test]
    fn steps_are_named_in_order() {
        for token in [None, Some(TOKEN)] {
            let plan = fetch_plan(URL, Target::Tag("v1"), token, "/w/d").unwrap();
            assert_eq!(plan.iter().map(|s| s.name).collect::<Vec<_>>(), ["init", "fetch", "checkout", "rev-parse"]);
        }
    }

    #[test]
    fn env_allow_is_a_short_list_without_git_or_tls_overrides() {
        for k in ["PATH", "HOME", "LANG", "LC_ALL", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"] {
            assert!(ENV_ALLOW.contains(&k), "{k}");
        }
        assert_eq!(ENV_ALLOW.contains(&"SystemRoot"), cfg!(windows));
        assert!(ENV_ALLOW.len() <= 11);
        for (i, k) in ENV_ALLOW.iter().enumerate() {
            let up = k.to_uppercase();
            assert!(
                !up.starts_with("GIT_")
                    && !up.starts_with("SSL_")
                    && !up.starts_with("SSH_")
                    && !up.starts_with("CURL_"),
                "{k}"
            );
            assert!(!ENV_ALLOW[..i].contains(k), "{k} repetida");
            // O plano não pode depender de herdar algo que ele mesmo define.
            let plan = fetch_plan(URL, Target::DefaultBranch, Some(TOKEN), "/w/d").unwrap();
            assert!(plan.iter().all(|s| s.env.iter().all(|(key, _)| key != k)), "{k}");
        }
    }

    #[test]
    fn secret_only_in_env_of_the_fetch_step() {
        let b64 = basic(TOKEN);
        for target in [Target::DefaultBranch, Target::Branch("main"), Target::Tag("v1.0")] {
            let plan = fetch_plan(URL, target, Some(TOKEN), "/w/d").unwrap();
            for (i, s) in plan.iter().enumerate() {
                let public = format!("{} {} {s:?}", s.args.join(" "), s.log_line);
                assert!(
                    !public.contains(TOKEN) && !public.contains(&b64) && !public.contains("Authorization"),
                    "{public}"
                );
                let secret = s.env.iter().any(|(k, v)| k.contains(TOKEN) || v.contains(TOKEN) || v.contains(&b64));
                assert_eq!(secret, i == 1, "passo {i}");
            }
        }
    }

    #[test]
    fn header_key_is_scoped_to_the_repo_url_and_config_is_well_formed() {
        let plan = fetch_plan(URL, Target::Branch("main"), Some(TOKEN), "/w/d").unwrap();
        let get = |s: &GitStep, k: &str| s.env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        let fetch = &plan[1];
        let n: usize = get(fetch, "GIT_CONFIG_COUNT").unwrap().parse().unwrap();
        let key = get(fetch, &format!("GIT_CONFIG_KEY_{}", n - 1)).unwrap();
        assert_eq!(key, "http.https://github.com/org/repo.git.extraHeader");
        assert_eq!(
            get(fetch, &format!("GIT_CONFIG_VALUE_{}", n - 1)).unwrap(),
            format!("Authorization: Basic {}", basic(TOKEN))
        );
        for s in &plan {
            let n: usize = get(s, "GIT_CONFIG_COUNT").unwrap().parse().unwrap();
            for i in 0..n {
                assert!(
                    get(s, &format!("GIT_CONFIG_KEY_{i}")).is_some()
                        && get(s, &format!("GIT_CONFIG_VALUE_{i}")).is_some()
                );
            }
            assert!(get(s, &format!("GIT_CONFIG_KEY_{n}")).is_none());
            assert_eq!(get(s, "GIT_TERMINAL_PROMPT").as_deref(), Some("0"));
            assert_eq!(get(s, "GIT_ALLOW_PROTOCOL").as_deref(), Some("https"));
            assert_eq!(get(s, "GIT_ASKPASS").as_deref(), Some(""));
        }
    }

    #[test]
    fn token_is_only_offered_to_github_repo_urls() {
        for bad in [
            "https://evil.example/org/repo",
            "https://github.com.evil.example/o/r",
            "https://github.com/org",
            "https://github.com/org/repo/extra",
            "https://github.com/org/",
            "https://github.com/../repo",
            "https://GitHub.com/o/r",
        ] {
            let e = fetch_plan(bad, Target::Branch("main"), Some(TOKEN), "/w/d").unwrap_err();
            assert!(!e.contains(TOKEN), "{bad}");
            fetch_plan(bad, Target::Branch("main"), None, "/w/d").unwrap();
        }
    }

    #[test]
    fn hostile_inputs_are_rejected() {
        let plan = |url, target, dir| fetch_plan(url, target, None, dir);
        for bad in [
            "",
            "ext::sh -c id",
            "ssh://git@github.com/o/r",
            "git@github.com:o/r",
            "file:///etc",
            "http://github.com/o/r",
            "https://",
            "https://-o/r",
            "https://u:p@github.com/o/r",
            "https://github.com/o/r?x=1",
            "https://github.com/o/r#f",
            "https://github.com/o/r --upload-pack=x",
            "https://github.com/o/r\n",
            "https://github.com:444/o/r",
            "https://github.com/%2e%2e/r",
            "--upload-pack=x",
        ] {
            assert!(plan(bad, Target::DefaultBranch, "/w/d").is_err(), "{bad}");
        }
        for bad in [
            "",
            "-x",
            "--upload-pack=x",
            "a..b",
            "a b",
            "a\nb",
            "x.lock",
            "a//b",
            "a/",
            "a.",
            "a:b",
            "+a",
            "a~1",
            "a^",
            "a@{1}",
            "a*",
            "refs/heads/é",
            "HEAD",
            ".hidden",
            "a/.b",
            "a.lock/b",
        ] {
            assert!(plan(URL, Target::Branch(bad), "/w/d").is_err(), "{bad}");
            assert!(plan(URL, Target::Tag(bad), "/w/d").is_err(), "{bad}");
        }
        for bad in ["", "-x", "--template=/evil", "/w/a\nb", "/w/a\0b"] {
            assert!(plan(URL, Target::DefaultBranch, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn token_shape() {
        validate_token(TOKEN).unwrap();
        validate_token(&format!("github_pat_{}_{}", "A".repeat(22), "b".repeat(59))).unwrap();
        let (short, long) = ("ghp_abc".to_string(), format!("ghp_{}", "a".repeat(2048)));
        for bad in [
            "",
            &short,
            &long,
            "abcdefghijklmnopqrstuvwxyz0123456789abcd",
            "ghp_abcdefghijklmnop qrstuvwxyz",
            "ghp_abcdefghijklmnopqrstuvwxyz\n",
            "ghp_abcdefghijklmnopqrstuvwxyz\r\nX-Evil: 1",
            "Bearer ghp_abcdefghijklmnopqrstuvwxyz",
            "GHP_abcdefghijklmnopqrstuvwxyz0123456789",
        ] {
            let e = validate_token(bad).unwrap_err();
            assert!(bad.len() < 8 || !e.contains(bad));
            assert!(!e.contains("expiram"), "{e}");
            assert!(fetch_plan("https://github.com/o/r", Target::DefaultBranch, Some(bad), "/w/d").is_err());
        }
    }

    #[test]
    fn expiring_tokens_are_refused_with_the_reason() {
        let tail = "abcdefghijklmnopqrstuvwxyz0123456789";
        for bad in [
            format!("ghs_{tail}"),
            format!("gho_{tail}"),
            format!("ghu_{tail}"),
            format!("ghr_{tail}"),
            "ghs_123456_eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIxIn0.c2ln-YXR1cmU".to_string(),
            "ghs_x".to_string(),
        ] {
            let e = validate_token(&bad).unwrap_err();
            assert!(
                e.contains("expiram") && e.contains("não podem ser guardados") && e.contains("personal access token"),
                "{e}"
            );
            assert!(!e.contains(&bad) && !e.contains(tail) && !e.contains("eyJ"), "{e}");
            assert_eq!(fetch_plan("https://github.com/o/r", Target::DefaultBranch, Some(&bad), "/w/d").unwrap_err(), e);
        }
    }

    #[test]
    fn redact_hides_token_and_header_value() {
        let text = format!(
            "fatal: {TOKEN} em https://x-access-token:{TOKEN}@github.com e Authorization: Basic {}",
            basic(TOKEN)
        );
        let out = redact(&text, TOKEN);
        assert!(!out.contains(TOKEN) && !out.contains(&basic(TOKEN)));
        assert_eq!(out.matches(REDACTED).count(), 3);
        assert_eq!(redact("nada aqui", TOKEN), "nada aqui");
        assert_eq!(redact("abc", ""), "abc");
    }

    #[test]
    fn pull_request_target_and_ephemeral_ghs_token_work_without_weakening_validate_token() {
        assert_eq!(
            args(Target::PullRequest(42))[1],
            v(&[
                "-C",
                "/w/d",
                "fetch",
                "--depth",
                "1",
                "--no-tags",
                "--no-recurse-submodules",
                "--",
                URL,
                "refs/pull/42/head"
            ])
        );
        assert!(fetch_plan(URL, Target::PullRequest(0), None, "/w/d").is_err());

        let ghs = "ghs_1234567890abcdefghijklmnopqrstuvwxyz";
        assert!(fetch_plan(URL, Target::PullRequest(42), Some(ghs), "/w/d").is_err());

        let plan = fetch_plan_ephemeral(URL, Target::PullRequest(42), Some(ghs), "/w/d").unwrap();
        assert_eq!(plan[1].name, "fetch");
        let n: usize = plan[1].env.iter().find(|(k, _)| k == "GIT_CONFIG_COUNT").unwrap().1.parse().unwrap();
        let cfg_k = &plan[1].env.iter().find(|(k, _)| k == &format!("GIT_CONFIG_KEY_{}", n - 1)).unwrap().1;
        let cfg_v = &plan[1].env.iter().find(|(k, _)| k == &format!("GIT_CONFIG_VALUE_{}", n - 1)).unwrap().1;
        assert_eq!(cfg_k, &format!("http.{URL}.extraHeader"));
        assert_eq!(cfg_v, &format!("Authorization: Basic {}", basic(ghs)));
        assert!(plan[1].log_line.contains("[com token]") && !plan[1].log_line.contains(ghs));
        assert!(
            fetch_plan_ephemeral("https://evil.example/org/repo", Target::PullRequest(1), Some(ghs), "/w/d").is_err()
        );
        assert!(
            fetch_plan_ephemeral(URL, Target::DefaultBranch, Some("gho_abcdefghijklmnopqrstuvwxyz"), "/w/d").is_err()
        );
        assert!(fetch_plan_ephemeral(URL, Target::DefaultBranch, Some("ghs_short"), "/w/d").is_err());
    }
}
