# Contribuindo com o cais

Obrigado pelo interesse! O cais tem uma regra acima das outras: **continuar sendo um binário
só**. Nada de Postgres, Redis, Traefik ou containers de controle ao lado dele. Contribuições
que tornem obrigatório um serviço extra são recusadas; o resto é bem-vindo.

## Antes de abrir uma issue

- **Bug?** Use o template **🐞 Bug** e tire dos logs tokens, domínios privados e IPs.
- **Ideia ou dúvida?** Prefira as [Discussões](https://github.com/in100tiva/cais/discussions).
- **Vulnerabilidade?** Siga o [SECURITY.md](SECURITY.md), nunca em canal público.
- **Primeira contribuição?** Procure as issues com a label
  [`good first issue`](https://github.com/in100tiva/cais/labels/good%20first%20issue).

## Ambiente de desenvolvimento

| Ferramenta | Versão | Para quê |
| --- | --- | --- |
| Rust | 1.89+ (edition 2024) | núcleo, sempre |
| Docker com BuildKit e git | Docker 28+ | rodar deploys de verdade |
| Bun e Node.js | Bun 1.2+, Node 20+ | só para mexer no painel (`web/`) |

```sh
git clone https://github.com/in100tiva/cais.git
cd cais

# núcleo: o mesmo que a CI roda
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# painel: Vite em http://localhost:5173, com a API em 127.0.0.1:8700
cd web && bun install --frozen-lockfile && bun run dev
```

Os testes unitários não precisam de Docker nem de rede externa.

### Mexeu no painel?

O binário embute a pasta `web/dist` (via `rust-embed`), e ela fica versionada. Depois de mudar
`web/src`:

1. Rode `bun run build` em `web/`. Ele confere as traduções, a UI, os testes e os tipos, e
   gera o `web/dist`.
2. Versione o `web/dist` no mesmo PR.

Todo texto novo do painel entra nos 6 idiomas de `web/src/i18n/locales/`; o
`bun run check:i18n` aponta a chave que faltar.

## Padrões de código

- **Rust:** `cargo fmt` e `cargo clippy` sem avisos. Sem `.unwrap()` em caminho de requisição.
- **Comandos externos** (`docker`, `git`): sempre por vetor de argumentos, nunca por shell.
- **Dependências:** dependência nova só com justificativa no PR, porque o binário pequeno faz
  parte do produto. O `cargo tree | grep -E "aws-lc-rs|openssl-sys"` precisa sair vazio.
- **Painel:** Preact com TypeScript, sem `any` novo, e todo texto pelo i18n.
- **Segredos:** nunca em log, linha de comando ou imagem. Fixtures usam só chaves geradas para
  teste, marcadas como tal.
- **Commits:** [Conventional Commits](https://www.conventionalcommits.org/pt-br/):
  `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `ci:`, `chore:`.
- **Segurança:** PR que toque cofre, TLS, proxy, autenticação ou webhook explica o modelo de
  ameaça no corpo.

## Processo de PR

1. Mudança grande? Abra uma issue antes, para alinhar a abordagem.
2. Faça *fork* e crie a branch a partir de `main` (`feat/minha-feature`).
3. Mantenha o PR pequeno e com um assunto só.
4. Preencha o template: o que muda, como foi testado, checklist.
5. A CI precisa ficar verde (formatação, clippy e testes).
6. Um mantenedor revisa; é preciso uma aprovação para o merge.

## O que ganha merge rápido

- Correção com teste de regressão.
- Novo tipo de projeto detectado pelo build sem Dockerfile, com teste do plano gerado.
- Template novo no catálogo 1-clique (`templates/catalog.json`) que funcione sem ajuste manual.
- Tradução revisada por quem fala o idioma.
- Documentação clara, com exemplo que roda.

## Código de conduta

Ao participar, você concorda com o [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Licença

Ao enviar uma contribuição, você concorda que ela seja licenciada sob a
[Apache-2.0](LICENSE), como o resto do projeto (seção 5 da licença).
