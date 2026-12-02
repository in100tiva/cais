## O que muda

<!-- Descreva a mudança em 1-3 frases. Link para a issue: "Closes #123" -->

## Tipo de mudança

- [ ] Correção de bug
- [ ] Nova funcionalidade
- [ ] Segurança
- [ ] Painel web
- [ ] Documentação
- [ ] CI ou build

## Como foi testado

<!-- Comandos executados e o que foi observado. -->

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
# mexeu no painel:
cd web && bun run build
```

## Checklist

- [ ] `cargo fmt`, `clippy` e testes passam
- [ ] Adicionei ou atualizei testes quando fazia sentido
- [ ] Mexi no painel: rodei `bun run build`, versionei o `web/dist` e traduzi os textos novos nos 6 idiomas
- [ ] Atualizei a documentação afetada (`README.md` ou `docs/`)
- [ ] **Não** incluí tokens, segredos de apps ou dados do diretório de dados no diff

## Notas para revisão

<!-- Decisões de design, trade-offs, modelo de ameaça (se tocar cofre, TLS, proxy, autenticação ou webhook). -->
