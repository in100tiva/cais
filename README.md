<h1>
  <img src="docs/logo.svg" alt="Cais" width="32" height="32" align="absmiddle" />
  &nbsp;cais
</h1>

[![CI](https://github.com/in100tiva/cais/actions/workflows/ci.yml/badge.svg)](https://github.com/in100tiva/cais/actions/workflows/ci.yml)
[![Licença: Apache-2.0](https://img.shields.io/badge/licen%C3%A7a-Apache--2.0-blue.svg)](LICENSE)

<p align="center">
  <img src="docs/preview.png" alt="Painel do cais: visão geral do servidor e o log de um deploy" width="100%">
</p>

Plataforma de deploy em **um binário só**, escrita em Rust. Você aponta para um repositório
do GitHub (ou uma imagem Docker) e o cais constrói, publica com HTTPS e troca a versão sem
derrubar o site — na sua própria VPS.

A meta é ser o caminho mais simples para sair da Vercel: sem Postgres, sem Redis, sem
Traefik, sem dezenas de containers de controle. Um arquivo executável, um banco SQLite e o
Docker que já está no servidor.

> **Estado: alfa.** O núcleo (etapas 1 a 3 do roteiro) foi testado em uma VPS real. O painel
> web e os recursos que vieram depois têm testes automatizados, mas ainda não rodaram em
> produção, e a API pode mudar. Veja [Estado e roteiro](#estado-e-roteiro) e
> [Limites conhecidos](#limites-conhecidos) antes de usar em produção.

## O que já faz

- **Deploy por imagem ou por Git** — clona o commit, constrói e sobe o container.
- **Build sem Dockerfile** — detecta Next.js, Vite e Node e gera um Dockerfile enxuto, com
  processo sem root. Se o repositório tem Dockerfile, ele é usado.
- **Troca sem queda** — a versão nova sobe ao lado da antiga, passa pela checagem de saúde,
  recebe o tráfego, e só então a antiga é drenada e removida. Se a nova falhar, a antiga
  continua no ar.
- **Proxy próprio com HTTPS automático** — certificados Let's Encrypt (TLS-ALPN-01), HTTP/2,
  WebSocket, redirecionamento para HTTPS.
- **Deploy automático por push** — webhook do GitHub com assinatura HMAC-SHA256 conferida.
- **Repositórios privados** — token de leitura do GitHub por app, nunca gravado em log,
  linha de comando ou imagem.
- **Variáveis de ambiente** — entregues ao container e, no build, como segredo do BuildKit
  (não ficam no histórico da imagem).
- **Logs de deploy ao vivo** por Server-Sent Events.
- **Painel web** embutido no binário, em 6 idiomas, com login em dois fatores (TOTP) e papéis
  `admin`, `write`, `deploy` e `read`.
- **Segredos cifrados** — variáveis, segredos de build e tokens Git ficam cifrados no SQLite
  (AES-256-GCM, chave por app).
- **Docker Compose, bancos e volumes** — stacks com vários serviços, PostgreSQL, Redis, MySQL,
  MariaDB e MongoDB gerenciados, e volumes persistentes.
- **Backups e alertas** — backups agendados para S3 ou R2, tarefas cron por app, monitores de
  uptime e avisos por Telegram, Discord, Slack, ntfy, e-mail ou webhook.
- **Catálogo 1-clique** — 10 serviços prontos (n8n, Umami, PocketBase, KeyHybrid…) com os
  segredos gerados e as variáveis já ligadas.
- **Integrações** — Cloudflare (DNS, Tunnel, Access e R2) com um token só, GitHub App, prévias
  de pull request, cofres de segredos externos (KeyHybrid, Infisical, Doppler, Vault/OpenBao),
  vários servidores com `cais agent` e Tailscale, e servidor MCP.
- **Leve** — painel e proxy usaram cerca de 10 MB de RAM cada nos testes.

## Telas

| Visão geral | Deploy sem queda | Catálogo 1-clique |
| :---: | :---: | :---: |
| <img src="docs/screenshots/visao-geral.png" alt="Visão geral: CPU, memória, disco e aplicações no ar" width="260"> | <img src="docs/screenshots/deploy.png" alt="Log ao vivo de um deploy: build, health check e troca de tráfego" width="260"> | <img src="docs/screenshots/catalogo.png" alt="Catálogo com PostgreSQL, Redis, n8n, Evolution API, PocketBase e KeyHybrid" width="260"> |

## Como funciona

```
                      ┌────────────────────────────── VPS ──────────────────────────────┐
 navegador ──443/80──►│ cais proxy ──127.0.0.1:20000-29999──► containers dos apps        │
 GitHub ───webhook───►│     │  (só POST /hooks/github)                 ▲                 │
                      │     ▼                                          │ docker build/run│
 você ──túnel SSH────►│ cais (API em 127.0.0.1:8700) ── fila ── worker ┘                 │
                      │            └──────── SQLite (data/cais.db) ────────┘             │
                      └──────────────────────────────────────────────────────────────────┘
```

São **dois processos do mesmo binário**, de propósito: reiniciar ou atualizar o painel não
derruba os sites.

| Processo     | Papel                                                              |
| ------------ | ------------------------------------------------------------------ |
| `cais`       | API de administração, fila de deploys e motor de build/deploy.     |
| `cais proxy` | Proxy reverso público, certificados e roteamento por domínio.      |

Os dois compartilham o mesmo SQLite. O proxy relê as rotas a cada segundo; o painel nunca
fica exposto à internet — só o caminho do webhook passa pelo proxy.

## Requisitos

- Linux com **Docker 28 ou mais novo** (com BuildKit/buildx) e **git**.
- Portas 80 e 443 livres para o proxy, se for usar HTTPS automático.
- Para compilar: Rust 1.89 ou mais novo.

## Instalação

```sh
git clone https://github.com/in100tiva/cais.git
cd cais
cargo build --release
# binário em target/release/cais
```

Sem Rust no servidor, dá para compilar dentro de um container:

```sh
docker run --rm -v "$PWD":/src -w /src rust:1-bullseye cargo build --release
```

## Primeiros passos

1. **Suba o painel.** No primeiro start ele grava o token de admin e o segredo do webhook em
   arquivos `0600` dentro do diretório de dados:

   ```sh
   CAIS_DATA=/var/lib/cais ./cais
   ```

   Guarde o conteúdo de `/var/lib/cais/admin-token` no seu cofre de senhas e apague o arquivo.

2. **Suba o proxy** (mesmo `CAIS_DATA`). Emitir certificado significa aceitar os
   [termos do Let's Encrypt](https://letsencrypt.org/repository/), então isso é uma escolha
   explícita:

   ```sh
   CAIS_DATA=/var/lib/cais CAIS_ACME_AGREE_TOS=1 ./cais proxy
   ```

   Só HTTP, para testar: `CAIS_PROXY_HTTPS=off CAIS_PROXY_HTTP=127.0.0.1:8080 ./cais proxy`.

3. **Cadastre um app e faça o deploy.** A API só escuta em `127.0.0.1`; da sua máquina, use
   um túnel SSH (`ssh -L 8700:127.0.0.1:8700 servidor`).

   ```sh
   TOKEN=...   # o token de admin
   curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -X POST http://127.0.0.1:8700/api/apps \
     -d '{"name":"site","git_url":"https://github.com/voce/seu-site.git","domain":"site.exemplo.com","auto_deploy":true}'

   curl -s -H "Authorization: Bearer $TOKEN" -X POST http://127.0.0.1:8700/api/apps/1/deploy
   curl -N -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8700/api/deployments/1/logs
   ```

   Aponte o DNS de `site.exemplo.com` para o servidor; o certificado é emitido sozinho.

## Configuração

Tudo por variável de ambiente.

| Variável              | Padrão           | Para quê                                                                 |
| --------------------- | ---------------- | ------------------------------------------------------------------------ |
| `CAIS_DATA`           | `./data`         | Diretório de dados (banco, segredos, certificados). **Igual nos dois processos.** |
| `CAIS_LISTEN`         | `127.0.0.1:8700` | Endereço da API de administração.                                        |
| `CAIS_DOCKER`         | `docker`         | Executável do Docker.                                                    |
| `CAIS_PROXY_HTTP`     | `0.0.0.0:80`     | Escuta HTTP do proxy (`off` desliga).                                    |
| `CAIS_PROXY_HTTPS`    | `0.0.0.0:443`    | Escuta HTTPS do proxy (`off` desliga).                                   |
| `CAIS_ACME_AGREE_TOS` | —                | `1` para aceitar os termos do Let's Encrypt. Obrigatório com HTTPS.      |
| `CAIS_ACME_URL`       | `production`     | `production`, `staging` ou a URL de outro diretório ACME.                |
| `CAIS_ACME_CA`        | —                | Arquivo PEM de CA extra para falar com o servidor ACME (testes).         |

## API

Todas as rotas em `/api` exigem `Authorization: Bearer <token de admin>`.

| Método e caminho                 | O que faz                                              |
| -------------------------------- | ------------------------------------------------------ |
| `GET /api/apps`                  | Lista os apps.                                         |
| `POST /api/apps`                 | Cria ou atualiza um app (pelo `name`).                 |
| `DELETE /api/apps/{id}`          | Remove o app, seus containers e imagens.               |
| `POST /api/apps/{id}/deploy`     | Enfileira um deploy.                                   |
| `GET /api/deployments/{id}`      | Estado de um deploy (inclui o commit publicado).       |
| `GET /api/deployments/{id}/logs` | Log do deploy ao vivo (SSE).                           |
| `GET` / `PUT /api/settings`      | Lê ou define o domínio do webhook (`hook_domain`).     |
| `GET /healthz`                   | Saúde do painel (sem token).                           |
| `POST /hooks/github`             | Entrega do webhook do GitHub (autenticada por HMAC).   |

Campos de um app:

| Campo         | Descrição                                                                    |
| ------------- | ---------------------------------------------------------------------------- |
| `name`        | Identificador do app (minúsculas, números e hífen).                          |
| `image`       | Imagem Docker pronta. Use isto **ou** `git_url`.                             |
| `git_url`     | Repositório HTTPS a construir.                                               |
| `git_ref`     | Branch, ou tag como `refs/tags/v1.2.0`. Vazio: branch padrão.                |
| `port`        | Porta em que o app escuta dentro do container. Inferida nos builds gerados.  |
| `domain`      | Domínio público do app.                                                      |
| `env`         | Variáveis de ambiente (objeto). A API devolve só os nomes, nunca os valores. |
| `git_token`   | Token de leitura do GitHub para repositório privado. Nunca é devolvido.      |
| `auto_deploy` | `true` para publicar a cada push no branch acompanhado.                      |

## MCP para agentes de IA

O cais expõe um servidor MCP em `https://<seu-cais>/mcp` (Streamable HTTP, JSON-RPC 2.0). Com ele
um agente publica apps, cria bancos Postgres ou MySQL e roda SQL neles.

1. No painel, crie um token em **Configurações → Tokens** com escopo `write` ou `admin`. Toda tool
   respeita o RBAC desse token; `query_database` exige um usuário owner ou admin.
2. Conecte o agente. Na linha de comando:

   ```bash
   claude mcp add --transport http cais https://<seu-cais>/mcp --header "Authorization: Bearer <token>"
   ```

   Em clientes configurados por JSON:

   ```json
   { "mcpServers": { "cais": { "type": "http", "url": "https://<seu-cais>/mcp",
     "headers": { "Authorization": "Bearer <token>" } } } }
   ```

| Tool                   | O que faz                                                                    |
| ---------------------- | ---------------------------------------------------------------------------- |
| `list_apps`            | Lista os apps, sem valores secretos.                                         |
| `get_app`              | Detalhes de um app por `app_id` ou `name`.                                   |
| `upsert_app`           | Cria ou atualiza um app (mesmos campos de `POST /api/apps`).                 |
| `set_app_env`          | Define ou remove variáveis de ambiente do app.                               |
| `trigger_deploy`       | Enfileira um deploy.                                                         |
| `get_deploy_logs`      | Log do build e do deploy.                                                    |
| `get_app_runtime_logs` | Últimas linhas do log do app em execução.                                    |
| `rollback_app`         | Volta a um deploy anterior sem derrubar o app.                               |
| `create_database`      | Cria um banco: `postgres`, `mysql`, `mariadb`, `redis` ou `mongodb`.         |
| `connect_database`     | Grava `DATABASE_URL` (ou `REDIS_URL`) no app e liga os dois na rede privada. |
| `query_database`       | Roda SQL no Postgres, MySQL ou MariaDB e devolve a saída.                    |
| `list_databases`       | Lista os bancos, sem senhas.                                                 |
| `trigger_backup`       | Dispara um backup.                                                           |
| `get_host_health`      | CPU, memória, disco e uptime do servidor.                                    |
| `list_integrations`    | Integrações conectadas.                                                      |
| `cais_api`             | Qualquer outra rota `/api/...` (domínios, volumes, stop/delete etc.).        |

Fluxo de um app com banco: `upsert_app` → `create_database` com `kind` `postgres` ou `mysql` →
`connect_database` → `trigger_deploy` → `query_database` para criar as tabelas. As tools novas
chamam a própria API com o token de quem conectou: validação, permissões e auditoria são as mesmas.

## Deploy automático pelo GitHub

1. Escolha um domínio só para o webhook e aponte o DNS para o servidor:

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -X PUT http://127.0.0.1:8700/api/settings -d '{"hook_domain":"hook.exemplo.com"}'
   ```

2. No GitHub, em *Settings → Webhooks → Add webhook*:
   - **Payload URL:** `https://hook.exemplo.com/hooks/github`
   - **Content type:** `application/json`
   - **Secret:** o conteúdo de `CAIS_DATA/hook-secret`
   - **Events:** *Just the push event*

3. Marque o app com `"auto_deploy": true`.

Um push no branch acompanhado publica o **topo atual do branch**. Pushes de tag e eventos de
pull request são ignorados.

## Build automático

Quando o repositório não tem `Dockerfile`, o cais gera um:

| Projeto                     | Como é servido                                                        |
| --------------------------- | --------------------------------------------------------------------- |
| Next.js com `standalone`    | Servidor Node mínimo, sem `node_modules` de desenvolvimento.          |
| Next.js sem `standalone`    | `next start` com o projeto inteiro (funciona, mas a imagem é maior).  |
| Vite (site estático)        | `dist/` pelo nginx sem root, com fallback de SPA.                     |
| Node com script `start`     | `npm start`, lendo a porta da variável `PORT`.                        |

npm, pnpm, yarn e bun são detectados pelo arquivo de lock.

**Atenção:** variáveis `NEXT_PUBLIC_*` e `VITE_*` são gravadas no JavaScript público durante
o build. Nunca ponha segredo nelas.

## App com SQLite ou uploads

O disco do container é descartado a cada deploy. Tudo que o app grava e precisa sobreviver
(banco em arquivo, uploads) tem de ficar num **volume**:

1. No painel, abra o app → **Configurações → Armazenamento** e crie um volume, por exemplo
   `dados` montado em `/data`. Pela API: `POST /api/apps/{id}/volumes` com
   `{"name":"dados","container_path":"/data","exclusive":true}`.
2. Aponte o app para lá por variável de ambiente (ex.: `DATABASE_PATH=/data/app.db`).
3. Faça o deploy. O log avisa quando o repositório parece gravar em disco e não há volume.

O que o cais garante:

- **Isolamento.** O volume no Docker se chama `cais-vol-<id do app>-<nome>`: dois apps com um
  volume `dados` têm dados separados, e nenhum nome digitado alcança o volume de outro app ou
  de um banco gerenciado. Volumes criados antes dessa regra mantêm o nome antigo e aparecem
  como **legado** (e **compartilhado**, se mais de um app os monta).
- **Escrita sem root.** A raiz do volume é entregue ao usuário da imagem (`USER` do
  Dockerfile) antes de o container subir.
- **Um processo por vez** (`exclusive`). Na troca sem queda a versão antiga e a nova rodam
  juntas por alguns segundos. Com banco em arquivo isso é arriscado: marque o volume como
  exclusivo e o cais para o container antigo antes de subir o novo. Custa alguns segundos fora
  do ar por deploy; se o novo não ficar saudável, o antigo volta.
- **Dados não somem sozinhos.** Tirar o vínculo ou apagar o app não apaga o volume. Apagar os
  dados é uma ação separada, só de dono e admin; volumes sem app aparecem em **Volumes sem
  app**.

Limite: volumes ficam no disco do servidor do painel (não acompanham um app em outro nó).

## Segurança

- A API de administração escuta só em loopback e exige token; no banco fica apenas o hash.
- **Quem tem o token de admin controla o Docker, ou seja, é root no servidor.** Trate-o como
  uma chave SSH.
- Os containers dos apps publicam portas só em `127.0.0.1`; o único caminho público é o proxy.
- O domínio do webhook encaminha apenas `POST /hooks/github`; o restante da API é inalcançável
  por ele.
- Comandos externos (`docker`, `git`) são chamados por vetor de argumentos, sem shell.
- Certificados e chaves ficam em arquivos `0600` dentro de um diretório `0700`.

Para relatar uma vulnerabilidade, veja [SECURITY.md](SECURITY.md).

## Limites conhecidos

- Painel, Compose, bancos, backups, integrações e prévias de pull request têm testes
  automatizados, mas ainda não foram validados em produção.
- Volumes: isolamento e escrita sem root são testados contra um Docker de verdade no CI, mas
  ainda não rodaram com um app real em produção.
- Webhook e repositórios privados: apenas GitHub.
- Emissão real pelo Let's Encrypt e entrega real de webhook pelo GitHub foram testadas contra
  simuladores ([Pebble](https://github.com/letsencrypt/pebble) e entregas assinadas
  localmente), ainda não contra os serviços de produção.

## Estado e roteiro

- [x] **1. Núcleo** — API, fila em SQLite, deploy de imagem, recuperação após queda.
- [x] **2. Proxy** — roteamento por domínio, HTTPS automático, troca sem queda.
- [x] **3a. Git** — build por repositório, Dockerfile gerado, webhook, repositórios privados.
- [x] **3b. Prévias de pull request**, com isolamento dos segredos do app.
- [x] **4. Painel web**, variáveis criptografadas, workers, Docker Compose, volumes.
- [ ] **5. Instalador** e aplicativo desktop (Tauri).

## Desenvolvimento

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Os testes unitários não precisam de Docker nem de rede externa. O fluxo completo de deploy
(build, troca de versão, webhook) é validado à parte, em um servidor real.

| Módulo         | Responsabilidade                                              |
| -------------- | ------------------------------------------------------------- |
| `main.rs`      | Subcomandos, configuração, geração dos segredos iniciais.     |
| `api.rs`       | API HTTP, autenticação, entrada do webhook.                   |
| `db.rs`        | SQLite: migrações, apps, fila de deploys, logs.               |
| `deploy.rs`    | Worker: busca do código, build, troca de versão, remoção.     |
| `gitfetch.rs`  | Plano de `git fetch` e proteção do token.                     |
| `buildplan.rs` | Detecção do projeto e geração do Dockerfile.                  |
| `hook.rs`      | Assinatura e leitura dos eventos do GitHub.                   |
| `proxy.rs`     | Proxy reverso HTTP/1.1, HTTP/2 e WebSocket.                   |
| `tls.rs`       | Certificados, SNI e cliente ACME.                             |

## Contribuindo

O cais é aberto à comunidade. Comece pelo [CONTRIBUTING.md](CONTRIBUTING.md): ambiente,
padrões e como abrir um PR. As issues com a label
[`good first issue`](https://github.com/in100tiva/cais/labels/good%20first%20issue) são um bom
ponto de partida, e dúvidas vão para as [Discussões](https://github.com/in100tiva/cais/discussions).
Ao participar, você concorda com o [código de conduta](CODE_OF_CONDUCT.md).

## Licença

[Apache-2.0](LICENSE).
