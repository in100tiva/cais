# Política de Privacidade do Cais

Última atualização: 2 de dezembro de 2026.

O Cais é uma plataforma PaaS self-hosted: cada instalação é operada por quem a instala, no
próprio servidor. Esta política descreve o que o software guarda e vale para a instância
`https://cais.in100tiva.com`, operada pela in100tiva. Outras instalações seguem as regras de
quem as opera.

## O que coletamos no login com GitHub ou Google

O Cais pede apenas os escopos de identificação:

| Provedor | Escopos |
|---|---|
| GitHub | `read:user`, `user:email` |
| Google | `openid`, `email`, `profile` |

Com eles o Cais lê o identificador da sua conta no provedor, o e-mail verificado, o nome e a
URL da foto de perfil. O token de acesso do provedor é usado uma única vez, para ler esse
perfil, e não é guardado.

## O que fica guardado

- **Conta:** e-mail, nome, URL da foto, papel (proprietário, admin, desenvolvedor ou
  estagiário) e data do último login.
- **Vínculo com o provedor:** provedor (GitHub ou Google), identificador da conta nele, e-mail
  e URL da foto.
- **Sessão:** só o hash do token de sessão e a validade.
- **Auditoria:** quem fez cada ação no painel, o quê, quando e o IP de origem.

Tudo fica no banco SQLite local da instância, no servidor do operador.

## O que não fazemos

- Não vendemos nem compartilhamos seus dados com terceiros.
- Não usamos seus dados para anúncios nem para treinar modelos.
- Não pedimos acesso a repositórios, à sua caixa de mensagens, a arquivos ou a contatos. O
  escopo de e-mail serve só para ler o endereço da conta.

## Seus direitos

Você pode pedir para ver, corrigir ou apagar seus dados. Envie o pedido ao proprietário da
instância pelo e-mail de suporte que aparece na tela de login do Google. Não abra issue pública
com dados pessoais. Ao apagar a
conta no painel, a sessão e os vínculos com GitHub e Google são removidos junto. Os registros
de auditoria seguem a retenção da instância.

## Mudanças

Mudanças nesta política entram neste arquivo, com a data no topo.
