# Segurança

O cais controla o Docker do servidor e guarda segredos de aplicações. Falhas de segurança
são tratadas com prioridade.

## Como relatar

**Não abra uma issue pública.** Use o relato privado do GitHub: aba *Security* →
*Report a vulnerability* neste repositório.

Inclua, se puder: versão ou commit, passos para reproduzir e o impacto que você observou.

## O que esperar

- Confirmação de recebimento em até 7 dias.
- Enquanto o projeto estiver em alfa, a correção sai direto no branch `main`; não há
  versões antigas mantidas.

## Escopo

Interessam especialmente: acesso à API sem o token de admin, alcance da API de administração
pela internet através do proxy, falsificação de entregas do webhook, vazamento de variáveis
de ambiente ou tokens (logs, imagens, respostas da API), e execução de comandos a partir de
dados de um app (nome, URL, ref, domínio).

Fora de escopo: quem já tem o token de admin ou acesso root ao servidor — esse acesso
equivale, por projeto, ao controle total da máquina.
