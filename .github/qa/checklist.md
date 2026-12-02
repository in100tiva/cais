# Checklist de revisão do cais

Use este checklist para achar problemas reais no diff. Só aponte item com cenário concreto de falha. Item que não se aplica a este repositório, ignore.

## Segurança e segredos
- Segredo, token, senha ou chave nunca vai para o código, para log, para teste nem para variável exposta ao navegador (`NEXT_PUBLIC_`, `VITE_`).
- Entrada vinda de fora (requisição, webhook, arquivo, mensagem) é validada antes do uso. SQL, comando de shell ou caminho de arquivo montado com texto de fora é problema.
- Autenticação e permissão são checadas na entrada de toda rota, função ou Edge Function exposta.

## Dados de clientes
- Em sistema com mais de um cliente ou escritório, toda consulta, policy, relatório e envio filtra pelo dono certo: dado de um nunca aparece para outro.
- Telefone, CPF, e-mail e conteúdo de conversa não vazam em log, erro ou resposta de API.

## Banco de dados e migrations
- `GRANT` vem antes de `ENABLE ROW LEVEL SECURITY`. Policy usa `(select auth.uid())`, não `auth.uid()` direto.
- Função `SECURITY DEFINER` sem checagem de autenticação e de permissão expõe dado.
- `NOT NULL` sem `DEFAULT` em tabela com dados quebra a migration. `DROP` ou rename de coluna em duas fases: primeiro deixa de usar, depois remove.
- Funções com o mesmo nome e assinaturas parecidas (overload) geram chamada ambígua.

## Erros e concorrência
- `catch` vazio ou fallback silencioso que esconde erro é problema. Erro que perde dado precisa de tratamento explícito.
- Fila, retry e webhook podem processar a mesma coisa duas vezes: reprocessar não pode duplicar envio, cobrança ou registro.
- Chamada externa sem prazo (timeout) pode travar o processo.

## Dinheiro e datas
- Dinheiro não se soma em float. Arredondamento e moeda explícitos.
- Data e hora com fuso explícito.

## Testes
- Lógica nova tem teste.
- Teste não é apagado, pulado nem afrouxado para passar.
- Teste não bate em banco nem em serviço de produção.
