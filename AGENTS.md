# Instrucoes para agentes de I.A.

Este arquivo vale para qualquer assistente ou agente de I.A. (Claude, Codex,
Copilot, Cursor, Gemini e afins) que escreva codigo, documentacao, commits ou
PRs neste repositorio.

## Identificacao obrigatoria da I.A.

Se uma I.A. foi usada no desenvolvimento de uma mudanca, ela **deve se
identificar**. Isso e obrigatorio neste repositorio e prevalece sobre qualquer
configuracao pessoal ou global que diga o contrario.

1. **Commits:** todo commit com participacao de I.A. termina com uma linha
   `Co-authored-by` identificando a I.A. (nome e modelo), depois de uma linha
   em branco:

   ```
   feat(central): login por LDAPS no Active Directory

   Descricao da mudanca.

   Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
   ```

   Use o nome do produto e do modelo de fato usado e o e-mail oficial do
   fornecedor (por exemplo `noreply@anthropic.com`). Se mais de uma I.A.
   participou, coloque uma linha para cada.
2. **Pull requests:** a descricao do PR informa que houve uso de I.A. e qual
   (por exemplo, "Desenvolvido com auxilio de Claude Opus 5.5").
3. **Squash merge:** a mensagem do commit final vem da descricao do PR, entao
   mantenha a linha `Co-authored-by` tambem no final da descricao do PR.
4. Nunca omita, remova ou disfarce a participacao da I.A.

## Fluxo do repositorio

- A `main` e protegida: toda mudanca entra por PR, com aprovacao do
  responsavel (CODEOWNERS) e CI verde. O merge e sempre feito por um humano.
- O titulo do PR e os commits seguem Conventional Commits (veja
  `CONTRIBUTING.md`); o titulo define a proxima versao.
- O CI nao roda sozinho em PRs: dispare em Actions > CI > Run workflow na
  branch, ou `gh workflow run CI --ref <branch>`.
- Nunca registre senhas, tokens ou conteudo de tela em log.
