# Contribuindo

1. Abra/discuta uma issue antes de mudanças grandes.
2. Faça fork e branch a partir de `main`.
3. Rode localmente, em `core/`:
   ```sh
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
4. Assine cada commit com o **DCO** (`git commit -s`), certificando o [Developer Certificate of Origin](https://developercertificate.org/).
5. Abra o PR usando o template.

## Regras de código
- Parsers de rede: sem `unwrap`/`panic`, limites via `check_limit`, testes com entrada truncada e malformada.
- Não anuncie encodings não implementados por completo.
- Nada de criptografia própria.
- Logs com `tracing`, sem dados sensíveis.

Siga o [Código de Conduta](CODE_OF_CONDUCT.md).

## Mensagens de commit e versionamento

O projeto usa [Conventional Commits](https://www.conventionalcommits.org). A versao
de cada release e calculada automaticamente a partir dos commits desde a ultima tag:

| Commit | Exemplo | Versao |
|---|---|---|
| `fix`, `perf`, `refactor`, `docs`, `style`, `test`, `build`, `ci`, `chore`, `revert` | `fix(tls): rejeita pin invalido` | patch (0.8.1 para 0.8.2) |
| `feat` | `feat(central): login por Kerberos` | minor (0.8.1 para 0.9.0) |
| `!` apos o tipo, ou `BREAKING CHANGE:` no corpo | `feat(protocolo)!: novo handshake` | major (1.2.3 para 2.0.0; em 0.x sobe o minor) |

- Formato: `tipo(escopo opcional): descricao`.
- Em PRs com squash merge, o **titulo do PR** vira o commit e precisa seguir o padrao.
  O job `lint` do CI valida titulo e commits.
- O CI **nao roda sozinho em PRs**. Depois de abrir o PR (e a cada novo push na branch),
  dispare manualmente: Actions > CI > Run workflow > escolha a branch, ou
  `gh workflow run CI --ref minha-branch`. O merge so e liberado com o CI verde e a
  aprovacao do responsavel. PRs vindos de fork sao validados por um mantenedor.
- Para validar localmente antes de commitar: `git config core.hooksPath .githooks`.
- Para forcar uma versao especifica, altere o arquivo `VERSION` (vale se for maior que a calculada).
- Ao chegar na `main` com o CI verde, o workflow `Release` gera os instaladores e publica a release.
  Use `[skip release]` na mensagem para nao publicar.
