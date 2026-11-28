## Resumo

## Como foi testado

## Checklist
- [ ] Titulo do PR em Conventional Commits (`feat: ...`, `fix(escopo): ...`)
- [ ] CI disparado manualmente na branch (Actions > CI > Run workflow) e verde
- [ ] `cargo fmt`, `cargo clippy -D warnings` e `cargo test` passam
- [ ] Commits assinados com DCO (`git commit -s`)
- [ ] Nenhum log de senha ou conteúdo de tela
- [ ] Parsers novos têm limites de tamanho e testes com entrada malformada
