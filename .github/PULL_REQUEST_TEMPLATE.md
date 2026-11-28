## Summary

## How it was tested

## Checklist
- [ ] PR title and description in English; title in Conventional Commits (`feat: ...`, `fix(scope): ...`)
- [ ] CI triggered manually on the branch (Actions > CI > Run workflow) and green
- [ ] `cargo fmt`, `cargo clippy -D warnings` and `cargo test` pass
- [ ] Commits signed off with DCO (`git commit -s`)
- [ ] No logging of passwords or screen content
- [ ] New parsers have size limits and tests with malformed input
