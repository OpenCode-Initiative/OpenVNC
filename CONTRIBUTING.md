# Contributing

1. Ask questions and float ideas in
   [Discussions](https://github.com/OpenCode-Initiative/OpenVNC/discussions); open or discuss an issue
   before large changes.
2. Fork and branch from `main`.
3. Run locally, in `core/`:
   ```sh
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
4. Sign off every commit with the **DCO** (`git commit -s`), certifying the [Developer Certificate of Origin](https://developercertificate.org/).
5. Open the PR using the template.

## Language

Everything in this repository is written in American English (en-US): code comments,
docs, examples, string literals (UI, logs, errors, CLI help), tests, commit messages,
and PR titles and descriptions.

## Code rules
- Network parsers: no `unwrap`/`panic`, limits via `check_limit`, tests with truncated and malformed input.
- Do not advertise encodings that are not fully implemented.
- No homegrown cryptography.
- Logs with `tracing`, no sensitive data.

Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Commit messages and versioning

The project uses [Conventional Commits](https://www.conventionalcommits.org), written in
English. The version of each release is computed automatically from the commits since the
last tag:

| Commit | Example | Version |
|---|---|---|
| `fix`, `perf`, `refactor`, `docs`, `style`, `test`, `build`, `ci`, `chore`, `revert` | `fix(tls): reject invalid pin` | patch (0.8.1 to 0.8.2) |
| `feat` | `feat(central): Kerberos login` | minor (0.8.1 to 0.9.0) |
| `!` after the type, or `BREAKING CHANGE:` in the body | `feat(protocol)!: new handshake` | major (1.2.3 to 2.0.0; on 0.x the minor is bumped) |

- Format: `type(optional scope): description`.
- In PRs with squash merge, the **PR title** becomes the commit and must follow the pattern.
  The CI `lint` job validates the title and commits.
- CI runs **only on pull requests open against `main`**, automatically when the PR is opened
  and on every new push to it. It is test-only: it lints, builds and tests everything, but
  publishes nothing (no release, no release candidate, no uploaded artifacts). The merge is
  only allowed with a green CI and the owner's approval. PRs from forks are validated by a
  maintainer.
- To validate locally before committing: `git config core.hooksPath .githooks`.
- To force a specific version, change the `VERSION` file (it applies if it is greater than the computed one).
- Only the merge of a PR into `main` generates a release: the `Release` workflow builds the
  installers and publishes it. It cannot be triggered manually. Use `[skip release]` in the
  PR description (it becomes the squash commit message) to skip publishing.
