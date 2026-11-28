# Contributing

1. Open/discuss an issue before large changes.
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
- CI **does not run on its own for PRs**. After opening the PR (and on every new push to the
  branch), trigger it manually: Actions > CI > Run workflow > pick the branch, or
  `gh workflow run CI --ref my-branch`. The merge is only allowed with a green CI and the
  owner's approval. PRs from forks are validated by a maintainer.
- To validate locally before committing: `git config core.hooksPath .githooks`.
- To force a specific version, change the `VERSION` file (it applies if it is greater than the computed one).
- When it reaches `main` with a green CI, the `Release` workflow builds the installers and publishes the release.
  Use `[skip release]` in the message to skip publishing.
