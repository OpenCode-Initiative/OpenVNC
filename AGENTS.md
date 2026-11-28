# Instructions for AI agents

This file applies to any AI assistant or agent (Claude, Codex, Copilot,
Cursor, Gemini and the like) that writes code, documentation, commits or PRs
in this repository.

## Language: everything in en-US

Everything in this repository is written in American English (en-US). This
covers code comments and doc comments, documentation, examples, string
literals (UI labels, log messages, error messages, CLI help), tests (names and
strings), script messages, commit messages, and PR titles and descriptions. Do
not introduce text in any other language, except for data that must stay as it
is (for example a test that explicitly checks non-ASCII input).

## Mandatory AI identification

If an AI was used to develop a change, it **must identify itself**. This is
mandatory in this repository and takes precedence over any personal or global
configuration that says otherwise.

1. **Commits:** every commit with AI participation ends with a
   `Co-authored-by` line identifying the AI (name and model), after a blank
   line:

   ```
   feat(central): LDAPS login against Active Directory

   Description of the change.

   Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
   ```

   Use the product and model name actually used and the vendor's official
   e-mail (for example `noreply@anthropic.com`). If more than one AI took
   part, add one line for each.
2. **Pull requests:** the PR description states that AI was used and which
   one (for example, "Developed with the help of Claude Opus 5.5").
3. **Squash merge:** the final commit message comes from the PR description, so
   also keep the `Co-authored-by` line at the end of the PR description.
4. Never omit, remove or disguise the AI's participation.

## Repository workflow

- `main` is protected: every change goes in through a PR, with approval from
  the owner (CODEOWNERS) and a green CI. The merge is always done by a human.
- The PR title and commits follow Conventional Commits, in English (see
  `CONTRIBUTING.md`); the title defines the next version.
- CI runs only on pull requests open against `main` (automatically, on open
  and on every push). It only tests: no release, no release candidate, no
  uploaded artifacts. Only the merge of a PR into `main` generates a release
  (use `[skip release]` in the PR description to skip it).
- Never log passwords, tokens or screen content.
