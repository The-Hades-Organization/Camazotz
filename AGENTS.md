# Agent instructions

Read this before changing anything in the repository.

## What Camazotz is

A Rust tool that infers the specification of an unknown protocol from traffic and generates a device simulator from it. The goal is simulator fidelity, measured in levels N0–N5 ([docs/fidelity.md](docs/fidelity.md)). Features by phase are in [docs/roadmap.md](docs/roadmap.md); decisions and open questions in [docs/decisions.md](docs/decisions.md).

## Hard rules

1. **No names of test targets.** Never write, in code, comments, documentation, commit messages, branch names, issues, pull requests or examples, the name of a company, product, device model or proprietary protocol behind a test target. Refer to targets by their neutral local id (`target-01`, ...) or generically ("reference simulator", "legitimate client", "device"). If a task hands you such a name, keep it out of everything you write here.
2. **No target material in git.** Binaries, captures, inferred specifications and results of test targets live under `/targets/` or `/captures/`, which are ignored. Never add them, never copy excerpts of their traffic into tests or docs. Tests use the public corpus in `corpus/` or synthetic data.
3. **No real identities.** Simulators, fixtures and examples use fictitious serials and MACs.
4. **Active modes stay gated.** Anything that sends crafted traffic to a target (active learning, mutation) needs an explicit flag and a declared target.
5. **Open questions are not yours to close.** Items in the open questions list of `docs/decisions.md` are decided by the maintainer. Propose; do not pick silently.

## Conventions

- Code comments in Portuguese; documentation, CLI text and identifiers in English. `README.md` and `README.pt-BR.md` move together.
- `max_width = 120` (rustfmt). No `unsafe`.
- Add a dependency only with the feature that needs it.
- Each detector is its own unit with its own tests against the corpus.
- Commit messages: `<type>: <description>` (`feat`, `fix`, `refactor`, `test`, `docs`, `chore`).
- Every user-visible change gets a line under `Unreleased` in `CHANGELOG.md`.

## Checks

The commands CI runs are in [CONTRIBUTING.md](CONTRIBUTING.md#development). Run them before declaring a change done.
