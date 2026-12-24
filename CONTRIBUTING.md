# Contributing to Zotz

**English** · [Português (Brasil)](#contribuindo-com-o-zotz)

Issues and pull requests are welcome in English or Brazilian Portuguese.

## Before you start

- For a new feature or a behaviour change, open an issue first so the design is agreed before the code. Check [docs/roadmap.md](docs/roadmap.md) and the open questions in [docs/decisions.md](docs/decisions.md).
- For a wrong inference, open an issue with the smallest capture that shows it. **Only public protocols or synthetic traffic**: never attach a capture of a private target.
- Security problems and misuse reports go through [SECURITY.md](SECURITY.md).

## Development

You need Rust 1.88 or newer. The commands CI runs:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI runs them on the Rust version set in `RUST_TOOLCHAIN` in [`ci.yml`](.github/workflows/ci.yml), because a newer clippy can bring new lints. Raise it in a pull request of its own.

### Test data

- Automated tests use the public corpus in [`corpus/`](corpus/README.md) or data generated in the test itself.
- Test targets (reference simulators and their captures) stay in the ignored `/targets/` directory and follow [docs/targets.md](docs/targets.md).
- Nothing in the repository names the company, product or protocol behind a test target. See [AGENTS.md](AGENTS.md).

## Pull requests

- One change per pull request, with tests for what it adds or fixes.
- A new detector comes with tests against the corpus, including a case where it must **not** fire.
- A change to the simulator states which fidelity level it affects, and the fidelity report before and after when a target is available.
- Update both READMEs when you change something documented there, and add a line to `CHANGELOG.md` under `Unreleased`.
- Commit messages follow `<type>: <description>` (`feat`, `fix`, `refactor`, `test`, `docs`, `chore`).

---

# Contribuindo com o Zotz

- **Funcionalidade nova ou mudança de comportamento:** abra uma issue antes, para combinar o desenho. Confira o [roadmap](docs/roadmap.md) e as questões em aberto em [docs/decisions.md](docs/decisions.md).
- **Inferência errada:** issue com a menor captura que mostra o problema, **só de protocolo público ou tráfego sintético**. Nunca anexe captura de alvo privado.
- **Segurança e mau uso:** pelo [SECURITY.md](SECURITY.md).
- **Verificações:** as mesmas do CI, listadas acima (fmt, clippy com `-D warnings`, testes). O CI usa a versão do Rust em `RUST_TOOLCHAIN`, no [`ci.yml`](.github/workflows/ci.yml); suba essa versão numa PR própria.
- **Dados de teste:** corpus público em `corpus/` ou dados gerados no próprio teste. Alvos de teste ficam em `/targets/`, ignorado pelo git, e nada no repositório cita a empresa, o produto ou o protocolo por trás deles.
- **PR:** uma mudança por PR, com testes; detector novo traz um caso em que **não** deve disparar; mudança no simulador diz qual nível de fidelidade afeta. READMEs juntos e linha no `CHANGELOG.md` em `Unreleased`.
- **Commits:** `<tipo>: <descrição>`.
