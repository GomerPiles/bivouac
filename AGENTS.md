# Agent conventions

`docs/design.md` owns architecture, the provider contract, the lifecycle state
machine, the security model, and durable decisions; `docs/operations.md` owns
procedures. Read the section you need when you need it, not the whole file.
Identify the host OS first and work on its provider only.

## Code

- Go, current stable toolchain. `gofmt`, `go vet`, and `golangci-lint` run in CI.
- Explicit ownership of state and lifetimes. No mutable globals.
- No shell string interpolation anywhere. Commands are argument arrays;
  provider launch options are arrays or structured API fields.
- Structured logging (`log/slog`); redaction happens at the sink.
  Tokens, JIT configs, private keys, and signed URLs never reach logs,
  state, diagnostics, or fixtures.
- Prefer pure-Go dependencies. cgo only with a stated reason.
- Safety: only stop or delete instances bivouac created and recorded.
  Check the name prefix, the state record, and provider metadata first.

## Writing

These rules cover everything you write: docs, code comments, commit
messages, issues and PRs.

- Write for token efficiency. Agents reread what you write many times, and
  every token they read displaces context they need for the task. Include
  something only when readers are likely to need it and cannot cheaply get it
  from the code, tests or history. Being true or relevant is not enough;
  when unsure, leave it out. Say each thing once where it is owned, lead with
  the decision or finding, and omit narration and repeated context.
- A mechanism and the reason for it live in a comment at the code.
  `docs/design.md` keeps cross-package contracts, invariants, the security
  model and decisions, and points to the package for the rest. Keep it aligned
  with the code. A lasting limit is one line next to what it limits.
- Open, unverified or planned work is a GitHub issue, not a doc. Measurements
  and validation stories belong in PRs. Unit tests and cross-builds do not
  establish live provider behavior; that needs the opt-in labs.

## Process

- No version bumps, compatibility shims, or release process yet.
  Producers, consumers, fixtures, and docs change together.
- Small, coherent commits on the branch you are given. Never merge to
  `main` without approval.
- The repository is public: no personal paths, hostnames, usernames,
  tokens, or keys in tracked files, issues, commits, or logs.
  Never name or describe the repositories that use bivouac (names, run
  links, job or test names, toolchains); say "a downstream project".
- Never interrupt a production CI job. Never touch production runner
  labels (including `tartelet`) or Tartelet's configuration.
