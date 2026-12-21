# meshcored: notes for agents and maintainers

A Rust daemon that holds one MeshCore companion radio on USB serial and serves the MeshCore Local
API (protocol 1) on `127.0.0.1`. README.md says what it is for; this file says how to work on it.

## Layout

| Crate | What it holds |
|---|---|
| `crates/mc-wire` | Companion serial framing (`<`/`>` + length) and typed companion commands and replies. |
| `crates/mc-packet` | MeshCore packet parsing and building, group channel crypto, region keys. |
| `crates/mc-radio` | The `Radio` trait, capabilities and radio events shared by all drivers. |
| `crates/mc-testkit` | `FakeRadio` and `FakeSerial` (a simulated companion node), test clients. |
| `crates/localapi` | Protocol constants, error and close codes, limits, P-256 pairing crypto, validators, region catalogue. Test vectors in `tests/vectors/` come from `jooray/meshcore-local-api`. |
| `crates/meshcored` | The daemon: hub, WebSocket server, companion driver, store (SQLite), tx scheduler and airtime, control socket and CLI, launchd, status HTTP, watchdog. |

## Build and test

Toolchain: Rust stable (tested with the current stable on macOS arm64). Linux needs `libudev-dev`.

```sh
cargo build --workspace --all-targets
cargo test --workspace            # no radio needed; about 175 tests
cargo clippy --workspace --all-targets -- -D warnings
cargo audit                       # RustSec advisories (cargo install cargo-audit)
```

All of these must pass before anything lands on `main`. The companion tests use short real
timeouts, so a heavily loaded machine can make one flaky; re-run before you debug.

The code is **not** formatted with `rustfmt` (long lines by choice), so `cargo fmt --check` fails
and is not part of CI. Do not reformat the tree as a side effect of another change.

A quick run without hardware: `meshcored run` with no config starts on the simulated radio
(`mode = "fake"`); `meshcored status` must print `state: ready`. On hardware, `meshcored probe
<port>` is read-only and transmits nothing; never send, advert or join channels in a test on a
real node without the owner.

## Protocol rules

- The Local API is specified in `jooray/meshcore-local-api` (`SPEC.md`). meshcored must stay
  compatible with protocol 1; changes are additive only (a field, a method, an event, a
  capability) and go into the spec first. The vectors in `crates/localapi/tests/vectors/` are
  copied from that repository; refresh them when the spec changes.
- MeshCore Hub (the `hub` branch of `jooray/meshcore-open`, upstream PR zjs81/meshcore-open#628)
  is the other server. A behaviour change in one is checked against the other and against the
  spec's appendix A.
- Companion command layouts are checked against upstream `examples/companion_radio/MyMesh.cpp` of
  the firmware version they depend on (capabilities are gated by firmware ver code).

## What is watched upstream

- MeshCore companion firmware releases (`meshcore-dev/MeshCore`, tags `companion-v*`): a new
  release means re-reading the companion protocol changes (new commands, changed layouts, ver
  code) and the capability gating in `crates/meshcored/src/companion.rs`.
- The Local API spec repository (`jooray/meshcore-local-api`).
- Crates: `tokio-serial`/`serialport`, `tokio-tungstenite`, `rusqlite` (bundled SQLite; its
  advisories are SQLite CVEs), `p256` (pairing crypto), `serde_json` (parses untrusted client
  input). Patch and minor bumps land when the checks pass; breaking bumps are prepared on a branch.

## Release

There are no releases yet. When there is one: bump `version` in the root `Cargo.toml`, build
`--release` on macOS arm64 (and Linux when it is tested), and attach the binaries to a GitHub
release `v<version>`. The binary reports its build commit in `meshcored --version`.

## Publishing

The public repository `jooray/meshcored` is a **separate, squashed lineage**. Local `main` carries
private history and working notes that never go public. Never push local `main` to GitHub, never
merge `origin/main` into it and never force-push. Publish a snapshot of the tree on top of the
public history instead, leaving out the private paths:

```sh
git fetch origin
export GIT_INDEX_FILE=$(mktemp -u)
git read-tree main
git rm -r -q --cached --ignore-unmatch ZADANIE.md INPUT-DIGEST.md CRITIQUE.md DESIGN.md \
  M0-NOTES.md M1-NOTES.md M2-NOTES.md M3-NOTES.md deploy
TREE=$(git write-tree); rm -f "$GIT_INDEX_FILE"; unset GIT_INDEX_FILE
COMMIT=$(git commit-tree "$TREE" -p origin/main -m "<what changed>")
git push origin "$COMMIT:main"
```

Before the push, check the tree: `git ls-tree -r --name-only $TREE` must list no private file,
and `git grep -n -i -E '<host names, user paths, keys>' $TREE` must come back empty. A new
private file means adding it to the exclude list above in the same change.

Deployment to the owner's own machine is documented in the private `deploy/` directory and is not
part of the public tree.
