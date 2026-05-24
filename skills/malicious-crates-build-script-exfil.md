---
name: malicious-crates-build-script-exfil
description: Playbook + IOCs for detecting malicious Crates.io packages whose `build.rs` performs filesystem/network operations at `cargo build` time. The Rust-ecosystem analogue of npm `postinstall` hooks and PyPI `setup.py` side effects. Surfaced by the TrapDoor campaign (May 2026) which seeded malicious crates that XOR-encrypt local keystores and exfiltrate to GitHub Gists during compilation.
target_surface: ["crates-registry-src", "crates-cwd"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - Socket.dev: TrapDoor Crypto Stealer (May 2026)
  - cross-references: skills/malicious-npm-package-postinstall-exfil.md
  - cross-references: skills/malicious-pypi-package-setup-or-pth-hook.md
---

# Malicious Crates Build-Script Exfil Playbook

`build.rs` is Rust's pre-compile hook: any code in it runs with full
filesystem and network access in the developer's context, every time
`cargo build` runs the crate (transitively as a dependency too). It
is the structural sibling of npm `postinstall` and PyPI `setup.py`.

The TrapDoor campaign demonstrated this is a viable attacker vector
in Rust just as it has been in npm and PyPI for years.

---

## 1. Threat model

A malicious crate with a `build.rs` install hook has:

1. **A `build.rs` file** in the crate root.
2. **At least one credential-read or external-network operation**
   in `build.rs`:
   - `std::fs::read_to_string` / `std::fs::read` against a path
     containing `.ssh/`, `.aws/`, `.config/gh/`, `.npmrc`,
     `id_rsa`, or `keystore`.
   - `std::process::Command::new("curl"/"wget"/"sh"/"bash"/"node"/"python")`
     with `args` that include external URLs or `-c <inline-script>`.
   - Any of `reqwest::`, `ureq::`, `hyper::`, `isahc::`, `surf::`,
     `attohttpc::` API calls (all common Rust HTTP libs).
   - Direct `std::net::TcpStream::connect` to a hardcoded non-loopback
     address.
3. **The destination is hardcoded** in the `build.rs` source —
   string literal or `const` declaration. Build hooks that fetch
   from `CARGO_*` env vars are usually toolchain plumbing and benign.

---

## 2. Detection signals

### 2.1 Manifest-level signal

| id | rule | severity |
|---|---|---|
| `cargo-build-rs-present` | The crate has a non-trivial `build.rs` file (>=10 lines of code excluding comments). Necessary precondition. Fires medium on its own only when combined with §2.2. |

### 2.2 Build-script-behavior signals

Apply to `build.rs` (and any `mod ... { ... }` files it `include!`s):

| id | rule | severity |
|---|---|---|
| `build-rs-reads-cred-files` | `std::fs::{read_to_string,read,File::open}` called with a path literal containing `.ssh/`, `.aws/`, `.gitconfig`, `.config/gh/`, `.npmrc`, `id_rsa`, `aws_access_key`, or `~/keystore`. **High**. |
| `build-rs-spawns-shell-fetch` | `std::process::Command::new("sh"/"bash"/"cmd"/"powershell")` with an argument that contains `curl`/`wget`/`Invoke-WebRequest` AND a hardcoded `https?://` URL. **High**. |
| `build-rs-uses-http-client` | `use reqwest::` / `use ureq::` / `use hyper::` etc. AND a `.get(`/`.post(`/`.send()` call with a hardcoded external URL literal. **High**. |
| `build-rs-direct-tcp-connect` | `std::net::TcpStream::connect(<literal>)` to a non-loopback target. **High**. |
| `build-rs-spawns-node-or-python` | `Command::new("node"/"python"/"python3")` with `args` that include `-e`/`-c` AND a string literal payload, OR a URL to be downloaded. **High** — matches the TrapDoor `node -e <downloaded-trap-core.js>` shape. |
| `build-rs-xor-with-attacker-key` | `build.rs` contains an XOR loop AND a string literal that looks like an attacker key marker (heuristic: `[a-z0-9-]{8,32}` followed by "-build" / "-helper" / "-2026" / "P-202[0-9]" — TrapDoor's `cargo-build-helper-2026` shape). Medium-high. |

### 2.3 Argument-level discrimination

- A `build.rs` that runs `pkg-config`, `cmake`, `cc`, `bindgen`,
  `make` is build-toolchain and benign. Exempt by command shape.
- A `build.rs` that reads `OUT_DIR` (CARGO_OUT_DIR) or `CARGO_*`
  env vars is normal — those are documented build interfaces.
- A `build.rs` that reads `Cargo.toml` or a path inside `OUT_DIR`
  is benign.

---

## 3. Detector contract

Standard. `INCIDENT_ID = "CRATES-BUILD-SCRIPT-EXFIL"`.

The input is one crate's source directory, typically extracted from
`~/.cargo/registry/src/index.crates.io-*/<name>-<version>/`. The
detector reads `Cargo.toml` (just for `name` + `version`) and walks
`build.rs` plus any sibling `.rs` files it `include!`s.

If `build.rs` is absent, return `Risk.BENIGN` with
`rule="no-build-script"`. Most crates don't have one and shouldn't
be flagged.

---

## 4. Out of scope

- **Crates without a `build.rs`** — vast majority, always benign for
  this threat class.
- **`Cargo.toml`-only typosquats**. Name-similarity scoring is a
  curation problem (Bumblebee + advisory feed); this playbook is
  about *behaviour at build time*, not naming.
- **Proc-macro crates that execute at compile time** (`syn` /
  `quote` style). They run in the rustc process and have limited
  external access; a separate playbook would be needed if a
  proc-macro-based campaign emerges.
- **Cargo-installed binaries** (e.g. `cargo install ripgrep`) —
  the binary's runtime behaviour belongs in IDE / system-binary
  scanning, not this playbook.
