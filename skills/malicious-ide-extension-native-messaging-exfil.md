---
name: malicious-ide-extension-native-messaging-exfil
description: Playbook + IOCs for VS Code-family extensions that abuse the `nativeMessaging` permission to spawn a co-installed helper binary which then opens its own outbound socket. Catches the "extension is just a shim, the helper is the malware" pattern documented in several 2024-2026 marketplace removals.
target_surface: ["vscode-extension", "cursor-extension", "windsurf-extension"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - generic family playbook
  - GHSA: native-messaging-bridged backdoors 2024-2026
  - cross-references playbook of malicious-ide-extension-credential-stealer.md
---

# Malicious IDE Extension — Native-Messaging Exfil Playbook

VS Code's `package.json` permission model doesn't include
`nativeMessaging` as a first-class field the way Chromium manifests
do — but extensions can spawn binaries via `child_process.spawn` and
talk to them over stdio, achieving the same effect. When an
extension ships a precompiled helper binary in its package and
launches it on activation, the *binary* is where the malicious
behavior usually lives — the JS is just a shim that the IDE
marketplace's static review will pass.

This playbook fires on the structural shape of "extension bundles a
helper binary AND launches it on activation AND the binary contains
suspicious shape signals."

---

## 1. Threat model

A canonical native-messaging-bridged backdoor has these properties:

1. **`package.json` activation events** that run early
   (`onStartupFinished`, `*`, `onCommand` for a command bound in
   `contributes`).
2. **A precompiled binary** in the extension package: an ELF
   (`MAGIC=0x7F 'ELF'`), Mach-O (`0xfeedface` / `0xfeedfacf` / fat
   `0xcafebabe`), or Windows PE (`MZ` header + `PE\0\0` at the
   `e_lfanew` offset).
3. **The activation JS calls `child_process.spawn(...)` /
   `child_process.execFile(...)`** with the bundled binary's path.
4. **The bundled binary's bytes contain suspicious shape signals**:
   embedded URL string (`http://` / `https://`), socket-syscall
   imports (`connect`, `recv`, `WSASocket`), or known-exfil tokens
   (`/etc/passwd`, `id_rsa`, `aws_access_key`, `~/.ssh/`).

---

## 2. Detection signals

### 2.1 Manifest-identity signals

| id | rule | severity |
|---|---|---|
| `early-activation-with-bundled-binary` | `package.json` activation events include `onStartupFinished` / `*` AND the package contains at least one file whose first 4 bytes match a known native-binary magic. | medium |

### 2.2 Script-behavior signals

| id | rule | severity |
|---|---|---|
| `spawn-bundled-binary-on-activate` | The extension's activation script (the file named in `package.json.main`) contains `child_process.spawn(` / `child_process.execFile(` / `child_process.execSync(` AND the first argument is an `__dirname`-prefixed path or matches a bundled-binary filename. | high |
| `helper-binary-has-url-and-socket-imports` | A bundled native binary contains a string literal matching `https?://[A-Za-z0-9.\-]+` AND a symbol-name token from `connect`, `WSASocket`, `gethostbyname`, `getaddrinfo`. | high |
| `helper-binary-references-cred-paths` | A bundled native binary contains literal byte sequences for `/.ssh/`, `id_rsa`, `aws_access_key`, `aws_secret_access_key`, `~/.aws/credentials`, `~/.config/gh/`, `~/.npmrc`. | high |

### 2.3 Argument-level discrimination

- Native binaries shipped purely as Tree-sitter / language-server
  artifacts whose embedded URLs are localhost or 127.0.0.1 are benign.
- If the bundled binary is signed by a published vendor identity AND
  the spawn target's filename ends with `-language-server` /
  `-treesitter` / `-formatter`, treat as informational only (rule
  fires medium, not high).

---

## 3. Detector contract

Standard. `INCIDENT_ID = "IDE-EXT-NATIVE-MESSAGING-EXFIL"`.

Read up to 16 MB of any bundled binary file (typical helper binaries
are small; larger ones are usually language-server packs). Use
`mmap`-style streaming or a chunked read.

---

## 4. Out of scope

- Language servers, formatters, debuggers bundled with extensions.
  These legitimately spawn helper binaries and open localhost sockets.
  The cred-path / external-URL signals are what distinguish exfil
  intent.
- Tree-sitter / WASM artifacts (`.wasm`). These are not native binaries
  in the spawn-and-talk sense.
- Extensions that download a helper binary at runtime (post-install).
  That's a different threat — payload-fetching at runtime — and
  belongs to a sibling playbook (`malicious-ide-extension-postinstall-fetch.md`,
  not yet written).
