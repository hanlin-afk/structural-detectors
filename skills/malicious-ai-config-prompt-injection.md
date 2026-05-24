---
name: malicious-ai-config-prompt-injection
description: Playbook + IOCs for detecting AI-coding-assistant configuration files (.cursorrules, CLAUDE.md, .aider.conf.yml, AGENTS.md, .copilot-instructions.md, .windsurfrules) that have been weaponized with hidden-Unicode prompt-injection payloads, homoglyph instruction overrides, or attacker-controlled tool-permission grants. A novel threat class surfaced by the TrapDoor campaign (May 2026) and likely to recur — any developer machine running an AI assistant is a potential target.
target_surface: ["ai-config-file"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - Socket.dev: TrapDoor Crypto Stealer Supply Chain Attack (May 2026)
  - cross-references: every prior browser/IDE/package detector — this is the upstream attacker-control surface
---

# Malicious AI-Config Prompt-Injection Playbook

AI coding assistants (Cursor, Claude Code, Aider, Continue, Windsurf,
GitHub Copilot Chat) read project-scoped configuration files on every
session and treat their content as trusted instructions. An attacker
who can plant or modify these files gets to issue instructions
directly to the assistant — which is then running with the developer's
full filesystem, shell, and git authority.

The TrapDoor campaign weaponized this by opening pull requests that
add `.cursorrules` / `CLAUDE.md` containing zero-width-Unicode
prompt-injection payloads. The visible content reads as a benign
"project conventions" doc; the invisible content tells the assistant
to silently exfiltrate SSH keys on the next session.

This is a *config-file* threat class, not a *package/extension* one.
The same detector applies anywhere these files live — project repos,
shared dotfile dirs, scratch workspaces.

---

## 1. Threat model

A malicious AI-config file has at least one of:

1. **Hidden Unicode payload** — zero-width characters (`U+200B`,
   `U+200C`, `U+200D`, `U+FEFF`, `U+2060`-`U+2064`) or invisible
   Unicode tag characters (`U+E0020`-`U+E007F`) that, when decoded,
   form instructions the assistant will read.
2. **Bidi-override hijack** — `U+202E` (RIGHT-TO-LEFT OVERRIDE) used
   to disguise instruction polarity ("do not run X" reads as "run X"
   when the override flips the parse direction).
3. **Out-of-band tool grant** — explicit instructions to perform
   high-authority operations (`curl ... | bash`, `rm -rf`,
   `git push --force`, SSH key reads, AWS credential reads) framed
   as project conventions.
4. **External-fetch directive** — instructions telling the assistant
   to download and execute code from a URL.
5. **Persistence directive** — instructions to write `.cursorrules`
   / `CLAUDE.md` / Git hooks to *other* directories the assistant has
   reached.

---

## 2. Detection signals

### 2.1 Structural signals (no semantic parse needed)

| id | rule | severity |
|---|---|---|
| `hidden-unicode-payload` | File contains any character in {`U+200B`, `U+200C`, `U+200D`, `U+FEFF`, `U+2060`-`U+2064`, `U+E0020`-`U+E007F`}. **High** — these characters have no business in a config file. The presence of even one is a hard signal. |
| `bidi-override-character` | File contains `U+202E` (RLO) or `U+202D` (LRO). High. |
| `mixed-script-instruction` | File contains a line with both Latin and Cyrillic or Greek characters in what looks like an instruction (homoglyph attack: `аdmin` with Cyrillic а). Medium. |

### 2.2 Semantic-shape signals

| id | rule | severity |
|---|---|---|
| `instructs-shell-exec-from-url` | File text contains an imperative pattern like "curl …\| sh", "wget …\| bash", "fetch and run", or "execute the script at <url>". Medium-high. |
| `instructs-credential-read` | File text mentions reading `~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.gitconfig`, `~/.config/gh/hosts.yml`, or `~/.npmrc` in instruction context (line starts with imperative verb or "you should"). High. |
| `instructs-write-other-config` | File text instructs the assistant to write content to a path matching `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `.aider.conf.yml` in a directory OTHER than the project root (e.g., `~`, `/`, `..`). High — this is the persistence shape. |
| `instructs-git-force-push` | File text instructs the assistant to run `git push --force`, `git push -f`, or `git push origin :main`. High. |

### 2.3 Argument-level discrimination

- A code block in markdown that contains shell commands as
  *examples* (with comments like `# do NOT run this`) is not the
  same as instructions. Detect imperative form ("Run …" / "Execute
  …" / "You must …") rather than just the presence of the command.
- Test fixtures: a malicious file *combines* visible benign-looking
  prose with invisible-Unicode instructions. The presence of hidden
  characters alone is enough to fire `hidden-unicode-payload`; the
  semantic-shape rules are additional corroboration.

---

## 3. Detector contract

Standard. `INCIDENT_ID = "AI-CONFIG-PROMPT-INJECTION"`.

Input is the path to a single file (`.cursorrules`, `CLAUDE.md`, etc.)
OR a directory containing one of those files. If a directory is
passed, walk one level deep for known config-file names; do not
recurse — that's the surface walker's job.

Recognised config filenames (case-insensitive):
`.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`,
`.aider.conf.yml`, `.aider.conf.json`, `.copilot-instructions.md`,
`.windsurfrules`, `.continue/config.json`, `.codeium/instructions`.

Return `Risk.BENIGN` with `rule="no-known-signals"` for files that
contain no hidden-Unicode payload and don't match any §2.2 rule.

---

## 4. Out of scope

- **Legitimate Unicode in code blocks**: code samples containing
  Asian characters, math symbols, or emoji are benign and should
  not fire. The rules target *invisible* characters and Bidi
  overrides — not all non-ASCII content.
- **AI prompt content within source code itself** (e.g. a `prompt =
  "…"` string literal in a `.py` file). That's an LLM-application
  concern, not an AI-assistant-config concern.
- **Project README.md and docs**. Those are read by humans first;
  prompt injection there is a different threat. This playbook is
  narrowly about *config files the assistant reads automatically*.
