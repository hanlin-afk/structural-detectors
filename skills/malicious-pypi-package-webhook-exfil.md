---
name: malicious-pypi-package-webhook-exfil
description: Playbook + IOCs for malicious PyPI packages that POST collected data (env vars, dotfile contents, host info) to consumer webhook services — Discord webhooks, Telegram bot API, Zapier catch-hooks, Slack/Teams incoming webhooks, throwaway loggers. Sibling of PYPI-PKG-SETUP-OR-PTH-HOOK (which targets the *install/import hook* mechanism) and BROWSER-EXT-WEBHOOK-EXFIL (same destination shapes, different surface). The dominant exfil channel in PyPI removals 2024-2026 — OSV tags 126+ PyPI advisories with the Telegram cluster alone.
target_surface: ["pypi-global", "pypi-user"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - generic family playbook
  - OSV PyPI: 126+ advisories tagged with telegram bot exfil
  - W4SP / Pygmy / clones series (Discord webhook destinations)
  - cross-references playbook of malicious-browser-extension-webhook-exfil.md
---

# Malicious PyPI Package — Webhook-Exfil Playbook

A complementary detector to `PYPI-PKG-SETUP-OR-PTH-HOOK`: the
sibling fires on the *mechanism* (where the code runs — install
hook, import hook, .pth file). This one fires on the *destination* —
a hardcoded URL literal pointing at a consumer-grade webhook
service. The two often co-fire on real malicious packages; either
alone is high-confidence.

The destination shapes are deliberately the same set as in
`BROWSER-EXT-WEBHOOK-EXFIL` — those services don't care which client
sends to them and the same allowlist applies.

---

## 1. Threat model

A canonical malicious PyPI package has these properties:

1. Distributed as a `*.dist-info/`-installed package on disk.
2. Contains a JS-shape destination literal in **one of**:
   - `setup.py` (runs at install time),
   - top-level package `__init__.py` (runs at import time),
   - a co-shipped `.pth` file's imported module,
   - any `.py` file at module scope.
3. The literal points at a consumer webhook service whose only
   plausible role is "receive data the package wants to exfil."

The destination set qualifying as exfil:
- **Discord webhooks**: `https://discord.com/api/webhooks/<id>/<token>`,
  `https://discordapp.com/api/webhooks/...`.
- **Telegram bot API**: `https://api.telegram.org/bot<TOKEN>/sendMessage`
  / `sendDocument` / `sendPhoto`.
- **Zapier catch-hooks**: `https://hooks.zapier.com/hooks/catch/`.
- **Slack/Teams**: `https://hooks.slack.com/services/T*/B*/...`,
  `https://*.webhook.office.com/webhookb2/...`.
- **IFTTT Maker**: `https://maker.ifttt.com/trigger/.../with/key/`.
- **Throwaway loggers**: `webhook.site`, `requestbin.com`,
  `pipedream.com/e/`, `*.ngrok-free.app/webhook/`, `eo*.<random>.com`
  (Pipedream burner).

---

## 2. Detection signals

### 2.1 Structural signals

| id | rule | severity |
|---|---|---|
| `discord-webhook-pypi-exfil` | Any `*.py` file in the distribution contains a string literal matching `https?://discord(app)?\.com/api/webhooks/` AND that file ALSO contains a network call (`urllib.request.urlopen`, `requests.{post,get}`, `httpx.{post,get}`, `socket.{create_connection,socket}`) or a `subprocess` invocation that pipes data to `curl`/`wget`. | high |
| `telegram-bot-pypi-exfil` | Same shape, host `api\.telegram\.org/bot.+/(sendMessage|sendDocument|sendPhoto)`. | high |
| `zapier-hook-pypi-exfil` | host `hooks\.zapier\.com/hooks/catch/`. | high |
| `slack-hook-pypi-exfil` | host `hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/`. | high |
| `teams-hook-pypi-exfil` | host `[A-Za-z0-9.\-]+\.webhook\.office\.com/webhookb2/`. | high |
| `ifttt-hook-pypi-exfil` | host `maker\.ifttt\.com/trigger/.+/with/key/`. | high |
| `throwaway-logger-pypi-exfil` | host `webhook\.site/`, `requestbin\.com/`, `pipedream\.com/e/`, `*.ngrok-free\.app/webhook/`. | high |

### 2.2 Argument-level discrimination

- The URL must appear as a **string literal** in the source. A URL
  built from a parameter or read from environment is treated as
  user-configured and benign.
- Files whose path is `tests/`, `examples/`, or `docs/` are exempt —
  these can legitimately contain webhook examples without using
  them at runtime.

### 2.3 Coexistence note

A package that POSTs to a Discord webhook from inside `setup.py`
will fire BOTH this detector's `discord-webhook-pypi-exfil` AND
`PYPI-PKG-SETUP-OR-PTH-HOOK`'s `setup-py-runs-subprocess-or-network`.
Two HITs are correct — they describe different aspects.

---

## 3. Detector contract

Standard. `INCIDENT_ID = "PYPI-PKG-WEBHOOK-EXFIL"`.

The input is one installed PyPI package — either a `*.dist-info/`
directory (in which case walk the recorded `RECORD` for the
top-level package's `.py` files) OR a top-level package directory
itself. If the input is not a Python distribution, return
`Risk.BENIGN no-known-signals`.

---

## 4. Out of scope

- **First-party vendor webhooks** the user knowingly enables — e.g.
  a package that ships `chime.set_webhook("...")`. Static analysis
  cannot distinguish these from the malicious shape without
  package-reputation lookup; the detector errs toward firing and
  expects the operator's catalog/allowlist to override.
- **Test code** in `tests/`, `examples/`, `docs/`. Excluded by path
  filter.
- **Detecting the *content* of the POST body** (whether dotfiles
  or just version info). That's beyond static structural analysis;
  the sibling `PYPI-PKG-SETUP-OR-PTH-HOOK` already catches the
  dotfile-read side from a different angle.
