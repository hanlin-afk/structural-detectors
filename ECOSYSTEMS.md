# Ecosystems

This file documents every well-known location that `scan-host`
probes. Each entry is a `(surface, kind, root)` tuple emitted by
`surfaces.probe_all()`. Detectors run against every install yielded
by a surface; see `DETECTORS.md` for which detectors apply to which
surface kind.

The list below is what gets enumerated on macOS. Linux and Windows
counterparts live in the same `surfaces.py` module and follow the
same kind grouping.

---

## How it works

`scan-host` calls `surfaces.probe_all()`, which:

1. Tries every well-known root listed in the per-kind helpers
   (`_ide_roots`, `_chromium_profile_roots`, `_firefox_profile_roots`,
   `_safari_*`, `_npm_global_roots`, `_pypi_site_packages_roots`).
2. For each root, records whether the directory exists on disk.
3. If it exists, walks it and yields one `Installation` per
   discovered package/extension.
4. Returns a list of `SurfaceProbe(surface, kind, root, exists,
   installations)` records.

The TUI and plain-mode SUMMARY both report `probed / present /
installs` counts derived from this list.

The framework is surface-agnostic in one direction: detectors only
see paths and ask "is this my shape?". Adding a new surface is one
helper function in `surfaces.py` plus one entry in `probe_all()`. The
detectors don't change.

---

## IDE family — `kind: ide`

Standard VS Code-family layout: `<root>/<publisher>.<name>-<version>/`
with a `package.json` at the top. Detectors that target this family:
`NX-CONSOLE-2026-05`, `IDE-EXT-NATIVE-MESSAGING-EXFIL`.

| Surface | macOS root |
|---|---|
| `vscode` | `~/.vscode/extensions` |
| `vscode-insiders` | `~/.vscode-insiders/extensions` |
| `vscode-server` | `~/.vscode-server/extensions` |
| `cursor` | `~/.cursor/extensions` |
| `cursor-server` | `~/.cursor-server/extensions` |
| `windsurf` | `~/.windsurf/extensions` |
| `vscodium` | `~/.vscode-oss/extensions` |
| `trae` | `~/.trae/extensions` |
| `code-server` | `~/.local/share/code-server/extensions` |
| `openvscode-server` | `~/.openvscode-server/extensions` |

---

## Chromium-family browsers — `kind: chromium`

User-data root layout: `<root>/<profile>/Extensions/<ext_id>/<version>/`
with a `manifest.json` inside each version. Detectors that target this
family: `BROWSER-MV3-COOKIE-STEALER`, `BROWSER-LOCAL-DATA-EXFIL`,
`BROWSER-EXT-WEBHOOK-EXFIL`, `BROWSER-EXT-OAUTH-PHISH`,
`BROWSER-EXT-PAGE-CONTEXT-INJECT`.

| Surface | macOS root |
|---|---|
| `chrome` | `~/Library/Application Support/Google/Chrome` |
| `chrome-beta` | `~/Library/Application Support/Google/Chrome Beta` |
| `chrome-canary` | `~/Library/Application Support/Google/Chrome Canary` |
| `chromium` | `~/Library/Application Support/Chromium` |
| `edge` | `~/Library/Application Support/Microsoft Edge` |
| `edge-beta` | `~/Library/Application Support/Microsoft Edge Beta` |
| `edge-dev` | `~/Library/Application Support/Microsoft Edge Dev` |
| `edge-canary` | `~/Library/Application Support/Microsoft Edge Canary` |
| `brave` | `~/Library/Application Support/BraveSoftware/Brave-Browser` |
| `brave-beta` | `~/Library/Application Support/BraveSoftware/Brave-Browser-Beta` |
| `brave-nightly` | `~/Library/Application Support/BraveSoftware/Brave-Browser-Nightly` |
| `arc` | `~/Library/Application Support/Arc/User Data` |
| `dia` | `~/Library/Application Support/Dia` |
| `opera` | `~/Library/Application Support/com.operasoftware.Opera` |
| `opera-gx` | `~/Library/Application Support/com.operasoftware.OperaGX` |
| `vivaldi` | `~/Library/Application Support/Vivaldi` |
| `yandex` | `~/Library/Application Support/Yandex/YandexBrowser` |
| `whale` | `~/Library/Application Support/Naver/Naver Whale` |
| `duckduckgo` | `~/Library/Application Support/DuckDuckGo` |
| `sidekick` | `~/Library/Application Support/Sidekick` |
| `comet` | `~/Library/Application Support/Comet` |

The walker enumerates each profile under the user-data root
(`Default`, `Profile 1`, …) and emits one Installation per
`<ext_id>/<version>/`.

---

## Gecko family — `kind: firefox`

Firefox profile layout: `<profiles_root>/<profile.<random>>/extensions/`
containing `.xpi` files or unpacked directories. The browser detectors
treat `manifest.json` inside the `.xpi` (zip) the same as in a
Chromium extension.

| Surface | macOS root |
|---|---|
| `firefox` | `~/Library/Application Support/Firefox/Profiles` |
| `firefox-dev` | `~/Library/Application Support/Firefox Developer Edition/Profiles` |
| `firefox-esr` | `~/Library/Application Support/Firefox ESR/Profiles` |
| `librewolf` | `~/Library/Application Support/LibreWolf/Profiles` |
| `waterfox` | `~/Library/Application Support/Waterfox/Profiles` |
| `zen` | `~/Library/Application Support/zen/Profiles` |
| `tor` | `/Applications/Tor Browser.app/Contents/Resources/TorBrowser-Data/Browser` |

---

## Safari — `kind: safari`

Safari has two distinct extension layouts:

- **Modern** Safari Web Extensions are `.appex` bundles inside a
  containing `.app`. The discovery path is
  `/Applications/<app>.app/Contents/PlugIns/<ext>.appex/Contents/Resources/`
  and the `manifest.json` there is a normal WebExtension manifest, so
  every browser detector applies as-is.
- **Legacy** `.safariextz` archives in `~/Library/Safari/Extensions/`
  are recorded but not unpacked — the format has been deprecated since
  Safari 13.

| Surface | macOS root |
|---|---|
| `safari` | `/Applications` and `~/Applications`, walked for `*.app/Contents/PlugIns/*.appex` |
| `safari-legacy` | `~/Library/Safari/Extensions` |

Safari is macOS-only.

---

## npm family — `kind: npm`

Per-package directories under a global node-modules root. The walker
yields one Installation per `<root>/<name>/` (and `<root>/@<scope>/<name>/`
for scoped packages), reading `name` + `version` from the package's
`package.json`. Detectors that target this family:
`NPM-PKG-POSTINSTALL-EXFIL`.

| Surface | macOS root |
|---|---|
| `npm-global` | `/usr/local/lib/node_modules` |
| `npm-global` | `/opt/homebrew/lib/node_modules` |
| `npm-global` | `~/.npm-global/lib/node_modules` |
| `npm-global` | `~/.local/lib/node_modules` |
| `pnpm-global` | `~/Library/pnpm/global/5/node_modules` (and `4`/`3` for older pnpm major versions) |
| `yarn-global` | `~/.config/yarn/global/node_modules` |

---

## PyPI family — `kind: pypi`

Each `site-packages` directory found across system / Homebrew / pyenv
/ user installs. The walker yields one Installation per
`<name>-<version>.dist-info/` or `.egg-info/` it finds. Detectors that
target this family: `PYPI-PKG-SETUP-OR-PTH-HOOK`.

| Surface | macOS roots (discovered) |
|---|---|
| `pypi-global` | `/opt/homebrew/lib/python3.*/site-packages` |
| `pypi-global` | `/usr/local/lib/python3.*/site-packages` |
| `pypi-pyenv` | `~/.pyenv/versions/*/lib/python*/site-packages` |
| `pypi-asdf` | `~/.asdf/installs/python/*/lib/python*/site-packages` |
| `pypi-user` | `~/Library/Python/3.*/lib/python/site-packages` |

The pypi walker reads `dist-info` metadata only — it never imports any
package. The detectors then crack open the package's `setup.py`
(when archived in the build cache), top-level `__init__.py`, and any
`.pth` file co-located with the package.

---

## Crates family — `kind: crates`

Cargo's registry source cache — each crate ever resolved on this
machine has its source extracted to a per-version directory. The
walker yields one Installation per `<name>-<version>/` it finds.
Detectors that target this family: `CRATES-BUILD-SCRIPT-EXFIL`.

| Surface | macOS root |
|---|---|
| `crates-registry-src` | `~/.cargo/registry/src/index.crates.io-<hash>` (one or more, depending on Cargo version) |

The detector reads `Cargo.toml` for `name` + `version` then opens
`build.rs` if present. Crates without `build.rs` return
`BENIGN no-build-script` and never get further analysis — by far the
common case (most crates don't have a build script).

---

## AI-assistant config files — `kind: ai-config`

The newest surface, added to cover prompt-injection attacks against
AI coding assistants (Cursor, Claude Code, Aider, Windsurf, Continue).
Unlike every other surface here, this one walks the developer's
*project workspaces* rather than a package-manager registry.

The walker:

- Tries common dev-project parent dirs: `~/Projects`,
  `~/Documents/Projects`, `~/code`, `~/src`, `~/repos`, `~/dev`,
  `~/workspace`, `~/git`, `~/github`.
- Walks each one to a maximum depth of 4 levels.
- Skips noisy subtrees: `node_modules`, `venv`, `.venv`, `dist`,
  `build`, `target`, and `.`-prefixed dirs except `.cursor` /
  `.continue` / `.codeium`.
- Stops at 2000 files per root as a safety cap.
- Recognises filenames (case-insensitive):
  `.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`,
  `.aider.conf.yml`, `.aider.conf.json`,
  `.copilot-instructions.md`, `.windsurfrules`,
  `.continue/config.json`, `.codeium/instructions`.

Detectors that target this family:
`AI-CONFIG-PROMPT-INJECTION`.

---

## Surface stats on a typical macOS dev machine

Run `python3 -m autoextdetector list-surfaces` to see the
real numbers. On the author's machine (May 2026):

```
probed=50  present=6  installs=36
```

Present surfaces: `vscode` (8 installs), `pypi-user` (20),
`npm-global` (4), `pypi-global` (2), `safari` (1).

Surfaces that don't exist on this host (Chrome, Edge, Brave, Firefox,
Yandex, Vivaldi, Tor, Cursor, etc.) are recorded in the
`Surfaces scanned` table at the end of the scan-host run so the
operator sees explicitly what was checked.

---

## Adding a new ecosystem

1. Add `_my_ecosystem_roots()` and `_walk_my_ecosystem()` helpers in
   `surfaces.py`. Keep them stdlib-only — the runner's deny-list
   rejects network libs at module load.
2. Add a probe in `probe_all()`:
   ```python
   for surface, root in _my_ecosystem_roots():
       exists = os.path.isdir(root)
       installs = tuple(_walk_my_ecosystem(surface, root)) if exists else ()
       out.append(SurfaceProbe(surface, "myeco", root, exists, installs))
   ```
3. Existing detectors will get called against new installs
   automatically. If they don't recognise the shape, they return
   `Risk.BENIGN no-known-signals` per contract. To get *detection*
   coverage on the new ecosystem, write the matching skill and run
   the synth loop — see `METHODOLOGY.md`.

---

## Not in scope right now

Surfaces present in Bumblebee but not enumerated here, deliberately:

- **Other language package managers:** Go modules, RubyGems, Composer,
  RustCargo, Bun, Conda. Their threat models warrant separate
  playbooks. Adding them is one helper + one detector skill each.
- **MCP server configs:** while important from an inventory
  perspective, the malicious-MCP-server threat model is still
  unsettled. Coverage will come once playbooks exist.
- **Local language servers, Helix/Lapce/Sublime/Atom packages,
  JetBrains plugins:** the plugin formats differ enough from VS
  Code's that adding them as surfaces without dedicated detectors
  would give a misleading "covered" signal.

The boundary is "we have a detector that meaningfully scans this
shape." Surface coverage and detection coverage are intentionally
coupled.
