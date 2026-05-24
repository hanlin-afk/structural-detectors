---
name: malicious-npm-package-wallet-drain
description: Playbook + IOCs for malicious npm packages that scan the filesystem for crypto-wallet extension storage IDs, exfiltrate encrypted vaults, or inject seed-phrase-capture hooks into Node.js processes. OSV tags 482+ npm advisories with the wallet-drain cluster — the largest unaddressed gap in our current detector set.
target_surface: ["npm-global", "pnpm-global", "yarn-global"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - generic family playbook
  - OSV npm: 482+ advisories tagged with wallet drain / metamask / phantom / private key
  - cross-references playbook of malicious-browser-extension-page-context-inject.md (wallet-hook in browser context)
  - cross-references playbook of malicious-npm-package-postinstall-exfil.md (delivery mechanism)
---

# Malicious npm Package — Wallet-Drain Playbook

A new threat class for npm packages. Where
`NPM-PKG-POSTINSTALL-EXFIL` catches generic dotfile exfiltration via
install hooks, this playbook targets the specific *wallet-drain*
shape: scripts that locate browser-wallet extension data, read it,
and exfiltrate. The cluster has grown rapidly because Web3 projects
are an attractive target — a successful drain pays out immediately
in transferable funds.

Most wallet-drain npm packages are distributed via the
`postinstall` channel (so they coexist with the sibling detector)
but the signal set here is what distinguishes "general
credential-stealer" from "wallet-targeting payload."

---

## 1. Threat model

A canonical wallet-drain npm package has at least one of:

A. **References to known wallet-extension storage IDs**: well-known
   Chromium extension hash ids for MetaMask, Phantom, Rabby, Trust
   Wallet, Coinbase Wallet, Brave Wallet, Keplr, etc. The package's
   script enumerates files under those extension's `Local Storage/`
   or `IndexedDB/` directories.
B. **References to wallet-vault filesystem paths**: literal strings
   containing `LevelDB/`, `chrome.storage`, or the exact path
   patterns Chromium uses for wallet extensions
   (`<UserData>/Default/Local Extension Settings/<EXT_ID>/`).
C. **Seed-phrase / BIP-39 keyword search**: literal strings or
   regex patterns for `mnemonic`, `seed phrase`, `bip39`, the BIP-39
   English wordlist (or a subset of it large enough to be a
   wordlist hit), `recovery phrase`, or `keystore` keys.
D. **Direct ethers/web3 / solana-web3.js signing-hook injection**:
   `window.ethereum.request = ` reassignment, `web3.eth.sign`
   override, `solanaWeb3.Transaction.sign` override. (This shape
   overlaps `BROWSER-EXT-PAGE-CONTEXT-INJECT` — but npm-shipped
   payloads that get bundled into web apps fire here, not there.)

Distinguishing legit:
- **Wallet SDKs themselves** (`@metamask/...`, `@solana/web3.js`,
  `ethers`, `web3`) legitimately reference all of the above. Skip by
  package name allowlist — see §2.3.

---

## 2. Detection signals

Apply to all JS source files inside the package (`*.js`, `*.cjs`,
`*.mjs`, `*.ts` — for TypeScript-shipped packages).

### 2.1 Structural signals

| id | rule | severity |
|---|---|---|
| `wallet-extension-id-reference` | source contains a string literal matching one of the known wallet-extension hash ids (see appendix). Multiple distinct ids in the same file is stronger evidence — operator may weight. | high |
| `wallet-vault-path-pattern` | source contains a literal that references `Local Extension Settings/<32-lowercase-hex-ish>/` OR `IndexedDB/chrome-extension_<id>_0` OR `nkbihfbeogaeaoehlefnkodbefgpgknn` (MetaMask) without being declared as the package name. | high |
| `seed-phrase-keyword-with-fs-read` | source contains `mnemonic`, `seed phrase`, `bip39`, OR `recovery phrase` (case-insensitive, within a string or identifier) AND a `fs.readFile`/`fs.readFileSync`/`readdirSync` call in the same file. | high |
| `wallet-signing-hook-injection` | source assigns to `window.ethereum.request`, `window.ethereum.send`, `window.solana.signTransaction`, OR overrides via `Object.defineProperty(window.ethereum, 'request', ...)`. | high |
| `bip39-wordlist-bundled` | source file contains a string literal of >=200 chars OR >=20 array entries that match the BIP-39 English wordlist shape (lowercase 3-8-letter words separated by `,` `\n` or whitespace). | high |

### 2.2 Manifest-identity signals

| id | rule | severity |
|---|---|---|
| `wallet-package-name-camouflage` | `package.json.name` is a near-typosquat of a known wallet package (`metamask`, `phantom`, `coinbase-wallet`, `ethers`, `web3`, `solana-web3.js`, `wallet-connect`) — Levenshtein distance ≤ 2 AND not exactly the legitimate name. | medium |

### 2.3 Argument-level discrimination

- If `package.json.name` matches one of the legitimate wallet SDK
  prefixes (`@metamask/`, `@solana/`, `@coinbase/`, `@walletconnect/`,
  `ethers`, `web3`, `@trustwallet/`), all rules are suppressed
  unless a §2.2 typosquat signal also fires. The SDKs have a
  legitimate reason for these references.
- A wallet-extension id reference inside a comment or docstring is
  not enough — must coexist with at least one non-comment usage
  (a fs/network call in the same file).
- The `bip39-wordlist-bundled` rule must NOT fire if the file is
  named `wordlist*.{js,json,txt}` inside a path containing `bip39`,
  `english`, or `wordlist` — that's the SDK shape.

### Appendix: known wallet extension hash ids

(Operator should keep this list under version control; the rule
ships with the well-known ones below at the time of synth.)

- MetaMask (Chrome): `nkbihfbeogaeaoehlefnkodbefgpgknn`
- MetaMask (Edge): `ejbalbakoplchlghecdalmeeeajnimhm`
- Phantom: `bfnaelmomeimhlpmgjnjophhpkkoljpa`
- Coinbase Wallet: `hnfanknocfeofbddgcijnmhnfnkdnaad`
- Trust Wallet: `egjidjbpglichdcondbcbdnbeeppgdph`
- Rabby: `acmacodkjbdgmoleebolmdjonilkdbch`
- Brave Wallet: `odbfpeeihdkbihmopkbjmoonfanlbfcl`
- Keplr: `dmkamcknogkgcdfhhbddcghachkejeap`
- TronLink: `ibnejdfjmmkpcnlpebklmnkoeoihofec`

---

## 3. Detector contract

Standard. `INCIDENT_ID = "NPM-PKG-WALLET-DRAIN"`.

Apply per-file across the package. Skip files in `node_modules/`
subdirectories of the package itself (nested deps). Returns
`Risk.MALICIOUS` on the first rule that fires.

---

## 4. Out of scope

- The actual wallet SDKs (allowlisted by package name prefix —
  see §2.3). False-positive prevention is the operator's
  responsibility for non-published private packages.
- Browser-extension-shape wallet drainers — those are detected by
  `BROWSER-EXT-PAGE-CONTEXT-INJECT` via the `window.ethereum` hook
  rule. Both detectors can fire on the same install if a malicious
  package ships *both* an npm payload and a browser extension.
- Smart-contract-level drains (a malicious contract approve / drain)
  — that's blockchain-level, not on-disk.
