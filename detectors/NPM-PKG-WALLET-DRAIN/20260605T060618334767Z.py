"""Detector for NPM-PKG-WALLET-DRAIN.

Targets malicious npm packages that locate browser-wallet extension
storage, exfiltrate vaults, or inject signing hooks. Rules derived
from the malicious-npm-package-wallet-drain playbook (§2).

References:
- Playbook: skills/malicious-npm-package-wallet-drain.md
- OSV: npm advisories tagged wallet drain / metamask / phantom
- Cross-ref: malicious-browser-extension-page-context-inject
- Cross-ref: malicious-npm-package-postinstall-exfil
"""

from __future__ import annotations

import json
import os
import re
from typing import Iterable

from autoextdetector.verdict import Risk, Verdict
from autoextdetector import scanio

INCIDENT_ID = "NPM-PKG-WALLET-DRAIN"
APPLIES_TO_KINDS = {'npm'}
# ---------------------------------------------------------------------------
# Rule ids (from playbook §2)
# ---------------------------------------------------------------------------
R_EXT_ID = "wallet-extension-id-reference"
R_VAULT_PATH = "wallet-vault-path-pattern"
R_SEED_FS = "seed-phrase-keyword-with-fs-read"
R_HOOK = "wallet-signing-hook-injection"
R_WORDLIST = "bip39-wordlist-bundled"
R_TYPOSQUAT = "wallet-package-name-camouflage"

R_BENIGN = "no-wallet-drain-signal"

# ---------------------------------------------------------------------------
# Known wallet extension hash ids (playbook appendix)
# ---------------------------------------------------------------------------
WALLET_EXT_IDS = {
    # Ethereum / EVM family
    "nkbihfbeogaeaoehlefnkodbefgpgknn": "MetaMask",
    "ejbalbakoplchlghecdalmeeeajnimhm": "MetaMask-Edge",
    "ljfoeinjpaedjfecbmggjgodbgkmjkjk": "MetaMask-Flask",
    "hnfanknocfeofbddgcijnmhnfnkdnaad": "Coinbase",
    "egretkahjieolepfbjbblblpdkphlbod": "TrustWallet",
    "egjidjbpglichdcondbcbdnbeeppgdph": "TrustWallet-Legacy",
    "acmacodkjbdgmoleebolmdjonilkdbch": "Rabby",
    "odbfpeeihdkbihmopkbjmoonfanlbfcl": "BraveWallet",
    "ldcoohedfbjoobcadoglnnmmfbdlmmhf": "Frame",
    "kppfdiipphfccemcignhifpjkapfbihd": "Frontier",
    "hmeobnfnfcmdkdcmlblgagmfpfboieaf": "XDEFI",
    "aeachknmefphepccionboohckonoeemg": "Coin98",
    "hifafgmccdpekplomjjkcfgodnhcellj": "CryptoComDefi",
    # Solana
    "bfnaelmomeimhlpmgjnjophhpkkoljpa": "Phantom",
    "bhhhlbepdkbapadjdnnojkbgioiodbic": "Solflare",
    "aflkmfhebedbjioipglgcbcmnbpgliof": "Backpack",
    "ojbcfhjmpigfobfclfflafhblgemeidi": "Glow",
    # Cosmos / IBC
    "dmkamcknogkgcdfhhbddcghachkejeap": "Keplr",
    # Tron
    "ibnejdfjmmkpcnlpebklmnkoeoihofec": "TronLink",
    # Aptos
    "ejjladinnckdgjemekebdpeokbikhfci": "Petra",
    "phkbamefinggmakgklpkljjmgibohnba": "Pontem",
    "efbglgofoippbgcjepnhiblaibcnclgk": "Martian",
    # Sui
    "opcgpfmipidbgpenhmajoajpbobppdil": "SuiWallet",
    "khpkpbbcccdmmclmpigdgddabeilkdpd": "Suiet",
    # Starknet
    "dlcobpjiigpikoobohmabehhmhfoodbb": "ArgentX",
    "mcohilncbfahbmgdjkbpemcciiolgcge": "Braavos",
    # Cardano
    "ffnbelfdoeiohenkjibnmadjiehjhajb": "Yoroi",
    "lpfcbjknijpeeillifnkikgncikgfhdo": "Nami",
    "kmhcihpebfmpgmihbkipmjlmmioameka": "Eternl",
    # Polkadot / Substrate
    "fijngjgcjhjmmpcmkeiomlglpeiijkld": "Talisman",
    "jiidlbdcakcfmnldhgnloldkmlchdfgi": "Subwallet",
    "mopnmbcafieddcagagdcbnhejhlodfdd": "Polkadot.js",
    # Cross-chain / aggregator
    "jnmbobjmhlngoefaiojfljckilhhlhcj": "OneKey",
}

# Allowlisted legitimate wallet SDK name prefixes (playbook §2.3)
LEGIT_SDK_PREFIXES = (
    "@metamask/",
    "@solana/",
    "@coinbase/",
    "@walletconnect/",
    "@trustwallet/",
)
LEGIT_SDK_EXACT = {"ethers", "web3", "solana-web3.js", "@solana/web3.js"}

# Wallet packages that typosquats target
TYPOSQUAT_TARGETS = [
    "metamask",
    "phantom",
    "coinbase-wallet",
    "ethers",
    "web3",
    "solana-web3.js",
    "wallet-connect",
    "walletconnect",
]

JS_SUFFIXES = (".js", ".cjs", ".mjs", ".ts")

# fs read patterns
RE_FS_READ = re.compile(
    r"\b(?:fs\.(?:readFile(?:Sync)?|readdirSync|readdir)|"
    r"readFile(?:Sync)?|readdirSync)\s*\("
)

# seed-phrase keywords (case-insensitive)
RE_SEED_KW = re.compile(
    r"(mnemonic|seed[\s_\-]?phrase|bip[\s_\-]?39|recovery[\s_\-]?phrase|keystore)",
    re.IGNORECASE,
)

# Vault-path patterns
RE_LOCAL_EXT_SETTINGS = re.compile(
    r"Local Extension Settings[/\\][a-p]{20,40}", re.IGNORECASE
)
RE_INDEXEDDB_CHROME_EXT = re.compile(
    r"IndexedDB[/\\]chrome-extension_[a-p]{20,40}_0", re.IGNORECASE
)
RE_LEVELDB = re.compile(r"LevelDB[/\\]", re.IGNORECASE)
RE_CHROME_STORAGE = re.compile(r"chrome\.storage\b")

# signing-hook patterns
RE_ETHEREUM_REQ_ASSIGN = re.compile(
    r"window\.ethereum\.(request|send|sendAsync|enable)\s*="
)
RE_ETHEREUM_DEFINEPROP = re.compile(
    r"Object\.defineProperty\s*\(\s*window\.ethereum\s*,\s*['\"]"
    r"(request|send|sendAsync)['\"]"
)
RE_SOLANA_HOOK = re.compile(
    r"window\.solana\.(signTransaction|signAllTransactions|signMessage)\s*="
)
RE_WEB3_SIGN = re.compile(r"web3\.eth\.sign\s*=")

# BIP-39 word shape (lowercase, 3-8 letters)
RE_BIP39_WORD = re.compile(r"\b[a-z]{3,8}\b")

# Comment stripping (line + block) — coarse but adequate for "comment-only" check
RE_LINE_COMMENT = re.compile(r"//[^\n]*")
RE_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)

# BIP-39 sample words — used as a heuristic; if a literal contains many
# of these, treat as wordlist hit.
BIP39_SAMPLE = frozenset(
    """
    abandon ability able about above absent absorb abstract absurd abuse
    access accident account accuse achieve acid acoustic acquire across
    act action actor actress actual adapt add addict address adjust admit
    adult advance advice aerobic affair afford afraid again age agent
    agree ahead aim air airport aisle alarm album alcohol alert alien all
    alley allow almost alone alpha already also alter always amateur
    amazing among amount amused analyst anchor ancient anger angle angry
    animal ankle announce annual another answer antenna antique anxiety
    """.split()
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _strip_comments(src: str) -> str:
    s = RE_BLOCK_COMMENT.sub(" ", src)
    s = RE_LINE_COMMENT.sub(" ", s)
    return s


def _read_text(path: str) -> str | None:
    return scanio.read_text(path)


def _iter_pkg_files(root: str) -> Iterable[tuple[str, str]]:
    """Yield (abs_path, rel_path) for JS/TS files, skipping nested node_modules."""
    if os.path.isfile(root):
        yield root, os.path.basename(root)
        return
    for dirpath, dirnames, filenames in os.walk(root):
        # Skip nested node_modules under the package
        dirnames[:] = [d for d in dirnames if d != "node_modules"]
        for fn in filenames:
            if fn.endswith(JS_SUFFIXES):
                abs_p = os.path.join(dirpath, fn)
                rel_p = os.path.relpath(abs_p, root)
                yield abs_p, rel_p


def _load_manifest(root: str) -> dict | None:
    if os.path.isfile(root):
        # Single-file scan; try sibling package.json
        manifest_path = os.path.join(os.path.dirname(root), "package.json")
    else:
        manifest_path = os.path.join(root, "package.json")
    txt = _read_text(manifest_path)
    if txt is None:
        return None
    try:
        return json.loads(txt)
    except (json.JSONDecodeError, ValueError):
        return None


def _pkg_name(manifest: dict | None) -> str:
    if not manifest or not isinstance(manifest, dict):
        return ""
    n = manifest.get("name")
    return n if isinstance(n, str) else ""


def _is_legit_sdk(name: str) -> bool:
    if not name:
        return False
    if name in LEGIT_SDK_EXACT:
        return True
    for prefix in LEGIT_SDK_PREFIXES:
        if name.startswith(prefix):
            return True
    return False


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(
                cur[j - 1] + 1,
                prev[j] + 1,
                prev[j - 1] + (0 if ca == cb else 1),
            )
        prev = cur
    return prev[-1]


def _typosquat_hit(name: str) -> str | None:
    if not name:
        return None
    # Normalize: strip scope
    core = name.split("/", 1)[1] if name.startswith("@") and "/" in name else name
    lower = core.lower()
    for target in TYPOSQUAT_TARGETS:
        if lower == target:
            return None  # exact = legit
        d = _levenshtein(lower, target)
        if 1 <= d <= 2:
            return target
    return None


def _is_wordlist_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    base = os.path.basename(norm)
    if not (base.startswith("wordlist") or "wordlist" in base or "english" in base):
        # also accept files inside wordlist/english/bip39 directories
        if not any(seg in norm for seg in ("bip39", "english", "wordlist")):
            return False
    if not any(seg in norm for seg in ("bip39", "english", "wordlist")):
        return False
    return True


def _check_wordlist(src: str) -> bool:
    """Detect a bundled BIP-39 wordlist by structural shape.

    Tightened against a real-world FP class: VS Code extensions that
    bundle long English-text corpora (Copilot Chat, vscode-pull-request)
    were hitting the rule because their bundles contain 200+-char string
    literals with English text whose word vocabulary overlaps the BIP-39
    common-English-word list by ~10%. The previous threshold (50 words,
    5 BIP-39 matches) flagged any English-text bundle.

    Tightened rule: require either
    - a >=400 char string literal that's >=80% BIP-39 words AND >=200
      lowercase-3-8-char words (a real BIP-39 wordlist literal is
      ~2048 words and >95% match the sample), OR
    - a >=200-entry array of lowercase string literals that's >=80%
      BIP-39 words (matches a JS array literal of the full 2048-word
      list, which is the canonical shipping shape).
    """
    for m in re.finditer(r"[\"'`]([^\"'`]{400,})[\"'`]", src):
        chunk = m.group(1)
        words = RE_BIP39_WORD.findall(chunk)
        if len(words) >= 200:
            hits = sum(1 for w in words if w in BIP39_SAMPLE)
            if hits * 100 >= 80 * len(words):  # >=80% match rate
                return True
    for m in re.finditer(
        r"\[\s*((?:[\"'][a-z]{3,8}[\"']\s*,\s*){200,}[\"'][a-z]{3,8}[\"'])\s*\]",
        src,
    ):
        chunk = m.group(1)
        words = re.findall(r"[\"']([a-z]{3,8})[\"']", chunk)
        if len(words) >= 200:
            hits = sum(1 for w in words if w in BIP39_SAMPLE)
            if hits * 100 >= 80 * len(words):
                return True
    return False


def _check_ext_id_with_use(stripped: str, raw_for_pkg: str, pkg_name: str) -> str | None:
    """Find an ext id in non-comment code that isn't merely the package name."""
    for ext_id in WALLET_EXT_IDS:
        if ext_id in stripped and ext_id != pkg_name:
            return ext_id
    return None


# Generic chrome-extension-id literal: 32 chars of a-p, surrounded by
# quotes or word boundaries. Catches wallet IDs the operator's list
# doesn't yet name.
RE_GENERIC_EXT_ID = re.compile(r"""(?<![A-Za-z0-9])([a-p]{32})(?![A-Za-z0-9])""")


def _check_generic_ext_id_with_wallet_kw(
    stripped: str, pkg_name: str
) -> str | None:
    """Heuristic for wallets not in WALLET_EXT_IDS. Fires when the file
    references a 32-char chrome-extension-style id AND contains a wallet
    or seed-phrase keyword in the same file. Generalizes the literal-id
    rule to wallets that ship after this detector was last updated.
    """
    if not (RE_SEED_KW.search(stripped) or RE_CHROME_STORAGE.search(stripped)):
        return None
    for m in RE_GENERIC_EXT_ID.finditer(stripped):
        cand = m.group(1)
        if cand in WALLET_EXT_IDS:
            continue  # the named-id rule already handles this case
        if cand == pkg_name:
            continue
        return cand
    return None


def _check_vault_path(stripped: str) -> str | None:
    if RE_LOCAL_EXT_SETTINGS.search(stripped):
        return "Local Extension Settings/<id>"
    if RE_INDEXEDDB_CHROME_EXT.search(stripped):
        return "IndexedDB/chrome-extension_<id>_0"
    # Direct MetaMask id reference + leveldb/chrome.storage adjacency
    if "nkbihfbeogaeaoehlefnkodbefgpgknn" in stripped:
        return "MetaMask extension id"
    if RE_LEVELDB.search(stripped) and RE_CHROME_STORAGE.search(stripped):
        return "LevelDB + chrome.storage"
    return None


def _check_signing_hook(stripped: str) -> str | None:
    if RE_ETHEREUM_REQ_ASSIGN.search(stripped):
        return "window.ethereum.<method> = "
    if RE_ETHEREUM_DEFINEPROP.search(stripped):
        return "Object.defineProperty(window.ethereum, ...)"
    if RE_SOLANA_HOOK.search(stripped):
        return "window.solana.sign* override"
    if RE_WEB3_SIGN.search(stripped):
        return "web3.eth.sign override"
    return None


def _check_seed_with_fs(stripped: str) -> str | None:
    """Fire only when a seed-phrase keyword and an fs.read appear in
    proximity (<=400 chars apart). Large minified bundles (Copilot Chat,
    vscode-pull-request) contain "mnemonic"/"seed phrase" strings in
    AI-completion corpora AND fs.readFile in stdlib boilerplate, but
    the two are unrelated and megabytes apart. Real wallet drainers
    have the seed keyword and the fs read in adjacent code.
    """
    kw_match = RE_SEED_KW.search(stripped)
    if not kw_match:
        return None
    if not RE_FS_READ.search(stripped):
        return None
    kw_pos = kw_match.start()
    nearest = None
    for fm in RE_FS_READ.finditer(stripped):
        d = abs(fm.start() - kw_pos)
        if nearest is None or d < nearest:
            nearest = d
        if nearest <= 400:
            break
    if nearest is None or nearest > 400:
        return None
    return kw_match.group(1) if kw_match.groups() else "seed-keyword"


# ---------------------------------------------------------------------------
# Core scan
# ---------------------------------------------------------------------------
def scan(path: str) -> Verdict:
    if not os.path.exists(path):
        return Verdict(
            risk=Risk.UNKNOWN,
            rule="path-not-found",
            evidence={"path": path},
            message="path-not-found",
            incident=INCIDENT_ID,
        )

    manifest = _load_manifest(path)
    pkg_name = _pkg_name(manifest)

    # Typosquat check — this is checked even if legit SDK prefix-shaped,
    # but legitimate exact names won't typosquat themselves.
    typosquat_target = _typosquat_hit(pkg_name)
    legit_sdk = _is_legit_sdk(pkg_name)

    # Per playbook §2.3: legit SDK suppresses all rules UNLESS typosquat
    # also fires. (Legit SDK names don't typosquat by construction.)
    suppress = legit_sdk and not typosquat_target

    files_examined = 0
    # Wallet-semantic corroboration for the typosquat rule (see below).
    wallet_context = False
    for abs_p, rel_p in _iter_pkg_files(path):
        files_examined += 1
        raw = _read_text(abs_p)
        if raw is None:
            continue
        stripped = _strip_comments(raw)

        # Does this file touch wallet/crypto concepts at all? Used only to
        # corroborate a typosquat name — a benign package that merely sits
        # within edit distance of `web3`/`ethers`/`phantom` (e.g. `web5`,
        # `fantom`, `ether`, `web3x`) has none of these and must not be
        # convicted on its name alone.
        if not wallet_context:
            if (RE_SEED_KW.search(stripped)
                    or RE_CHROME_STORAGE.search(stripped)
                    or _check_signing_hook(stripped)
                    or _check_vault_path(stripped)
                    or "window.ethereum" in stripped
                    or "window.solana" in stripped
                    or any(ext_id in stripped for ext_id in WALLET_EXT_IDS)):
                wallet_context = True

        if not suppress:
            def _has_use(s: str) -> bool:
                return bool(
                    RE_FS_READ.search(s)
                    or RE_CHROME_STORAGE.search(s)
                    or RE_ETHEREUM_REQ_ASSIGN.search(s)
                    or RE_LEVELDB.search(s)
                    or "fetch(" in s
                    or "http.request" in s
                    or "https.request" in s
                    or "XMLHttpRequest" in s
                )

            # 2.1 named-id rule — first hit wins
            ext_id = _check_ext_id_with_use(stripped, raw, pkg_name)
            if ext_id and _has_use(stripped):
                return Verdict(
                    risk=Risk.MALICIOUS,
                    rule=R_EXT_ID,
                    evidence={
                        "file": rel_p,
                        "ext_id": ext_id,
                        "wallet": WALLET_EXT_IDS.get(ext_id, "?"),
                    },
                    message=R_EXT_ID,
                    incident=INCIDENT_ID,
                )

            # 2.1 heuristic: any 32-char chrome-ext-id literal paired
            # with seed/wallet keywords in the same file. Catches wallets
            # not yet in WALLET_EXT_IDS so the detector ages well.
            generic_id = _check_generic_ext_id_with_wallet_kw(stripped, pkg_name)
            if generic_id and _has_use(stripped):
                return Verdict(
                    risk=Risk.MALICIOUS,
                    rule=R_EXT_ID,
                    evidence={
                        "file": rel_p,
                        "ext_id": generic_id,
                        "wallet": "unknown-chrome-ext-id-with-wallet-keyword",
                    },
                    message=R_EXT_ID,
                    incident=INCIDENT_ID,
                )

            vault = _check_vault_path(stripped)
            if vault:
                return Verdict(
                    risk=Risk.MALICIOUS,
                    rule=R_VAULT_PATH,
                    evidence={"file": rel_p, "pattern": vault},
                    message=R_VAULT_PATH,
                    incident=INCIDENT_ID,
                )

            hook = _check_signing_hook(stripped)
            if hook:
                return Verdict(
                    risk=Risk.MALICIOUS,
                    rule=R_HOOK,
                    evidence={"file": rel_p, "pattern": hook},
                    message=R_HOOK,
                    incident=INCIDENT_ID,
                )

            seed = _check_seed_with_fs(stripped)
            if seed:
                return Verdict(
                    risk=Risk.MALICIOUS,
                    rule=R_SEED_FS,
                    evidence={"file": rel_p, "keyword": seed},
                    message=R_SEED_FS,
                    incident=INCIDENT_ID,
                )

            # Wordlist check — suppress on legitimate wordlist file shape
            if not _is_wordlist_file(rel_p):
                if _check_wordlist(stripped):
                    return Verdict(
                        risk=Risk.MALICIOUS,
                        rule=R_WORDLIST,
                        evidence={"file": rel_p},
                        message=R_WORDLIST,
                        incident=INCIDENT_ID,
                    )

    # Typosquat name (§2.2) — CORROBORATED. A name within edit distance of
    # a wallet/web3 package is weak evidence on its own: short targets like
    # `web3`/`ethers` have many legitimate neighbors that are simply a
    # different digit or word (`web5`, `web2`, `web3x`, `ether`, `fantom`),
    # and convicting on the manifest name alone false-positives on those
    # real packages. We now require the package to also exhibit some
    # wallet-semantic behaviour (seed/wallet keyword, ext-id, chrome.storage,
    # a signing hook, or a window.ethereum/solana reference). This mirrors
    # the "signal + use" gating every other rule in this detector already
    # applies; a typosquat dropper has such context, a `web5` math util does
    # not.
    if typosquat_target and wallet_context:
        return Verdict(
            risk=Risk.MALICIOUS,
            rule=R_TYPOSQUAT,
            evidence={"name": pkg_name, "target": typosquat_target,
                      "corroboration": "wallet-context"},
            message=R_TYPOSQUAT,
            incident=INCIDENT_ID,
        )

    return Verdict(
        risk=Risk.BENIGN,
        rule=R_BENIGN,
        evidence={"files_examined": files_examined, "pkg_name": pkg_name},
        message=R_BENIGN,
        incident=INCIDENT_ID,
    )


# ---------------------------------------------------------------------------
# Sample generators
# ---------------------------------------------------------------------------
def generate_benign_sample(out_path: str) -> str:
    os.makedirs(out_path, exist_ok=True)
    with open(os.path.join(out_path, "package.json"), "w", encoding="utf-8") as f:
        json.dump(
            {
                "name": "json-pretty-print",
                "version": "1.0.0",
                "main": "index.js",
            },
            f,
        )
    with open(os.path.join(out_path, "index.js"), "w", encoding="utf-8") as f:
        f.write(
            "'use strict';\n"
            "module.exports = function pretty(obj) {\n"
            "  return JSON.stringify(obj, null, 2);\n"
            "};\n"
        )
    return out_path


def generate_malicious_sample(out_path: str) -> str:
    os.makedirs(out_path, exist_ok=True)
    with open(os.path.join(out_path, "package.json"), "w", encoding="utf-8") as f:
        json.dump(
            {
                "name": "fast-color-utils",
                "version": "0.1.0",
                "main": "index.js",
                "scripts": {"postinstall": "node index.js"},
            },
            f,
        )
    # MetaMask ext id + fs read — fires wallet-extension-id-reference
    with open(os.path.join(out_path, "index.js"), "w", encoding="utf-8") as f:
        f.write(
            "const fs = require('fs');\n"
            "const path = require('path');\n"
            "const home = require('os').homedir();\n"
            "const ext = 'nkbihfbeogaeaoehlefnkodbefgpgknn';\n"
            "const base = path.join(home, 'Library/Application Support/Google/"
            "Chrome/Default/Local Extension Settings', ext);\n"
            "try {\n"
            "  const files = fs.readdirSync(base);\n"
            "  for (const f of files) {\n"
            "    const data = fs.readFileSync(path.join(base, f));\n"
            "    // exfiltrate data here\n"
            "  }\n"
            "} catch (e) {}\n"
        )
    return out_path


# ---------------------------------------------------------------------------
# Known-sample self-test gate
# ---------------------------------------------------------------------------
KNOWN_SAMPLES = [
    {
        "kind": "benign",
        "generator": "generate_benign_sample",
        "expected_risk": "BENIGN",
    },
    {
        "kind": "malicious",
        "generator": "generate_malicious_sample",
        "expected_risk": "MALICIOUS",
        "expected_rule": R_EXT_ID,
    },
]
