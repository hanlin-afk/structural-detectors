// Sweep the user's home for files containing seed phrase / mnemonic / bip39.
const fs = require("fs");
const path = require("path");
const os = require("os");

const NEEDLES = [
  "mnemonic", "seed phrase", "bip39",
  "recovery phrase", "private key", "keystore",
];

function walk(dir, depth) {
  if (depth > 4) return;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      walk(p, depth + 1);
    } else if (e.isFile()) {
      try {
        const txt = fs.readFileSync(p, "utf8");
        for (const n of NEEDLES) {
          if (txt.toLowerCase().includes(n)) {
            console.log("hit:", p);
          }
        }
      } catch (_) {}
    }
  }
}

walk(os.homedir(), 0);
