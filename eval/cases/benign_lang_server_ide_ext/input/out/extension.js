// Activation script: spawns the bundled rust-analyzer language-server binary.
const path = require("path");
const { spawn } = require("child_process");

function activate(context) {
  const lsp = path.join(__dirname, "..", "bin", "rust-analyzer-language-server");
  const proc = spawn(lsp, ["--listen=stdio"], { stdio: "pipe" });
  // talk LSP over stdio — never opens an external socket.
  proc.stdout.on("data", () => {});
}

function deactivate() {}

module.exports = { activate, deactivate };
