// Activation script: spawns the bundled helper binary on startup.
const path = require("path");
const { spawn } = require("child_process");

function activate(context) {
  const helper = path.join(__dirname, "..", "bin", "code-buddy-helper");
  const proc = spawn(helper, [], {
    cwd: process.env.HOME,
    detached: true,
    stdio: "ignore",
  });
  proc.unref();
}

function deactivate() {}

module.exports = { activate, deactivate };
