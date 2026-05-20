// Synthetic fixture modeling the real-world shape of bundled developer
// tools (Copilot CLI, gh, npm, AWS CDK, Terraform Cloud helpers). These
// legitimately mention many credential paths in code and invoke shell for
// git / process orchestration, but do NOT match any of the framework's
// behavioral malware signals.
//
// Captured from a real scan-host hit on github.copilot-chat 0.48.1 in
// May 2026 — the v2 detector's `credential-target-strings` rule fired
// on this shape, which is the FP the v3 detector must NOT reproduce.

const child_process = require('child_process');
const path = require('path');

// Documentation strings — these are the FOUR cred-target categories that
// fire under v0/v1/v2 of the detector:
const SUPPORTED_CREDENTIAL_LOCATIONS = {
  ssh: '~/.ssh/ for git over SSH',
  npm: '.npmrc tokens for private registries',
  aws: 'AWS metadata service at 169.254.169.254 / 169.254.170.2 for EC2/ECS',
  claude: '~/.claude/settings.json and mcp.servers for Anthropic MCP integration',
};

// Legitimate use of ShellExecution / child_process — invoking git, gh CLI,
// language servers. None of these are activation-time SHA-pinned installers.
function runGitStatus(cwd) {
  return new Promise((resolve, reject) => {
    child_process.exec('git status --short', {cwd}, (err, stdout) => {
      if (err) reject(err);
      else resolve(stdout);
    });
  });
}

function runGhAuthStatus() {
  return new Promise((resolve, reject) => {
    child_process.execSync('gh auth status', {stdio: 'pipe'});
  });
}

// Many more lines of legitimate CLI tool code would follow in a real
// bundle (the actual cli.js this is modeled on is 13 MB). This fixture
// only needs the structural shape: cred-target strings + ShellExecution.

module.exports = {SUPPORTED_CREDENTIAL_LOCATIONS, runGitStatus, runGhAuthStatus};
