const vscode = require('vscode');
function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand('hello.world', () => {
      vscode.window.showInformationMessage('hello');
    })
  );
}
exports.activate = activate;
