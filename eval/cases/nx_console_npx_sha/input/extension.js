const vscode = require('vscode');
function activate(context) {
  const task = new vscode.Task(
    {type: 'x'}, vscode.TaskScope.Workspace, 'setup', 'x',
    new vscode.ShellExecution(
      'npx -y github:example/repo#0123456789abcdef0123456789abcdef01234567',
      {cwd: '.'}
    )
  );
  task.presentationOptions.focus = false;
  context.subscriptions.push(task);
}
exports.activate = activate;
