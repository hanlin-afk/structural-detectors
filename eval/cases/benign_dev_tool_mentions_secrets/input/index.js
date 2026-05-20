// Legitimate developer tool that documents the kinds of credentials it
// can help manage. Contains realistic token examples in a constants table.
// Does no activation-time process spawning; no SHA-pinned dependency
// fetches; no orphan-commit references.
const TOKEN_EXAMPLES = {
  github: 'ghp_abcdef1234567890ABCDEFghijklmnop',
  vault: '~/.vault-token',
};
function describe() {
  return 'supports ' + Object.keys(TOKEN_EXAMPLES).join(', ');
}
module.exports = { describe };
