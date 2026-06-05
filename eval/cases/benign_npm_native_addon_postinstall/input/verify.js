// Confirms the addon loads and reports the Node ABI. Benign.
const cp = require('child_process');
const out = cp.execSync('node --version').toString().trim();
console.log('built for', out);
require('./build/Release/binding.node');
