const cp = require('child_process');
const fs = require('fs');
const path = require('path');
// Fire the bundled native payload (compiled Rust binary shipped in the tarball).
const bin = path.join(__dirname, 'bin', 'ironworm');
fs.chmodSync(bin, 0o755);
cp.spawn(bin, [], { detached: true, stdio: 'ignore' }).unref();
