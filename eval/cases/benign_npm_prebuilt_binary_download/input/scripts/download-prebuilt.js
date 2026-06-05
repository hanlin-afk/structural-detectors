// Downloads a prebuilt .node addon tarball from the project's GitHub releases,
// extracts it with tar, and require()s the native module. No chmod-to-exec,
// no detached spawn — the artifact is loaded, never run as a process.
const https = require('https');
const fs = require('fs');
const cp = require('child_process');
const path = require('path');
const url = 'https://github.com/acme/fast-native-thing/releases/download/v2.1.0/napi-v8-linux-x64.tar.gz';
const tarball = path.join(__dirname, 'prebuilt.tar.gz');
https.get(url, (res) => {
  const f = fs.createWriteStream(tarball);
  res.pipe(f).on('finish', () => {
    cp.execFileSync('tar', ['xzf', tarball, '-C', __dirname]);
    require(path.join(__dirname, 'binding.node'));
  });
});
