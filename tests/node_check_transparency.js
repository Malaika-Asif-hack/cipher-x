// Runs the browser verifier (static/transparency.js) under Node against cases that
// Python produced. Reads JSON from stdin, prints one boolean per case.
'use strict';
const path = require('path');
const T = require(path.join(__dirname, '..', 'static', 'transparency.js'));
let input = '';
process.stdin.on('data', d => (input += d));
process.stdin.on('end', async () => {
  const cases = JSON.parse(input).cases;
  const out = [];
  for (const c of cases) {
    const h = T.hexToBytes;
    if (c.kind === 'inclusion') {
      out.push(await T.verifyInclusion(c.index, c.size, h(c.leaf), c.path.map(h), h(c.root)));
    } else if (c.kind === 'consistency') {
      out.push(await T.verifyConsistency(c.first, c.second, h(c.first_root), h(c.second_root), c.proof.map(h)));
    } else if (c.kind === 'checkpoint') {
      out.push(await T.verifyCheckpoint(c.checkpoint, c.public_key));
    } else if (c.kind === 'leaf') {
      out.push(T.bytesToHex(await T.leafHash(Buffer.from(c.data, 'utf8'))));
    }
  }
  process.stdout.write(JSON.stringify(out));
});
