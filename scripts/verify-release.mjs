import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const names = ['dsh-cross-session-approval', 'dsh-native-orchestrator'];
assert(names.includes(pkg.name), 'unexpected package');
assert.equal(pkg.repository.url, `git+https://github.com/zsjs110110-cpu/${pkg.name}.git`);
assert.equal(pkg.private, undefined);
const version = pkg.version;
assert.match(version, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/);
const ref = process.env.GITHUB_REF ?? '';
let channel = 'none';
if (ref.startsWith('refs/tags/')) {
  const tag = ref.slice('refs/tags/'.length);
  assert(tag === `v${version}` || tag === `next-v${version}`, 'tag and package.json version must match');
  channel = tag.startsWith('next-') || version.includes('-') ? 'next' : 'latest';
}
const [packed] = JSON.parse(readFileSync(process.argv[2], 'utf8'));
assert.equal(packed.name, pkg.name);
assert.equal(packed.version, version);
const files = new Set(packed.files.map(f => f.path));
for (const path of ['package.json', 'README.md', 'LICENSE', 'cordis.patch.yml']) assert(files.has(path), `missing ${path}`);
const required = pkg.name === names[0] ? ['lib/index.js','lib/bridge-core.js','lib/state.js','lib/host-fallback.js'] : ['index.js','client.js','src/plugin.js','locale/en.json','locale/zh.json','icon.svg'];
for (const path of required) assert(files.has(path), `missing ${path}`);
for (const path of files) {
  assert(!/(^|\/)(?:\.env(?:\..*)?|\.npmrc|node_modules|\.git|\.github|\.cross-session)(?:\/|$)/i.test(path), `unsafe package path: ${path}`);
  assert(!/\.(?:pem|key|pfx|p12|log)$/i.test(path), `unsafe package path: ${path}`);
  assert(['package.json','README.md','LICENSE','cordis.patch.yml'].includes(path) ||
    (pkg.name === names[0] ? /^lib\/.+\.js$/.test(path) : /^(?:index\.js|client\.js|icon\.svg|src\/.+\.(?:js|jsx)|locale\/[^/]+\.json)$/.test(path)),
    `unexpected package path: ${path}`);
}
const result = `package=${pkg.name}\nversion=${version}\nchannel=${channel}\nfilename=${packed.filename}\n`;
if (process.env.GITHUB_OUTPUT) {
  const { appendFileSync } = await import('node:fs');
  appendFileSync(process.env.GITHUB_OUTPUT, result);
}
console.log(result);
