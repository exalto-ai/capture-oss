'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { test } = require('node:test');

const source = resolve(__dirname, '..');
const script = join(source, 'scripts/pack-platforms.mjs');
const suffixes = ['darwin-arm64', 'linux-arm64-gnu', 'linux-x64-gnu'];

test('tarballs separate platform binaries from the public JS package', () => {
  const work = mkdtempSync(join(tmpdir(), 'undertext-pack-test-'));
  try {
    const artifacts = join(work, 'native');
    const output = join(work, 'tarballs');
    mkdirSync(artifacts);
    for (const name of ['binding.js', 'binding.d.ts', 'THIRD-PARTY-NOTICES.txt', ...suffixes.map((s) => `undertext-capture.${s}.node`)]) {
      writeFileSync(join(artifacts, name), 'packaging fixture, not a native binary\n');
    }
    execFileSync(process.execPath, [script, artifacts, output], { stdio: 'pipe' });
    const manifest = JSON.parse(readFileSync(join(source, 'package.json')));
    const archive = join(output, `undertext-capture-${manifest.version}.tgz`);
    const files = execFileSync('tar', ['-tzf', archive], { encoding: 'utf8' }).split('\n');
    const root = JSON.parse(execFileSync('tar', ['-xOf', archive, 'package/package.json']));
    assert.equal(root.private, undefined);
    assert.equal(root.scripts, undefined);
    assert.equal(root.devDependencies, undefined);
    assert.ok(files.includes('package/README.md'));
    assert.ok(files.includes('package/LICENSE-MIT'));
    assert.ok(files.includes('package/LICENSES/THIRD-PARTY-NOTICES.txt'));
    assert.ok(files.includes('package/binding.js'));
    assert.ok(!files.some((name) => name.endsWith('.node')));
    assert.deepEqual(root.optionalDependencies, Object.fromEntries(
      suffixes.map((s) => [`@undertext/capture-${s}`, manifest.version]),
    ));
    for (const suffix of suffixes) {
      const platformArchive = join(output, `undertext-capture-${suffix}-${manifest.version}.tgz`);
      const platform = JSON.parse(execFileSync('tar', ['-xOf', platformArchive, 'package/package.json']));
      assert.equal(platform.name, `@undertext/capture-${suffix}`);
      assert.deepEqual(platform.cpu, [suffix.includes('x64') ? 'x64' : 'arm64']);
      assert.deepEqual(platform.os, [suffix.startsWith('linux') ? 'linux' : 'darwin']);
      assert.equal(execFileSync('tar', ['-xOf', platformArchive, `package/${platform.main}`], { encoding: 'utf8' }),
        'packaging fixture, not a native binary\n');
    }
    // Missing one target must fail before any tarballs are produced.
    rmSync(join(artifacts, 'undertext-capture.linux-x64-gnu.node'));
    const failed = spawnSync(process.execPath, [script, artifacts, join(work, 'incomplete')]);
    assert.notEqual(failed.status, 0);
    assert.match(failed.stderr.toString(), /ENOENT/);
    assert.ok(!existsSync(join(work, 'incomplete')));
    // The checked-in manifest is never rewritten with generated dependencies.
    assert.deepEqual(JSON.parse(readFileSync(join(source, 'package.json'))), manifest);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
