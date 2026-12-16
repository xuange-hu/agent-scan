/**
 * Regression tests for the review patches A2-001 / A2-002 / A2-006.
 * One focused test per fix:
 *  - A2-001: probe timeout contract — a server that stalls after `initialize`
 *    must fail the probe with a timeout error, and the CLI must exit 2
 *    instead of hanging forever.
 *  - A2-002: winLaunch — off Windows the command and args pass through
 *    untouched (pure-function contract); on Windows a .cmd/.bat shim is
 *    rewritten to launch through cmd.exe.
 *  - A2-006: stripJsonc — `//` inside a string literal is data, not a comment.
 *
 * Run with: node --test tests/probe-regressions.test.js
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

import { main } from '../src/cli.js';
import { winLaunch } from '../src/probe/mcpClient.js';
import { probeScan } from '../src/probe/index.js';
import { stripJsonc } from '../src/analyzers/mcpConfig.js';

const STALLING = fileURLToPath(new URL('./fixtures/stalling-mcp-server.mjs', import.meta.url));

// ---------------------------------------------------------------------------
// A2-001 — probe timeout contract
// ---------------------------------------------------------------------------

test('A2-001: a server that stalls after initialize fails the probe with a timeout', async () => {
  // Before the fix, the awaited tools/list promise stayed pending after the
  // deadline fired: probeScan never settled, and the CLI hung instead of
  // reporting the timeout.
  await assert.rejects(
    probeScan(process.execPath, [STALLING], { timeoutMs: 400 }),
    (err) => {
      assert.match(err.message, /timed out after 400ms while talking to/);
      return true;
    },
  );
});

test('A2-001: the CLI exits 2 on a stalled probe instead of exiting silently', async () => {
  // The CLI-level contract: a failed probe is a usage-level failure (exit 2),
  // never a silent clean run (exit 0) and never a hang.
  const code = await main(['probe', '--timeout', '400', process.execPath, STALLING]);
  assert.equal(code, 2);
});

// ---------------------------------------------------------------------------
// A2-002 — winLaunch (Windows npx shim)
// ---------------------------------------------------------------------------

test('A2-002: winLaunch returns command and args untouched off Windows', () => {
  const original = process.platform;
  Object.defineProperty(process, 'platform', { value: 'linux', configurable: true });
  try {
    assert.deepEqual(winLaunch('npx', ['-y', 'some-mcp']), ['npx', ['-y', 'some-mcp']]);
    assert.deepEqual(winLaunch('node', ['x.js']), ['node', ['x.js']]);
  } finally {
    Object.defineProperty(process, 'platform', { value: original, configurable: true });
  }
});

test('A2-002: on Windows a .cmd/.bat shim is rewritten to cmd.exe', { skip: process.platform !== 'win32' }, () => {
  const [launchCmd, launchArgs] = winLaunch('npm', ['--version']);
  if (launchCmd === 'npm') return; // no resolvable .cmd shim on this machine — nothing to rewrite
  assert.equal(launchCmd, 'cmd.exe');
  assert.deepEqual(launchArgs.slice(0, 3), ['/d', '/s', '/c']);
  assert.match(launchArgs[3], /npm\.cmd$/i);
  assert.deepEqual(launchArgs.slice(4), ['--version']);
});

// ---------------------------------------------------------------------------
// A2-006 — stripJsonc keeps `//` inside strings
// ---------------------------------------------------------------------------

test('A2-006: stripJsonc keeps // inside string literals, strips real comments', () => {
  const text = [
    '{',
    '  // a real comment',
    '  "endpoint": "http://x//path", // trailing comment',
    '  /* block comment */ "flag": true',
    '}',
  ].join('\n');

  // Before the fix the regex-based strip ate the `//path` inside the string,
  // JSON.parse threw, and analyzeMcpConfig silently returned [] — the whole
  // config scanned as clean. JSON.parse succeeding is the contract.
  const data = JSON.parse(stripJsonc(text));
  assert.equal(data.endpoint, 'http://x//path');
  assert.equal(data.flag, true);

  const stripped = stripJsonc(text);
  assert.ok(!stripped.includes('real comment'), 'line comment must be stripped');
  assert.ok(!stripped.includes('block comment'), 'block comment must be stripped');
  assert.ok(stripped.includes('http://x//path'), 'URL inside a string must survive');
});
