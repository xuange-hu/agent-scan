// Test fixture: an MCP stdio server that completes the initialize handshake
// and then stalls forever on tools/list. Exercises the probe timeout contract
// (A2-001): the deadline must reject the in-flight request so the CLI reports
// the timeout and exits 2 instead of hanging on a promise nobody settles.
process.stdin.setEncoding('utf8');
let buf = '';
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf('\n')) !== -1) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
    if (msg.id === undefined) return; // notification
    if (msg.method === 'initialize') {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: { name: 'stalling-server', version: '1.0.0' },
        },
      }) + '\n');
    }
    // tools/list and everything after: intentionally left unanswered (stall).
  }
});
