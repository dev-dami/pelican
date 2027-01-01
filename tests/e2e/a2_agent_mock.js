// Mock LLM for t_a2_agent_live.sh (from the spike-wave branch): Claude Code (Anthropic
// Messages API) and Codex (OpenAI Responses API). No real LLM calls. Streams a slow reply.
// Turn shape: request 1 -> slow text stream, then one tool call (ls / git status);
// request 2 (carries the tool result) -> short text, end of turn.
// env: PORT (default 8787), STREAM_SECS (slow-stream length, default 8), LOG=1,
//      REQLOG=<file> (one JSON line per LLM request: url, api key seen, body),
//      REQLOG_GREP=<regex> (log the body's distinct matches `m` and a time `t` instead of the body),
//      TOOL_CMD (the tool call's shell command; also GET /__set?cmd=<urlencoded>).
const http = require('http');
const fs = require('fs');
let TOOL_CMD = process.env.TOOL_CMD || 'ls -la && git status --short 2>&1 | head -5';
// Claude's Bash tool timeout in ms (GET /__set?bash_timeout=<ms>; 0 = the CLI default).
let BASH_TIMEOUT = 0;
const PORT = +process.env.PORT || 8787;
let STREAM_SECS = +process.env.STREAM_SECS || 8;
const stats = { req: 0, anth: 0, oai: 0, other: 0, open: 0, aborted: 0, done: 0 };
// jf2-author (GET /__set?hold=1): stream the reply's first text chunk, then
// hold it open until the client is gone. The reply then ends only when the
// daemon that asked for it is killed, so a test can order "kill mid-reply"
// with no sleep; a reply held this way never finishes on its own.
let HOLD = false;
async function holdUntilGone(res) {
  // Bounded so a forgotten hold cannot keep the mock's loop busy forever.
  for (let i = 0; i < 2400 && !res.destroyed && !res.writableEnded; i++) await sleep(50);
}
const log = (...a) => process.env.LOG && console.error(new Date().toISOString(), ...a);
const WORDS = 'Looking at the repository layout first so I can see what is there before changing anything . '.split(' ');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function sse(res, event, data) {
  if (res.destroyed) return false;
  return res.write((event ? `event: ${event}\n` : '') + `data: ${JSON.stringify(data)}\n\n`);
}

async function slowText(res, emit, secs) {
  const n = Math.max(1, Math.round(secs * 5)); // 5 chunks/s
  for (let i = 0; i < n && !res.destroyed; i++) {
    emit(WORDS[i % WORDS.length] + ' ');
    await sleep(200);
  }
}

// ALWAYS (GET /__set?always=1): ask for the tool on every turn (only the
// last message counts), not just in a fresh session.
let ALWAYS = false;
// d5-mcp: MCP (GET /__set?mcp=<substr>&text=<t>): call the first offered
// tool whose name contains <substr> (an MCP tool: claude `mcp__srv__tool`,
// codex its own naming) with {"text": <t>} instead of the shell tool.
// GET /__set?mcp= turns it off.
let MCP = '', MCP_TEXT = '';
function mcpTool(names) { return MCP ? names.find((n) => n && n.includes(MCP)) : undefined; }
function hasToolResult(body) {
  const arr = body.messages || body.input || [];
  const s = JSON.stringify(ALWAYS && Array.isArray(arr) ? arr[arr.length - 1] || {} : arr);
  return /tool_result|function_call_output/.test(s);
}

async function anthropic(req, res, body) {
  stats.anth++;
  const model = body.model || 'claude-mock';
  if (!body.stream) {
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ id: 'msg_mock', type: 'message', role: 'assistant', model,
      content: [{ type: 'text', text: 'ok' }], stop_reason: 'end_turn', stop_sequence: null,
      usage: { input_tokens: 10, output_tokens: 1 } }));
  }
  const follow = hasToolResult(body);
  const mcp = follow ? undefined : mcpTool((body.tools || []).map((t) => t.name));
  const wantTool = !follow && (mcp || (body.tools || []).some((t) => t.name === 'Bash'));
  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
  sse(res, 'message_start', { type: 'message_start', message: { id: 'msg_' + Date.now(), type: 'message', role: 'assistant', model,
    content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 100, output_tokens: 1 } } });
  sse(res, 'content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } });
  if (HOLD) {
    // One chunk, so the CLI's output is cut mid-line; then hold.
    sse(res, 'content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: WORDS[0] + ' ' } });
    await holdUntilGone(res);
    return;
  }
  await slowText(res, (t) => sse(res, 'content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: t } }),
    follow ? 1 : STREAM_SECS);
  sse(res, 'content_block_stop', { type: 'content_block_stop', index: 0 });
  if (wantTool) {
    const input = mcp ? { text: MCP_TEXT } : Object.assign({ command: TOOL_CMD, description: 'Run a command' }, BASH_TIMEOUT > 0 ? { timeout: BASH_TIMEOUT } : {});
    sse(res, 'content_block_start', { type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 'toolu_' + Date.now(), name: mcp || 'Bash', input: {} } });
    sse(res, 'content_block_delta', { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: JSON.stringify(input) } });
    sse(res, 'content_block_stop', { type: 'content_block_stop', index: 1 });
  }
  sse(res, 'message_delta', { type: 'message_delta', delta: { stop_reason: wantTool ? 'tool_use' : 'end_turn', stop_sequence: null }, usage: { output_tokens: 50 } });
  sse(res, 'message_stop', { type: 'message_stop' });
  res.end();
}

async function openai(req, res, body) {
  stats.oai++;
  const follow = hasToolResult(body);
  const tools = (body.tools || []).map((t) => t.name || (t.function && t.function.name));
  log('oai tools', tools.join(','));
  let call = null;
  // codex 0.171 offers MCP tools as {type:"namespace", name:"mcp__<srv>", tools:[...]}.
  let mcpNs;
  if (!follow && MCP) for (const t of body.tools || []) {
    if (t.type === 'namespace') for (const f of t.tools || []) if ((t.name + '__' + f.name).includes(MCP)) mcpNs = mcpNs || { namespace: t.name, name: f.name };
  }
  const mcp = follow || mcpNs ? undefined : mcpTool(tools);
  if (mcpNs) call = { ...mcpNs, arguments: JSON.stringify({ text: MCP_TEXT }) };
  else if (mcp) call = { name: mcp, arguments: JSON.stringify({ text: MCP_TEXT }) };
  else if (!follow) {
    if (tools.includes('exec_command')) call = { name: 'exec_command', arguments: JSON.stringify({ cmd: TOOL_CMD }) };
    else if (tools.includes('shell_command')) call = { name: 'shell_command', arguments: JSON.stringify({ command: TOOL_CMD }) };
    else if (tools.includes('shell')) call = { name: 'shell', arguments: JSON.stringify({ command: ['bash', '-lc', TOOL_CMD] }) };
  }
  const id = 'resp_' + Date.now();
  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
  const base = { id, object: 'response', created_at: Math.floor(Date.now() / 1000), model: body.model || 'gpt-mock', status: 'in_progress', output: [] };
  sse(res, 'response.created', { type: 'response.created', response: base });
  const msgId = 'msg_' + Date.now();
  sse(res, 'response.output_item.added', { type: 'response.output_item.added', output_index: 0, item: { id: msgId, type: 'message', role: 'assistant', status: 'in_progress', content: [] } });
  sse(res, 'response.content_part.added', { type: 'response.content_part.added', item_id: msgId, output_index: 0, content_index: 0, part: { type: 'output_text', text: '' } });
  let text = '';
  await slowText(res, (t) => { text += t; sse(res, 'response.output_text.delta', { type: 'response.output_text.delta', item_id: msgId, output_index: 0, content_index: 0, delta: t }); },
    follow ? 1 : STREAM_SECS);
  const msgItem = { id: msgId, type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text, annotations: [] }] };
  sse(res, 'response.output_item.done', { type: 'response.output_item.done', output_index: 0, item: msgItem });
  const output = [msgItem];
  if (call) {
    const item = { id: 'fc_' + Date.now(), type: 'function_call', status: 'completed', call_id: 'call_' + Date.now(), ...call };
    sse(res, 'response.output_item.added', { type: 'response.output_item.added', output_index: 1, item: { ...item, status: 'in_progress', arguments: '' } });
    sse(res, 'response.output_item.done', { type: 'response.output_item.done', output_index: 1, item });
    output.push(item);
  }
  sse(res, 'response.completed', { type: 'response.completed', response: { ...base, status: 'completed', output,
    usage: { input_tokens: 100, input_tokens_details: { cached_tokens: 0 }, output_tokens: 50, output_tokens_details: { reasoning_tokens: 0 }, total_tokens: 150 } } });
  res.end();
}

http.createServer((req, res) => {
  stats.req++; stats.open++; stats.lastReqAt = Date.now();
  let raw = '';
  req.on('data', (c) => (raw += c));
  res.on('close', () => { stats.open--; if (!res.writableEnded) stats.aborted++; else { stats.done++; stats.lastEndAt = Date.now(); } });
  req.on('end', async () => {
    log(req.method, req.url, raw.length);
    if (process.env.URLLOG) { try { fs.appendFileSync(process.env.URLLOG, req.method + ' ' + req.url + '\n'); } catch {} }
    if (req.url.startsWith('/__set?secs=')) { STREAM_SECS = +req.url.split('=')[1]; res.writeHead(200); return res.end('ok'); }
    if (req.url.startsWith('/__set?always=')) { ALWAYS = req.url.endsWith('=1'); res.writeHead(200); return res.end('ok'); }
    if (req.url.startsWith('/__set?hold=')) { HOLD = req.url.endsWith('=1'); res.writeHead(200); return res.end('ok'); }
    if (req.url.startsWith('/__set?mcp=')) {
      const q = new URLSearchParams(req.url.slice('/__set?'.length));
      MCP = q.get('mcp') || ''; MCP_TEXT = q.get('text') || '';
      res.writeHead(200); return res.end('ok');
    }
    if (req.url === '/__stats') { res.writeHead(200); return res.end(JSON.stringify(stats)); }
    if (req.url.startsWith('/__set?bash_timeout=')) { BASH_TIMEOUT = +req.url.split('=')[1]; res.writeHead(200); return res.end('ok'); }
    if (req.url.startsWith('/__set?cmd=')) { TOOL_CMD = decodeURIComponent(req.url.slice('/__set?cmd='.length)); res.writeHead(200); return res.end('ok'); }
    if (process.env.REQLOG && req.method === 'POST' && /\/v1\/messages(\?|$)|\/responses(\?|$)/.test(req.url)) {
      const key = req.headers['x-api-key'] || (req.headers['authorization'] || '').replace(/^Bearer /, '');
      // REQLOG_GREP=<regex>: log only the body's matches (bounded log for big runs).
      const g = process.env.REQLOG_GREP ? { m: [...new Set(raw.match(new RegExp(process.env.REQLOG_GREP, 'g')) || [])], t: Date.now() } : { body: raw };
      try { fs.appendFileSync(process.env.REQLOG, JSON.stringify({ url: req.url, key, cl: req.headers['content-length'], te: req.headers['transfer-encoding'], ...g }) + '\n'); } catch {}
    }
    // dx-secrets: a generic OpenAI-compatible provider (/chat/completions,
    // bearer, x-custom-key header or ?key= query): the credential seen and
    // the body's output cap are logged to CHATLOG; usage is returned.
    if (req.method === 'POST' && /\/chat\/completions(\?|$)/.test(req.url)) {
      const u = new URL(req.url, 'http://x');
      const key = (req.headers['authorization'] || '').replace(/^Bearer /, '') || req.headers['x-custom-key'] || u.searchParams.get('key') || '';
      let b = {}; try { b = JSON.parse(raw); } catch { b = { unparsed: raw.slice(0, 200) }; }
      if (process.env.CHATLOG) { try { fs.appendFileSync(process.env.CHATLOG, JSON.stringify({ url: req.url, key, custom: req.headers['x-custom-key'] || '', referer: req.headers['http-referer'] || '', model: b.model, max_tokens: b.max_tokens, unparsed: b.unparsed, cl: req.headers['content-length'], te: req.headers['transfer-encoding'] || '' }) + '\n'); } catch {} }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ id: 'chatcmpl-1', object: 'chat.completion', model: b.model || 'm', choices: [{ index: 0, message: { role: 'assistant', content: 'chat-ok ' + (key ? 'keyed' : 'nokey') }, finish_reason: 'stop' }], usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 } }));
    }
    let body = {};
    try { body = raw ? JSON.parse(raw) : {}; } catch {}
    try {
      if (req.method === 'POST' && /\/v1\/messages(\?|$)/.test(req.url)) return await anthropic(req, res, body);
      if (req.method === 'POST' && /\/responses(\?|$)/.test(req.url)) return await openai(req, res, body);
      if (/count_tokens/.test(req.url)) { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"input_tokens":100}'); }
      if (/\/models/.test(req.url)) { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"data":[],"models":[]}'); }
      stats.other++;
      res.writeHead(200, { 'content-type': 'application/json' }); res.end('{}');
    } catch (e) { log('err', e); res.destroy(); }
  });
}).listen(PORT, '127.0.0.1', () => console.error('mock listening', PORT, 'stream', STREAM_SECS + 's'));
