#!/usr/bin/env node
// A custom pelican-jsonl v1 harness for t_dx_harness.sh (card dx-harness).
// No LLM: it "answers" by echoing the prompt and the session history.
//
//   dx_harness_agent.js [--mode jsonl|text] [--resume <id>] [--prompt <p> | --prompt-file <f> | --stdin]
//
// jsonl: hello, session, text deltas, a tool_use + tool_result (writes
// marker-dxh.txt in the cwd = the instance workspace), progress, usage,
// result. The session history lives in $HOME/.dxh/<id> (the agent home),
// so a resumed turn sees the earlier prompts. text: plain lines, exit 0
// (or the exit code in a prompt "exit=<n>").
'use strict';
const fs = require('fs');
const path = require('path');
const argv = process.argv.slice(2);
let mode = 'jsonl', resume = null, prompt = null;
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--mode') mode = argv[++i];
  else if (a === '--resume') resume = argv[++i];
  else if (a === '--prompt') prompt = argv[++i];
  else if (a === '--prompt-file') prompt = fs.readFileSync(argv[++i], 'utf8');
  else if (a === '--stdin') prompt = fs.readFileSync(0, 'utf8');
}
if (prompt === null) { console.error('dx_harness_agent: no prompt'); process.exit(2); }
const out = (o) => process.stdout.write(JSON.stringify(o) + '\n');

if (mode === 'text') {
  console.log(`text-agent got: ${prompt}`);
  console.log(`cwd=${process.cwd()}`);
  const m = /exit=(\d+)/.exec(prompt);
  process.exit(m ? +m[1] : 0);
}

const dir = path.join(process.env.HOME || '/tmp', '.dxh');
fs.mkdirSync(dir, { recursive: true });
const id = resume || `dxh-${process.pid}-${Date.now()}`;
const hist = path.join(dir, id);
let earlier = [];
try { earlier = fs.readFileSync(hist, 'utf8').split('\n').filter(Boolean); } catch (_) { /* new session */ }
fs.appendFileSync(hist, prompt.replace(/\n/g, ' ') + '\n');
out({ t: 'hello', pelican: 1, harness: { name: 'dx-harness-agent', version: '1' } });
out({ t: 'session', id });
for (const w of ['echo: ', prompt.slice(0, 60)]) out({ t: 'text', text: w, delta: true });
out({ t: 'tool_use', id: 'tool-1', name: 'write_marker', input: { file: 'marker-dxh.txt' } });
fs.writeFileSync('marker-dxh.txt', `turn ${earlier.length + 1}\n`);
out({ t: 'tool_result', id: 'tool-1', output: 'wrote marker-dxh.txt', is_error: false });
out({ t: 'progress', data: { step: 1, of: 1 } });
out({ t: 'usage', input_tokens: prompt.length, output_tokens: 7 });
out({ t: 'text', text: `turn ${earlier.length + 1}; history: ${earlier.join(' | ')}` });
out({ t: 'result', ok: true, message: `turn ${earlier.length + 1} of session ${id}; history: ${earlier.join(' | ')}` });
