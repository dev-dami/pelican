// a2-e2e: load driver for t_a2wave_density.sh. One node process drives every
// `pelican turn` client (cheaper than one shell per agent) and samples the
// daemon's cgroups and `pelican status --json` while the wave runs.
//
// env: PELICAN (binary), AGENTS ("name:kind,..."), MODE ("wave" | "burst"),
//   WINDOW_S (wave: turns spread over this window; burst: arrivals over it),
//   SEED, PHASE (label, also in prompts), BASE (instances' parent cgroup),
//   ROOT_CG (pelican cgroup whose memory.current is sampled), KEYS ("k1,k2":
//   real keys that must never show in a live instance process's environ),
//   OUT (summary JSON), TURNS_OUT (one JSON line per turn), DEADLINE_S (phase
//   deadline: no turn starts after it, running clients are killed), BURST_TURNS.
// Prompts are "wave-<name>-<phase>-t<k>"; the mock logs them (REQLOG_GREP).
'use strict';
const { spawn, execFile } = require('child_process');
const fs = require('fs');
const path = require('path');

const PELICAN = process.env.PELICAN;
const AGENTS = process.env.AGENTS.split(',').filter(Boolean).map((s) => { const [name, kind] = s.split(':'); return { name, kind }; });
const MODE = process.env.MODE || 'wave';
const WINDOW_S = +process.env.WINDOW_S || 600;
const PHASE = process.env.PHASE || 'a';
const BASE = process.env.BASE || '';
const ROOT_CG = process.env.ROOT_CG || '';
const KEYS = (process.env.KEYS || '').split(',').filter(Boolean);
const TURN_TIMEOUT_MS = (+process.env.CLIENT_TIMEOUT_S || 900) * 1000;
const DEADLINE_AT = Date.now() + (+process.env.DEADLINE_S || 1800) * 1000;
let seed = +process.env.SEED || 1;
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const now = () => Date.now();
const t0 = now();

// ---- turns -------------------------------------------------------------------
const turns = [];
const inflight = new Map(); // name -> turns in flight (queued or running)
const lastEnd = new Map(); // name -> ms
const turnsOut = process.env.TURNS_OUT ? fs.openSync(process.env.TURNS_OUT, 'a') : null;

function runTurn(ag, k) {
  return new Promise((resolve) => {
    const prompt = `wave-${ag.name}-${PHASE}-t${k} continue the work`;
    const rec = { name: ag.name, kind: ag.kind, phase: PHASE, k, submit: now(), started: null, waited_ms: null, end: null,
      rc: null, session: null, resumed: null, ok: null, limit: null, live: null, queued_pos: null, err: '' };
    inflight.set(ag.name, (inflight.get(ag.name) || 0) + 1);
    const c = spawn(PELICAN, ['turn', ag.name, prompt, '--json'], { stdio: ['ignore', 'pipe', 'pipe'] });
    let buf = '';
    const onLine = (line) => {
      let ev; try { ev = JSON.parse(line); } catch { return; }
      const topic = ev.topic || ''; const p = ev.payload || ev.data || {};
      if (topic.endsWith('.turn.queued')) rec.queued_pos = p.position;
      else if (topic.endsWith('.turn.started')) { rec.started = now(); rec.waited_ms = p.waited_ms; rec.limit = p.limit; rec.live = p.live; }
      else if (topic.endsWith('.agent.session')) { rec.session = p.session; rec.resumed = p.resumed; }
      else if (topic.endsWith('.agent.result')) rec.ok = p.ok;
    };
    c.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { onLine(buf.slice(0, i)); buf = buf.slice(i + 1); } });
    c.stderr.on('data', (d) => { rec.err = (rec.err + d).slice(-600); });
    // The client's own timeout, and the phase deadline (DEADLINE_S): a turn
    // still running then is killed and counts as failed.
    const killer = setTimeout(() => { rec.err += '[client killed: timeout or phase deadline]'; c.kill('SIGKILL'); },
      Math.max(1000, Math.min(TURN_TIMEOUT_MS, DEADLINE_AT - now())));
    c.on('close', (code) => {
      clearTimeout(killer);
      if (buf) onLine(buf);
      rec.end = now(); rec.rc = code;
      if (rec.started === null && rec.waited_ms === null) rec.waited_ms = 0; // started at once: no queued/started split
      const left = (inflight.get(ag.name) || 1) - 1;
      if (left > 0) inflight.set(ag.name, left); else inflight.delete(ag.name);
      lastEnd.set(ag.name, rec.end);
      turns.push(rec);
      if (turnsOut !== null) fs.writeSync(turnsOut, JSON.stringify(rec) + '\n');
      resolve(rec);
    });
  });
}

async function agentWave(ag) {
  const n = rnd() < 0.5 ? 2 : 3;
  // n points spread over the window, sorted; each turn waits for the previous
  // one plus a think time of at least 5 s.
  const at = Array.from({ length: n }, () => rnd() * WINDOW_S * 1000).sort((x, y) => x - y);
  for (let k = 1; k <= n; k++) {
    const due = t0 + at[k - 1];
    const minStart = (lastEnd.get(ag.name) || 0) + 5000;
    const w = Math.max(due, minStart) - now();
    if (w > 0) await sleep(w);
    if (now() >= DEADLINE_AT) { S.not_run++; continue; } // past the deadline: counted, not run
    await runTurn(ag, k);
  }
}
// Burst: BURST_TURNS turns per agent submitted 300 ms apart without waiting,
// so each instance has a FIFO of its own in the daemon's queue.
async function agentBurst(ag) {
  await sleep(rnd() * WINDOW_S * 1000);
  const n = +process.env.BURST_TURNS || 2; const ps = [];
  for (let k = 1; k <= n; k++) { ps.push(runTurn(ag, k)); if (k < n) await sleep(300); }
  await Promise.all(ps);
}

// ---- samplers ----------------------------------------------------------------
const S = { samples: 0, live_max: 0, live_over_k: 0, idle_busy: [], mem_max: 0, not_run: 0, status: [], key_hits: [], environ_checked: 0, environ_unreadable: 0, live_hist: {} };
const rd = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch { return ''; } };
function instanceDirs() {
  const out = [];
  const walk = (d, depth) => {
    let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) if (e.isDirectory()) {
      const m = /^i-(.+)$/.exec(e.name);
      if (m) out.push({ name: m[1], dir: path.join(d, e.name) });
      else if (depth < 3) walk(path.join(d, e.name), depth + 1);
    }
  };
  if (BASE) walk(BASE, 0);
  return out;
}
function procsOf(dir) {
  const pids = [];
  const walk = (d) => { for (const l of rd(path.join(d, 'cgroup.procs')).split('\n')) if (l) pids.push(l);
    let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) if (e.isDirectory()) walk(path.join(d, e.name)); };
  walk(dir); return pids;
}
let kNow = 0; let kRecent = []; // [ms, limit]
let lastEnvironScan = 0;
let dirs = []; let dirsAt = 0;
function sampleCgroups() {
  if (now() - dirsAt > 5000) { dirs = instanceDirs(); dirsAt = now(); }
  let live = 0; const t = now();
  for (const d of dirs) {
    if (!/populated 1/.test(rd(path.join(d.dir, 'cgroup.events')))) continue;
    live++;
    const fl = inflight.get(d.name);
    // A populated instance with no turn in flight (and none ended in the last 1.5 s).
    if (!fl && t - (lastEnd.get(d.name) || 0) > 1500) S.idle_busy.push({ t: t - t0, name: d.name, procs: procsOf(d.dir).slice(0, 5) });
    if (KEYS.length && t - lastEnvironScan > 1000) {
      for (const pid of procsOf(d.dir)) {
        let env;
        try { env = fs.readFileSync(`/proc/${pid}/environ`, 'latin1'); } catch (e) { if (e.code !== 'ENOENT' && e.code !== 'ESRCH') S.environ_unreadable++; continue; }
        S.environ_checked++;
        for (const k of KEYS) if (env.includes(k)) S.key_hits.push({ name: d.name, pid });
      }
    }
  }
  if (KEYS.length && t - lastEnvironScan > 1000) lastEnvironScan = t;
  S.samples++; S.live_max = Math.max(S.live_max, live); S.live_hist[live] = (S.live_hist[live] || 0) + 1;
  kRecent = kRecent.filter(([ms]) => t - ms < 6000);
  const kWin = Math.max(kNow, ...kRecent.map(([, l]) => l));
  if (kWin > 0 && live > kWin) S.live_over_k++;
  if (ROOT_CG) S.mem_max = Math.max(S.mem_max, +rd(path.join(ROOT_CG, 'memory.current')) || 0);
}
function sampleStatus() {
  return new Promise((resolve) => {
    execFile(PELICAN, ['status', '--json'], { timeout: 10000 }, (err, stdout) => {
      try {
        const j = JSON.parse(stdout); const t = (j.result || j).turns;
        if (t) { kNow = t.limit; kRecent.push([now(), t.limit]); S.status.push({ t: now() - t0, live: t.live, limit: t.limit, queued: t.queued, k_memory: t.k_memory, k_cpu: t.k_cpu, binding: t.binding, c_turn_ms: t.c_turn_ms, m_live: t.m_live, t_turn_ms: t.t_turn_ms, learned: t.learned_turns, cpu_psi: t.cpu_psi, gate: t.gate }); }
      } catch {}
      resolve();
    });
  });
}

// Sum over instances of memory.pressure "full" stall (µs) — time every task
// of an instance waited on memory (reclaim under memory.high).
function memStallUs() {
  let sum = 0;
  for (const d of instanceDirs()) { const m = /full .*total=(\d+)/.exec(rd(path.join(d.dir, 'memory.pressure'))); if (m) sum += +m[1]; }
  return sum;
}

// ---- main --------------------------------------------------------------------
(async () => {
  const stall0 = memStallUs();
  let done = false;
  const cgLoop = (async () => { while (!done) { sampleCgroups(); await sleep(250); } })();
  const stLoop = (async () => { while (!done) { await sampleStatus(); await sleep(2000); } })();
  await sampleStatus();
  if (MODE === 'wave') await Promise.all(AGENTS.map(agentWave));
  else await Promise.all(AGENTS.map(agentBurst));
  await sleep(2000); sampleCgroups(); await sampleStatus();
  done = true; await cgLoop; await stLoop;
  const elapsed = (now() - t0) / 1000;
  const memStallS = (memStallUs() - stall0) / 1e6;
  const summary = { phase: PHASE, mode: MODE, agents: AGENTS.length, elapsed_s: elapsed, turns: turns.length,
    failed: turns.filter((r) => r.rc !== 0 || r.ok === false).map((r) => ({ name: r.name, k: r.k, rc: r.rc, err: r.err.slice(-300) })),
    ...S, idle_busy_n: S.idle_busy.length, idle_busy: S.idle_busy.slice(0, 10), status_last: S.status[S.status.length - 1] || null,
    limit_max: Math.max(0, ...S.status.map((s) => s.limit)), limit_min: Math.min(...S.status.map((s) => s.limit).concat([1e9])),
    status_live_over_limit: S.status.filter((s) => s.live > s.limit).length,
    queued_max: Math.max(0, ...S.status.map((x) => x.queued || 0)),
    status_n: S.status.length, mem_stall_s: memStallS, mem_stall_per_turn_s: memStallS / Math.max(1, turns.length), gate_held: S.status.filter((s) => /^held/.test(s.gate || '')).length };
  delete summary.status;
  fs.writeFileSync(process.env.OUT, JSON.stringify(summary));
  fs.writeFileSync(process.env.OUT + '.status', JSON.stringify(S.status));
  process.exit(0);
})();
