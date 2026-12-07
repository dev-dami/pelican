'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { SEED, createStore, createServer } = require('./server');

async function withServer(fn) {
  const server = createServer(createStore());
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { await fn(base); } finally { server.close(); }
}
const post = (base, body) => fetch(base + '/api/swipe', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

test('seed has 24 unique, well-formed horses', () => {
  assert.equal(SEED.length, 24);
  assert.equal(new Set(SEED.map((h) => h.name)).size, 24);
  assert.equal(new Set(SEED.map((h) => h.breed)).size >= 20, true);
  for (const h of SEED) for (const k of ['name', 'breed', 'temperament', 'treat', 'coat', 'mane', 'bio']) assert.ok(h[k], `${h.name} ${k}`);
  assert.ok(SEED.some((h) => h.likesBack) && SEED.some((h) => !h.likesBack));
});

test('GET /api/horses lists horses without leaking secret flag', () => withServer(async (base) => {
  const j = await (await fetch(base + '/api/horses')).json();
  assert.equal(j.horses.length, 24);
  assert.ok(j.horses.every((h) => !('likesBack' in h)));
}));

test('liking a horse that likes back creates a match', () => withServer(async (base) => {
  const yes = SEED.find((h) => h.likesBack);
  const r = await post(base, { horseId: yes.id, direction: 'like' });
  const j = await r.json();
  assert.equal(r.status, 200); assert.equal(j.match, true); assert.equal(j.horse.name, yes.name);
  const m = await (await fetch(base + '/api/matches')).json();
  assert.deepEqual(m.matches.map((x) => x.horse.id), [yes.id]);
}));

test('liking a horse that does not like back is no match', () => withServer(async (base) => {
  const no = SEED.find((h) => !h.likesBack);
  const j = await (await post(base, { horseId: no.id, direction: 'like' })).json();
  assert.equal(j.match, false);
  assert.equal((await (await fetch(base + '/api/matches')).json()).matches.length, 0);
}));

test('passing never matches, even on a horse that likes back', () => withServer(async (base) => {
  const yes = SEED.find((h) => h.likesBack);
  assert.equal((await (await post(base, { horseId: yes.id, direction: 'pass' })).json()).match, false);
  assert.equal((await (await fetch(base + '/api/matches')).json()).matches.length, 0);
}));

test('validation: bad direction, unknown horse, bad JSON, duplicate swipe', () => withServer(async (base) => {
  assert.equal((await post(base, { horseId: 1, direction: 'maybe' })).status, 400);
  assert.equal((await post(base, { horseId: 999, direction: 'like' })).status, 404);
  const bad = await fetch(base + '/api/swipe', { method: 'POST', body: '{nope' });
  assert.equal(bad.status, 400);
  assert.equal((await post(base, { horseId: 1, direction: 'pass' })).status, 200);
  assert.equal((await post(base, { horseId: 1, direction: 'like' })).status, 409);
  assert.deepEqual((await (await fetch(base + '/api/horses')).json()).swiped, { 1: 'pass' });
}));

test('serves the app and blocks path traversal', () => withServer(async (base) => {
  const r = await fetch(base + '/');
  assert.equal(r.status, 200); assert.match(await r.text(), /Stable Hearts/);
  assert.equal((await fetch(base + '/nope.txt')).status, 404);
  const raw = await new Promise((resolve) => {
    require('node:http').get({ host: '127.0.0.1', port: new URL(base).port, path: '/..%2Fserver.js' }, (res) => resolve(res.statusCode));
  });
  assert.ok(raw === 403 || raw === 404);
}));
