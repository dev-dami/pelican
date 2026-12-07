'use strict';
// Stable Hearts — single-file backend: static server + JSON API + matching logic.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const PUBLIC_DIR = path.join(__dirname, 'public');

// name, breed, age, temperament, treat, coat, mane, blurb, likesBack (secret: does this horse like you back?)
const H = (name, breed, age, temperament, treat, coat, mane, bio, likesBack) =>
  ({ name, breed, age, temperament, treat, coat, mane, bio, likesBack });

const SEED = [
  H('Biscuit', 'Welsh Cob', 9, 'Cheerful', 'Ginger biscuits', '#b5763f', '#3b2616', 'Will trot a mile for a good scratch behind the ears.', true),
  H('Juniper', 'Arabian', 6, 'Spirited', 'Sliced pears', '#d9d4cc', '#8d8478', 'Dreams of moonlit gallops and poetry in the paddock.', false),
  H('Captain Crumble', 'Clydesdale', 12, 'Gentle giant', 'Apple crumble', '#7a4a2b', '#f1ead9', 'Feathers like a movie star and a heart twice as big.', true),
  H('Pepper', 'Appaloosa', 5, 'Playful', 'Peppermints', '#e8e0d2', '#4a3b32', 'Spotted, dotted and always up to mischief.', true),
  H('Duchess Marigold', 'Hanoverian', 14, 'Dignified', 'Carrot batons', '#5a3a26', '#1c1410', 'Dressage champion seeking a partner who can keep rhythm.', false),
  H('Mochi', 'Shetland Pony', 8, 'Sassy', 'Sugar cubes', '#2d2622', '#141110', 'Small in stature, enormous in opinions.', true),
  H('Thistle', 'Highland Pony', 10, 'Calm', 'Oat cakes', '#a89572', '#463a28', 'Happiest on a misty hillside with good company.', false),
  H('Rocket', 'Thoroughbred', 4, 'Energetic', 'Molasses oats', '#6b3e22', '#1f140d', 'Fast, flashy, and a little bit scatterbrained.', false),
  H('Willow', 'Icelandic Horse', 7, 'Friendly', 'Dried apple rings', '#c9a46a', '#f3ecd8', 'Tölt-ing through life with a flaxen fringe.', true),
  H('Barnaby', 'Shire', 16, 'Wise', 'Turnip slices', '#3a2f2a', '#0f0c0b', 'Has seen forty harvests and tells all the best stories.', true),
  H('Clover', 'Quarter Horse', 6, 'Easygoing', 'Clover honey bites', '#a1582c', '#5a3015', 'Cattle-sorting by day, stargazing by night.', false),
  H('Starlight', 'Friesian', 8, 'Romantic', 'Blueberries', '#17141a', '#07060a', 'Flowing mane, flowing sonnets. Swoon-worthy.', true),
  H('Nutmeg', 'Morgan', 11, 'Loyal', 'Cinnamon pumpkin', '#8b5a38', '#2a1a10', 'Once followed a friend four fields over just to say hello.', true),
  H('Poppy', 'Connemara', 5, 'Curious', 'Strawberries', '#9a9a9a', '#5b5b5b', 'Opens every gate. Yes, even that one.', false),
  H('Gus', 'Haflinger', 13, 'Goofy', 'Banana chunks', '#d79a52', '#f6efe0', 'Tells dad jokes in whinnies. You will groan.', true),
  H('Ember', 'Mustang', 7, 'Independent', 'Wild-berry mash', '#8e3f23', '#2b140c', 'Free spirit; will race you to the horizon.', false),
  H('Lavender', 'Andalusian', 9, 'Elegant', 'Honeydew melon', '#cfcac2', '#a29b8f', 'Graceful in every step, silly in every nap.', true),
  H('Tank', 'Percheron', 10, 'Steady', 'Beet pulp', '#4b4b4f', '#1c1c1f', 'Dependable as sunrise, strong as a hay barn.', false),
  H('Marmalade', 'Palomino Pony', 4, 'Bubbly', 'Orange wedges', '#e0b25a', '#faf3df', 'Sunshine in horse form; zero chill, all joy.', true),
  H('Hazel', 'Dutch Warmblood', 8, 'Ambitious', 'Hazelnut pellets', '#6e4a30', '#2a1c12', 'Show-jumping star looking for a leap of faith.', false),
  H('Sorrel', 'Paint Horse', 6, 'Affectionate', 'Watermelon rind', '#c2733a', '#f0e6d4', 'Patchwork coat, patchwork of stories, all of them cuddly.', true),
  H('Oatie', 'Fjord Horse', 12, 'Mellow', 'Rolled oats', '#c9b183', '#3d3a36', 'Sleepy-eyed and sweet; professional sunbather.', true),
  H('Zephyr', 'Akhal-Teke', 5, 'Aloof', 'Dates', '#d6b36a', '#8a6a2c', 'Metallic sheen, mysterious gaze, secretly a softie.', false),
  H('Daisy Mae', 'Draft Cross', 9, 'Sweet', 'Daisy-top clover', '#9b6a45', '#e9dcc3', 'Everyone’s favourite neighbour over the fence.', true),
].map((h, i) => ({ id: i + 1, ...h }));

// Public view never exposes the secret likesBack flag.
const publicHorse = ({ likesBack, ...rest }) => rest;

/** In-memory game state for the single local player. */
function createStore(horses = SEED) {
  const byId = new Map(horses.map((h) => [h.id, h]));
  const swipes = new Map(); // id -> 'like' | 'pass'
  const matches = []; // { horse, matchedAt }
  return {
    horses: () => horses.map(publicHorse),
    swipe(horseId, direction) {
      const horse = byId.get(horseId);
      if (!horse) return { status: 404, body: { error: 'Unknown horse' } };
      if (direction !== 'like' && direction !== 'pass')
        return { status: 400, body: { error: 'direction must be "like" or "pass"' } };
      if (swipes.has(horseId)) {
        return { status: 409, body: { error: 'Already swiped on this horse', swiped: swipes.get(horseId) } };
      }
      swipes.set(horseId, direction);
      const match = direction === 'like' && horse.likesBack;
      if (match) matches.push({ horse: publicHorse(horse), matchedAt: new Date().toISOString() });
      return { status: 200, body: { horseId, direction, match, horse: match ? publicHorse(horse) : undefined } };
    },
    matches: () => matches.slice(),
    swiped: () => Object.fromEntries(swipes),
    reset() { swipes.clear(); matches.length = 0; },
  };
}

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json' };

function createServer(store = createStore()) {
  const send = (res, status, body) => {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(body));
  };
  const readJson = (req) => new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e5) { reject(new Error('too large')); req.destroy(); } });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });

  return http.createServer(async (req, res) => {
    let pathname;
    try { ({ pathname } = new URL(req.url, 'http://localhost')); } catch { return send(res, 400, { error: 'Bad request URL' }); }
    try {
      if (pathname === '/api/horses' && req.method === 'GET')
        return send(res, 200, { horses: store.horses(), swiped: store.swiped() });
      if (pathname === '/api/matches' && req.method === 'GET')
        return send(res, 200, { matches: store.matches() });
      if (pathname === '/api/swipe' && req.method === 'POST') {
        let body;
        try { body = await readJson(req); } catch { return send(res, 400, { error: 'Invalid JSON' }); }
        if (body === null || typeof body !== 'object' || Array.isArray(body)) return send(res, 400, { error: 'Body must be a JSON object' });
        const r = store.swipe(Number(body.horseId), body.direction);
        return send(res, r.status, r.body);
      }
      if (pathname === '/api/reset' && req.method === 'POST') { store.reset(); return send(res, 200, { ok: true }); }
      if (pathname.startsWith('/api/')) return send(res, 404, { error: 'Not found' });

      if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'Method not allowed' });
      const rel = pathname === '/' ? 'index.html' : decodeURIComponent(pathname).replace(/^\/+/, '');
      const file = path.resolve(PUBLIC_DIR, rel);
      if (!file.startsWith(PUBLIC_DIR + path.sep)) return send(res, 403, { error: 'Forbidden' });
      fs.readFile(file, (err, buf) => {
        if (err) return send(res, 404, { error: 'Not found' });
        res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
        res.end(req.method === 'HEAD' ? undefined : buf);
      });
    } catch (e) {
      send(res, 500, { error: 'Server error' });
    }
  });
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 8080;
  createServer().listen(port, '127.0.0.1', () => console.log(`Stable Hearts running at http://127.0.0.1:${port}`));
}

module.exports = { SEED, createStore, createServer };
