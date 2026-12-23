// Fracspace kiosk demo server
// - Mock bookings API (bookings.json)
// - Demo TOTP (rotating 6-digit OTP, 30 s, RFC 6238)
// - MIFARE Classic 1K key-card encoder over PC/SC (nfc-pcsc)
//
// Run:  npm start        -> uses the USB encoder
//       npm run mock     -> no hardware, a simulated card (for testing the app)

const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 4000;
const DOLPHY = process.argv.includes('--dolphy');
const MOCK = process.argv.includes('--mock') || DOLPHY; // dolphy mode skips the PC/SC library
const { execFile } = require('child_process');
// Pick Python for the encoder. DCRF32.dll is 32-bit, so we must launch 32-bit Python.
// If PYTHON is set, trust it; otherwise use the Windows launcher forced to 32-bit: py -3-32.
const PY = process.env.PYTHON || null;
function runPy(args, opts, cb) {
  if (PY) return execFile(PY, args, opts, cb);
  return execFile('py', ['-3-32', ...args], opts, cb);
}
const KEY_A = Buffer.from(process.env.CARD_KEY || 'FFFFFFFFFFFF', 'hex'); // factory default key of blank cards
const KEY_TYPE_A = 0x60;
// Data blocks we use on a MIFARE Classic 1K (never sector trailers 3, 7, 11, 15 ...)
const DATA_BLOCKS = [4, 5, 6, 8, 9, 10, 12, 13, 14]; // 9 x 16 = 144 bytes
const MAGIC = 'FSK1';

// ---------- bookings ----------
const bookings = new Map(
  JSON.parse(fs.readFileSync(path.join(__dirname, 'bookings.json'), 'utf8')).map((b) => [b.id, { ...b, cardUid: null }])
);
const findBooking = (id) => bookings.get(String(id || '').trim().toUpperCase());

// ---------- TOTP (demo secret per booking) ----------
function totp(bookingId, t = Date.now()) {
  const secret = crypto.createHash('sha1').update(bookingId + ':fracspace-demo-secret').digest();
  const counter = Math.floor(t / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  buf.writeUInt32BE(counter % 2 ** 32, 4);
  const h = crypto.createHmac('sha1', secret).update(buf).digest();
  const o = h[h.length - 1] & 0xf;
  const code = ((h.readUInt32BE(o) & 0x7fffffff) % 1e6).toString().padStart(6, '0');
  return { code, secondsLeft: 30 - (Math.floor(t / 1000) % 30) };
}
const otpOk = (id, code) => [-30000, 0, 30000].some((d) => totp(id, Date.now() + d).code === String(code));

// ---------- card payload ----------
const fmt = (iso) => iso.replace(/[-:T]/g, '').slice(0, 12); // 202612171400
function buildPayload(b) {
  const s = [MAGIC, b.id, b.room, b.guest.slice(0, 40), fmt(b.checkIn), fmt(b.checkOut)].join('|');
  const buf = Buffer.alloc(DATA_BLOCKS.length * 16, 0);
  Buffer.from(s, 'utf8').copy(buf);
  return { text: s, buf };
}
function parsePayload(buf) {
  const s = buf.toString('utf8').replace(/\0+$/, '');
  if (!s.startsWith(MAGIC + '|')) return { blank: true, raw: s };
  const [, bookingId, room, guest, checkIn, checkOut] = s.split('|');
  return { blank: false, bookingId, room, guest, checkIn, checkOut, raw: s };
}

// ---------- card I/O (hardware or mock) ----------
let card = null; // { uid, type }
let reader = null;
let readerName = null;
const mockMemory = new Map(); // uid -> Buffer

async function readData() {
  if (MOCK) return mockMemory.get(card.uid) || Buffer.alloc(DATA_BLOCKS.length * 16, 0);
  const out = [];
  for (const blk of DATA_BLOCKS) {
    await reader.authenticate(blk, KEY_TYPE_A, KEY_A);
    out.push(await reader.read(blk, 16, 16));
  }
  return Buffer.concat(out);
}
async function writeData(buf) {
  if (MOCK) return mockMemory.set(card.uid, Buffer.from(buf));
  for (let i = 0; i < DATA_BLOCKS.length; i++) {
    const blk = DATA_BLOCKS[i];
    await reader.authenticate(blk, KEY_TYPE_A, KEY_A);
    await reader.write(blk, buf.subarray(i * 16, i * 16 + 16), 16);
  }
}
function waitForCard(ms = 20000) {
  return new Promise((resolve, reject) => {
    if (card) return resolve(card);
    const t0 = Date.now();
    const iv = setInterval(() => {
      if (card) { clearInterval(iv); resolve(card); }
      else if (Date.now() - t0 > ms) { clearInterval(iv); reject(new Error('No card on the encoder. Place a blank MIFARE Classic 1K card and try again.')); }
    }, 200);
  });
}

if (MOCK) {
  readerName = 'Simulated encoder';
  if (!DOLPHY) console.log('[mock] No hardware. POST /api/mock/place to put a card on the encoder, /api/mock/remove to lift it.');
} else {
  let NFC;
  try { ({ NFC } = require('nfc-pcsc')); } catch (e) {
    console.error('nfc-pcsc failed to load. Install build tools (see README) or run `npm run mock`.\n', e.message);
    process.exit(1);
  }
  const nfc = new NFC();
  nfc.on('reader', (r) => {
    reader = r; readerName = r.reader.name;
    r.autoProcessing = false; // MIFARE Classic: we handle the card ourselves
    console.log('Encoder connected:', readerName);
    r.on('card', (c) => { card = { uid: (c.uid || '').toUpperCase(), type: c.type, atr: c.atr && c.atr.toString('hex') }; console.log('Card on encoder, UID', card.uid); });
    r.on('card.off', () => { console.log('Card removed'); card = null; });
    r.on('error', (err) => console.error('Reader error:', err.message));
    r.on('end', () => { console.log('Encoder disconnected'); reader = null; readerName = null; card = null; });
  });
  nfc.on('error', (err) => console.error('PC/SC error:', err.message));
}

// ---------- API ----------
const app = express();
app.use(cors());
app.use(express.json());

app.get('/api/health', (req, res) =>
  res.json({ mode: DOLPHY ? 'dolphy' : MOCK ? 'mock' : 'hardware', reader: DOLPHY ? 'Dolphy encoder (via Intelligent Hotel Access)' : readerName, cardPresent: !!card, uid: card && card.uid })
);

app.get('/api/bookings/:id', (req, res) => {
  const b = findBooking(req.params.id);
  if (!b) return res.status(404).json({ error: 'No booking found for ' + req.params.id });
  res.json(b);
});

// Demo only: the guest app shows this code. In production the secret lives on the phone.
app.get('/api/bookings/:id/otp', (req, res) => {
  const b = findBooking(req.params.id);
  if (!b) return res.status(404).json({ error: 'Booking not found' });
  res.json(totp(b.id));
});

app.post('/api/verify', (req, res) => {
  const b = findBooking(req.body.bookingId);
  if (!b) return res.status(404).json({ error: 'Booking not found' });
  if (!otpOk(b.id, req.body.code)) return res.status(401).json({ error: 'OTP does not match. It may have refreshed.' });
  res.json({ ok: true });
});

// Check-in: encode the booking onto the card on the encoder
app.post('/api/encode', async (req, res) => {
  const b = findBooking(req.body.bookingId);
  if (!b) return res.status(404).json({ error: 'Booking not found' });
  if (b.kyc !== 'VERIFIED') return res.status(409).json({ error: 'KYC not completed for this booking.' });
  if (b.status === 'CHECKED_OUT') return res.status(409).json({ error: 'This booking is already checked out.' });
  if (DOLPHY) {
    const nights = Math.max(1, Math.round((new Date(b.checkOut) - new Date(b.checkIn)) / 864e5));
    return runPy([path.join(__dirname, 'dolphy_encode.py'), 'encode', '--room', b.room, '--nights', String(nights), '--name', b.guest, '--id', b.id, '--checkout', b.checkOut], { timeout: 30000 }, (err, out) => {
      let r; try { r = JSON.parse(String(out).trim().split('\n').pop()); } catch { r = { ok: false, error: (err && err.message) || 'No answer from dolphy_encode.py' }; }
      if (!r.ok) return res.status(500).json({ error: r.error || r.message || 'Dolphy encode failed' });
      b.status = 'CHECKED_IN'; b.cardUid = 'DOLPHY-' + b.room;
      console.log(`Dolphy issued card: ${b.id} room ${b.room} (${r.message})`);
      res.json({ ok: true, uid: 'Issued by Dolphy encoder', payload: `Room ${b.room} · ${nights} night(s) · ${b.guest} · ${r.message}`, booking: b });
    });
  }
  try {
    await waitForCard(Number(req.body.waitMs) || 20000);
    const { text, buf } = buildPayload(b);
    await writeData(buf);
    const back = parsePayload(await readData()); // verify
    if (back.raw !== text) throw new Error('Verification failed: card content does not match.');
    b.cardUid = card.uid; b.status = 'CHECKED_IN';
    console.log(`Encoded ${b.id} room ${b.room} on card ${card.uid}`);
    res.json({ ok: true, uid: card.uid, payload: text, booking: b });
  } catch (e) {
    res.status(500).json({ error: authHint(e) });
  }
});

app.get('/api/card', async (req, res) => {
  if (DOLPHY) {
    return runPy([path.join(__dirname, 'dolphy_encode.py'), 'read'], { timeout: 30000 }, (err, out) => {
      let r; try { r = JSON.parse(String(out).trim().split('\n').pop()); } catch { r = { ok: false, error: (err && err.message) || 'No answer from dolphy_encode.py' }; }
      if (!r.ok) return res.status(500).json({ error: r.error || 'Read failed' });
      const b = r.room && [...bookings.values()].find((x) => x.room === r.room && x.status === 'CHECKED_IN');
      res.json({ uid: 'card', blank: r.type !== 'guest', room: r.room, checkOut: r.expiry, bookingId: b && b.id, raw: JSON.stringify(r) });
    });
  }
  try {
    await waitForCard(Number(req.query.waitMs) || 8000);
    const data = parsePayload(await readData());
    const b = data.bookingId && findBooking(data.bookingId);
    res.json({ uid: card.uid, ...data, uidMatchesBooking: !!(b && b.cardUid === card.uid) });
  } catch (e) { res.status(500).json({ error: authHint(e) }); }
});

// Check-out: card must be on the reader and belong to this booking
app.post('/api/checkout', async (req, res) => {
  const b = findBooking(req.body.bookingId);
  if (!b) return res.status(404).json({ error: 'Booking not found' });
  if (DOLPHY) {
    return runPy([path.join(__dirname, 'dolphy_encode.py'), 'checkout'], { timeout: 30000 }, (err, out) => {
      let r; try { r = JSON.parse(String(out).trim().split('\n').pop()); } catch { r = { ok: false, error: (err && err.message) || 'No answer from dolphy_encode.py' }; }
      if (!r.ok) return res.status(500).json({ error: r.error || 'Checkout failed' });
      b.status = 'CHECKED_OUT'; b.cardUid = null;
      res.json({ ok: true, booking: b });
    });
  }
  try {
    await waitForCard(Number(req.body.waitMs) || 15000);
    const data = parsePayload(await readData());
    if (data.bookingId !== b.id || b.cardUid !== card.uid)
      return res.status(409).json({ error: 'This card does not belong to booking ' + b.id + '. Check-out blocked.' });
    await writeData(Buffer.alloc(DATA_BLOCKS.length * 16, 0)); // wipe -> card reusable
    b.status = 'CHECKED_OUT'; b.cardUid = null;
    res.json({ ok: true, booking: b });
  } catch (e) { res.status(500).json({ error: authHint(e) }); }
});

app.post('/api/card/erase', async (req, res) => {
  try { await waitForCard(8000); await writeData(Buffer.alloc(DATA_BLOCKS.length * 16, 0)); res.json({ ok: true, uid: card.uid }); }
  catch (e) { res.status(500).json({ error: authHint(e) }); }
});

// Phone-NFC demo: the app encodes the card itself and reports the result here
app.post('/api/status', (req, res) => {
  const b = findBooking(req.body.bookingId);
  if (!b) return res.status(404).json({ error: 'Booking not found' });
  if (req.body.status === 'CHECKED_IN' && b.kyc !== 'VERIFIED') return res.status(409).json({ error: 'KYC not completed for this booking.' });
  b.status = req.body.status; b.cardUid = req.body.cardUid || null;
  res.json(b);
});

// ---------- guest app: create booking + KYC ----------
// Only rooms you've captured into orbita_rooms.json can be encoded.
// For now you only have 302, so every room type points at it. Add more as you capture them.
const ROOMS = { 'Standard Queen': ['302'], 'Deluxe King': ['302'], 'Family Suite': ['302'] };
const RATES = { 'Standard Queen': 2499, 'Deluxe King': 3299, 'Family Suite': 4999 };
app.get('/api/rooms', (req, res) => res.json(Object.keys(ROOMS).map((t) => ({ type: t, rate: RATES[t], free: ROOMS[t].filter((r) => ![...bookings.values()].some((b) => b.room === r && b.status !== 'CHECKED_OUT')).length }))));
app.post('/api/bookings', (req, res) => {
  const { guest, mobile, roomType, nights = 1 } = req.body || {};
  if (!guest || !/^[6-9]\d{9}$/.test(String(mobile || '')) || !ROOMS[roomType]) return res.status(400).json({ error: 'Name, valid 10-digit mobile and room type are required.' });
  const room = ROOMS[roomType].find((r) => ![...bookings.values()].some((b) => b.room === r && b.status !== 'CHECKED_OUT'));
  if (!room) return res.status(409).json({ error: roomType + ' is sold out for these dates.' });
  const ci = new Date(); ci.setHours(14, 0, 0, 0);
  const co = new Date(ci.getTime() + Number(nights) * 864e5); co.setHours(11, 0, 0, 0);
  const iso = (d) => new Date(d.getTime() + 330 * 60000).toISOString().slice(0, 19) + '+05:30';
  let id; do { id = 'BK-' + Math.floor(10000 + Math.random() * 89999); } while (bookings.has(id));
  const b = { id, guest: String(guest).slice(0, 40), mobile: String(mobile).slice(0, 2) + 'xxxxxx' + String(mobile).slice(-2), property: 'Dreamscape Hotels', roomType, room, checkIn: iso(ci), checkOut: iso(co), nights: Number(nights), amount: RATES[roomType] * Number(nights), kyc: 'PENDING', payment: 'PAID', status: 'CONFIRMED', cardUid: null };
  bookings.set(id, b); console.log('New booking', id, roomType, room);
  res.json(b);
});
app.post('/api/bookings/:id/kyc', (req, res) => {
  const b = findBooking(req.params.id);
  if (!b) return res.status(404).json({ error: 'Booking not found' });
  b.kyc = 'VERIFIED'; b.kycMethod = req.body.method || 'DigiLocker';
  res.json(b);
});

// ---------- NFC module job queue (laptop kiosk <-> Samsung NFC module) ----------
// types: phone (read guest phone), encode (write booking to card), read (read card), checkout (verify + wipe card)
const jobs = new Map(); let jobSeq = 0; let moduleSeen = 0;
const cardText = (b) => [MAGIC, b.id, b.room, fmt(b.checkOut), b.guest].join('|');
app.post('/api/nfc/jobs', (req, res) => {
  const { type, bookingId } = req.body || {};
  const b = bookingId && findBooking(bookingId);
  if (['encode', 'checkout'].includes(type) && !b) return res.status(404).json({ error: 'Booking not found' });
  if (type === 'encode' && b.kyc !== 'VERIFIED') return res.status(409).json({ error: 'KYC not completed for this booking.' });
  for (const j of jobs.values()) if (j.state !== 'done') j.state = 'done', j.result = { ok: false, error: 'Replaced by a newer request' };
  const job = { id: String(++jobSeq), type, bookingId: b && b.id, state: 'pending', created: Date.now(),
    text: type === 'encode' ? cardText(b) : undefined, expectUid: type === 'checkout' ? b.cardUid : undefined };
  jobs.set(job.id, job);
  res.json(job);
});
app.get('/api/nfc/jobs/:id', (req, res) => { const j = jobs.get(req.params.id); j ? res.json(j) : res.status(404).json({ error: 'No such job' }); });
app.delete('/api/nfc/jobs/:id', (req, res) => { const j = jobs.get(req.params.id); if (j && j.state !== 'done') { j.state = 'done'; j.result = { ok: false, error: 'Cancelled' }; } res.json({ ok: true }); });
// Samsung polls this
app.get('/api/nfc/next', (req, res) => {
  moduleSeen = Date.now();
  const j = [...jobs.values()].find((x) => x.state === 'pending' || x.state === 'active');
  if (!j) return res.json(null);
  if (Date.now() - j.created > 60000) { j.state = 'done'; j.result = { ok: false, error: 'Timed out waiting for a tap' }; return res.json(null); }
  j.state = 'active'; res.json(j);
});
app.post('/api/nfc/jobs/:id/result', (req, res) => {
  const j = jobs.get(req.params.id);
  if (!j || j.state === 'done') return res.status(410).json({ error: 'Job no longer active' });
  const r = req.body || {}; j.state = 'done';
  if (!r.ok) { j.result = { ok: false, error: r.error || 'NFC failed' }; return res.json(j); }
  if (j.type === 'phone') {
    // guest phone emulates a card containing FSKP|<bookingId>|<current OTP>
    const [tag, id, code] = String(r.text || '').split('|');
    const b = findBooking(id);
    if (tag !== 'FSKP' || !b) j.result = { ok: false, error: 'This phone has no Fracspace booking card. Open My stay in the app and tap again.' };
    else if (!otpOk(b.id, code)) j.result = { ok: false, error: 'Phone card expired. Keep the app open on My stay and tap again.' };
    else j.result = { ok: true, booking: b };
  } else if (j.type === 'encode') {
    const b = findBooking(j.bookingId); b.status = 'CHECKED_IN'; b.cardUid = r.uid;
    j.result = { ok: true, uid: r.uid, text: r.text, booking: b };
  } else if (j.type === 'checkout') {
    const b = findBooking(j.bookingId); b.status = 'CHECKED_OUT'; b.cardUid = null;
    j.result = { ok: true, uid: r.uid, booking: b };
  } else {
    const parts = String(r.text || '').split('|');
    const b = parts[0] === MAGIC && findBooking(parts[1]);
    j.result = { ok: true, uid: r.uid, text: r.text, blank: !b, bookingId: parts[1], room: parts[2], guest: parts[4], uidMatchesBooking: !!(b && b.cardUid === r.uid) };
  }
  res.json(j);
});
app.get('/api/nfc/status', (req, res) => res.json({ moduleOnline: Date.now() - moduleSeen < 5000 }));
app.use(express.static(path.join(__dirname, 'public')));

app.post('/api/reset', (req, res) => {
  for (const b of bookings.values()) { b.status = 'CONFIRMED'; b.cardUid = null; }
  res.json({ ok: true });
});

if (MOCK) {
  app.post('/api/mock/place', (req, res) => { card = { uid: req.body.uid || 'DEMO' + crypto.randomBytes(3).toString('hex').toUpperCase(), type: 'MIFARE_CLASSIC_1K' }; res.json(card); });
  app.post('/api/mock/remove', (req, res) => { card = null; res.json({ ok: true }); });
}

function authHint(e) {
  const m = e.message || String(e);
  return /auth/i.test(m)
    ? m + ' — the card key is not FFFFFFFFFFFF. Use blank cards, or set CARD_KEY to your card key.'
    : m;
}

app.listen(PORT, '0.0.0.0', () => console.log(`Kiosk server on http://localhost:${PORT} (${DOLPHY ? 'dolphy' : MOCK ? 'mock' : 'hardware'} mode)`));