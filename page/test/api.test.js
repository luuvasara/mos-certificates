import assert from 'node:assert/strict';
import test from 'node:test';
import { certs, saveSettings, stage } from '../src/api.js';

// MOS's API answers more than 20 requests a second with 429 and plain text.
const busy = () => new Response('Too many requests, please try again later.', { status: 429 });
const json = (v, status = 200) => new Response(JSON.stringify(v), { status, headers: { 'Content-Type': 'application/json' } });
const answers = (...list) => {
  const asked = [];
  globalThis.localStorage = { getItem: () => 't' };
  globalThis.fetch = async (url) => {
    asked.push(url);
    return (list.length > 1 ? list.shift() : list[0])();
  };
  return asked;
};

test('a refused call is sent again', async () => {
  const asked = answers(busy, busy, () => json({ output: { mode: 'own' } }));
  assert.deepEqual(await certs('status'), { mode: 'own' });
  assert.equal(asked.length, 3);
});

test('a refused upload is sent again', async () => {
  const asked = answers(() => json({ output: { path: '/run/x' } }), busy, () => json({ success: true }));
  await stage([new Blob(['a'])]);
  assert.equal(asked.length, 3);
});

test('refused for good: said in words', async () => {
  const asked = answers(busy);
  await assert.rejects(certs('status'), /too many requests/);
  assert.equal(asked.length, 5);
});

test('an answer that is not JSON: status and text, no parser message', async () => {
  answers(() => new Response('<html>Bad Gateway</html>', { status: 502 }));
  await assert.rejects(saveSettings({}), /MOS answered 502: <html>Bad Gateway/);
  answers(() => new Response('', { status: 200 }));
  await assert.rejects(certs('status'), /MOS answered 200/);
});
