import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { day, ends, fetchProblem, filesProblem, folderProblem, hostOf, pasteProblem, urlHost, verdict, warnProblem } from '../src/view.js';

const inDays = (n) => ({ days_left: Math.floor(n), not_after: new Date(Date.now() + n * 86400000).toISOString() });

test('the name the page is open by', () => {
  assert.equal(hostOf('[fd00::1]'), 'fd00::1');
  assert.equal(hostOf('nas.example.org'), 'nas.example.org');
});

test('the end of a certificate', () => {
  assert.equal(day('2027-01-02T23:30:00Z'), '2 January 2027');
  assert.equal(ends(inDays(100.5)).color, undefined);
  assert.equal(ends(inDays(20.5)).color, 'warning');
  assert.equal(ends(inDays(20.5), 10).color, undefined);
  assert.equal(ends(inDays(7.5)).color, 'error');
  assert.match(ends(inDays(0.5)).text, /within a day/);
  assert.match(ends(inDays(-0.5)).text, /^ended/);
  assert.equal(ends(undefined).text, '');
});

test('what is refused before it is sent', () => {
  const crt = '-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----';
  const key = '-----BEGIN EC PRIVATE KEY-----\nB\n-----END EC PRIVATE KEY-----';
  assert.equal(pasteProblem(crt, key), '');
  assert.ok(pasteProblem('', key));
  assert.ok(pasteProblem('junk', key));
  assert.match(pasteProblem(`${crt}\n${key}`, key), /key box/);
  assert.ok(pasteProblem(crt, ''));
  assert.equal(filesProblem([{ size: 10 }]), '');
  assert.ok(filesProblem([]));
  assert.ok(filesProblem(Array(9).fill({ size: 1 })));
  assert.match(filesProblem([{ name: 'a.iso', size: 300 * 1024 }]), /a\.iso/);
});

test('folder, days and verdict', () => {
  const ok = { folder: '/mnt/cache/c', cert_file: 'fullchain.pem', key_file: 'privkey.pem' };
  assert.equal(folderProblem(ok), '');
  assert.ok(folderProblem({ ...ok, folder: 'mnt' }));
  assert.ok(folderProblem({ ...ok, key_file: '../x' }));
  assert.equal(warnProblem('21'), '');
  for (const bad of ['', '0', '91', '1.5', 'x']) assert.ok(warnProblem(bad), bad);
  assert.equal(verdict(null), 'none');
  assert.equal(verdict({ ok: false, needs_confirm: true }), 'refused');
  assert.equal(verdict({ ok: true, needs_confirm: true }), 'confirm');
  assert.equal(verdict({ ok: true }), 'ready');
});

test('fetching: https, and a key unless one is stored for that server', () => {
  const f = { cert_url: 'https://cw.example.org/c/nas', key_url: 'https://cw.example.org/k/nas', cert_api_key: 'a', key_api_key: 'b' };
  assert.equal(fetchProblem(f), '');
  assert.match(fetchProblem({ ...f, cert_url: 'http://cw.example.org/c' }), /https/);
  assert.match(fetchProblem({ ...f, key_url: 'https://u:p@cw.example.org/k' }), /https/);
  assert.match(fetchProblem({ ...f, key_api_key: '' }), /API key of the private key/);
  assert.equal(fetchProblem({ ...f, key_api_key: '' }, { key_url: 'https://cw.example.org/k/old' }), '');
  assert.ok(fetchProblem({ ...f, key_api_key: '' }, { key_url: 'https://other.example.org/k' }));
});

test('an address no browser can read is answered, not thrown', () => {
  const ok = 'https://m.example.org/a';
  for (const bad of ['https://m.example.org:99999999/a', 'https://[oops/a']) {
    assert.match(fetchProblem({ cert_url: bad, cert_api_key: '', key_url: ok, key_api_key: 'k' }, { cert_url: ok }), /API key|full address/);
    assert.equal(urlHost(bad), undefined);
  }
});

test('the restore confirmation cannot be pressed while something else runs', () => {
  const page = readFileSync(new URL('../src/Plugin.vue', import.meta.url), 'utf8');
  const button = page.split('<v-btn').find((b) => b.includes('@click="restore"'));
  assert.match(button, /:disabled="!!busy"/);
});

const source = (name) => readFileSync(new URL(`../src/${name}`, import.meta.url), 'utf8');

test('nothing that is checked can be changed while something runs', () => {
  const page = source('Plugin.vue');
  const controls = page.match(/<v-(tab|text-field|textarea|file-input)\s[^\n]*/g).filter((c) => !c.includes('v-model="warnDays"'));
  assert.equal(controls.length, 16);
  for (const c of controls) assert.match(c, /:disabled="!!busy"/, c);
});

test('one action at a time, and the source is read before the first wait', () => {
  const page = source('Plugin.vue');
  assert.match(page, /async function act\(what, work\) \{\n  if \(busy\.value\) return;/);
  const use = page.slice(page.indexOf('function use(anyway)'), page.indexOf('const request ='));
  assert.match(use, /const from = tab\.value;/);
  assert.doesNotMatch(use.slice(use.indexOf('await stage(')), /tab\.value/);
  for (const line of page.match(/<Report [^\n]*/g)) assert.match(line, /:waiting="!!busy"/);
  assert.match(source('Report.vue'), /:disabled="waiting"/);
});

test('other names drop what was found for the earlier ones', () => {
  const field = source('Plugin.vue').match(/<v-text-field [^\n]*v-model="extra"[^\n]*/)[0];
  assert.match(field, /@update:model-value="localReport = null; localDone = ''"/);
});
