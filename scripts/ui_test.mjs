// Drives the web UI in headless Firefox (WebDriver BiDi), as a user would, against two running
// clients: A through its UI, B through its API.
//
//   node scripts/ui_test.mjs <A url with #token=...> <B url> <B token> [screenshot dir]
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [uiURL, bURL, bToken, shots] = process.argv.slice(2);
const firefox = process.env.FIREFOX || 'firefox';
const profile = mkdtempSync(join(tmpdir(), 'palagos-ff-'));
if (process.env.DARK) writeFileSync(join(profile, 'user.js'), 'user_pref("layout.css.prefers-color-scheme.content-override", 0);\n');
const ff = spawn(firefox, ['--headless', '--no-remote', '--profile', profile, '--remote-debugging-port=0', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const fail = msg => { console.error('FAIL:', msg); ff.kill(); rmSync(profile, { recursive: true, force: true }); process.exit(1); };
setTimeout(() => fail('timed out'), 120_000).unref();

const ws = new WebSocket(await new Promise((resolve, reject) => {
  let log = '';
  ff.stderr.on('data', d => { log += d; const m = log.match(/WebDriver BiDi listening on (ws:\/\/\S+)/); if (m) resolve(m[1] + '/session'); });
  ff.on('exit', () => reject(new Error('firefox exited: ' + log)));
}));
await new Promise(r => ws.onopen = r);
let id = 0;
const pending = new Map();
ws.onmessage = e => { const m = JSON.parse(e.data); pending.get(m.id)?.(m); };
const bidi = (method, params = {}) => new Promise((resolve, reject) => {
  pending.set(++id, m => m.type === 'error' ? reject(new Error(`${method}: ${m.message}`)) : resolve(m.result));
  ws.send(JSON.stringify({ id, method, params }));
});

await bidi('session.new', { capabilities: {} });
const context = (await bidi('browsingContext.getTree')).contexts[0].context;
const js = async expression => {
  const r = await bidi('script.evaluate', { expression, target: { context }, awaitPromise: true, resultOwnership: 'none' });
  if (r.type === 'exception') throw new Error(r.exceptionDetails.text);
  return r.result.value;
};
const until = async (what, expression, timeout = 20_000) => {
  for (const end = Date.now() + timeout; Date.now() < end; await new Promise(r => setTimeout(r, 200)))
    if (await js(expression).catch(() => false)) return;
  await shot('failure');
  fail(what);
};
const shot = async name => {
  if (!shots) return;
  const { data } = await bidi('browsingContext.captureScreenshot', { context });
  writeFileSync(join(shots, name + '.png'), Buffer.from(data, 'base64'));
};
const b = async (path, body) => {
  const res = await fetch(bURL + '/api/' + path, { method: body ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + bToken }, body: body && JSON.stringify(body) });
  if (!res.ok) fail(`B ${path}: ${await res.text()}`);
  return res.json();
};
const pass = msg => console.log('  \x1b[32mPASS\x1b[0m', msg);

await bidi('browsingContext.setViewport', { context, viewport: { width: 1280, height: 800 } });
await bidi('browsingContext.navigate', { context, url: uiURL, wait: 'complete' });
await until('the UI to connect', `document.getElementById('status').className.includes('online')`);
if (await js('location.hash') !== '') fail('the token stayed in the address bar');
await shot('1-welcome');
pass('UI connected; token removed from the address bar');

const aMe = JSON.parse(await js('JSON.stringify(me)')), bMe = await b('me');
await js(`document.getElementById('addBtn').click(); document.getElementById('cname').value = 'Bob';
  document.getElementById('ccode').value = ${JSON.stringify(bMe.code)}; document.getElementById('addForm').requestSubmit()`);
await until('the new chat to open', `document.getElementById('chatName').textContent === 'Bob'`);
await b('contacts', { name: 'Alice', code: aMe.code });
pass('contact added through the UI');

await js(`document.getElementById('text').value = 'Olá Bob 👋\\nsegunda linha'; document.getElementById('text').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))`);
for (let i = 0; ; i++) {
  if ((await b(`contacts/${aMe.fingerprint}/messages`)).some(m => m.text === 'Olá Bob 👋\nsegunda linha')) break;
  if (i > 100) fail('B did not receive the message');
  await new Promise(r => setTimeout(r, 200));
}
pass('message typed in the UI (Enter sends) reached B');

const xss = '<img src=x onerror="document.title=\'pwned\'">';
await b(`contacts/${aMe.fingerprint}/messages`, { text: 'Oi Alice!' });
await b(`contacts/${aMe.fingerprint}/messages`, { text: xss });
await until('the replies to appear', `document.getElementById('msgs').textContent.includes('Oi Alice!') && document.querySelectorAll('.msg.out .time')[0].textContent.endsWith('✓')`);
if (await js(`document.getElementById('msgs').querySelector('img') !== null || document.title === 'pwned'`)) fail('message rendered as HTML');
await shot('2-chat');
pass('replies shown, sent mark set, HTML in messages shown as text');

await until('the session to be marked secure', `document.getElementById('chatPill').classList.contains('ok')`);
await js(`document.getElementById('chatPill').click()`);
const shown = await js(`document.getElementById('sn').textContent`);
const expected = (await b('contacts')).find(c => c.fingerprint === aMe.fingerprint).safety_number;
if (shown.replace(/\s/g, '') !== expected.replace(/\s/g, '')) fail(`safety number ${shown} differs from B's ${expected}`);
await shot('3-safety-number');
await js(`document.getElementById('verifyDlg').close(); document.getElementById('settingsBtn').click()`);
await shot('4-settings');
await js(`document.getElementById('setDlg').close()`);
pass('safety number matches B; settings dialog opens');

await js(`document.getElementById('back').click()`);
await bidi('browsingContext.setViewport', { context, viewport: { width: 390, height: 780 } });
await js(`document.querySelector('.contact').click()`);
await until('the chat on a narrow screen', `document.body.classList.contains('chatting') && getComputedStyle(document.querySelector('aside')).display === 'none'`);
await shot('5-mobile');
pass('narrow layout switches between list and chat');

ff.kill();
rmSync(profile, { recursive: true, force: true });
process.exit(0);
