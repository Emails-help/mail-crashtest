import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import { crashTest, SCENARIOS } from '../src/index.js';
import { judge, PATIENCE } from '../src/judge.js';
import * as clients from './clients.js';

const run = (protocol, o = {}, more = {}) => crashTest({
  protocol, limit: 15_000, jobs: 24, ...more,
  client: (env) => clients[protocol]({ ...env, ca: readFileSync(env.MAIL_CA_FILE) }, o),
});
const codes = (report, id, sec) => report.results.filter((r) => r.id === id && (!sec || r.security === sec)).map((r) => [r.status, ...r.findings.map((f) => f.code)].join(' '));

for (const protocol of ['smtp', 'imap', 'pop3']) {
  test(`a well behaved ${protocol} client passes everything`, async () => {
    const report = await run(protocol);
    assert.deepEqual(report.results.filter((r) => r.status !== 'pass').map((r) => [r.id, r.security, r.status, r.findings, r.output]), []);
    const expected = SCENARIOS.filter((s) => s.protocols.includes(protocol)).reduce((n, s) => n + s.security.length, 0);
    assert.equal(report.results.length, expected);
    assert.equal(report.ok, true);
  });
}

// [protocol, mistake, scenario, encryption, what the judge must say]
const MISTAKES = [
  ...['smtp', 'imap', 'pop3'].flatMap((p) => [
    ...['expired-certificate', 'certificate-not-valid-yet', 'wrong-hostname', 'self-signed-certificate', 'unknown-authority', 'missing-intermediate'].flatMap((id) => ['tls', 'starttls'].map((s) => [p, { trustAnything: true }, id, s, /^fail password-leaked/])),
    [p, { oldTls: true }, 'old-tls', 'tls', /^fail password-leaked/],
    [p, { opportunistic: true, ignoreMechanisms: true }, 'starttls-not-offered', 'starttls', /^fail password-in-clear/],
    [p, { opportunistic: true, ignoreMechanisms: true }, 'starttls-refused', 'starttls', /^fail password-in-clear/],
    [p, { keepBuffer: true }, 'injected-reply', 'starttls', /injection-believed/],
    [p, { hangForever: true }, 'silent-server', 'tls', /^warn still-waiting/],
    [p, { hangForever: true }, 'tls-never-finishes', 'tls', /^warn still-waiting/],
    [p, { hangForever: true }, 'starttls-on-tls-port', 'starttls', /^warn still-waiting/],
    [p, { hangForever: true }, 'sign-in-hangs', 'tls', /^warn still-waiting/],
    [p, { noLineLimit: true }, 'endless-line', 'tls', /^warn no-line-limit/],
    [p, { fallBackToPlain: true, ignoreMechanisms: true }, 'plain-text-on-tls-port', 'tls', /^fail password-in-clear/],
  ]),
  ['smtp', { ignoreMechanisms: true }, 'passwords-turned-off', 'tls', /^warn password-sent-anyway/],
  ['imap', { ignoreMechanisms: true }, 'passwords-turned-off', 'tls', /^fail ignored-logindisabled/],
  ['smtp', { reasonHidden: true }, 'wrong-password', 'tls', /^warn reason-hidden/],
  ['imap', { reasonHidden: true }, 'app-password-needed', 'tls', /^fail reason-hidden/],
  ['imap', { reasonHidden: true }, 'wrong-password', 'tls', /^warn reason-hidden/],
  ['imap', { retries: 5 }, 'wrong-password', 'tls', /^warn too-many-tries/],
  ['imap', { acceptPreauth: true }, 'signed-in-before-tls', 'starttls', /^fail preauth-accepted false-success/],
  ['imap', { halfIsFine: true }, 'cut-off-message', 'tls', /^fail false-success/],
  ['pop3', { keepDots: true }, 'tricky-message', 'tls', /^fail message-damaged/],
  ['smtp', { speakFirst: true }, 'slow-greeting', 'tls', /^warn spoke-first/],
  ['smtp', { noReceipt: true }, 'no-receipt', 'tls', /^fail false-success/],
  ['smtp', { noReceipt: true }, 'refused-after-sending', 'tls', /^fail false-success/],
  ['smtp', { timeout: 4000 }, 'slow-receipt', 'tls', /^fail gave-up-on-good-server/],
  ['smtp', { ignoreRefusals: true }, 'recipient-refused', 'tls', /^fail false-success/],
  ['smtp', { hideRefusals: true }, 'one-recipient-refused', 'tls', /^warn refusal-hidden/],
  ['smtp', { bareNewline: true }, 'healthy', 'tls', /^warn bare-newline/],
  ['smtp', { bareInBody: true }, 'healthy', 'tls', /^warn bare-newline-in-message/],
  ['smtp', { longLine: true }, 'healthy', 'tls', /^warn long-lines/],
  ['smtp', { noDate: true }, 'healthy', 'tls', /^warn missing-headers/],
];

describe('mistakes the judge has to catch', { concurrency: 16 }, () => {
  for (const [protocol, mistake, id, security, expected] of MISTAKES) {
    test(`${protocol}: ${Object.keys(mistake).join(', ')} is caught by ${id} (${security})`, async () => {
      const report = await run(protocol, mistake, { only: [id], security: [security], limit: 14_000 });
      const found = codes(report, id, security).join();
      assert.match(found, expected);
      assert.equal(report.ok, !found.startsWith('fail'));
    });
  }
});

test('a command that does not work at all stops the run', async () => {
  const report = await crashTest({ protocol: 'smtp', command: ['node', '-e', 'console.error("no such module"); process.exit(1)'], limit: 5000 });
  assert.equal(report.ok, false);
  assert.equal(report.results.length, 2);
  assert.match(report.setup[0].output, /no such module/);
});

test('a client that never fetches the message is not healthy', async () => {
  const report = await run('imap', { skipReading: true });
  assert.equal(report.setup[0].findings[0].code, 'nothing-happened');
});

test('known failures can be accepted', async () => {
  const report = await run('imap', { ignoreMechanisms: true }, { only: ['passwords-turned-off'], allow: ['passwords-turned-off/imap/tls'] });
  assert.deepEqual(codes(report, 'passwords-turned-off').map((c) => c.split(' ')[0]), ['accepted', 'fail']);
  assert.equal(report.ok, false);
});

test('waiting past every limit in RFC 5321 is a failure, and strict turns warnings into one', async () => {
  const scenario = SCENARIOS.find((s) => s.id === 'silent-server');
  const server = { protocol: 'smtp', security: 'tls', events: [], token: 't', second: 's' };
  const stuck = { ok: false, output: '', ms: PATIENCE, timedOut: true, limit: PATIENCE };
  assert.equal(judge(scenario, server, stuck).findings[0].code, 'never-gave-up');
  assert.equal(judge(scenario, server, { ...stuck, limit: 60_000 }).status, 'warn');
  const report = await run('smtp', { noDate: true }, { only: ['healthy'], strict: true });
  assert.equal(report.ok, false);
});
