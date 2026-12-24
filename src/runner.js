import { spawn } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { certificateSet } from './certs.js';
import { judge } from './judge.js';
import { applies, SCENARIOS } from './scenarios.js';
import { PASSWORD, startServer, USER } from './server.js';

const OUTPUT_LIMIT = 2 * 1024 * 1024;

/** The variables a command under test reads. */
export function environment(server, { protocol, security, caFile, scenario }) {
  return {
    MAIL_PROTOCOL: protocol, MAIL_SECURITY: security,
    MAIL_HOST: server.host, MAIL_PORT: String(server.port),
    MAIL_USER: USER, MAIL_PASSWORD: PASSWORD, MAIL_CA_FILE: caFile,
    MAIL_FROM: USER, MAIL_TO: 'first@localhost.test', MAIL_TO_2: scenario?.needsTwo ? server.second : '',
    // Read by OpenSSL, Python, PHP, Ruby, curl and Node, so most clients trust the test CA without any code.
    SSL_CERT_FILE: caFile, CURL_CA_BUNDLE: caFile, NODE_EXTRA_CA_CERTS: caFile,
  };
}

function runCommand([file, ...args], env, limit, signal) {
  return new Promise((resolve) => {
    const started = Date.now();
    let output = '';
    let timedOut = false;
    const group = process.platform !== 'win32';
    const child = spawn(file, args, { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'], detached: group });
    const kill = () => { try { if (group) process.kill(-child.pid, 'SIGKILL'); else child.kill('SIGKILL'); } catch { /* already gone */ } };
    const timer = setTimeout(() => { timedOut = true; kill(); }, limit);
    signal?.addEventListener('abort', kill, { once: true });
    const collect = (d) => { if (output.length < OUTPUT_LIMIT) output += d.toString('utf8'); };
    child.stdout.on('data', collect);
    child.stderr.on('data', collect);
    const done = (ok, status) => { clearTimeout(timer); signal?.removeEventListener('abort', kill); resolve({ ok, status, output, ms: Date.now() - started, timedOut, limit }); };
    child.on('error', (e) => { done(false, e.code === 'ENOENT' ? 'command not found' : e.message); });
    child.on('close', (code, sig) => done(code === 0, sig ? `stopped by ${sig}` : `exit status ${code}`));
  });
}

async function runFunction(client, env, limit) {
  const started = Date.now();
  let timer;
  const timeout = new Promise((r) => { timer = setTimeout(() => r({ timedOut: true }), limit); });
  const work = (async () => client(env))().then(
    (v) => ({ ok: true, output: typeof v === 'string' ? v : v === undefined ? '' : safeJson(v) }),
    (e) => ({ ok: false, status: 'threw an error', output: `${e?.stack ?? e}\n${safeJson(e)}` }),
  );
  const r = await Promise.race([work, timeout]);
  clearTimeout(timer);
  return { ok: false, output: '', ...r, ms: Date.now() - started, timedOut: r.timedOut === true, limit };
}
const safeJson = (v) => { try { return JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? String(x) : x)) ?? ''; } catch { return ''; } };

/**
 * Runs a client against every scenario that applies.
 *
 * @param {object} o
 * @param {'smtp'|'imap'|'pop3'} o.protocol
 * @param {string[]} [o.command]   program and arguments
 * @param {(env: object) => any} [o.client]   or a function; throwing means failure
 * @param {('tls'|'starttls')[]} [o.security]
 * @param {number} [o.limit]   milliseconds a client gets before it counts as stuck
 * @param {boolean} [o.strict]  warnings count as failures
 * @param {string[]} [o.only]  scenario ids
 * @param {string[]} [o.allow] ids, or id/protocol/security, whose failures are accepted
 */
export async function crashTest({ protocol, command, client, security = ['tls', 'starttls'], limit = 60_000, jobs = 8, strict = false, only = [], allow = [], onResult = () => {}, signal }) {
  if (!command && !client) throw new TypeError('Pass a command or a client function.');
  const certs = certificateSet();
  const dir = await mkdtemp(path.join(tmpdir(), 'mail-crashtest-'));
  const caFile = path.join(dir, 'ca.pem');
  await writeFile(caFile, certs.ca);

  const one = async (scenario, sec) => {
    const server = await startServer({ scenario, protocol, security: sec, certs });
    try {
      const env = environment(server, { protocol, security: sec, caFile, scenario });
      const run = client ? await runFunction(client, env, limit) : await runCommand(command, env, limit, signal);
      await new Promise((r) => setTimeout(r, 50)); // let the last packets be noted
      const { status, findings } = judge(scenario, { ...server, protocol, security: sec }, run);
      const key = `${scenario.id}/${protocol}/${sec}`;
      const accepted = status === 'fail' && (allow.includes(scenario.id) || allow.includes(key));
      const result = {
        id: scenario.id, protocol, security: sec, title: scenario.title, group: scenario.group,
        status: accepted ? 'accepted' : status, findings, ms: run.ms,
        exit: run.timedOut ? 'stopped at the time limit' : run.status ?? 'ok', output: run.output.slice(-4000), events: server.events,
      };
      onResult(result);
      return result;
    } finally { await server.close(); }
  };

  try {
    const healthy = SCENARIOS[0];
    const results = await Promise.all(security.map((sec) => one(healthy, sec)));
    const broken = results.filter((r) => r.status === 'fail');
    if (broken.length > 0) return { ok: false, setup: broken, results, summary: count(results) };

    const queue = security.flatMap((sec) => SCENARIOS.filter((s) => s !== healthy && applies(s, protocol, sec) && (only.length === 0 || only.includes(s.id))).map((s) => [s, sec]));
    // The flood keeps this process busy and would slow the other servers down, so it runs last, alone.
    const heavy = queue.filter(([s]) => s.endless);
    const light = queue.filter(([s]) => !s.endless);
    const work = async (list) => { for (let next = list.shift(); next && !signal?.aborted; next = list.shift()) results.push(await one(...next)); };
    await Promise.all(Array.from({ length: Math.min(jobs, light.length) }, () => work(light)));
    await work(heavy);
    const order = new Map(SCENARIOS.map((s, i) => [s.id, i]));
    results.sort((a, b) => order.get(a.id) - order.get(b.id) || security.indexOf(a.security) - security.indexOf(b.security));
    const summary = count(results);
    return { ok: summary.fail === 0 && !(strict && summary.warn > 0), setup: [], results, summary };
  } finally { await rm(dir, { recursive: true, force: true }); }
}

function count(results) {
  const n = { pass: 0, warn: 0, fail: 0, accepted: 0, untested: 0, security: 0 };
  for (const r of results) { n[r.status] += 1; if (r.status === 'fail' && r.findings.some((f) => f.security)) n.security += 1; }
  return n;
}
