#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { certificateSet } from '../src/certs.js';
import { line, junit, markdown, summaryText } from '../src/report.js';
import { crashTest } from '../src/runner.js';
import { applies, find, GROUPS, SCENARIOS } from '../src/scenarios.js';
import { PASSWORD, startServer, USER } from '../src/server.js';

const HELP = `mail-crashtest: what does your mail code do when the server misbehaves?

  mail-crashtest run --protocol smtp -- python send_mail.py
      Runs the command once per scenario, against a fresh local server each time.
      It must exit 0 when the mail was sent (or read), and with an error otherwise.
      It reads MAIL_HOST, MAIL_PORT, MAIL_SECURITY (tls or starttls), MAIL_USER,
      MAIL_PASSWORD, MAIL_CA_FILE, MAIL_FROM, MAIL_TO and MAIL_TO_2 (may be empty).

      --protocol smtp|imap|pop3   required
      --security tls,starttls     default: both
      --limit <seconds>           when to stop a client that is still waiting (default 60).
                                  Waiting is a warning; from 660 on, past every limit in RFC 5321, a failure
      --only <id,id>              run only these scenarios
      --allow <id,id>             known failures that should not fail the run
      --jobs <n>                  scenarios at the same time (default 8)
      --json, --junit, --markdown <file>
      --strict                    warnings fail the run too
      --verbose                   also list what passed

  mail-crashtest serve --protocol imap [--port 21000] [--only <id,id>] [--host 0.0.0.0]
      Keeps the servers running, one port per scenario, for apps you test by hand.

  mail-crashtest list [--json-output]

Exit status: 0 no failures, 1 failures, 2 not run (wrong options, or the command fails on a healthy server).
`;

const fail = (text) => { process.stderr.write(`${text}\n`); process.exit(2); };

function options(argv) {
  try {
    return parseArgs({
      args: argv, allowPositionals: true,
      options: Object.fromEntries([...['protocol', 'security', 'limit', 'only', 'allow', 'jobs', 'json', 'junit', 'markdown', 'port', 'host'].map((k) => [k, { type: 'string' }]), ...['strict', 'verbose', 'help', 'version', 'json-output'].map((k) => [k, { type: 'boolean' }])]),
    });
  } catch (e) { return fail(`${e.message}\nRun mail-crashtest --help for the options.`); }
}

const argv = process.argv.slice(2);
const split = argv.indexOf('--');
const { values: o, positionals } = options(split < 0 ? argv : argv.slice(0, split));
const command = split < 0 ? [] : argv.slice(split + 1);
const [action] = positionals;
const listOf = (v) => (v ?? '').split(',').map((x) => x.trim()).filter(Boolean);

if (o.version) { process.stdout.write(`${JSON.parse(await readFile(new URL('../package.json', import.meta.url))).version}\n`); process.exit(0); }
if (o.help || !action) { process.stdout.write(HELP); process.exit(o.help ? 0 : 2); }

const number = (name, fallback, min, max) => {
  if (o[name] === undefined) return fallback;
  const n = Number(o[name]);
  return Number.isInteger(n) && n >= min && n <= max ? n : fail(`--${name} must be a whole number from ${min} to ${max}.`);
};
const needProtocol = () => (['smtp', 'imap', 'pop3'].includes(o.protocol) ? o.protocol : fail('--protocol must be smtp, imap or pop3.'));
const needSecurity = () => {
  const s = o.security ? listOf(o.security) : ['tls', 'starttls'];
  return s.length > 0 && s.every((x) => ['tls', 'starttls'].includes(x)) ? [...new Set(s)] : fail('--security must be tls, starttls or both, separated by a comma.');
};
const known = (ids) => { for (const id of ids) if (!find(id.split('/')[0])) fail(`There is no scenario called "${id}". Run mail-crashtest list.`); return ids; };

if (action === 'list') {
  if (o['json-output']) process.stdout.write(await readFile(new URL('../scenarios.json', import.meta.url), 'utf8'));
  else {
    for (const [key, title] of Object.entries(GROUPS)) {
      process.stdout.write(`\n${title}\n`);
      for (const s of SCENARIOS.filter((x) => x.group === key)) process.stdout.write(`  ${s.id.padEnd(26)} ${s.title}\n`);
    }
  }
} else if (action === 'run') {
  if (command.length === 0) fail('Put the command after two dashes, for example: mail-crashtest run --protocol smtp -- python send_mail.py');
  const protocol = needProtocol();
  const colour = process.stdout.isTTY && !process.env.NO_COLOR;
  const stop = new AbortController();
  process.once('SIGINT', () => { stop.abort(); process.exitCode = 130; });
  const report = await crashTest({
    protocol, command, security: needSecurity(), limit: number('limit', 60, 1, 3600) * 1000, jobs: number('jobs', 8, 1, 64), strict: o.strict === true,
    only: known(listOf(o.only)), allow: known(listOf(o.allow)), signal: stop.signal,
    onResult: (r) => { if (r.id !== 'healthy' && process.stderr.isTTY) process.stderr.write('.'); },
  });
  if (process.stderr.isTTY) process.stderr.write('\n');
  if (report.setup.length === 0) {
    for (const r of report.results) if (o.verbose || r.status !== 'pass') process.stdout.write(`${line(r, colour)}\n`);
    process.stdout.write('\n');
  }
  process.stdout.write(`${summaryText(report)}\n`);
  for (const [name, make] of [['json', (r) => `${JSON.stringify(r, null, 2)}\n`], ['junit', junit], ['markdown', markdown]]) {
    if (o[name]) { await mkdir(path.dirname(path.resolve(o[name])), { recursive: true }); await writeFile(o[name], make(report)); }
  }
  if (!process.exitCode) process.exitCode = report.setup.length > 0 ? 2 : report.ok ? 0 : 1;
} else if (action === 'serve') {
  const protocol = needProtocol();
  const only = known(listOf(o.only));
  const certs = certificateSet();
  await writeFile('mail-crashtest-ca.pem', certs.ca);
  let port = number('port', 21000, 1024, 65000);
  process.stdout.write(`User ${USER}, password ${PASSWORD}\nTrust the certificate in mail-crashtest-ca.pem, for this test only.\n\n`);
  for (const security of needSecurity()) {
    for (const s of SCENARIOS.filter((x) => applies(x, protocol, security) && (only.length === 0 || only.includes(x.id)))) {
      try { await startServer({ scenario: s.id, protocol, security, certs, port, host: o.host }); } catch (e) { fail(`Port ${port}: ${e.code ?? e.message}. Choose another start with --port.`); }
      process.stdout.write(`${port}  ${security.padEnd(9)} ${s.id.padEnd(26)} ${s.good}\n`);
      port += 1;
    }
  }
  process.stdout.write('\nRunning. Press Ctrl+C to stop.\n');
} else fail(`Unknown command "${action}". Run mail-crashtest --help.`);
