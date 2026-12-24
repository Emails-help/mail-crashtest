// Writes scenarios.json and SCENARIOS.md from the catalogue. With --check it only compares.
import { readFileSync, writeFileSync } from 'node:fs';
import { GROUPS, SCENARIOS } from './scenarios.js';

const NAMES = { smtp: 'SMTP', imap: 'IMAP', pop3: 'POP3' };
const rows = SCENARIOS.map(({ id, group, title, protocols, security, does, good, sources }) => ({ id, group, title, protocols, security, does, good, sources }));
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));

const json = `${JSON.stringify({ version, count: rows.length, groups: GROUPS, scenarios: rows }, null, 2)}\n`;
const md = `# Scenarios

${rows.length} scenarios. "TLS" is encryption from the first byte (ports 465, 993 and 995); "STARTTLS" starts in plain text and switches (587, 143 and 110).

${Object.entries(GROUPS).map(([key, title]) => `## ${title}\n\n${rows.filter((s) => s.group === key).map((s) => `### ${s.title}\n\n\`${s.id}\` · ${s.protocols.map((p) => NAMES[p]).join(', ')} · ${s.security.map((x) => x.toUpperCase()).join(', ')}\n\n- The server: ${s.does}\n- A good client: ${s.good}${s.sources.length ? `\n- Based on: ${s.sources.map((x) => `[${x.label}](${x.url})`).join(', ')}` : ''}\n`).join('\n')}`).join('\n')}`;

let stale = false;
for (const [file, text] of [['scenarios.json', json], ['SCENARIOS.md', md]]) {
  const url = new URL(`../${file}`, import.meta.url);
  if (!process.argv.includes('--check')) { writeFileSync(url, text); continue; }
  let now = '';
  try { now = readFileSync(url, 'utf8'); } catch { /* missing counts as stale */ }
  if (now !== text) { process.stderr.write(`${file} is out of date. Run npm run docs.\n`); stale = true; }
}
if (stale) process.exit(1);
