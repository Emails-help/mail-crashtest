import { GROUPS } from './scenarios.js';

const NAMES = { pass: 'pass', warn: 'warn', fail: 'FAIL', accepted: 'known', untested: 'n/a' };
const SEC = { tls: 'TLS', starttls: 'STARTTLS' };

export function line(r, colour = false) {
  const paint = (c, t) => (colour ? `\u001b[${c}m${t}\u001b[0m` : t);
  const tone = { pass: 32, warn: 33, fail: 31, accepted: 36, untested: 90 }[r.status];
  const first = `${paint(tone, NAMES[r.status].padEnd(5))} ${r.title} ${paint(90, `(${SEC[r.security]})  ${r.id}`)}`;
  return [first, ...r.findings.map((f) => `      ${f.security ? 'Security: ' : ''}${f.text}`)].join('\n');
}

export function summaryText({ summary: s, setup }) {
  if (setup.length > 0) {
    return ['The command does not work with a healthy server yet, so nothing else was run.', ...setup.map((r) => `\n${SEC[r.security]}: ${r.findings.map((f) => f.text).join(' ')}\nCommand ended with: ${r.exit}\nLast output:\n${r.output.trim().split('\n').slice(-12).map((l) => `  ${l}`).join('\n') || '  (none)'}`), '\nIf your code supports only one kind of encryption, use --security tls or --security starttls.'].join('\n');
  }
  const total = s.pass + s.warn + s.fail + s.accepted + s.untested;
  return `${total} checks: ${s.pass} passed, ${s.warn} with a warning, ${s.fail} failed${s.security ? ` (${s.security} security)` : ''}${s.accepted ? `, ${s.accepted} known` : ''}${s.untested ? `, ${s.untested} not tested` : ''}.`;
}

export function markdown({ results, summary, setup }) {
  const out = ['## Mail crash test', '', summaryText({ summary, setup }), ''];
  if (setup.length > 0) return out.join('\n');
  out.push('| | Scenario | Encryption | What happened |', '| --- | --- | --- | --- |');
  const rank = { fail: 0, warn: 1, accepted: 2, untested: 3, pass: 4 };
  for (const r of [...results].sort((a, b) => rank[a.status] - rank[b.status])) {
    const link = `[${r.title}](https://emails.help/mail-crashtest#${r.id})`;
    out.push(`| ${NAMES[r.status]} | ${link} | ${SEC[r.security]} | ${r.findings.map((f) => f.text).join(' ')} |`);
  }
  return `${out.join('\n')}\n`;
}

// XML 1.0 has no way to write most control characters, so they are dropped.
const xml = (t) => String(t).replace(/[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD]/g, '').replace(/[<>&"]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[c]));

export function junit({ results }) {
  const suites = Object.entries(GROUPS).map(([key, name]) => [name, results.filter((r) => r.group === key)]).filter(([, r]) => r.length > 0);
  return `<?xml version="1.0" encoding="UTF-8"?>\n<testsuites name="mail-crashtest">\n${suites.map(([name, rs]) => `  <testsuite name="${xml(name)}" tests="${rs.length}" failures="${rs.filter((r) => r.status === 'fail').length}" skipped="${rs.filter((r) => ['untested', 'accepted'].includes(r.status)).length}">\n${rs.map((r) => {
    const text = r.findings.map((f) => f.text).join(' ');
    const inner = r.status === 'fail' ? `<failure message="${xml(text)}">${xml(r.output)}</failure>` : ['untested', 'accepted'].includes(r.status) ? `<skipped message="${xml(text)}"/>` : text ? `<system-out>${xml(text)}</system-out>` : '';
    return `    <testcase classname="${r.protocol}.${r.security}" name="${xml(r.title)}" time="${(r.ms / 1000).toFixed(3)}">${inner}</testcase>`;
  }).join('\n')}\n  </testsuite>`).join('\n')}\n</testsuites>\n`;
}
