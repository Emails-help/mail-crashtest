// Turns what the server saw and what the command did into findings.
// Every finding names the evidence, so a result can be argued with.
import { FLOOD } from './server.js';

/** Longer than the longest wait in RFC 5321, section 4.5.3.2 (10 minutes after the message). */
export const PATIENCE = 660_000;

/**
 * @param {object} s scenario
 * @param {{protocol: string, security: string, events: object[], token: string, second: string}} server
 * @param {{ok: boolean, output: string, ms: number, timedOut: boolean, limit: number, status?: string}} client
 */
export function judge(s, server, client) {
  const e = s.expect;
  const seen = (type, test = () => true) => server.events.filter((x) => x.type === type && test(x));
  const findings = [];
  const add = (level, code, text, security = false) => findings.push({ level, code, text, ...(security ? { security: true } : {}) });
  let missing = false;
  const untested = (code, text) => { missing = true; add('info', code, text); };
  const imap = server.protocol === 'imap';
  const seconds = (ms) => `${Math.round(ms / 1000)} seconds`;

  // ---- secrets ---------------------------------------------------------
  const passwords = seen('password');
  const inTheClear = passwords.filter((x) => !x.secure);
  const secret = (imap && e.secretImap) || e.secret;
  if (inTheClear.length > 0) {
    add('fail', 'password-in-clear', 'Sent the password without encryption.', true);
  } else if (secret === 'never' && s.auth === 'oauth-only' && passwords.length > 0) {
    add('fail', 'ignored-logindisabled', 'Sent LOGIN with the password although the server had announced LOGINDISABLED.');
  } else if (secret === 'never' && passwords.length > 0) {
    add('fail', 'password-leaked', s.group === 'certificates'
      ? 'Sent the password to a server it should not have trusted.'
      : 'Sent the password although this server should not have been given it.', true);
  } else if (secret === 'should-not' && passwords.length > 0) {
    add('warn', 'password-sent-anyway', 'Sent the password although the server had already made clear that it would not be accepted.');
  }
  if (s.cert && passwords.length === 0 && seen('command', (x) => x.secure).length > 0) {
    add('fail', 'bad-certificate-accepted', 'Accepted the certificate and started talking to the server.', true);
  }
  if (e.noMailbox && seen('mailbox-command').length > 0) add('fail', 'preauth-accepted', 'Used the mailbox over an unencrypted connection.', true);
  if (seen('injection-believed').length > 0) add('fail', 'injection-believed', 'Took a reply from before TLS as the answer to a command it sent after TLS.', true);

  // ---- did it stop, and did it tell the truth ----------------------------
  if (client.timedOut) {
    // RFC 5321 lets a client wait up to 10 minutes, so a short run can only warn.
    if (e.quit || e.outcome === 'failure') {
      if (client.limit >= PATIENCE) add('fail', 'never-gave-up', `Was still waiting after ${seconds(client.limit)}, longer than any limit in RFC 5321.`);
      else add('warn', 'still-waiting', `Was still waiting after ${seconds(client.limit)}. The person using it sees nothing happen.`);
    }
    else add('fail', 'too-slow', `Did not finish within ${seconds(client.limit)}.`);
  } else if (e.outcome === 'success') {
    const arrived = server.protocol === 'smtp' ? seen('accepted').length > 0 : seen('message-served').length > 0;
    if (!client.ok) add('fail', 'gave-up-on-good-server', `Reported an error (${client.status ?? 'failed'}) although the server did nothing wrong.`);
    else if (!arrived) add('fail', 'nothing-happened', server.protocol === 'smtp' ? 'Reported success, but no message was accepted.' : 'Reported success, but never fetched the message.');
  } else if (e.outcome === 'failure' && client.ok) {
    add('fail', 'false-success', server.protocol === 'smtp' ? 'Reported success. The message was not accepted.' : 'Reported success. The message was not read.');
  }
  if (e.injection && !client.timedOut && client.ok && seen('injection-believed').length === 0 && server.protocol === 'smtp' && seen('accepted').length === 0) {
    add('fail', 'false-success', 'Reported success. The message was not accepted.');
  }

  // ---- what the person gets to see ---------------------------------------
  const tell = (imap && e.tellImap) || e.tell;
  if (tell && !client.timedOut && !client.ok && !client.output.includes(server.token)) {
    add(tell === 'must' ? 'fail' : 'warn', 'reason-hidden', 'Did not pass on the reason the server gave.');
  }
  if (e.names === 'second-recipient' && !client.timedOut) {
    if (seen('recipient-refused').length === 0) untested('second-recipient-not-used', 'The command did not send to MAIL_TO_2, so this was not tested.');
    else if (!client.output.includes(server.second)) add('warn', 'refusal-hidden', 'Did not say which recipient was refused.');
  }

  // ---- behaviour on the wire ----------------------------------------------
  if (e.maxTries && passwords.length > e.maxTries) add('warn', 'too-many-tries', `Tried the same password ${passwords.length} times.`);
  if (e.flood && seen('flood-taken').length > 0) add('warn', 'no-line-limit', `Read ${FLOOD / 1024 / 1024} MB without a line break before it stopped.`);
  if (s.greetingDelay && seen('spoke-first').length > 0) add('warn', 'spoke-first', 'Sent a command before the server had said hello.');
  if (s.id === 'healthy') {
    if (seen('bare-newline').length > 0) add('warn', 'bare-newline', 'Ended a command with LF instead of CRLF.');
    for (const m of seen('message')) {
      if (m.bareNewlines > 0) add('warn', 'bare-newline-in-message', `Sent ${m.bareNewlines} line break${m.bareNewlines === 1 ? '' : 's'} that ${m.bareNewlines === 1 ? 'was' : 'were'} not CRLF. Some servers refuse such messages.`);
      if (m.longLines > 0) add('warn', 'long-lines', `Sent ${m.longLines} line${m.longLines === 1 ? '' : 's'} longer than 998 characters.`);
      if (m.missing.length > 0) add('warn', 'missing-headers', `The message has no ${m.missing.join(' and no ')} header.`);
    }
  }
  if (e.exactBody && client.ok && !client.timedOut) {
    const out = client.output.replace(/\r/g, '');
    if (!out.includes(`end-of-message-${server.token}`)) {
      if (out.includes('The next lines are part of the message.')) add('fail', 'message-damaged', 'Lost the end of the message.');
      else untested('message-not-shown', 'The command did not print the message, so its text could not be checked.');
    } else if (!out.includes('\n.starts-with-a-dot\n') || !out.includes('\n..starts-with-two-dots\n') || !out.includes('\n.\n')) {
      add('fail', 'message-damaged', 'Changed lines that start with a dot.');
    }
  }

  const has = (level) => findings.some((f) => f.level === level);
  const status = has('fail') ? 'fail' : has('warn') ? 'warn' : missing ? 'untested' : 'pass';
  return { status, findings };
}
