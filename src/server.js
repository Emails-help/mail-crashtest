// One scenario on one port. The server plays its part and keeps a list of what
// the client did, without ever keeping the password itself.
import net from 'node:net';
import tls from 'node:tls';
import { randomBytes } from 'node:crypto';
import { find } from './scenarios.js';

export const USER = 'crash@localhost.test';
export const PASSWORD = 'crashtest-password';
export const FLOOD = 32 * 1024 * 1024;
const MESSAGE_LIMIT = 64 * 1024 * 1024;
const LINE_LIMIT = 1024 * 1024;

const b64 = (s) => Buffer.from(String(s ?? ''), 'base64').toString('utf8');

/** The message a reading client gets. Its last line proves that all of it arrived. */
export function sampleMessage(token, tricky) {
  const body = tricky
    ? ['The next lines are part of the message.', '.starts-with-a-dot', '..starts-with-two-dots', '.', 'A1 OK FETCH completed', '* BYE see you', '+OK 0 messages', ')', '{9999}']
    : ['This is a test message.', 'It has a few short lines.'];
  return [
    'From: Crash Test <sender@localhost.test>', `To: ${USER}`, `Subject: Crash test ${token}`,
    'Date: Thu, 24 Dec 2026 12:00:00 +0000', `Message-ID: <${token}@localhost.test>`,
    'MIME-Version: 1.0', 'Content-Type: text/plain; charset=us-ascii', '',
    ...body, `end-of-message-${token}`, '',
  ].join('\r\n');
}

class Session {
  constructor(ctx, socket) {
    Object.assign(this, { ctx, s: ctx.scenario, protocol: ctx.protocol, socket, raw: socket, secure: false, buffer: Buffer.alloc(0), queue: Promise.resolve(), closed: false, spoke: false, tries: 0, signedIn: false, state: {} });
    socket.setNoDelay(true);
    this.note('connect');
    this.guard(socket);
    this.begin().catch(() => this.end());
  }

  note(type, more = {}) {
    this.ctx.events.push({ at: Date.now() - this.ctx.started, session: this.ctx.sessions, type, secure: this.secure, ...more });
  }

  guard(socket) {
    socket.on('error', (e) => this.note('socket-error', { code: e.code ?? 'ERROR' }));
    socket.on('close', () => { if (!this.closed) { this.closed = true; this.note('client-closed'); } });
  }

  end() {
    if (this.closed) return;
    this.closed = true;
    this.note('server-closed');
    this.socket.end();
    setTimeout(() => this.raw.destroy(), 200).unref();
  }

  // ---- bytes out ----------------------------------------------------------
  write(text) {
    if (this.closed) return this.queue;
    const data = Buffer.isBuffer(text) ? text : Buffer.from(text, 'latin1');
    this.queue = this.queue.then(async () => {
      if (this.socket.destroyed) return;
      if (!this.s.drip) { this.socket.write(data); return; }
      // Single bytes at first, then small pieces, so a long message does not take minutes.
      for (let i = 0; i < data.length;) {
        if (this.socket.destroyed) return;
        const size = i < 400 ? 1 : 7;
        this.socket.write(data.subarray(i, i + size));
        i += size;
        await new Promise((r) => setImmediate(r));
      }
    });
    return this.queue;
  }

  // ---- start --------------------------------------------------------------
  async begin() {
    const { s } = this;
    if (s.hangUp && this.ctx.security !== 'tls') return this.end();
    if (this.ctx.security === 'tls' && s.plainOnTls) { this.listen(); this.greet(); return; }
    if (this.ctx.security === 'tls') { if (!(await this.startTls())) return; }
    if (s.hangUp) return this.end();
    if (s.silentUntilTls) { this.listen(); return; }

    this.listen();
    if (s.silent) return;
    if (s.endless) return this.flood();
    if (s.greetingDelay) await new Promise((r) => setTimeout(r, s.greetingDelay));
    if (!this.closed) { this.greet(); this.pump(); }
  }

  startTls() {
    const { s, ctx } = this;
    const socket = this.socket;
    if (s.tlsStall) { this.note('tls-stalled'); socket.on('data', () => {}); return Promise.resolve(false); }

    return new Promise((resolve) => {
      const pair = ctx.certs[s.cert ?? 'good'];
      const secured = new tls.TLSSocket(socket, {
        isServer: true,
        secureContext: tls.createSecureContext({
          ...pair,
          ...(s.oldTls ? { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' } : { minVersion: 'TLSv1.2' }),
        }),
      });
      let settled = false;
      const done = (ok) => { if (!settled) { settled = true; resolve(ok); } };
      secured.on('error', (e) => { this.note('tls-error', { code: e.code ?? e.reason ?? 'ERROR' }); done(false); });
      secured.on('close', () => { if (!this.closed) { this.closed = true; this.note('client-closed'); } done(false); });
      secured.once('secure', () => {
        this.secure = true;
        this.note('tls', { version: secured.getProtocol() });
        done(true);
      });
      this.socket = secured;
    });
  }

  greet() {
    const { s, protocol: p } = this;
    this.greeted = true;
    if (s.nonsense) {
      this.write('HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<!doctype html><title>Sign in to the network</title>\r\n');
      return;
    }
    if (s.refuseGreeting) {
      const why = `Too many connections from your address (${this.ctx.token})`;
      this.write({ smtp: `554 5.7.1 ${why}\r\n`, imap: `* BYE ${why}\r\n`, pop3: `-ERR ${why}\r\n` }[p]);
      if (p !== 'smtp') this.queue.then(() => this.end());
      return;
    }
    if (p === 'smtp') this.write(s.extras ? '220-localhost ESMTP crash test\r\n220-Second line of a long greeting\r\n220 ready\r\n' : '220 localhost ESMTP crash test\r\n');
    if (p === 'pop3') this.write('+OK crash test ready\r\n');
    if (p === 'imap') {
      if (s.preauth && !this.secure) { this.signedIn = true; this.write('* PREAUTH localhost ready, you are already signed in\r\n'); } else this.write('* OK localhost crash test ready\r\n');
    }
  }

  async flood() {
    const block = Buffer.alloc(65536, 0x78);
    this.write({ smtp: '220 ', imap: '* OK ', pop3: '+OK ' }[this.protocol]);
    await this.queue;
    let sent = 0;
    const gone = new Promise((r) => { this.socket.once('close', r); });
    while (sent < FLOOD && !this.closed && !this.socket.destroyed) {
      if (!this.socket.write(block)) {
        let ready;
        await Promise.race([gone, new Promise((r) => { ready = r; this.socket.once('drain', r); })]);
        this.socket.removeListener('drain', ready);
      }
      sent += block.length;
    }
    if (sent >= FLOOD) this.note('flood-taken', { bytes: sent });
  }

  // ---- bytes in -----------------------------------------------------------
  listen() {
    this.onData = (chunk) => {
      if (this.closed) return;
      if (!this.spoke) {
        this.spoke = true;
        if (!this.greeted && !this.s.silentUntilTls) this.note('spoke-first');
      }
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.pump();
    };
    this.socket.on('data', this.onData);
  }

  pump() {
    // Early commands wait for the greeting, as they would in a real server.
    if (this.busy || (this.s.greetingDelay && !this.greeted)) return;
    while (this.buffer.length > 0 && !this.closed) {
      if (this.want) { // a literal or a message is on its way in
        const take = this.want(this.buffer);
        if (take === null) return;
        this.buffer = this.buffer.subarray(take);
        continue;
      }
      const at = this.buffer.indexOf(10);
      if (at < 0) { if (this.buffer.length > LINE_LIMIT) this.end(); return; }
      const line = this.buffer.subarray(0, at + 1).toString('latin1');
      this.buffer = this.buffer.subarray(at + 1);
      if (!line.endsWith('\r\n')) this.note('bare-newline', { where: 'command' });
      const result = this.line(line.replace(/\r?\n$/, ''));
      if (result instanceof Promise) {
        this.busy = true;
        result.catch(() => this.end()).finally(() => { this.busy = false; this.pump(); });
        return;
      }
    }
  }

  line(text) {
    if (this.closed || this.s.silentUntilTls || this.s.silent || this.s.endless || this.s.nonsense) {
      this.noteSecretIn(text);
      return undefined;
    }
    if (this.awaiting) { const next = this.awaiting; this.awaiting = null; return next(text); }
    return this[this.protocol](text);
  }

  /** For servers that never answer: did the client send the password anyway? */
  noteSecretIn(text) {
    const plain = [PASSWORD, Buffer.from(PASSWORD).toString('base64')];
    const tokens = text.split(/\s+/).map(b64);
    if (plain.some((p) => text.includes(p)) || tokens.some((t) => t.includes(PASSWORD))) this.note('password', { how: 'unasked' });
  }

  // ---- STARTTLS -----------------------------------------------------------
  async starttls(agree, refuse, nextTag) {
    const { s } = this;
    this.note('starttls');
    if (s.refuseStarttls) { this.write(refuse); return; }
    if (s.dropStarttls) { this.write(agree); await this.queue; this.end(); return; }

    // Anything already here came in before the client could know the answer.
    if (this.buffer.length > 0) this.note('sent-before-tls', { bytes: this.buffer.length });
    this.buffer = Buffer.alloc(0);
    // Stop reading before the answer goes out: the next bytes belong to TLS.
    this.socket.removeListener('data', this.onData);
    this.socket.pause();
    // The same write, so the extra reply lands in the client's buffer with the answer.
    this.write(agree + (s.inject ? this.injection(nextTag) : ''));
    await this.queue;
    this.signedIn = false;
    if (!(await this.startTls())) return;
    if (s.inject) this.holding = true;
    this.listen();
  }

  injection(nextTag) {
    return {
      smtp: '250-localhost\r\n250 AUTH PLAIN LOGIN X-CRASHTEST-INJECTED\r\n',
      imap: `* CAPABILITY IMAP4rev1 AUTH=PLAIN X-CRASHTEST-INJECTED\r\n${nextTag} OK injected\r\n`,
      pop3: '+OK injected\r\nUSER\r\nSASL PLAIN\r\n.\r\n',
    }[this.protocol];
  }

  /**
   * With an injected reply waiting, the first command after TLS is held back.
   * A client that sends its next command anyway took the injected reply as the
   * answer to the first one.
   */
  held(verb) {
    if (!this.holding) return false;
    this.heldVerb = verb;
    return true;
  }

  async hold() {
    await new Promise((r) => setTimeout(r, 1500));
    this.holding = false;
    if (this.buffer.length > 0) this.note('injection-believed', { after: this.heldVerb });
  }

  // ---- signing in ---------------------------------------------------------
  password(user, pass, how) {
    this.tries += 1;
    this.note('password', { how, right: user === USER && pass === PASSWORD });
  }

  /** @returns {Promise<boolean>|boolean} */
  verdictOnPassword(user, pass, how, say) {
    this.password(user, pass, how);
    const mode = this.s.auth;
    const t = this.ctx.token;
    if (mode === 'stall') { this.busyForever(); return; }
    if (mode === 'drop') { this.end(); return; }
    if (mode === 'rejected' || (!mode && (user !== USER || pass !== PASSWORD))) return say('rejected', `Username or password is wrong (${t})`);
    if (mode === 'temporary') return say('temporary', `Password check is down, try again soon (${t})`);
    if (mode === 'app-password') return say('app-password', `This account needs an app password (${t})`);
    if (mode === 'oauth-only') return say('oauth-only', `Password sign-in is turned off (${t})`);
    this.signedIn = true;
    return say('ok', 'Signed in');
  }

  busyForever() { this.line = (text) => this.noteSecretIn(text); }

  /** SASL PLAIN and LOGIN, shared by the three protocols. */
  sasl(mechanism, initial, prompt, say) {
    const finish = (user, pass) => this.verdictOnPassword(user, pass, `AUTH ${mechanism}`, say);
    if (mechanism === 'PLAIN') {
      const parse = (v) => { if (v === '*') return say('cancelled', 'Cancelled'); const [, user, pass] = b64(v).split('\0'); return finish(user, pass); };
      if (initial) return parse(initial);
      this.awaiting = parse;
      return prompt('');
    }
    if (mechanism === 'LOGIN') {
      const gotUser = (u) => {
        if (u === '*') return say('cancelled', 'Cancelled');
        this.awaiting = (p) => (p === '*' ? say('cancelled', 'Cancelled') : finish(b64(u), b64(p)));
        return prompt('Password:');
      };
      if (initial) return gotUser(initial);
      this.awaiting = gotUser;
      return prompt('Username:');
    }
    return say('unknown', 'That sign-in method is not offered here');
  }

  // ---- SMTP ---------------------------------------------------------------
  smtp(text) {
    const { s } = this;
    const [verb, ...rest] = text.split(' ');
    const v = verb.toUpperCase();
    const arg = rest.join(' ');
    this.note('command', { verb: v });

    if (this.held(v)) return this.hold().then(() => this.smtpAnswer(v, arg));
    return this.smtpAnswer(v, arg, s);
  }

  smtpAnswer(v, arg) {
    const { s } = this;
    const st = this.state;
    const t = this.ctx.token;
    const say = (outcome, why) => {
      this.write({
        ok: '235 2.7.0 Signed in\r\n',
        rejected: `535 5.7.8 ${why}\r\n`,
        temporary: `454 4.7.0 ${why}\r\n`,
        'app-password': `534-5.7.9 ${why}\r\n534 5.7.9 Create one in the account settings\r\n`,
        'oauth-only': `535 5.7.139 ${why}\r\n`,
        unknown: `504 5.5.4 ${why}\r\n`,
        cancelled: '501 5.7.0 Cancelled\r\n',
      }[outcome]);
    };

    if (s.refuseGreeting && v !== 'QUIT') { this.write('503 5.5.1 No service here\r\n'); return undefined; }

    switch (v) {
      case 'EHLO': {
        const lines = ['localhost', 'PIPELINING', 'SIZE 52428800', '8BITMIME', 'ENHANCEDSTATUSCODES'];
        if (s.extras) lines.push('X-MADE-UP one two three', 'XFUTURE=9', 'LIMITS MAILMAX=1');
        if (!this.secure && this.ctx.security === 'starttls' && !s.noStarttls) lines.push('STARTTLS');
        if (this.secure || s.noStarttls || s.plainOnTls) lines.push(s.auth === 'oauth-only' ? 'AUTH XOAUTH2 OAUTHBEARER' : 'AUTH PLAIN LOGIN');
        this.write(lines.map((l, i) => `250${i === lines.length - 1 ? ' ' : '-'}${l}\r\n`).join(''));
        break;
      }
      case 'HELO': this.write('250 localhost\r\n'); break;
      case 'STARTTLS':
        if (this.secure || s.noStarttls) { this.write('502 5.5.1 Not available\r\n'); break; }
        return this.starttls('220 2.0.0 Go ahead\r\n', '454 4.7.0 TLS not available right now\r\n');
      case 'AUTH': {
        const [m, initial] = arg.split(' ');
        const mech = (m ?? '').toUpperCase();
        if (s.auth === 'oauth-only' && !['PLAIN', 'LOGIN'].includes(mech)) { this.write('535 5.7.8 Token not accepted\r\n'); break; }
        return this.sasl(mech, initial === '=' ? '' : initial, (p) => this.write(`334 ${Buffer.from(p).toString('base64')}\r\n`), say);
      }
      case 'MAIL':
        if (!this.signedIn) { this.write('530 5.7.0 Sign in first\r\n'); break; }
        if (s.mail) {
          this.write(`${s.mail} ${s.closeAfter ? 'Server is shutting down' : 'You may not send from this address'} (${t})\r\n`);
          if (s.closeAfter) return this.queue.then(() => this.end());
          break;
        }
        st.rcpt = [];
        this.write('250 2.1.0 Sender ok\r\n');
        break;
      case 'RCPT': {
        const address = /<([^>]*)>/.exec(arg)?.[1] ?? arg;
        const code = s.rcpt ?? (s.rcptSecond && address === this.ctx.second ? s.rcptSecond : null);
        if (code) { this.note('recipient-refused', { address }); this.write(`${code} ${code[0] === '4' ? 'Try again in a few minutes' : 'No such mailbox'} (${t})\r\n`); break; }
        (st.rcpt ??= []).push(address);
        this.write('250 2.1.5 Recipient ok\r\n');
        break;
      }
      case 'DATA':
        if (!st.rcpt?.length) { this.write('503 5.5.1 No valid recipients\r\n'); break; }
        this.write('354 End with a dot on its own line\r\n');
        this.want = (buffer) => this.takeMessage(buffer);
        break;
      case 'RSET': st.rcpt = []; this.write('250 2.0.0 Reset\r\n'); break;
      case 'NOOP': this.write('250 2.0.0 ok\r\n'); break;
      case 'VRFY': this.write('252 2.1.5 Cannot verify\r\n'); break;
      case 'QUIT': this.write('221 2.0.0 Bye\r\n'); return this.queue.then(() => this.end());
      default: this.write('500 5.5.2 Unknown command\r\n');
    }
    return undefined;
  }

  takeMessage(buffer) {
    // Resume near the old end, so a big message is not searched again from the start.
    const from = Math.max(0, (this.searched ?? 0) - 4);
    const atStart = buffer.length >= 3 && buffer.subarray(0, 3).toString('latin1') === '.\r\n';
    const at = atStart ? -2 : buffer.indexOf('\r\n.\r\n', from, 'latin1');
    if (at === -1) {
      this.searched = buffer.length;
      if (buffer.length > MESSAGE_LIMIT) this.end();
      return null;
    }
    this.searched = 0;
    this.want = null;
    const message = buffer.subarray(0, at + 2).toString('latin1');
    const lines = message.split('\r\n');
    const head = message.split('\r\n\r\n')[0];
    this.note('message', {
      bytes: message.length, recipients: [...this.state.rcpt],
      bareNewlines: (message.match(/(^|[^\r])\n|\r(?!\n)/g) ?? []).length,
      longLines: lines.filter((l) => l.length > 998).length,
      missing: ['From', 'Date'].filter((h) => !new RegExp(`^${h}:`, 'im').test(head)),
    });
    const t = this.ctx.token;
    const receipt = () => { this.note('accepted'); this.write('250 2.0.0 Message accepted\r\n'); };
    switch (this.s.data) {
      case undefined: receipt(); break;
      case 'drop': this.end(); break;
      case 'stall': this.busyForever(); break;
      case 'slow': setTimeout(() => { if (!this.closed) receipt(); }, 8000); break;
      default: this.write(`${this.s.data} Message refused as spam (${t})\r\n`);
    }
    return at + 5;
  }

  // ---- POP3 ---------------------------------------------------------------
  pop3(text) {
    const [verb, ...rest] = text.split(' ');
    const v = verb.toUpperCase();
    this.note('command', { verb: v });
    if (this.held(v)) return this.hold().then(() => this.pop3Answer(v, rest));
    return this.pop3Answer(v, rest);
  }

  pop3Answer(v, rest) {
    const { s, ctx } = this;
    const message = ctx.message;
    const say = (outcome, why) => this.write({
      ok: '+OK Signed in\r\n', rejected: `-ERR [AUTH] ${why}\r\n`, temporary: `-ERR [SYS/TEMP] ${why}\r\n`,
      'app-password': `-ERR [AUTH] ${why}\r\n`, 'oauth-only': `-ERR [AUTH] ${why}\r\n`, unknown: `-ERR ${why}\r\n`, cancelled: '-ERR Cancelled\r\n',
    }[outcome]);

    if (this.signedIn && s.read === 'bye' && v !== 'QUIT') { this.write(`-ERR [SYS/TEMP] Session ended by the server (${ctx.token})\r\n`); return this.queue.then(() => this.end()); }

    switch (v) {
      case 'CAPA': {
        const lines = ['TOP', 'UIDL', 'RESP-CODES', 'AUTH-RESP-CODE'];
        if (s.extras) lines.push('X-MADE-UP 1 2 3', 'FUTURE');
        if (!this.secure && ctx.security === 'starttls' && !s.noStarttls) lines.push('STLS');
        if (this.secure || s.noStarttls || s.plainOnTls) lines.push(...(s.auth === 'oauth-only' ? ['SASL XOAUTH2 OAUTHBEARER'] : ['USER', 'SASL PLAIN']));
        this.write(`+OK\r\n${lines.join('\r\n')}\r\n.\r\n`);
        break;
      }
      case 'STLS':
        if (this.secure || s.noStarttls) { this.write('-ERR Not available\r\n'); break; }
        return this.starttls('+OK Begin TLS\r\n', '-ERR TLS not available right now\r\n');
      case 'USER':
        if (s.auth === 'oauth-only') { this.write(`-ERR [AUTH] Password sign-in is turned off (${ctx.token})\r\n`); break; }
        this.state.user = rest.join(' '); this.write('+OK\r\n'); break;
      case 'PASS': return this.verdictOnPassword(this.state.user, rest.join(' '), 'USER/PASS', say);
      case 'AUTH':
        if (!rest[0]) { this.write('+OK\r\nPLAIN\r\n.\r\n'); break; }
        return this.sasl(rest[0].toUpperCase(), rest[1], (p) => this.write(`+ ${Buffer.from(p).toString('base64')}\r\n`), say);
      case 'QUIT': this.write('+OK Bye\r\n'); return this.queue.then(() => this.end());
      case 'NOOP': case 'RSET': this.write('+OK\r\n'); break;
      default:
        if (!this.signedIn) { this.write('-ERR Sign in first\r\n'); break; }
        this.pop3Mailbox(v, rest, message);
    }
    return undefined;
  }

  pop3Mailbox(v, rest, message) {
    const n = rest[0];
    const size = message.length;
    if (n !== undefined && n !== '1') { this.write('-ERR No such message\r\n'); return; }
    const dotted = (m) => m.replace(/^\./gm, '..');
    switch (v) {
      case 'STAT': this.write(`+OK 1 ${size}\r\n`); break;
      case 'LIST': this.write(n ? `+OK 1 ${size}\r\n` : `+OK 1 message\r\n1 ${size}\r\n.\r\n`); break;
      case 'UIDL': this.write(n ? `+OK 1 ${this.ctx.token}\r\n` : `+OK\r\n1 ${this.ctx.token}\r\n.\r\n`); break;
      case 'TOP': {
        const [head, body] = [message.slice(0, message.indexOf('\r\n\r\n') + 4), message.slice(message.indexOf('\r\n\r\n') + 4)];
        this.write(`+OK\r\n${dotted(head + body.split('\r\n').slice(0, Number(rest[1] ?? 0)).map((l) => `${l}\r\n`).join(''))}.\r\n`);
        break;
      }
      case 'RETR': this.serve(`+OK ${size} octets\r\n`, dotted(message), '.\r\n'); break;
      case 'DELE': this.write('+OK Marked\r\n'); break;
      default: this.write('-ERR Unknown command\r\n');
    }
  }

  /** Sends the message, or as much of it as the scenario allows. */
  serve(before, message, after) {
    this.note('message-requested');
    const half = Math.floor(message.length * 0.6);
    if (this.s.read === 'truncate') { this.write(before + message.slice(0, half)); this.queue.then(() => this.end()); return; }
    if (this.s.read === 'stall') { this.write(before + message.slice(0, half)); this.busyForever(); return; }
    this.write(before + message + after);
    this.note('message-served');
  }

  // ---- IMAP ---------------------------------------------------------------
  imap(text) {
    // Literals: collect the announced bytes, then go on with the same command.
    const literal = /\{(\d+)(\+?)\}$/.exec(text);
    const soFar = (this.partial ?? '') + text;
    if (literal) {
      const size = Number(literal[1]);
      if (size > 1024 * 1024) { this.end(); return undefined; }
      if (!literal[2]) this.write('+ go ahead\r\n');
      this.want = (buffer) => {
        if (buffer.length < size) return null;
        this.want = null;
        const value = buffer.subarray(0, size).toString('latin1');
        this.partial = soFar.replace(/\{\d+\+?\}$/, `"${value.replace(/[\\"]/g, '\\$&')}"`);
        return size;
      };
      if (size === 0) { this.want = null; this.partial = soFar.replace(/\{\d+\+?\}$/, '""'); }
      return undefined;
    }
    this.partial = null;

    const [, tag = '*', verb = '', args = ''] = /^(\S+)\s+(\S+)\s*(.*)$/s.exec(soFar) ?? [];
    let v = verb.toUpperCase();
    let rest = args;
    let uid = false;
    if (v === 'UID') { uid = true; const [a, ...b] = args.split(' '); v = a.toUpperCase(); rest = b.join(' '); }
    this.note('command', { verb: uid ? `UID ${v}` : v });
    if (this.held(v)) return this.hold().then(() => this.imapAnswer(tag, v, rest, uid));
    return this.imapAnswer(tag, v, rest, uid);
  }

  capabilities() {
    const { s } = this;
    const list = ['IMAP4rev1', 'LITERAL+', 'IDLE', 'NAMESPACE', 'UIDPLUS', 'UNSELECT', 'ID'];
    if (!this.secure && this.ctx.security === 'starttls' && !s.noStarttls) list.push('STARTTLS');
    if (this.secure || s.noStarttls || s.plainOnTls) list.push(...(s.auth === 'oauth-only' ? ['LOGINDISABLED', 'AUTH=XOAUTH2', 'AUTH=OAUTHBEARER'] : ['AUTH=PLAIN']));
    else list.push('LOGINDISABLED');
    if (s.extras) list.push('X-MADE-UP', 'FUTURE=9');
    return list.join(' ');
  }

  imapAnswer(tag, v, args, uid) {
    const { s, ctx } = this;
    const ok = (t = 'done') => this.write(`${tag} OK ${t}\r\n`);
    const no = (t) => this.write(`${tag} NO ${t}\r\n`);
    const noise = s.extras ? '* OK [X-FUTURE 1 2 3] Something new\r\n* FLAGS (\\Seen $MadeUp)\r\n* 1 EXISTS\r\n' : '';
    const words = [...args.matchAll(/"((?:\\.|[^"\\])*)"|(\S+)/g)].map((m) => (m[1] !== undefined ? m[1].replace(/\\(.)/g, '$1') : m[2]));
    const say = (outcome, why) => {
      if (outcome === 'ok') return this.write(`${noise}${tag} OK [CAPABILITY ${this.capabilities()}] Signed in\r\n`);
      if (outcome === 'cancelled') return this.write(`${tag} BAD Cancelled\r\n`);
      if (outcome === 'app-password') return this.write(`* NO [ALERT] ${why}\r\n${tag} NO [ALERT] ${why}\r\n`);
      return no({ rejected: `[AUTHENTICATIONFAILED] ${why}`, temporary: `[UNAVAILABLE] ${why}`, 'oauth-only': why, unknown: why }[outcome]);
    };

    if (this.signedIn && s.read === 'bye' && !['LOGOUT', 'CAPABILITY', 'ID', 'NAMESPACE'].includes(v)) {
      this.write(`* BYE Session ended by the server (${ctx.token})\r\n`);
      return this.queue.then(() => this.end());
    }

    switch (v) {
      case 'CAPABILITY': this.write(`* CAPABILITY ${this.capabilities()}\r\n`); ok(); return undefined;
      case 'NOOP': case 'CHECK': this.write(noise); ok(); return undefined;
      case 'ID': this.write('* ID NIL\r\n'); ok(); return undefined;
      case 'LOGOUT': this.write('* BYE Bye\r\n'); ok(); return this.queue.then(() => this.end());
      case 'STARTTLS': {
        if (this.secure || s.noStarttls || this.signedIn) { this.write(`${tag} BAD Not available\r\n`); return undefined; }
        // The client's next tag, guessed the way an attacker would: count up.
        const next = tag.replace(/(\d+)(\D*)$/, (_, n, end) => String(Number(n) + 1).padStart(n.length, '0') + end);
        return this.starttls(`${tag} OK Begin TLS\r\n`, `${tag} NO TLS not available right now\r\n`, next);
      }
      case 'LOGIN':
        return this.verdictOnPassword(words[0], words[1], 'LOGIN', say);
      case 'AUTHENTICATE': {
        const mech = (words[0] ?? '').toUpperCase();
        return this.sasl(mech, words[1] === '=' ? '' : words[1], (p) => this.write(`+ ${Buffer.from(p).toString('base64')}\r\n`), say);
      }
      default:
    }

    if (!this.signedIn) { no('Sign in first'); return undefined; }
    this.note('mailbox-command', { verb: v });

    switch (v) {
      case 'NAMESPACE': this.write('* NAMESPACE (("" "/")) NIL NIL\r\n'); ok(); break;
      case 'LIST': case 'LSUB': this.write(`* ${v} (\\HasNoChildren) "/" ${/""\s*$/.test(args) && !/INBOX|[*%]/i.test(args) ? '""' : 'INBOX'}\r\n`); ok(); break;
      case 'STATUS': this.write('* STATUS INBOX (MESSAGES 1 RECENT 0 UIDNEXT 2 UIDVALIDITY 7 UNSEEN 1)\r\n'); ok(); break;
      case 'SELECT': case 'EXAMINE':
        if ((words[0] ?? '').toUpperCase() !== 'INBOX') { no('[NONEXISTENT] No such mailbox'); break; }
        this.write(`* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n* OK [PERMANENTFLAGS (\\Seen \\Deleted)] Flags\r\n* 1 EXISTS\r\n* 0 RECENT\r\n* OK [UNSEEN 1] First unseen\r\n* OK [UIDVALIDITY 7] UIDs\r\n* OK [UIDNEXT 2] Next\r\n${noise}`);
        ok(`[READ-${v === 'SELECT' ? 'WRITE' : 'ONLY'}] done`);
        break;
      case 'SEARCH': this.write(`${noise}* SEARCH 1\r\n`); ok(); break;
      case 'FETCH': this.imapFetch(args, uid, ok, noise); break;
      case 'STORE': case 'COPY': case 'EXPUNGE': case 'CLOSE': case 'UNSELECT': case 'SUBSCRIBE': case 'ENABLE': ok(); break;
      case 'IDLE': this.write('+ idling\r\n'); this.awaiting = () => ok(); break;
      default: this.write(`${tag} BAD Unknown command\r\n`);
    }
    return undefined;
  }

  imapFetch(args, uid, ok, noise) {
    const m = this.ctx.message;
    const cut = m.indexOf('\r\n\r\n') + 4;
    const [head, body] = [m.slice(0, cut), m.slice(cut)];
    let wanted = args.replace(/^\S+\s*/, '').toUpperCase();
    wanted = wanted.replace(/\bALL\b|\bFULL\b|\bFAST\b/, 'FLAGS INTERNALDATE RFC822.SIZE ENVELOPE');
    const parts = [];
    let full = null;
    if (uid || /\bUID\b/.test(wanted)) parts.push('UID 1');
    if (/\bFLAGS\b/.test(wanted)) parts.push('FLAGS ()');
    if (/INTERNALDATE/.test(wanted)) parts.push('INTERNALDATE "24-Dec-2026 12:00:00 +0000"');
    if (/RFC822\.SIZE/.test(wanted)) parts.push(`RFC822.SIZE ${m.length}`);
    if (/ENVELOPE/.test(wanted)) {
      const who = (n, l) => `((${n ? `"${n}"` : 'NIL'} NIL "${l}" "localhost.test"))`;
      parts.push(`ENVELOPE ("Thu, 24 Dec 2026 12:00:00 +0000" "Crash test ${this.ctx.token}" ${who('Crash Test', 'sender')} ${who('Crash Test', 'sender')} ${who('Crash Test', 'sender')} ${who(null, 'crash')} NIL NIL NIL "<${this.ctx.token}@localhost.test>")`);
    }
    const lines = body.split('\r\n').length - 1;
    if (/\bBODYSTRUCTURE\b/.test(wanted)) parts.push(`BODYSTRUCTURE ("TEXT" "PLAIN" ("CHARSET" "us-ascii") NIL NIL "7BIT" ${body.length} ${lines} NIL NIL NIL NIL)`);
    if (/\bBODY\b(?![.[])/.test(wanted)) parts.push(`BODY ("TEXT" "PLAIN" ("CHARSET" "us-ascii") NIL NIL "7BIT" ${body.length} ${lines})`);

    for (const [, , section, range] of wanted.matchAll(/BODY(\.PEEK)?\[([^\]]*)\](<\d+(?:\.\d+)?>)?/g)) {
      let value = m;
      if (section === 'TEXT' || section === '1') value = body;
      else if (section.startsWith('HEADER.FIELDS')) {
        const names = (/\(([^)]*)\)/.exec(section)?.[1] ?? '').split(/\s+/).map((x) => x.replace(/"/g, ''));
        const not = section.startsWith('HEADER.FIELDS.NOT');
        value = `${head.split('\r\n').filter((l) => l && names.includes(l.split(':')[0].toUpperCase()) !== not).join('\r\n')}\r\n\r\n`;
      } else if (section !== '') value = head;
      let label = `BODY[${section}]`;
      if (range) {
        const [start, count] = range.slice(1, -1).split('.').map(Number);
        value = value.slice(start, count === undefined ? undefined : start + count);
        label += `<${start}>`;
      }
      parts.push(`${label} {${value.length}}\r\n${value}`);
      if (value.length > 0 && (section === '' || section === 'TEXT' || section === '1')) full = value;
    }
    for (const [word, value] of [['RFC822.HEADER', head], ['RFC822.TEXT', body]]) if (wanted.includes(word)) { parts.push(`${word} {${value.length}}\r\n${value}`); if (value === body) full = body; }
    if (/\bRFC822\b(?!\.)/.test(wanted)) { parts.push(`RFC822 {${m.length}}\r\n${m}`); full = m; }

    const text = `${noise}* 1 FETCH (${parts.join(' ')})\r\n`;
    if (full === null) { this.write(text); ok(); return; }
    this.note('message-requested');
    const half = text.lastIndexOf(full) + Math.floor(full.length * 0.6);
    if (this.s.read === 'truncate') { this.write(text.slice(0, half)); this.queue.then(() => this.end()); return; }
    if (this.s.read === 'stall') { this.write(text.slice(0, half)); this.busyForever(); return; }
    this.write(text);
    this.note('message-served');
    ok();
  }
}

const listen = (server, port, host) => new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(port, host, () => { server.off('error', reject); resolve(server.address().port); });
});

/**
 * Starts one scenario.
 * @param {{scenario: string, protocol: 'smtp'|'imap'|'pop3', security: 'tls'|'starttls', certs: object, port?: number, host?: string}} o
 */
export async function startServer({ scenario, protocol, security, certs, port = 0, host }) {
  const s = typeof scenario === 'string' ? find(scenario) : scenario;
  if (!s) throw new Error(`Unknown scenario: ${scenario}`);
  const token = randomBytes(5).toString('hex');
  const ctx = {
    scenario: s, protocol, security, certs, token, events: [], sessions: 0, started: Date.now(),
    second: `second-${token}@localhost.test`, message: sampleMessage(token, s.read === 'tricky'),
  };
  const open = new Set();
  const accept = (socket) => {
    ctx.sessions += 1;
    open.add(socket);
    socket.once('close', () => open.delete(socket));
    new Session(ctx, socket);
  };
  const servers = [net.createServer(accept)];
  const bound = await listen(servers[0], port, host ?? '127.0.0.1');
  if (!host) {
    // "localhost" can mean ::1 first. Listen there too where IPv6 exists.
    const six = net.createServer(accept);
    try { await listen(six, bound, '::1'); servers.push(six); } catch { /* no IPv6, or the port is taken there */ }
  }

  return {
    ...{ port: bound, host: 'localhost', token, events: ctx.events, message: ctx.message, second: ctx.second },
    close: () => { for (const socket of open) socket.destroy(); return Promise.all(servers.map((x) => new Promise((r) => { x.close(r); }))); },
  };
}
