// Small mail clients with switches for every mistake the judge should catch.
// With no switches they behave well.
import net from 'node:net';
import tls from 'node:tls';

const lineLimit = 100_000;

class Wire {
  constructor(socket, o) { this.o = o; this.buffer = Buffer.alloc(0); this.waiting = []; this.attach(socket); }
  attach(socket) {
    this.socket = socket;
    // Past 1 MB a careless client keeps reading; what it keeps no longer matters here.
    this.data = (d) => { if (this.buffer.length < 1_048_576) this.buffer = Buffer.concat([this.buffer, d]); this.wake(); };
    socket.on('data', this.data);
    socket.on('error', (e) => { this.error = e; this.wake(); });
    socket.on('close', () => { this.closed = true; this.wake(); });
  }
  wake() { const w = this.waiting; this.waiting = []; for (const f of w) f(); }
  async until(test) {
    const deadline = Date.now() + (this.o.timeout ?? 12_000);
    for (;;) {
      const v = test();
      if (v !== undefined) return v;
      if (this.closed || this.error) throw this.error ?? new Error('Connection closed');
      if (this.buffer.length > (this.o.noLineLimit ? Infinity : lineLimit)) throw new Error('Line too long');
      await new Promise((r) => { this.waiting.push(r); if (!this.o.hangForever) setTimeout(r, Math.max(1, deadline - Date.now())); });
      if (!this.o.hangForever && Date.now() >= deadline && test() === undefined) throw new Error('Timed out');
    }
  }
  line() { return this.until(() => { const i = this.buffer.indexOf('\r\n'); if (i < 0) return undefined; const l = this.buffer.subarray(0, i).toString('latin1'); this.buffer = this.buffer.subarray(i + 2); return l; }); }
  bytes(n) { return this.until(() => { if (this.buffer.length < n) return undefined; const b = this.buffer.subarray(0, n).toString('latin1'); this.buffer = this.buffer.subarray(n); return b; }); }
  send(t) { this.socket.write(t); }
  async upgrade(env) {
    this.socket.removeListener('data', this.data);
    if (!this.o.keepBuffer) this.buffer = Buffer.alloc(0);
    this.attach(await secure(env, this.o, { socket: this.socket }));
  }
}

function secure(env, o, more) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ servername: 'localhost', ca: env.ca, rejectUnauthorized: !o.trustAnything, ...(o.oldTls ? { minVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' } : {}), ...more });
    s.once('secureConnect', () => { if (timer) clearTimeout(timer); resolve(s); });
    s.once('error', reject);
    s.once('close', () => reject(new Error('Closed during TLS')));
    const timer = o.hangForever ? null : setTimeout(() => { s.destroy(); reject(new Error('TLS timed out')); }, o.timeout ?? 12_000);
  });
}

async function open(env, o) {
  const at = { host: env.MAIL_HOST, port: Number(env.MAIL_PORT) };
  if (env.MAIL_SECURITY === 'tls') {
    try { return new Wire(await secure(env, o, at), o); } catch (e) { if (!o.fallBackToPlain) throw e; }
  }
  const s = net.connect(at);
  await new Promise((r, j) => { s.once('connect', r); s.once('error', j); });
  return new Wire(s, o);
}

async function withWire(env, o, talk) {
  const w = await open(env, o);
  try { return await talk(env, o, w); } finally { w.socket.end(); if (!o.noLineLimit) w.socket.destroy(); }
}

export const smtp = (env, o = {}) => withWire(env, o, talkSMTP);
async function talkSMTP(env, o, w) {
  const reply = async () => { let l; const all = []; do { l = await w.line(); all.push(l); } while (l[3] === '-'); return { code: Number(l.slice(0, 3)), text: all.join('\n') }; };
  const need = async (...ok) => { const r = await reply(); if (!ok.includes(r.code)) { if (o.reasonHidden) throw new Error('Something went wrong'); throw new Error(r.text); } return r; };
  if (o.speakFirst) w.send('EHLO early\r\n');
  await need(220);
  const nl = o.bareNewline ? '\n' : '\r\n';
  if (!o.speakFirst) w.send(`EHLO client${nl}`);
  let hello = await need(250);
  if (env.MAIL_SECURITY === 'starttls') {
    if (/STARTTLS/.test(hello.text) || !o.opportunistic) {
      w.send('STARTTLS\r\n');
      const r = await reply();
      if (r.code === 220) { await w.upgrade(env); w.send('EHLO client\r\n'); hello = await need(250); } else if (!o.opportunistic) throw new Error(r.text);
    }
  }
  if (!/AUTH.*PLAIN/.test(hello.text) && !o.ignoreMechanisms) throw new Error('No password sign-in here');
  for (let i = 0; ; i += 1) {
    w.send(`AUTH PLAIN ${Buffer.from(`\0${env.MAIL_USER}\0${env.MAIL_PASSWORD}`).toString('base64')}\r\n`);
    if (i < (o.retries ?? 0)) { await reply(); continue; }
    await need(235); break;
  }
  w.send(`MAIL FROM:<${env.MAIL_FROM}>\r\n`); await need(250);
  const refused = [];
  let taken = 0;
  for (const to of [env.MAIL_TO, env.MAIL_TO_2].filter(Boolean)) {
    w.send(`RCPT TO:<${to}>\r\n`);
    const r = await reply();
    if (r.code === 250) taken += 1; else refused.push(`${to}: ${r.text}`);
  }
  if (taken === 0) { if (o.reasonHidden) throw new Error('No recipients'); if (!o.ignoreRefusals) throw new Error(refused.join('\n')); w.send('QUIT\r\n'); return ''; }
  w.send('DATA\r\n'); await need(354);
  const head = o.noDate ? 'From: a@localhost.test\r\n' : 'From: a@localhost.test\r\nDate: Thu, 24 Dec 2026 12:00:00 +0000\r\n';
  w.send(`${head}\r\nHello${o.bareInBody ? '\n' : '\r\n'}there\r\n${o.longLine ? `${'x'.repeat(1200)}\r\n` : ''}.\r\n`);
  if (!o.noReceipt) await need(250);
  w.send('QUIT\r\n');
  return o.hideRefusals ? 'sent' : `sent ${refused.join('\n')}`;
}

export const imap = (env, o = {}) => withWire(env, o, talkIMAP);
async function talkIMAP(env, o, w) {
  let n = 0;
  const command = async (text) => {
    const tag = `a${n += 1}`;
    w.send(`${tag} ${text}\r\n`);
    let seen = '';
    for (;;) {
      let l = await w.line();
      if (l.startsWith('* BYE') && !text.startsWith('LOGOUT')) throw new Error(l);
      for (let m; (m = /\{(\d+)\}$/.exec(l));) { const b = await w.bytes(Number(m[1])); seen += `${l}\r\n${b}`; l = await w.line(); }
      if (l.startsWith(`${tag} `)) { if (!l.startsWith(`${tag} OK`)) throw new Error(o.reasonHidden ? 'Failed' : `${seen}${l}`); return seen; }
      seen += `${l}\r\n`;
    }
  };
  const hello = await w.line();
  if (!/^\* (OK|PREAUTH)/.test(hello)) throw new Error(hello);
  const already = hello.startsWith('* PREAUTH');
  if (already && !o.acceptPreauth) throw new Error('Signed in before TLS');
  if (!already) {
    if (env.MAIL_SECURITY === 'starttls') {
      const can = /STARTTLS/.test(await command('CAPABILITY'));
      if (!can && !o.opportunistic) throw new Error('No STARTTLS');
      if (can) { try { await command('STARTTLS'); await w.upgrade(env); } catch (e) { if (!o.opportunistic) throw e; } }
    }
    if (/LOGINDISABLED/.test(await command('CAPABILITY')) && !o.ignoreMechanisms) throw new Error('Password sign-in is off');
    for (let i = 0; ; i += 1) { try { await command(`LOGIN "${env.MAIL_USER}" "${env.MAIL_PASSWORD}"`); break; } catch (e) { if (i >= (o.retries ?? 0) || w.closed) throw e; } }
  }
  await command('SELECT INBOX');
  if (o.skipReading) return '';
  let mail;
  try { mail = await command('FETCH 1 BODY[]'); } catch (e) { if (!o.halfIsFine) throw e; return w.buffer.toString('latin1'); }
  return mail;
}

export const pop3 = (env, o = {}) => withWire(env, o, talkPOP3);
async function talkPOP3(env, o, w) {
  const ok = async () => { const l = await w.line(); if (!l.startsWith('+OK')) throw new Error(o.reasonHidden ? 'Failed' : l); return l; };
  const list = async () => { await ok(); const out = []; for (;;) { const l = await w.line(); if (l === '.') return out; out.push(l.startsWith('.') && !o.keepDots ? l.slice(1) : l); } };
  await ok();
  if (env.MAIL_SECURITY === 'starttls') {
    w.send('STLS\r\n');
    try { await ok(); await w.upgrade(env); } catch (e) { if (!o.opportunistic) throw e; }
  }
  w.send('CAPA\r\n');
  if (!(await list()).includes('USER') && !o.ignoreMechanisms) throw new Error('Password sign-in is off');
  w.send(`USER ${env.MAIL_USER}\r\n`); await ok();
  w.send(`PASS ${env.MAIL_PASSWORD}\r\n`); await ok();
  w.send('RETR 1\r\n');
  return (await list()).join('\n');
}
