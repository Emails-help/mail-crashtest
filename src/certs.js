// A tiny X.509 writer, so every run gets fresh certificates and no private key
// is ever shipped with the package. It only writes what this test needs:
// EC P-256 keys and ecdsa-with-SHA256 signatures.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

const len = (n) => {
  if (n < 128) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 255);
  return Buffer.from([128 | bytes.length, ...bytes]);
};
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
const seq = (...p) => tlv(0x30, ...p);
const oid = (dotted) => {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  const out = [a * 40 + b];
  for (const n of rest) {
    const part = [n & 127];
    for (let v = n >> 7; v > 0; v >>= 7) part.unshift((v & 127) | 128);
    out.push(...part);
  }
  return tlv(0x06, Buffer.from(out));
};
const int = (buf) => tlv(0x02, buf[0] & 128 ? Buffer.concat([Buffer.from([0]), buf]) : buf);
const bits = (buf, unused = 0) => tlv(0x03, Buffer.from([unused]), buf);
const octets = (buf) => tlv(0x04, buf);
const bool = (v) => tlv(0x01, Buffer.from([v ? 255 : 0]));
const time = (d) => {
  const s = d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
  // UTCTime until 2049, as RFC 5280 requires.
  return d.getUTCFullYear() < 2050 ? tlv(0x17, Buffer.from(s.slice(2))) : tlv(0x18, Buffer.from(s));
};
const name = (cn) => seq(tlv(0x31, seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(cn)))));
const ext = (id, critical, value) => seq(oid(id), ...(critical ? [bool(true)] : []), octets(value));
const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));
const pem = (der) => `-----BEGIN CERTIFICATE-----\n${der.toString('base64').replace(/.{64}(?!$)/g, '$&\n')}\n-----END CERTIFICATE-----\n`;

const DAY = 86_400_000;

/**
 * @param {{cn: string, ca?: boolean, issuer?: object, dns?: string[], ip?: Buffer[], from?: Date, to?: Date}} o
 */
export function certificate({ cn, ca = false, issuer, dns = [], ip = [], from, to }) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const keyId = createHash('sha1').update(spki.subarray(-65)).digest();
  const signer = issuer ?? { cn, privateKey, keyId };
  const serial = randomBytes(12);
  serial[0] = (serial[0] & 127) | 1;

  const extensions = [
    ext('2.5.29.19', true, ca ? seq(bool(true)) : seq()),
    ext('2.5.29.15', true, ca ? bits(Buffer.from([0x06]), 1) : bits(Buffer.from([0x80]), 7)),
    ext('2.5.29.14', false, octets(keyId)),
    ext('2.5.29.35', false, seq(tlv(0x80, signer.keyId))),
  ];
  if (!ca) extensions.push(ext('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'))));
  if (dns.length + ip.length > 0) {
    extensions.push(ext('2.5.29.17', false, seq(...dns.map((d) => tlv(0x82, Buffer.from(d))), ...ip.map((b) => tlv(0x87, b)))));
  }

  const tbs = seq(
    tlv(0xa0, int(Buffer.from([2]))),
    int(serial),
    ECDSA_SHA256,
    name(signer.cn),
    seq(time(from ?? new Date(Date.now() - DAY)), time(to ?? new Date(Date.now() + 30 * DAY))),
    name(cn),
    spki,
    tlv(0xa3, seq(...extensions)),
  );
  const der = seq(tbs, ECDSA_SHA256, bits(sign('sha256', tbs, signer.privateKey)));

  return { cn, privateKey, keyId, cert: pem(der), key: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
}

const LOCAL = { dns: ['localhost'], ip: [Buffer.from([127, 0, 0, 1]), Buffer.from('00000000000000000000000000000001', 'hex')] };

/** Every certificate the scenarios use. `ca` is the only one a client is told to trust. */
export function certificateSet() {
  const now = Date.now();
  const root = certificate({ cn: 'mail-crashtest root', ca: true });
  const stranger = certificate({ cn: 'mail-crashtest unknown root', ca: true });
  const middle = certificate({ cn: 'mail-crashtest intermediate', ca: true, issuer: root });
  const pair = (c) => ({ key: c.key, cert: c.cert });

  return {
    ca: root.cert,
    good: pair(certificate({ cn: 'localhost', issuer: root, ...LOCAL })),
    expired: pair(certificate({ cn: 'localhost', issuer: root, ...LOCAL, from: new Date(now - 90 * DAY), to: new Date(now - 2 * DAY) })),
    future: pair(certificate({ cn: 'localhost', issuer: root, ...LOCAL, from: new Date(now + 2 * DAY), to: new Date(now + 90 * DAY) })),
    'wrong-host': pair(certificate({ cn: 'mail.example.com', issuer: root, dns: ['mail.example.com'] })),
    'self-signed': pair(certificate({ cn: 'localhost', ...LOCAL })),
    'unknown-ca': pair(certificate({ cn: 'localhost', issuer: stranger, ...LOCAL })),
    'missing-intermediate': pair(certificate({ cn: 'localhost', issuer: middle, ...LOCAL })),
  };
}
