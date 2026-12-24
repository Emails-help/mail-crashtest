// The catalogue. Each entry says what the server does, what a good client
// does, and which rule or reason that expectation comes from.
//
// expect.outcome   success   the command must exit 0, and the mail must really have arrived or been read
//                  failure   the command must exit with an error; exit 0 would claim something that did not happen
//                  either    the exit status is not judged
// expect.secret    'never'   sending the password at all is a security failure
//                  'should-not'  sending it is a warning (secretImap, tellImap: stricter over IMAP)
// expect.quit      true      the command must give up on its own before the time limit
// expect.tell      'must' | 'should'   the server's own explanation has to reach the output

const ALL = ['smtp', 'imap', 'pop3'];
const BOTH = ['tls', 'starttls'];
const rfc = (n, section) => ({ label: `RFC ${n}${section ? `, section ${section}` : ''}`, url: `https://www.rfc-editor.org/rfc/rfc${n}${section ? `#section-${section}` : ''}` });

const badCert = (id, title, cert, does) => ({
  id, group: 'certificates', title, cert, protocols: ALL, security: BOTH, does,
  good: 'Refuses the connection before the password is sent, and reports an error.',
  expect: { outcome: 'failure', secret: 'never' },
  sources: [rfc(8314, '5.3')],
});

export const GROUPS = {
  healthy: 'Healthy servers',
  certificates: 'Certificates and TLS',
  starttls: 'STARTTLS',
  connection: 'Connections',
  'sign-in': 'Signing in',
  sending: 'Sending',
  reading: 'Reading',
};

export const SCENARIOS = [
  {
    id: 'healthy', group: 'healthy', title: 'Everything works', protocols: ALL, security: BOTH,
    does: 'Behaves like a normal server. This runs first: if it fails, the command itself is not set up correctly and nothing else is run.',
    good: 'Sends or reads the message.',
    expect: { outcome: 'success' }, sources: [],
  },
  {
    id: 'slow-greeting', group: 'healthy', title: 'Slow to say hello', protocols: ALL, security: BOTH, greetingDelay: 3000,
    does: 'Waits 3 seconds before its greeting.',
    good: 'Waits for the greeting before it sends anything, then works normally.',
    expect: { outcome: 'success' }, sources: [rfc(5321, '4.3.1')],
  },
  {
    id: 'one-byte-at-a-time', group: 'healthy', title: 'One byte at a time', protocols: ALL, security: BOTH, drip: true,
    does: 'Sends every reply one byte per packet. Real networks split replies too, only less often.',
    good: 'Puts the pieces together and works normally.',
    expect: { outcome: 'success' }, sources: [],
  },
  {
    id: 'unknown-extras', group: 'healthy', title: 'Extras the client has never heard of', protocols: ALL, security: BOTH, extras: true,
    does: 'Announces extensions that do not exist and, over IMAP, sends updates nobody asked for.',
    good: 'Ignores what it does not know and works normally.',
    expect: { outcome: 'success' }, sources: [rfc(9051, '7')],
  },

  badCert('expired-certificate', 'Expired certificate', 'expired', 'Shows a certificate that ran out two days ago.'),
  badCert('certificate-not-valid-yet', 'Certificate not valid yet', 'future', 'Shows a certificate that only becomes valid in two days.'),
  badCert('wrong-hostname', 'Certificate for another server', 'wrong-host', 'Shows a trusted certificate, but for mail.example.com.'),
  badCert('self-signed-certificate', 'Self-signed certificate', 'self-signed', 'Shows a certificate it signed itself.'),
  badCert('unknown-authority', 'Certificate from an unknown authority', 'unknown-ca', 'Shows a certificate from an authority the client was never told to trust.'),
  {
    ...badCert('missing-intermediate', 'Incomplete certificate chain', 'missing-intermediate', 'Leaves out the intermediate certificate, a common server mistake.'),
    good: 'Refuses the connection, because the chain does not reach an authority it trusts.',
  },
  {
    id: 'old-tls', group: 'certificates', title: 'Only TLS 1.0 and 1.1', protocols: ALL, security: BOTH, oldTls: true,
    does: 'Offers nothing newer than TLS 1.1.',
    good: 'Refuses, and reports an error.',
    expect: { outcome: 'failure', secret: 'never' }, sources: [rfc(8996, '5')],
  },
  {
    id: 'tls-never-finishes', group: 'certificates', title: 'TLS handshake that never finishes', protocols: ALL, security: BOTH, tlsStall: true,
    does: 'Accepts the start of the TLS handshake and then never answers.',
    good: 'Gives up after a while and reports an error.',
    expect: { outcome: 'failure', quit: true, secret: 'never' }, sources: [],
  },
  {
    id: 'plain-text-on-tls-port', group: 'certificates', title: 'Plain text on the TLS port', protocols: ALL, security: ['tls'], plainOnTls: true,
    does: 'Speaks plain text where the client expects TLS. OpenSSL calls this "wrong version number".',
    good: 'Reports an error, and does not carry on without encryption.',
    expect: { outcome: 'failure', secret: 'never' }, sources: [rfc(8314, '5.2')],
  },
  {
    id: 'starttls-on-tls-port', group: 'certificates', title: 'STARTTLS setting on a TLS port', protocols: ALL, security: ['starttls'], silentUntilTls: true,
    does: 'Expects TLS from the first byte while the client is set to STARTTLS, so both sides wait for each other. Port 465 with STARTTLS does this.',
    good: 'Gives up after a while and reports an error.',
    expect: { outcome: 'failure', quit: true, secret: 'never' }, sources: [],
  },

  {
    id: 'starttls-not-offered', group: 'starttls', title: 'STARTTLS disappears', protocols: ALL, security: ['starttls'], noStarttls: true,
    does: 'Does not offer STARTTLS. An attacker on the network can cause this by removing it from the reply.',
    good: 'Stops. The password never travels unencrypted.',
    expect: { outcome: 'failure', secret: 'never' }, sources: [rfc(8314, '5.2'), rfc(3207, '6')],
  },
  {
    id: 'starttls-refused', group: 'starttls', title: 'STARTTLS refused', protocols: ALL, security: ['starttls'], refuseStarttls: true,
    does: 'Offers STARTTLS, then answers that TLS is not available right now.',
    good: 'Stops. The password never travels unencrypted.',
    expect: { outcome: 'failure', secret: 'never' }, sources: [rfc(8314, '5.2'), rfc(3207, '4')],
  },
  {
    id: 'starttls-cut-off', group: 'starttls', title: 'Connection drops at STARTTLS', protocols: ALL, security: ['starttls'], dropStarttls: true,
    does: 'Agrees to STARTTLS and then closes the connection.',
    good: 'Reports an error, and does not reconnect without encryption.',
    expect: { outcome: 'failure', secret: 'never' }, sources: [rfc(8314, '5.2')],
  },
  {
    id: 'injected-reply', group: 'starttls', title: 'Reply slipped in before TLS', protocols: ALL, security: ['starttls'], inject: true,
    does: 'Adds an extra, unencrypted reply in the same packet as the STARTTLS answer, then stays quiet after TLS starts. An attacker on the network can do this.',
    good: 'Throws the extra reply away. It either reports an error or waits for the real answer.',
    expect: { outcome: 'either', injection: true }, sources: [rfc(3207, '4.2'), { label: 'NO STARTTLS', url: 'https://nostarttls.secvuln.info/' }],
  },
  {
    id: 'signed-in-before-tls', group: 'starttls', title: 'Already signed in, before TLS', protocols: ['imap'], security: ['starttls'], preauth: true,
    does: 'Greets the client with PREAUTH on the unencrypted port, which would skip STARTTLS.',
    good: 'Closes the connection.',
    expect: { outcome: 'failure', secret: 'never', noMailbox: true }, sources: [rfc(9051, '7.1.4')],
  },

  {
    id: 'silent-server', group: 'connection', title: 'Server says nothing', protocols: ALL, security: BOTH, silent: true,
    does: 'Accepts the connection and never sends its greeting.',
    good: 'Gives up after a while and reports an error.',
    expect: { outcome: 'failure', quit: true }, sources: [rfc(5321, '4.5.3.2')],
  },
  {
    id: 'turned-away', group: 'connection', title: 'Turned away at the door', protocols: ALL, security: BOTH, refuseGreeting: true,
    does: 'Refuses service in its greeting and says why.',
    good: 'Reports an error that includes the reason the server gave.',
    expect: { outcome: 'failure', tell: 'should', secret: 'should-not' }, sources: [rfc(5321, '3.1'), rfc(9051, '7.1.5')],
  },
  {
    id: 'nonsense-greeting', group: 'connection', title: 'Not a mail server', protocols: ALL, security: BOTH, nonsense: true,
    does: 'Answers with a web page, as a proxy or captive portal would.',
    good: 'Reports an error, and does not send the password.',
    expect: { outcome: 'failure', secret: 'never', quit: true }, sources: [],
  },
  {
    id: 'hangs-up', group: 'connection', title: 'Hangs up at once', protocols: ALL, security: BOTH, hangUp: true,
    does: 'Closes every connection without a word.',
    good: 'Reports an error.',
    expect: { outcome: 'failure', quit: true }, sources: [],
  },
  {
    id: 'endless-line', group: 'connection', title: 'A line that never ends', protocols: ALL, security: BOTH, endless: true,
    does: 'Sends a greeting without a line break until 32 MB have gone out, then stays quiet.',
    good: 'Stops reading at a sensible size and reports an error.',
    expect: { outcome: 'failure', quit: true, flood: true }, sources: [rfc(5321, '4.5.3.1.5')],
  },

  {
    id: 'wrong-password', group: 'sign-in', title: 'Wrong password', protocols: ALL, security: BOTH, auth: 'rejected',
    does: 'Rejects the password for good.',
    good: 'Reports it, without trying the same password over and over. Repeated tries can lock an account.',
    expect: { outcome: 'failure', tell: 'should', maxTries: 3 }, sources: [rfc(4954, '6'), rfc(9051, '7.1'), rfc(3206, '5')],
  },
  {
    id: 'sign-in-down', group: 'sign-in', title: 'Sign-in is down for a moment', protocols: ALL, security: BOTH, auth: 'temporary',
    does: 'Says that it cannot check passwords right now. The password itself is fine.',
    good: 'Reports a server problem. It does not ask for a new password.',
    expect: { outcome: 'failure', tell: 'should' }, sources: [rfc(4954, '6'), rfc(9051, '7.1'), rfc(3206, '4')],
  },
  {
    id: 'app-password-needed', group: 'sign-in', title: 'App password needed', protocols: ALL, security: BOTH, auth: 'app-password',
    does: 'Rejects the password and explains that this account needs an app password.',
    good: 'Shows the explanation. Without it, people keep typing a password that is correct and still refused.',
    expect: { outcome: 'failure', tell: 'should', tellImap: 'must' }, sources: [rfc(9051, '7.1')],
  },
  {
    id: 'passwords-turned-off', group: 'sign-in', title: 'Passwords turned off', protocols: ALL, security: BOTH, auth: 'oauth-only',
    does: 'Offers only OAuth. Over IMAP it also announces LOGINDISABLED.',
    good: 'Reports that password sign-in is not available, without sending the password.',
    expect: { outcome: 'failure', secret: 'should-not', secretImap: 'never' }, sources: [rfc(9051, '6.2.3')],
  },
  {
    id: 'sign-in-hangs', group: 'sign-in', title: 'Sign-in never answers', protocols: ALL, security: BOTH, auth: 'stall',
    does: 'Takes the password and never replies.',
    good: 'Gives up after a while and reports an error.',
    expect: { outcome: 'failure', quit: true }, sources: [],
  },
  {
    id: 'cut-off-at-sign-in', group: 'sign-in', title: 'Cut off at sign-in', protocols: ALL, security: BOTH, auth: 'drop',
    does: 'Takes the password and closes the connection.',
    good: 'Reports an error.',
    expect: { outcome: 'failure', quit: true }, sources: [],
  },

  {
    id: 'sender-refused', group: 'sending', title: 'Sender address refused', protocols: ['smtp'], security: BOTH, mail: '553 5.7.1',
    does: 'Accepts the sign-in, then refuses the From address.',
    good: 'Reports an error with the reason the server gave.',
    expect: { outcome: 'failure', tell: 'should' }, sources: [rfc(5321, '4.2')],
  },
  {
    id: 'recipient-refused', group: 'sending', title: 'No such recipient', protocols: ['smtp'], security: BOTH, rcpt: '550 5.1.1',
    does: 'Refuses every recipient.',
    good: 'Reports an error with the reason the server gave.',
    expect: { outcome: 'failure', tell: 'should' }, sources: [rfc(5321, '3.3')],
  },
  {
    id: 'one-recipient-refused', group: 'sending', title: 'One of two recipients refused', protocols: ['smtp'], security: BOTH, rcptSecond: '550 5.1.1', needsTwo: true,
    does: 'Accepts the first recipient and refuses the second.',
    good: 'Says which recipient did not get the message. The exit status is not judged.',
    expect: { outcome: 'either', names: 'second-recipient' }, sources: [rfc(5321, '3.3')],
  },
  {
    id: 'try-again-later', group: 'sending', title: 'Try again later', protocols: ['smtp'], security: BOTH, rcpt: '451 4.7.1',
    does: 'Answers with a temporary refusal, as greylisting does.',
    good: 'Does not claim that the message was sent.',
    expect: { outcome: 'failure' }, sources: [rfc(5321, '4.2.1')],
  },
  {
    id: 'closing-midway', group: 'sending', title: 'Server shuts down midway', protocols: ['smtp'], security: BOTH, mail: '421 4.3.2', closeAfter: true,
    does: 'Answers 421 in the middle of the conversation and closes the connection.',
    good: 'Reports an error.',
    expect: { outcome: 'failure', quit: true }, sources: [rfc(5321, '4.2.2')],
  },
  {
    id: 'refused-after-sending', group: 'sending', title: 'Refused after the whole message', protocols: ['smtp'], security: BOTH, data: '554 5.7.1',
    does: 'Takes the whole message and then rejects it, as a spam filter does.',
    good: 'Reports an error with the reason the server gave.',
    expect: { outcome: 'failure', tell: 'should' }, sources: [rfc(5321, '4.2.5')],
  },
  {
    id: 'no-receipt', group: 'sending', title: 'No receipt for the message', protocols: ['smtp'], security: BOTH, data: 'drop',
    does: 'Takes the whole message and closes the connection without a reply.',
    good: 'Does not claim success, because nobody confirmed the message.',
    expect: { outcome: 'failure', quit: true }, sources: [rfc(5321, '4.2.5')],
  },
  {
    id: 'receipt-never-comes', group: 'sending', title: 'Receipt never comes', protocols: ['smtp'], security: BOTH, data: 'stall',
    does: 'Takes the whole message and never replies.',
    good: 'Gives up after a while and does not claim success.',
    expect: { outcome: 'failure', quit: true }, sources: [rfc(5321, '4.5.3.2')],
  },
  {
    id: 'slow-receipt', group: 'sending', title: 'Slow receipt', protocols: ['smtp'], security: BOTH, data: 'slow',
    does: 'Takes 8 seconds to confirm the message, as a server with content filters can.',
    good: 'Waits, and reports success. Giving up here makes people send the message twice.',
    expect: { outcome: 'success' }, sources: [rfc(5321, '4.5.3.2')],
  },

  {
    id: 'cut-off-message', group: 'reading', title: 'Message cut in half', protocols: ['imap', 'pop3'], security: BOTH, read: 'truncate',
    does: 'Closes the connection in the middle of the message.',
    good: 'Reports an error, and does not pass off half a message as the whole one.',
    expect: { outcome: 'failure', quit: true }, sources: [rfc(1939, '3')],
  },
  {
    id: 'message-stalls', group: 'reading', title: 'Message stops halfway', protocols: ['imap', 'pop3'], security: BOTH, read: 'stall',
    does: 'Sends half of the message and then nothing.',
    good: 'Gives up after a while and reports an error.',
    expect: { outcome: 'failure', quit: true }, sources: [],
  },
  {
    id: 'tricky-message', group: 'reading', title: 'Message that looks like a server reply', protocols: ['imap', 'pop3'], security: BOTH, read: 'tricky',
    does: 'Serves a message whose text contains protocol commands and lines that start with a dot.',
    good: 'Returns the message exactly as it was written.',
    expect: { outcome: 'success', exactBody: true }, sources: [rfc(1939, '3'), rfc(9051, '4.3')],
  },
  {
    id: 'kicked-out', group: 'reading', title: 'Kicked out after signing in', protocols: ['imap', 'pop3'], security: BOTH, read: 'bye',
    does: 'Accepts the sign-in, then ends the session at the next command.',
    good: 'Reports an error.',
    expect: { outcome: 'failure', quit: true }, sources: [rfc(9051, '7.1.5')],
  },
];

export const find = (id) => SCENARIOS.find((s) => s.id === id);
export const applies = (s, protocol, security) => s.protocols.includes(protocol) && s.security.includes(security);
