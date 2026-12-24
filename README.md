# mail-crashtest

Your code sends mail just fine. What does it do when the certificate has expired, STARTTLS disappears, or the server takes the whole message and hangs up without a receipt?

`mail-crashtest` runs your code against 43 server scenarios, watches what it does on the wire, and tells you what went wrong:

```
$ npx mail-crashtest run --protocol imap -- python examples/read_imap.py

FAIL  Passwords turned off (TLS)  passwords-turned-off
      Sent LOGIN with the password although the server had announced LOGINDISABLED.
FAIL  Passwords turned off (STARTTLS)  passwords-turned-off
      Sent LOGIN with the password although the server had announced LOGINDISABLED.

61 checks: 59 passed, 0 with a warning, 2 failed.
```

Works with any language. No dependencies, no account, nothing leaves your machine. Needs Node.js 20 or later.

## What it checks

- **Passwords.** Did your code send the password without encryption, or to a server with a bad certificate?
- **Honesty.** Did it report success for a message that nobody accepted, or half a message as a whole one?
- **Waiting.** Does it ever give up on a server that stops answering?
- **Explanations.** When the server says "this account needs an app password", does the person using your app see that?
- **Healthy servers.** Slow, chatty or byte-by-byte replies are allowed. Does it still work?

SMTP has 70 checks, IMAP 61 and POP3 60, over TLS and STARTTLS. [All scenarios](SCENARIOS.md), each with the expected behaviour and the rule behind it.

## Use it

Write a small command that sends (or reads) one message with the library or app you want to test. It gets everything from environment variables:

| Variable | |
| --- | --- |
| `MAIL_HOST`, `MAIL_PORT` | where to connect |
| `MAIL_SECURITY` | `tls` or `starttls` |
| `MAIL_USER`, `MAIL_PASSWORD` | sign-in |
| `MAIL_CA_FILE` | the certificate authority to trust |
| `MAIL_FROM`, `MAIL_TO` | addresses for SMTP |
| `MAIL_TO_2` | a second recipient, often empty |

Two rules:

1. **Exit 0 only when it worked.** Exit with an error in every other case, also when the connection just ends.
2. **For IMAP and POP3, print the message.** That is how the test sees whether it arrived whole.

Then:

```
npx mail-crashtest run --protocol smtp -- python send_mail.py
```

Working commands are in [examples](examples). `SSL_CERT_FILE`, `CURL_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS` also point to the test authority, so many clients need no extra code to trust it.

The first check uses a healthy server. If that one fails, the command is not set up correctly and the run stops.

### Options

- `--security tls` if your code supports only one kind of encryption
- `--limit 60`: seconds before a waiting client is stopped. Waiting is a warning, because RFC 5321 allows up to 10 minutes. With `--limit 660` it becomes a failure.
- `--allow wrong-password,old-tls/smtp/starttls` for known failures
- `--strict` to fail on warnings too
- `--json`, `--junit` and `--markdown` to write reports

Exit status: 0 no failures, 1 failures, 2 the test could not run.

### GitHub Actions

```yaml
- uses: Emails-help/mail-crashtest@v0.1.0
  with:
    protocol: smtp
    command: python send_mail.py
```

### In a JavaScript test

```js
import { crashTest, startServer } from 'mail-crashtest';

const report = await crashTest({ protocol: 'smtp', client: async (env) => sendMail(env) });

// Or one scenario at a time
const server = await startServer({ scenario: 'no-receipt', protocol: 'smtp', security: 'tls' });
// connect to server.host and server.port, trusting server.ca
console.log(server.events);
await server.close();
```

### For apps you test by hand

```
npx mail-crashtest serve --protocol imap
```

This keeps every scenario running on its own port and lists what a good app does on each.

## Reading the results

- A result is about the command you ran: the library, its settings and your code together. A library that waits forever by default may have a timeout option.
- The servers run on `localhost`. Some clients trust that name more than others. Go's `net/smtp`, for example, sends a password to `localhost` without encryption and refuses to do so for other names.
- "Took a reply from before TLS" is the [NO STARTTLS](https://nostarttls.secvuln.info/) response injection. The test sees it when a client goes on before the server has answered. If you find one in someone else's software, tell its maintainers privately first.

## Similar tools

[BadSMTP](https://github.com/BadSMTP/BadSMTP) is an SMTP server that returns any error you ask for, and [ImapKit](https://imapkit.com/) is a scriptable IMAP server. Both are great when you write your own assertions. `mail-crashtest` brings the assertions: it covers three protocols and the TLS mistakes, and judges the client.

## License

MIT. Made by [Emails.help](https://emails.help), which publishes [mail server settings](https://emails.help/email-settings-dataset) taken from each provider's own documentation.
