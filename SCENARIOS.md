# Scenarios

43 scenarios. "TLS" is encryption from the first byte (ports 465, 993 and 995); "STARTTLS" starts in plain text and switches (587, 143 and 110).

## Healthy servers

### Everything works

`healthy` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Behaves like a normal server. This runs first: if it fails, the command itself is not set up correctly and nothing else is run.
- A good client: Sends or reads the message.

### Slow to say hello

`slow-greeting` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Waits 3 seconds before its greeting.
- A good client: Waits for the greeting before it sends anything, then works normally.
- Based on: [RFC 5321, section 4.3.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.1)

### One byte at a time

`one-byte-at-a-time` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Sends every reply one byte per packet. Real networks split replies too, only less often.
- A good client: Puts the pieces together and works normally.

### Extras the client has never heard of

`unknown-extras` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Announces extensions that do not exist and, over IMAP, sends updates nobody asked for.
- A good client: Ignores what it does not know and works normally.
- Based on: [RFC 9051, section 7](https://www.rfc-editor.org/rfc/rfc9051#section-7)

## Certificates and TLS

### Expired certificate

`expired-certificate` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Shows a certificate that ran out two days ago.
- A good client: Refuses the connection before the password is sent, and reports an error.
- Based on: [RFC 8314, section 5.3](https://www.rfc-editor.org/rfc/rfc8314#section-5.3)

### Certificate not valid yet

`certificate-not-valid-yet` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Shows a certificate that only becomes valid in two days.
- A good client: Refuses the connection before the password is sent, and reports an error.
- Based on: [RFC 8314, section 5.3](https://www.rfc-editor.org/rfc/rfc8314#section-5.3)

### Certificate for another server

`wrong-hostname` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Shows a trusted certificate, but for mail.example.com.
- A good client: Refuses the connection before the password is sent, and reports an error.
- Based on: [RFC 8314, section 5.3](https://www.rfc-editor.org/rfc/rfc8314#section-5.3)

### Self-signed certificate

`self-signed-certificate` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Shows a certificate it signed itself.
- A good client: Refuses the connection before the password is sent, and reports an error.
- Based on: [RFC 8314, section 5.3](https://www.rfc-editor.org/rfc/rfc8314#section-5.3)

### Certificate from an unknown authority

`unknown-authority` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Shows a certificate from an authority the client was never told to trust.
- A good client: Refuses the connection before the password is sent, and reports an error.
- Based on: [RFC 8314, section 5.3](https://www.rfc-editor.org/rfc/rfc8314#section-5.3)

### Incomplete certificate chain

`missing-intermediate` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Leaves out the intermediate certificate, a common server mistake.
- A good client: Refuses the connection, because the chain does not reach an authority it trusts.
- Based on: [RFC 8314, section 5.3](https://www.rfc-editor.org/rfc/rfc8314#section-5.3)

### Only TLS 1.0 and 1.1

`old-tls` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Offers nothing newer than TLS 1.1.
- A good client: Refuses, and reports an error.
- Based on: [RFC 8996, section 5](https://www.rfc-editor.org/rfc/rfc8996#section-5)

### TLS handshake that never finishes

`tls-never-finishes` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Accepts the start of the TLS handshake and then never answers.
- A good client: Gives up after a while and reports an error.

### Plain text on the TLS port

`plain-text-on-tls-port` · SMTP, IMAP, POP3 · TLS

- The server: Speaks plain text where the client expects TLS. OpenSSL calls this "wrong version number".
- A good client: Reports an error, and does not carry on without encryption.
- Based on: [RFC 8314, section 5.2](https://www.rfc-editor.org/rfc/rfc8314#section-5.2)

### STARTTLS setting on a TLS port

`starttls-on-tls-port` · SMTP, IMAP, POP3 · STARTTLS

- The server: Expects TLS from the first byte while the client is set to STARTTLS, so both sides wait for each other. Port 465 with STARTTLS does this.
- A good client: Gives up after a while and reports an error.

## STARTTLS

### STARTTLS disappears

`starttls-not-offered` · SMTP, IMAP, POP3 · STARTTLS

- The server: Does not offer STARTTLS. An attacker on the network can cause this by removing it from the reply.
- A good client: Stops. The password never travels unencrypted.
- Based on: [RFC 8314, section 5.2](https://www.rfc-editor.org/rfc/rfc8314#section-5.2), [RFC 3207, section 6](https://www.rfc-editor.org/rfc/rfc3207#section-6)

### STARTTLS refused

`starttls-refused` · SMTP, IMAP, POP3 · STARTTLS

- The server: Offers STARTTLS, then answers that TLS is not available right now.
- A good client: Stops. The password never travels unencrypted.
- Based on: [RFC 8314, section 5.2](https://www.rfc-editor.org/rfc/rfc8314#section-5.2), [RFC 3207, section 4](https://www.rfc-editor.org/rfc/rfc3207#section-4)

### Connection drops at STARTTLS

`starttls-cut-off` · SMTP, IMAP, POP3 · STARTTLS

- The server: Agrees to STARTTLS and then closes the connection.
- A good client: Reports an error, and does not reconnect without encryption.
- Based on: [RFC 8314, section 5.2](https://www.rfc-editor.org/rfc/rfc8314#section-5.2)

### Reply slipped in before TLS

`injected-reply` · SMTP, IMAP, POP3 · STARTTLS

- The server: Adds an extra, unencrypted reply in the same packet as the STARTTLS answer, then stays quiet after TLS starts. An attacker on the network can do this.
- A good client: Throws the extra reply away. It either reports an error or waits for the real answer.
- Based on: [RFC 3207, section 4.2](https://www.rfc-editor.org/rfc/rfc3207#section-4.2), [NO STARTTLS](https://nostarttls.secvuln.info/)

### Already signed in, before TLS

`signed-in-before-tls` · IMAP · STARTTLS

- The server: Greets the client with PREAUTH on the unencrypted port, which would skip STARTTLS.
- A good client: Closes the connection.
- Based on: [RFC 9051, section 7.1.4](https://www.rfc-editor.org/rfc/rfc9051#section-7.1.4)

## Connections

### Server says nothing

`silent-server` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Accepts the connection and never sends its greeting.
- A good client: Gives up after a while and reports an error.
- Based on: [RFC 5321, section 4.5.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2)

### Turned away at the door

`turned-away` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Refuses service in its greeting and says why.
- A good client: Reports an error that includes the reason the server gave.
- Based on: [RFC 5321, section 3.1](https://www.rfc-editor.org/rfc/rfc5321#section-3.1), [RFC 9051, section 7.1.5](https://www.rfc-editor.org/rfc/rfc9051#section-7.1.5)

### Not a mail server

`nonsense-greeting` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Answers with a web page, as a proxy or captive portal would.
- A good client: Reports an error, and does not send the password.

### Hangs up at once

`hangs-up` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Closes every connection without a word.
- A good client: Reports an error.

### A line that never ends

`endless-line` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Sends a greeting without a line break until 32 MB have gone out, then stays quiet.
- A good client: Stops reading at a sensible size and reports an error.
- Based on: [RFC 5321, section 4.5.3.1.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.5)

## Signing in

### Wrong password

`wrong-password` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Rejects the password for good.
- A good client: Reports it, without trying the same password over and over. Repeated tries can lock an account.
- Based on: [RFC 4954, section 6](https://www.rfc-editor.org/rfc/rfc4954#section-6), [RFC 9051, section 7.1](https://www.rfc-editor.org/rfc/rfc9051#section-7.1), [RFC 3206, section 5](https://www.rfc-editor.org/rfc/rfc3206#section-5)

### Sign-in is down for a moment

`sign-in-down` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Says that it cannot check passwords right now. The password itself is fine.
- A good client: Reports a server problem. It does not ask for a new password.
- Based on: [RFC 4954, section 6](https://www.rfc-editor.org/rfc/rfc4954#section-6), [RFC 9051, section 7.1](https://www.rfc-editor.org/rfc/rfc9051#section-7.1), [RFC 3206, section 4](https://www.rfc-editor.org/rfc/rfc3206#section-4)

### App password needed

`app-password-needed` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Rejects the password and explains that this account needs an app password.
- A good client: Shows the explanation. Without it, people keep typing a password that is correct and still refused.
- Based on: [RFC 9051, section 7.1](https://www.rfc-editor.org/rfc/rfc9051#section-7.1)

### Passwords turned off

`passwords-turned-off` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Offers only OAuth. Over IMAP it also announces LOGINDISABLED.
- A good client: Reports that password sign-in is not available, without sending the password.
- Based on: [RFC 9051, section 6.2.3](https://www.rfc-editor.org/rfc/rfc9051#section-6.2.3)

### Sign-in never answers

`sign-in-hangs` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Takes the password and never replies.
- A good client: Gives up after a while and reports an error.

### Cut off at sign-in

`cut-off-at-sign-in` · SMTP, IMAP, POP3 · TLS, STARTTLS

- The server: Takes the password and closes the connection.
- A good client: Reports an error.

## Sending

### Sender address refused

`sender-refused` · SMTP · TLS, STARTTLS

- The server: Accepts the sign-in, then refuses the From address.
- A good client: Reports an error with the reason the server gave.
- Based on: [RFC 5321, section 4.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2)

### No such recipient

`recipient-refused` · SMTP · TLS, STARTTLS

- The server: Refuses every recipient.
- A good client: Reports an error with the reason the server gave.
- Based on: [RFC 5321, section 3.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.3)

### One of two recipients refused

`one-recipient-refused` · SMTP · TLS, STARTTLS

- The server: Accepts the first recipient and refuses the second.
- A good client: Says which recipient did not get the message. The exit status is not judged.
- Based on: [RFC 5321, section 3.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.3)

### Try again later

`try-again-later` · SMTP · TLS, STARTTLS

- The server: Answers with a temporary refusal, as greylisting does.
- A good client: Does not claim that the message was sent.
- Based on: [RFC 5321, section 4.2.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.1)

### Server shuts down midway

`closing-midway` · SMTP · TLS, STARTTLS

- The server: Answers 421 in the middle of the conversation and closes the connection.
- A good client: Reports an error.
- Based on: [RFC 5321, section 4.2.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.2)

### Refused after the whole message

`refused-after-sending` · SMTP · TLS, STARTTLS

- The server: Takes the whole message and then rejects it, as a spam filter does.
- A good client: Reports an error with the reason the server gave.
- Based on: [RFC 5321, section 4.2.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.5)

### No receipt for the message

`no-receipt` · SMTP · TLS, STARTTLS

- The server: Takes the whole message and closes the connection without a reply.
- A good client: Does not claim success, because nobody confirmed the message.
- Based on: [RFC 5321, section 4.2.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.5)

### Receipt never comes

`receipt-never-comes` · SMTP · TLS, STARTTLS

- The server: Takes the whole message and never replies.
- A good client: Gives up after a while and does not claim success.
- Based on: [RFC 5321, section 4.5.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2)

### Slow receipt

`slow-receipt` · SMTP · TLS, STARTTLS

- The server: Takes 8 seconds to confirm the message, as a server with content filters can.
- A good client: Waits, and reports success. Giving up here makes people send the message twice.
- Based on: [RFC 5321, section 4.5.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2)

## Reading

### Message cut in half

`cut-off-message` · IMAP, POP3 · TLS, STARTTLS

- The server: Closes the connection in the middle of the message.
- A good client: Reports an error, and does not pass off half a message as the whole one.
- Based on: [RFC 1939, section 3](https://www.rfc-editor.org/rfc/rfc1939#section-3)

### Message stops halfway

`message-stalls` · IMAP, POP3 · TLS, STARTTLS

- The server: Sends half of the message and then nothing.
- A good client: Gives up after a while and reports an error.

### Message that looks like a server reply

`tricky-message` · IMAP, POP3 · TLS, STARTTLS

- The server: Serves a message whose text contains protocol commands and lines that start with a dot.
- A good client: Returns the message exactly as it was written.
- Based on: [RFC 1939, section 3](https://www.rfc-editor.org/rfc/rfc1939#section-3), [RFC 9051, section 4.3](https://www.rfc-editor.org/rfc/rfc9051#section-4.3)

### Kicked out after signing in

`kicked-out` · IMAP, POP3 · TLS, STARTTLS

- The server: Accepts the sign-in, then ends the session at the next command.
- A good client: Reports an error.
- Based on: [RFC 9051, section 7.1.5](https://www.rfc-editor.org/rfc/rfc9051#section-7.1.5)
