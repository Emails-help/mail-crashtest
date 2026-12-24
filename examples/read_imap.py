"""Reads the newest message with Python's standard library."""
import imaplib, os, ssl, sys

e = os.environ
tls = ssl.create_default_context(cafile=e["MAIL_CA_FILE"])
host, port = e["MAIL_HOST"], int(e["MAIL_PORT"])
if e["MAIL_SECURITY"] == "tls":
    box = imaplib.IMAP4_SSL(host, port, ssl_context=tls, timeout=20)
else:
    box = imaplib.IMAP4(host, port, timeout=20)
    box.starttls(ssl_context=tls)
box.login(e["MAIL_USER"], e["MAIL_PASSWORD"])
box.select("INBOX", readonly=True)
status, data = box.search(None, "ALL")
status, data = box.fetch(data[0].split()[-1], "(RFC822)")
if status != "OK":
    sys.exit("fetch failed: %r" % data)
sys.stdout.write(data[0][1].decode())
box.logout()
