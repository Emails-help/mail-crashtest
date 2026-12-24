"""Reads the first message with Python's standard library."""
import os, poplib, ssl

e = os.environ
tls = ssl.create_default_context(cafile=e["MAIL_CA_FILE"])
host, port = e["MAIL_HOST"], int(e["MAIL_PORT"])
if e["MAIL_SECURITY"] == "tls":
    box = poplib.POP3_SSL(host, port, timeout=20, context=tls)
else:
    box = poplib.POP3(host, port, timeout=20)
    box.stls(context=tls)
box.user(e["MAIL_USER"])
box.pass_(e["MAIL_PASSWORD"])
print("\n".join(line.decode() for line in box.retr(1)[1]))
box.quit()
