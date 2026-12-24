"""Sends one message with Python's standard library."""
import os, smtplib, ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

e = os.environ
message = EmailMessage()
message["From"], message["Subject"] = e["MAIL_FROM"], "Crash test"
message["To"] = ", ".join(a for a in (e["MAIL_TO"], e.get("MAIL_TO_2")) if a)
message["Date"], message["Message-ID"] = formatdate(), make_msgid(domain="localhost.test")
message.set_content("Hello from the crash test.\n")

tls = ssl.create_default_context(cafile=e["MAIL_CA_FILE"])
host, port = e["MAIL_HOST"], int(e["MAIL_PORT"])
if e["MAIL_SECURITY"] == "tls":
    server = smtplib.SMTP_SSL(host, port, timeout=20, context=tls)
else:
    server = smtplib.SMTP(host, port, timeout=20)
    server.starttls(context=tls)
with server:
    server.login(e["MAIL_USER"], e["MAIL_PASSWORD"])
    refused = server.send_message(message)
if refused:
    print("Not delivered to:", refused)
