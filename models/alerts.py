import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


def send_alert(tool_name: str, new_cves: list[dict]):
    recipient = os.getenv("ALERT_EMAIL")
    smtp_user = os.getenv("SMTP_USER")
    smtp_pass = os.getenv("SMTP_PASS")
    smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com")
    smtp_port = int(os.getenv("SMTP_PORT", 587))

    if not all([recipient, smtp_user, smtp_pass]):
        return

    subject = f"[VulnTracker] {len(new_cves)} new CVE(s) for {tool_name}"

    rows = ""
    for c in new_cves:
        rows += (
            f"<tr>"
            f"<td><a href='{c['url']}'>{c['cve_id']}</a></td>"
            f"<td>{c['severity']}</td>"
            f"<td>{c['cvss_score'] or '—'}</td>"
            f"<td>{c['published']}</td>"
            f"</tr>"
        )

    body = f"""
    <h2>New CVEs for <strong>{tool_name}</strong></h2>
    <table border="1" cellpadding="6" cellspacing="0">
      <tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>Published</th></tr>
      {rows}
    </table>
    <p><a href="http://localhost:5000">Open VulnTracker</a></p>
    """

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = smtp_user
    msg["To"] = recipient
    msg.attach(MIMEText(body, "html"))

    try:
        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.starttls()
            server.login(smtp_user, smtp_pass)
            server.sendmail(smtp_user, recipient, msg.as_string())
    except Exception:
        pass
