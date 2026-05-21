# VulnTracker

Web app to track CVEs of tools you use, with email alerts for new vulnerabilities.

## Features

- Track any software/tool by name or CPE
- Automatically checks NVD (National Vulnerability Database) for new CVEs
- Email alerts when new CVEs are published
- Severity filter (Critical, High, Medium, Low)
- Dashboard with stats and recent CVEs
- CVSS score display

## Installation

```bash
git clone https://github.com/j040ad/vulntracker.git
cd vulntracker
pip3 install -r requirements.txt
cp .env.example .env   # edit with your settings
python3 app.py
```

Then open `http://localhost:5000`

## Configuration (.env)

```env
NVD_API_KEY=your_key_here       # optional but recommended (rate limit bypass)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your@email.com
SMTP_PASS=your_app_password
ALERT_EMAIL=your@email.com
CHECK_INTERVAL_HOURS=6
```

## Usage

1. Open the dashboard at `http://localhost:5000`
2. Add tools to track (e.g., "nmap", "metasploit", "openssl")
3. VulnTracker checks NVD every `CHECK_INTERVAL_HOURS` hours
4. Get email alerts for new CVEs matching your tracked tools

## Stack

- **Backend:** Python + Flask
- **Database:** SQLite (via SQLAlchemy)
- **CVE Source:** NVD API v2
- **Frontend:** HTML + Bootstrap 5

---

> By [j040ad](https://github.com/j040ad)
