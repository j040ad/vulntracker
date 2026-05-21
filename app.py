import os
from flask import Flask, render_template, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from apscheduler.schedulers.background import BackgroundScheduler
from dotenv import load_dotenv
from datetime import datetime

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev-secret-change-me")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///vulntracker.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)


class TrackedTool(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False, unique=True)
    added_at = db.Column(db.DateTime, default=datetime.utcnow)
    cves = db.relationship("CVE", backref="tool", lazy=True, cascade="all, delete-orphan")


class CVE(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    cve_id = db.Column(db.String(20), nullable=False)
    description = db.Column(db.Text)
    severity = db.Column(db.String(20))
    cvss_score = db.Column(db.Float)
    published = db.Column(db.String(30))
    url = db.Column(db.String(300))
    tool_id = db.Column(db.Integer, db.ForeignKey("tracked_tool.id"), nullable=False)
    alerted = db.Column(db.Boolean, default=False)

    __table_args__ = (db.UniqueConstraint("cve_id", "tool_id"),)


@app.route("/")
def index():
    tools = TrackedTool.query.order_by(TrackedTool.added_at.desc()).all()
    recent_cves = (CVE.query
                   .order_by(CVE.published.desc())
                   .limit(10).all())
    stats = {
        "tools": TrackedTool.query.count(),
        "cves": CVE.query.count(),
        "critical": CVE.query.filter_by(severity="CRITICAL").count(),
        "high": CVE.query.filter_by(severity="HIGH").count(),
    }
    return render_template("index.html", tools=tools, recent_cves=recent_cves, stats=stats)


@app.route("/add", methods=["POST"])
def add_tool():
    name = request.form.get("name", "").strip().lower()
    if not name:
        flash("Tool name cannot be empty.", "danger")
        return redirect(url_for("index"))

    if TrackedTool.query.filter_by(name=name).first():
        flash(f'"{name}" is already tracked.', "warning")
        return redirect(url_for("index"))

    tool = TrackedTool(name=name)
    db.session.add(tool)
    db.session.commit()

    from models.nvd import fetch_cves
    cves = fetch_cves(name)
    _save_cves(tool, cves)

    flash(f'Added "{name}" — {len(cves)} CVEs found.', "success")
    return redirect(url_for("index"))


@app.route("/delete/<int:tool_id>", methods=["POST"])
def delete_tool(tool_id):
    tool = TrackedTool.query.get_or_404(tool_id)
    db.session.delete(tool)
    db.session.commit()
    flash(f'"{tool.name}" removed.', "info")
    return redirect(url_for("index"))


@app.route("/tool/<int:tool_id>")
def tool_detail(tool_id):
    tool = TrackedTool.query.get_or_404(tool_id)
    severity = request.args.get("severity", "")
    q = CVE.query.filter_by(tool_id=tool_id)
    if severity:
        q = q.filter_by(severity=severity.upper())
    cves = q.order_by(CVE.published.desc()).all()
    return render_template("tool.html", tool=tool, cves=cves, severity_filter=severity)


def _save_cves(tool: TrackedTool, cves: list):
    for c in cves:
        exists = CVE.query.filter_by(cve_id=c["cve_id"], tool_id=tool.id).first()
        if not exists:
            entry = CVE(tool_id=tool.id, **c)
            db.session.add(entry)
    db.session.commit()


def scheduled_check():
    with app.app_context():
        from models.nvd import fetch_cves
        from models.alerts import send_alert
        tools = TrackedTool.query.all()
        for tool in tools:
            cves = fetch_cves(tool.name)
            new = []
            for c in cves:
                exists = CVE.query.filter_by(cve_id=c["cve_id"], tool_id=tool.id).first()
                if not exists:
                    entry = CVE(tool_id=tool.id, **c)
                    db.session.add(entry)
                    new.append(c)
            db.session.commit()
            if new:
                send_alert(tool.name, new)


def start_scheduler():
    interval = int(os.getenv("CHECK_INTERVAL_HOURS", 6))
    scheduler = BackgroundScheduler()
    scheduler.add_job(scheduled_check, "interval", hours=interval)
    scheduler.start()


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    start_scheduler()
    app.run(host="0.0.0.0", port=5000, debug=False)
