import os
import ipaddress
import subprocess
import tempfile
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, abort
from werkzeug.security import generate_password_hash, check_password_hash

from database import (
    init_db, create_user, get_user_by_email, save_scan, save_ports,
    get_dashboard_stats, get_recent_scans, get_scan, get_scan_ports,
    get_scan_history
)
from scanner.scanner import run_scan
from scanner.risk_analyzer import assess_ports
from reports.report_generator import generate_pdf_report

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-before-deployment")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

init_db()

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped

@app.route("/")
def index():
    if "user_id" not in session:
        return redirect(url_for("login"))
    stats = get_dashboard_stats(session["user_id"])
    recent = get_recent_scans(session["user_id"])
    return render_template("index.html", stats=stats, recent=recent)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not username or not email or len(password) < 10:
            flash("Enter a username, valid email and password of at least 10 characters.", "danger")
            return render_template("register.html")
        try:
            create_user(username, email, generate_password_hash(password))
        except Exception:
            flash("That email or username may already be registered.", "danger")
            return render_template("register.html")
        flash("Account created. You can now log in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_user_by_email(email)
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("index"))
        flash("Incorrect email or password.", "danger")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/scan", methods=["POST"])
@login_required
def scan():
    target = request.form.get("target", "").strip()
    authorized = request.form.get("authorized") == "yes"
    if not authorized:
        flash("Confirm that you own or are authorized to assess this target.", "danger")
        return redirect(url_for("index"))
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        flash("Enter a valid IPv4 or IPv6 address.", "danger")
        return redirect(url_for("index"))

    # Nmap is invoked with an argument list (never shell=True).
    # Only a single IP address is accepted; scan only systems you are authorized to test.
    try:
        scan_data = run_scan(str(ip))
        assessed_ports = assess_ports(scan_data["ports"])
        scan_id = save_scan(session["user_id"], str(ip), "Completed",
                            scan_data.get("os_info", {}), scan_data.get("scan_note", ""))
        save_ports(scan_id, assessed_ports)
        flash("Scan completed successfully.", "success")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    except FileNotFoundError:
        flash("Nmap was not found. Install Nmap and ensure it is available in PATH.", "danger")
    except subprocess.TimeoutExpired:
        flash("The scan timed out. Try again later.", "danger")
    except RuntimeError as exc:
        flash(str(exc), "danger")
    except Exception:
        app.logger.exception("Scan failed")
        flash("An unexpected error occurred while processing the scan.", "danger")
    return redirect(url_for("index"))

@app.route("/history")
@login_required
def history():
    return render_template("history.html", scans=get_scan_history(session["user_id"]))

@app.route("/scan/<int:scan_id>")
@login_required
def scan_detail(scan_id):
    scan = get_scan(scan_id, session["user_id"])
    if not scan:
        abort(404)
    ports = get_scan_ports(scan_id)
    return render_template("results.html", scan=scan, ports=ports)

@app.route("/scan/<int:scan_id>/report")
@login_required
def report(scan_id):
    scan = get_scan(scan_id, session["user_id"])
    if not scan:
        abort(404)
    ports = get_scan_ports(scan_id)
    pdf = generate_pdf_report(scan, ports)
    from flask import send_file
    import io
    return send_file(io.BytesIO(pdf), mimetype="application/pdf",
                     as_attachment=True, download_name=f"sentinel-report-{scan_id}.pdf")

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1")
