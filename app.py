import hmac
import json
import os
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timezone

from dotenv import load_dotenv
from flask import Flask, abort, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
)

SITE_PASSWORD = "sitedev32" #If you found this it's ok to acess the site, this is just so people dont mistakenley access the site while its under construction

LOG_PASSWORD_HASH = os.environ.get("LOG_PASSWORD_HASH", "")
LOG_DIR = os.path.join(app.root_path, "logs")
LOG_FILE = os.path.join(LOG_DIR, "visits.txt")
os.makedirs(LOG_DIR, exist_ok=True)

write_lock = threading.Lock()
failed_attempts = {}
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60

LOG_ENDPOINTS = ("logs", "logs_login", "logs_logout")

COLUMNS = [
    "time", "ip", "country", "region", "city", "latitude", "longitude", "timezone",
    "method", "path", "query", "status", "unlocked", "user_agent", "referer",
    "language", "host", "cf_ray",
]


@app.template_filter("flag")
def flag(code):
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isascii() or not code.isalpha() or code == "XX":
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)

def client_ip():
    return request.headers.get("CF-Connecting-IP") or request.remote_addr or ""


def is_allowed():

    if request.remote_addr in ("127.0.0.1", "::1") and "CF-Connecting-IP" not in request.headers:
        return True
    

    if request.cookies.get("unlocked") == "1":
        return True
        
    
    user_agent = request.headers.get("User-Agent", "").lower()
    if "googlebot" in user_agent:
        return True
        
    return False


def locked_out(ip):
    attempts = [t for t in failed_attempts.get(ip, []) if time.time() - t < LOCKOUT_SECONDS]
    failed_attempts[ip] = attempts
    return len(attempts) >= MAX_ATTEMPTS


def log_authed():
    return session.get("log_auth") is True


@app.before_request
def gate():
    if request.endpoint in ("static", "unlock") + LOG_ENDPOINTS or is_allowed():
        return None
    return render_template("construction.html", error=False)


@app.after_request
def record_visit(response):
    if request.endpoint in ("static",) + LOG_ENDPOINTS:
        return response
    h = request.headers
    entry = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ip": client_ip(),
        "country": h.get("CF-IPCountry", ""),
        "region": h.get("CF-Region", ""),
        "city": h.get("CF-IPCity", ""),
        "latitude": h.get("CF-IPLatitude", ""),
        "longitude": h.get("CF-IPLongitude", ""),
        "timezone": h.get("CF-Timezone", ""),
        "method": request.method,
        "path": request.path,
        "query": request.query_string.decode("utf-8", "replace"),
        "status": response.status_code,
        "unlocked": request.cookies.get("unlocked") == "1",
        "user_agent": h.get("User-Agent", ""),
        "referer": h.get("Referer", ""),
        "language": h.get("Accept-Language", ""),
        "host": h.get("Host", ""),
        "cf_ray": h.get("CF-Ray", ""),
    }
    line = json.dumps(entry, ensure_ascii=False)
    try:
        with write_lock:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    except OSError:
        pass
    return response


@app.post("/unlock")
def unlock():
    guess = request.form.get("password", "")
    if hmac.compare_digest(guess.encode(), SITE_PASSWORD.encode()):
        resp = redirect(url_for("home"))
        resp.set_cookie("unlocked", "1", max_age=60 * 60 * 24 * 30)
        return resp
    return render_template("construction.html", error=True)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/admin/logs/login", methods=["GET", "POST"])
def logs_login():
    if not LOG_PASSWORD_HASH:
        abort(503)
    ip = client_ip()
    if request.method == "POST":
        if locked_out(ip):
            return render_template("logs_login.html", error="Too many attempts. Try again later."), 429
        if check_password_hash(LOG_PASSWORD_HASH, request.form.get("password", "")):
            failed_attempts.pop(ip, None)
            session.clear()
            session.permanent = True
            session["log_auth"] = True
            return redirect(url_for("logs"))
        failed_attempts.setdefault(ip, []).append(time.time())
        return render_template("logs_login.html", error="Incorrect password."), 401
    return render_template("logs_login.html", error=None)


@app.route("/admin/logs")
def logs():
    if not LOG_PASSWORD_HASH:
        abort(503)
    if not log_authed():
        return redirect(url_for("logs_login"))
    try:
        limit = min(max(int(request.args.get("n", 200)), 1), 2000)
    except ValueError:
        limit = 200
    rows = []
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            recent = deque(f, maxlen=limit)
    except FileNotFoundError:
        recent = []
    for line in reversed(recent):
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return render_template("logs.html", rows=rows, columns=COLUMNS)


@app.post("/admin/logs/logout")
def logs_logout():
    session.clear()
    return redirect(url_for("logs_login"))


if __name__ == "__main__":
    app.run()