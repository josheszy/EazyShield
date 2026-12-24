
from flask import Flask, render_template, request, g, make_response
from Scanner import analyze_url, validate_url
import sqlite3
import logging
import hashlib
import hmac
import os
import uuid

app = Flask(__name__)

DATABASE = "eazyshield.db"
MAX_HISTORY_RECORDS = 1000
ANALYTICS_RETENTION_DAYS = 30

logging.basicConfig(level=logging.INFO)


# Database connection helper
def get_db_connection():
    connection = sqlite3.connect(
        DATABASE,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    return connection


# Create the scan history database
def init_db():
    with get_db_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                risk TEXT NOT NULL,
                score INTEGER NOT NULL,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS analytics_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                visitor_hash TEXT NOT NULL,
                event_type TEXT NOT NULL,
                risk TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_analytics_created_at
            ON analytics_events(created_at)
        """)


# Initialize the database when the application is imported by a production server.
init_db()


# Analytics uses a pseudonymous browser ID and stores event counts, not scanned URLs.
@app.before_request
def establish_analytics_visitor():
    token = request.cookies.get("eazyshield_visitor")
    g.new_visitor_token = not token
    token = token or uuid.uuid4().hex
    g.visitor_token = token
    g.visitor_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()


@app.after_request
def set_analytics_cookie(response):
    if getattr(g, "visitor_hash", None) and getattr(g, "new_visitor_token", False):
        response.set_cookie(
            "eazyshield_visitor", getattr(g, "visitor_token", ""),
            max_age=60 * 60 * 24 * 30, httponly=True,
            secure=request.is_secure, samesite="Lax"
        )
    return response


def analytics_log(event_type, risk=None):
    visitor_hash = getattr(g, "visitor_hash", None)
    if not visitor_hash:
        return
    try:
        with get_db_connection() as connection:
            connection.execute(
                "INSERT INTO analytics_events (visitor_hash, event_type, risk) VALUES (?, ?, ?)",
                (visitor_hash, event_type, risk)
            )
            connection.execute(
                "DELETE FROM analytics_events WHERE created_at < datetime('now', ?)",
                (f"-{ANALYTICS_RETENTION_DAYS} days",)
            )
    except sqlite3.Error:
        app.logger.exception("Analytics event could not be recorded")


def admin_analytics_authorized():
    password = os.environ.get("EAZYSHIELD_ADMIN_PASSWORD", "")
    auth = request.authorization
    return bool(password and auth and auth.username == "admin" and
                hmac.compare_digest(auth.password or "", password))


def get_analytics_stats():
    with get_db_connection() as connection:
        row = connection.execute("""
            SELECT
              COUNT(DISTINCT CASE WHEN created_at >= datetime('now', '-24 hours') THEN visitor_hash END),
              COUNT(DISTINCT CASE WHEN created_at >= datetime('now', '-7 days') THEN visitor_hash END),
              COUNT(DISTINCT CASE WHEN created_at >= datetime('now', '-30 days') THEN visitor_hash END),
              SUM(CASE WHEN event_type='scan_success' AND created_at >= datetime('now', '-24 hours') THEN 1 ELSE 0 END),
              SUM(CASE WHEN event_type='scan_success' AND created_at >= datetime('now', '-7 days') THEN 1 ELSE 0 END),
              SUM(CASE WHEN event_type='scan_success' AND created_at >= datetime('now', '-30 days') THEN 1 ELSE 0 END),
              SUM(CASE WHEN event_type='scan_error' AND created_at >= datetime('now', '-30 days') THEN 1 ELSE 0 END)
            FROM analytics_events
        """).fetchone()
        daily = connection.execute("""
            SELECT date(created_at) AS day, COUNT(DISTINCT visitor_hash) AS visitors,
                   SUM(CASE WHEN event_type='scan_success' THEN 1 ELSE 0 END) AS scans
            FROM analytics_events WHERE created_at >= datetime('now', '-30 days')
            GROUP BY date(created_at) ORDER BY day DESC
        """).fetchall()
        risks = connection.execute("""
            SELECT risk, COUNT(*) AS scans FROM analytics_events
            WHERE event_type='scan_success' AND created_at >= datetime('now', '-30 days')
            GROUP BY risk
        """).fetchall()
    return {
      "active_24h": row[0] or 0, "active_7d": row[1] or 0, "active_30d": row[2] or 0,
      "scans_24h": row[3] or 0, "scans_7d": row[4] or 0, "scans_30d": row[5] or 0,
      "errors_30d": row[6] or 0, "daily": daily, "risks": risks
    }


# Save a scan result
def save_scan(result):
    with get_db_connection() as connection:
        connection.execute("""
            INSERT INTO scan_history (url, risk, score)
            VALUES (?, ?, ?)
        """, (
            result["url"],
            result["risk"],
            result["score"]
        ))

        # Keep only the latest 1000 records
        connection.execute("""
            DELETE FROM scan_history
            WHERE id NOT IN (
                SELECT id
                FROM scan_history
                ORDER BY scanned_at DESC, id DESC
                LIMIT ?
            )
        """, (MAX_HISTORY_RECORDS,))


# Get dashboard statistics
def get_dashboard_stats():
    with get_db_connection() as connection:
        row = connection.execute("""
            SELECT
                COUNT(*),
                SUM(CASE WHEN risk = 'High' THEN 1 ELSE 0 END),
                SUM(CASE WHEN risk = 'Medium' THEN 1 ELSE 0 END),
                SUM(CASE WHEN risk = 'Low' THEN 1 ELSE 0 END)
            FROM scan_history
        """).fetchone()

    return {
        "total": row[0] or 0,
        "high": row[1] or 0,
        "medium": row[2] or 0,
        "low": row[3] or 0
    }


# Homepage
@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    error = None

    if request.method == "GET":
        analytics_log("page_view")
    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if not url:
            error = "Please enter a URL."

        else:
            is_valid, message = validate_url(url)

            if not is_valid:
                error = message

            else:
                try:
                    result = analyze_url(url)
                    save_scan(result)
                    analytics_log("scan_success", result.get("risk"))

                except Exception:
                    app.logger.exception("URL scan failed")

                    analytics_log("scan_error")
                    error = (
                        "An unexpected error occurred during scanning. "
                        "Please try again."
                    )

    try:
        stats = get_dashboard_stats()

    except sqlite3.Error:
        app.logger.exception("Dashboard statistics failed")

        stats = {
            "total": 0,
            "high": 0,
            "medium": 0,
            "low": 0
        }

        if not error:
            error = "Dashboard statistics are temporarily unavailable."

    return render_template(
        "index.html",
        result=result,
        error=error,
        stats=stats
    )


# Owner-only analytics dashboard. Configure EAZYSHIELD_ADMIN_PASSWORD on Render.
@app.route("/admin/analytics")
def admin_analytics():
    if not admin_analytics_authorized():
        response = make_response("Admin authentication required.", 401)
        response.headers["WWW-Authenticate"] = 'Basic realm="Eazy Shield Analytics"'
        return response
    try:
        stats = get_analytics_stats()
        return render_template("analytics.html", stats=stats)
    except sqlite3.Error:
        app.logger.exception("Analytics dashboard failed")
        return "Analytics are temporarily unavailable.", 500


# Scan history page
@app.route("/history")
def history():
    # Scan History contains submitted URLs, so keep it owner-only.
    if not admin_analytics_authorized():
        response = make_response("Admin authentication required.", 401)
        response.headers["WWW-Authenticate"] = 'Basic realm="Eazy Shield Admin"'
        return response
    try:
        with get_db_connection() as connection:
            scans = connection.execute("""
                SELECT *
                FROM scan_history
                ORDER BY scanned_at DESC, id DESC
            """).fetchall()

        return render_template(
            "history.html",
            scans=scans
        )

    except sqlite3.Error:
        app.logger.exception("Scan history failed")

        return (
            "Scan history is temporarily unavailable. "
            "Please try again later.",
            500
        )


# General application error handler
@app.errorhandler(500)
def internal_server_error(error):
    app.logger.error("Internal server error: %s", error)

    return (
        "An unexpected server error occurred. Please try again later.",
        500
    )


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
