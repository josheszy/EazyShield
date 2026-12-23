
from flask import Flask, render_template, request
from Scanner import analyze_url, validate_url
import sqlite3
import logging

app = Flask(__name__)

DATABASE = "eazyshield.db"
MAX_HISTORY_RECORDS = 1000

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


# Initialize the database when the application is imported by a production server.
init_db()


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

                except Exception:
                    app.logger.exception("URL scan failed")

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


# Scan history page
@app.route("/history")
def history():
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
