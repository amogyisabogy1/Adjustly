import os
import json
import sqlite3  # ensure DB file exists cross-platform

from cs50 import SQL
from flask import Flask, flash, redirect, render_template, request, session
from flask_session import Session
from werkzeug.security import check_password_hash, generate_password_hash

from helpers import login_required, analyze_policy_text, is_password_strong


app = Flask(__name__)

# Ensure templates auto-reload
app.config["TEMPLATES_AUTO_RELOAD"] = True

# Configure session
app.config["SESSION_PERMANENT"] = False
app.config["SESSION_TYPE"] = "filesystem"
Session(app)

# ---- DB PATH (Windows / Mac / Linux) ----
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "adjustly.db")

# Explicitly create the SQLite file if it doesn't exist yet
if not os.path.exists(DB_PATH):
    # Connecting once is enough to create the file
    conn = sqlite3.connect(DB_PATH)
    conn.close()

# Build a SQLite URL that cs50.SQL understands
DB_URL = "sqlite:///" + DB_PATH.replace("\\", "/")

# Configure CS50 Library to use SQLite database
db = SQL(DB_URL)

# ---- CREATE TABLES IF THEY DO NOT EXIST ----
db.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
        username TEXT NOT NULL UNIQUE,
        hash TEXT NOT NULL
    )
""")

db.execute("""
    CREATE TABLE IF NOT EXISTS policy_analyses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        text_content TEXT NOT NULL,
        analysis_result TEXT NOT NULL,
        risk_level TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )
""")


@app.after_request
def after_request(response):
    """Ensure responses aren't cached"""
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Expires"] = 0
    response.headers["Pragma"] = "no-cache"
    return response


@app.route("/")
@login_required
def index():
    """Show dashboard of recent policy analyses"""
    analyses = db.execute(
        """
        SELECT id, event_type, risk_level, timestamp 
        FROM policy_analyses 
        WHERE user_id = ? 
        ORDER BY timestamp DESC 
        LIMIT 10
        """,
        session["user_id"],
    )
    return render_template("index.html", analyses=analyses)


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    """Upload and analyze policy text"""
    if request.method == "POST":
        text_content = request.form.get("policy_text")
        event_type = request.form.get("event_type")

        if not text_content:
            flash("Policy text cannot be empty", "error")
            return redirect(request.url)

        if not event_type:
            flash("Please select an event type", "error")
            return redirect(request.url)

        try:
            analysis_result = analyze_policy_text(text_content, event_type)

            analysis_id = db.execute(
                """
                INSERT INTO policy_analyses 
                    (user_id, event_type, text_content, analysis_result, risk_level) 
                VALUES (?, ?, ?, ?, ?)
                """,
                session["user_id"],
                event_type,
                text_content,
                json.dumps(analysis_result),
                analysis_result.get("risk_assessment", {}).get("level", "Unknown"),
            )

            flash("Policy text analyzed successfully!", "success")
            return render_template(
                "analysis.html",
                analysis=analysis_result,
                analysis_id=analysis_id,
            )

        except Exception as e:
            flash(f"Error analyzing policy: {str(e)}", "error")
            return redirect(request.url)

    return render_template("upload.html")


@app.route("/history")
@login_required
def history():
    """Show policy analysis history"""
    analyses = db.execute(
        """
        SELECT id, event_type, risk_level, timestamp 
        FROM policy_analyses 
        WHERE user_id = ? 
        ORDER BY timestamp DESC
        """,
        session["user_id"],
    )
    return render_template("history.html", analyses=analyses)


@app.route("/analysis/<int:analysis_id>")
@login_required
def analysis_detail(analysis_id):
    """Show detailed analysis of a specific policy"""
    rows = db.execute(
        """
        SELECT * FROM policy_analyses 
        WHERE id = ? AND user_id = ?
        """,
        analysis_id,
        session["user_id"],
    )

    if not rows:
        flash("Analysis not found", "error")
        return redirect("/history")

    row = rows[0]
    try:
        analysis_result = json.loads(row["analysis_result"])
    except Exception:
        # Fallback if older rows used repr/str
        analysis_result = {"raw_text": row["text_content"]}

    return render_template(
        "analysis.html",
        analysis=analysis_result,
        analysis_id=analysis_id,
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    """Log user in"""
    session.clear()

    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if not username:
            flash("Must provide username", "error")
            return render_template("login.html")

        if not password:
            flash("Must provide password", "error")
            return render_template("login.html")

        rows = db.execute("SELECT * FROM users WHERE username = ?", username)

        if len(rows) != 1 or not check_password_hash(rows[0]["hash"], password):
            flash("Invalid username and/or password", "error")
            return render_template("login.html")

        session["user_id"] = rows[0]["id"]
        flash("Logged in successfully!", "success")
        return redirect("/")

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Register user"""
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        confirmation = request.form.get("confirmation")

        if not username:
            flash("Must provide username", "error")
            return render_template("register.html")

        if not password:
            flash("Must provide password", "error")
            return render_template("register.html")

        if not confirmation:
            flash("Must confirm password", "error")
            return render_template("register.html")

        if password != confirmation:
            flash("Passwords must match", "error")
            return render_template("register.html")

        if not is_password_strong(password):
            flash(
                "Password must be at least 8 characters and include upper, lower, digit, and symbol.",
                "error",
            )
            return render_template("register.html")

        rows = db.execute("SELECT * FROM users WHERE username = ?", username)
        if len(rows) > 0:
            flash("Username already exists", "error")
            return render_template("register.html")

        try:
            hash_password = generate_password_hash(password)
            db.execute(
                "INSERT INTO users (username, hash) VALUES (?, ?)",
                username,
                hash_password,
            )
        except Exception as e:
            flash(f"Registration failed: {str(e)}", "error")
            return render_template("register.html")

        rows = db.execute("SELECT * FROM users WHERE username = ?", username)
        session["user_id"] = rows[0]["id"]

        flash("Registered successfully!", "success")
        return redirect("/")

    return render_template("register.html")


@app.route("/logout")
def logout():
    """Log user out"""
    session.clear()
    return redirect("/login")


if __name__ == "__main__":
    # Allow port override via environment variable for flexibility
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=True, host="127.0.0.1", port=port)
