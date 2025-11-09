import os
import sqlite3
from flask import Flask, request, g, render_template_string, redirect, url_for, flash, send_from_directory, make_response

APP_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(APP_DIR, "uploads")
DB_PATH = os.path.join(APP_DIR, "vuln_users.db")

os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = "lab-secret-key"  # weak/hardcoded on purpose for testing
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  # 5MB

# Simple template strings (intentionally minimal)
WELCOME_HTML = """
<h1>Vulnerable Test App</h1>
<ul>
  <li><a href="/server-info">/server-info</a> - returns Server header (Apache/2.4.49)</li>
  <li><a href="/user?name=admin">/user?name=...</a> - SQL injection demo</li>
  <li><a href="/xss?msg=hello">/xss?msg=...</a> - reflected XSS demo</li>
  <li><a href="/upload">/upload</a> - insecure file upload</li>
  <li><a href="/admin">/admin</a> - weak admin login</li>
</ul>
<p><b>Warning:</b> This app is intentionally vulnerable — run only in an isolated lab.</p>
"""

UPLOAD_FORM = """
<h2>Upload a file</h2>
<form method="post" enctype="multipart/form-data">
  <input type="file" name="file"/><br/><br/>
  <input type="submit" value="Upload"/>
</form>
<p>Saved files:</p>
<ul>
  {% for f in files %}
    <li><a href="/uploads/{{f}}">{{f}}</a></li>
  {% endfor %}
</ul>
"""

ADMIN_FORM = """
<h2>Admin Login</h2>
<form method="post">
  Username: <input name="username"/><br/>
  Password: <input name="password" type="password"/><br/>
  <input type="submit" value="Login"/>
</form>
{% with messages = get_flashed_messages() %}
  {% if messages %}
    <ul>
      {% for msg in messages %}
        <li>{{msg}}</li>
      {% endfor %}
    </ul>
  {% endif %}
{% endwith %}
"""

# --- Database helpers (simple SQLite) ---
def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = sqlite3.connect(DB_PATH)
        g._database = db
    return db

def init_db():
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    # USERS table with some sample rows
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT,
      fullname TEXT,
      email TEXT
    )
    """)
    # Insert sample data if empty
    cur.execute("SELECT count(*) FROM users")
    if cur.fetchone()[0] == 0:
        cur.executemany("INSERT INTO users (username, fullname, email) VALUES (?, ?, ?)", [
            ("alice", "Alice A", "alice@example.local"),
            ("bob", "Bob B", "bob@example.local"),
            ("admin", "Administrator", "admin@example.local"),
        ])
    db.commit()
    db.close()

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()

# --- Routes ---

@app.route("/")
def index():
    # Basic welcome page
    resp = make_response(render_template_string(WELCOME_HTML))
    # Intentionally lie in the Server header to simulate an old Apache version.
    # This helps scanners / CVE-matchers that rely on server banners.
    resp.headers["Server"] = "Apache/2.4.49"
    return resp

@app.route("/server-info")
def server_info():
    # Return a small JSON + header with a product/version that matches a vulnerable fingerprint
    resp = make_response({"server": "Apache", "version": "2.4.49"})
    resp.headers["Server"] = "Apache/2.4.49"
    return resp

@app.route("/user")
def user_search():
    """
    Vulnerable to SQL injection: query parameter 'name' is concatenated directly into SQL.
    Example (vulnerable): /user?name=admin
    This is intentionally insecure to let scanners detect unsafe SQL usage.
    """
    name = request.args.get("name", "")
    db = get_db()
    cur = db.cursor()
    # INTENTIONALLY VULNERABLE: DO NOT DO THIS IN REAL CODE
    query = "SELECT id, username, fullname, email FROM users WHERE username = '%s' LIMIT 10" % name
    try:
        cur.execute(query)  # vulnerable concatenation
        rows = cur.fetchall()
    except Exception as e:
        return f"Database error: {e}", 500
    html = "<h2>Search results for: {}</h2><ul>".format(name)
    for r in rows:
        html += "<li>{} - {} - {}</li>".format(r[1], r[2], r[3])
    html += "</ul>"
    # Expose the constructed query in the response intentionally (for scanner visibility)
    html += "<pre>SQL: {}</pre>".format(query)
    # Add Server header for fingerprinting
    resp = make_response(html)
    resp.headers["Server"] = "Apache/2.4.49"
    return resp

@app.route("/xss")
def xss_reflect():
    """
    Reflected XSS: writes the 'msg' param back into HTML without encoding.
    """
    msg = request.args.get("msg", "")
    html = "<h2>Reflected message</h2><div>{}</div>".format(msg)  # intentionally not escaped
    resp = make_response(html)
    resp.headers["Server"] = "Apache/2.4.49"
    return resp

@app.route("/upload", methods=["GET", "POST"])
def upload():
    """
    Insecure file upload: accepts any file and saves it with submitted filename.
    No validation of extension, mime type, or filename.
    """
    if request.method == "POST":
        f = request.files.get("file")
        if not f:
            flash("No file provided")
            return redirect(url_for("upload"))
        filename = f.filename or "unnamed"
        save_path = os.path.join(UPLOAD_DIR, filename)
        # INTENTIONALLY insecure: no filename sanitization or validation
        f.save(save_path)
        flash(f"Saved {filename}")
        return redirect(url_for("upload"))
    files = os.listdir(UPLOAD_DIR)
    resp = make_response(render_template_string(UPLOAD_FORM, files=files))
    resp.headers["Server"] = "Apache/2.4.49"
    return resp

@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    # Serve uploaded files (insecure; for testing only)
    return send_from_directory(UPLOAD_DIR, filename)

@app.route("/admin", methods=["GET", "POST"])
def admin():
    """
    Weak hard-coded credentials for admin (username: admin, password: password123)
    Useful to test auth discovery or scanning for common credentials.
    """
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username == "admin" and password == "password123":
            return "<h2>Welcome, admin!</h2><p>Secret admin area (lab only).</p>"
        else:
            flash("Incorrect credentials")
            return redirect(url_for("admin"))
    resp = make_response(render_template_string(ADMIN_FORM))
    resp.headers["Server"] = "Apache/2.4.49"
    return resp

# --- Initialization ---
if __name__ == "__main__":
    init_db()
    print("Starting vulnerable Flask test app on http://0.0.0.0:5000")
    print("WARNING: This app is intentionally insecure. Run in a lab only.")
    # debug=True on purpose (shows stacktraces and debug info) — do not enable on public hosts.
    app.run(host="0.0.0.0", port=5000, debug=True)
