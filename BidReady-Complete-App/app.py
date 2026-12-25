import os, csv, io, sqlite3, secrets, hashlib, hmac
from datetime import datetime, date
from functools import wraps
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, abort
from werkzeug.utils import secure_filename

BASE = Path(__file__).resolve().parent
DATA = Path(os.environ.get("BIDREADY_DATA", BASE / "data"))
UPLOADS = DATA / "uploads"
DATA.mkdir(exist_ok=True); UPLOADS.mkdir(exist_ok=True)
DB = DATA / "bidready.sqlite3"
SECRET = os.environ.get("BIDREADY_SECRET_KEY")
if not SECRET:
    SECRET = secrets.token_hex(32)
    print("WARNING: BIDREADY_SECRET_KEY is temporary. Set a persistent secret before production.")
app = Flask(__name__)
app.secret_key = SECRET
app.config.update(MAX_CONTENT_LENGTH=20 * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE","0")=="1")

ALLOWED = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".odt", ".ods", ".zip"}

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          name TEXT NOT NULL, organisation TEXT NOT NULL DEFAULT '', deadline TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS requirements(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          title TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'General', optional INTEGER NOT NULL DEFAULT 0,
          notes TEXT NOT NULL DEFAULT '', verified INTEGER NOT NULL DEFAULT 0, file_name TEXT NOT NULL DEFAULT '', stored_name TEXT NOT NULL DEFAULT '');
        """)
init_db()

def pw_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    return salt.hex() + "$" + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000).hex()
def pw_ok(password, encoded):
    try:
        s, h = encoded.split("$")
        return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(s), 310000).hex(), h)
    except Exception: return False

def csrf():
    if "csrf" not in session: session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]
@app.context_processor
def inject(): return {"csrf_token": csrf, "current_user": session.get("email")}
@app.before_request
def protect_post():
    if request.method == "POST":
        token = request.form.get("_csrf", "")
        if not token or not hmac.compare_digest(token, session.get("csrf", "")):
            abort(400, "Invalid or missing security token. Refresh and try again.")

def login_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not session.get("uid"): return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapped

def owned_project(pid):
    p = db().execute("SELECT * FROM projects WHERE id=? AND user_id=?", (pid, session["uid"])).fetchone()
    if not p: abort(404)
    return p

@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
    return resp

@app.get("/")
def home():
    if session.get("uid"): return redirect(url_for("dashboard"))
    return render_template("landing.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        email=request.form.get("email","").strip().lower(); password=request.form.get("password","")
        if len(email)>254 or "@" not in email or len(password)<12:
            flash("Enter a valid email and a password of at least 12 characters.")
        else:
            try:
                with db() as c:
                    c.execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)",
                              (email,pw_hash(password),datetime.utcnow().isoformat()))
                session.clear()
                u=db().execute("SELECT id,email FROM users WHERE email=?",(email,)).fetchone()
                session["uid"],session["email"]=u["id"],u["email"]
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError: flash("An account with that email already exists.")
    return render_template("auth.html", mode="Create account")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        email=request.form.get("email","").strip().lower(); password=request.form.get("password","")
        u=db().execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
        if u and pw_ok(password,u["password_hash"]):
            session.clear(); session["uid"],session["email"]=u["id"],u["email"]
            return redirect(url_for("dashboard"))
        flash("Email or password is incorrect.")
    return render_template("auth.html", mode="Sign in")

@app.post("/logout")
@login_required
def logout(): session.clear(); return redirect(url_for("home"))

@app.get("/dashboard")
@login_required
def dashboard():
    projects=db().execute("""SELECT p.*, COUNT(r.id) total,
      SUM(CASE WHEN r.verified=1 THEN 1 ELSE 0 END) verified
      FROM projects p LEFT JOIN requirements r ON r.project_id=p.id
      WHERE p.user_id=? GROUP BY p.id ORDER BY p.id DESC""",(session["uid"],)).fetchall()
    return render_template("dashboard.html", projects=projects)

@app.route("/projects/new", methods=["GET","POST"])
@login_required
def new_project():
    if request.method=="POST":
        name=request.form.get("name","").strip()
        if not name: flash("Project name is required.")
        else:
            with db() as c:
                c.execute("INSERT INTO projects(user_id,name,organisation,deadline,notes,created_at) VALUES(?,?,?,?,?,?)",
                  (session["uid"],name,request.form.get("organisation","").strip(),request.form.get("deadline",""),
                   request.form.get("notes","").strip(),datetime.utcnow().isoformat()))
                pid=c.execute("SELECT last_insert_rowid()").fetchone()[0]
            return redirect(url_for("project",pid=pid))
    return render_template("project_form.html")

@app.get("/projects/<int:pid>")
@login_required
def project(pid):
    p=owned_project(pid)
    reqs=db().execute("SELECT * FROM requirements WHERE project_id=? ORDER BY id DESC",(pid,)).fetchall()
    counts={"complete":sum(r["verified"] for r in reqs),"missing":sum(not r["verified"] for r in reqs)}
    return render_template("project.html",p=p,reqs=reqs,counts=counts)

@app.post("/projects/<int:pid>/delete")
@login_required
def delete_project(pid):
    owned_project(pid)
    with db() as c: c.execute("DELETE FROM projects WHERE id=?",(pid,))
    flash("Project deleted."); return redirect(url_for("dashboard"))

@app.post("/projects/<int:pid>/requirements")
@login_required
def add_requirement(pid):
    owned_project(pid); title=request.form.get("title","").strip()
    if not title: flash("Requirement title is required.")
    else:
        with db() as c:
            c.execute("INSERT INTO requirements(project_id,title,category,optional,notes) VALUES(?,?,?,?,?)",
              (pid,title,request.form.get("category","General").strip(),1 if request.form.get("optional") else 0,request.form.get("notes","").strip()))
    return redirect(url_for("project",pid=pid))

@app.post("/requirements/<int:rid>/toggle")
@login_required
def toggle_requirement(rid):
    r=db().execute("""SELECT r.*,p.user_id,p.id pid FROM requirements r JOIN projects p ON p.id=r.project_id
                      WHERE r.id=? AND p.user_id=?""",(rid,session["uid"])).fetchone()
    if not r: abort(404)
    with db() as c: c.execute("UPDATE requirements SET verified=? WHERE id=?",(0 if r["verified"] else 1,rid))
    return redirect(url_for("project",pid=r["pid"]))

@app.post("/requirements/<int:rid>/delete")
@login_required
def delete_requirement(rid):
    r=db().execute("SELECT r.id,r.project_id FROM requirements r JOIN projects p ON p.id=r.project_id WHERE r.id=? AND p.user_id=?",(rid,session["uid"])).fetchone()
    if not r: abort(404)
    with db() as c: c.execute("DELETE FROM requirements WHERE id=?",(rid,))
    return redirect(url_for("project",pid=r["project_id"]))

@app.post("/requirements/<int:rid>/upload")
@login_required
def upload_requirement(rid):
    r=db().execute("SELECT r.id,r.project_id FROM requirements r JOIN projects p ON p.id=r.project_id WHERE r.id=? AND p.user_id=?",(rid,session["uid"])).fetchone()
    if not r: abort(404)
    f=request.files.get("document")
    if not f or not f.filename: flash("Choose a file first."); return redirect(url_for("project",pid=r["project_id"]))
    original=secure_filename(f.filename); ext=Path(original).suffix.lower()
    if ext not in ALLOWED: flash("This file type is not allowed."); return redirect(url_for("project",pid=r["project_id"]))
    stored=secrets.token_hex(16)+ext; f.save(UPLOADS/stored)
    with db() as c: c.execute("UPDATE requirements SET file_name=?,stored_name=? WHERE id=?",(original,stored,rid))
    flash("File stored on this server. Confirm its contents and suitability manually.")
    return redirect(url_for("project",pid=r["project_id"]))

@app.get("/reports/<int:pid>.csv")
@login_required
def report_csv(pid):
    p=owned_project(pid); reqs=db().execute("SELECT * FROM requirements WHERE project_id=?",(pid,)).fetchall()
    out=io.StringIO(); w=csv.writer(out); w.writerow(["BidReady administrative readiness report"])
    w.writerow(["Project",p["name"]]); w.writerow(["Organisation",p["organisation"]]); w.writerow(["Deadline",p["deadline"]])
    w.writerow(["Requirement","Category","Optional","Status","Attached file","Notes"])
    for r in reqs: w.writerow([r["title"],r["category"],"Yes" if r["optional"] else "No","Marked verified" if r["verified"] else "Needs review",r["file_name"],r["notes"]])
    data=io.BytesIO(("\ufeff"+out.getvalue()).encode("utf-8")); data.seek(0)
    return send_file(data,mimetype="text/csv",as_attachment=True,download_name="bidready-report.csv")

@app.get("/pricing")
def pricing(): return render_template("pricing.html")

@app.get("/health")
def health(): return {"status":"ok","app":"BidReady"}

@app.errorhandler(413)
def too_large(e): return "Upload too large. Maximum file size is 20 MB.",413

if __name__=="__main__":
    app.run(host="127.0.0.1",port=int(os.environ.get("PORT",5000)),debug=False)
