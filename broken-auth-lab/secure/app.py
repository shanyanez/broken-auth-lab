from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from datetime import timedelta, datetime
import secrets, time

app = Flask(__name__)

# Strong secret key; in real life load from env
app.config["SECRET_KEY"] = secrets.token_urlsafe(32)

# Cookie/session hardening (Secure=False for localhost HTTP; set True if using HTTPS)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=False,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

# Rate limiting
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])

# Timed, signed tokens for password reset
ts = URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="pwd-reset")

# In-memory "DB"
USERS = [{
    "id": 1,
    "username": "admin",
    "email": "admin@example.com",
    "password": generate_password_hash("password123", method="pbkdf2:sha256", salt_length=16),
    "is_admin": True,
    "failed_attempts": 0,
    "locked_until": 0.0,
    "security_question": "Pet name?",
    "security_answer": "fluffy"  # in a real app you would hash or avoid these
}]
USED_RESET_TOKENS = set()

# ---------- helpers ----------
def now() -> float:
    return time.time()

def current_user():
    uid = session.get("user_id")
    return next((u for u in USERS if u["id"] == uid), None)

def login_required():
    if not session.get("user_id"):
        return False
    return True

def admin_required():
    u = current_user()
    return bool(u and u.get("is_admin"))

def rotate_session():
    # prevent fixation: clear and give new SID + CSRF
    session.clear()
    session["sid"] = secrets.token_urlsafe(32)
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True

# CSRF for POST/PUT/DELETE (simple implementation)
CSRF_EXEMPT = set(["/reset-password"])  # POST here still uses token, but allow GET token param
@app.before_request
def csrf_protect():
    if request.method in ("POST", "PUT", "DELETE"):
        if request.path not in CSRF_EXEMPT:
            token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not token or token != session.get("csrf_token"):
                abort(400, description="CSRF token missing or invalid")

@app.context_processor
def inject_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"]}

# ---------- routes ----------
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/login", methods=["GET","POST"])
@limiter.limit("5 per minute")
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        user = next((u for u in USERS if u["username"] == username), None)
        if not user:
            flash("Invalid credentials")
            return redirect(url_for("login"))

        # lockout after repeated failures
        if user["locked_until"] > now():
            wait = int(user["locked_until"] - now())
            flash(f"Account locked. Try again in ~{wait} sec.")
            return redirect(url_for("login"))

        if not check_password_hash(user["password"], password):
            user["failed_attempts"] += 1
            if user["failed_attempts"] >= 5:
                user["locked_until"] = now() + 10 * 60  # 10 minutes
                user["failed_attempts"] = 0
            flash("Invalid credentials")
            return redirect(url_for("login"))

        # success: rotate session and set identity
        rotate_session()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        flash(f"Welcome, {user['username']}.")
        return redirect(url_for("dashboard"))
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.")
    return redirect(url_for("index"))

@app.route("/dashboard")
def dashboard():
    if not login_required(): return redirect(url_for("login"))
    return render_template("dashboard.html", user=current_user())

@app.route("/profile")
def profile():
    if not login_required(): return redirect(url_for("login"))
    u = current_user()
    # Do NOT show password hashes or security answers
    safe = {k: u[k] for k in ("id","username","email")}
    return render_template("profile.html", user=safe)

@app.route("/admin")
def admin():
    if not login_required(): return redirect(url_for("login"))
    if not admin_required(): abort(403)
    # Show limited user info
    safe_users = [{"id": u["id"], "username": u["username"], "email": u["email"], "is_admin": u["is_admin"]} for u in USERS]
    return render_template("admin.html", users=safe_users, user=current_user())

@app.route("/forgot-password", methods=["GET","POST"])
@limiter.limit("5 per hour")
def forgot_password():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        user = next((u for u in USERS if u["username"] == username), None)
        # Do not enumerate users
        if not user:
            flash("If the account exists, we sent instructions.")
            return redirect(url_for("forgot_password"))
        token = ts.dumps(user["username"])
        # In a real app, email the link. For the lab, display it once:
        flash(f"Reset link (15 min): /reset-password?token={token}")
        return redirect(url_for("forgot_password"))
    return render_template("forgot_password.html")

@app.route("/reset-password", methods=["GET","POST"])
def reset_password():
    if request.method == "GET":
        # just render a small form if token looks present
        return render_template("reset.html", token=request.args.get("token",""))
    # POST: verify CSRF (handled by before_request) and token
    token = request.form.get("token","")
    try:
        if token in USED_RESET_TOKENS: raise BadSignature("used")
        username = ts.loads(token, max_age=15*60)
    except SignatureExpired:
        flash("Reset link expired.")
        return redirect(url_for("login"))
    except BadSignature:
        flash("Invalid reset link.")
        return redirect(url_for("login"))
    new_pw = request.form.get("password","")
    if not new_pw:
        flash("Password required.")
        return redirect(url_for("reset_password") + f"?token={token}")
    user = next((u for u in USERS if u["username"] == username), None)
    if not user:
        flash("Account not found.")
        return redirect(url_for("login"))
    user["password"] = generate_password_hash(new_pw, method="pbkdf2:sha256", salt_length=16)
    USED_RESET_TOKENS.add(token)  # single-use
    flash("Password updated.")
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True, port=5002)
