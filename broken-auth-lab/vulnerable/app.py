from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
import hashlib, time, zlib

app = Flask(__name__)
app.secret_key = "weak-secret-key-123"  # intentional

USERS = [{
    "id": 1,
    "username": "admin",
    "email": "admin@example.com",
    "password": hashlib.md5("password123".encode()).hexdigest(),  # intentional MD5
    "is_admin": True,
    "failed_attempts": 0,
    "last_failed_attempt": None,
    "security_question": "Pet name?",
    "security_answer": "fluffy"
}]
RESET_TOKENS = {}  # never expires

def predictable_session_id(username: str) -> str:
    return f"session_{username}_{abs(zlib.crc32(username.encode()))}"

def get_current_user():
    uid = session.get("user_id")
    return next((u for u in USERS if u["id"] == uid), None)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        user = next((u for u in USERS if u["username"] == username), None)
        if not user:
            flash("Invalid credentials")
            return redirect(url_for("login"))
        if hashlib.md5(password.encode()).hexdigest() != user["password"]:
            user["failed_attempts"] += 1
            user["last_failed_attempt"] = time.strftime("%Y-%m-%d %H:%M:%S")
            flash("Invalid credentials")
            return redirect(url_for("login"))
        sid = predictable_session_id(username)
        session["session_id"] = sid
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        flash(f"Logged in as {username}. Predictable SID set.")
        return redirect(url_for("dashboard"))
    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    user = get_current_user()
    if not user: return redirect(url_for("login"))
    return render_template("dashboard.html", user=user, session=session)

@app.route("/profile")
def profile():
    user = get_current_user()
    if not user: return redirect(url_for("login"))
    return render_template("profile.html", user=user, session=session)

@app.route("/admin")
def admin():
    # broken access control (any logged-in user)
    user = get_current_user()
    if not user: return redirect(url_for("login"))
    return render_template("admin.html", user=user, users=USERS, session=session)

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.")
    return redirect(url_for("index"))

@app.route("/forgot-password", methods=["GET","POST"])
def forgot_password():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        user = next((u for u in USERS if u["username"] == username), None)
        if not user:
            flash("If the account exists, a link was sent.")
            return redirect(url_for("forgot_password"))
        ts = int(time.time())
        token = f"reset_{username}_{ts}"
        RESET_TOKENS[token] = username   # never expires
        flash(f"Reset link: /reset-password?token={token}")
        return redirect(url_for("forgot_password"))
    return render_template("forgot_password.html")

@app.route("/reset-password", methods=["GET","POST"])
def reset_password():
    token = request.args.get("token") or request.form.get("token")
    if request.method == "POST":
        new_pw = request.form.get("password","")
        uname = RESET_TOKENS.get(token)
        user = next((u for u in USERS if u["username"] == uname), None)
        if user and new_pw:
            user["password"] = hashlib.md5(new_pw.encode()).hexdigest()
            flash("Password reset.")
            return redirect(url_for("login"))
        flash("Invalid token.")
        return redirect(url_for("reset_password", token=token or ""))
    return f"""
    <h1>Reset Password</h1>
    <form method="POST">
      <input type="hidden" name="token" value="{token or ''}">
      <input type="password" name="password" placeholder="New password">
      <button type="submit">Set</button>
    </form>
    """

@app.route("/api/users")
def api_users():
    return jsonify(USERS)

@app.route("/api/user/<int:uid>")
def api_user(uid):
    u = next((u for u in USERS if u["id"] == uid), None)
    if not u: return jsonify({"error":"not found"}), 404
    return jsonify(u)

if __name__ == "__main__":
    app.run(debug=True, port=5001)
