# ============================================================
#  dashboard/app.py  —  CyberNix Aegis SIEM
#  Adaptive Generative AI Honeypot  |  Module 8
# ============================================================

import os, sys, json, functools
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from flask import (Flask, render_template, jsonify, request,
                   redirect, url_for, session, flash)
from dashboard.data import (
    get_stats, get_events, get_commands, get_sessions, get_session,
    get_alerts, get_alert_stats, get_mitre_stats, get_ioc_summary,
    get_active_persona, set_active_persona, search_events,
    get_timeline, PERSONAS, check_credentials
)

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = os.environ.get("DASHBOARD_SECRET","cybernix-aegis-secret-2026")

# ── Auth decorator ────────────────────────────────────────
def login_required(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

# ── Auth routes ───────────────────────────────────────────
@app.route("/login", methods=["GET","POST"])
def login():
    error = None
    if request.method == "POST":
        email = request.form.get("email","").strip()
        password = request.form.get("password","").strip()
        if check_credentials(email, password):
            session["logged_in"] = True
            session["user_email"] = email
            return redirect(url_for("index"))
        else:
            error = "Invalid credentials. Access denied."
    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ── Dashboard pages ───────────────────────────────────────
@app.route("/")
@login_required
def index():
    return render_template("index.html",
        stats=get_stats(), alerts=get_alerts(5),
        sessions=get_sessions(5), mitre=get_mitre_stats(),
        commands=get_commands(25), active_persona=get_active_persona(),
        timeline=get_timeline()
    )

@app.route("/sessions/")
@login_required
def sessions():
    return render_template("sessions.html", sessions=get_sessions(100))

@app.route("/sessions/<sid>")
@login_required
def session_detail(sid):
    return render_template("session_detail.html",
                           session=get_session(sid), session_id=sid)

@app.route("/sessions/<sid>/replay")
@login_required
def session_replay(sid):
    return render_template("session_replay.html",
                           session=get_session(sid), session_id=sid)

@app.route("/alerts/")
@login_required
def alerts():
    return render_template("alerts.html",
                           alerts=get_alerts(200), stats=get_alert_stats())

@app.route("/personas/")
@login_required
def personas():
    return render_template("personas.html",
                           personas=PERSONAS, active=get_active_persona())

@app.route("/analytics/")
@login_required
def analytics():
    return render_template("analytics.html",
                           stats=get_stats(), mitre=get_mitre_stats(),
                           timeline=get_timeline())

@app.route("/ioc/")
@login_required
def ioc():
    return render_template("ioc.html",
                           ioc=get_ioc_summary(), mitre=get_mitre_stats())

@app.route("/search/")
@login_required
def search():
    q = request.args.get("q","")
    results = search_events(q, 100) if q else []
    return render_template("search.html", query=q, results=results)

# ── JSON API ──────────────────────────────────────────────
@app.route("/api/stats")
@login_required
def api_stats():
    return jsonify(get_stats())

@app.route("/api/live")
@login_required
def api_live():
    return jsonify(get_events(20))

@app.route("/api/commands")
@login_required
def api_commands():
    return jsonify(get_commands(50))

@app.route("/api/alerts")
@login_required
def api_alerts():
    return jsonify(get_alerts(50))

@app.route("/api/sessions")
@login_required
def api_sessions():
    return jsonify(get_sessions(50))

@app.route("/api/mitre")
@login_required
def api_mitre():
    return jsonify(get_mitre_stats())

@app.route("/api/ioc")
@login_required
def api_ioc():
    return jsonify(get_ioc_summary())

@app.route("/api/timeline")
@login_required
def api_timeline():
    return jsonify(get_timeline())

@app.route("/api/persona/active")
@login_required
def api_persona_active():
    return jsonify({"active": get_active_persona()})

@app.route("/api/persona/set", methods=["POST"])
@login_required
def api_persona_set():
    data = request.get_json() or {}
    ok   = set_active_persona(data.get("persona_id",""))
    return jsonify({"success": ok, "active": get_active_persona()})

@app.route("/api/search")
@login_required
def api_search():
    q = request.args.get("q","")
    return jsonify(search_events(q, 50))

if __name__ == "__main__":
    port = int(os.environ.get("DASHBOARD_PORT", 5000))
    print(f"\n  ✦ CyberNix Aegis SIEM → http://localhost:{port}\n")
    app.run(host="0.0.0.0", port=port, debug=False)
