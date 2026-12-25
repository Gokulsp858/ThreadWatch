import os
import secrets

from pathlib import Path

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    jsonify,
    session,
    abort
)

from .database import (
    init_db,
    get_alerts,
    generate_live_alert
)

from src.mitre_mapper import MitreMapper


BASE_DIR = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static")
)

app.config["SECRET_KEY"] = (
    os.environ.get("SECRET_KEY")
    or secrets.token_hex(32)
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("RENDER") == "true"
)

init_db()

mitre_mapper = MitreMapper()


def calculate_counts(alerts):

    return {
        "total": len(alerts),

        "high": sum(
            a["severity"] == "HIGH"
            for a in alerts
        ),

        "medium": sum(
            a["severity"] == "MEDIUM"
            for a in alerts
        ),

        "low": sum(
            a["severity"] == "LOW"
            for a in alerts
        ),

        "info": sum(
            a["severity"] == "INFO"
            for a in alerts
        ),

        "new": sum(
            a["status"] == "New"
            for a in alerts
        ),

        "investigating": sum(
            a["status"] == "Investigating"
            for a in alerts
        ),

        "resolved": sum(
            a["status"] == "Resolved"
            for a in alerts
        )
    }


def calculate_mitre_stats(alerts):

    mapped_alerts = [
        alert for alert in alerts
        if alert.get("mitre_id")
    ]

    techniques = {}
    tactics = {}

    for alert in mapped_alerts:

        technique_id = alert["mitre_id"]

        if technique_id not in techniques:

            techniques[technique_id] = {
                "name": alert["mitre_technique"],
                "count": 0,
                "url": alert["mitre_url"]
            }

        techniques[technique_id]["count"] += 1

        tactic_names = alert["mitre_tactic"].split(", ")

        for tactic in tactic_names:

            tactics[tactic] = tactics.get(
                tactic, 0
            ) + 1

    total = len(alerts)
    mapped = len(mapped_alerts)

    return {
        "mapped": mapped,
        "unmapped": total - mapped,
        "unique_techniques": len(techniques),
        "unique_tactics": len(tactics),
        "coverage": round(
            mapped / total * 100, 2
        ) if total else 0.0,
        "techniques": techniques,
        "tactics": tactics
    }


def get_enriched_alerts():

    generate_live_alert()

    alerts = get_alerts()

    user_statuses = session.get(
        "alert_statuses", {}
    )

    for alert in alerts:

        alert_id = str(alert["id"])

        alert["status"] = user_statuses.get(
            alert_id,
            "New"
        )

    return mitre_mapper.enrich_alerts(alerts)


@app.after_request
def response_headers(response):

    response.headers["Cache-Control"] = "no-store"

    response.headers[
        "X-Content-Type-Options"
    ] = "nosniff"

    response.headers[
        "X-Frame-Options"
    ] = "DENY"

    return response


@app.route("/")
def dashboard():

    alerts = get_enriched_alerts()

    return render_template(
        "demo.html",
        alerts=alerts,
        counts=calculate_counts(alerts),
        mitre_stats=calculate_mitre_stats(alerts)
    )


@app.route("/api/alerts")
def api_alerts():

    alerts = get_enriched_alerts()

    return jsonify({
        "alerts": alerts,
        "counts": calculate_counts(alerts),
        "mitre_stats": calculate_mitre_stats(alerts),
        "demo_mode": True
    })


@app.route("/api/mitre")
def api_mitre():

    alerts = get_enriched_alerts()

    return jsonify(
        calculate_mitre_stats(alerts)
    )


@app.route(
    "/alert/<int:alert_id>/status",
    methods=["POST"]
)
def update_status(alert_id):

    new_status = request.form.get("status", "")

    allowed = {
        "New",
        "Investigating",
        "Resolved"
    }

    if new_status not in allowed:
        abort(400)

    valid_ids = {
        str(alert["id"])
        for alert in get_alerts()
    }

    if str(alert_id) not in valid_ids:
        abort(404)

    statuses = {
        key: value
        for key, value in session.get(
            "alert_statuses", {}
        ).items()
        if key in valid_ids
    }

    statuses[str(alert_id)] = new_status

    session["alert_statuses"] = statuses

    return redirect(url_for("dashboard"))


@app.route("/health")
def health():

    return jsonify({
        "application": "ThreadWatch",
        "status": "healthy",
        "mode": "simulation"
    })


if __name__ == "__main__":

    print("[+] ThreadWatch Live Demo")
    print("[+] Simulation mode enabled")
    print("[+] Dashboard: http://127.0.0.1:5002")
    print("[+] No real monitoring modules started")

    app.run(
        host="127.0.0.1",
        port=5002,
        debug=False
    )
