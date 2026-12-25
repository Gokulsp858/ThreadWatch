from pathlib import Path

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    jsonify
)

from .database import (
    init_db,
    get_alerts,
    update_alert_status
)

from .mitre_mapper import MitreMapper


BASE_DIR = Path(__file__).resolve().parent.parent


app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static")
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
    unmapped = total - mapped

    coverage = round(
        (mapped / total) * 100, 2
    ) if total else 0.0

    return {
        "mapped": mapped,
        "unmapped": unmapped,
        "unique_techniques": len(techniques),
        "unique_tactics": len(tactics),
        "coverage": coverage,
        "techniques": techniques,
        "tactics": tactics
    }


def get_enriched_alerts():

    alerts = get_alerts()

    return mitre_mapper.enrich_alerts(alerts)


@app.route("/")
def dashboard():

    alerts = get_enriched_alerts()

    return render_template(
        "index.html",
        alerts=alerts,
        counts=calculate_counts(alerts),
        mitre_stats=calculate_mitre_stats(alerts)
    )


@app.route("/api/alerts", methods=["GET"])
def api_alerts():

    alerts = get_enriched_alerts()

    response = jsonify({
        "alerts": alerts,
        "counts": calculate_counts(alerts),
        "mitre_stats": calculate_mitre_stats(alerts)
    })

    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/api/mitre", methods=["GET"])
def api_mitre():

    alerts = get_enriched_alerts()

    response = jsonify(
        calculate_mitre_stats(alerts)
    )

    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/alert/<int:alert_id>/status", methods=["POST"])
def update_status(alert_id):

    new_status = request.form.get("status", "")

    update_alert_status(
        alert_id,
        new_status
    )

    return redirect(url_for("dashboard"))


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )
