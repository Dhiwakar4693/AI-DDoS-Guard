import os
import re
import time
import secrets
import threading

from datetime import datetime, timezone
from functools import wraps

from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from dotenv import load_dotenv

from database import (
    init_db,
    save_event,
    list_events,
    stats,
    recent_features
)

from detector import AnomalyDetector


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

load_dotenv()

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16384

PORT = int(os.getenv("PORT", 10000))

ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")

ALLOWED_ORIGINS = [
    x.strip().rstrip("/")
    for x in os.getenv(
        "ALLOWED_ORIGINS",
        "https://dhiwakar4693.github.io/portfolio/"
    ).split(",")
    if x.strip()
]

# CORS for public website tracking
CORS(
    app,
    resources={
        r"/api/track": {
            "origins": ALLOWED_ORIGINS,
            "methods": ["POST", "OPTIONS"],
            "allow_headers": ["Content-Type"]
        }
    }
)


# --------------------------------------------------
# DATABASE AND ML INITIALIZATION
# --------------------------------------------------

init_db()

detector = AnomalyDetector()

hits = {}
lock = threading.Lock()


# --------------------------------------------------
# IP ADDRESS DETECTION
# --------------------------------------------------

def ip_address():

    # Trust forwarding headers only when explicitly enabled behind a trusted proxy.
    if os.getenv("TRUST_PROXY") == "1":

        forwarded = (
            request.headers.get("X-Vercel-Forwarded-For")
            or request.headers.get("X-Forwarded-For")
        )
        if forwarded:
            # Forwarded-for may contain a comma-separated chain; use the client address.
            return forwarded.split(",", 1)[0].strip()[:64]

        x = (
            request.headers.get("CF-Connecting-IP")
            or request.headers.get("X-Real-IP")
        )

        if x:
            return x[:64]

    return (request.remote_addr or "unknown")[:64]


# --------------------------------------------------
# ADMIN AUTHENTICATION
# --------------------------------------------------

def admin(f):

    @wraps(f)
    def w(*args, **kwargs):

        if not ADMIN_TOKEN:
            return jsonify(
                error="Admin token is not configured"
            ), 503

        got = request.headers.get(
            "Authorization", ""
        )

        if got.startswith("Bearer "):
            got = got[7:]

        if not secrets.compare_digest(
            got,
            ADMIN_TOKEN
        ):
            return jsonify(
                error="Unauthorized"
            ), 401

        return f(*args, **kwargs)

    return w


# --------------------------------------------------
# HOME DASHBOARD
# --------------------------------------------------

@app.get("/")
def dashboard():

    return render_template("dashboard.html")


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.get("/health")
def health():

    return jsonify(
        status="ok",
        model=detector.status()
    ), 200


# --------------------------------------------------
# WEBSITE VISITOR TRACKING
# --------------------------------------------------

@app.post("/api/track")
def track():

    d = request.get_json(silent=True) or {}

    path = str(
        d.get("path", "/")
    )[:300]

    if (
        not path.startswith("/")
        or re.search(r"[\r\n]", path)
    ):
        return jsonify(
            error="Invalid path"
        ), 400

    path = (
        path.split("?", 1)[0]
        .split("#", 1)[0]
    )

    ip = ip_address()

    now = time.time()

    # Request rate calculation
    with lock:

        bucket = hits.setdefault(ip, [])

        bucket[:] = [
            t for t in bucket
            if now - t < 60
        ]

        bucket.append(now)

        rpm = len(bucket)

    # Feature extraction
    feat = {
        "requests_per_minute": rpm,
        "requests_per_second_est": rpm / 60,
        "path_length": len(path)
    }

    # ML detection
    det = detector.analyze(feat)

    # Event information
    event = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "ip": ip,

        "path": path,

        "event_type": str(
            d.get("event_type", "page_view")
        )[:32],

        "referrer": str(
            d.get("referrer", "")
        )[:300],

        "user_agent": request.headers.get(
            "User-Agent", ""
        )[:300],

        "requests_per_minute": rpm,

        "requests_per_second_est": rpm / 60,

        "anomaly": det["anomaly"],

        "severity": det["severity"],

        "ml_status": det["ml_status"],

        "ml_score": det["ml_score"],

        "reasons": det["reasons"]
    }

    # Save event
    save_event(event)

    return jsonify(
        ok=True,
        detection=det
    ), 202


# --------------------------------------------------
# ADMIN STATISTICS
# --------------------------------------------------

@app.get("/api/admin/stats")
@admin
def admin_stats():

    return jsonify(stats())


# --------------------------------------------------
# ADMIN EVENT HISTORY
# --------------------------------------------------

@app.get("/api/admin/events")
@admin
def admin_events():

    limit = request.args.get(
        "limit",
        100,
        type=int
    )

    limit = min(max(limit, 1), 500)

    return jsonify(
        list_events(limit)
    )


# --------------------------------------------------
# ML MODEL STATUS
# --------------------------------------------------

@app.get("/api/admin/model")
@admin
def model():

    return jsonify(
        detector.status()
    )


# --------------------------------------------------
# TRAIN MACHINE LEARNING MODEL
# --------------------------------------------------

@app.post("/api/admin/train")
@admin
def train():

    try:

        features = recent_features(5000)

        result = detector.train(features)

        return jsonify(result), (
            200 if result.get("ok") else 400
        )

    except Exception as e:

        app.logger.exception(
            "Model training failed"
        )

        return jsonify(
            ok=False,
            message="Model training failed"
        ), 500


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(error):

    return jsonify(
        error="Request payload too large"
    ), 413


@app.errorhandler(500)
def internal_error(error):

    app.logger.exception(
        "Internal server error"
    )

    return jsonify(
        error="Internal server error"
    ), 500


# --------------------------------------------------
# APPLICATION START
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=PORT,
        debug=False
    )
