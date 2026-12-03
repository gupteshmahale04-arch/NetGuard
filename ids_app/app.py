"""Network Intrusion Detection - Flask server for the trained KNN pipeline."""
import io
import os
import warnings

import joblib
import pandas as pd
from flask import Flask, jsonify, render_template, request

warnings.filterwarnings("ignore")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "knn_intrusion_model.joblib")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB upload cap

artifact = joblib.load(MODEL_PATH)
pipeline = artifact["pipeline"]
label_encoder = artifact["label_encoder"]
FEATURES = artifact["feature_names"]
CLASSES = list(label_encoder.classes_)
CATEGORICAL = ["protocol_type", "service"]
INT_COLS = {
    "packets_fwd", "packets_bwd", "syn_count", "rst_count", "failed_logins",
    "connection_count", "srv_count", "dst_host_count",
    "unique_ports_contacted", "login_success",
}


def clean_frame(df: pd.DataFrame) -> pd.DataFrame:
    missing = [c for c in FEATURES if c not in df.columns]
    if missing:
        raise ValueError("Missing columns: " + ", ".join(missing))
    df = df[FEATURES].copy()
    for c in FEATURES:
        if c not in CATEGORICAL:
            df[c] = pd.to_numeric(df[c], errors="raise")
    for c in CATEGORICAL:
        df[c] = df[c].astype(str).str.strip().str.lower()
    return df.fillna(0)


def run_model(df: pd.DataFrame):
    X = clean_frame(df)
    proba = pipeline.predict_proba(X)
    # pipeline classes_ are the label strings (model was fit on raw labels)
    classes = list(pipeline.classes_)
    results = []
    for row in proba:
        idx = int(row.argmax())
        results.append({
            "prediction": classes[idx],
            "confidence": float(row[idx]),
            "probabilities": {c: float(p) for c, p in zip(classes, row)},
        })
    return results


from sniffer import LiveMonitor, list_interfaces  # noqa: E402

monitor = LiveMonitor(lambda row: run_model(pd.DataFrame([row]))[0])


@app.route("/api/live/interfaces")
def live_interfaces():
    return jsonify(list_interfaces())


@app.route("/api/live/start", methods=["POST"])
def live_start():
    d = request.get_json(silent=True) or {}
    try:
        monitor.start(mode=d.get("mode", "live"), iface=d.get("iface") or None,
                      threshold=d.get("threshold"))
    except Exception as exc:
        return jsonify(error=str(exc)), 400
    return jsonify(ok=True)


@app.route("/api/live/stop", methods=["POST"])
def live_stop():
    monitor.stop()
    return jsonify(ok=True)


@app.route("/api/live/clear", methods=["POST"])
def live_clear():
    monitor.clear()
    return jsonify(ok=True)


@app.route("/api/live/status")
def live_status():
    return jsonify(monitor.snapshot(after=int(request.args.get("after", 0))))


@app.route("/")
def index():
    return render_template("index.html", classes=CLASSES)


@app.route("/api/health")
def health():
    return jsonify(status="ok", classes=CLASSES, features=FEATURES)


@app.route("/api/predict", methods=["POST"])
def predict():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error="Send a JSON object of feature values."), 400
    try:
        result = run_model(pd.DataFrame([payload]))[0]
    except Exception as exc:  # validation / type errors
        return jsonify(error=str(exc)), 400
    return jsonify(result)


@app.route("/api/predict_batch", methods=["POST"])
def predict_batch():
    f = request.files.get("file")
    if not f:
        return jsonify(error="Upload a CSV file in the 'file' field."), 400
    try:
        df = pd.read_csv(io.BytesIO(f.read()))
        if len(df) > 5000:
            return jsonify(error="Please upload at most 5,000 rows."), 400
        res = run_model(df)
    except Exception as exc:
        return jsonify(error=str(exc)), 400
    counts = {}
    for r in res:
        counts[r["prediction"]] = counts.get(r["prediction"], 0) + 1
    rows = [{"row": i + 1, "prediction": r["prediction"], "confidence": r["confidence"]}
            for i, r in enumerate(res)]
    return jsonify(total=len(res), counts=counts, rows=rows[:500])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
