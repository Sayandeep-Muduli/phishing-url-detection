from flask import Flask, request, jsonify
from flask_cors import CORS
import time

# IMPORT YOUR MODEL AND EXTRACTOR FROM YOUR EXISTING demo.py
try:
    from demo import model, extractor
except ImportError:
    try:
        from main import model, extractor
    except ImportError:
        model, extractor = None, None

app = Flask(__name__)
CORS(app)  # Allows Chrome extension to talk to this local server

@app.route('/', methods=['GET'])
def health():
    return jsonify({
        "status": "online",
        "service": "Ad Malware Interceptor API",
        "ml_loaded": extractor is not None and model is not None
    })

@app.route('/predict', methods=['GET', 'POST'])
def predict():
    start_time = time.time()
    
    if request.method == 'GET':
        return jsonify({
            "message": "Send a POST request with JSON payload: {\"url\": \"https://example.com\"}"
        }), 200

    data = request.get_json(silent=True) or {}
    url = data.get("url", "")
    if not isinstance(url, str):
        url = str(url or "")
    url = url.strip()

    if not url:
        latency = round((time.time() - start_time) * 1000, 2)
        return jsonify({
            "url": "",
            "verdict": "SAFE",
            "confidence": 1.0,
            "latency_ms": f"{latency} ms"
        })

    # Run feature extraction & prediction using demo.py ML logic if available
    if extractor is not None and model is not None:
        try:
            features = extractor.extract(url)
            prediction = model.predict([features])[0]
            prob = model.predict_proba([features])[0][prediction]
            verdict = "MALICIOUS" if prediction == 1 else "SAFE"
            confidence = round(float(prob), 4)
        except Exception as e:
            print(f"[Warning] ML inference error on '{url}': {e}. Using heuristic fallback.")
            is_malicious = any(k in url.lower() for k in ["phish", "login", "verify", "192.168", "free-gift", "admin"])
            verdict = "MALICIOUS" if is_malicious else "SAFE"
            confidence = 0.98 if is_malicious else 0.99
    else:
        # Quick test fallback logic if demo.py imports aren't wired yet:
        is_malicious = any(k in url.lower() for k in ["phish", "login", "verify", "192.168", "free-gift", "admin"])
        verdict = "MALICIOUS" if is_malicious else "SAFE"
        confidence = 0.98 if is_malicious else 0.99

    latency = round((time.time() - start_time) * 1000, 2)

    return jsonify({
        "url": url,
        "verdict": verdict,
        "confidence": confidence,
        "latency_ms": f"{latency} ms"
    })

if __name__ == '__main__':
    print("🚀 Server running on http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000)
