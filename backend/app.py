from flask import Flask, jsonify, request

app = Flask(__name__)

# Home route
@app.route("/")
def home():
    return jsonify({"message": "Host-Based IDS Backend Running 🚀"})


# Health check route
@app.route("/health")
def health():
    return jsonify({"status": "Server is healthy"})


# Log analysis route
@app.route("/analyze", methods=["POST"])
def analyze_logs():
    data = request.get_json()

    # Validate input
    if not data or "log" not in data:
        return jsonify({"error": "No log data provided"}), 400

    log_text = data["log"]

    # Suspicious keywords list
    suspicious_keywords = [
        "failed login",
        "unauthorized",
        "error",
        "malware",
        "attack",
        "denied"
    ]

    detected = []

    # Check for suspicious words
    for keyword in suspicious_keywords:
        if keyword.lower() in log_text.lower():
            detected.append(keyword)

    return jsonify({
        "suspicious_detected": len(detected) > 0,
        "matched_keywords": detected
    })


if __name__ == "__main__":
    app.run(debug=True)
