from flask import Flask, request, jsonify
import logging

app = Flask(__name__)

# ----------------------------
# Logger Setup
# ----------------------------
ids_logger = logging.getLogger("IDSLogger")
ids_logger.setLevel(logging.INFO)

file_handler = logging.FileHandler("alerts.log")
formatter = logging.Formatter("%(asctime)s - %(message)s")
file_handler.setFormatter(formatter)

ids_logger.addHandler(file_handler)

# ----------------------------
# Suspicious Keywords
# ----------------------------
SUSPICIOUS_KEYWORDS = [
    "failed password",
    "invalid user",
    "unauthorized access",
    "error",
    "attack"
]

# ----------------------------
# Home Route
# ----------------------------
@app.route("/")
def home():
    return "Host-Based IDS Server is Running Successfully!"

# ----------------------------
# Analyze Route
# ----------------------------
@app.route("/analyze", methods=["GET", "POST"])
def analyze_logs():

    # For browser testing
    if request.method == "GET":
        return "Send a POST request with JSON: { \"log\": \"your log text\" }"

    # For API usage
    data = request.get_json()

    if not data or "log" not in data:
        return jsonify({"error": "No log data provided"}), 400

    log_text = data.get("log", "")
    detected = []

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword.lower() in log_text.lower():
            detected.append(keyword)

    if detected:
        ids_logger.info(f"Suspicious activity detected: {detected} | Log: {log_text}")

    return jsonify({
        "suspicious_detected": len(detected) > 0,
        "matched_keywords": detected
    })

# ----------------------------
# Run App
# ----------------------------
if __name__ == "__main__":
    app.run(debug=True)