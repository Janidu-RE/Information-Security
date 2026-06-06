"""
app.py  –  Flask backend for TEA vs DS-TEA comparison
EC6204 Information Security — Mini Project
"""

import time
import math
from flask import Flask, jsonify, request, send_from_directory

import tea
import dstea


def calculate_entropy(data):
    if not data:
        return 0.0
    entropy = 0.0
    for x in range(256):
        p = data.count(x) / len(data)
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def calculate_bit_ratio(data):
    if not data:
        return 0.0
    ones = sum(bin(b).count("1") for b in data)
    return (ones / (len(data) * 8)) * 100


app = Flask(__name__, static_folder=".", static_url_path="")


@app.route("/")
def index():
    return send_from_directory(".", "index.html")


@app.route("/<path:path>")
def static_proxy(path):
    return send_from_directory(".", path)


@app.route("/api/status")
def status():
    return jsonify({"status": "ok", "message": "Python backend connected"})


@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    try:
        body       = request.get_json()
        plaintext  = body["plaintext"].encode("utf-8")
        key_bytes  = bytes.fromhex(body["key"])
        algorithm  = body.get("algorithm", "tea")

        if len(key_bytes) != 16:
            return jsonify({"error": "Key must be exactly 16 bytes (32 hex chars)."}), 400

        t0 = time.perf_counter()
        ct = (dstea if algorithm == "dstea" else tea).encrypt(plaintext, key_bytes)
        elapsed = time.perf_counter() - t0

        return jsonify({
            "ciphertext":   ct.hex(),
            "time_ms":      elapsed * 1000,
            "bytes_length": len(ct),
            "entropy":      calculate_entropy(ct),
            "bit_ratio":    calculate_bit_ratio(ct),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    try:
        body      = request.get_json()
        ct        = bytes.fromhex(body["ciphertext"])
        key_bytes = bytes.fromhex(body["key"])
        algorithm = body.get("algorithm", "tea")

        if len(key_bytes) != 16:
            return jsonify({"error": "Key must be exactly 16 bytes (32 hex chars)."}), 400

        t0 = time.perf_counter()
        pt = (dstea if algorithm == "dstea" else tea).decrypt(ct, key_bytes)
        elapsed = time.perf_counter() - t0

        return jsonify({
            "plaintext": pt.decode("utf-8", errors="replace"),
            "time_ms":   elapsed * 1000,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /api/avalanche ────────────────────────────────────────────
#
#  Uses BLOCK-LEVEL avalanche measurement — the only correct method.
#
#  The old approach (flip 1 bit in N-block plaintext, compare full
#  ciphertext) gives ~7% because only 1 of N blocks changes.
#  Block-level: flip each of 64 bits of a single random block,
#  measure fraction of 64 output bits that change. Ideal ≈ 50%.

@app.route("/api/avalanche", methods=["POST"])
def api_avalanche():
    try:
        body      = request.get_json()
        key_bytes = bytes.fromhex(body["key"])
        algorithm = body.get("algorithm", "tea")
        samples   = int(body.get("samples", 300))   # reduce for faster response

        if len(key_bytes) != 16:
            return jsonify({"error": "Key must be exactly 16 bytes."}), 400

        mod = dstea if algorithm == "dstea" else tea
        result = mod.measure_avalanche(key_bytes, num_samples=samples)

        return jsonify({
            "values":     result["values"],
            "average":    result["average"],
            "min":        result["min"],
            "max":        result["max"],
            "bit_flips":  result["bit_flips"],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/benchmark", methods=["POST"])
def api_benchmark():
    try:
        body      = request.get_json()
        data_size = int(body.get("data_size", 10 * 1024))
        key_bytes = bytes.fromhex(body.get("key", "000102030405060708090a0b0c0d0e0f"))

        if len(key_bytes) != 16:
            return jsonify({"error": "Key must be exactly 16 bytes."}), 400

        tea_speed   = tea.benchmark(data_size, key_bytes)
        dstea_speed = dstea.benchmark(data_size, key_bytes)
        overhead    = ((tea_speed - dstea_speed) / tea_speed * 100) if tea_speed > 0 else 0

        return jsonify({
            "tea_speed":   tea_speed,
            "dstea_speed": dstea_speed,
            "overhead":    overhead,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    print("Starting Flask on http://127.0.0.1:5500")
    app.run(host="127.0.0.1", port=5500, debug=True)
