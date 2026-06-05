"""
app.py  –  Flask backend for TEA vs DS-TEA side-by-side comparison
EC6204 Information Security - Mini Project
"""

import time
import os
import math
from flask import Flask, jsonify, request, send_from_directory

# Import the existing modules
import tea
import dstea

def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    for x in range(256):
        p_x = data.count(x) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy

def calculate_bit_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    total_bits = len(data) * 8
    ones = sum(bin(b).count('1') for b in data)
    return (ones / total_bits) * 100

app = Flask(__name__, static_folder='.', static_url_path='')

@app.route('/')
def index():
    return send_from_directory('.', 'index.html')

@app.route('/<path:path>')
def static_proxy(path):
    return send_from_directory('.', path)

@app.route('/api/status', methods=['GET'])
def status():
    return jsonify({
        "status": "ok",
        "message": "Python backend connected successfully"
    })

@app.route('/api/encrypt', methods=['POST'])
def api_encrypt():
    try:
        data = request.get_json()
        plaintext_str = data.get('plaintext', '')
        key_hex = data.get('key', '')
        algorithm = data.get('algorithm', 'tea')
        
        # Convert inputs
        plaintext = plaintext_str.encode('utf-8')
        key_bytes = bytes.fromhex(key_hex)
        
        if len(key_bytes) != 16:
            return jsonify({"error": "Key must be exactly 16 bytes (32 hex characters)."}), 400
        
        start_time = time.perf_counter()
        if algorithm == 'dstea':
            ciphertext = dstea.encrypt(plaintext, key_bytes)
        else:
            ciphertext = tea.encrypt(plaintext, key_bytes)
        elapsed = time.perf_counter() - start_time
        
        return jsonify({
            "ciphertext": ciphertext.hex(),
            "time_ms": elapsed * 1000,
            "bytes_length": len(ciphertext),
            "entropy": calculate_entropy(ciphertext),
            "bit_ratio": calculate_bit_ratio(ciphertext)
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/decrypt', methods=['POST'])
def api_decrypt():
    try:
        data = request.get_json()
        ciphertext_hex = data.get('ciphertext', '')
        key_hex = data.get('key', '')
        algorithm = data.get('algorithm', 'tea')
        
        # Convert inputs
        ciphertext = bytes.fromhex(ciphertext_hex)
        key_bytes = bytes.fromhex(key_hex)
        
        if len(key_bytes) != 16:
            return jsonify({"error": "Key must be exactly 16 bytes (32 hex characters)."}), 400
        
        start_time = time.perf_counter()
        if algorithm == 'dstea':
            decrypted_bytes = dstea.decrypt(ciphertext, key_bytes)
        else:
            decrypted_bytes = tea.decrypt(ciphertext, key_bytes)
        elapsed = time.perf_counter() - start_time
        
        return jsonify({
            "plaintext": decrypted_bytes.decode('utf-8', errors='replace'),
            "time_ms": elapsed * 1000
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/avalanche', methods=['POST'])
def api_avalanche():
    try:
        data = request.get_json()
        plaintext_str = data.get('plaintext', '')
        key_hex = data.get('key', '')
        algorithm = data.get('algorithm', 'tea')
        
        plaintext = plaintext_str.encode('utf-8')
        key_bytes = bytes.fromhex(key_hex)
        
        if len(key_bytes) != 16:
            return jsonify({"error": "Key must be exactly 16 bytes (32 hex characters)."}), 400
        
        total_bits = len(plaintext) * 8
        if total_bits == 0:
            return jsonify({"error": "Plaintext cannot be empty."}), 400
            
        module = dstea if algorithm == 'dstea' else tea
        
        # Calculate avalanche values for all bit flips
        avalanche_vals = [
            module.measure_avalanche(plaintext, key_bytes, bit) for bit in range(total_bits)
        ]
        
        avg_val = sum(avalanche_vals) / total_bits
        min_val = min(avalanche_vals)
        max_val = max(avalanche_vals)
        
        return jsonify({
            "values": avalanche_vals,
            "average": avg_val,
            "min": min_val,
            "max": max_val,
            "bit_flips": total_bits
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/benchmark', methods=['POST'])
def api_benchmark():
    try:
        data = request.get_json()
        data_size = data.get('data_size', 10 * 1024) # Default 10 KB
        key_hex = data.get('key', '000102030405060708090a0b0c0d0e0f')
        
        key_bytes = bytes.fromhex(key_hex)
        if len(key_bytes) != 16:
            return jsonify({"error": "Key must be exactly 16 bytes (32 hex characters)."}), 400
            
        tea_speed = tea.benchmark(data_size, key_bytes)
        dstea_speed = dstea.benchmark(data_size, key_bytes)
        
        overhead = ((tea_speed - dstea_speed) / tea_speed) * 100 if tea_speed > 0 else 0
        
        return jsonify({
            "tea_speed": tea_speed,
            "dstea_speed": dstea_speed,
            "overhead": overhead
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    print("Starting Flask web server on http://127.0.0.1:5500")
    app.run(host='127.0.0.1', port=5500, debug=True)
