"""
app.py — Intentionally vulnerable Python Flask app
Uses outdated packages so Dependabot generates alerts.

WHY each import matters for the harness:
- flask/jinja2  → CVE-2024-34064 (XSS in Jinja2) — triage sees render_template_string = reachable
- requests      → CVE-2023-32681 (Header Leak) — triage sees user-controlled URL = reachable
- pyyaml        → CVE-2020-14343 (Arbitrary Code Exec) — triage sees yaml.load() = reachable
- cryptography  → CVE-2023-49083 (NULL dereference) — triage sees decrypt call = reachable
"""

from flask import Flask, request, render_template_string, jsonify
import requests
import yaml
from cryptography.fernet import Fernet

app = Flask(__name__)


# --- Route 1: Jinja2 SSTI (reachable! triggers Jinja2 CVE) ---
@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')
    # VULNERABLE: user input in template string
    template = f"<h1>Hello, {name}!</h1>"
    return render_template_string(template)


# --- Route 2: Requests with user-controlled URL (triggers requests CVE) ---
@app.route('/proxy')
def proxy():
    url = request.args.get('url')
    if not url:
        return jsonify(error="Missing url param"), 400
    # VULNERABLE: user-controlled URL, potential header leak
    resp = requests.get(url, headers={'Authorization': 'Bearer secret-token'})
    return jsonify(status=resp.status_code, body=resp.text[:500])


# --- Route 3: PyYAML unsafe load (reachable! triggers PyYAML CVE) ---
@app.route('/parse-config', methods=['POST'])
def parse_config():
    raw = request.data.decode('utf-8')
    # VULNERABLE: yaml.load without SafeLoader
    config = yaml.load(raw)
    return jsonify(config=config)


# --- Route 4: Cryptography usage (reachable) ---
@app.route('/encrypt', methods=['POST'])
def encrypt():
    key = Fernet.generate_key()
    f = Fernet(key)
    data = request.data
    encrypted = f.encrypt(data)
    return jsonify(encrypted=encrypted.decode(), key=key.decode())


# --- Route 5: Health check ---
@app.route('/health')
def health():
    return jsonify(status='ok')


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
