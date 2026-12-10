import math
import re
from urllib.parse import urlparse
from flask import Flask, jsonify, render_template_string, request
import requests

app = Flask(__name__)


# Serve the single-file frontend directly
@app.route('/')
def home():
    with open('index.html', 'r', encoding='utf-8') as f:
        return render_template_string(f.read())


# 1. Phishing URL Analyzer Endpoint
@app.route('/api/scan-url', methods=['POST'])
def scan_url():
    data = request.get_json()
    url = data.get('url', '').strip()

    if not url:
        return jsonify({'error': 'Please enter a valid URL.'}), 400

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    parsed = urlparse(url)
    domain = parsed.netloc
    risk_score = 0
    findings = []

    # Check 1: HTTPS usage
    if parsed.scheme != 'https':
        risk_score += 25
        findings.append(
            'Insecure Protocol: Uses HTTP instead of encrypted HTTPS.'
        )
    else:
        findings.append('Secure Protocol: Uses HTTPS encryption.')

    # Check 2: IP Address instead of Domain Name
    ip_pattern = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
    if ip_pattern.match(domain.split(':')[0]):
        risk_score += 40
        findings.append(
            'High Risk: Uses a raw IP address instead of a registered domain.'
        )

    # Check 3: Suspicious Phishing Keywords
    suspicious_words = [
        'login',
        'verify',
        'update',
        'secure',
        'banking',
        'account',
        'free',
        'bonus',
        'paypal',
        'signin',
    ]
    matched_words = [word for word in suspicious_words if word in url.lower()]
    if matched_words:
        risk_score += 20
        findings.append(
            f"Suspicious Keywords Detected: {', '.join(matched_words)}"
        )

    # Check 4: Excessive Subdomains or '@' symbol
    if '@' in url:
        risk_score += 35
        findings.append(
            "Obfuscation Detected: Contains '@' symbol to mask actual"
            ' destination.'
        )
    if domain.count('.') > 3:
        risk_score += 15
        findings.append(
            'Subdomain Anomaly: Unusually high number of subdomains.'
        )

    # Determine Verdict
    if risk_score >= 50:
        verdict = 'HIGH RISK (Likely Phishing)'
        status = 'danger'
    elif risk_score >= 20:
        verdict = 'MODERATE RISK (Proceed with Caution)'
        status = 'warning'
    else:
        verdict = 'LOW RISK (Appears Safe)'
        status = 'safe'

    return jsonify({
        'url': url,
        'risk_score': min(risk_score, 100),
        'verdict': verdict,
        'status': status,
        'findings': findings,
    })


# 2. Password Strength & Entropy Auditor Endpoint
@app.route('/api/check-password', methods=['POST'])
def check_password():
    data = request.get_json()
    password = data.get('password', '')

    if not password:
        return jsonify({'error': 'Password cannot be empty.'}), 400

    pool_size = 0
    if re.search(r'[a-z]', password):
        pool_size += 26
    if re.search(r'[A-Z]', password):
        pool_size += 26
    if re.search(r'\d', password):
        pool_size += 10
    if re.search(r'[!@#$%^&*(),.?":{}|<>_\-\[\]\\\/]', password):
        pool_size += 32

    entropy = round(len(password) * math.log2(pool_size), 2) if pool_size else 0
    tips = []

    if len(password) < 12:
        tips.append('Increase length to at least 12 characters.')
    if not re.search(r'[A-Z]', password):
        tips.append('Add uppercase letters.')
    if not re.search(r'\d', password):
        tips.append('Include numbers.')
    if not re.search(r'[!@#$%^&*(),.?":{}|<>_\-\[\]\\\/]', password):
        tips.append('Add special symbols (!, @, #, $).')

    if entropy < 40:
        strength = 'Weak'
        status = 'danger'
    elif entropy < 65:
        strength = 'Moderate'
        status = 'warning'
    else:
        strength = 'Strong'
        status = 'safe'

    return jsonify({
        'entropy': entropy,
        'strength': strength,
        'status': status,
        'tips': tips if tips else ['Great job! Your password is resilient.'],
    })


# 3. HTTP Security Header Inspector Endpoint
@app.route('/api/inspect-headers', methods=['POST'])
def inspect_headers():
    data = request.get_json()
    url = data.get('url', '').strip()

    if not url:
        return jsonify({'error': 'Please enter a target URL.'}), 400
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url

    security_headers = {
        'Strict-Transport-Security': (
            'Enforces HTTPS connections (HSTS protection).'
        ),
        'Content-Security-Policy': (
            'Mitigates Cross-Site Scripting (XSS) & data injection.'
        ),
        'X-Frame-Options': 'Protects against Clickjacking attacks.',
        'X-Content-Type-Options': 'Prevents MIME-type sniffing.',
        'Referrer-Policy': 'Controls how much referrer info is shared.',
    }

    try:
        response = requests.get(url, timeout=5)
        headers = response.headers
        results = []

        for header, desc in security_headers.items():
            present = header in headers
            results.append({
                'header': header,
                'present': present,
                'value': (
                    headers.get(header, 'Missing') if present else 'Missing'
                ),
                'description': desc,
            })

        return jsonify({
            'url': url,
            'status_code': response.status_code,
            'headers': results,
        })
    except requests.exceptions.RequestException as e:
        return jsonify({'error': f'Could not reach target: {str(e)}'}), 500


if __name__ == '__main__':
    app.run(debug=True, port=5000)