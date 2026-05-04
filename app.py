from flask import Flask, request, jsonify, render_template
import joblib
import numpy as np
import pandas as pd
import re
from urllib.parse import urlparse
import requests
import base64

app = Flask(__name__)

# Load model Random Forest lokal
model = joblib.load('model/rf_model.pkl')

FEATURE_NAMES = [
    'having_IP_Address', 'URL_Length', 'Shortining_Service', 'having_At_Symbol',
    'double_slash_redirecting', 'Prefix_Suffix', 'having_Sub_Domain', 
    'SSLfinal_State', 'port', 'HTTPS_token'
]

def check_virustotal(url):
    """Fungsi Lapis 1: Cek URL ke database VirusTotal API"""
    api_key = 'c663b358ef7c2b5c31e1323d0bdce56820c5387164a11bdbbdbcb50fc7d67b8b' 
    vt_api_url = "https://www.virustotal.com/api/v3/urls"
    
    # Encode URL ke format yang diminta VirusTotal
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {
        "accept": "application/json", 
        "x-apikey": api_key
    }
    
    try:
        response = requests.get(f"{vt_api_url}/{url_id}", headers=headers)
        if response.status_code == 200:
            data = response.json()
            stats = data['data']['attributes']['last_analysis_stats']
            malicious_count = stats['malicious']
            
            # Kalau ada 1 aja vendor yang bilang bahaya, langsung flag!
            if malicious_count > 0:
                return True, f"LINK BERBAHAYA! Terdeteksi oleh {malicious_count} vendor keamanan VirusTotal!"
        return False, "Bersih"
    except Exception as e:
        # Kalau gagal konek ke internet/API, anggap false biar dilanjut ke Lapis 2
        return False, "Error koneksi VT"

def extract_features(url):
    """Fungsi Lapis 2: Ekstrak fitur anatomi URL untuk Machine Learning"""
    if not url.startswith('http'):
        url = 'http://' + url

    parsed = urlparse(url)
    domain = parsed.netloc
    path = parsed.path

    ip_pattern = re.compile(r'^\d+\.\d+\.\d+\.\d+$')

    values = [
        -1 if ip_pattern.match(domain) else 1,                          # having_IP_Address
        -1 if len(url) >= 75 else (0 if len(url) >= 54 else 1),         # URL_Length
        -1 if any(s in url for s in ['bit.ly','tinyurl','goo.gl','t.co']) else 1,  # Shortining_Service
        -1 if '@' in url else 1,                                        # having_At_Symbol
        -1 if '//' in url[7:] else 1,                                   # double_slash_redirecting
        -1 if '-' in domain else 1,                                     # Prefix_Suffix
        -1 if domain.count('.') > 2 else (0 if domain.count('.') == 2 else 1),  # having_Sub_Domain
        1 if parsed.scheme == 'https' else -1,                          # SSLfinal_State
        -1 if ':' in domain else 1,                                     # port
        -1 if 'https' in domain.lower() else 1                          # HTTPS_token
    ]

    df = pd.DataFrame([values], columns=FEATURE_NAMES)
    return df

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/check', methods=['POST'])
def check_url():
    data = request.get_json()
    url = data.get('url', '').strip()

    if not url:
        return jsonify({'error': 'URL tidak boleh kosong'}), 400

    if not url.startswith('http'):
        url = 'http://' + url

    try:
        # ==========================================
        # LAPIS 1: INTELLIGENCE CHECK (VirusTotal)
        # ==========================================
        is_malicious_vt, vt_message = check_virustotal(url)
        
        if is_malicious_vt:
            return jsonify({
                'result': 'phishing',
                'message': vt_message,
                'confidence': 100.0, # Confidence mentok 100% karena data intelijen valid
                'url': url
            })

        # ==========================================
        # LAPIS 2: ANATOMY CHECK (Machine Learning)
        # ==========================================
        features_df = extract_features(url)
        prediction = model.predict(features_df)[0]
        probability = model.predict_proba(features_df)[0]
        confidence = round(float(max(probability)) * 100, 2)

        if prediction == 1:
            result = 'safe'
            message = 'LINK AMAN! (Berdasarkan Anatomi URL & Database VirusTotal)'
        else:
            result = 'phishing'
            message = 'LINK BERBAHAYA JANGAN DIBUKA!!!! (Pola URL mencurigakan terdeteksi AI)'

        return jsonify({
            'result': result,
            'message': message,
            'confidence': confidence,
            'url': url
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True)