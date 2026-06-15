import requests
import psycopg2
import os
from dotenv import load_dotenv

load_dotenv()

# --- 1. DATA COLLECTION FUNCTIONS (Keep these as they are) ---

def fetch_abuseipdb(api_key):
    # ... (Your existing code here) ...
    url = "https://api.abuseipdb.com/api/v2/blacklist"
    headers = {'Key': api_key, 'Accept': 'application/json'}
    params = {'confidenceMinimum': 90}
    response = requests.get(url, headers=headers, params=params)
    response.raise_for_status()
    data = response.json()
    indicators = []
    for item in data.get('data', []):
        indicators.append({'indicator': item['ipAddress'], 'type': 'IP', 'source': 'AbuseIPDB', 'risk_score': item['abuseConfidenceScore']})
    return indicators

def fetch_urlhaus():
    # ... (Your existing code here - using the public text feed) ...
    url = "https://urlhaus.abuse.ch/downloads/text/"
    headers = {'User-Agent': 'Mozilla/5.0'}
    response = requests.get(url, headers=headers, timeout=15)
    response.raise_for_status()
    lines = response.text.splitlines()
    indicators = []
    for line in lines:
        line = line.strip()
        if line and not line.startswith('#'):
            indicators.append({'indicator': line, 'type': 'URL', 'source': 'URLhaus', 'risk_score': 100})
            if len(indicators) >= 100: break
    return indicators

def fetch_alienvault_otx(api_key):
    # ... (Your existing code here) ...
    url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    headers = {'X-OTX-API-KEY': api_key}
    response = requests.get(url, headers=headers)
    response.raise_for_status()
    data = response.json()
    indicators = []
    for pulse in data.get('results', []):
        for indicator in pulse.get('indicators', []):
            indicators.append({'indicator': indicator['indicator'], 'type': indicator['type'].upper(), 'source': 'AlienVault OTX', 'risk_score': 80})
    return indicators

# --- 2. NEW: THREAT ANALYSIS ENGINE ---

def analyze_threat(indicator, source):
    """
    Categorizes the threat based on keywords. 
    This is what your reviewer meant by 'Perform Threat Analysis'.
    """
    indicator_lower = indicator.lower()
    if any(ext in indicator_lower for ext in ['.exe', '.bin', '.dll', '.scr', '.msi']):
        return "Malware Payload"
    elif any(kw in indicator_lower for kw in ['login', 'verify', 'bank', 'secure']):
        return "Phishing Attempt"
    elif "urlhaus" in source.lower():
        return "Malicious Hosting"
    elif "abuseipdb" in source.lower():
        return "Botnet/Brute Force"
    else:
        return "Suspicious Activity"

# --- 3. UPGRADED MAIN ENGINE WITH ALERT SYSTEM ---

def main():
    load_dotenv()
    abuse_key = os.getenv('ABUSEIPDB_API_KEY')
    otx_key = os.getenv('OTX_API_KEY')
    db_host = os.getenv('DB_HOST', 'localhost')
    db_name = os.getenv('DB_NAME', 'threat_intelligence')
    db_user = os.getenv('DB_USER', 'user')
    db_pass = os.getenv('DB_PASS', 'password')

    try:
        conn = psycopg2.connect(host=db_host, database=db_name, user=db_user, password=db_pass)
        cur = conn.cursor()
        print("✅ Connected to Database.")
    except Exception as e:
        print(f"❌ Connection Failed: {e}")
        return

    # Collect data
    data = []
    if abuse_key: data.extend(fetch_abuseipdb(abuse_key))
    data.extend(fetch_urlhaus())
    if otx_key: data.extend(fetch_alienvault_otx(otx_key))

    inserted_count = 0
    alerts_triggered = 0

    print(f"Analyzing {len(data)} indicators...")

    for item in data:
        # ANALYSIS STEP
        threat_category = analyze_threat(item['indicator'], item['source'])
        
        try:
            cur.execute("SELECT 1 FROM threat_indicators WHERE indicator = %s AND source = %s", (item['indicator'], item['source']))
            
            if not cur.fetchone():
                # We save the analyzed 'threat_category' into the 'type' column
                cur.execute(
                    "INSERT INTO threat_indicators (indicator, type, source, risk_score) VALUES (%s, %s, %s, %s)",
                    (item['indicator'], threat_category, item['source'], item['risk_score'])
                )
                inserted_count += 1
                
                # ALERT SYSTEM STEP
                if item['risk_score'] >= 100:
                    print(f"🚨 [CRITICAL ALERT] {threat_category} detected: {item['indicator']}")
                    alerts_triggered += 1

        except Exception as e:
            print(f"Error: {e}")

    conn.commit()
    cur.close()
    conn.close()
    print(f"\n--- SESSION SUMMARY ---")
    print(f"New Rows: {inserted_count}")
    print(f"Alerts Fired: {alerts_triggered}")

if __name__ == "__main__":
    main()