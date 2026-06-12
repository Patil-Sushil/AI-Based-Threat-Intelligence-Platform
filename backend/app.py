from flask import Flask, request, jsonify
from flask_cors import CORS
import sqlite3
import os
import sys
import json
from datetime import datetime

# Add the parent folder to the system path to allow local imports
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from database.db import get_db_connection, init_db
from models.threat_classifier import ThreatClassifier
from models.anomaly_detector import AnomalyDetector
from models.risk_scorer import RiskScorer

app = Flask(__name__)
# Enable CORS for the frontend dev server (default port 5173 or others)
CORS(app)

# Initialize models
try:
    classifier = ThreatClassifier()
    detector = AnomalyDetector()
    print("AI Models loaded successfully into Flask Server context.")
except Exception as e:
    print(f"Error initializing models on startup: {e}")
    classifier = None
    detector = None

def get_threats_list():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM threats ORDER BY timestamp DESC")
    threats_rows = cursor.fetchall()
    
    threats = []
    for row in threats_rows:
        t_id = row['id']
        # Fetch associated IOCs
        cursor.execute("SELECT type, value FROM iocs WHERE threat_id = ?", (t_id,))
        ioc_rows = cursor.fetchall()
        
        iocs = {'ips': [], 'domains': [], 'hashes': []}
        for ioc in ioc_rows:
            if ioc['type'] == 'ip':
                iocs['ips'].append(ioc['value'])
            elif ioc['type'] == 'domain':
                iocs['domains'].append(ioc['value'])
            elif ioc['type'] == 'hash':
                iocs['hashes'].append(ioc['value'])
                
        threats.append({
            'id': row['id'],
            'timestamp': row['timestamp'],
            'category': row['category'],
            'severity': row['severity'],
            'status': row['status'],
            'assignedTo': row['assigned_to'] or 'Unassigned',
            'description': row['description'],
            'source': row['source'],
            'target': row['target'],
            'tactics': [t.strip() for t in row['tactics'].split(',')] if row['tactics'] else [],
            'details': row['details'],
            'iocs': iocs
        })
    conn.close()
    return threats

# REST API Routing Definitions
@app.route('/api/status', methods=['GET'])
def get_status():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) as count FROM threats")
        count = cursor.fetchone()['count']
        conn.close()
        return jsonify({
            'status': 'Online',
            'database': 'Connected',
            'total_alerts_db': count,
            'classifier_active': classifier is not None,
            'anomaly_detector_active': detector is not None
        }), 200
    except Exception as e:
        return jsonify({
            'status': 'Degraded',
            'error': str(e)
        }), 500

@app.route('/api/threats', methods=['GET'])
def get_threats():
    try:
        threats = get_threats_list()
        return jsonify(threats), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/threats', methods=['POST'])
def create_threat():
    try:
        data = request.json
        if not data:
            return jsonify({'error': 'No input data provided'}), 400
            
        t_id = data.get('id')
        if not t_id:
            return jsonify({'error': 'Missing threat ID'}), 400
            
        timestamp = data.get('timestamp', datetime.now().isoformat() + "Z")
        category = data.get('category', 'Malware')
        severity = data.get('severity', 'Medium')
        status = data.get('status', 'New')
        assigned_to = data.get('assignedTo', 'Unassigned')
        description = data.get('description', '')
        source = data.get('source', 'Unknown')
        target = data.get('target', 'Unknown')
        tactics = ", ".join(data.get('tactics', []))
        details = data.get('details', '')
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Insert main threat details
        cursor.execute(
            "INSERT INTO threats (id, timestamp, category, severity, status, assigned_to, description, source, target, tactics, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (t_id, timestamp, category, severity, status, assigned_to, description, source, target, tactics, details)
        )
        
        # Insert IOCs
        iocs = data.get('iocs', {})
        for ip in iocs.get('ips', []):
            cursor.execute("INSERT INTO iocs (threat_id, type, value) VALUES (?, 'ip', ?)", (t_id, ip))
        for dom in iocs.get('domains', []):
            cursor.execute("INSERT INTO iocs (threat_id, type, value) VALUES (?, 'domain', ?)", (t_id, dom))
        for h in iocs.get('hashes', []):
            cursor.execute("INSERT INTO iocs (threat_id, type, value) VALUES (?, 'hash', ?)", (t_id, h))
            
        conn.commit()
        conn.close()
        
        # Trigger recalculation of endpoints risk scores on active compromise
        update_endpoints_risk_scores()
        
        return jsonify({'message': 'Threat created successfully', 'id': t_id}), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/threats/<id>/status', methods=['PUT'])
def update_threat_status(id):
    try:
        data = request.json
        if not data or 'status' not in data:
            return jsonify({'error': 'Missing status field'}), 400
            
        new_status = data['status']
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE threats SET status = ? WHERE id = ?", (new_status, id))
        conn.commit()
        conn.close()
        
        update_endpoints_risk_scores()
        
        return jsonify({'message': 'Threat status updated successfully', 'id': id}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/threats/<id>', methods=['DELETE'])
def delete_threat(id):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM threats WHERE id = ?", (id,))
        conn.commit()
        conn.close()
        
        update_endpoints_risk_scores()
        
        return jsonify({'message': 'Threat deleted successfully', 'id': id}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/endpoints', methods=['GET'])
def get_endpoints():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM endpoints")
        rows = cursor.fetchall()
        conn.close()
        
        endpoints_list = []
        for r in rows:
            endpoints_list.append({
                'id': r['id'],
                'name': r['name'],
                'ip': r['ip'],
                'os': r['os'],
                'user': r['user'],
                'status': r['status'],
                'riskScore': r['risk_score']
            })
        return jsonify(endpoints_list), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/endpoints/<int:id>/isolate', methods=['PUT'])
def toggle_isolation(id):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT status, name FROM endpoints WHERE id = ?", (id,))
        endpoint = cursor.fetchone()
        
        if not endpoint:
            conn.close()
            return jsonify({'error': 'Endpoint not found'}), 404
            
        current_status = endpoint['status']
        new_status = 'Isolated' if current_status != 'Isolated' else 'Healthy'
        
        # If toggling back to healthy, we check if it is still associated with any active threats
        if new_status == 'Healthy':
            # Check if there are any active threats where source or target mentions this endpoint name
            cursor.execute("SELECT COUNT(*) as count FROM threats WHERE (source LIKE ? OR target LIKE ?) AND status != 'Resolved'", (f"%{endpoint['name']}%", f"%{endpoint['name']}%"))
            active_threat_count = cursor.fetchone()['count']
            if active_threat_count > 0:
                new_status = 'Compromised'
                
        cursor.execute("UPDATE endpoints SET status = ? WHERE id = ?", (new_status, id))
        conn.commit()
        conn.close()
        
        # Recalculate all scores
        update_endpoints_risk_scores()
        
        return jsonify({'message': 'Endpoint isolation toggled', 'id': id, 'new_status': new_status}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/gaps', methods=['GET'])
def get_gaps():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM security_gaps")
        rows = cursor.fetchall()
        conn.close()
        
        gaps_list = []
        for r in rows:
            gaps_list.append({
                'cve': r['cve'],
                'system': r['system'],
                'cvss': r['cvss'],
                'status': r['status'],
                'fix': r['fix']
            })
        return jsonify(gaps_list), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/gaps/<cve>/patch', methods=['PUT'])
def patch_gap(cve):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE security_gaps SET status = 'Patched' WHERE cve = ?", (cve,))
        conn.commit()
        conn.close()
        
        update_endpoints_risk_scores()
        
        return jsonify({'message': 'Vulnerability patched successfully', 'cve': cve}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/rules', methods=['GET'])
def get_rules():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM correlation_rules")
        rows = cursor.fetchall()
        conn.close()
        
        rules_list = []
        for r in rows:
            rules_list.append({
                'id': r['id'],
                'name': r['name'],
                'triggerCondition': r['trigger_condition'],
                'action': r['action'],
                'enabled': bool(r['enabled'])
            })
        return jsonify(rules_list), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/rules', methods=['POST'])
def create_rule():
    try:
        data = request.json
        if not data or 'name' not in data or 'triggerCondition' not in data:
            return jsonify({'error': 'Missing name or triggerCondition'}), 400
            
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) as count FROM correlation_rules")
        count = cursor.fetchone()['count']
        
        new_id = f"CR-{count + 1}"
        name = data['name']
        trigger_condition = data['triggerCondition']
        action = data.get('action', 'Alert SOC Team')
        enabled = 1
        
        cursor.execute(
            "INSERT INTO correlation_rules (id, name, trigger_condition, action, enabled) VALUES (?, ?, ?, ?, ?)",
            (new_id, name, trigger_condition, action, enabled)
        )
        conn.commit()
        conn.close()
        
        return jsonify({'message': 'Rule created successfully', 'id': new_id}), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/rules/<id>/toggle', methods=['PUT'])
def toggle_rule(id):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT enabled FROM correlation_rules WHERE id = ?", (id,))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return jsonify({'error': 'Rule not found'}), 404
            
        new_enabled = 1 if row['enabled'] == 0 else 0
        cursor.execute("UPDATE correlation_rules SET enabled = ? WHERE id = ?", (new_enabled, id))
        conn.commit()
        conn.close()
        
        return jsonify({'message': 'Rule status updated', 'id': id, 'enabled': bool(new_enabled)}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/rules/<id>', methods=['DELETE'])
def delete_rule(id):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM correlation_rules WHERE id = ?", (id,))
        conn.commit()
        conn.close()
        return jsonify({'message': 'Rule deleted successfully', 'id': id}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/reports', methods=['GET'])
def get_reports():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM reports ORDER BY timestamp DESC")
        rows = cursor.fetchall()
        conn.close()
        
        reports_list = []
        for r in rows:
            reports_list.append({
                'id': r['id'],
                'timestamp': r['timestamp'],
                'type': r['type'],
                'name': r['name'],
                'status': r['status'],
                'summary': r['summary']
            })
        return jsonify(reports_list), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/reports', methods=['POST'])
def create_report():
    try:
        data = request.json
        if not data:
            return jsonify({'error': 'No input data provided'}), 400
            
        r_id = f"REP-2026-{datetime.now().strftime('%m-%d')}-{sqlite3.connect(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'threatintel.db')).cursor().execute('SELECT COUNT(*) FROM reports').fetchone()[0] + 1}"
        timestamp = datetime.now().isoformat() + "Z"
        report_type = data.get('type', 'Weekly')
        name = data.get('name', 'Analyst Generated Summary')
        status = 'Generated'
        summary = data.get('summary', 'Summary details not provided.')
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO reports (id, timestamp, type, name, status, summary) VALUES (?, ?, ?, ?, ?, ?)",
            (r_id, timestamp, report_type, name, status, summary)
        )
        conn.commit()
        conn.close()
        return jsonify({'message': 'Report created successfully', 'id': r_id}), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/analyze/log', methods=['POST'])
def analyze_log():
    if not classifier or not detector:
        return jsonify({'error': 'Machine learning models not fully initialized on the server'}), 503
        
    try:
        data = request.json
        if not data or 'log_data' not in data:
            return jsonify({'error': 'Missing log_data in request body'}), 400
            
        log_text = data['log_data']
        
        # Feature Extraction Logic: map log signatures to scikit-learn features
        # Features: [packet_size, frequency, protocol, source_reputation, payload_entropy]
        # Anomaly Features: [volume, error_rate, unique_ports, duration]
        
        if 'vssadmin' in log_text.lower() or 'locked' in log_text.lower() or 'shadows' in log_text.lower():
            # Ransomware indicators
            packet_size = 6200.0
            frequency = 380.0
            protocol = 'TCP'
            reputation = 0.08
            entropy = 7.65
            
            volume = 58.0
            error_rate = 0.01
            unique_ports = 2
            duration = 45.0
        elif 'update.exe' in log_text.lower() or 'powershell' in log_text.lower() or 'process creation' in log_text.lower():
            # Malware indicators
            packet_size = 1350.0
            frequency = 195.0
            protocol = 'HTTP'
            reputation = 0.22
            entropy = 7.15
            
            volume = 15.4
            error_rate = 0.08
            unique_ports = 3
            duration = 180.0
        elif 'microsoft-verify' in log_text.lower() or 'spoof' in log_text.lower() or 'mail-gateway' in log_text.lower():
            # Phishing indicators
            packet_size = 480.0
            frequency = 4.0
            protocol = 'HTTP'
            reputation = 0.42
            entropy = 4.10
            
            volume = 1.2
            error_rate = 0.12
            unique_ports = 1
            duration = 15.0
        elif 'jsmith' in log_text.lower() or 'exfiltration' in log_text.lower() or 'select *' in log_text.lower():
            # Insider Threat indicators
            packet_size = 8900.0
            frequency = 15.0
            protocol = 'TCP'
            reputation = 0.92
            entropy = 5.20
            
            volume = 92.5
            error_rate = 0.0
            unique_ports = 5
            duration = 540.0
        else:
            # Fall back to Normal Traffic baseline
            packet_size = 350.0
            frequency = 12.0
            protocol = 'TCP'
            reputation = 0.95
            entropy = 3.10
            
            volume = 3.5
            error_rate = 0.01
            unique_ports = 2
            duration = 35.0

        # Execute dynamic ML model classifiers
        clf_result = classifier.predict(packet_size, frequency, protocol, reputation, entropy)
        anom_result = detector.detect(volume, error_rate, unique_ports, duration)
        
        # Try to parse IOCs using simple regex helpers
        ips = []
        domains = []
        hashes = []
        
        import re
        ip_matches = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', log_text)
        if ip_matches:
            # Exclude loopback/standard gateway defaults
            ips = list(set([ip for ip in ip_matches if ip not in ['127.0.0.1', '0.0.0.0']]))
            
        domain_matches = re.findall(r'\b[a-zA-Z0-9.-]+\.(?:com|net|org|xyz|info)\b', log_text)
        if domain_matches:
            domains = list(set([d for d in domain_matches if 'abccorp' not in d.lower() and 'microsoft.com' not in d.lower()]))
            
        hash_matches = re.findall(r'\b[a-fA-F0-9]{32,64}\b', log_text)
        if hash_matches:
            hashes = list(set(hash_matches))

        # Build response merging ML models outputs
        severity_map = {
            'Ransomware': 'Critical',
            'Malware': 'High',
            'Insider Threat': 'High',
            'Phishing': 'Medium',
            'Normal Traffic': 'Low'
        }
        
        predicted_class = clf_result['predicted_class']
        
        return jsonify({
            'classifier': clf_result,
            'anomaly': anom_result,
            'extracted_iocs': {
                'ips': ips,
                'domains': domains,
                'hashes': hashes
            },
            'derived_severity': severity_map.get(predicted_class, 'Low')
        }), 200
    except Exception as e:
        import traceback
        log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'error.log')
        with open(log_path, 'a') as f:
            f.write(f"\n--- ERROR AT {datetime.now().isoformat()} ---\n")
            traceback.print_exc(file=f)
        return jsonify({'error': str(e)}), 500

def update_endpoints_risk_scores():
    """
    Recalculate host risk scores dynamically based on database state and CVSS levels.
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Fetch endpoints
        cursor.execute("SELECT id, name, status FROM endpoints")
        endpoints_rows = cursor.fetchall()
        
        # Fetch security gaps (unpatched CVSS values grouped by system)
        cursor.execute("SELECT cve, system, cvss, status FROM security_gaps WHERE status = 'Vulnerable'")
        unpatched_gaps = cursor.fetchall()
        
        # Fetch active threat incidents
        cursor.execute("SELECT id, category, severity, source, target FROM threats WHERE status != 'Resolved'")
        active_threats = cursor.fetchall()
        
        for ep in endpoints_rows:
            ep_id = ep['id']
            ep_name = ep['name']
            ep_status = ep['status']
            
            if ep_status == 'Isolated':
                # Isolated systems have zero active risk factor on adjacent network nodes
                cursor.execute("UPDATE endpoints SET risk_score = 0 WHERE id = ?", (ep_id,))
                continue
                
            # Filter CVE CVSS scores affecting this endpoint
            vulnerabilities = []
            for gap in unpatched_gaps:
                if ep_name in gap['system'] or 'DC-PRIMARY' in gap['system'] and ep_name == 'DC-PRIMARY':
                    vulnerabilities.append(gap['cvss'])
                    
            # Filter active threat severities targeting or sourced from this endpoint
            threat_severities = []
            for t in active_threats:
                if ep_name in t['source'] or ep_name in t['target']:
                    threat_severities.append(t['severity'])
            
            # Criticality mapping (DC-PRIMARY is critical (4), DB is high (3), others are medium (2))
            criticality = 2
            if ep_name == 'DC-PRIMARY':
                criticality = 4
            elif ep_name == 'DB-ADMIN-01':
                criticality = 3
                
            score = RiskScorer.calculate_host_score(vulnerabilities, threat_severities, criticality)
            
            # If active threats exist but EDR status was 'Healthy', flag it as compromised/vulnerable
            computed_status = ep_status
            if threat_severities and ep_status == 'Healthy':
                computed_status = 'Compromised'
            elif not threat_severities and ep_status == 'Compromised':
                computed_status = 'Healthy'
                
            cursor.execute("UPDATE endpoints SET risk_score = ?, status = ? WHERE id = ?", (score, computed_status, ep_id))
            
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Failed to update endpoint risk scores: {e}")

if __name__ == '__main__':
    # Flask runs on default port 5000
    app.run(host='0.0.0.0', port=5000, debug=True)
