import sys
import os
import random
from datetime import datetime, timedelta

# Add parent directory to path so we can import from database and models
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import init_db, get_db_connection
from data.threat_generator import generate_threat_incident

def seed():
    print("Seeding database...")
    # Initialize DB (creates tables)
    init_db()
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Clear tables to ensure idempotency and prevent duplicate key conflicts
    cursor.execute("DELETE FROM iocs")
    cursor.execute("DELETE FROM threats")
    cursor.execute("DELETE FROM endpoints")
    cursor.execute("DELETE FROM security_gaps")
    cursor.execute("DELETE FROM correlation_rules")
    cursor.execute("DELETE FROM feeds")
    cursor.execute("DELETE FROM reports")
    
    # 1. Seed Endpoints
    endpoints = [
        ("HR-WS-09", "192.168.10.45", "Windows 11 Enterprise", "hr_admin", "Compromised", 95),
        ("FIN-WS-04", "192.168.12.89", "Windows 11 Enterprise", "fin_analyst", "Vulnerable", 78),
        ("DB-ADMIN-01", "192.168.5.120", "Windows Server 2022", "jsmith (Admin)", "Vulnerable", 82),
        ("WEB-FRONT-01", "192.168.4.10", "Ubuntu 22.04 LTS", "www-data", "Healthy", 34),
        ("DC-PRIMARY", "192.168.1.10", "Windows Server 2022", "administrator", "Healthy", 12),
        ("DEV-WS-12", "192.168.14.33", "Windows 11 Enterprise", "dev_john", "Healthy", 18)
    ]
    cursor.executemany(
        "INSERT OR REPLACE INTO endpoints (name, ip, os, user, status, risk_score) VALUES (?, ?, ?, ?, ?, ?)",
        endpoints
    )
    
    # 2. Seed Security Gaps
    gaps = [
        ("CVE-2024-3400", "WEB-FRONT-01 (Palo Alto Gateway)", 10.0, "Vulnerable", "Apply security patch version 11.1.2-h3 immediately."),
        ("CVE-2023-49103", "HR-SHARE-01 (Nextcloud storage)", 9.8, "Vulnerable", "Disable API auth export configuration or upgrade core modules."),
        ("CVE-2022-26923", "DC-PRIMARY (Active Directory Domain Controller)", 8.8, "Patched", "Active Directory certificate services spoofing fixed."),
        ("CVE-2024-21626", "DEV-K8S-01 (K8S container escape)", 8.6, "Vulnerable", "Upgrade runc package to version 1.1.12 or higher.")
    ]
    cursor.executemany(
        "INSERT OR REPLACE INTO security_gaps (cve, system, cvss, status, fix) VALUES (?, ?, ?, ?, ?)",
        gaps
    )
    
    # 3. Seed Correlation Rules
    rules = [
        ("CR-01", "Ransomware Defense Active Trigger", "Shadow Copy Deletion AND Mass File Extension Changes", "Isolate Endpoint Network & Blacklist outbound IP", 1),
        ("CR-02", "Exfiltration Anomaly Rule", "VPN off-hours session AND SQL Download Volume > 5GB", "Suspend User Account Active Directory credentials & Alert HR", 1),
        ("CR-03", "Malware Command & Control Block", "Process spawned from Public folder AND Outbound to Blacklisted IP", "Generate Firewall block instruction & Terminate process", 1),
        ("CR-04", "Spearphishing Defense", "Inbound Email domain containing 'microsoft' AND Outbound click to domain", "Flag to DNS server & Reset clicked users passwords", 0)
    ]
    cursor.executemany(
        "INSERT OR REPLACE INTO correlation_rules (id, name, trigger_condition, action, enabled) VALUES (?, ?, ?, ?, ?)",
        rules
    )
    
    # 4. Seed Intelligence Feeds
    feeds = [
        ("feed-01", "OSINT AbuseIPDB Feed", "IP Reputation", "Active", 92, "120/min", "99.98%", datetime.now().isoformat() + "Z"),
        ("feed-02", "Taxii MITRE ATT&CK Server", "TTP Schema", "Active", 99, "1/day", "100.00%", datetime.now().isoformat() + "Z"),
        ("feed-03", "DarkWeb Onion-Monitor Site List", "Leaked Credentials", "Active", 85, "10/hour", "98.75%", datetime.now().isoformat() + "Z"),
        ("feed-04", "Internal System Firewall Logs", "Log Link", "Active", 95, "5000/sec", "99.99%", datetime.now().isoformat() + "Z")
    ]
    cursor.executemany(
        "INSERT OR REPLACE INTO feeds (id, name, type, status, confidence, rate, uptime, last_sync) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        feeds
    )
    
    # 5. Generate 500+ Historical Threat Incidents over 30 days
    print("Generating 520 historical threat incidents...")
    now = datetime.now()
    
    # Insert initial mock threats to ensure we have the exact ones in App.jsx
    initial_alerts = [
        {
            'id': "TR-2026-9041",
            'timestamp': (now - timedelta(minutes=10)).isoformat() + "Z",
            'category': "Ransomware",
            'severity': "Critical",
            'status': "New",
            'assigned_to': "Alice Chen (Incident Lead)",
            'description': "Massive file write and shadow copy deletion detected on HR-WS-09.",
            'source': "192.168.10.45 (HR-WS-09)",
            'target': "HR-SHARE-01 (192.168.20.15)",
            'tactics': "T1486 (Data Encrypted for Impact), T1490 (Inhibit System Recovery)",
            'details': "The host executed 'vssadmin.exe delete shadows /all /quiet' followed by a burst of 1,200 file write operations per second with extension renaming to '.locked'. Network outbound activity to a known ransomware payment gateway domain has also been confirmed by DNS logs.",
            'iocs': {'ips': ["192.168.10.45", "185.220.101.4"], 'domains': ["tor-exit.ransomware-pay.net"], 'hashes': ["a8f09b552d43e597c413e168a2d1844b209e7c5418b76c8c4a1de264a7845ad3"]}
        },
        {
            'id': "TR-2026-9042",
            'timestamp': (now - timedelta(minutes=25)).isoformat() + "Z",
            'category': "Insider Threat",
            'severity': "High",
            'status': "In Progress",
            'assigned_to': "Bob Miller (SOC Analyst)",
            'description': "Database exfiltration attempt: bulk customer record downloads off-hours.",
            'source': "DB-ADMIN-01 (192.168.5.120) / user: jsmith",
            'target': "103.88.22.45 (External IP)",
            'tactics': "T1114 (Email Collection), T1048 (Exfiltration Over Alternative Protocol)",
            'details': "User 'jsmith' (Database Administrator) logged in via VPN from an unusual geographic location (Singapore - normally logs in from Chicago) at 3:15 AM local time. Executed SELECT queries yielding 14.2 GB of customer records, subsequently issuing a multi-part POST request to filetransfer-direct.net.",
            'iocs': {'ips': ["103.88.22.45"], 'domains': ["filetransfer-direct.net"], 'hashes': []}
        },
        {
            'id': "TR-2026-9043",
            'timestamp': (now - timedelta(hours=1)).isoformat() + "Z",
            'category': "Malware",
            'severity': "High",
            'status': "New",
            'assigned_to': "Unassigned",
            'description': "Agent Tesla payload executed from invoice attachment download.",
            'source': "FIN-WS-04 (192.168.12.89)",
            'target': "Internal Domain Controller (192.168.1.10)",
            'tactics': "T1204.002 (User Execution: Malicious File), T1059.001 (PowerShell Execution)",
            'details': "User opened email attachment 'Invoice_2026_06_08.xlsm'. Document spawned a hidden PowerShell script that fetched 'update.exe' (identified as Agent Tesla spy Trojan) from 82.102.23.114 and injected into standard explorer.exe process memory to monitor keystrokes.",
            'iocs': {'ips': ["192.168.12.89", "82.102.23.114"], 'domains': ["mail-invoice-secureserver.com"], 'hashes': ["f1c50b552d43e597c413e168a2d1844b209e7c5418b76c8c4a1de264a78459b1"]}
        }
    ]
    
    for alert in initial_alerts:
        cursor.execute(
            "INSERT INTO threats (id, timestamp, category, severity, status, assigned_to, description, source, target, tactics, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (alert['id'], alert['timestamp'], alert['category'], alert['severity'], alert['status'], alert['assigned_to'], alert['description'], alert['source'], alert['target'], alert['tactics'], alert['details'])
        )
        for ip in alert['iocs']['ips']:
            cursor.execute("INSERT INTO iocs (threat_id, type, value) VALUES (?, 'ip', ?)", (alert['id'], ip))
        for dom in alert['iocs']['domains']:
            cursor.execute("INSERT INTO iocs (threat_id, type, value) VALUES (?, 'domain', ?)", (alert['id'], dom))
        for h in alert['iocs']['hashes']:
            cursor.execute("INSERT INTO iocs (threat_id, type, value) VALUES (?, 'hash', ?)", (alert['id'], h))
            
    # Seed 520 other random threats over the last 30 days
    total_seeded = 3
    for day_offset in range(30):
        # Scale alerts count based on days (some days spike)
        num_alerts_today = random.randint(8, 24)
        if day_offset in [5, 12, 19, 26]: # Weekend dips
            num_alerts_today = random.randint(2, 8)
        elif day_offset in [3, 15, 22]: # Attack spike days
            num_alerts_today = random.randint(25, 40)
            
        for _ in range(num_alerts_today):
            t_id = f"TR-2026-{1000 + total_seeded + 1}"
            # Time distributed across the day
            hours_offset = random.randint(0, 23)
            minutes_offset = random.randint(0, 59)
            threat_time = now - timedelta(days=day_offset, hours=hours_offset, minutes=minutes_offset)
            
            threat = generate_threat_incident(t_id, threat_time.isoformat() + "Z")
            
            cursor.execute(
                "INSERT INTO threats (id, timestamp, category, severity, status, assigned_to, description, source, target, tactics, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (threat['id'], threat['timestamp'], threat['category'], threat['severity'], threat['status'], threat['assigned_to'], threat['description'], threat['source'], threat['target'], threat['tactics'], threat['details'])
            )
            
            for ip in threat['iocs']['ips']:
                cursor.execute("INSERT INTO iocs (threat_id, type, value) VALUES (?, 'ip', ?)", (threat['id'], ip))
            for dom in threat['iocs']['domains']:
                cursor.execute("INSERT INTO iocs (threat_id, type, value) VALUES (?, 'domain', ?)", (threat['id'], dom))
            for h in threat['iocs']['hashes']:
                cursor.execute("INSERT INTO iocs (threat_id, type, value) VALUES (?, 'hash', ?)", (threat['id'], h))
                
            total_seeded += 1

    # 6. Seed initial executive report archive
    reports = [
        ("REP-2026-06-01", (now - timedelta(days=7)).isoformat() + "Z", "Weekly", "Aegis Weekly SOC Threat Digest - Week 22", "Generated", "Aggregate threat analysis: 120 alerts handled, 4 critical compromises isolated, standard patching gap mitigated."),
        ("REP-2026-05-31", (now - timedelta(days=8)).isoformat() + "Z", "Monthly", "ABC Executive Risk Strategy Brief - May 2026", "Archived", "Comprehensive executive brief detailing internal firewall rule upgrades, Kubernetes node vulnerabilities patched, and organizational CVSS risk reduction from 74% to 42%.")
    ]
    cursor.executemany(
        "INSERT OR REPLACE INTO reports (id, timestamp, type, name, status, summary) VALUES (?, ?, ?, ?, ?, ?)",
        reports
    )
    
    conn.commit()
    conn.close()
    print(f"Database seeded successfully with {total_seeded} threat records.")

if __name__ == '__main__':
    seed()
