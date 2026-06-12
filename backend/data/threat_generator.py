import random
from datetime import datetime, timedelta

# Static lists for realistic mock data generation
COMPROMISED_HOSTS = [
    ("HR-WS-09", "192.168.10.45", "Windows 11 Enterprise", "hr_admin"),
    ("FIN-WS-04", "192.168.12.89", "Windows 11 Enterprise", "fin_analyst"),
    ("DB-ADMIN-01", "192.168.5.120", "Windows Server 2022", "jsmith"),
    ("WEB-FRONT-01", "192.168.4.10", "Ubuntu 22.04 LTS", "www-data"),
    ("DC-PRIMARY", "192.168.1.10", "Windows Server 2022", "administrator"),
    ("DEV-WS-12", "192.168.14.33", "Windows 11 Enterprise", "dev_john")
]

MALICIOUS_DOMAINS = [
    "tor-exit.ransomware-pay.net",
    "login.microsoft-verify-secures.com",
    "mail-invoice-secureserver.com",
    "pool.supportxmr.com",
    "filetransfer-direct.net",
    "security-update-service.org",
    "backup-server-sync.net",
    "c2-command-gateway.xyz",
    "phishing-portal-verify.com",
    "temp-fileshare-download.info"
]

MALICIOUS_IPS = [
    "185.220.101.4",
    "103.88.22.45",
    "82.102.23.114",
    "185.190.140.8",
    "139.99.122.50",
    "91.220.101.15",
    "45.22.108.90",
    "190.2.144.12",
    "80.92.205.11",
    "172.105.90.23"
]

TARGETS = [
    "HR-SHARE-01 (192.168.20.15)",
    "Internal Domain Controller (192.168.1.10)",
    "34 employees in Marketing Department",
    "Monero Pool IP (139.99.122.50)",
    "DB-ADMIN-01 (192.168.5.120)",
    "Production Database Cluster",
    "Exchange Mail Server Gateway",
    "Active Directory Server"
]

THREAT_DETAILS = {
    'Malware': [
        ("Process '{proc}' spawned from public/temp folder and initiated connection to blacklisted IP {ip}.",
         "The host executed a suspicious download script leading to execution of '{proc}'. Analysis reveals keystroke monitoring and C2 beaconing behaviors over standard HTTP/S headers."),
        ("Agent Tesla payload executed from invoice attachment download on {host}.",
         "User opened an email invoice attachment. The spreadsheet document triggered an obfuscated VBA macro spawning a hidden PowerShell script that retrieved '{proc}' spy Trojan."),
        ("Adware injection in web portal gateway '{host}'.",
         "Unauthorized shell script execution modified Nginx configuration files, injecting redirect scripts linking users to malicious domains hosting drive-by downloads.")
    ],
    'Phishing': [
        ("Credential harvesting campaign spoofing Microsoft Office portal.",
         "A targeted spearphishing email campaign bypassed automated filtering headers by utilizing cloud hosting landing pages to replicate SSO login panels."),
        ("Urgent action required mail link: Verify AD credentials immediately.",
         "Bulk mailing sent to department distribution lists claiming email inbox is full, directing employees to click a secure link matching blacklisted domain {domain}."),
        ("Spoofed DocuSign electronic signature notification.",
         "Phishing link cloning DocuSign interface to collect corporate credentials. Firewall blocked 8 callback authentication queries from internal subnet hosts.")
    ],
    'Ransomware': [
        ("Massive file write and shadow copy deletion detected on {host}.",
         "The host executed 'vssadmin.exe delete shadows /all /quiet' followed by a burst of over 1,000 file write operations per second, appending '.locked' extension name to files on network share."),
        ("LockBit 3.0 threat payload active: local drive encryption in progress.",
         "Process injected payload into svchost.exe memory space and initiated bulk directory traversal on active logical drives. Group policy bypassed by compromised admin credential."),
        ("WannaCry legacy variant network scanning detected.",
         "Exploitation attempt of EternalBlue vulnerability (MS17-010) on port 445 from compromised local asset, looking to push encrypter agent to adjacent nodes.")
    ],
    'Insider Threat': [
        ("Database exfiltration attempt: bulk customer records download off-hours.",
         "User '{user}' logged in via VPN from anomalous geographic location {domain} at an unusual hour. Executed database extraction dumps totaling over 12 GB, and initialized upload stream."),
        ("Mass directory backup zip transfer to unauthorized cloud repository.",
         "A backup administrator copy-transferred 45 GB of financial transaction logs to external FTP storage on IP {ip} during standard maintenance windows without logging approval ticket."),
        ("Deletion of active application audit logs and local syslog journals.",
         "A network analyst deleted the security-auditing logs on gateway nodes and attempted to erase local terminal command history files before leaving workspace session.")
    ]
}

MITRE_TACTICS = {
    'Malware': ["T1204.002 (User Execution: Malicious File)", "T1059.001 (PowerShell Execution)", "T1071.001 (Web Protocols C2 Beaconing)"],
    'Phishing': ["T1566.002 (Phishing: Spearphishing Link)", "T1566.001 (Phishing: Spearphishing Attachment)"],
    'Ransomware': ["T1486 (Data Encrypted for Impact)", "T1490 (Inhibit System Recovery)", "T1047 (Windows Management Instrumentation)"],
    'Insider Threat': ["T1114 (Email/Database Collection)", "T1048 (Exfiltration Over Alternative Protocol)", "T1562.001 (Impair Defenses: Disable Tools)"]
}

def generate_random_hash():
    chars = '0123456789abcdef'
    return ''.join(random.choice(chars) for _ in range(64))

def generate_threat_incident(threat_id=None, timestamp=None):
    category = random.choice(['Malware', 'Phishing', 'Ransomware', 'Insider Threat'])
    severity = random.choice(['Low', 'Medium', 'High', 'Critical'])
    if category == 'Ransomware' and severity in ['Low', 'Medium']:
        severity = 'High' if random.random() > 0.5 else 'Critical'
        
    status = random.choice(['New', 'In Progress', 'Resolved'])
    
    assigned_to = random.choice(['Alice Chen (Incident Lead)', 'Bob Miller (SOC Analyst)', 'Unassigned'])
    
    # Pick random host info
    host_name, host_ip, host_os, host_user = random.choice(COMPROMISED_HOSTS)
    
    # Generate realistic details
    tpl = random.choice(THREAT_DETAILS[category])
    proc_name = random.choice(['update.exe', 'xmrig.exe', 'payload.dll', 'helper.tmp', 'java-agent.jar'])
    mal_ip = random.choice(MALICIOUS_IPS)
    mal_domain = random.choice(MALICIOUS_DOMAINS)
    
    description = tpl[0].format(proc=proc_name, ip=mal_ip, host=host_name, domain=mal_domain, user=host_user)
    details = tpl[1].format(proc=proc_name, ip=mal_ip, host=host_name, domain=mal_domain, user=host_user)
    
    source = f"{host_name} ({host_ip})" if category != 'Phishing' else "Exchange Mail Gateway"
    target = random.choice(TARGETS)
    
    tactics = MITRE_TACTICS[category]
    
    # IOCs
    iocs = {
        'ips': [host_ip, mal_ip] if category != 'Phishing' else [mal_ip],
        'domains': [mal_domain] if random.random() > 0.3 else [],
        'hashes': [generate_random_hash()] if category in ['Malware', 'Ransomware'] else []
    }
    
    if not threat_id:
        threat_id = f"TR-2026-{random.randint(1000, 9999)}"
        
    if not timestamp:
        timestamp = (datetime.now() - timedelta(hours=random.randint(0, 72))).isoformat() + "Z"
        
    return {
        'id': threat_id,
        'timestamp': timestamp,
        'category': category,
        'severity': severity,
        'status': status,
        'assigned_to': assigned_to,
        'description': description,
        'source': source,
        'target': target,
        'tactics': ', '.join(tactics),
        'details': details,
        'iocs': iocs
    }
