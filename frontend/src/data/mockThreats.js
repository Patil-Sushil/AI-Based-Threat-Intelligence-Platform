// Mock Threat Intelligence Database for ABC Corporation

export const mockAlerts = [
  {
    id: "TR-2026-9041",
    timestamp: "2026-06-08T14:28:12.000Z",
    category: "Ransomware",
    severity: "Critical",
    status: "New",
    assignedTo: "Alice Chen (Incident Lead)",
    description: "Massive file write and shadow copy deletion detected on HR-WS-09.",
    source: "192.168.10.45 (HR-WS-09)",
    target: "HR-SHARE-01 (192.168.20.15)",
    iocs: {
      ips: ["192.168.10.45", "185.220.101.4"],
      domains: ["tor-exit.ransomware-pay.net"],
      hashes: ["a8f09b552d43e597c413e168a2d1844b209e7c5418b76c8c4a1de264a7845ad3"]
    },
    tactics: ["T1486 (Data Encrypted for Impact)", "T1490 (Inhibit System Recovery)"],
    details: "The host executed 'vssadmin.exe delete shadows /all /quiet' followed by a burst of 1,200 file write operations per second with extension renaming to '.locked'. Network outbound activity to a known ransomware payment gateway domain has also been confirmed by DNS logs."
  },
  {
    id: "TR-2026-9042",
    timestamp: "2026-06-08T14:15:30.000Z",
    category: "Insider Threat",
    severity: "High",
    status: "In Progress",
    assignedTo: "Bob Miller (SOC Analyst)",
    description: "Database exfiltration attempt: bulk customer record downloads off-hours.",
    source: "DB-ADMIN-01 (192.168.5.120) / user: jsmith",
    target: "103.88.22.45 (External IP)",
    iocs: {
      ips: ["103.88.22.45"],
      domains: ["filetransfer-direct.net"],
      hashes: []
    },
    tactics: ["T1114 (Email Collection)", "T1048 (Exfiltration Over Alternative Protocol)"],
    details: "User 'jsmith' (Database Administrator) logged in via VPN from an unusual geographic location (Singapore - normally logs in from Chicago) at 3:15 AM local time. Executed SELECT queries yielding 14.2 GB of customer records, subsequently issuing a multi-part POST request to filetransfer-direct.net."
  },
  {
    id: "TR-2026-9043",
    timestamp: "2026-06-08T13:42:05.000Z",
    category: "Malware",
    severity: "High",
    status: "New",
    assignedTo: "Unassigned",
    description: "Agent Tesla payload executed from invoice attachment download.",
    source: "FIN-WS-04 (192.168.12.89)",
    target: "Internal Domain Controller (192.168.1.10)",
    iocs: {
      ips: ["192.168.12.89", "82.102.23.114"],
      domains: ["mail-invoice-secureserver.com"],
      hashes: ["f1c50b552d43e597c413e168a2d1844b209e7c5418b76c8c4a1de264a78459b1"]
    },
    tactics: ["T1204.002 (User Execution: Malicious File)", "T1059.001 (PowerShell Execution)"],
    details: "User opened email attachment 'Invoice_2026_06_08.xlsm'. Document spawned a hidden PowerShell script that fetched 'update.exe' (identified as Agent Tesla spy Trojan) from 82.102.23.114 and injected into standard explorer.exe process memory to monitor keystrokes."
  },
  {
    id: "TR-2026-9044",
    timestamp: "2026-06-08T12:05:44.000Z",
    category: "Phishing",
    severity: "Medium",
    status: "Resolved",
    assignedTo: "Alice Chen (Incident Lead)",
    description: "Credential harvesting campaign spoofing Microsoft 365 login portal.",
    source: "Exchange Mail Gateway",
    target: "34 employees in Marketing Department",
    iocs: {
      ips: ["185.190.140.8"],
      domains: ["login.microsoft-verify-secures.com"],
      hashes: []
    },
    tactics: ["T1566.002 (Phishing: Spearphishing Link)"],
    details: "A targeted email spearphishing campaign bypassed security filters by hosting a login clone on a cloud hosting domain. 3 users input credentials before block. Active Directory passwords have been forced-reset, and the DNS blackholed at the perimeter firewall."
  },
  {
    id: "TR-2026-9045",
    timestamp: "2026-06-08T11:50:00.000Z",
    category: "Malware",
    severity: "Medium",
    status: "In Progress",
    assignedTo: "Bob Miller (SOC Analyst)",
    description: "Cryptomining agent active in test Kubernetes cluster.",
    source: "K8S-NODE-03 (10.0.40.12)",
    target: "Monero Pool IP (139.99.122.50)",
    iocs: {
      ips: ["139.99.122.50"],
      domains: ["pool.supportxmr.com"],
      hashes: ["c42ee61c552d43e597c413e168a2d1844b209e7c5418b76c8c4a1de264a7845f32"]
    },
    tactics: ["T1496 (Resource Hijacking)"],
    details: "CPU usage spiked to 100% on container host. Process investigation revealed container 'app-dev-sandbox' spawned execution of binary 'xmrig' connecting directly to supportxmr pools."
  }
];

export const mockLogPresets = {
  malware: `[2026-06-08 14:40:02] Security-Auditing: PROCESS CREATION (EventID: 4688)
New Process Name: C:\\Users\\Public\\Update.exe
Parent Process Name: C:\\Windows\\System32\\cmd.exe
CommandLine: C:\\Users\\Public\\Update.exe /s /v /qn
Creator User: ABC-CORP\\finance_temp
MD5 Hash: f1c50b552d43e597c413e168a2d1844b

[2026-06-08 14:40:05] Sysmon: NETWORK CONNECTION (EventID: 3)
ProcessId: 4892
Image: C:\\Users\\Public\\Update.exe
DestinationIp: 82.102.23.114
DestinationPort: 4444 (TCP)
Protocol: tcp
Initiated: True`,

  phishing: `[2026-06-08 14:42:15] Mail-Gateway-AntiSpam: INBOUND EMAIL TRACE
Message-ID: <20260608.128471@secureserver-invoice-portal.net>
From: billing-support@microsoft-verify-secures.com
To: user.marketing@abccorp.com
Subject: Urgent Action Required: Verify Office365 Account immediately
Content-Analysis: Suspicious external URL found.
Embedded-URL: https://login.microsoft-verify-secures.com/oauth/authorize?scope=mail.read
Action Taken: Delivered (Flagged as Bulk)`,

  ransomware: `[2026-06-08 14:45:10] Windows-Defender: EXPLOIT SHADOW COPY DELETION
Process: vssadmin.exe
Arguments: delete shadows /all /quiet
Parent Process: cmd.exe
Status: Allowed (Bypassed by elevated process)

[2026-06-08 14:45:12] File-System-Filter: MASS FILE MODIFICATION
Machine: HR-WS-09
File Write Operations: 1,489 operations in 1.2s
Files Modified: C:\\Users\\hr_admin\\Documents\\Personnel_File.docx -> Personnel_File.docx.locked
Target Server: HR-SHARE-01 (192.168.20.15)
IP Blacklisted Destination Request: 185.220.101.4 (Tor exit node)`,

  insider: `[2026-06-08 03:15:22] PostgreSQL-Audit: QUERY LOG
User: jsmith
Client Address: 103.88.22.45
Database: production_erp
SQL Query: SELECT * FROM customer_billing_details WHERE credit_limit > 50000;
Records Affected: 1,842,904 rows
Total Exfiltration Payload Estimate: 14.2 GB

[2026-06-08 03:17:01] VPN-Gateway-Secure: DISCONNECTING
Session ID: VPN-49104
User: jsmith
Duration: 8 mins
Total Bytes Sent: 14.34 GB
Geographic ISP Node: Singapore Telecom (Anomalous Login Pattern Detected)`
};

export const defaultCorrelationRules = [
  {
    id: "CR-01",
    name: "Ransomware Defense Active Trigger",
    triggerCondition: "Shadow Copy Deletion AND Mass File Extension Changes",
    action: "Isolate Endpoint Network & Blacklist outbound IP",
    enabled: true
  },
  {
    id: "CR-02",
    name: "Exfiltration Anomaly Rule",
    triggerCondition: "VPN off-hours session AND SQL Download Volume > 5GB",
    action: "Suspend User Account Active Directory credentials & Alert HR",
    enabled: true
  },
  {
    id: "CR-03",
    name: "Malware Command & Control Block",
    triggerCondition: "Process spawned from Public folder AND Outbound to Blacklisted IP",
    action: "Generate Firewall block instruction & Terminate process",
    enabled: true
  },
  {
    id: "CR-04",
    name: "Spearphishing Defense",
    triggerCondition: "Inbound Email domain containing 'microsoft' AND Outbound click to domain",
    action: "Flag to DNS server & Reset clicked users passwords",
    enabled: false
  }
];

export const mockEndpoints = [
  { id: 1, name: "HR-WS-09", ip: "192.168.10.45", os: "Windows 11 Enterprise", user: "hr_admin", status: "Compromised", riskScore: 95 },
  { id: 2, name: "FIN-WS-04", ip: "192.168.12.89", os: "Windows 11 Enterprise", user: "fin_analyst", status: "Vulnerable", riskScore: 78 },
  { id: 3, name: "DB-ADMIN-01", ip: "192.168.5.120", os: "Windows Server 2022", user: "jsmith (Admin)", status: "Vulnerable", riskScore: 82 },
  { id: 4, name: "WEB-FRONT-01", ip: "192.168.4.10", os: "Ubuntu 22.04 LTS", user: "www-data", status: "Healthy", riskScore: 34 },
  { id: 5, name: "DC-PRIMARY", ip: "192.168.1.10", os: "Windows Server 2022", user: "administrator", status: "Healthy", riskScore: 12 },
  { id: 6, name: "DEV-WS-12", ip: "192.168.14.33", os: "Windows 11 Enterprise", user: "dev_john", status: "Healthy", riskScore: 18 }
];

export const mockSecurityGaps = [
  { cve: "CVE-2024-3400", system: "WEB-FRONT-01 (Palo Alto Gateway)", cvss: 10.0, status: "Vulnerable", fix: "Apply security patch version 11.1.2-h3 immediately." },
  { cve: "CVE-2023-49103", system: "HR-SHARE-01 (Nextcloud storage)", cvss: 9.8, status: "Vulnerable", fix: "Disable API auth export configuration or upgrade core modules." },
  { cve: "CVE-2022-26923", system: "DC-PRIMARY (Active Directory Domain Controller)", cvss: 8.8, status: "Patched", fix: "Active Directory certificate services spoofing fixed." },
  { cve: "CVE-2024-21626", system: "DEV-K8S-01 (K8S container escape)", cvss: 8.6, status: "Vulnerable", fix: "Upgrade runc package to version 1.1.12 or higher." }
];

export const attackPathRoot = {
  name: "DMZ Edge Server (WEB-FRONT-01)",
  vulnerability: "Public API Exposure (CVE-2024-3400)",
  status: "Exploited",
  children: [
    {
      name: "Database Server (DB-ADMIN-01)",
      vulnerability: "Exfiltration Over Port 5432 (jsmith leaked keys)",
      status: "Active Alert",
      children: [
        {
          name: "Central File Storage (HR-SHARE-01)",
          vulnerability: "Nextcloud API Bypass (CVE-2023-49103)",
          status: "Vulnerable",
          children: []
        }
      ]
    },
    {
      name: "Domain Controller (DC-PRIMARY)",
      vulnerability: "Kerberoasting / Priv Escalation (CVE-2022-26923)",
      status: "Threatened (Path Target)",
      children: []
    }
  ]
};
