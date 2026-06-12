# AI-Based Threat Intelligence Platform: Final Project Report

This is the comprehensive project report detailing the design, implementation, and operational strategies of the **AI-Based Threat Intelligence Platform** deployed for ABC Corporation.

---

## 1. Executive Summary

ABC Corporation operates in an environment exposed to advanced cyber threats, including ransomware campaigns, persistent state-sponsored adversaries, and insider threats. This project implements a unified security intelligence and automation console to aggregate threat indicators, correlate network logs, predict future attack paths, and deploy defensive firewall and endpoint restrictions in real-time.

---

## 2. Threat Analysis & Indicators of Compromise (IOC)

The platform actively tracks four main classes of cyber threats:

1. **Malware Outbreaks**
   - *Behavior*: Unexpected process execution, registry modifications, persistent tasks.
   - *IOCs*: MD5/SHA256 file hashes, command & control (C2) IP addresses.
   - *Mitigation*: Block outbound C2 traffic at the firewall, kill malicious processes via endpoint agent.

2. **Phishing Campaigns**
   - *Behavior*: Inbound emails with suspicious domains, links spoofing core services (Office365, Banking portals).
   - *IOCs*: Sender domains, malicious URLs, target recipient clusters.
   - *Mitigation*: Block domains at the DNS level, flag emails, run user awareness retraining.

3. **Ransomware Execution**
   - *Behavior*: Rapid mass file encryption, disabling of shadow copies, outbound network calls to TOR gateways.
   - *IOCs*: Encryption key requests, Tor IP addresses, bulk file system writes.
   - *Mitigation*: **Immediate network isolation** of the affected machine to halt lateral movement, terminate encryption threads.

4. **Insider Threats**
   - *Behavior*: Unusual data access patterns, downloading confidential databases outside working hours, plugging in unauthorized USB storage.
   - *IOCs*: High data transfer volumes, abnormal login locations, off-hours API keys usage.
   - *Mitigation*: Revoke Active Directory privileges, alert HR/Security Lead, force multi-factor re-authentication.

---

## 3. Integration & Interoperability

The platform supports seamless integration into existing Enterprise Security Infrastructure:

- **SIEM Systems (Splunk, Sentinel)**: Exports alerts using standard **Common Event Format (CEF)** and standard JSON objects for automatic indexing.
- **Firewalls (Palo Alto, Cisco ASA, iptables)**: Generates precise configuration snippets to block malicious IPs.
- **Endpoint Protection (EDR)**: Communicates with host agents to trigger logical network isolation.

---

## 4. Operational Mitigations & Security Checklist

For active security teams, the platform enforces the following checklist during a critical alert:
1. **Verify Context**: Review correlation rules triggered to determine if it is a true positive.
2. **Perform Log Analysis**: Paste log snippets into the AI Log Analyzer to extract secondary IOCs.
3. **Trace Attack Path**: Inspect the Predictive Attack Path graph to identify what target systems are most vulnerable next.
4. **Deploy Blocks**: Generate and apply Firewall command rules; isolate compromised host endpoints immediately if Ransomware is detected.
5. **Report & Document**: File a ticket, assign analysts, collaborate on comments, and export the official summary to C-level executives.
