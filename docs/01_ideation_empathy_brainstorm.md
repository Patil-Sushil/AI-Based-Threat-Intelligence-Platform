# Ideation Phase: Empathy Map & Brainstorming Map

This document captures the Ideation phase of the **AI-Based Threat Intelligence Platform** designed for ABC Corporation, fulfilling the project's academic and design requirements.

---

## 1. Empathy Map Canvas

The Empathy Map helps us understand the target user—the **Security Operations Center (SOC) Analyst** at ABC Corporation—who is tasked with defending the network against sophisticated cyber adversaries.

```
+---------------------------------------------------------------------------------------------------+
|                                       EMPATHY MAP: SOC ANALYST                                    |
+-------------------------------------------------------------------+-------------------------------+
| WHO ARE WE EMPATHIZING WITH?                                      | WHAT DO THEY NEED TO DO?      |
| - Tier 1 & Tier 2 Security Analysts at ABC Corp.                   | - Triage hundreds of alerts.  |
| - Threat Intelligence Researchers.                                | - Identify true positives.    |
| - Incident Response Coordinators.                                 | - Block threats quickly.      |
+-------------------------------------------------------------------+-------------------------------+
| WHAT DO THEY SEE?                                                 | WHAT DO THEY HEAR?            |
| - A barrage of SIEM alerts (many false positives).                | - CISOs demanding risk scores.|
| - Complex logs from firewalls, endpoints, and servers.            | - Reports on new zero-days.   |
| - Open-source feeds, dark web blogs, and CVE updates.             | - IT complaining about blocks.|
+-------------------------------------------------------------------+-------------------------------+
| WHAT DO THEY SAY?                                                 | WHAT DO THEY DO?              |
| - "I'm drowning in alerts, and I can't find the real threats."    | - Search logs manually.       |
| - "By the time we correlate the logs, the attacker is gone."      | - Run terminal commands.      |
| - "I need a single screen showing risk and context."              | - Write manual regex queries. |
+-------------------------------------------------------------------+-------------------------------+
| PAIN (What hurts?)                                                | GAIN (What do they hope for?)|
| - Alert fatigue and burnout.                                      | - Contextual enrichment.      |
| - Delayed incident response due to manual data aggregation.       | - Low false-positive rate.    |
| - High friction in generating firewall or endpoint block rules.  | - Automated containment.      |
+-------------------------------------------------------------------+-------------------------------+
```

---

## 2. Brainstorm & Prioritize Ideas

To address the analyst's pain points, we brainstormed several functional features. Below is the Prioritization Matrix classifying ideas by **Value** (Business/Security Impact) and **Complexity** (Feasibility/Implementation Effort).

### Brainstormed Ideas:
1. **Interactive AI Log Analyzer**: A natural language or pattern-based log parser that extracts IOCs (IPs, hashes) and rates threat confidence.
2. **Aggregated Threat Feeds Console**: Merging OSINT (Open Source), Dark Web monitoring, sharing communities, and internal system logs into a single feed.
3. **Dynamic Correlation Rule Editor**: Letting analysts write simple rules (e.g., if a system log shows failed logins and endpoint runs unexpected exe, flag as Insider Threat).
4. **Predictive Attack Path Tree**: Showing potential movements of attackers on the network topology.
5. **Firewall Rule Generator & Endpoint Control**: Generating commands (Palo Alto, Cisco) and isolating endpoints via one click.
6. **Ticket & Collaboration Hub**: A collaborative workspace for analysts to document findings and generate printable executive reports.

### Prioritization Matrix:

| High Value, Low Complexity (Quick Wins) | High Value, High Complexity (Strategic) |
| :--- | :--- |
| - **Interactive AI Log Analyzer** (Fast logic, high ROI)<br>- **Firewall Command Generator** (Simple templates, immediate action)<br>- **Security Command Center Dashboard** (Clear visualization) | - **Predictive Attack Path Visualizer** (Requires topology modeling)<br>- **Aggregated OSINT & Dark Web Feeds** (Data pipeline and indexing)<br>- **Host Isolation Toggle** (Requires secure API integration) |
| **Low Value, Low Complexity (Fill-ins)** | **Low Value, High Complexity (Thankless)** |
| - **PDF Report Builder** (Useful but secondary to live operations)<br>- **Static Incident Comments** (Standard CRUD operation) | - **Dark Web Chat Crawler** (Noisy data, high development overhead)<br>- **Custom SIEM Engine** (Easier to integrate with existing SIEMs like Splunk) |

*Decision:* Focus development on the **High Value** features (AI Log Analyzer, Interactive Dashboard, Predictive Risk assessment, and Infrastructure Integration) to deliver maximum impact.
