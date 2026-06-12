# Project Design: Proposed Solution, Architecture, and Data Flow Diagram

This document covers the Solution Architecture, Proposed Solution, and Data Flow Diagram (DFD) for the **AI-Based Threat Intelligence Platform**.

---

## 1. Proposed Solution

The proposed platform acts as an **intelligence aggregator and automated responder** to defend ABC Corporation.

### Unique Features & Novelty
- **Simultaneous Aggregation and Context Enrichment**: Unlike simple SIEMs, the platform cross-references internal logs with live external OSINT and Dark Web threat feeds in real time.
- **Predictive Attack Paths**: Uses current system configuration, vulnerabilities (CVEs), and incoming logs to predict the attacker's most likely next step (Lateral Movement, Privilege Escalation).
- **One-Click Remediation**: Provides immediate firewall rules (Cisco, Palo Alto) and endpoint isolation triggers directly from the threat alert.

### Business & Social Impact
- **MTTR reduction**: Cuts down the Mean Time to Respond from hours to seconds.
- **Cost Efficiency**: Reduces reliance on expensive Tier-3 security specialists for simple containment tasks.
- **Data Protection**: Secures customer and corporate IP from ransomware and data exfiltration.

---

## 2. Solution Architecture

The platform uses a layered microservices-style architecture, combining data ingest, an AI processing engine, and a React-based interactive web client.

```mermaid
graph TD
    %% Source Feeds
    subgraph DataSources["Data Sources (Ingestion)"]
        A[OSINT Feeds]
        B[Dark Web Feeds]
        C[Internal System Logs]
        D[Endpoint Agent Activities]
    end

    %% Data Processing
    subgraph ProcessingLayer["AI Processing & Correlation Engine"]
        E[Data Aggregator]
        F[Correlation Engine]
        G[ML Threat Predictor]
        H[Risk Assessment Engine]
    end

    %% Storage
    subgraph DataStorage["Storage Layer"]
        I[ElasticSearch / OpenSearch]
        J[Threat Intelligence Graph DB]
    end

    %% User Interaction & Actions
    subgraph InteractionLayer["Presentation & Actions"]
        K[React Threat Dashboard]
        L[SIEM Integrator]
        M[Firewall Rule Generator]
        N[Endpoint Isolation Controller]
    end

    %% Connections
    A & B & C & D --> E
    E --> F
    F --> G
    G --> H
    F & G & H --> I & J
    I & J --> K
    K --> L & M & N
```

---

## 3. Data Flow Diagram (DFD)

The Data Flow Diagram represents the path of threat logs from raw ingestion to defensive infrastructure block.

```mermaid
graph LR
    %% Entities
    U[SOC Analyst]
    E[Endpoints / Servers]
    F[Firewall / SIEM]
    
    %% Processes
    P1["1.0 Aggregation & Normalization"]
    P2["2.0 Correlation & Threat Leveling"]
    P3["3.0 Predictive Anomaly Analysis"]
    P4["4.0 Mitigation & Command Generation"]

    %% Data Stores
    D1[("Threat Database")]
    D2[("Network Topology")]

    %% Flows
    E -- "Raw System & Endpoint Logs" --> P1
    F -- "Firewall Logs & Syslog" --> P1
    P1 -- "Normalized Event JSON" --> P2
    P2 -- "Correlated Alert" --> P3
    P3 -- "Query topology" --> D2
    D2 -- "Topology data" --> P3
    P3 -- "Alert & Risk Level" --> D1
    D1 -- "Display Alerts" --> U
    U -- "Confirm Remediation" --> P4
    P4 -- "Firewall CLI block rules" --> F
    P4 -- "Isolate Host Signal" --> E
```
