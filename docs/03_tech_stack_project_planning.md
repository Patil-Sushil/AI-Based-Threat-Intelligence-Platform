# Project Planning: Tech Stack & Sprint Details

This document outlines the Technology Stack, Technical Architecture, Cloud Deployment strategies, and Sprint Planning specifications for the **AI-Based Threat Intelligence Platform**.

---

## 1. Technology Stack & Deployment

### a) Technical Architecture
- **Client Tier**: Single Page Application (SPA) built using React (v19) and Vite.
- **Analytics & Visualizations**: Chart.js / react-chartjs-2 for high-performance canvas rendering of log statistics, network activities, and threat alerts.
- **Iconography**: Lucide React for consistent security icons.
- **API Simulation**: Mock databases and engine modules on the client side to simulate backend classification.

### b) Backend (Production Recommendations)
- **API Server**: Node.js with Express or Python with FastAPI.
- **Machine Learning Core**: Python (scikit-learn, TensorFlow) running classification algorithms for anomalies (e.g., Isolation Forest for network traffic, XGBoost for endpoint behavior).
- **Feeds Worker**: Celery/RabbitMQ cluster scraping threat databases (OSINT, AlienVault OTX, MISP) and storing alerts.

### c) Cloud Deployment Strategy
- **Frontend Hosting**: AWS Amplify or Vercel for fast global CDN content delivery.
- **Backend Services**: AWS ECS (Fargate) for scalable backend container microservices.
- **Database Services**: AWS RDS (PostgreSQL) for structured configuration and metadata, and Amazon OpenSearch (Elasticsearch) for log storage and full-text querying.
- **Caching & Brokers**: AWS ElastiCache (Redis) for caching API tokens and feed statuses.

---

## 2. Project Planning: Sprint Backlog

We structure our project into **5 Sprints**, using a Fibonacci scale (1, 2, 3, 5, 8) for Story Points.

### Sprint 1: Design System & Mock Data Foundation (Total: 8 SP)
- **User Story 1.1**: As an analyst, I want to access a unified dark mode visual interface so that I can monitor threat feeds without eye strain during night shifts. (3 SP)
- **User Story 1.2**: As a developer, I want a structured mock threat database containing realistic cyber events (phishing, malware, insider threats, ransomware) so that I can build realistic UI visuals. (5 SP)

### Sprint 2: Command Center Dashboard & Visualizations (Total: 13 SP)
- **User Story 2.1**: As an analyst, I want a dashboard summary showing threat category distributions, logs trend, and high-priority gauges so that I get instant awareness. (8 SP)
- **User Story 2.2**: As an analyst, I want to see a live alerts ticker sorted by severity so that I can address critical issues first. (5 SP)

### Sprint 3: AI Log Analyzer & Correlation Engine (Total: 13 SP)
- **User Story 3.1**: As an analyst, I want to copy-paste raw logs and parse them with a simulated AI engine so that I can immediately extract Indicators of Compromise (IOCs). (8 SP)
- **User Story 3.2**: As a manager, I want to write custom correlation rules (e.g., if a host has high network usage AND database access, alert) so that I can target specific insider threats. (5 SP)

### Sprint 4: Predictive Attack Paths & Infrastructure Integration (Total: 21 SP)
- **User Story 4.1**: As a researcher, I want to visualize potential lateral movements (attack paths) from the current compromised node to predict target systems. (8 SP)
- **User Story 4.2**: As an responder, I want to generate CLI commands for firewalls (Cisco, Palo Alto) to immediately block offending IPs. (5 SP)
- **User Story 4.3**: As a responder, I want to view a list of network endpoints and have a single button to isolate compromised hosts. (8 SP)

### Sprint 5: Incident Collaboration & Final Release (Total: 8 SP)
- **User Story 5.1**: As an analyst, I want to document tickets, log comment feeds, and export threat reports so that I can share findings with external audits. (5 SP)
- **User Story 5.2**: As a team lead, I want to verify client-side bundle performance and compile the project to ensure rapid rendering times under load. (3 SP)
