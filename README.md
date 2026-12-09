# AI-Assisted Cyber Deception, Security Monitoring & Threat Intelligence Platform

A cloud-deployed cybersecurity research environment designed to attract, observe, analyse, and document potentially malicious activity against exposed services.

This project combines SSH and web-based honeypots, database monitoring, centralized log collection, IOC extraction, GeoIP enrichment, and AI-assisted threat analysis to study attacker behaviour and generate structured threat intelligence.

## Project Overview

The platform runs a multi-service deception environment on AWS EC2. It uses deliberately exposed decoy services to collect suspicious interactions and security telemetry.

Collected events are processed by a Python-based AI agent, enriched with source intelligence, and presented through a web-based monitoring dashboard.

An AI-assisted analysis workflow uses a locally hosted Ollama model, connected to the cloud environment through Tailscale.


## System Architecture

The following diagram illustrates the complete project architecture,
including the deception environment, AI processing pipeline,
threat intelligence components, and monitoring dashboard.

<p align="center">
  <img
    src="docs/images/diagram.png"
    alt="AI-assisted cyber deception platform architecture"
    width="750"
  />
</p>

### Explore the Architecture

- [View the detailed architecture and Mermaid source](docs/architecture.md)
- [Open the interactive GitDiagram](https://gitdiagram.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform)


## Key Features

- **SSH Honeypot Monitoring:** Cowrie captures SSH connection attempts, commands, and attacker interactions.
- **Web Deception:** A WordPress-based decoy environment is used to observe suspicious web activity.
- **Database Monitoring:** MySQL logging provides visibility into database-related interactions.
- **Centralized Log Processing:** Collects and processes telemetry from multiple services.
- **IOC Extraction:** Identifies and organizes indicators from captured events.
- **GeoIP and ASN Enrichment:** Adds geographical and network classification context to source information.
- **AI-Assisted Threat Analysis:** Integrates Ollama and Qwen 2.5 3B to assist with analysis and report generation.
- **Monitoring Dashboard:** Provides visibility into attacker activity, sessions, statistics, and reports.
- **Automated Reporting:** Supports scheduled weekly and monthly report aggregation.
- **Private Management Access:** Uses Tailscale to protect access to management components.

## Architecture

```text
                      Internet
                         |
                         v
                  AWS EC2 Instance
                         |
             +-----------+-----------+
             |                       |
             v                       v
        Cowrie SSH              WordPress
        Honeypot                 Decoy
             |                       |
             +-----------+-----------+
                         |
                         v
                   MySQL Decoy
                         |
                         v
                 Log Collection
                         |
                         v
                  Python AI Agent
                         |
             +-----------+-----------+
             |                       |
             v                       v
        IOC Extraction         GeoIP / ASN
                               Enrichment
             |                       |
             +-----------+-----------+
                         |
                         v
                Threat Intelligence
                     Reports
                         |
                         v
                  Web Dashboard

             Secure Tailscale Connection
                         |
                         v
                Local Ollama Service
                  Qwen 2.5 3B
```

*Architecture overview. Individual services and data flows are implemented through the Docker Compose configuration and supporting scripts.*

## Technology Stack

| Category | Technologies |
|---|---|
| Cloud | AWS EC2 |
| Operating System | Ubuntu 24.04 LTS |
| Containers | Docker, Docker Compose |
| SSH Honeypot | Cowrie |
| Web Decoy | WordPress, PHP |
| Database | MySQL |
| Backend | Python, FastAPI |
| AI Integration | Ollama, Qwen 2.5 3B |
| Threat Intelligence | IOC extraction, GeoIP, ASN enrichment |
| Network Security | iptables |
| Secure Access | Tailscale |
| Automation | Python, Shell scripts, systemd |

## Core Components

### 1. Honeypot Services

- Cowrie provides an SSH deception environment.
- WordPress provides a decoy web environment.
- MySQL is configured to record database-related activity.
- Service logs are collected for subsequent analysis.

### 2. AI Agent and Threat Intelligence

The Python-based AI agent processes collected telemetry and supports threat intelligence workflows.

Its capabilities include:

- Processing honeypot events.
- Extracting indicators of compromise.
- Enriching source information.
- Maintaining attacker and event state.
- Generating structured threat intelligence reports.

### 3. GeoIP and Network Enrichment

Source information is enriched using GeoIP and ASN-related data to provide additional context about observed activity, including network classifications.

### 4. AI Integration

The platform integrates a locally hosted Ollama model running Qwen 2.5 3B.

The cloud-hosted AI agent communicates with the local model through a Tailscale connection, allowing AI-assisted analysis without running the model directly on the EC2 instance.

### 5. Monitoring Dashboard

A Python-based dashboard provides a centralized interface for:

- Viewing attacker and session information.
- Monitoring collected activity.
- Reviewing generated reports.
- Accessing monitoring and service-management functions.

### 6. Automated Tasks

Supporting scripts and systemd services automate background tasks such as log processing, network intelligence updates, and periodic report aggregation.

## Repository Structure

The current repository is organized into the following top-level components:

```text
AI-Assisted-Cyber-Deception-Security-Monitoring-Threat-Intelligence-Platform/
│
├── ai-agent/                 # Python AI agent and analysis components
│
├── config/                   # Service configurations and Docker build files
│   ├── cowrie/
│   ├── dashboard/
│   └── wordpress/
│
├── scripts/                  # Deployment, monitoring and automation scripts
│
├── docker-compose.yml        # Multi-container service configuration
├── .gitignore                # Excluded files and sensitive data
├── LICENSE                   # Project license
└── README.md                 # Project documentation
```

*The tree is a high-level guide. Refer to the repository for the actual tracked filenames and any additional subdirectories.*

## Deployment Environment

The project uses:

- AWS EC2 as the cloud-hosted environment.
- Ubuntu 24.04 LTS.
- Docker and Docker Compose for service deployment.
- Tailscale for private management and AI connectivity.
- A separate local system for Ollama inference.

Deployment-specific configuration, credentials, private keys, runtime data, and public infrastructure addresses should not be committed to this repository.

## Security Measures

The deployment incorporates security controls such as:

- SSH key-based authentication.
- Disabled SSH password authentication.
- Fail2ban.
- Automated security updates.
- Docker log rotation.
- iptables-based traffic filtering.
- Restricted access to dashboard and internal services.
- Tailscale-based private management connectivity.

## Learning Outcomes

This project provided practical experience with:

- Deploying a multi-service cybersecurity environment on AWS.
- Configuring SSH and web-based honeypot services.
- Managing containerized applications with Docker.
- Collecting and investigating security telemetry.
- Processing logs and extracting IOCs.
- Enriching attacker information with GeoIP and ASN data.
- Integrating AI-assisted analysis into a monitoring workflow.
- Developing Python APIs and dashboard components.
- Automating background tasks and threat intelligence reporting.
- Applying network filtering and private remote-access controls.

## Project Evidence

### 1. Honeypot Monitoring Overview

![Honeypot monitoring overview](docs/evidence/dashboard/overview.webp)

### 2. Threat Intelligence Reports and IOC Extraction

![Reports and IOC extraction](docs/evidence/dashboard/reports-and-ioc.webp)

### 3. Attacker Network Analysis and Browser Fingerprints

![Attacker network and browser fingerprints](docs/evidence/dashboard/attacker-network-fingerprints.webp)

### 4. Service Control and Audit Logging

![Service control and audit log](docs/evidence/dashboard/service-control-audit.webp)

## Disclaimer

This project is intended for cybersecurity education, defensive monitoring, and controlled security research.

Honeypot services are designed to observe unsolicited activity against intentionally deployed decoy systems. Collected information is used for analysis and threat intelligence.

Do not use this project to access, disrupt, or interact with systems without proper authorization.

**Project Focus:** Cyber Deception | Honeypot Monitoring | Threat Intelligence | Log Analysis | AI-Assisted Security Monitoring

**Environment:** AWS EC2 | Docker | Ubuntu | Python | Cowrie | WordPress | MySQL
