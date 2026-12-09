
# System Architecture

This document illustrates the architecture and component interactions
of the AI-Assisted Cyber Deception and Threat Intelligence Platform.

The diagram shows the honeypot services, AI analysis workflow,
threat intelligence components, and monitoring dashboard.

## Interactive Architecture Diagram

```mermaid
flowchart TD

subgraph group_deception["Deceptive honeypot sites"]
  node_cowrie_ssh["Cowrie SSH honeypot"]
  node_cowrie_hook["AI hook installer<br/>[install_ai_hook.py]"]
  node_ai_relay["Cowrie AI relay<br/>[ai_relay.py]"]
  node_wordpress_bait["WordPress bait site"]
  node_wordpress_content["Logistics content setup<br/>[setup-content.php]"]
  node_canary_monitor["Canary file monitor<br/>[canary-monitor.php]"]
  node_fp_beacon["Browser fingerprint beacon<br/>[fp-beacon.php]"]
end

subgraph group_ai_honeypot["AI shell simulation"]
  node_agent["AI honeypot agent<br/>[agent.py]"]
  node_build_state["Fake state builder<br/>[build_state.py]"]
  node_llm_relay["LLM relay service<br/>[llm-relay.py]"]
end

subgraph group_threat_intelligence["Threat intelligence"]
  node_geoip["GeoIP resolver<br/>[geoip_resolver.py]"]
  node_geo_helper["Host GeoIP helper<br/>[geo-helper.py]"]
  node_ioc["IOC extraction<br/>[ioc.py]"]
  node_reporting["Incident reporting<br/>[reporting.py]"]
end

subgraph group_monitoring["Monitoring and logs"]
  node_dashboard["Flask dashboard API<br/>[app.py]"]
  node_dashboard_ui["Dashboard web UI<br/>[index.html]"]
  node_log_to_json["Log to JSON<br/>[log_to_json.py]"]
  node_scan_forwarder["Scan forwarder<br/>[scan-forwarder.py]"]
end

node_attacker(("Attacker"))
node_operator(("Security analyst"))
node_llm_service(("Ollama LLM service"))
node_ip_api(("ip-api service"))

node_attacker -->|"connects to"| node_cowrie_ssh
node_attacker -->|"visits bait site"| node_wordpress_bait
node_cowrie_hook -->|"wraps shell"| node_cowrie_ssh
node_cowrie_hook -->|"calls relay"| node_ai_relay
node_ai_relay -.->|"relays commands"| node_agent
node_agent -->|"resolves GeoIP"| node_geoip
node_agent -->|"generates reports"| node_reporting
node_agent -->|"extracts IOCs"| node_ioc
node_agent -->|"queries LLM"| node_llm_service
node_agent -.->|"via LLM relay"| node_llm_relay
node_build_state -->|"seeds fake state"| node_agent
node_geoip -->|"queries helper"| node_geo_helper
node_geo_helper -.->|"looks up IP"| node_ip_api
node_reporting -->|"summarises via LLM"| node_llm_service
node_dashboard -->|"queries agent"| node_agent
node_dashboard -->|"reads parsed logs"| node_log_to_json
node_canary_monitor -.->|"logs alerts"| node_dashboard
node_fp_beacon -.->|"beacons fingerprint"| node_dashboard
node_scan_forwarder -.->|"forwards scans"| node_dashboard
node_wordpress_bait -.->|"hosts canaries"| node_canary_monitor
node_operator -->|"views intelligence"| node_dashboard
node_dashboard -->|"renders UI"| node_dashboard_ui

click node_cowrie_ssh "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/tree/main/config/cowrie"
click node_cowrie_hook "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/config/cowrie/install_ai_hook.py"
click node_ai_relay "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/config/cowrie/ai_relay.py"
click node_wordpress_bait "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/config/wordpress/logistics-dashboard.php"
click node_wordpress_content "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/config/wordpress/setup-content.php"
click node_canary_monitor "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/config/wordpress-bait/canary-monitor.php"
click node_fp_beacon "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/config/wordpress-bait/fp-beacon.php"
click node_agent "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/ai%20agent/agent.py"
click node_build_state "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/ai%20agent/build_state.py"
click node_llm_relay "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/scripts/ai-integrations/llm-relay.py"
click node_geoip "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/ai%20agent/geoip_resolver.py"
click node_geo_helper "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/scripts/geoip/geo-helper.py"
click node_ioc "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/ai%20agent/ioc.py"
click node_reporting "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/ai%20agent/reporting.py"
click node_dashboard "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/config/dashboard/app.py"
click node_dashboard_ui "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/config/dashboard/templates/index.html"
click node_log_to_json "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/scripts/log-processing/log_to_json.py"
click node_scan_forwarder "https://github.com/sanjith1236/ai-assisted-cyber-deception-security-monitoring-threat-intelligence-platform/blob/main/scripts/log-processing/scan-forwarder.py"

classDef toneNeutral fill:#f8fafc,stroke:#334155,stroke-width:1.5px,color:#0f172a
classDef toneBlue fill:#dbeafe,stroke:#2563eb,stroke-width:1.5px,color:#172554
classDef toneAmber fill:#fef3c7,stroke:#d97706,stroke-width:1.5px,color:#78350f
classDef toneMint fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px,color:#14532d
classDef toneRose fill:#ffe4e6,stroke:#e11d48,stroke-width:1.5px,color:#881337
classDef toneIndigo fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px,color:#312e81
classDef toneTeal fill:#ccfbf1,stroke:#0f766e,stroke-width:1.5px,color:#134e4a
class node_cowrie_ssh,node_cowrie_hook,node_ai_relay,node_wordpress_bait,node_wordpress_content,node_canary_monitor,node_fp_beacon toneBlue
class node_agent,node_build_state,node_llm_relay toneAmber
class node_geoip,node_geo_helper,node_ioc,node_reporting,node_ip_api toneMint
class node_dashboard,node_dashboard_ui,node_log_to_json,node_scan_forwarder toneRose
class node_attacker,node_operator,node_llm_service toneIndigo
```
