# Falcon Scout -- AI Cybersecurity Threat Analysis Agent

A conversational AI agent inspired by CrowdStrike's Charlotte AI that analyzes simulated cybersecurity threat data. Built with Python, LangChain, LangGraph, and Streamlit.

Falcon Scout follows CrowdStrike's **detect, investigate, respond** workflow: it classifies alerts, looks up indicators of compromise, traces attack paths through a threat graph, and recommends response actions -- all with AI safety guardrails.

## Quick Start

```bash
# Clone the repo
git clone https://github.com/AnushSonone/crowdstrike-falcon-simulation.git
cd crowdstrike-falcon-simulation

# Install dependencies
pip install -r requirements.txt

# Add your API key to .env
# Get a free Groq API key at https://console.groq.com/keys
echo "GROQ_API_KEY=your-key-here" > .env

# Launch the app
python -m streamlit run app.py --server.headless true
```

Open **http://localhost:8501** in your browser.

## Project Structure

```
crowdstrike/
  app.py              # Streamlit chat UI (entry point)
  agent.py            # LangGraph ReAct agent setup
  tools.py            # 4 custom agent tools
  data.py             # Simulated cybersecurity data
  guardrails.py       # AI safety guardrails
  requirements.txt    # Python dependencies
  .env                # API key (not committed)
```

---

## Architecture -- How CrowdStrike's Falcon Platform Works

This project simulates the core architecture of CrowdStrike's Falcon platform. Understanding this architecture is the foundation of the entire application.

### The Big Picture

CrowdStrike's Falcon platform is a cloud-native cybersecurity system. Unlike traditional antivirus that runs heavy scans on your computer, Falcon uses a lightweight sensor on the endpoint and does all the heavy analysis in the cloud. This gives it three advantages: it doesn't slow down the user's machine, it's always up to date, and when one customer is attacked, all customers are instantly protected.

### The Falcon Sensor (Endpoint Side)

The Falcon sensor is a lightweight software agent (~1% CPU, ~50MB RAM) installed on every endpoint -- laptops, servers, and cloud workloads. It hooks into the operating system kernel, which gives it deep visibility into everything happening on the machine:

- **Process activity**: What programs start, what spawned them, what command-line arguments were used
- **Network connections**: What IPs and ports a process connects to, how much data is transferred
- **File operations**: What files are created, modified, or deleted
- **Registry changes (Windows)**: What configuration keys are modified (malware uses these for persistence)
- **DNS queries**: What domain names are being looked up (reveals C2 communication)
- **Authentication events**: Who logged in, from where, using what method

The sensor streams this raw telemetry to CrowdStrike's cloud continuously in real time. It does not run heavy analysis locally -- that happens in the cloud.

### The Cloud (CrowdStrike Side)

This is where the real intelligence lives. The cloud receives telemetry from millions of endpoints worldwide (trillions of events per day) and runs three detection engines in parallel:

```mermaid
flowchart TD
    subgraph endpoint [User's Endpoint]
        Kernel["OS Kernel Activity<br/>(processes, network, files, registry, DNS, auth)"]
        FalconSensor["Falcon Sensor<br/>(hooks into kernel, collects everything)"]
        Kernel --> FalconSensor
    end

    FalconSensor -->|"Streams raw telemetry<br/>in real time"| Ingest

    subgraph cloud [CrowdStrike Cloud]

        Ingest["Telemetry Ingestion<br/>(receives trillions of events/day)"]

        subgraph detection [Detection Layer -- IOCs and IOAs Run HERE]
            direction TB
            IOCEngine["IOC Matching<br/>(checks every IP, hash, domain<br/>against known-bad database)"]
            IOAEngine["IOA Pattern Matching<br/>(checks sequences of events<br/>against behavioral patterns)"]
            MLEngine["ML Models<br/>(anomaly detection,<br/>risk scoring)"]
        end

        Ingest -->|"same telemetry<br/>sent to all three<br/>in parallel"| IOCEngine
        Ingest -->|"same telemetry"| IOAEngine
        Ingest -->|"same telemetry"| MLEngine

        subgraph alerting [Alert Generation -- Happens Automatically]
            AlertEngine["Alert Engine<br/>(creates alert with severity,<br/>attack type, MITRE mapping)"]
        end

        IOCEngine -->|"MATCH: known-bad<br/>artifact found"| AlertEngine
        IOAEngine -->|"MATCH: suspicious<br/>behavior detected"| AlertEngine
        MLEngine -->|"ANOMALY: unusual<br/>activity scored high"| AlertEngine

        subgraph charlottePhase [Charlotte AI -- Gets Involved AFTER Alert Exists]
            Charlotte["Charlotte AI picks up alert"]
            Classify["Tool: Classify Threat"]
            Lookup["Tool: Lookup Indicators"]
            GraphQuery["Tool: Query Threat Graph"]
            Recommend["Tool: Recommend Response"]

            Charlotte --> Classify
            Classify --> Lookup
            Classify --> GraphQuery
            Lookup --> Recommend
            GraphQuery --> Recommend
        end

        AlertEngine -->|"alert created"| Charlotte

        subgraph responsePhase [Response -- Depends on Customer Config]
            AutoResponse["Automated Response<br/>(kill process, isolate endpoint,<br/>quarantine file, block IP)"]
            HumanReview["Human SOC Analyst<br/>(reviews summary,<br/>decides what to do)"]
        end

        Recommend -->|"high confidence +<br/>automation enabled"| AutoResponse
        Recommend -->|"needs human judgment<br/>OR automation disabled"| HumanReview
        HumanReview -->|"analyst approves action"| AutoResponse
    end

    AutoResponse -->|"sends command<br/>back to sensor"| FalconSensor
```

### The Three Detection Engines

The same telemetry is sent to all three engines simultaneously. They do not depend on each other and do not run in a specific order. Any one of them can independently trigger an alert.

**1. IOC Matching Engine (Indicators of Compromise)**

IOCs are static signatures -- specific artifacts from past attacks that are known to be malicious:
- IP addresses (e.g., `185.220.101.42` -- known WIZARD SPIDER C2 server)
- File hashes (e.g., `e99a18c428cb38d5f260853678922e03` -- known ransomware payload)
- Domain names (e.g., `update.systemcheck-cdn.com` -- known C2 domain)

The IOC engine checks every artifact in the telemetry against a database of known-bad values. Think of it as running a license plate against a stolen vehicle database. IOCs are reactive -- they can only catch threats we've seen before.

**2. IOA Detection Engine (Indicators of Attack)**

IOAs are behavioral sequences -- patterns of activity that indicate an attack in progress, regardless of what specific tools or malware are used:
- "Office application spawned a shell, shell downloaded a file, file started encrypting other files"
- "Remote login followed by credential dumping tool accessing LSASS memory"
- "Periodic DNS queries at regular intervals followed by large outbound data transfer"

The IOA engine watches for these sequences across telemetry events over time. Think of it as training a security guard to watch for suspicious behavior rather than checking faces against a photo. IOAs are proactive -- they can catch zero-day threats that IOCs would miss.

**This is CrowdStrike's key innovation.** Sophisticated attackers can change their IPs, recompile their malware (new hash), and register new domains -- but their behavioral patterns remain the same. IOAs catch them regardless.

**3. ML Models**

Machine learning models run anomaly detection and risk scoring on top of IOC/IOA results. They identify statistically unusual activity that might not match a defined pattern but is still suspicious.

```mermaid
flowchart LR
    Telemetry["Raw Telemetry Event:<br/>powershell.exe connects<br/>to 185.220.101.42"]

    Telemetry --> IOC["IOC Engine<br/>Asks: Is 185.220.101.42<br/>in the known-bad database?<br/>Answer: YES, WIZARD SPIDER"]
    Telemetry --> IOA["IOA Engine<br/>Asks: Is this part of a<br/>suspicious sequence?<br/>Answer: YES, matches pattern"]
    Telemetry --> ML["ML Engine<br/>Asks: Is this statistically<br/>abnormal for this endpoint?<br/>Answer: YES, risk score 94/100"]
```

### Alert Generation

When any detection engine flags activity, the Alert Engine automatically creates an alert with:
- Severity level (Critical, High, Medium, Low)
- Attack type (ransomware, credential theft, lateral movement, etc.)
- MITRE ATT&CK tactic and technique mapping
- Links to the telemetry events that triggered it

This happens automatically -- no AI agent, no human intervention. The alert lands in the SOC analyst's queue.

### Charlotte AI (Triage and Investigation)

Charlotte AI is CrowdStrike's conversational AI analyst. It picks up alerts from the queue and uses tools to investigate:

1. **Classify the threat** -- what type of attack, how severe, how confident are we
2. **Look up indicators** -- are the IPs/hashes/domains in the alert known-bad
3. **Query the threat graph** -- what else is connected, did the attacker touch other machines
4. **Recommend response** -- what containment and remediation actions should be taken

Charlotte AI achieves 98%+ accuracy in triage decisions and saves analysts 40+ hours per week. It is an **agent** -- it decides which tools to use and in what order based on what it finds.

```mermaid
flowchart TD
    Alert["Alert: ALT-001<br/>Ransomware on WS-042"]

    Alert --> Step1["Step 1: classify_threat<br/>What type of attack? How severe?<br/>Result: CRITICAL ransomware,<br/>confidence 94%"]

    Step1 --> Step2a["Step 2a: lookup_indicators<br/>Is IP 185.220.101.42 known?<br/>Result: YES, WIZARD SPIDER, 95% confidence"]

    Step1 --> Step2b["Step 2b: query_threat_graph<br/>What else is connected to WS-042?<br/>Result: Attacker also reached SVR-DC01"]

    Step2a --> Step3["Step 3: recommend_response<br/>What should we do?<br/>Result: Isolate WS-042 and SVR-DC01,<br/>kill ransomware process, block IP,<br/>reset jsmith's credentials"]
    Step2b --> Step3
```

### Response Actions

The level of automation depends on the customer's configuration:

- **Advisory only**: Charlotte AI investigates and recommends actions. A human SOC analyst makes the final call.
- **Semi-automated**: Low-risk actions (blocking a known-bad IP) execute automatically. High-impact decisions (isolating a production server) go to the human.
- **Fully automated**: For high-confidence detections, Falcon automatically isolates the endpoint, kills the process, and blocks the IOCs within seconds.

The Falcon sensor can execute these responses because it runs at the kernel level:
- Kill any process on the machine
- Network-isolate the endpoint (cuts all connections except to CrowdStrike's cloud)
- Quarantine malicious files
- Block a file hash across all endpoints
- Block IPs/domains at the firewall

### Collective Defense

When a new threat is detected on one customer's endpoint, the intelligence is instantly available to protect all customers worldwide. A ransomware variant hitting Company A at 2:00 AM means every other CrowdStrike customer is protected by 2:01 AM. Traditional antivirus, with local signature databases that update periodically, cannot do this.

### The Pipeline in One Line

```
Telemetry --> Detection (IOC/IOA/ML) --> Alert --> Charlotte AI --> Response
   ^                                                                   |
   |                                                                   |
   +---------- Falcon sensor receives response commands ---------------+
```

- Detection and Charlotte AI are **separate stages**
- Detection creates the alert. Charlotte AI investigates the alert.
- Detection runs on raw telemetry. Charlotte AI runs on the structured alert and uses tools.
- Detection is pattern matching. Charlotte AI is reasoning and decision-making.

### End-to-End Attack Sequence

```mermaid
sequenceDiagram
    participant User as Employee's Laptop
    participant Sensor as Falcon Sensor
    participant Cloud as CrowdStrike Cloud
    participant TG as Threat Graph
    participant Charlotte as Charlotte AI
    participant Analyst as SOC Analyst

    User->>Sensor: Opens malicious email attachment
    Sensor->>Cloud: Streams telemetry (Word spawned cmd.exe)
    Cloud->>TG: Stores event, builds relationships
    Sensor->>Cloud: Streams telemetry (cmd.exe spawned PowerShell)
    Cloud->>TG: Adds to graph, checks IOC/IOA

    Note over TG: IOA MATCH: Office app<br/>spawning shell pattern

    Sensor->>Cloud: Streams telemetry (PowerShell connects to 185.220.101.42)
    Cloud->>TG: Checks IP against IOC database

    Note over TG: IOC MATCH: Known WIZARD<br/>SPIDER infrastructure

    TG->>Charlotte: Generates CRITICAL alert
    Charlotte->>Charlotte: Auto-triages with 98% accuracy
    Charlotte->>Analyst: Surfaces alert with classification + recommendation

    Note over Analyst: Reviews Charlotte's analysis<br/>Confirms it's a real threat

    Analyst->>Cloud: Issues response: ISOLATE endpoint
    Cloud->>Sensor: Sends containment command
    Sensor->>User: Endpoint isolated from network

    Note over User: Laptop can no longer<br/>communicate with attacker<br/>but Falcon sensor stays<br/>connected to cloud

    Note over Cloud: New IOCs from this attack<br/>pushed to ALL customers<br/>worldwide within minutes
```

---

## How This Project Maps to the Real Falcon Platform

This project simulates the Falcon architecture in miniature:

- **`data.py`** simulates the telemetry, IOC database, IOA patterns, threat actors, and threat graph that Falcon processes in production
- **`tools.py`** implements the 4 investigation tools that Charlotte AI uses: classify threats, look up IOCs, query the threat graph, and recommend responses
- **`agent.py`** creates the AI agent (our Charlotte AI equivalent) using LangGraph's ReAct pattern -- the agent reasons about which tools to call and in what order
- **`guardrails.py`** implements AI safety measures: prompt injection detection, PII redaction, rate limiting, and audit logging
- **`app.py`** provides the Streamlit chat interface (our Falcon Console equivalent) where analysts interact with the agent

---

## Simulated Attack Scenarios

The project includes three realistic attack scenarios:

**Scenario A -- Ransomware (ALT-001)**: A malicious Word document macro spawns PowerShell, downloads a ransomware payload from a known WIZARD SPIDER C2 server, establishes registry persistence, and encrypts 1,247 files.

**Scenario B -- Credential Theft + Lateral Movement (ALT-002, ALT-003)**: An attacker uses stolen credentials to access the domain controller, runs Mimikatz to dump 12 more credential sets, then moves laterally to the file server and creates a backdoor admin account.

**Scenario C -- C2 Beaconing + Data Exfiltration (ALT-004)**: Malware on the CFO's workstation beacons to a COZY BEAR C2 domain via DNS tunneling every 5 minutes, then exfiltrates 50MB of financial data via HTTPS.

---

## Key Cybersecurity Concepts

- **IOC (Indicator of Compromise)**: Static signatures -- specific IPs, file hashes, and domains known to be malicious. Reactive.
- **IOA (Indicator of Attack)**: Behavioral sequences that indicate an attack in progress, regardless of specific tools used. Proactive. CrowdStrike's key differentiator.
- **Threat Graph**: A graph database connecting all security entities (endpoints, processes, IPs, users, files, threat actors) through relationships.
- **MITRE ATT&CK**: Industry-standard framework cataloging adversary tactics and techniques.
- **SOC (Security Operations Center)**: The team of analysts monitoring and responding to threats 24/7.
- **EDR (Endpoint Detection and Response)**: Technology that monitors endpoints and responds to threats. CrowdStrike's core product.
- **Threat Actors**: CrowdStrike names adversary groups by nation-state: BEAR (Russia), PANDA (China), KITTEN (Iran), SPIDER (cybercriminal).

---

## Tech Stack

- **Python 3.10+**
- **LangChain / LangGraph** -- AI agent framework
- **Groq (Llama 3.3 70B)** -- Free LLM API
- **Streamlit** -- Web UI framework
