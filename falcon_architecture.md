# How the Falcon Platform Works -- Both Sides

## User's Perspective (What the Customer Sees)

From the customer's side, Falcon is almost invisible. That's by design.

```mermaid
flowchart TD
    subgraph customerSide [Customer's Environment]
        Install["IT Admin installs Falcon sensor<br/>(lightweight agent, ~50MB)"]
        Laptop["Employee Laptops"]
        Server["Company Servers"]
        Cloud["Cloud Workloads"]

        Install --> Laptop
        Install --> Server
        Install --> Cloud

        Laptop --> SensorL["Falcon Sensor runs silently<br/>(~1% CPU, no user impact)"]
        Server --> SensorS["Falcon Sensor runs silently"]
        Cloud --> SensorC["Falcon Sensor runs silently"]
    end

    subgraph analystSide [SOC Analyst Dashboard]
        Console["Falcon Console (Web UI)"]
        Queue["Alert Queue<br/>(prioritized by severity)"]
        Charlotte["Charlotte AI<br/>(auto-triages alerts)"]
        Actions["Response Actions<br/>(isolate, block, remediate)"]

        Console --> Queue
        Queue --> Charlotte
        Charlotte --> Actions
    end

    SensorL -->|"Streams telemetry<br/>to cloud"| CrowdCloud["CrowdStrike Cloud"]
    SensorS -->|"Streams telemetry<br/>to cloud"| CrowdCloud
    SensorC -->|"Streams telemetry<br/>to cloud"| CrowdCloud
    CrowdCloud -->|"Sends alerts"| Console
    Actions -->|"Sends commands<br/>back to sensor"| SensorL
    Actions -->|"Sends commands<br/>back to sensor"| SensorS
```

**What the customer does:**
1. IT admin installs the Falcon sensor on all endpoints (takes minutes per machine)
2. Employees never notice it -- it runs silently in the background
3. SOC analysts open the Falcon Console (a web dashboard) to view alerts
4. Charlotte AI triages alerts automatically -- analysts focus on what matters
5. Analysts (or Charlotte AI) can take response actions like isolating an endpoint

**What the customer does NOT do:**
- No signature database updates to manage
- No full-system scans that slow down machines
- No on-premise server infrastructure to maintain
- No manual rule writing for detection

---

## CrowdStrike's Perspective (What Happens Behind the Scenes)

This is where the real magic happens -- in the cloud.

```mermaid
flowchart TD
    subgraph sensors [Millions of Falcon Sensors Worldwide]
        S1["Customer A<br/>10,000 endpoints"]
        S2["Customer B<br/>50,000 endpoints"]
        S3["Customer C<br/>500 endpoints"]
        SN["... millions more"]
    end

    subgraph cloudBrain [CrowdStrike Cloud -- The Brain]
        Ingest["Telemetry Ingestion Layer<br/>(trillions of events/day)"]

        subgraph threatGraph [Threat Graph Engine]
            Graph["Graph Database<br/>(entities + relationships)"]
            IOCEngine["IOC Matching Engine<br/>(known-bad signatures)"]
            IOAEngine["IOA Detection Engine<br/>(behavioral patterns)"]
            MLModels["ML Models<br/>(anomaly detection, scoring)"]
        end

        subgraph intel [Threat Intelligence]
            Hunters["CrowdStrike Threat Hunters<br/>(human experts, 24/7)"]
            Research["Adversary Research Teams<br/>(track FANCY BEAR, etc.)"]
            NewIOC["New IOCs discovered"]
            NewIOA["New IOA patterns defined"]
        end

        subgraph response [Detection and Response]
            AlertGen["Alert Generation"]
            CharlotteAI["Charlotte AI<br/>(automated triage)"]
            AutoResponse["Automated Response<br/>(if customer enables it)"]
        end

        Ingest --> Graph
        Graph --> IOCEngine
        Graph --> IOAEngine
        Graph --> MLModels
        IOCEngine --> AlertGen
        IOAEngine --> AlertGen
        MLModels --> AlertGen
        AlertGen --> CharlotteAI
        CharlotteAI --> AutoResponse

        Hunters --> NewIOC
        Research --> NewIOA
        NewIOC --> IOCEngine
        NewIOA --> IOAEngine
    end

    S1 -->|"telemetry"| Ingest
    S2 -->|"telemetry"| Ingest
    S3 -->|"telemetry"| Ingest
    SN -->|"telemetry"| Ingest
    AutoResponse -->|"response commands"| S1
    AutoResponse -->|"response commands"| S2

    subgraph collectiveDefense [Collective Defense -- The Key Advantage]
        NewThreat["New threat detected<br/>on Customer A's endpoint"]
        UpdateAll["Protection instantly updated<br/>for ALL customers worldwide"]
        NewThreat --> UpdateAll
    end

    AlertGen --> NewThreat
```

**What CrowdStrike does behind the scenes:**

1. **Ingest**: Receives telemetry from millions of endpoints across all customers worldwide -- trillions of events per day
2. **Threat Graph**: Stores all events in a purpose-built graph database, connecting entities (endpoints, processes, IPs, users, files) through relationships
3. **IOC Matching**: Continuously checks every artifact (IP, hash, domain) against the IOC database -- instant lookup
4. **IOA Detection**: Continuously matches behavioral sequences in the telemetry against defined IOA patterns -- real-time pattern matching
5. **ML Models**: Additional machine learning models run anomaly detection, risk scoring, and classification on top of IOC/IOA results
6. **Alert Generation**: When IOC, IOA, or ML detects something, an alert is created with severity, attack type, and MITRE ATT&CK mapping
7. **Charlotte AI**: Automatically triages alerts -- decides what's critical, what's a false positive, and what response to recommend
8. **Automated Response**: For high-confidence threats, can automatically take action (isolate endpoint, kill process) without waiting for a human
9. **Threat Intelligence**: Human threat hunters and research teams continuously discover new threats, creating new IOCs and IOA patterns that feed back into the detection engines
10. **Collective Defense**: When a new threat is found on ANY customer's endpoint, the protection is instantly available to ALL customers

---

## The Full Loop -- Both Sides Together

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

## Key Takeaway for Your Interview

If asked "How does the Falcon platform work?", here's your answer in 30 seconds:

> "Falcon uses a lightweight sensor installed on endpoints that streams telemetry to CrowdStrike's cloud in real time. In the cloud, the Threat Graph processes trillions of events and checks them against both IOC signatures and IOA behavioral patterns simultaneously. When a threat is detected, Charlotte AI automatically triages the alert and can trigger automated response actions. The cloud-native architecture means detection logic is always up to date, and when a new threat is found on any customer's endpoint, the protection is immediately available to all customers worldwide."
