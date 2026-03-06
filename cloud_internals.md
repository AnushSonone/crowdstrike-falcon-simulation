# What Happens Inside the Cloud -- Step by Step

## The Full Detection and Response Pipeline

This diagram shows exactly what happens from the moment telemetry arrives in the cloud to when a response action is taken. Pay attention to where IOCs, IOAs, Charlotte AI, and alerts fit in -- they are separate stages, not one combined thing.

```mermaid
flowchart TD
    subgraph endpoint [User's Laptop -- Phase 1 Data Source]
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

        IOCEngine -->|"no match"| NoAction1["No alert<br/>(telemetry stored<br/>in Threat Graph)"]
        IOAEngine -->|"no match"| NoAction2["No alert<br/>(telemetry stored<br/>in Threat Graph)"]

        subgraph charlottePhase [Charlotte AI -- Gets Involved AFTER Alert Exists]
            Charlotte["Charlotte AI picks up alert"]
            Classify["Tool: Classify Threat<br/>(how bad is it?)"]
            Lookup["Tool: Lookup Indicators<br/>(check IOCs for more context)"]
            GraphQuery["Tool: Query Threat Graph<br/>(what else is connected?)"]
            Recommend["Tool: Recommend Response<br/>(what should we do?)"]

            Charlotte --> Classify
            Classify --> Lookup
            Classify --> GraphQuery
            Lookup --> Recommend
            GraphQuery --> Recommend
        end

        AlertEngine -->|"alert created"| Charlotte

        subgraph responsePhase [Response -- Depends on Customer Config]
            AutoResponse["Automated Response<br/>(kill process, isolate endpoint,<br/>quarantine file, block IP)"]
            HumanReview["Human SOC Analyst<br/>(reviews Charlotte's summary,<br/>decides what to do)"]
        end

        Recommend -->|"high confidence +<br/>automation enabled"| AutoResponse
        Recommend -->|"needs human judgment<br/>OR automation disabled"| HumanReview
        HumanReview -->|"analyst approves action"| AutoResponse
    end

    AutoResponse -->|"sends command<br/>back to sensor"| FalconSensor
```

## Step-by-Step Walkthrough

### Stage 1: Telemetry Collection (the Falcon Sensor)
- Falcon sensor sits in the kernel, watching everything
- It collects: process executions, network connections, file writes, registry changes, DNS queries, authentication events
- It streams this raw data to CrowdStrike's cloud continuously

### Stage 2: Detection (IOC + IOA + ML -- all in parallel)

This is the critical part to understand. Three engines receive the **same telemetry at the same time**:

```mermaid
flowchart LR
    Telemetry["Raw Telemetry Event:<br/>powershell.exe connects<br/>to 185.220.101.42"]

    Telemetry --> IOC["IOC Engine<br/>Asks: Is 185.220.101.42<br/>in the known-bad database?<br/>Answer: YES, WIZARD SPIDER"]
    Telemetry --> IOA["IOA Engine<br/>Asks: Is this part of a<br/>suspicious sequence?<br/>(Word -> cmd -> PowerShell -> network)<br/>Answer: YES, matches IOA-001"]
    Telemetry --> ML["ML Engine<br/>Asks: Is this statistically<br/>abnormal for this endpoint?<br/>Answer: YES, risk score 94/100"]
```

- They do NOT depend on each other
- They do NOT run in a specific order
- Any ONE of them can trigger an alert independently
- If multiple engines flag the same activity, the alert gets higher confidence

### Stage 3: Alert Generation (automatic, no AI needed)
- When any detection engine flags something, the Alert Engine creates an alert
- The alert includes: severity, attack type, MITRE ATT&CK mapping, linked telemetry events
- This happens automatically -- no Charlotte AI, no human, no tools
- The alert lands in the queue

### Stage 4: Charlotte AI (triage and investigation)
- Charlotte AI picks up the alert from the queue
- It uses tools (the ones we built in Phase 2) to investigate:

```mermaid
flowchart TD
    Alert["Alert: ALT-001<br/>Ransomware on WS-042"]
    
    Alert --> Step1["Step 1: classify_threat<br/>What type of attack? How severe?<br/>Result: CRITICAL ransomware,<br/>confidence 94%"]
    
    Step1 --> Step2a["Step 2a: lookup_indicators<br/>Is IP 185.220.101.42 known?<br/>Result: YES, WIZARD SPIDER, 95% confidence"]
    
    Step1 --> Step2b["Step 2b: query_threat_graph<br/>What else is connected to WS-042?<br/>Result: Attacker also reached SVR-DC01"]
    
    Step2a --> Step3["Step 3: recommend_response<br/>What should we do?<br/>Result: Isolate WS-042 and SVR-DC01,<br/>kill ransomware process, block IP,<br/>reset jsmith's credentials"]
    Step2b --> Step3
```

- Charlotte AI can use these tools in any order and can chain them together
- This is what makes it an **agent** -- it decides which tools to use based on what it finds

### Stage 5: Response (automated or human)
- If automation is enabled and confidence is high: Falcon acts immediately (kills process, isolates endpoint)
- If automation is disabled or confidence is lower: Charlotte AI sends its summary and recommendations to the human SOC analyst
- The analyst reviews and approves/modifies/rejects the recommended actions
- Approved actions are sent as commands back to the Falcon sensor on the endpoint

## The Key Insight

```
Telemetry → Detection (IOC/IOA/ML) → Alert → Charlotte AI → Response
   ^                                                              |
   |                                                              |
   +------ Falcon sensor receives response commands --------------+
```

- Detection and Charlotte AI are **separate stages**
- Detection creates the alert. Charlotte AI investigates the alert.
- Detection runs on raw telemetry. Charlotte AI runs on the structured alert and uses tools.
- Detection is pattern matching. Charlotte AI is reasoning and decision-making.
