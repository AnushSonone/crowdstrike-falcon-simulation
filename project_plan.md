# Falcon Scout: AI Cybersecurity Threat Analysis Agent

## Why This Project

Your interview is **tomorrow (March 6, 4pm CT)**. This project kills two birds with one stone: you **learn** CrowdStrike's core concepts (Falcon, Threat Graph, telemetry, IOAs/IOCs, Charlotte AI) by **building** a miniature version of them, and you walk into the interview with a concrete AI agent project to discuss. Every file you write maps directly to a job requirement.

## What You're Building

A conversational AI agent (inspired by CrowdStrike's Charlotte AI) that analyzes simulated cybersecurity threat data. It uses LangChain tools to classify alerts, look up indicators of compromise, query a threat graph, and generate response recommendations -- all with AI safety guardrails.

## How Each File Maps to Job Requirements

- **`agent.py`** -- LangChain ReAct agent with 4 custom tools
  - Covers: *AI Agent Development, LLM frameworks, Python*
- **`tools.py`** -- Custom tools: threat classifier, IOC lookup, threat graph query, response advisor
  - Covers: *Prototyping, cybersecurity concepts (IOCs, IOAs, zero-days, telemetry)*
- **`data.py`** -- Simulated security telemetry and alert data modeled after real CrowdStrike concepts
  - Covers: *Cybersecurity domain knowledge (Falcon sensor data, threat graph relationships)*
- **`guardrails.py`** -- Input validation, prompt injection detection, output filtering, PII redaction
  - Covers: *AI safety, governance, responsible development*
- **`app.py`** -- Streamlit chat interface styled after Charlotte AI
  - Covers: *Prototyping, software development practices, UX*
- **`requirements.txt`** + **`README.md`** -- Dependencies and documentation
  - Covers: *Software development practices*

## Project Structure

```
crowdstrike/
  app.py              # Streamlit chat UI (entry point)
  agent.py            # LangChain agent setup
  tools.py            # 4 custom agent tools
  data.py             # Simulated security data
  guardrails.py       # AI safety guardrails
  requirements.txt
  README.md
```

## Detailed Build Plan

### Phase 1: Data Layer (~15 min) -- `data.py`

Create simulated cybersecurity data that teaches you the terminology:

- **Telemetry events**: Simulated endpoint sensor data (process executions, network connections, file writes) modeled after what CrowdStrike Falcon sensors collect
- **Security alerts**: Pre-built alerts with severity levels (Critical/High/Medium/Low), attack types (ransomware, lateral movement, credential theft, C2 beaconing)
- **IOC database**: Known-bad IP addresses, file hashes, domains
- **IOA patterns**: Behavioral patterns like "process injection followed by network connection to unknown external IP"
- **Threat actors**: Named threat groups (mapped to CrowdStrike's naming convention -- e.g., FANCY BEAR, COZY BEAR)
- **Threat graph relationships**: Edges connecting endpoints, processes, network connections, and threat actors

### Phase 2: Agent Tools (~25 min) -- `tools.py`

Build 4 LangChain `@tool`-decorated functions:

1. **`classify_threat(alert_id)`** -- Takes an alert ID, analyzes the telemetry, returns classification (type, severity, MITRE ATT&CK tactic, confidence score)
2. **`lookup_indicators(indicator)`** -- Checks an IP/hash/domain against the IOC database, returns match status and associated threat actor
3. **`query_threat_graph(entity)`** -- Traverses the simulated threat graph to find related entities
4. **`recommend_response(alert_id)`** -- Generates containment/remediation steps based on alert type and severity

### Phase 3: Agent Core (~15 min) -- `agent.py`

Wire up a LangChain ReAct agent using `ChatOpenAI` + `create_react_agent`:

- System prompt positions the agent as a SOC analyst assistant (like Charlotte AI)
- Inject cybersecurity domain context into the system prompt
- Register all 4 tools
- Use `AgentExecutor` with memory for multi-turn conversations
- Integrate guardrails as pre/post-processing hooks

### Phase 4: Safety Guardrails (~10 min) -- `guardrails.py`

Implement responsible AI patterns:

- **Input validation**: Check for prompt injection attempts
- **Output filtering**: Redact any PII, prevent leaking system prompts
- **Rate limiting**: Simple counter-based rate limit
- **Audit logging**: Log all queries and responses for review

### Phase 5: Chat UI (~15 min) -- `app.py`

Build a Streamlit chat interface:

- Chat message history with st.chat_message
- Sidebar with: sample alerts to investigate, quick-action buttons, CrowdStrike-inspired dark theme
- Display agent's tool usage

## Interview Talking Points This Enables

After building this, you can speak confidently about:

1. "I built an AI agent using LangChain that analyzes cybersecurity threats, inspired by Charlotte AI"
2. "I implemented IOC and IOA detection patterns, understanding the difference between reactive and proactive threat detection"
3. "I included AI safety guardrails like prompt injection detection and PII filtering"
4. "I modeled a threat graph to understand entity relationships in security data"
5. "I used Python, LangChain, and Streamlit to rapidly prototype a production-style AI tool"
