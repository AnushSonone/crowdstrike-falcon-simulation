"""
tools.py - AI Agent Tools for Falcon Scout

This file defines the 4 tools that our LangChain AI agent can use to analyze
cybersecurity threats. Each tool is a Python function decorated with @tool,
which tells LangChain "the AI agent is allowed to call this function."

How LangChain tools work:
    1. The agent (LLM) receives a user's question
    2. It reads the NAME and DESCRIPTION of each available tool
    3. It decides which tool(s) to call and with what arguments
    4. It calls the tool, gets the result, and uses it to form a response
    5. It can chain multiple tools together (e.g., classify -> lookup -> respond)

This is what makes an AI AGENT different from a regular chatbot:
    - A chatbot just generates text from its training data
    - An agent can USE TOOLS to look up real data, take actions, and reason
      about the results before responding

The 4 tools map to CrowdStrike's detect -> investigate -> respond workflow:
    1. classify_threat     -> DETECT:      "What is this threat?"
    2. lookup_indicators   -> INVESTIGATE: "Have we seen these artifacts before?"
    3. query_threat_graph  -> INVESTIGATE: "What else is connected to this threat?"
    4. recommend_response  -> RESPOND:     "What should we do about it?"
"""

import json
from langchain_core.tools import tool

# Import all our simulated data and helper functions from Phase 1.
# The tools don't generate data -- they QUERY the data we already built.
from data import (
    get_alert_by_id,
    get_event_by_id,
    get_ioc_by_value,
    get_actor_by_name,
    get_graph_edges,
    get_alerts_by_endpoint,
    get_events_by_endpoint,
    SECURITY_ALERTS,
    IOA_PATTERNS,
    THREAT_ACTORS,
    IOC_DATABASE,
    THREAT_GRAPH,
    Severity,
)


# =============================================================================
# TOOL 1: CLASSIFY THREAT
#
# This is the TRIAGE step -- the first thing an analyst (or Charlotte AI) does
# when an alert comes in. It answers: "What kind of attack is this? How bad
# is it? How confident are we?"
#
# In CrowdStrike's world, Charlotte AI does this automatically with 98%+
# accuracy, saving analysts from having to manually review every alert.
#
# What this tool does:
#   1. Looks up the alert by ID
#   2. Pulls all telemetry events linked to that alert
#   3. Checks if the activity matches any IOA patterns
#   4. Compiles a classification with severity, attack type, MITRE mapping,
#      matched IOA patterns, and a confidence score
# =============================================================================

@tool
def classify_threat(alert_id: str) -> str:
    """
    Classify and triage a security alert by its ID.

    Takes an alert ID (e.g., 'ALT-001') and returns a detailed classification
    including the threat type, severity, MITRE ATT&CK mapping, matched IOA
    patterns, and a confidence score. Use this tool when you need to understand
    what a specific alert is about and how serious it is.
    """

    # Step 1: Look up the alert in our data
    alert = get_alert_by_id(alert_id)
    if not alert:
        return json.dumps({"error": f"Alert '{alert_id}' not found. Valid IDs: ALT-001 through ALT-005"})

    # Step 2: Retrieve all telemetry events that triggered this alert.
    # Each alert references the raw sensor events that caused it -- this is
    # how an analyst traces back from "something bad happened" to "here's
    # exactly what happened, step by step."
    linked_events = []
    for event_id in alert.telemetry_ids:
        event = get_event_by_id(event_id)
        if event:
            linked_events.append({
                "event_id": event.event_id,
                "type": event.event_type.value,
                "process": event.process_name,
                "parent_process": event.parent_process,
                "timestamp": event.timestamp,
                "endpoint": event.endpoint_id,
            })

    # Step 3: Check which IOA patterns this alert's activity matches.
    # We compare the sequence of event types in the telemetry against
    # the defined IOA behavioral sequences. If the event types match
    # an IOA pattern's expected sequence, that pattern is triggered.
    event_type_sequence = [e["type"] for e in linked_events]
    matched_ioa_patterns = []

    for pattern in IOA_PATTERNS:
        # Extract the expected sequence of event types from the IOA pattern
        pattern_sequence = [t.value for t in pattern.sequence]

        # Check if the IOA pattern's sequence appears as a subsequence
        # within the alert's telemetry events. We use subsequence matching
        # (not exact match) because real attacks may have extra events
        # interspersed between the key steps.
        pattern_idx = 0
        for event_type in event_type_sequence:
            if pattern_idx < len(pattern_sequence) and event_type == pattern_sequence[pattern_idx]:
                pattern_idx += 1
        if pattern_idx == len(pattern_sequence):
            matched_ioa_patterns.append({
                "pattern_id": pattern.pattern_id,
                "name": pattern.name,
                "severity": pattern.severity.value,
                "false_positive_rate": pattern.false_positive_rate,
            })

    # Step 4: Calculate a confidence score based on multiple factors.
    # More IOA matches and lower false positive rates = higher confidence.
    # This is a simplified version of what real threat scoring algorithms do.
    base_confidence = 70
    if matched_ioa_patterns:
        # Each matched IOA increases confidence
        base_confidence += len(matched_ioa_patterns) * 10
        # Lower false positive rate increases confidence further
        avg_fp_rate = sum(p["false_positive_rate"] for p in matched_ioa_patterns) / len(matched_ioa_patterns)
        base_confidence += int((1 - avg_fp_rate) * 15)
    if alert.severity == Severity.CRITICAL:
        base_confidence += 5
    confidence = min(base_confidence, 99)  # Cap at 99 -- never 100% certain

    # Step 5: Build and return the classification result
    classification = {
        "alert_id": alert.alert_id,
        "title": alert.title,
        "classification": {
            "severity": alert.severity.value,
            "attack_type": alert.attack_type.value,
            "mitre_tactic": alert.mitre_tactic,
            "mitre_technique": alert.mitre_technique,
            "confidence_score": confidence,
        },
        "affected_endpoint": alert.endpoint_id,
        "telemetry_event_count": len(linked_events),
        "telemetry_events": linked_events,
        "matched_ioa_patterns": matched_ioa_patterns,
        "alert_status": alert.status,
        "description": alert.description,
    }

    return json.dumps(classification, indent=2)


# =============================================================================
# TOOL 2: LOOKUP INDICATORS
#
# This is the IOC CHECK step -- "have we seen this specific artifact before?"
#
# When an analyst sees a suspicious IP, file hash, or domain in an alert,
# they check it against the IOC database to see if it's already known-bad.
# If it matches, they immediately know:
#   - What threat actor is behind it
#   - How confident we are it's malicious
#   - When it was first seen in the wild
#
# This is the reactive complement to IOA's proactive detection.
# =============================================================================

@tool
def lookup_indicators(indicator: str) -> str:
    """
    Look up an indicator of compromise (IOC) to check if it's known-malicious.

    Takes an IP address, file hash, or domain name and checks it against the
    IOC database. Returns match status, associated threat actor, confidence
    level, and context. Use this tool when you see a suspicious IP, hash,
    or domain in an alert and want to know if it's been seen before.

    Examples: '185.220.101.42', 'e99a18c428cb38d5f260853678922e03',
              'update.systemcheck-cdn.com'
    """

    # Step 1: Search the IOC database for this specific indicator value.
    # This is a direct lookup -- either the indicator is in the database or not.
    ioc = get_ioc_by_value(indicator)

    if ioc:
        # Step 2a: IOC FOUND -- this indicator is known-bad.
        # Return all the context we have: what threat actor it's linked to,
        # confidence level, when it was first seen, and what it's used for.
        actor = get_actor_by_name(ioc.threat_actor)

        result = {
            "match_found": True,
            "indicator": indicator,
            "indicator_type": ioc.indicator_type,
            "ioc_id": ioc.ioc_id,
            "threat_actor": {
                "name": ioc.threat_actor,
                "origin": actor.origin if actor else "Unknown",
                "motivation": actor.motivation if actor else "Unknown",
            },
            "confidence": ioc.confidence,
            "first_seen": ioc.first_seen,
            "description": ioc.description,
            "recommendation": _get_ioc_recommendation(ioc.indicator_type, ioc.confidence),
        }
    else:
        # Step 2b: IOC NOT FOUND -- this indicator is not in our database.
        # This does NOT mean it's safe. It just means we haven't seen it before.
        # This is the fundamental limitation of IOCs: they can't catch new threats.
        # A zero-day attack would use infrastructure we've never seen, so IOC
        # lookup would return nothing -- that's why IOAs are critical.
        result = {
            "match_found": False,
            "indicator": indicator,
            "message": (
                "No match found in IOC database. This does NOT confirm the "
                "indicator is safe -- it may be previously unseen (zero-day) "
                "infrastructure. Recommend behavioral analysis via IOA patterns "
                "and threat graph investigation."
            ),
            "recommendation": "Investigate further using threat graph and behavioral analysis.",
        }

    return json.dumps(result, indent=2)


def _get_ioc_recommendation(indicator_type: str, confidence: int) -> str:
    """
    Generate a response recommendation based on IOC type and confidence.
    Higher confidence = more aggressive response.
    """
    if confidence >= 90:
        actions = {
            "ip": "BLOCK this IP immediately at the firewall and investigate all endpoints that communicated with it.",
            "hash": "QUARANTINE all instances of this file across all endpoints and investigate the delivery mechanism.",
            "domain": "SINKHOLE this domain in DNS and review all endpoints that queried it.",
        }
    elif confidence >= 70:
        actions = {
            "ip": "Flag this IP for monitoring and investigate recent connections to it.",
            "hash": "Isolate affected endpoints and submit the file for deeper analysis.",
            "domain": "Add this domain to the watchlist and review DNS logs for query patterns.",
        }
    else:
        actions = {
            "ip": "Add to watchlist for continued monitoring.",
            "hash": "Submit for sandbox analysis to confirm malicious behavior.",
            "domain": "Monitor DNS queries to this domain for unusual patterns.",
        }
    return actions.get(indicator_type, "Investigate further.")


# =============================================================================
# TOOL 3: QUERY THREAT GRAPH
#
# This is the INVESTIGATION step -- "what else is connected to this threat?"
#
# CrowdStrike's Threat Graph is a massive graph database connecting all
# security entities. By traversing edges, an analyst can:
#   - Start with one compromised endpoint and find all others the attacker touched
#   - Start with one IOC and find every endpoint it appeared on
#   - Start with a threat actor and see all their known infrastructure
#
# This tool takes any entity and returns all its connections -- essentially
# letting the agent "follow the trail" of an attack across the network.
# =============================================================================

@tool
def query_threat_graph(entity: str) -> str:
    """
    Query the threat graph to find all entities connected to a given entity.

    Takes an entity identifier and returns all connected entities and their
    relationships. Use this to investigate the scope of an attack, trace
    lateral movement, or find connections between threats.

    Entity format: 'TYPE:VALUE'
    Examples:
        'ENDPOINT:WS-042'     - Find everything connected to workstation WS-042
        'ACTOR:WIZARD SPIDER' - Find all infrastructure linked to WIZARD SPIDER
        'IP:185.220.101.42'   - Find what connected to this IP
        'ALERT:ALT-001'       - Find all entities related to this alert
        'PROCESS:mimikatz.exe' - Find where this process executed
        'DOMAIN:update.systemcheck-cdn.com' - Find what queried this domain

    You can also pass just a plain name like 'WS-042' or 'COZY BEAR' and
    the tool will try common entity type prefixes to find matches.
    """

    # Step 1: Find all edges in the threat graph connected to this entity.
    # We check both directions -- the entity could be the source OR target.
    edges = get_graph_edges(entity)

    # Step 2: If no direct match, try common entity type prefixes.
    # This makes the tool more forgiving -- the agent can pass "WS-042"
    # instead of needing to know the exact format "ENDPOINT:WS-042".
    if not edges:
        prefixes_to_try = [
            "ENDPOINT:", "PROCESS:", "IP:", "DOMAIN:",
            "ACTOR:", "ALERT:", "IOA:", "FILE:"
        ]
        for prefix in prefixes_to_try:
            edges = get_graph_edges(f"{prefix}{entity}")
            if edges:
                entity = f"{prefix}{entity}"
                break

    if not edges:
        return json.dumps({
            "entity": entity,
            "error": "No connections found in threat graph for this entity.",
            "suggestion": (
                "Try one of these formats: ENDPOINT:WS-042, ACTOR:WIZARD SPIDER, "
                "IP:185.220.101.42, ALERT:ALT-001, PROCESS:powershell.exe"
            )
        }, indent=2)

    # Step 3: Organize the connections by relationship type.
    # This makes it easier for the agent (and analysts) to understand
    # the different types of connections an entity has.
    connections = {
        "entity": entity,
        "total_connections": len(edges),
        "connections": [],
    }

    for edge in edges:
        # For each edge, determine which end is "the other entity"
        # (the one that isn't the entity we searched for)
        if edge.source == entity:
            direction = "outgoing"
            connected_entity = edge.target
        else:
            direction = "incoming"
            connected_entity = edge.source

        connections["connections"].append({
            "direction": direction,
            "relationship": edge.relationship,
            "connected_entity": connected_entity,
            "metadata": edge.metadata,
        })

    # Step 4: Add a summary of unique entity types connected.
    # This gives a quick overview: "This endpoint is connected to 3 processes,
    # 2 IPs, and 1 threat actor."
    entity_types = {}
    for conn in connections["connections"]:
        entity_type = conn["connected_entity"].split(":")[0] if ":" in conn["connected_entity"] else "UNKNOWN"
        entity_types[entity_type] = entity_types.get(entity_type, 0) + 1

    connections["connected_entity_types"] = entity_types

    return json.dumps(connections, indent=2)


# =============================================================================
# TOOL 4: RECOMMEND RESPONSE
#
# This is the RESPONSE step -- "what should we do about this threat?"
#
# After detecting and investigating a threat, the analyst needs to ACT.
# Response actions depend on:
#   - The type of attack (ransomware vs credential theft vs data exfiltration)
#   - The severity (critical = act immediately, low = monitor)
#   - What's been affected (one endpoint vs the domain controller)
#
# In CrowdStrike's platform, Falcon can take automated response actions
# like isolating an endpoint from the network (network containment) while
# still allowing the Falcon sensor to communicate with the cloud.
#
# Charlotte AI helps analysts decide which response actions to take and
# can trigger automated responses for high-confidence threats.
# =============================================================================

@tool
def recommend_response(alert_id: str) -> str:
    """
    Generate containment and remediation recommendations for a security alert.

    Takes an alert ID (e.g., 'ALT-001') and produces prioritized response
    actions based on the attack type, severity, and affected systems. Use this
    tool after classifying a threat and investigating indicators to determine
    what actions should be taken.
    """

    # Step 1: Look up the alert
    alert = get_alert_by_id(alert_id)
    if not alert:
        return json.dumps({"error": f"Alert '{alert_id}' not found. Valid IDs: ALT-001 through ALT-005"})

    # Step 2: Determine immediate containment actions.
    # Containment = stop the bleeding. Prevent the attack from spreading
    # or causing more damage RIGHT NOW.
    immediate_actions = _get_containment_actions(alert)

    # Step 3: Determine investigation steps.
    # Even after containing the threat, we need to understand the full scope.
    investigation_steps = _get_investigation_steps(alert)

    # Step 4: Determine long-term remediation.
    # After the immediate crisis is handled, what needs to be fixed to
    # prevent this from happening again?
    remediation_steps = _get_remediation_steps(alert)

    # Step 5: Determine if this warrants escalation.
    # Critical alerts on sensitive systems should be escalated to senior
    # analysts or incident response teams.
    escalation = _get_escalation_guidance(alert)

    response = {
        "alert_id": alert.alert_id,
        "title": alert.title,
        "severity": alert.severity.value,
        "attack_type": alert.attack_type.value,
        "affected_endpoint": alert.endpoint_id,
        "response_plan": {
            "priority": "IMMEDIATE" if alert.severity in [Severity.CRITICAL, Severity.HIGH] else "STANDARD",
            "immediate_containment": immediate_actions,
            "investigation_steps": investigation_steps,
            "long_term_remediation": remediation_steps,
            "escalation": escalation,
        },
    }

    return json.dumps(response, indent=2)


# ---------------------------------------------------------------------------
# Response recommendation helper functions.
#
# These generate specific, actionable response steps based on the type of
# attack. In a real SOC, response playbooks are pre-defined for each attack
# type -- Charlotte AI references these playbooks automatically.
# ---------------------------------------------------------------------------

def _get_containment_actions(alert) -> list[str]:
    """
    Generate immediate containment actions based on attack type.
    Containment = stop the attack from spreading or causing more damage.
    """
    # Base containment actions that apply to any critical/high alert
    actions = []

    if alert.severity in [Severity.CRITICAL, Severity.HIGH]:
        actions.append(
            f"NETWORK ISOLATE endpoint {alert.endpoint_id} immediately using "
            f"Falcon's network containment feature (maintains Falcon cloud "
            f"connectivity while cutting off all other network access)"
        )

    containment_by_attack = {
        "ransomware": [
            "Kill the ransomware process and all child processes on the endpoint",
            "Block the malicious file hash across all endpoints to prevent spread",
            "Disable the user account that executed the malicious process",
            "Block the external IP at the perimeter firewall to cut C2 communication",
        ],
        "credential_theft": [
            "Force password reset for ALL accounts whose credentials were extracted",
            "Revoke all active sessions and tokens for compromised accounts",
            "Disable the compromised admin account pending investigation",
            "Enable enhanced monitoring on the domain controller",
        ],
        "lateral_movement": [
            "Isolate all endpoints in the lateral movement chain",
            "Block the source IP/endpoint from accessing other network segments",
            "Disable any newly created accounts (potential backdoor accounts)",
            "Review and restrict Remote Desktop Protocol (RDP) access",
        ],
        "c2_beaconing": [
            "Sinkhole the C2 domain in internal DNS to prevent further communication",
            "Block the C2 IP at the firewall",
            "Identify and kill the beaconing process on the endpoint",
        ],
        "data_exfiltration": [
            "Block the exfiltration destination IP at the firewall immediately",
            "Sinkhole the C2 domain used for data staging",
            "Preserve forensic evidence -- do NOT wipe the endpoint yet",
            "Notify legal/compliance team of potential data breach",
        ],
        "privilege_escalation": [
            "Revoke elevated privileges from the suspicious process",
            "Review recent privilege changes on the endpoint",
            "Enable enhanced monitoring for the affected user account",
        ],
    }

    attack_type = alert.attack_type.value
    actions.extend(containment_by_attack.get(attack_type, ["Investigate and contain based on alert details"]))

    return actions


def _get_investigation_steps(alert) -> list[str]:
    """
    Generate investigation steps to understand the full scope of the attack.
    """
    base_steps = [
        f"Review all telemetry events linked to alert {alert.alert_id} for full attack timeline",
        f"Query threat graph for ENDPOINT:{alert.endpoint_id} to find all connected entities",
        "Check if any IOCs from this alert appear on other endpoints in the environment",
    ]

    investigation_by_attack = {
        "ransomware": [
            "Determine the initial infection vector (phishing email, malicious download, etc.)",
            "Assess how many files were encrypted and if backups are available",
            "Check if the ransomware has spread to network shares or other endpoints",
        ],
        "credential_theft": [
            "Determine which credentials were compromised and their privilege levels",
            "Trace all authentication events using the compromised credentials",
            "Check for any unauthorized access to sensitive systems using stolen credentials",
        ],
        "lateral_movement": [
            "Map the complete lateral movement path -- every endpoint the attacker touched",
            "Identify the initial point of compromise (patient zero)",
            "Check for persistence mechanisms on each compromised endpoint",
        ],
        "c2_beaconing": [
            "Analyze the C2 communication protocol and extract any commands received",
            "Determine how long the C2 channel has been active (dwell time)",
            "Check for other endpoints communicating with the same C2 infrastructure",
        ],
        "data_exfiltration": [
            "Determine exactly what data was exfiltrated (file types, sensitivity level)",
            "Calculate the volume of data transferred to external destinations",
            "Identify how long the exfiltration has been ongoing",
        ],
        "privilege_escalation": [
            "Determine the escalation method (exploit, misconfig, stolen credentials)",
            "Review what actions were taken with elevated privileges",
            "Check if the escalation enabled access to sensitive data or systems",
        ],
    }

    attack_type = alert.attack_type.value
    base_steps.extend(investigation_by_attack.get(attack_type, []))

    return base_steps


def _get_remediation_steps(alert) -> list[str]:
    """
    Generate long-term remediation steps to prevent recurrence.
    """
    remediation_by_attack = {
        "ransomware": [
            "Restore encrypted files from clean backups after confirming the malware is removed",
            "Reimage the affected endpoint from a known-good baseline",
            "Update email filtering rules to block similar phishing delivery mechanisms",
            "Conduct user security awareness training focused on macro-enabled documents",
            "Review and update endpoint protection policies",
        ],
        "credential_theft": [
            "Implement or enforce multi-factor authentication (MFA) for all privileged accounts",
            "Deploy Credential Guard or similar LSASS protection",
            "Review and reduce the number of domain admin accounts",
            "Implement privileged access workstations (PAWs) for admin tasks",
        ],
        "lateral_movement": [
            "Implement network segmentation to limit lateral movement paths",
            "Review and restrict remote access tools and protocols",
            "Deploy deception technology (honeypots) to detect future lateral movement",
            "Implement least-privilege access across all systems",
        ],
        "c2_beaconing": [
            "Enhance DNS monitoring and filtering to detect tunneling",
            "Implement SSL/TLS inspection for outbound HTTPS traffic",
            "Review and update firewall rules for outbound connections",
            "Deploy DNS security solutions to detect algorithmically generated domains",
        ],
        "data_exfiltration": [
            "Implement Data Loss Prevention (DLP) policies for sensitive file types",
            "Review and restrict outbound data transfer capabilities",
            "Encrypt sensitive data at rest to reduce impact of future exfiltration",
            "Conduct a full data classification audit",
        ],
        "privilege_escalation": [
            "Patch the vulnerability that enabled escalation",
            "Audit all systems for similar misconfigurations",
            "Implement application whitelisting to prevent unauthorized executables",
        ],
    }

    attack_type = alert.attack_type.value
    return remediation_by_attack.get(attack_type, ["Conduct full incident review and update security policies"])


def _get_escalation_guidance(alert) -> dict:
    """
    Determine if and how this alert should be escalated.
    """
    # Critical alerts on servers/DCs always escalate to incident response
    is_server = alert.endpoint_id.startswith("SVR")
    is_critical = alert.severity == Severity.CRITICAL

    if is_critical and is_server:
        return {
            "escalate": True,
            "level": "INCIDENT RESPONSE TEAM",
            "reason": f"Critical severity alert on server infrastructure ({alert.endpoint_id})",
            "sla": "Respond within 15 minutes",
        }
    elif is_critical:
        return {
            "escalate": True,
            "level": "SENIOR SOC ANALYST",
            "reason": "Critical severity alert requiring immediate expert review",
            "sla": "Respond within 30 minutes",
        }
    elif alert.severity == Severity.HIGH:
        return {
            "escalate": True,
            "level": "SOC TEAM LEAD",
            "reason": "High severity alert requiring prioritized investigation",
            "sla": "Respond within 1 hour",
        }
    else:
        return {
            "escalate": False,
            "level": "STANDARD SOC QUEUE",
            "reason": "Medium/Low severity -- handle in normal triage workflow",
            "sla": "Respond within 4 hours",
        }
