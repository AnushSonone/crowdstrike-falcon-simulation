"""
data.py - Simulated Cybersecurity Data Layer for Falcon Scout

This file contains all the simulated security data that our AI agent will analyze.
It mirrors the types of data that CrowdStrike's Falcon platform collects and
processes in production -- telemetry from endpoint sensors, security alerts,
indicators of compromise (IOCs), indicators of attack (IOAs), threat actor
profiles, and a threat graph connecting all of these entities.

In production, CrowdStrike's Threat Graph processes TRILLIONS of events per day.
We're building a small but realistic slice of that data so our agent has
meaningful cybersecurity scenarios to reason about.

Data Structures Overview:
    1. TELEMETRY_EVENTS   - Raw sensor data from endpoints (what Falcon sensors collect)
    2. SECURITY_ALERTS    - Alerts generated when suspicious activity is detected
    3. IOC_DATABASE        - Known-bad indicators (IPs, hashes, domains)
    4. IOA_PATTERNS        - Behavioral attack patterns (CrowdStrike's key innovation)
    5. THREAT_ACTORS       - Named adversary groups with CrowdStrike's naming convention
    6. THREAT_GRAPH        - Relationships connecting all entities together
"""

from datetime import datetime, timedelta
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# =============================================================================
# ENUMS - Categories used throughout the data model
# =============================================================================

class Severity(Enum):
    """
    Alert severity levels used in SOC (Security Operations Center) triage.
    Analysts prioritize Critical and High alerts first -- this is exactly
    what Charlotte AI automates with 98%+ accuracy.
    """
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class TelemetryType(Enum):
    """
    Types of events that an endpoint sensor (like CrowdStrike's Falcon sensor)
    collects. The sensor watches EVERYTHING happening on the machine:
    - Processes starting and stopping
    - Network connections being made
    - Files being created, modified, or deleted
    - Windows Registry keys being changed (common malware persistence technique)
    - User authentication events
    """
    PROCESS_EXECUTION = "process_execution"
    NETWORK_CONNECTION = "network_connection"
    FILE_WRITE = "file_write"
    REGISTRY_MODIFICATION = "registry_modification"
    DNS_QUERY = "dns_query"
    AUTHENTICATION = "authentication"


class AttackType(Enum):
    """
    Common attack categories that CrowdStrike detects. Each maps to
    tactics in the MITRE ATT&CK framework -- an industry-standard catalog
    of everything adversaries do during an attack.

    - RANSOMWARE: Encrypts files and demands payment (e.g., WannaCry, REvil)
    - LATERAL_MOVEMENT: Attacker moves from one machine to others in the network
    - CREDENTIAL_THEFT: Stealing passwords/tokens to impersonate legitimate users
    - C2_BEACONING: Malware "phoning home" to the attacker's command server
    - DATA_EXFILTRATION: Stealing sensitive data out of the network
    - PRIVILEGE_ESCALATION: Gaining admin/root access from a normal user account
    """
    RANSOMWARE = "ransomware"
    LATERAL_MOVEMENT = "lateral_movement"
    CREDENTIAL_THEFT = "credential_theft"
    C2_BEACONING = "c2_beaconing"
    DATA_EXFILTRATION = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"


# =============================================================================
# DATA CLASSES - Structured types for each entity in our security model
# =============================================================================

@dataclass
class TelemetryEvent:
    """
    A single observation from an endpoint sensor.

    In CrowdStrike's Falcon platform, the lightweight sensor agent installed
    on each endpoint streams these events to the cloud in real time. The sensor
    is designed to have minimal performance impact (~1% CPU) while capturing
    comprehensive visibility into what's happening on the machine.

    Attributes:
        event_id: Unique identifier for this event
        timestamp: When the event occurred (ISO format)
        endpoint_id: Which machine this event came from
        event_type: Category of event (process, network, file, etc.)
        process_name: The process that performed the action
        parent_process: The process that spawned this one (important for
                        detecting suspicious process chains like
                        excel.exe -> cmd.exe -> powershell.exe)
        details: Additional context about the event
        user: The user account under which the process ran
    """
    event_id: str
    timestamp: str
    endpoint_id: str
    event_type: TelemetryType
    process_name: str
    parent_process: Optional[str] = None
    details: dict = field(default_factory=dict)
    user: str = "SYSTEM"


@dataclass
class SecurityAlert:
    """
    An alert generated when the platform detects suspicious activity.

    Raw telemetry becomes an alert when it matches IOA patterns or IOC
    signatures. In a real SOC, analysts can receive thousands of these per
    day -- this is the "alert fatigue" problem that Charlotte AI solves by
    automatically triaging with 98%+ accuracy.

    Attributes:
        alert_id: Unique identifier (e.g., "ALT-001")
        title: Human-readable description of what was detected
        severity: How urgent this alert is (Critical/High/Medium/Low)
        attack_type: What category of attack this represents
        endpoint_id: Which machine triggered the alert
        telemetry_ids: Which raw events are associated with this alert
        mitre_tactic: The MITRE ATT&CK tactic (e.g., "Initial Access",
                      "Execution", "Persistence", "Lateral Movement")
        mitre_technique: Specific technique ID (e.g., "T1059.001" = PowerShell)
        timestamp: When the alert was generated
        status: Current triage status (new, investigating, resolved, false_positive)
        description: Detailed narrative of the detected activity
    """
    alert_id: str
    title: str
    severity: Severity
    attack_type: AttackType
    endpoint_id: str
    telemetry_ids: list
    mitre_tactic: str
    mitre_technique: str
    timestamp: str
    status: str = "new"
    description: str = ""


@dataclass
class IOCEntry:
    """
    Indicator of Compromise -- a known-bad artifact from previous attacks.

    IOCs are REACTIVE. They tell you "this specific IP / hash / domain has
    been seen in attacks before." Their limitation: they can't catch zero-day
    threats or attacks that use new, previously-unseen infrastructure.

    CrowdStrike pioneered moving BEYOND IOCs to IOAs (behavioral detection)
    because sophisticated attackers change their IOCs constantly, but their
    behavioral patterns remain similar.

    Attributes:
        ioc_id: Unique identifier
        indicator_type: What kind of indicator (ip, hash, domain)
        value: The actual indicator value (e.g., "185.220.101.42")
        threat_actor: Which adversary group this is associated with
        confidence: How confident we are this is truly malicious (0-100)
        first_seen: When this IOC was first observed in the wild
        description: Context about this indicator
    """
    ioc_id: str
    indicator_type: str  # "ip", "hash", "domain"
    value: str
    threat_actor: str
    confidence: int  # 0-100
    first_seen: str
    description: str


@dataclass
class IOAPattern:
    """
    Indicator of Attack -- a behavioral pattern indicating an attack in progress.

    IOAs are PROACTIVE. Instead of looking for known-bad artifacts (IOCs),
    they detect suspicious BEHAVIOR regardless of what specific tools or
    malware the attacker uses. This is CrowdStrike's key differentiator.

    Example: "A process injected code into another process, which then made
    an outbound connection to an unknown external IP." The specific IP doesn't
    matter -- the BEHAVIOR SEQUENCE is what's suspicious.

    Attributes:
        pattern_id: Unique identifier
        name: Human-readable pattern name
        description: What this behavioral pattern looks like
        sequence: Ordered list of event types that constitute this pattern
        mitre_tactics: Which MITRE ATT&CK tactics this maps to
        severity: How dangerous this pattern is when detected
        false_positive_rate: How often this pattern fires on benign activity
    """
    pattern_id: str
    name: str
    description: str
    sequence: list  # Ordered list of TelemetryType values
    mitre_tactics: list
    severity: Severity
    false_positive_rate: float  # 0.0 - 1.0


@dataclass
class ThreatActor:
    """
    A named adversary group tracked by CrowdStrike Intelligence.

    CrowdStrike uses an animal-based naming convention tied to the actor's
    origin country:
        BEAR   = Russia       (e.g., FANCY BEAR, COZY BEAR)
        PANDA  = China        (e.g., WICKED PANDA, GOBLIN PANDA)
        KITTEN = Iran         (e.g., CHARMING KITTEN)
        CHOLLIMA = North Korea (e.g., LABYRINTH CHOLLIMA)
        SPIDER = Cybercriminal / non-state (e.g., SCATTERED SPIDER, WIZARD SPIDER)

    Attributes:
        actor_id: Unique identifier
        name: CrowdStrike-style name (e.g., "FANCY BEAR")
        origin: Country or region of origin
        motivation: What drives this group (espionage, financial, disruption)
        known_tactics: MITRE ATT&CK tactics they commonly use
        associated_iocs: IOC IDs linked to this actor
        description: Background on the group
    """
    actor_id: str
    name: str
    origin: str
    motivation: str
    known_tactics: list
    associated_iocs: list
    description: str


@dataclass
class ThreatGraphEdge:
    """
    A relationship in the Threat Graph connecting two entities.

    CrowdStrike's Threat Graph is a massive graph database that maps
    relationships between ALL security entities: endpoints, processes,
    network connections, files, users, IOCs, and threat actors. It processes
    trillions of events to build a connected picture of threats.

    By traversing these edges, an analyst (or Charlotte AI) can answer
    questions like: "What other endpoints did this attacker touch?" or
    "What's the full attack chain from initial access to data exfiltration?"

    Attributes:
        source: The starting entity (e.g., "ENDPOINT:WS-042")
        target: The ending entity (e.g., "PROCESS:powershell.exe")
        relationship: How they're connected (e.g., "executed", "connected_to")
        metadata: Additional context about this relationship
    """
    source: str
    target: str
    relationship: str
    metadata: dict = field(default_factory=dict)


# =============================================================================
# SIMULATED DATA - Realistic cybersecurity scenarios
# =============================================================================

# Timestamps anchored to "today" for realism
BASE_TIME = datetime(2026, 3, 5, 2, 14, 0)  # 2:14 AM -- attacks often happen off-hours


# -----------------------------------------------------------------------------
# 1. TELEMETRY EVENTS
#
# These simulate what CrowdStrike's Falcon sensor collects from endpoints.
# Each event is a single observation: a process started, a network connection
# was made, a file was written, etc. We're simulating events across multiple
# endpoints to create realistic attack scenarios.
#
# Scenario A (Events TEL-001 through TEL-006): Ransomware attack chain
#   - Suspicious PowerShell execution from a Word document (macro malware)
#   - Downloads malicious payload from external server
#   - Drops ransomware binary to disk
#   - Ransomware encrypts files
#
# Scenario B (Events TEL-007 through TEL-011): Lateral movement + credential theft
#   - Attacker uses stolen credentials to access a new machine
#   - Runs Mimikatz (credential dumping tool) to steal more passwords
#   - Moves to the domain controller (the "keys to the kingdom")
#
# Scenario C (Events TEL-012 through TEL-015): C2 beaconing + data exfiltration
#   - Malware periodically contacts attacker's command server
#   - Data is compressed and exfiltrated via DNS tunneling
# -----------------------------------------------------------------------------

TELEMETRY_EVENTS: list[TelemetryEvent] = [

    # === SCENARIO A: Ransomware Attack Chain ===
    # Step 1: User opens a malicious Word document with an embedded macro.
    # The macro launches cmd.exe, which is suspicious because Word shouldn't
    # normally spawn command-line processes.
    TelemetryEvent(
        event_id="TEL-001",
        timestamp=(BASE_TIME).isoformat(),
        endpoint_id="WS-042",
        event_type=TelemetryType.PROCESS_EXECUTION,
        process_name="cmd.exe",
        parent_process="WINWORD.EXE",
        details={
            "command_line": 'cmd.exe /c powershell -encodedCommand SQBuAHYAbwBrAGUALQBXAGUA...',
            "pid": 4821,
            "integrity_level": "medium"
        },
        user="jsmith"
    ),

    # Step 2: cmd.exe spawns PowerShell with an encoded (obfuscated) command.
    # Encoded commands are a huge red flag -- legitimate scripts rarely need
    # to hide what they're doing. This is MITRE ATT&CK technique T1059.001.
    TelemetryEvent(
        event_id="TEL-002",
        timestamp=(BASE_TIME + timedelta(seconds=3)).isoformat(),
        endpoint_id="WS-042",
        event_type=TelemetryType.PROCESS_EXECUTION,
        process_name="powershell.exe",
        parent_process="cmd.exe",
        details={
            "command_line": "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand ...",
            "pid": 5102,
            "integrity_level": "medium"
        },
        user="jsmith"
    ),

    # Step 3: PowerShell reaches out to an external server to download the
    # ransomware payload. This network connection to a known-bad IP is both
    # an IOC (the IP itself) and part of an IOA (the behavioral chain).
    TelemetryEvent(
        event_id="TEL-003",
        timestamp=(BASE_TIME + timedelta(seconds=8)).isoformat(),
        endpoint_id="WS-042",
        event_type=TelemetryType.NETWORK_CONNECTION,
        process_name="powershell.exe",
        details={
            "destination_ip": "185.220.101.42",
            "destination_port": 443,
            "protocol": "HTTPS",
            "bytes_sent": 245,
            "bytes_received": 1048576  # ~1MB payload downloaded
        },
        user="jsmith"
    ),

    # Step 4: The downloaded payload is written to disk in a temp directory.
    # Writing executables to temp folders is suspicious behavior that IOA
    # patterns are designed to catch.
    TelemetryEvent(
        event_id="TEL-004",
        timestamp=(BASE_TIME + timedelta(seconds=12)).isoformat(),
        endpoint_id="WS-042",
        event_type=TelemetryType.FILE_WRITE,
        process_name="powershell.exe",
        details={
            "file_path": "C:\\Users\\jsmith\\AppData\\Local\\Temp\\svchost_update.exe",
            "file_hash": "e99a18c428cb38d5f260853678922e03",
            "file_size": 1048576
        },
        user="jsmith"
    ),

    # Step 5: The ransomware binary establishes persistence by adding itself
    # to the Windows Registry "Run" key, so it survives reboots.
    TelemetryEvent(
        event_id="TEL-005",
        timestamp=(BASE_TIME + timedelta(seconds=15)).isoformat(),
        endpoint_id="WS-042",
        event_type=TelemetryType.REGISTRY_MODIFICATION,
        process_name="svchost_update.exe",
        details={
            "key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "value_name": "WindowsUpdate",
            "value_data": "C:\\Users\\jsmith\\AppData\\Local\\Temp\\svchost_update.exe"
        },
        user="jsmith"
    ),

    # Step 6: The ransomware starts encrypting files. Mass file modifications
    # with encryption-related extensions (.locked, .encrypted, .cry) are a
    # classic ransomware signature.
    TelemetryEvent(
        event_id="TEL-006",
        timestamp=(BASE_TIME + timedelta(seconds=30)).isoformat(),
        endpoint_id="WS-042",
        event_type=TelemetryType.FILE_WRITE,
        process_name="svchost_update.exe",
        details={
            "file_path": "C:\\Users\\jsmith\\Documents\\*",
            "operation": "mass_encryption",
            "files_affected": 1247,
            "extension_appended": ".locked"
        },
        user="jsmith"
    ),

    # === SCENARIO B: Lateral Movement + Credential Theft ===
    # Step 1: Attacker authenticates to a new machine using stolen credentials.
    # The login happens via remote service (PsExec/WMI), not interactive login,
    # which is suspicious for a regular user account.
    TelemetryEvent(
        event_id="TEL-007",
        timestamp=(BASE_TIME + timedelta(minutes=5)).isoformat(),
        endpoint_id="SVR-DC01",
        event_type=TelemetryType.AUTHENTICATION,
        process_name="svchost.exe",
        details={
            "auth_type": "remote_interactive",
            "source_ip": "10.0.1.42",  # This is WS-042's internal IP
            "source_endpoint": "WS-042",
            "logon_type": 10,  # RemoteInteractive
            "account_domain": "CORP"
        },
        user="admin_jsmith"
    ),

    # Step 2: Attacker runs Mimikatz, a well-known credential dumping tool
    # that extracts passwords from Windows memory. This is one of the most
    # common tools in real-world attacks.
    TelemetryEvent(
        event_id="TEL-008",
        timestamp=(BASE_TIME + timedelta(minutes=6)).isoformat(),
        endpoint_id="SVR-DC01",
        event_type=TelemetryType.PROCESS_EXECUTION,
        process_name="mimikatz.exe",
        parent_process="cmd.exe",
        details={
            "command_line": "mimikatz.exe privilege::debug sekurlsa::logonpasswords",
            "pid": 7723,
            "integrity_level": "high"  # Running with admin privileges
        },
        user="admin_jsmith"
    ),

    # Step 3: Mimikatz accesses LSASS (Local Security Authority), which
    # stores credentials in memory. Accessing LSASS is a critical IOA.
    TelemetryEvent(
        event_id="TEL-009",
        timestamp=(BASE_TIME + timedelta(minutes=6, seconds=5)).isoformat(),
        endpoint_id="SVR-DC01",
        event_type=TelemetryType.PROCESS_EXECUTION,
        process_name="mimikatz.exe",
        details={
            "target_process": "lsass.exe",
            "access_type": "process_memory_read",
            "credentials_extracted": 12
        },
        user="admin_jsmith"
    ),

    # Step 4: Using stolen domain admin credentials, attacker moves to
    # another server -- expanding their foothold in the network.
    TelemetryEvent(
        event_id="TEL-010",
        timestamp=(BASE_TIME + timedelta(minutes=10)).isoformat(),
        endpoint_id="SVR-FILE01",
        event_type=TelemetryType.AUTHENTICATION,
        process_name="svchost.exe",
        details={
            "auth_type": "remote_interactive",
            "source_ip": "10.0.1.10",  # DC01's IP
            "source_endpoint": "SVR-DC01",
            "logon_type": 10,
            "account_domain": "CORP"
        },
        user="domain_admin"
    ),

    # Step 5: Attacker creates a new admin account for persistent access.
    # Creating new privileged accounts is a strong IOA for persistence.
    TelemetryEvent(
        event_id="TEL-011",
        timestamp=(BASE_TIME + timedelta(minutes=11)).isoformat(),
        endpoint_id="SVR-DC01",
        event_type=TelemetryType.PROCESS_EXECUTION,
        process_name="net.exe",
        parent_process="cmd.exe",
        details={
            "command_line": "net user backdoor_admin P@ssw0rd123 /add /domain",
            "pid": 8891
        },
        user="domain_admin"
    ),

    # === SCENARIO C: C2 Beaconing + Data Exfiltration ===
    # Step 1: Malware sends periodic "heartbeat" DNS queries to the attacker's
    # C2 (Command & Control) server. DNS is often used because it's rarely
    # blocked by firewalls -- this technique is called DNS tunneling.
    TelemetryEvent(
        event_id="TEL-012",
        timestamp=(BASE_TIME + timedelta(minutes=15)).isoformat(),
        endpoint_id="WS-107",
        event_type=TelemetryType.DNS_QUERY,
        process_name="svchost.exe",
        details={
            "query": "update.systemcheck-cdn.com",
            "query_type": "TXT",  # TXT records can carry encoded data
            "response": "dGhpcyBpcyBhIGMy",  # Base64 encoded C2 command
            "interval_seconds": 300  # Beacons every 5 minutes -- regular interval is suspicious
        },
        user="SYSTEM"
    ),

    # Step 2: C2 server instructs malware to collect sensitive files.
    TelemetryEvent(
        event_id="TEL-013",
        timestamp=(BASE_TIME + timedelta(minutes=16)).isoformat(),
        endpoint_id="WS-107",
        event_type=TelemetryType.FILE_WRITE,
        process_name="svchost.exe",
        details={
            "file_path": "C:\\ProgramData\\staging\\collected_data.zip",
            "file_size": 52428800,  # 50MB of collected data
            "operation": "compression",
            "source_directories": [
                "C:\\Users\\cfo\\Documents\\Financial",
                "C:\\Users\\cfo\\Documents\\Board_Meetings"
            ]
        },
        user="SYSTEM"
    ),

    # Step 3: Data is exfiltrated via HTTPS to an attacker-controlled server
    # disguised as a legitimate cloud storage service.
    TelemetryEvent(
        event_id="TEL-014",
        timestamp=(BASE_TIME + timedelta(minutes=18)).isoformat(),
        endpoint_id="WS-107",
        event_type=TelemetryType.NETWORK_CONNECTION,
        process_name="svchost.exe",
        details={
            "destination_ip": "91.234.99.71",
            "destination_port": 443,
            "protocol": "HTTPS",
            "bytes_sent": 52428800,  # Uploading the full 50MB
            "bytes_received": 128,
            "domain": "secure-cloudfiles.com"
        },
        user="SYSTEM"
    ),

    # Step 4: Continued C2 beaconing -- the malware keeps checking in for
    # new instructions after exfiltration is complete.
    TelemetryEvent(
        event_id="TEL-015",
        timestamp=(BASE_TIME + timedelta(minutes=20)).isoformat(),
        endpoint_id="WS-107",
        event_type=TelemetryType.DNS_QUERY,
        process_name="svchost.exe",
        details={
            "query": "update.systemcheck-cdn.com",
            "query_type": "TXT",
            "response": "bm9vcA==",  # Base64 for "noop" -- no new commands
            "interval_seconds": 300
        },
        user="SYSTEM"
    ),
]


# -----------------------------------------------------------------------------
# 2. SECURITY ALERTS
#
# Alerts are generated when the platform correlates telemetry events and
# detects suspicious activity. Each alert references the telemetry events
# that triggered it and includes MITRE ATT&CK classification.
#
# In a real SOC, analysts might see hundreds or thousands of these per day.
# Charlotte AI triages them automatically, deciding which are critical and
# which are false positives -- saving analysts 40+ hours per week.
# -----------------------------------------------------------------------------

SECURITY_ALERTS: list[SecurityAlert] = [

    # Alert for Scenario A: The full ransomware kill chain
    SecurityAlert(
        alert_id="ALT-001",
        title="Ransomware Execution Detected - Suspicious Process Chain",
        severity=Severity.CRITICAL,
        attack_type=AttackType.RANSOMWARE,
        endpoint_id="WS-042",
        telemetry_ids=["TEL-001", "TEL-002", "TEL-003", "TEL-004", "TEL-005", "TEL-006"],
        mitre_tactic="Execution, Impact",
        mitre_technique="T1059.001 (PowerShell), T1486 (Data Encrypted for Impact)",
        timestamp=(BASE_TIME + timedelta(seconds=35)).isoformat(),
        status="new",
        description=(
            "A suspicious process chain was detected: WINWORD.EXE spawned cmd.exe, "
            "which launched PowerShell with an encoded command. PowerShell downloaded "
            "a payload from 185.220.101.42, wrote it to disk, and the payload began "
            "mass-encrypting files with .locked extension. 1,247 files affected. "
            "Registry persistence mechanism established."
        )
    ),

    # Alert for Scenario B part 1: Credential theft using Mimikatz
    SecurityAlert(
        alert_id="ALT-002",
        title="Credential Dumping - Mimikatz Detected on Domain Controller",
        severity=Severity.CRITICAL,
        attack_type=AttackType.CREDENTIAL_THEFT,
        endpoint_id="SVR-DC01",
        telemetry_ids=["TEL-007", "TEL-008", "TEL-009"],
        mitre_tactic="Credential Access",
        mitre_technique="T1003.001 (LSASS Memory)",
        timestamp=(BASE_TIME + timedelta(minutes=6, seconds=10)).isoformat(),
        status="new",
        description=(
            "Mimikatz credential dumping tool was executed on domain controller SVR-DC01. "
            "The process accessed LSASS memory and extracted 12 sets of credentials. "
            "Initial access originated from WS-042 via remote interactive logon. "
            "This indicates the attacker has compromised domain admin credentials."
        )
    ),

    # Alert for Scenario B part 2: Lateral movement across the network
    SecurityAlert(
        alert_id="ALT-003",
        title="Lateral Movement - Suspicious Remote Authentication Chain",
        severity=Severity.HIGH,
        attack_type=AttackType.LATERAL_MOVEMENT,
        endpoint_id="SVR-FILE01",
        telemetry_ids=["TEL-010", "TEL-011"],
        mitre_tactic="Lateral Movement, Persistence",
        mitre_technique="T1021.001 (Remote Desktop Protocol), T1136.002 (Domain Account)",
        timestamp=(BASE_TIME + timedelta(minutes=11, seconds=5)).isoformat(),
        status="new",
        description=(
            "A chain of lateral movement was detected: WS-042 -> SVR-DC01 -> SVR-FILE01. "
            "After compromising the domain controller, the attacker created a new domain "
            "admin account 'backdoor_admin' and moved to the file server. "
            "This pattern is consistent with a full network compromise in progress."
        )
    ),

    # Alert for Scenario C: C2 and data theft
    SecurityAlert(
        alert_id="ALT-004",
        title="C2 Beaconing and Data Exfiltration via DNS Tunneling",
        severity=Severity.HIGH,
        attack_type=AttackType.DATA_EXFILTRATION,
        endpoint_id="WS-107",
        telemetry_ids=["TEL-012", "TEL-013", "TEL-014", "TEL-015"],
        mitre_tactic="Command and Control, Exfiltration",
        mitre_technique="T1071.004 (DNS), T1041 (Exfiltration Over C2 Channel)",
        timestamp=(BASE_TIME + timedelta(minutes=18, seconds=30)).isoformat(),
        status="new",
        description=(
            "Periodic DNS TXT queries to update.systemcheck-cdn.com detected at regular "
            "5-minute intervals -- consistent with C2 beaconing. Following a C2 instruction, "
            "50MB of data from financial and board meeting directories was compressed and "
            "exfiltrated via HTTPS to 91.234.99.71 (secure-cloudfiles.com). "
            "The CFO's workstation (WS-107) is compromised."
        )
    ),

    # A lower-severity alert to show not everything is critical
    SecurityAlert(
        alert_id="ALT-005",
        title="Suspicious PowerShell Execution - Possible False Positive",
        severity=Severity.MEDIUM,
        attack_type=AttackType.PRIVILEGE_ESCALATION,
        endpoint_id="WS-203",
        telemetry_ids=[],
        mitre_tactic="Execution",
        mitre_technique="T1059.001 (PowerShell)",
        timestamp=(BASE_TIME + timedelta(hours=3)).isoformat(),
        status="new",
        description=(
            "PowerShell script execution detected with elevated privileges on WS-203. "
            "The script appears to be a legitimate IT automation script but was executed "
            "outside of normal business hours. Requires analyst review to confirm whether "
            "this is an authorized administrative action or potential threat."
        )
    ),
]


# -----------------------------------------------------------------------------
# 3. IOC DATABASE
#
# Indicators of Compromise -- known-bad artifacts from previous attacks.
# These are REACTIVE: they represent things we've already seen in the wild.
#
# IOCs include:
# - IP addresses of attacker infrastructure
# - File hashes (MD5/SHA256) of known malware
# - Domain names used for phishing or C2
#
# Limitation: Sophisticated attackers rotate their infrastructure constantly,
# so IOCs go stale quickly. This is why CrowdStrike emphasizes IOAs (behavioral
# detection) over IOCs alone.
# -----------------------------------------------------------------------------

IOC_DATABASE: list[IOCEntry] = [

    # IP used in Scenario A (ransomware payload download)
    IOCEntry(
        ioc_id="IOC-001",
        indicator_type="ip",
        value="185.220.101.42",
        threat_actor="WIZARD SPIDER",
        confidence=95,
        first_seen="2025-11-15",
        description="Known Wizard Spider C2 infrastructure used to deliver Conti ransomware variants"
    ),

    # File hash of the ransomware payload from Scenario A
    IOCEntry(
        ioc_id="IOC-002",
        indicator_type="hash",
        value="e99a18c428cb38d5f260853678922e03",
        threat_actor="WIZARD SPIDER",
        confidence=99,
        first_seen="2026-01-20",
        description="MD5 hash of ransomware payload that encrypts files with .locked extension"
    ),

    # Domain used for C2 beaconing in Scenario C
    IOCEntry(
        ioc_id="IOC-003",
        indicator_type="domain",
        value="update.systemcheck-cdn.com",
        threat_actor="COZY BEAR",
        confidence=88,
        first_seen="2025-09-03",
        description="Domain used for DNS tunneling C2 communication, registered via privacy proxy"
    ),

    # IP used for data exfiltration in Scenario C
    IOCEntry(
        ioc_id="IOC-004",
        indicator_type="ip",
        value="91.234.99.71",
        threat_actor="COZY BEAR",
        confidence=92,
        first_seen="2025-10-17",
        description="Exfiltration server masquerading as cloud storage service (secure-cloudfiles.com)"
    ),

    # A dormant IOC not tied to our current scenarios -- shows breadth
    IOCEntry(
        ioc_id="IOC-005",
        indicator_type="hash",
        value="d41d8cd98f00b204e9800998ecf8427e",
        threat_actor="WICKED PANDA",
        confidence=75,
        first_seen="2025-06-22",
        description="SHA256 of ShadowPad backdoor variant used in supply chain attacks"
    ),

    # Mimikatz hash (Scenario B tool)
    IOCEntry(
        ioc_id="IOC-006",
        indicator_type="hash",
        value="a]3c2f0b5e7d4f8a1b9c6e2d5f8a4b7c",
        threat_actor="SCATTERED SPIDER",
        confidence=100,
        first_seen="2024-03-10",
        description="Known Mimikatz binary hash -- credential theft tool used by multiple threat actors"
    ),
]


# -----------------------------------------------------------------------------
# 4. IOA PATTERNS
#
# Indicators of Attack -- behavioral patterns that detect attacks in progress.
# These are PROACTIVE: they catch threats based on what the attacker DOES,
# not what specific tools they use.
#
# This is CrowdStrike's core innovation. An attacker can change their IP,
# recompile their malware with a new hash, and register a new domain -- but
# the behavioral sequence (e.g., "Word spawns shell, shell downloads payload,
# payload encrypts files") remains the same.
# -----------------------------------------------------------------------------

IOA_PATTERNS: list[IOAPattern] = [

    # Detects the Scenario A ransomware chain: Office app -> shell -> download -> encrypt
    IOAPattern(
        pattern_id="IOA-001",
        name="Office Application Spawning Shell with Download",
        description=(
            "An Office application (Word, Excel, etc.) spawned a command shell, "
            "which then executed PowerShell or another scripting engine to download "
            "content from an external source. This is a classic macro malware chain."
        ),
        sequence=[
            TelemetryType.PROCESS_EXECUTION,   # Office spawns shell
            TelemetryType.PROCESS_EXECUTION,   # Shell spawns PowerShell
            TelemetryType.NETWORK_CONNECTION,   # PowerShell downloads payload
            TelemetryType.FILE_WRITE,           # Payload written to disk
        ],
        mitre_tactics=["Execution", "Command and Control"],
        severity=Severity.CRITICAL,
        false_positive_rate=0.02  # 2% -- very reliable pattern
    ),

    # Detects Scenario B credential theft: remote login -> credential dumping
    IOAPattern(
        pattern_id="IOA-002",
        name="Remote Authentication Followed by Credential Access",
        description=(
            "A remote interactive login was followed by execution of a known "
            "credential dumping tool that accessed LSASS process memory. "
            "This pattern indicates an attacker is harvesting credentials "
            "to expand their access within the network."
        ),
        sequence=[
            TelemetryType.AUTHENTICATION,       # Remote login
            TelemetryType.PROCESS_EXECUTION,     # Credential tool launched
            TelemetryType.PROCESS_EXECUTION,     # LSASS memory access
        ],
        mitre_tactics=["Lateral Movement", "Credential Access"],
        severity=Severity.CRITICAL,
        false_positive_rate=0.01  # 1% -- very high confidence
    ),

    # Detects Scenario C DNS tunneling: periodic DNS with data exfiltration
    IOAPattern(
        pattern_id="IOA-003",
        name="Periodic DNS Beaconing with Large Data Transfer",
        description=(
            "Regular-interval DNS queries to an external domain (consistent with "
            "C2 beaconing) followed by a large outbound data transfer. The regular "
            "timing interval is a key indicator -- legitimate DNS queries are not "
            "this precisely timed."
        ),
        sequence=[
            TelemetryType.DNS_QUERY,             # C2 beacon
            TelemetryType.FILE_WRITE,            # Data staging
            TelemetryType.NETWORK_CONNECTION,     # Data exfiltration
            TelemetryType.DNS_QUERY,             # Continued beaconing
        ],
        mitre_tactics=["Command and Control", "Exfiltration"],
        severity=Severity.HIGH,
        false_positive_rate=0.05  # 5% -- some legitimate apps beacon similarly
    ),

    # General persistence detection pattern
    IOAPattern(
        pattern_id="IOA-004",
        name="Process Creating Registry Run Key Persistence",
        description=(
            "A newly-created process (not part of standard OS or known software) "
            "added itself to a Registry Run key for automatic startup persistence. "
            "This is one of the most common malware persistence mechanisms."
        ),
        sequence=[
            TelemetryType.FILE_WRITE,            # New binary dropped
            TelemetryType.PROCESS_EXECUTION,     # Binary executes
            TelemetryType.REGISTRY_MODIFICATION,  # Run key modified
        ],
        mitre_tactics=["Persistence", "Defense Evasion"],
        severity=Severity.HIGH,
        false_positive_rate=0.10  # 10% -- some legitimate installers do this
    ),

    # Account creation by non-standard process
    IOAPattern(
        pattern_id="IOA-005",
        name="Suspicious Account Creation via Command Line",
        description=(
            "A new user account with administrative privileges was created via "
            "command-line tools (net.exe, dsadd) rather than through standard "
            "IT provisioning workflows. This often indicates an attacker creating "
            "a backdoor account for persistent access."
        ),
        sequence=[
            TelemetryType.AUTHENTICATION,        # Attacker authenticates
            TelemetryType.PROCESS_EXECUTION,     # net.exe or dsadd
        ],
        mitre_tactics=["Persistence", "Privilege Escalation"],
        severity=Severity.HIGH,
        false_positive_rate=0.08  # 8% -- IT admins occasionally do this legitimately
    ),
]


# -----------------------------------------------------------------------------
# 5. THREAT ACTORS
#
# Named adversary groups tracked by CrowdStrike Intelligence. Each group
# has a distinctive profile: their country of origin, motivation, preferred
# tactics, and known infrastructure (IOCs).
#
# CrowdStrike's naming convention uses animals tied to nation-states:
#   BEAR = Russia, PANDA = China, KITTEN = Iran,
#   CHOLLIMA = North Korea, SPIDER = Cybercriminal (non-state)
# -----------------------------------------------------------------------------

THREAT_ACTORS: list[ThreatActor] = [

    ThreatActor(
        actor_id="TA-001",
        name="WIZARD SPIDER",
        origin="Eastern Europe (Cybercriminal)",
        motivation="Financial gain",
        known_tactics=[
            "Phishing with malicious Office documents",
            "Ransomware deployment (Conti, Ryuk)",
            "Double extortion (encrypt + threaten to leak data)",
            "Supply chain compromise"
        ],
        associated_iocs=["IOC-001", "IOC-002"],
        description=(
            "WIZARD SPIDER is a sophisticated cybercriminal group responsible for "
            "the Conti and Ryuk ransomware families. They target large enterprises "
            "and have caused billions of dollars in damages. Known for their "
            "organized, business-like operations with dedicated development, "
            "negotiation, and money-laundering teams."
        )
    ),

    ThreatActor(
        actor_id="TA-002",
        name="COZY BEAR",
        origin="Russia (State-sponsored)",
        motivation="Espionage, intelligence collection",
        known_tactics=[
            "Spear-phishing with custom malware",
            "DNS tunneling for C2 communication",
            "Supply chain attacks (e.g., SolarWinds)",
            "Targeting government and think tanks",
            "Long-term persistent access"
        ],
        associated_iocs=["IOC-003", "IOC-004"],
        description=(
            "COZY BEAR (also known as APT29) is a Russian state-sponsored threat "
            "actor associated with Russia's SVR (Foreign Intelligence Service). "
            "They were behind the SolarWinds supply chain attack in 2020, which "
            "compromised thousands of organizations including US government agencies. "
            "Known for stealth and patience -- they maintain access for months or years."
        )
    ),

    ThreatActor(
        actor_id="TA-003",
        name="SCATTERED SPIDER",
        origin="International (Cybercriminal)",
        motivation="Financial gain, extortion",
        known_tactics=[
            "Social engineering and vishing (voice phishing)",
            "SIM swapping to bypass MFA",
            "Identity-based attacks",
            "Targeting IT help desks",
            "Credential theft and abuse"
        ],
        associated_iocs=["IOC-006"],
        description=(
            "SCATTERED SPIDER is a loosely organized cybercriminal group known "
            "for sophisticated social engineering attacks. They famously targeted "
            "major casino and hospitality companies in 2023. They specialize in "
            "calling IT help desks and convincing them to reset MFA, then using "
            "stolen credentials to access corporate systems."
        )
    ),

    ThreatActor(
        actor_id="TA-004",
        name="WICKED PANDA",
        origin="China (State-sponsored)",
        motivation="Espionage, intellectual property theft",
        known_tactics=[
            "Supply chain compromise",
            "Custom backdoors (ShadowPad, Winnti)",
            "Targeting technology and manufacturing sectors",
            "Living-off-the-land techniques",
            "Long-duration campaigns"
        ],
        associated_iocs=["IOC-005"],
        description=(
            "WICKED PANDA (also known as APT41) is a Chinese state-sponsored group "
            "that conducts both espionage and financially-motivated attacks. They are "
            "known for supply chain compromises using the ShadowPad backdoor and for "
            "targeting intellectual property in the technology, healthcare, and "
            "manufacturing sectors."
        )
    ),

    ThreatActor(
        actor_id="TA-005",
        name="FANCY BEAR",
        origin="Russia (State-sponsored, GRU)",
        motivation="Espionage, disruption, influence operations",
        known_tactics=[
            "Spear-phishing campaigns",
            "Zero-day exploit development",
            "Targeting political organizations",
            "Destructive malware (NotPetya)",
            "Olympic Games disruption"
        ],
        associated_iocs=[],
        description=(
            "FANCY BEAR (also known as APT28) is a Russian military intelligence (GRU) "
            "threat actor. They were responsible for the 2016 DNC hack, the NotPetya "
            "destructive attack, and disruptions at the Olympic Games. Known for "
            "developing custom zero-day exploits and aggressive, high-profile operations."
        )
    ),
]


# -----------------------------------------------------------------------------
# 6. THREAT GRAPH
#
# The Threat Graph connects all entities in our security model through
# relationships. This is a simplified version of CrowdStrike's Threat Graph,
# which processes trillions of events to build a connected picture of threats.
#
# By traversing edges, an analyst (or AI agent) can answer questions like:
# - "What other endpoints did this attacker compromise?"
# - "What's the full kill chain from initial access to impact?"
# - "Which threat actor is behind this IOC?"
#
# Edge types:
#   executed_on     -> A process ran on an endpoint
#   spawned         -> One process created another
#   connected_to    -> A process made a network connection
#   wrote_file      -> A process created/modified a file
#   authenticated   -> A login occurred from one endpoint to another
#   associated_with -> An IOC is linked to a threat actor
#   triggered       -> Telemetry events triggered an alert
#   matches_pattern -> Alert activity matches an IOA pattern
# -----------------------------------------------------------------------------

THREAT_GRAPH: list[ThreatGraphEdge] = [

    # === Scenario A edges: Ransomware attack chain on WS-042 ===

    # Word document spawned the initial command shell
    ThreatGraphEdge(
        source="PROCESS:WINWORD.EXE",
        target="PROCESS:cmd.exe",
        relationship="spawned",
        metadata={"endpoint": "WS-042", "alert": "ALT-001"}
    ),
    # cmd.exe spawned PowerShell
    ThreatGraphEdge(
        source="PROCESS:cmd.exe",
        target="PROCESS:powershell.exe",
        relationship="spawned",
        metadata={"endpoint": "WS-042", "alert": "ALT-001"}
    ),
    # PowerShell ran on the endpoint
    ThreatGraphEdge(
        source="PROCESS:powershell.exe",
        target="ENDPOINT:WS-042",
        relationship="executed_on",
        metadata={"user": "jsmith"}
    ),
    # PowerShell connected to the C2 server
    ThreatGraphEdge(
        source="PROCESS:powershell.exe",
        target="IP:185.220.101.42",
        relationship="connected_to",
        metadata={"port": 443, "protocol": "HTTPS"}
    ),
    # PowerShell dropped the ransomware payload
    ThreatGraphEdge(
        source="PROCESS:powershell.exe",
        target="FILE:svchost_update.exe",
        relationship="wrote_file",
        metadata={"path": "C:\\Users\\jsmith\\AppData\\Local\\Temp\\svchost_update.exe"}
    ),
    # The C2 IP is linked to WIZARD SPIDER
    ThreatGraphEdge(
        source="IP:185.220.101.42",
        target="ACTOR:WIZARD SPIDER",
        relationship="associated_with",
        metadata={"confidence": 95}
    ),
    # The file hash is also linked to WIZARD SPIDER
    ThreatGraphEdge(
        source="FILE:svchost_update.exe",
        target="ACTOR:WIZARD SPIDER",
        relationship="associated_with",
        metadata={"hash": "e99a18c428cb38d5f260853678922e03", "confidence": 99}
    ),
    # Alert was triggered by this chain
    ThreatGraphEdge(
        source="ALERT:ALT-001",
        target="ENDPOINT:WS-042",
        relationship="triggered",
        metadata={"severity": "critical"}
    ),
    # The attack matches the macro malware IOA pattern
    ThreatGraphEdge(
        source="ALERT:ALT-001",
        target="IOA:IOA-001",
        relationship="matches_pattern",
        metadata={"pattern": "Office Application Spawning Shell with Download"}
    ),

    # === Scenario B edges: Lateral movement from WS-042 -> DC01 -> FILE01 ===

    # Attacker moved from WS-042 to the domain controller
    ThreatGraphEdge(
        source="ENDPOINT:WS-042",
        target="ENDPOINT:SVR-DC01",
        relationship="authenticated",
        metadata={"user": "admin_jsmith", "method": "remote_interactive"}
    ),
    # Mimikatz ran on the domain controller
    ThreatGraphEdge(
        source="PROCESS:mimikatz.exe",
        target="ENDPOINT:SVR-DC01",
        relationship="executed_on",
        metadata={"user": "admin_jsmith", "alert": "ALT-002"}
    ),
    # Mimikatz accessed LSASS to steal credentials
    ThreatGraphEdge(
        source="PROCESS:mimikatz.exe",
        target="PROCESS:lsass.exe",
        relationship="accessed_memory",
        metadata={"credentials_extracted": 12}
    ),
    # Attacker moved from DC01 to the file server
    ThreatGraphEdge(
        source="ENDPOINT:SVR-DC01",
        target="ENDPOINT:SVR-FILE01",
        relationship="authenticated",
        metadata={"user": "domain_admin", "method": "remote_interactive"}
    ),
    # Alert for credential theft
    ThreatGraphEdge(
        source="ALERT:ALT-002",
        target="ENDPOINT:SVR-DC01",
        relationship="triggered",
        metadata={"severity": "critical"}
    ),
    # Matches the credential theft IOA
    ThreatGraphEdge(
        source="ALERT:ALT-002",
        target="IOA:IOA-002",
        relationship="matches_pattern",
        metadata={"pattern": "Remote Authentication Followed by Credential Access"}
    ),
    # Lateral movement alert
    ThreatGraphEdge(
        source="ALERT:ALT-003",
        target="ENDPOINT:SVR-FILE01",
        relationship="triggered",
        metadata={"severity": "high"}
    ),

    # === Scenario C edges: C2 beaconing and data exfiltration from WS-107 ===

    # Malware beacons to C2 domain via DNS
    ThreatGraphEdge(
        source="ENDPOINT:WS-107",
        target="DOMAIN:update.systemcheck-cdn.com",
        relationship="connected_to",
        metadata={"method": "dns_tunneling", "interval": "300s"}
    ),
    # The C2 domain is linked to COZY BEAR
    ThreatGraphEdge(
        source="DOMAIN:update.systemcheck-cdn.com",
        target="ACTOR:COZY BEAR",
        relationship="associated_with",
        metadata={"confidence": 88}
    ),
    # Data was exfiltrated to attacker's server
    ThreatGraphEdge(
        source="ENDPOINT:WS-107",
        target="IP:91.234.99.71",
        relationship="connected_to",
        metadata={"bytes_exfiltrated": 52428800, "protocol": "HTTPS"}
    ),
    # The exfiltration IP is linked to COZY BEAR
    ThreatGraphEdge(
        source="IP:91.234.99.71",
        target="ACTOR:COZY BEAR",
        relationship="associated_with",
        metadata={"confidence": 92}
    ),
    # C2/exfiltration alert
    ThreatGraphEdge(
        source="ALERT:ALT-004",
        target="ENDPOINT:WS-107",
        relationship="triggered",
        metadata={"severity": "high"}
    ),
    # Matches the DNS beaconing IOA
    ThreatGraphEdge(
        source="ALERT:ALT-004",
        target="IOA:IOA-003",
        relationship="matches_pattern",
        metadata={"pattern": "Periodic DNS Beaconing with Large Data Transfer"}
    ),
]


# =============================================================================
# HELPER FUNCTIONS
#
# Convenience functions for looking up data by ID. These will be used by
# the agent's tools in tools.py to query our simulated data.
# =============================================================================

def get_event_by_id(event_id: str) -> Optional[TelemetryEvent]:
    """Look up a telemetry event by its ID (e.g., 'TEL-001')."""
    for event in TELEMETRY_EVENTS:
        if event.event_id == event_id:
            return event
    return None


def get_alert_by_id(alert_id: str) -> Optional[SecurityAlert]:
    """Look up a security alert by its ID (e.g., 'ALT-001')."""
    for alert in SECURITY_ALERTS:
        if alert.alert_id == alert_id:
            return alert
    return None


def get_ioc_by_value(value: str) -> Optional[IOCEntry]:
    """Look up an IOC by its indicator value (IP, hash, or domain)."""
    for ioc in IOC_DATABASE:
        if ioc.value == value:
            return ioc
    return None


def get_ioc_by_id(ioc_id: str) -> Optional[IOCEntry]:
    """Look up an IOC by its ID (e.g., 'IOC-001')."""
    for ioc in IOC_DATABASE:
        if ioc.ioc_id == ioc_id:
            return ioc
    return None


def get_actor_by_name(name: str) -> Optional[ThreatActor]:
    """Look up a threat actor by name (e.g., 'WIZARD SPIDER')."""
    for actor in THREAT_ACTORS:
        if actor.name.upper() == name.upper():
            return actor
    return None


def get_actor_by_id(actor_id: str) -> Optional[ThreatActor]:
    """Look up a threat actor by ID (e.g., 'TA-001')."""
    for actor in THREAT_ACTORS:
        if actor.actor_id == actor_id:
            return actor
    return None


def get_graph_edges(entity: str) -> list[ThreatGraphEdge]:
    """
    Find all threat graph edges connected to a given entity.
    Entity format: "TYPE:VALUE" (e.g., "ENDPOINT:WS-042", "ACTOR:COZY BEAR")
    Returns edges where the entity appears as either source or target.
    """
    return [
        edge for edge in THREAT_GRAPH
        if edge.source == entity or edge.target == entity
    ]


def get_alerts_by_endpoint(endpoint_id: str) -> list[SecurityAlert]:
    """Get all alerts for a specific endpoint (e.g., 'WS-042')."""
    return [
        alert for alert in SECURITY_ALERTS
        if alert.endpoint_id == endpoint_id
    ]


def get_events_by_endpoint(endpoint_id: str) -> list[TelemetryEvent]:
    """Get all telemetry events for a specific endpoint."""
    return [
        event for event in TELEMETRY_EVENTS
        if event.endpoint_id == endpoint_id
    ]
