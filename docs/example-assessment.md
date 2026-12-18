# Sample organization (demo)

84 of 84 controls answered, on a 0-5 scale. Made with Vigie 0.9.0 on 2026-12-18 09:00 UTC.

## Trace

- Vigie 0.9.0, MITRE ATT&CK 19.2, MITRE ATLAS 2026.10
- Rule: strongest counter-measure: as hard as its most mature assessed mitigation
- Questionnaire: assessment.csv, SHA-256 `73b11a643b55d9fadbde5cd7b4c4251452323f4c1a8dc5bf75c8503082ad46da`
- Detection rules: `53 rules, c18f05464ab44aa6f14874c27b0cea1cb13c3a2b4c54b976778c3db723e46920`
- Results fingerprint: `a5418d08f944283f6ed6ab0ca675a0dcc4da4d45a9b4618875f477f71ede7325` (the same inputs and rule always give it; the date is not part of it)

## MITRE ATT&CK 19.2 (Enterprise)

Exposure index: 41/100. Facilitated: 16, No prevention possible: 61, Partly hindered: 110, Hindered: 35, No control in place: 0, Not assessed: 0.

Nothing blocks the easiest path.

| Stage | Easiest technique | Status | Also hindered by your controls |
|---|---|---|---|
| Reconnaissance | T1595 Active Scanning | Facilitated | T1598 (partly hindered), T1593 (partly hindered), T1590 (partly hindered) |
| Resource Development | T1588 Obtain Capabilities | No prevention possible | - |
| Initial Access | T1200 Hardware Additions | Facilitated | T1566 (hindered), T1078 (hindered), T1133 (hindered), T1199 (hindered) |
| Execution | T1129 Shared Modules | Facilitated | T1059 (hindered), T1072 (hindered), T1106 (partly hindered), T1204 (partly hindered) |
| Persistence | T1653 Power Settings | Facilitated | T1547 (hindered), T1078 (hindered), T1133 (hindered), T1136 (hindered) |
| Privilege Escalation | T1134 Access Token Manipulation | Partly hindered | T1547 (hindered), T1078 (hindered), T1098 (hindered), T1053 (partly hindered) |
| Stealth | T1220 XSL Script Processing | Facilitated | T1027 (hindered), T1036 (hindered), T1564 (hindered), T1078 (hindered) |
| Defense Impairment | T1222 File and Directory Permissions Modification | Facilitated | T1556 (hindered), T1599 (hindered), T1601 (hindered), T1553 (partly hindered) |
| Credential Access | T1606 Forge Web Credentials | Partly hindered | T1003 (hindered), T1555 (hindered), T1552 (hindered), T1110 (hindered) |
| Discovery | T1482 Domain Trust Discovery | Facilitated | T1040 (hindered), T1201 (hindered), T1087 (partly hindered), T1135 (partly hindered) |
| Lateral Movement | T1534 Internal Spearphishing | No prevention possible | T1021 (hindered), T1550 (hindered), T1080 (hindered), T1072 (hindered) |
| Collection | T1005 Data from Local System | Facilitated | T1114 (hindered), T1213 (hindered), T1530 (hindered), T1056 (partly hindered) |
| Command and Control | T1665 Hide Infrastructure | No prevention possible | T1105 (partly hindered), T1071 (partly hindered), T1573 (partly hindered), T1090 (partly hindered) |
| Exfiltration | T1052 Exfiltration Over Physical Medium | Facilitated | T1041 (partly hindered), T1567 (partly hindered), T1048 (partly hindered), T1020 (partly hindered) |
| Impact | T1529 System Shutdown/Reboot | No prevention possible | T1485 (hindered), T1486 (partly hindered), T1490 (partly hindered), T1657 (partly hindered) |

### Why, stage by stage (MITRE ATT&CK)

**Reconnaissance: T1595 Active Scanning**, facilitated. max(1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- M1042 Disable or Remove Feature or Program (MITRE), level 1:
  - M1042 Disable or Remove Feature or Program, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1598 Phishing for Information (partly hindered), T1593 Search Open Websites/Domains (partly hindered), T1590 Gather Victim Network Information (partly hindered)

**Resource Development: T1588 Obtain Capabilities**, no prevention possible. MITRE lists no preventive mitigation: no level, only detection counts.

**Initial Access: T1200 Hardware Additions**, facilitated. max(1, 1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- M1034 Limit Hardware Installation (MITRE), level 1:
  - M1034 Limit Hardware Installation, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- M1035 Limit Access to Resource Over Network (MITRE), level 1:
  - M1035 Limit Access to Resource Over Network, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1566 Phishing (hindered), T1078 Valid Accounts (hindered), T1133 External Remote Services (hindered), T1199 Trusted Relationship (hindered)

**Execution: T1129 Shared Modules**, facilitated. max(1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- M1038 Execution Prevention (MITRE), level 1:
  - M1038 Execution Prevention, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1059 Command and Scripting Interpreter (hindered), T1072 Software Deployment Tools (hindered), T1106 Native API (partly hindered), T1204 User Execution (partly hindered)

**Persistence: T1653 Power Settings**, facilitated. max(1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- M1047 Audit (MITRE), level 1:
  - M1047 Audit, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1547 Boot or Logon Autostart Execution (hindered), T1078 Valid Accounts (hindered), T1133 External Remote Services (hindered), T1136 Create Account (hindered)

**Privilege Escalation: T1134 Access Token Manipulation**, partly hindered. max(2, 1) = 2 on 0-5, 40%: between 40% and 80% of the scale, so partly hindered.
- M1018 User Account Management (MITRE), level 2:
  - M1018 User Account Management, rated 2 = 2; link given in the questionnaire, validated, 100% confidence
- M1026 Privileged Account Management (MITRE), level 1:
  - M1026 Privileged Account Management, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1547 Boot or Logon Autostart Execution (hindered), T1078 Valid Accounts (hindered), T1098 Account Manipulation (hindered), T1053 Scheduled Task/Job (partly hindered)

**Stealth: T1220 XSL Script Processing**, facilitated. max(1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- M1038 Execution Prevention (MITRE), level 1:
  - M1038 Execution Prevention, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1027 Obfuscated Files or Information (hindered), T1036 Masquerading (hindered), T1564 Hide Artifacts (hindered), T1078 Valid Accounts (hindered)

**Defense Impairment: T1222 File and Directory Permissions Modification**, facilitated. max(1, 1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- M1022 Restrict File and Directory Permissions (MITRE), level 1:
  - M1022 Restrict File and Directory Permissions, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- M1026 Privileged Account Management (MITRE), level 1:
  - M1026 Privileged Account Management, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1556 Modify Authentication Process (hindered), T1599 Network Boundary Bridging (hindered), T1601 Modify System Image (hindered), T1553 Subvert Trust Controls (partly hindered)

**Credential Access: T1606 Forge Web Credentials**, partly hindered. max(2, 2, 1, 1) = 2 on 0-5, 40%: between 40% and 80% of the scale, so partly hindered.
- M1018 User Account Management (MITRE), level 2:
  - M1018 User Account Management, rated 2 = 2; link given in the questionnaire, validated, 100% confidence
- M1026 Privileged Account Management (MITRE), level 1:
  - M1026 Privileged Account Management, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- M1047 Audit (MITRE), level 1:
  - M1047 Audit, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- M1054 Software Configuration (MITRE), level 2:
  - M1054 Software Configuration, rated 2 = 2; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1003 OS Credential Dumping (hindered), T1555 Credentials from Password Stores (hindered), T1552 Unsecured Credentials (hindered), T1110 Brute Force (hindered)

**Discovery: T1482 Domain Trust Discovery**, facilitated. max(1, 1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- M1030 Network Segmentation (MITRE), level 1:
  - M1030 Network Segmentation, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- M1047 Audit (MITRE), level 1:
  - M1047 Audit, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1040 Network Sniffing (hindered), T1201 Password Policy Discovery (hindered), T1087 Account Discovery (partly hindered), T1135 Network Share Discovery (partly hindered)

**Lateral Movement: T1534 Internal Spearphishing**, no prevention possible. MITRE lists no preventive mitigation: no level, only detection counts.
- Your controls hinder at this stage: T1021 Remote Services (hindered), T1550 Use Alternate Authentication Material (hindered), T1080 Taint Shared Content (hindered), T1072 Software Deployment Tools (hindered)

**Collection: T1005 Data from Local System**, facilitated. max(1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- M1057 Data Loss Prevention (MITRE), level 1:
  - M1057 Data Loss Prevention, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1114 Email Collection (hindered), T1213 Data from Information Repositories (hindered), T1530 Data from Cloud Storage (hindered), T1056 Input Capture (partly hindered)

**Command and Control: T1665 Hide Infrastructure**, no prevention possible. MITRE lists no preventive mitigation: no level, only detection counts.
- Your controls hinder at this stage: T1105 Ingress Tool Transfer (partly hindered), T1071 Application Layer Protocol (partly hindered), T1573 Encrypted Channel (partly hindered), T1090 Proxy (partly hindered)

**Exfiltration: T1052 Exfiltration Over Physical Medium**, facilitated. max(1, 1, 1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- M1034 Limit Hardware Installation (MITRE), level 1:
  - M1034 Limit Hardware Installation, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- M1042 Disable or Remove Feature or Program (MITRE), level 1:
  - M1042 Disable or Remove Feature or Program, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- M1057 Data Loss Prevention (MITRE), level 1:
  - M1057 Data Loss Prevention, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: T1041 Exfiltration Over C2 Channel (partly hindered), T1567 Exfiltration Over Web Service (partly hindered), T1048 Exfiltration Over Alternative Protocol (partly hindered), T1020 Automated Exfiltration (partly hindered)

**Impact: T1529 System Shutdown/Reboot**, no prevention possible. MITRE lists no preventive mitigation: no level, only detection counts.
- Your controls hinder at this stage: T1485 Data Destruction (hindered), T1486 Data Encrypted for Impact (partly hindered), T1490 Inhibit System Recovery (partly hindered), T1657 Financial Theft (partly hindered)

## MITRE ATLAS 2026.10 (AI systems)

Exposure index: 72/100. Facilitated: 48, No prevention possible: 25, Partly hindered: 56, Hindered: 0, No control in place: 0, Not assessed: 0.

Nothing blocks the easiest path.

| Stage | Easiest technique | Status | Also hindered by your controls |
|---|---|---|---|
| Reconnaissance | AML.T0000 Search Open Technical Databases | Facilitated | AML.T0006 (partly hindered), AML.T0116 (partly hindered) |
| Resource Development | AML.T0008 Acquire Infrastructure | Facilitated | AML.T0021 (partly hindered), AML.T0005 (partly hindered), AML.T0016 (partly hindered) |
| AI Attack Adaptation | AML.T0117 Autonomous Attack-Path Adaptation | Facilitated | AML.T0042 (partly hindered), AML.T0102 (partly hindered), AML.T0005 (partly hindered), AML.T0043 (partly hindered) |
| Initial Access | AML.T0049 Exploit Public-Facing Application | Facilitated | AML.T0012 (partly hindered), AML.T0052 (partly hindered), AML.T0078 (partly hindered) |
| AI Model Access | AML.T0041 Physical Environment Access | Facilitated | AML.T0040 (partly hindered), AML.T0044 (partly hindered) |
| Execution | AML.T0050 Command and Scripting Interpreter | Facilitated | AML.T0011 (partly hindered), AML.T0053 (partly hindered), AML.T0051 (partly hindered), AML.T0100 (partly hindered) |
| Persistence | AML.T0093 Prompt Infiltration via Public-Facing Application | Facilitated | AML.T0020 (partly hindered), AML.T0070 (partly hindered), AML.T0018 (partly hindered), AML.T0080 (partly hindered) |
| Privilege Escalation | AML.T0105 Escape to Host | No prevention possible | AML.T0012 (partly hindered), AML.T0054 (partly hindered), AML.T0053 (partly hindered) |
| Defense Evasion | AML.T0081 Modify AI Agent Configuration | Facilitated | AML.T0054 (partly hindered), AML.T0068 (partly hindered), AML.T0067 (partly hindered), AML.T0094 (partly hindered) |
| Credential Access | AML.T0098 AI Agent Tool Credential Harvesting | Facilitated | AML.T0082 (partly hindered) |
| Discovery | AML.T0133 Discover AI Agent Runtime Capabilities | Facilitated | AML.T0063 (partly hindered), AML.T0007 (partly hindered), AML.T0013 (partly hindered), AML.T0062 (partly hindered) |
| Lateral Movement | AML.T0122 Exploitation of Remote Services | Facilitated | AML.T0012 (partly hindered), AML.T0052 (partly hindered), AML.T0053 (partly hindered), AML.T0091 (partly hindered) |
| Collection | AML.T0135 Outputs from AI Models | Facilitated | AML.T0035 (partly hindered), AML.T0126 (partly hindered) |
| Command and Control | AML.T0072 Cyber Communication Channel | Facilitated | AML.T0096 (partly hindered), AML.T0120 (partly hindered), AML.T0108 (partly hindered) |
| Exfiltration | AML.T0136 Exfiltration via AI User Interface | No prevention possible | AML.T0025 (partly hindered), AML.T0086 (partly hindered), AML.T0024 (partly hindered), AML.T0077 (partly hindered) |
| Impact | AML.T0031 Erode AI Model Integrity | Facilitated | AML.T0048 (partly hindered), AML.T0101 (partly hindered), AML.T0130 (partly hindered), AML.T0029 (partly hindered) |

### Why, stage by stage (MITRE ATLAS)

**Reconnaissance: AML.T0000 Search Open Technical Databases**, facilitated. max(1, 0) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- AML.M0000 Limit Public Release of Information (MITRE), level 1:
  - AML.M0000 Limit Public Release of Information, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- AML.M0039 AI Honeypots (MITRE), level 0:
  - AML.M0039 AI Honeypots, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0006 Active Scanning (partly hindered), AML.T0116 Autonomous Reconnaissance (partly hindered)

**Resource Development: AML.T0008 Acquire Infrastructure**, facilitated. max(0) = 0 on 0-5, 0%: below 40% of the scale, so facilitated.
- AML.M0043 AI Agent External Resource Lifecycle Management (MITRE), level 0:
  - AML.M0043 AI Agent External Resource Lifecycle Management, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0021 Establish Accounts (partly hindered), AML.T0005 Replicate AI Model Behavior (partly hindered), AML.T0016 Obtain Capabilities (partly hindered)

**AI Attack Adaptation: AML.T0117 Autonomous Attack-Path Adaptation**, facilitated. max(0, 0, 0) = 0 on 0-5, 0%: below 40% of the scale, so facilitated.
- AML.M0037 AI Agent Authority Expansion Controls (MITRE), level 0:
  - AML.M0037 AI Agent Authority Expansion Controls, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- AML.M0038 AI Agent Scope Drift Detection (MITRE), level 0:
  - AML.M0038 AI Agent Scope Drift Detection, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- AML.M0039 AI Honeypots (MITRE), level 0:
  - AML.M0039 AI Honeypots, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0042 Verify Attack (partly hindered), AML.T0102 Generate Malicious Commands (partly hindered), AML.T0005 Replicate AI Model Behavior (partly hindered), AML.T0043 Craft Adversarial Data (partly hindered)

**Initial Access: AML.T0049 Exploit Public-Facing Application**, facilitated. max(0) = 0 on 0-5, 0%: below 40% of the scale, so facilitated.
- AML.M0039 AI Honeypots (MITRE), level 0:
  - AML.M0039 AI Honeypots, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0012 Valid Accounts (partly hindered), AML.T0052 Phishing (partly hindered), AML.T0078 Drive-by Compromise (partly hindered)

**AI Model Access: AML.T0041 Physical Environment Access**, facilitated. max(0) = 0 on 0-5, 0%: below 40% of the scale, so facilitated.
- AML.M0009 Predictive AI Multi-Sensor Fusion (MITRE), level 0:
  - AML.M0009 Predictive AI Multi-Sensor Fusion, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0040 AI Model Inference API Access (partly hindered), AML.T0044 Full AI Model Access (partly hindered)

**Execution: AML.T0050 Command and Scripting Interpreter**, facilitated. max(1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- AML.M0011 Restrict Library Loading (MITRE), level 1:
  - AML.M0011 Restrict Library Loading, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0011 User Execution (partly hindered), AML.T0053 AI Agent Tool Invocation (partly hindered), AML.T0051 LLM Prompt Injection (partly hindered), AML.T0100 AI Agent Clickbait (partly hindered)

**Persistence: AML.T0093 Prompt Infiltration via Public-Facing Application**, facilitated. max(0) = 0 on 0-5, 0%: below 40% of the scale, so facilitated.
- AML.M0039 AI Honeypots (MITRE), level 0:
  - AML.M0039 AI Honeypots, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0020 Training Data Poisoning (partly hindered), AML.T0070 RAG Poisoning (partly hindered), AML.T0018 Manipulate AI Model (partly hindered), AML.T0080 AI Agent Context Poisoning (partly hindered)

**Privilege Escalation: AML.T0105 Escape to Host**, no prevention possible. MITRE lists no preventive mitigation: no level, only detection counts.
- Your controls hinder at this stage: AML.T0012 Valid Accounts (partly hindered), AML.T0054 LLM Jailbreak (partly hindered), AML.T0053 AI Agent Tool Invocation (partly hindered)

**Defense Evasion: AML.T0081 Modify AI Agent Configuration**, facilitated. max(0) = 0 on 0-5, 0%: below 40% of the scale, so facilitated.
- AML.M0035 AI Red Team (MITRE), level 0:
  - AML.M0035 AI Red Team, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0054 LLM Jailbreak (partly hindered), AML.T0068 LLM Prompt Obfuscation (partly hindered), AML.T0067 LLM Trusted Output Components Manipulation (partly hindered), AML.T0094 Delay Execution of LLM Instructions (partly hindered)

**Credential Access: AML.T0098 AI Agent Tool Credential Harvesting**, facilitated. max(1) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- AML.M0032 Segmentation of AI Agent Components (MITRE), level 1:
  - AML.M0032 Segmentation of AI Agent Components, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0082 RAG Credential Harvesting (partly hindered)

**Discovery: AML.T0133 Discover AI Agent Runtime Capabilities**, facilitated. max(0) = 0 on 0-5, 0%: below 40% of the scale, so facilitated.
- AML.M0039 AI Honeypots (MITRE), level 0:
  - AML.M0039 AI Honeypots, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0063 Discover AI Model Outputs (partly hindered), AML.T0007 Discover AI Artifacts (partly hindered), AML.T0013 Discover AI Model Ontology (partly hindered), AML.T0062 Discover LLM Hallucinations (partly hindered)

**Lateral Movement: AML.T0122 Exploitation of Remote Services**, facilitated. max(1, 1, 0) = 1 on 0-5, 20%: below 40% of the scale, so facilitated.
- AML.M0000 Limit Public Release of Information (MITRE), level 1:
  - AML.M0000 Limit Public Release of Information, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- AML.M0016 Vulnerability Scanning (MITRE), level 1:
  - AML.M0016 Vulnerability Scanning, rated 1 = 1; link given in the questionnaire, validated, 100% confidence
- AML.M0039 AI Honeypots (MITRE), level 0:
  - AML.M0039 AI Honeypots, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0012 Valid Accounts (partly hindered), AML.T0052 Phishing (partly hindered), AML.T0053 AI Agent Tool Invocation (partly hindered), AML.T0091 Use Alternate Authentication Material (partly hindered)

**Collection: AML.T0135 Outputs from AI Models**, facilitated. max(0) = 0 on 0-5, 0%: below 40% of the scale, so facilitated.
- AML.M0040 Adaptive AI Response Degradation (MITRE), level 0:
  - AML.M0040 Adaptive AI Response Degradation, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0035 AI Artifact Collection (partly hindered), AML.T0126 Automated Collection (partly hindered)

**Command and Control: AML.T0072 Cyber Communication Channel**, facilitated. max(0) = 0 on 0-5, 0%: below 40% of the scale, so facilitated.
- AML.M0043 AI Agent External Resource Lifecycle Management (MITRE), level 0:
  - AML.M0043 AI Agent External Resource Lifecycle Management, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0096 AI Service API (partly hindered), AML.T0120 AI Artifact Repository (partly hindered), AML.T0108 AI Agent (partly hindered)

**Exfiltration: AML.T0136 Exfiltration via AI User Interface**, no prevention possible. MITRE lists no preventive mitigation: no level, only detection counts.
- Your controls hinder at this stage: AML.T0025 Exfiltration via Cyber Means (partly hindered), AML.T0086 Exfiltration via AI Agent Tool Invocation (partly hindered), AML.T0024 Exfiltration via AI Inference API (partly hindered), AML.T0077 LLM Response Rendering (partly hindered)

**Impact: AML.T0031 Erode AI Model Integrity**, facilitated. max(0, 0, 0, 0) = 0 on 0-5, 0%: below 40% of the scale, so facilitated.
- AML.M0003 Predictive AI Model Hardening (MITRE), level 0:
  - AML.M0003 Predictive AI Model Hardening, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- AML.M0006 Predictive AI Ensembles (MITRE), level 0:
  - AML.M0006 Predictive AI Ensembles, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- AML.M0010 Predictive AI Input Restoration (MITRE), level 0:
  - AML.M0010 Predictive AI Input Restoration, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- AML.M0015 Predictive AI Adversarial Input Detection (MITRE), level 0:
  - AML.M0015 Predictive AI Adversarial Input Detection, rated 0 = 0; link given in the questionnaire, validated, 100% confidence
- Your controls hinder at this stage: AML.T0048 External Harms (partly hindered), AML.T0101 Data Destruction via AI Agent Tool Invocation (partly hindered), AML.T0130 AI Agent Response Biasing (partly hindered), AML.T0029 Denial of AI Service (partly hindered)

## What to raise first

Why this order: each facilitated technique a control would relieve counts its weight (how common it is in real attacks), times 2 on the easiest path, times 3 when seen in the logs, times 0.5 when it only happens before the compromise.

1. **AML.M0039 AI Honeypots**: 0 → 4, stops 9 techniques from being facilitated, 6 on the easiest path (weight 46.25): AML.T0000, AML.T0049, AML.T0084, AML.T0093, AML.T0095, AML.T0117, AML.T0122, AML.T0132, AML.T0133.
2. **AML.M0011 Restrict Library Loading**: 1 → 4, stops 5 techniques from being facilitated, 1 on the easiest path, 1 seen in the logs (weight 44.5): AML.T0050, AML.T0074, AML.T0090, AML.T0119, AML.T0142.
3. **AML.M0032 Segmentation of AI Agent Components**: 1 → 4, stops 5 techniques from being facilitated, 1 on the easiest path, 2 seen in the logs (weight 35.5): AML.T0085, AML.T0098, AML.T0118, AML.T0121, AML.T0143.
4. **M1057 Data Loss Prevention**: 1 → 4, stops 3 techniques from being facilitated, 2 on the easiest path (weight 31.348): T1005, T1025, T1052.
5. **M1047 Audit**: 1 → 4, stops 5 techniques from being facilitated, 2 on the easiest path (weight 29.592): T1482, T1560, T1612, T1653, T1671.
6. **AML.M0043 AI Agent External Resource Lifecycle Management**: 0 → 4, stops 6 techniques from being facilitated, 2 on the easiest path (weight 28): AML.T0008, AML.T0072, AML.T0079, AML.T0121, AML.T0125, AML.T0127.
7. **AML.M0000 Limit Public Release of Information**: 1 → 4, stops 9 techniques from being facilitated, 2 on the easiest path (weight 25): AML.T0000, AML.T0001, AML.T0002, AML.T0003, AML.T0004, AML.T0064, AML.T0084, AML.T0095, AML.T0122.
8. **M1038 Execution Prevention**: 1 → 4, stops 4 techniques from being facilitated, 2 on the easiest path (weight 21.692): T1129, T1216, T1220, T1674.
9. **AML.M0016 Vulnerability Scanning**: 1 → 4, stops 6 techniques from being facilitated, 1 on the easiest path (weight 20.25): AML.T0106, AML.T0107, AML.T0115, AML.T0119, AML.T0122, AML.T0128.
10. **AML.M0035 AI Red Team**: 0 → 4, stops 4 techniques from being facilitated, 1 on the easiest path (weight 18.5): AML.T0010, AML.T0015, AML.T0017, AML.T0081.
11. **M1026 Privileged Account Management**: 1 → 4, stops 3 techniques from being facilitated, 1 on the easiest path (weight 16.038): T1222, T1612, T1651.
12. **M1042 Disable or Remove Feature or Program**: 1 → 4, stops 3 techniques from being facilitated, 2 on the easiest path (weight 15.322): T1052, T1595, T1671.

## Seen in the logs and left open

- AML.T0085 Data from AI Services: 3 alerts, facilitated
- AML.T0136 Exfiltration via AI User Interface: 3 alerts, no prevention possible
- AML.T0055 Unsecured Credentials: 2 alerts, no prevention possible
- AML.T0050 Command and Scripting Interpreter: 1 alert, facilitated
- AML.T0098 AI Agent Tool Credential Harvesting: 1 alert, facilitated

## Neither prevented nor detected

144 techniques left open (facilitated, or with no preventive control) that the 53 detection rules shipped with Vigie do not detect, most common first:

- T1082 System Information Discovery: no prevention possible
- T1083 File and Directory Discovery: no prevention possible
- T1140 Deobfuscate/Decode Files or Information: no prevention possible
- T1057 Process Discovery: no prevention possible
- T1016 System Network Configuration Discovery: no prevention possible
- T1033 System Owner/User Discovery: no prevention possible
- T1518 Software Discovery: no prevention possible
- T1113 Screen Capture: no prevention possible
- T1560 Archive Collected Data: facilitated
- T1074 Data Staged: no prevention possible
- T1497 Virtualization/Sandbox Evasion: no prevention possible
- T1588 Obtain Capabilities: no prevention possible
- T1012 Query Registry: no prevention possible
- T1018 Remote System Discovery: no prevention possible
- T1680 Local Storage Discovery: no prevention possible
- T1124 System Time Discovery: no prevention possible
- T1049 System Network Connections Discovery: no prevention possible
- T1583 Acquire Infrastructure: no prevention possible
- T1069 Permission Groups Discovery: no prevention possible
- T1480 Execution Guardrails: no prevention possible
- T1007 System Service Discovery: no prevention possible
- T1614 System Location Discovery: no prevention possible
- T1120 Peripheral Device Discovery: no prevention possible
- T1587 Develop Capabilities: no prevention possible
- T1115 Clipboard Data: no prevention possible
- and 119 more

## What the statuses mean

- **Facilitated**: A control gap leaves the technique without its main counter-measure.
- **No prevention possible**: MITRE lists no preventive mitigation for it (it happens outside the organization, or cannot be stopped by a control): only detection counts.
- **Partly hindered**: Its counter-measures are in place, but not fully.
- **Hindered**: A mature control counters it.
- **No control in place**: MITRE lists mitigations against it, but no control of the questionnaire implements any of them.
- **Not assessed**: None of its mitigations was assessed.

Facilitated means that a control gap leaves a known technique without its main counter-measure, as MITRE maps them; it is not a probability of attack.
