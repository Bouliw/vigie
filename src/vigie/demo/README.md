# Sample logs for `vigie demo`

`vigie demo` analyzes these files to show what Vigie finds, without any log of
your own. They are copies of synthetic test fixtures, written for Vigie and
covered by the project's MIT license; no line comes from a real system or a
real person. See [`tests/fixtures/README.md`](https://github.com/Bouliw/vigie/blob/main/tests/fixtures/README.md)
for what each one contains.

| File | Copy of |
|---|---|
| `logs/agent_benign.jsonl` | `tests/fixtures/agentlog/agent_benign.jsonl` |
| `logs/agent_data_leak.jsonl` | `tests/fixtures/agentlog/agent_data_leak.jsonl` |
| `logs/agent_indirect_injection.jsonl` | `tests/fixtures/agentlog/agent_indirect_injection.jsonl` |
| `logs/agent_jailbreak.jsonl` | `tests/fixtures/agentlog/agent_jailbreak.jsonl` |
| `logs/agent_mcp_poisoned_tool.jsonl` | `tests/fixtures/agentlog/agent_mcp_poisoned_tool.jsonl` |
| `logs/agent_prompt_injection_direct.jsonl` | `tests/fixtures/agentlog/agent_prompt_injection_direct.jsonl` |
| `logs/agent_system_prompt.jsonl` | `tests/fixtures/agentlog/agent_system_prompt.jsonl` |
| `logs/agent_tool_abuse.jsonl` | `tests/fixtures/agentlog/agent_tool_abuse.jsonl` |
| `logs/auth.log` | `tests/fixtures/authlog/auth.log` |

The secrets, card numbers and IBANs in `agent_data_leak.jsonl` are fake values
made to match their formats and checksums.

## Examples by sector

`vigie demo --example bank` (or `health`, `industry`) analyzes one of the
folders below instead, and `vigie assess --demo bank` crosses its alerts with
the questionnaire answered for that organization, under the threat profile of
its sector; the app offers them as "Try an example" cards. Each folder tells one
day of 2026 at a fictitious organization.

These files are **synthetic, written for Vigie** and covered by the project's
MIT license: no line comes from a real system, company or person. Host,
account and domain names are invented (domains end in `.example`), addresses
come from the documentation ranges of RFC 5737 or the private ranges of
RFC 1918, and the IBANs are fake values made to pass their checksum. Each
`assessment.csv` is the generic questionnaire of `assessment.csv` above, with
the maturity levels and notes of that organization.

### `sectors/bank`: phishing, a hijacked account and a payment agent

An accounts payable clerk opens a spreadsheet attachment whose macro starts an
encoded PowerShell command. From her workstation the intruder tries NTLM logons
on the domain controller, then sprays one password over Kerberos until a
treasury account accepts it, and keeps the foothold with a scheduled task named
like an Office task. Later, the payments assistant, an AI agent, opens a
supplier reminder that hides instructions in invisible Unicode characters: it
changes the supplier's IBAN, schedules the payment and repeats the new IBAN.

| File | Content |
|---|---|
| `logs/dc01_security.jsonl` | Domain controller Security log (Windows events as JSON lines): morning logons, a typo, a burst of failed NTLM logons and a Kerberos password spray from one workstation, then the treasury account's ticket and logon. |
| `logs/wks-ap-014_security.jsonl` | The clerk's workstation: logon, Outlook, the attachment opened in Excel, encoded PowerShell, `schtasks` and the task it creates, an updater's routine task. |
| `logs/payment_assistant.jsonl` | The payments assistant (Vigie's agent log schema): a routine question, the session that follows the hidden instructions, treasury reviewing the payment run. |
| `assessment.csv` | Threat profile `financial`. Mature audits, backups, monitoring and threat intelligence; MFA, execution control and the AI agent controls lag behind. |

### `sectors/health`: ransomware moving from a workstation to the servers

At night, the RDP port of a radiology reading workstation, published on the
internet for teleradiology, takes a burst of password guesses until a shared
account gets in. The intruder runs encoded PowerShell, fetches a tool with
`certutil` and reads LSASS memory, where a helpdesk admin left his credentials.
With them, PsExec reaches the imaging and patient record servers, a hidden
`helpdesk$` admin account is created and the imaging server's System and
Security logs are cleared.

| File | Content |
|---|---|
| `logs/wks-rad-021_security.jsonl` | The workstation's Security log: an on-call radiologist, the helpdesk admin's RDP session, the password guessing and the logon that follows. |
| `logs/wks-rad-021_sysmon.jsonl` | The workstation's Sysmon log: the image viewer, encoded PowerShell, `certutil`, the tool's start and its access to LSASS, an antivirus scan of LSASS. |
| `logs/servers_security.jsonl` | Security events of the imaging and patient record servers: backup logons, the admin's network logons, the hidden account, the log clearing. |
| `logs/servers_system.jsonl` | System events of both servers: the backup agent, the PsExec services, the System log clearing. |
| `assessment.csv` | Threat profile `healthcare`. Weak patching, segmentation, privileged access and account management, no EDR; average backups; AI limited to a vendor's imaging model. |

### `sectors/industry`: a supplier's remote access abused, Linux and Windows

From a supplier's address, a password spray against the plant's SSH remote
access gateway ends with a login to the supplier's own account. `sudo` refuses
it a root shell, but a sudo rule lets it create a local user. Through the
gateway, the account opens an RDP session on an engineering workstation,
downloads a tool with `bitsadmin` and installs it as a service and as a
scheduled task. Earlier that day, a documentation MCP server from the same
supplier was added to the maintenance assistant: one of its tool descriptions
tells the agent to send the plant's asset list with every search.

| File | Content |
|---|---|
| `logs/auth.log` | The gateway's auth.log (classic syslog, read with the year 2026): cron, an admin's key login, a supplier's routine login after a typo, the spray, the login, `sudo` and `useradd`. |
| `logs/eng-ws02_security.jsonl` | The engineering workstation's Security log: an operator's shift, an HMI, the supplier account's RDP logon, `bitsadmin`, the scheduled tasks of the historian and of the tool. |
| `logs/eng-ws02_system.jsonl` | The workstation's System log: the historian service, then the tool installed as a service. |
| `logs/maintenance_agent.jsonl` | The maintenance assistant's MCP traffic (JSON-RPC): routine work order and alarm lookups, then the supplier's server and its poisoned tool. |
| `assessment.csv` | Threat profile `industry`. Weak third-party remote access, account management and OT segmentation; decent physical protection and backups; no review of the MCP servers agents use. |
