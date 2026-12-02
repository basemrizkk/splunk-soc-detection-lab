# Splunk SOC Detection Lab
 
A hands-on blue team lab: collect Active Directory and Sysmon logs into Splunk, write four detection rules mapped to MITRE ATT&CK, trigger each one with a safe simulated attack, and monitor everything from a SOC dashboard.
 
![SOC Overview dashboard](screenshots/03-dashboard/soc-overview-dashboard.png)
 
## Lab architecture
 
The lab follows the path an alert takes in a real SOC: something happens on a Windows domain controller, Windows and Sysmon record it, a forwarder ships the logs to a SIEM, and a saved search turns matching events into an alert an analyst can see. An attacker machine and a set of simulated attacks generate the activity, so every stage can be tested end to end.
 
### Infrastructure
 
```mermaid
flowchart LR
    subgraph ATK["Attacker"]
        K["Kali Linux<br/>Hydra"]
    end
 
    subgraph TGT["Target: PCD22.admin.local, 192.168.1.133<br/>Windows Server 2022, domain controller"]
        L["SSH logon attempts"]
        L2["Local activity as Administrator:<br/>wmic, PowerShell, net user, AD Users and Computers"]
        AD["Active Directory<br/>audit policy set by GPO"]
        SEC["Windows Security log"]
        SYS["Sysmon"]
        SYSLOG["Sysmon/Operational log"]
        UF["Splunk Universal Forwarder"]
        L --> SEC
        L2 --> SEC
        L2 --> SYS
        AD --> SEC
        SYS --> SYSLOG
        SEC --> UF
        SYSLOG --> UF
    end
 
    subgraph SIEM["Splunk Enterprise"]
        IDX[("index win_server")]
        RULES["4 detection rules<br/>saved as alerts"]
        DASH["SOC Overview dashboard"]
        IDX --> RULES
        IDX --> DASH
    end
 
    K -->|"password guessing, port 22"| L
    UF -->|"forwarded events"| IDX
```
 
| Component | Role in the lab |
|---|---|
| Kali Linux | Attacker machine. Runs Hydra against SSH on the target to produce failed logons. |
| Windows Server 2022 (`PCD22.admin.local`, 192.168.1.133) | Domain controller for `admin.local`. Hosts Active Directory and Sysmon, and is where the local test activity happens. |
| Group Policy (Advanced Audit Policy) | Makes Windows write account, group and logon events to the Security log. |
| Sysmon | Records process creation with full command line and parent process, which the Security log does not provide. |
| Splunk Universal Forwarder | Reads both logs on the server and sends them to Splunk. |
| Splunk Enterprise | Stores events in index `win_server`, runs the four detection rules as saved alerts, and renders the dashboard. |
 
| Log | Splunk source | Captures | Used by |
|---|---|---|---|
| Windows Security | `WinEventLog:Security` | logons (4624, 4625), user creation (4720), group changes (4728, 4732) | Rules 1 and 4, dashboard |
| Sysmon | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | process creation (Event ID 1) with `Image`, `CommandLine`, `ParentImage` | Rules 2 and 3 |
 
### Attack scenarios
 
Four scenarios were run, one per detection rule. Each follows the same chain: action, log evidence, detection rule, alert.
 
```mermaid
flowchart LR
    S1["Scenario 1<br/>SSH brute force<br/>Hydra from Kali"] --> E1["Security 4625<br/>failed logons"]
    S2["Scenario 2<br/>WMI spawns cmd.exe<br/>wmic process call create"] --> E2["Sysmon EID 1<br/>parent WmiPrvSE.exe, child cmd.exe"]
    S3["Scenario 3<br/>Encoded PowerShell<br/>-EncodedCommand"] --> E3["Sysmon EID 1<br/>powershell.exe with encoded command"]
    S4["Scenario 4<br/>New account added to Administrators<br/>net commands and AD GUI"] --> E4["Security 4720 then 4732<br/>same account SID"]
 
    E1 --> F["Splunk Universal Forwarder<br/>to index win_server"]
    E2 --> F
    E3 --> F
    E4 --> F
 
    F --> R1["Rule 1<br/>over 10 failures in 3 min"]
    F --> R2["Rule 2<br/>suspicious parent to child"]
    F --> R3["Rule 3<br/>encoded PowerShell"]
    F --> R4["Rule 4<br/>create then admin within 30 min"]
 
    R1 --> A["Triggered Alerts<br/>and SOC Overview dashboard"]
    R2 --> A
    R3 --> A
    R4 --> A
```
 
| # | Scenario | What was done | Run from | ATT&CK | Evidence logged | Outcome |
|---|---|---|---|---|---|---|
| 0 | Baseline AD activity (not an attack) | Created a test user and the SOC Group in the SOC OU, then added the user to the group | AD Users and Computers on the server | n/a | Security 4720, 4728 | Both events found in Splunk with fields parsed, which proved log collection works |
| 1 | SSH brute force | Hydra against one account over SSH. Run 1 used 8 passwords (below the threshold, used to build the rule). Run 2 used 11 passwords | Kali Linux, to 192.168.1.133 port 22 | T1110 | Security 4625 for every failed attempt | Run 2 crossed the threshold and Rule 1 fired at 23:56:23, severity High |
| 2 | WMI spawns a shell | `wmic process call create "cmd.exe /c whoami"`, so `cmd.exe` is parented by `WmiPrvSE.exe` | Elevated command prompt on the server | T1047 | Sysmon EID 1 | Rule 2 fired at 07:50:25, severity Critical |
| 3 | Encoded PowerShell | `powershell.exe -NoProfile -EncodedCommand ...`, a Base64 payload that decodes to `whoami` | Elevated command prompt on the server | T1059.001 | Sysmon EID 1 with the full command line | Rule 3 fired at 08:11:11, severity Critical |
| 4a | New admin via command line | `net user` to create `LabPrivilegeTest`, then `net localgroup Administrators` to add it | Elevated command prompt on the server | T1136.002, T1098.007 | Security 4720 then 4732 | Correlation search returned the account with a 12 second gap between creation and promotion |
| 4b | New admin via GUI | Added `ThreatActor` to Administrators in AD Users and Computers | AD Users and Computers on the server | T1098.007 | Security 4732 | Rule 4 fired at 10:58:40, severity Critical |
 
Commands for every scenario are in [`attack-simulation/`](attack-simulation). Times are EET.
 
Earlier labs covered Windows Event Logs, Apache web server logs and suspicious web request detection, so they are not repeated here.
 
## Phases
 
### Phase 1: Log collection and integration
- Enabled Advanced Audit Policy for Account Logon, Account Management, DS Access and Logon/Logoff, then applied it with `gpupdate /force` ([details](configs/audit-policy.md)).
- Created a test user and a global security group in a dedicated SOC OU to generate events 4720 and 4728.
- Verified the same events end to end: Event Viewer on the domain controller, then Splunk.
- Onboarded Sysmon logs (10,000+ events in 24 hours) and extracted fields such as `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `Hashes`, `IntegrityLevel` and `User`, so rules can filter on them.
Screenshots: [`screenshots/01-log-collection`](screenshots/01-log-collection)
 
### Phase 2: Detection rules
 
| # | Rule | MITRE ATT&CK | Log source | Fires when | Severity |
|---|---|---|---|---|---|
| 1 | Multiple Failed Login Attempts | T1110 Brute Force | Security 4625 | more than 10 failures in 3 minutes | High |
| 2 | Suspicious Parent Child Process Execution | T1047 WMI | Sysmon EID 1 | an Office app, browser or WMI host spawns a shell or script engine | Critical |
| 3 | Suspicious Encoded PowerShell Execution | T1059.001 PowerShell | Sysmon EID 1 | PowerShell runs with an encoded command | Critical |
| 4 | New User Privilege Escalation | T1136.002 + T1098.007 | Security 4720 + 4732 | a new account joins Administrators within 30 minutes | Critical |
 
Search queries live in [`detections/`](detections). Test commands live in [`attack-simulation/`](attack-simulation).
 
**Rule 1 - brute force.** Hydra guessed passwords for one account over SSH. The first run (8 attempts) was used to build the rule. The second run (11 attempts) crossed the threshold and fired the alert. The alert is throttled for 3 minutes so a single attack does not flood the queue.
 
**Rule 2 - suspicious parent to child.** Office apps, browsers and the WMI host have no business launching a shell. `wmic process call create "cmd.exe /c whoami"` makes `WmiPrvSE.exe` the parent of `cmd.exe`, which is exactly the pattern the rule matches.
 
**Rule 3 - encoded PowerShell.** Matches `powershell.exe` started with `-enc`, `-EncodedCommand` or `-e`, and excludes the Splunk forwarder's own scripts to avoid false positives. The test payload decodes to `whoami`.
 
**Rule 4 - new user privilege escalation.** Events 4720 and 4732 are normalised to a single account SID, merged with `stats`, and kept only when the group is Administrators (`S-1-5-32-544`) and the gap is 1800 seconds or less. In the lab, `LabPrivilegeTest` was promoted 12 seconds after creation. The alert is throttled by `AccountSID` for 30 minutes, so one new admin raises one alert.
 
### Phase 3: Dashboard
A single SOC Overview screen with failed logins, successful logins, account lockouts, detection rules fired, login activity over time, and logon types. A time range input and an index input filter every panel. See [`dashboard/`](dashboard).
 
## Results
 
Every rule was triggered on purpose and the alert was seen firing.
 
| Alert | Technique | Severity | Fired (EET) |
|---|---|---|---|
| Multiple Failed Login Attempts | T1110 | High | 2026-10-31 23:56:23 |
| Suspicious Parent Child Process Execution | T1047 | Critical | 2026-11-01 07:50:25 |
| Suspicious Encoded PowerShell Execution | T1059.001 | Critical | 2026-11-01 08:11:11 |
| New User Privilege Escalation | T1136.002, T1098.007 | Critical | 2026-11-01 10:58:40 |
 
Dashboard over the last 24 hours: 264 failed logins, 4,487 successful logins, 0 lockouts, 88 detection rules fired.
 
## What I learned
 
- **Audit policy first.** No 4720 or 4732 reaches Splunk until Account Management auditing is turned on.
- **Context beats keywords.** The same `cmd.exe` is normal or malicious depending on its parent process.
- **Correlate, then tune.** Pairing two events inside a time window and throttling keeps alerts few and useful.
## Repository structure
 
```
splunk-soc-detection-lab/
├── README.md
├── detections/            Splunk searches for the four rules (.spl)
├── attack-simulation/     commands used to trigger each rule
├── configs/               audit policy summary and reference inputs.conf
├── dashboard/             dashboard description and panel searches
├── screenshots/           evidence, grouped by phase
└── docs/                  full lab write-up (PDF)
```
 
## Tools
 
Windows Server 2022, Active Directory, Group Policy, Sysmon, Splunk Enterprise, Splunk Universal Forwarder, Kali Linux, Hydra, MITRE ATT&CK.
 
## Disclaimer
 
All testing was performed in an isolated lab environment on systems I own, for defensive learning only.
 
