# Splunk SOC Detection Lab

A hands-on blue team lab: collect Active Directory and Sysmon logs into Splunk, write four detection rules mapped to MITRE ATT&CK, trigger each one with a safe simulated attack, and monitor everything from a SOC dashboard.

![SOC Overview dashboard](screenshots/03-dashboard/soc-overview-dashboard.png)

## Lab architecture

```mermaid
flowchart LR
    A["Attacker<br/>Kali Linux<br/>Hydra, wmic, PowerShell, net user"] -->|SSH attempts and local commands| B["Target<br/>Windows Server 2022<br/>PCD22.admin.local<br/>Active Directory, Sysmon, Splunk UF"]
    B -->|forwarded logs<br/>index win_server| C["SIEM<br/>Splunk Enterprise"]
    C --> D["4 detection rules<br/>saved as alerts"]
    C --> E["SOC Overview dashboard"]
```

| Role | System | Notes |
|---|---|---|
| Attacker | Kali Linux | Hydra for password guessing, built-in Windows commands for the other tests |
| Target | Windows Server 2022 | Domain `admin.local`, Active Directory, Sysmon, Splunk Universal Forwarder |
| SIEM | Splunk Enterprise | Index `win_server`, Security log and Sysmon/Operational |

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
