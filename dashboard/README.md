# SOC Overview dashboard

Title: **SOC Overview - Security Events & Alerts** (Phase 3: login activity, suspicious activity, detection rules fired).

Inputs: a time range picker (default last 24 hours) and an index text input (default `*`). Both filter every panel.

| Panel | Result in the lab |
|---|---|
| Failed Logins | 264 |
| Successful Logins | 4,487 |
| Account Lockouts | 0 |
| Detection Rules Fired | 88 |
| Successful vs Failed Logins | line chart over time |
| Successful Logons by Type | pie chart (Network, Interactive, Service, Unlock, Other) |
| Top Source IPs (Failed Logins) | bar chart |
| Top Targeted Accounts | bar chart |

![SOC Overview](../screenshots/03-dashboard/soc-overview-dashboard.png)

## Panel searches

Example searches for each panel.

```spl
# Failed logins
index=$index$ EventCode=4625 | stats count

# Successful logins
index=$index$ EventCode=4624 | stats count

# Account lockouts
index=$index$ EventCode=4740 | stats count

# Detection rules fired (Splunk's internal audit of alert actions)
index=_audit action=alert_fired | stats count

# Successful vs failed over time
index=$index$ EventCode IN (4624,4625)
| eval status=if(EventCode=4624,"Success","Failed")
| timechart span=1h count by status

# Successful logons by type
index=$index$ EventCode=4624 | stats count by Logon_Type

# Top source IPs for failed logins
index=$index$ EventCode=4625 | top limit=10 Source_Network_Address

# Top targeted accounts
index=$index$ EventCode=4625 | top limit=10 Account_Name
```

Field names such as `Logon_Type` and `Source_Network_Address` depend on how the Windows add-on extracts them in your environment.
