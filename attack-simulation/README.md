# Attack simulation

Everything here was run inside an isolated lab against machines I own. Do not run these against systems you do not have permission to test.

Each command is a harmless action that produces the same log pattern a real attack would, so the detection rules can be validated.

## 1. Brute force (Rule 1, T1110)

From Kali Linux, against SSH on the Windows Server:

```bash
hydra -l basemrizk -P passwords.txt -t 1 -W 3 -f ssh://192.168.1.133
```

- Run 1: 8 password attempts, used while building the rule (below the threshold).
- Run 2: 11 password attempts, crosses the threshold of 10 and fires the alert.
- Both runs ended with 0 valid passwords. Each failure is logged as Event ID 4625.

`passwords.txt` is a plain wordlist, one password per line (8 entries for run 1, 11 for run 2). Create your own with any wrong passwords.

## 2. Suspicious parent -> child process (Rule 2, T1047)

WMI starts the process, so the new `cmd.exe` is parented by `WmiPrvSE.exe`:

```cmd
wmic process call create "cmd.exe /c whoami"
```

## 3. Encoded PowerShell (Rule 3, T1059.001)

The Base64 payload decodes to `whoami` (UTF-16LE). Harmless, but identical in shape to a real encoded payload:

```cmd
powershell.exe -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA
```

To generate your own:

```powershell
[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("whoami"))
```

## 4. New user privilege escalation (Rule 4, T1136.002 + T1098.007)

Run from an elevated prompt. Use a throwaway password and delete the account afterwards.

```cmd
net user LabPrivilegeTest <lab-password> /add
net localgroup Administrators LabPrivilegeTest /add
```

A second variant: create a user in Active Directory Users and Computers and add it to Administrators through the GUI. It raised the same alert.

Cleanup:

```cmd
net localgroup Administrators LabPrivilegeTest /delete
net user LabPrivilegeTest /delete
```
