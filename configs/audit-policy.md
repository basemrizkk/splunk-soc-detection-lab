# Active Directory audit policy

Configured in Group Policy Management Editor under
`Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration > Audit Policies`.

All subcategories below are set to **Success and Failure**.

| Category | Subcategory | Events it produces |
|---|---|---|
| Account Logon | Audit Credential Validation | 4776 |
| Account Logon | Audit Kerberos Authentication Service | 4768, 4771 |
| Account Logon | Audit Kerberos Service Ticket Operations | 4769 |
| Account Management | Audit Computer Account Management | computer account events |
| Account Management | Audit Security Group Management | 4728, 4732 |
| Account Management | Audit User Account Management | 4720, 4722, 4724, 4738 |
| DS Access | Audit Directory Service Access | directory object access |
| DS Access | Audit Directory Service Changes | directory object changes |
| Logon/Logoff | Audit Logon | 4624, 4625 |

Apply immediately on the domain controller:

```cmd
gpupdate /force
```

Note: without Account Management auditing, events 4720 and 4732 never reach the Security log, so Rule 4 has nothing to correlate.
