# Incident Report: Local account added to the Administrators group

| | |
|---|---|
| **Host** | DESKTOP-8PQODMR |
| **Date** | 10 December 2026 (lab simulation) |
| **Analyst** | Moses Kazei |
| **Severity** | High |
| **MITRE ATT&CK** | T1136.001 Create Account: Local Account; T1098 Account Manipulation |

## Summary

At 20:55:54 UTC, user `labuser` added a newly created local account
(`labtest2`, SID `...-1003`) to the local Administrators group (Security Event
ID 4732). Creating an account and promoting it to administrator within
minutes is a common way for an attacker to keep privileged access.

## Timeline (UTC, 10 December 2026)

| Time | Event |
|---|---|
| ~20:55 | `net user labtest2 ... /add` (Security 4720) |
| 20:55:54 | `net localgroup administrators labtest2 /add` (Security 4732) |
| later | `labtest2` removed with `net user labtest2 /delete` |

## Evidence

- Windows Security Event ID 4732, `Group_Name = Administrators`
- Actor: `labuser` (SID `...-1001`)
- Member SID: `S-1-5-21-274776819-1180200363-1213374628-1003`
- For local accounts the 4732 event identifies the member by **SID**, and the
  member's account name field shows `-`. I matched `...-1003` to the 4720
  event for `labtest2` created in the same minute. SIDs are issued in
  sequence: 1001 `labuser`, 1002 `labtest1`, 1003 `labtest2`.

## Assessment

High severity: the new account has full control of the machine. The pairing of
account creation (4720) and group addition (4732) within minutes is more
suspicious than either event on its own.

## Response actions (production)

1. Confirm with the owner or a change ticket whether the change was approved.
2. Disable and remove the account and review any activity by its SID.
3. Investigate how the creating session was used and whether it was hijacked.

## Detection

Splunk alert **T1098 Account added to Administrators**:

```spl
index=windows source="WinEventLog:Security" EventCode=4732 Group_Name="Administrators"
| eval who=mvindex(Account_Name,0), member_sid=mvindex(Security_ID,1)
| table _time host who member_sid Group_Name
```

## Tuning notes

Legitimate admin changes also trigger 4732, so production tuning would
exclude approved administrators and provisioning activity.

## Cleanup

`labtest2` deleted. A second delete returned "The user name could not be
found", confirming removal.
