# Incident Report: Brute-force style failed logons against one account

| | |
|---|---|
| **Host** | DESKTOP-8PQODMR |
| **Date** | 10 December 2026 (lab simulation) |
| **Analyst** | Moses Kazei |
| **Severity** | Medium |
| **MITRE ATT&CK** | T1110.001 Brute Force: Password Guessing |

## Summary

Eight failed network logons (Logon Type 3) were recorded for the
non-existent account `fakeuser` from source `127.0.0.1` within one minute
(Security Event ID 4625). One account with repeated failures from a single
source is a brute-force pattern (password guessing). Many different accounts
with a few attempts each would instead suggest password spraying.

## Timeline

About 20:23-20:24 UTC on 10 December 2026: eight `net use \\127.0.0.1\IPC$
/user:fakeuser WrongPass1..8` attempts, each failing with system error 1326.

## Evidence

- Windows Security Event ID 4625, `index=windows`
- `count=8`, `accounts_tried=1`, `Logon_Type=3`, source `127.0.0.1`
- A 4625 event contains two account fields (the reporting subject, shown as
  `-`, and the account that failed), so Splunk lists two `Account_Name`
  values per event. The failed account is the last value.
- Sysmon recorded the eight `net use` commands (Event ID 1).

![Splunk results: eight failed logons for fakeuser](../screenshots/failed-logons.png)

## Assessment

The source is the host itself, so in production this points to a local
process or a tool run from the host. An external source address would
suggest an attack against an exposed service such as SMB or RDP. The test
used a non-existent username so it could not lock out a real account.

## Response actions (production)

1. Identify the source and what process started the logons.
2. Check whether any attempt succeeded (Event 4624) after the failures.
3. Block or isolate the source and review the targeted account.

## Detection

Splunk alert **T1110 Failed logon burst** (5 or more failures per source per
minute):

```spl
index=windows source="WinEventLog:Security" EventCode=4625
| bin _time span=1m
| eval target=mvindex(Account_Name,-1)
| stats count dc(target) as accounts_tried values(target) as targets by _time Source_Network_Address Logon_Type
| where count>=5
```

Useful companion search, failures followed by a success from the same source:

```spl
index=windows source="WinEventLog:Security" (EventCode=4625 OR EventCode=4624)
| stats count(eval(EventCode=4625)) as failures count(eval(EventCode=4624)) as successes by Source_Network_Address
| where failures>=5 AND successes>0
```

## Tuning notes

Failed logons also happen legitimately (mistyped passwords, expired service
credentials), so the rule uses a count threshold per minute and groups by
source and logon type. Production thresholds should be set from a baseline.

## Cleanup

No persistent changes were made.
