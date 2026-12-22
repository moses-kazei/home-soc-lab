# Home SOC Detection Lab

A self-built security operations lab for practising detection engineering and
incident investigation. I simulate attacker techniques on an isolated Windows
endpoint, collect the telemetry in Splunk, write detections mapped to
MITRE ATT&CK, and document each investigation as an incident report.

**Author:** Moses Kazei  |  **Background:** 2 years IT support, CompTIA CySA+

---

## Architecture

```
 Home network
        |
   [ Proxmox VE host ]  mini PC, i5-7400T, 24 GB RAM, 128 GB SSD
        |
        |  isolated virtual network (vmbr1, no physical uplink)
        |
   +----+-----------------------+
   |                            |
 [ win-endpoint ]          [ splunk-siem ]
 Windows 11 Enterprise     Ubuntu 24.04 + Splunk Enterprise
 Sysmon (SwiftOnSecurity   receiving port 9997
   config)                 index: windows
 Splunk Universal          host firewall (ufw)
   Forwarder
 Atomic Red Team
```

- The Windows endpoint is connected only to the isolated lab network. The
  Splunk VM also has a home-network interface for its web page.

![Proxmox host running both lab VMs](screenshots/proxmox.png)
- Windows events, Sysmon, and PowerShell Script Block Logging are forwarded
  to Splunk, so evidence survives even if logs are cleared locally.

## Tools

| Purpose | Tool |
|---|---|
| Hypervisor | Proxmox VE |
| SIEM | Splunk Enterprise |
| Endpoint telemetry | Sysmon (SwiftOnSecurity config), Windows Security log, PowerShell Operational log |
| Log shipping | Splunk Universal Forwarder |
| Attack simulation | Atomic Red Team |
| Framework | MITRE ATT&CK |

## Detections

Each detection was tested against a simulated technique, confirmed in Splunk,
saved as a scheduled alert, and written up as an incident report.

| ATT&CK ID | Technique | Data source | Key event |
|---|---|---|---|
| T1087.001 | Local account discovery (net user, net localgroup, cmdkey /list) | Sysmon | Event ID 1 |
| T1059.001 | Encoded PowerShell command | Sysmon + PowerShell | Event IDs 1, 4104 |
| T1053.005 | Scheduled task created | Windows Security | Event ID 4698 |
| T1547.001 | Registry Run key persistence | Sysmon | Event ID 13 |
| T1136.001 | New local account created | Windows Security | Event ID 4720 |
| T1098 | Account added to Administrators | Windows Security | Event ID 4732 |
| T1110.001 | Failed logon burst (brute force) | Windows Security | Event ID 4625 |
| T1070.001 | Security event log cleared | Windows Security | Event ID 1102 |

![The eight scheduled alerts in Splunk](screenshots/alerts.png)

### Example detection: encoded PowerShell (T1059.001)

```spl
index=windows source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "<EventID>1</EventID>"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)</Data>"
| rex field=_raw "<Data Name='ParentImage'>(?<ParentImage>[^<]+)</Data>"
| rex field=_raw "<Data Name='User'>(?<User>[^<]+)</Data>"
| search Image="*\\powershell.exe" (CommandLine="*-EncodedCommand*" OR CommandLine="*-enc *")
| table _time host User ParentImage CommandLine
```

Sysmon shows *that* an encoded command ran; PowerShell Script Block Logging
(Event ID 4104) shows the decoded script text.

## Incident reports

One report per technique, each with summary, timeline, evidence, ATT&CK
mapping, assessment, response actions, detection logic, and tuning notes.

- `reports/T1087.001-account-discovery.md`
- `reports/T1059.001-encoded-powershell.md`
- `reports/T1053.005-scheduled-task.md`
- `reports/T1110-failed-logons.md`
- `reports/T1136.001-new-local-account.md`
- `reports/T1098-admin-group.md`
- `reports/T1547.001-run-key.md`
- `reports/T1070.001-log-cleared.md`

## Lessons learned

- **Tuning a false positive.** My first account-discovery rule matched any
  burst of `net.exe`, including `net use` from a failed-logon test. I
  narrowed it to `net user`, `net localgroup`, `net group` and
  `cmdkey /list`, then re-tested against both the true positives and the
  noise.
- **Know your baseline.** The Splunk forwarder's own processes
  (`splunk-powershell.exe`, `splunk-regmon.exe`) appear in Sysmon. Matching the
  exact image name keeps them out of PowerShell detections.
- **Audit policy matters.** Scheduled task creation (4698) only appeared after
  enabling the "Other Object Access Events" audit subcategory.
- **Logging settings apply to new sessions.** PowerShell Script Block Logging
  captured commands only in PowerShell windows opened after it was enabled.
- **Central logging defeats log clearing.** After `wevtutil cl Security`, the
  clearing event (1102) and all earlier events were still in Splunk.
- **Capacity planning.** A thin-provisioned storage pool filled to 100%,
  pausing both VMs. I recovered by removing old snapshots, restarting
  cleanly, and verifying index integrity, then reduced snapshot use and
  planned a larger SSD.

- **Verify isolation, don't assume it.** A temporary home-network card was
  still attached to the Windows endpoint during the first round of tests. I
  removed it, then confirmed logs still reached Splunk over the isolated
  network.

## Skills demonstrated

SIEM search (SPL), Windows event log analysis, Sysmon, MITRE ATT&CK mapping,
detection engineering and tuning, alert creation, incident write-ups,
virtualisation (Proxmox), network segmentation and host firewalling,
troubleshooting under pressure.

## Roadmap

- Active Directory domain controller and Kerberos attack detections
- Kali Linux as an attacker VM
- Wazuh or Microsoft Sentinel as a second detection platform
- Vulnerability scanning (Nessus Essentials)
- Phishing analysis write-ups

## Safety note

All simulations are performed on VMs I own. The endpoint now sits on an
isolated virtual network with no route to other devices. Test accounts, scheduled tasks and registry
entries were removed after each exercise.
