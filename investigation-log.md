# PKWork Investigation Log

## Case information

- Analyst: Mohsen Keshmiri
- Investigation started: [2026-12-15]
- Workspace: sentinel-lab-main-ws
- Portal time range: Last 30 days
- Incident title: Multi-stage incident involving Privilege escalation on multiple endpoints
- Starting entities: mirage, win11a, report.exe
- Report status: Draft — Part 1

## Session 1 — Endpoint and email pivots

### Environment checks

- [ ] Correct workspace selected
- [ ] Last 30 days selected
- [ ] Incident located by title and graph
- [ ] Starting CrowdStrike alert identified
- [ ] Queries saved in queries/part-1.kql

### Findings

Use event time where available. Use N/A for an observation that is not itself
an event, such as selecting the incident in the portal.

| Evidence ID | Event time         | Source                    | Entity                       | Finding — directly observed                           | Interpretation — not a fact yet                           | Supporting evidence                                           |
| ----------- | ------------------ | ------------------------- | ---------------------------- | ----------------------------------------------------- | --------------------------------------------------------- | ------------------------------------------------------------- |
| P1-E01      | N/A                | Defender incident         | [Entities]                   | [Observed title, graph and alert details]             | Starting point for the investigation                      | Screenshot: evidence/screenshots/part-1-incident-overview.png |
| P1-E02      | [FirstBehavior]    | CrowdStrikeDetections     | mirage / win11a              | [Exact observed detection]                            | [Why it may matter]                                       | Q02/Q03 and endpoint screenshot                               |
| P1-E03      | [Time or N/A]      | Scoped cross-table search | report.exe                   | [Actual rows and table counts]                        | Filename appears in endpoint and email telemetry          | Q05/Q06 and search screenshot                                 |
| P1-E04      | [Email event time] | SEG_MailGuard_CL          | mirage / sender / report.exe | [Observed sender, authentication, verdict and action] | Suspicious delivered email may represent initial delivery | Q07/Q08 and email screenshot                                  |

### Endpoint timeline notes

| Event time      | Filename/process | Tactic           | Technique        | Analyst note             |
| --------------- | ---------------- | ---------------- | ---------------- | ------------------------ |
| [Observed time] | [Observed value] | [Observed value] | [Observed value] | [Careful interpretation] |

### Part 1 homework

#### 1. Attempt to maintain access

[Answer only from specific detections. Identify the mechanism and whether success
is confirmed or still unknown.]

#### 2. Attempt to avoid detection

[Identify the exact activity and explain what successful tampering would allow.]

#### 3. Data gathering or preparation

[Identify the observed collection/staging evidence. State that exfiltration is not
proven unless separate evidence supports it.]

#### 4. Possible attack type or end goal

[Explain the vssadmin/shadow-copy evidence, if present. Distinguish possible
ransomware preparation from confirmed ransomware.]

### Indicators and candidate entities

| Entity        | Type       | Status                          | Reason for inclusion                                                         |
| ------------- | ---------- | ------------------------------- | ---------------------------------------------------------------------------- |
| mirage        | User       | Under investigation             | [Observed reason]                                                            |
| win11a        | Host       | Under investigation             | [Observed reason]                                                            |
| report.exe    | Filename   | Suspicious indicator            | [Observed reason]                                                            |
| pkwork-hr.com | Domain     | Suspicious indicator            | [Observed reason]                                                            |
| 198.51.100.42 | IP address | Indicator requiring correlation | Sender IP in suspicious email; do not attribute solely from this observation |

## End-of-session status

### Investigation status

[Short paragraph: what is currently supported by evidence?]

### Known scope

[List only currently relevant users, hosts, IPs, files and resources. Distinguish
candidate entities from confirmed affected entities.]

### Open questions

- Was persistence successfully established?
- Were credentials successfully obtained or subsequently used?
- Was data collected, staged, or exfiltrated?
- What was the destination and purpose of the outbound connection?
- Why did the email gateway allow the message?
- Is there a hash linking the email attachment and executed file?
- Are additional users or hosts affected?

### Next steps

Continue the same incident into network telemetry. Correlate the endpoint
connection with network logs and determine whether other hosts or users show
related activity.

## Part 1 validated findings

### Query validation

- Q01 returned 29 CrowdStrike rows for mirage.
- Q03 returned 29 deduplicated detections ordered by FirstBehavior.
- Q05 returned 13 report.exe hits.
- Q06 confirmed the distribution: CrowdStrikeDetections 10,
  SEG_MailGuard_CL 2, and MailGuard365_Threats_CL 1.
- Q08 returned four email records associated with mirage: one HR phishing
  message, one additional suspicious message, and two clean messages.

### Working conclusion

Endpoint telemetry records report.exe executing from mirage's Downloads
directory on win11a, followed by registry Run-key persistence activity,
credential-dumping detections, and an outbound command-and-control detection.
Later detections include repeated PowerShell Impair Defenses activity, four
xcopy.exe collection detections, and one vssadmin.exe impact detection.

Email telemetry shows that a message from hr-notifications@pkwork-hr.com to
mirage contained report.exe, failed SPF, DKIM and DMARC, was classified as
Phishing with 92 confidence, and received an Allow action. The message and
endpoint records also contain related file and domain indicators.

Together, these sources support a likely phishing-led intrusion involving
mirage and win11a. The evidence does not yet establish which email the user
opened, whether credentials were successfully obtained or used, whether
persistence was triggered at a later logon, whether data was exfiltrated, or
whether file encryption occurred.

### Currently relevant entities

- User: mirage
- Verified host for initial execution, persistence and initial C2: win11a
- Local IP: 10.0.1.50
- File: C:\Users\mirage\Downloads\report.exe
- Persistence value: UpdateSvc
- Persistence target: C:\Users\mirage\AppData\Local\Temp\svchost_update.exe
- Lookalike domain: pkwork-hr.com
- Sender IP: 198.51.100.42
- Domain requiring further network correlation: update-service-cdn.xyz
- C2 destination recorded by endpoint telemetry: 192.0.2.100:443

### Open questions

- What commands generated the three Impair Defenses detections?
- What sources and destinations appear in the xcopy.exe command lines?
- What operation did vssadmin.exe perform?
- Did the credential-dumping activity target LSASS, and was it successful?
- Were any credentials subsequently used?
- Did the UpdateSvc persistence mechanism execute after a later logon?
- Did any data leave the host?
- Which email, if any, did mirage open?
- Why did the gateway allow the suspicious messages?
- Are all later Q03 detections associated with win11a?
- Are the additional users and hosts in Q05 genuinely in scope?

### Data-quality notes

- The timeline currently uses FirstBehavior exactly as displayed by the portal.
  Its timezone has not been established.
- Q05 exposes other timestamp fields that do not agree with FirstBehavior.
  TimeGenerated, raw behavior timestamps and FirstBehavior must not be mixed
  into one timeline without validation.
- Detection status and disposition must be reviewed. A detection labelled
  false_positive should not automatically be reported as confirmed malicious
  activity.

## Part 1 homework — completed answers

### 1. Did the attacker try to maintain access?

Yes. At 16:50:15, endpoint telemetry recorded reg.exe executing a command
intended to create the UpdateSvc value under mirage's HKCU registry Run key.
The configured target was:

C:\Users\mirage\AppData\Local\Temp\svchost_update.exe

A program configured in this Run key can start when the user signs in. This is
consistent with MITRE ATT&CK T1547.001, Registry Run Keys / Startup Folder.

The evidence supports an attempt to establish user-level persistence. It does
not establish that the registry value remained present or that the target
program subsequently executed after another logon.

Evidence: Q02/Q03 and the full persistence record in Q05; P1-E02.

### 2. Did the attacker try to avoid detection?

Yes. Q09 returned three PowerShell detections on win11a containing the command:

Set-MpPreference -DisableRealtimeMonitoring $true

The command is intended to disable Microsoft Defender real-time monitoring.
If successful, this could reduce antivirus detection and prevention, allowing
subsequent malicious activity to proceed with less visibility.

The first detection, at 19:54:00, was labelled Blocked and Killed. The two
later detections were Not Actioned and currently carry false_positive
dispositions. Consequently, the records support security-tool tampering
activity, but they do not prove that real-time monitoring was successfully
disabled. Continued CrowdStrike telemetry also means we cannot claim that all
security monitoring was lost.

Evidence: Q09; P1-E05. MITRE ATT&CK: T1562, Impair Defenses.

### 3. Is there evidence of data being gathered or prepared?

Yes. Q10 returned four xcopy.exe detections on win11a containing the command:

xcopy "C:\Users\*\Documents\*.docx" C:\Temp\staging

The command targets Word documents across user Documents folders and identifies
C:\Temp\staging as the destination. This is consistent with document collection
and local staging. Targeting documents across user profiles suggests an
interest in data beyond a single document.

One detection was Blocked and Killed; the remaining outcomes included Detected
and Not Actioned. These command-line records do not establish which files were
successfully copied. They also do not demonstrate that information left the
host. Collection or staging could precede exfiltration or extortion, but that
requires separate network, file, or cloud evidence.

Evidence: Q10; P1-E06. Source classification: T1005, Data from Local System.

### 4. Does anything suggest a specific attack type or end goal?

Yes. At 20:20:24, Q11 recorded the following command on win11a:

vssadmin.exe delete shadows /all /quiet

This command is intended to delete all volume shadow copies without displaying
a confirmation prompt. Shadow copies can assist with file and system recovery.
Removing them can inhibit recovery and is commonly associated with preparation
for ransomware or other destructive activity.

CrowdStrike classified the detection as Ransomware Behavior and mapped it to
T1486, Data Encrypted for Impact. The command itself more directly describes
recovery inhibition, consistent with T1490, Inhibit System Recovery. Both the
source classification and this analyst observation should be retained.

The detection was labelled Detected, with no process-kill action recorded.
This does not by itself prove that shadow-copy deletion completed. No evidence
of mass file encryption or a ransom note has been established in Part 1, so
ransomware remains a strong hypothesis rather than a confirmed outcome.

Evidence: Q11; P1-E07.

### Additional credential-access finding

Q12 returned seven detections labelled Credential Dumping via LSASS. Each
recorded the following command-line fragment:

rundll32.exe comsvcs.dll MiniDump

This technique can abuse legitimate Windows components to create a process
memory dump. CrowdStrike specifically identified the activity as LSASS
credential dumping. LSASS memory can contain authentication material, making
it a valuable credential-theft target.

The seven detections had differing response outcomes and dispositions. They
support repeated credential-dumping activity, but they do not prove that a
usable dump was created, that credentials were recovered, or that any
credentials were subsequently used.

Evidence: Q12; P1-E08. MITRE ATT&CK: T1003/T1003.001, OS Credential Dumping /
LSASS Memory, as recorded in the detections.

session status:
The combined endpoint and email evidence supports a likely phishing-led
intrusion involving mirage and win11a. The endpoint sequence includes initial
report.exe execution, registry Run-key persistence activity, repeated LSASS
credential-dumping detections, outbound command-and-control activity,
security-tool tampering, document staging, and shadow-copy deletion activity.

The email evidence identifies a likely delivery path, but it does not uniquely
establish which allowed suspicious message mirage opened. Successful credential
theft or use, persistence after a later logon, disabling of real-time
monitoring, completion of document staging, data exfiltration, shadow-copy
deletion, and file encryption remain unconfirmed.
