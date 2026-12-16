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
