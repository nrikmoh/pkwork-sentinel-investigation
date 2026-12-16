# PKWork Sentinel Investigation

A read-only, multi-stage incident investigation completed using Microsoft
Defender Advanced Hunting and Sentinel-style telemetry.

The investigation follows suspicious activity across email, Windows endpoints,
network traffic, Okta, AWS, and Google Cloud. It demonstrates how an analyst
can move from an initial alert to broader incident scoping, cloud-persistence
analysis, and evidence-based response planning.

## Project status

**Parts 1–4 are documented.** The repository includes the working investigation
log, reusable KQL libraries, sanitized evidence screenshots, and a standalone
HTML report with light and dark modes.

This was a **read-only investigation**. No endpoint containment, account
changes, cloud remediation, email actions, or logging-configuration changes
were performed.

## Start here

1. Read the [HTML investigation report](report/index.html).
2. Review the [working investigation log](investigation-log.md).
3. Explore the reusable queries:
   - [Part 1 — Endpoint and email](queries/part-1.kql)
   - [Part 2 — Network, identity, and expanded cloud review](queries/part-2.kql)
   - [Part 3 — Cloud evidence validation](queries/part-3.kql)
   - [Part 4 — Final scoping and hunting](queries/part-4.kql)
4. Browse the [sanitized evidence screenshots](evidence/screenshots/).

## Repository structure

| Path                    | Purpose                                                                                                               |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `investigation-log.md`  | Detailed evidence register, observations, hypotheses, scope, confidence, open questions, and response recommendations |
| `report/index.html`     | Standalone professional report with timelines, findings, evidence, screenshots, and response priorities               |
| `queries/part-1.kql`    | Initial endpoint, execution, persistence, credential-access, collection, and email queries                            |
| `queries/part-2.kql`    | Network, Okta, AWS, GCP, additional-account, and host-scoping queries                                                 |
| `queries/part-3.kql`    | Focused AWS identity, privilege, logging, exposure, storage, and backdoor-use validation                              |
| `queries/part-4.kql`    | Additional phishing, `jliu` hunting, alert comparison, host coverage, and network-correlation queries                 |
| `evidence/screenshots/` | Sanitized query-result captures referenced by the log and report                                                      |
| `evidence/raw/`         | Local raw evidence only; excluded from Git publication by `.gitignore`                                                |

## Investigation coverage

| Part   | Main work                                                                                                                                          |
| ------ | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Part 1 | Established the endpoint timeline, persistence, credential-access activity, collection, C2 detections, and suspicious email evidence               |
| Part 2 | Investigated network breadth and traffic volume, Okta activity, AWS/GCP abuse, additional accounts, endpoints, alerts, and email exposure          |
| Part 3 | Validated AWS identity creation, privilege requests, logging changes, security-group exposure, S3 reads, and backdoor-account use                  |
| Part 4 | Expanded phishing scope, hunted `jliu` across three hosts, assessed alert coverage, evaluated incident grouping, and developed response priorities |

## Principal findings

- **Endpoint and C2 activity:** `win11a` had extensive multi-stage detections.
  Firewall telemetry recorded 17 allowed records and approximately 183.0
  decimal MB of reported sent volume to `192.0.2.100`, with a separate
  spyware/C2-beacon alert.
- **Identity abuse:** Okta recorded a password-based Mirage session, a
  privilege grant, creation of `Backdoor API Token`, and MFA-administration
  events affecting Mirage, Priya Sharma, and the CEO account.
- **AWS persistence and use:** Response metadata supported creation of
  `backdoor-svc` and associated credentials. Two explicit successful console
  logins were subsequently attributed to that identity, both recording
  `MFAUsed = No`.
- **GCP persistence:** Response metadata identified `backdoor-svc-gcp` and
  service-account key metadata. A returned project policy contained an Owner
  binding for that service account.
- **Cloud exposure and data access:** AWS and GCP records contained broad
  ingress activity, GPU-compute events, logging-change requests, and reads
  targeting sensitive-looking storage objects.
- **Expanded phishing and endpoint scope:** Additional messages targeted
  `jliu`, `psharma`, and `ceo`. The `jliu` hunt identified 13 detections
  across `it-ws01`, `srv-file01`, and `srv-dc01`.
- **Network relationship between paths:** A firewall record showed a denied
  TCP connection from `win11a` to `it-ws01` on port 615. This links the paths
  for investigation but does not prove successful lateral movement.

## Confidence and limitations

The report deliberately separates **confirmed telemetry**, **likely
assessments**, and **unknown outcomes**.

### Strongly supported

- Multi-stage endpoint and identity activity.
- Actual AWS backdoor-account console access.
- AWS and GCP backdoor identity and credential artifacts.
- Phishing and MFA-event targeting of accounts beyond Mirage.
- Multi-host detections associated with `jliu`.

### Likely, but not fully established

- A coordinated multi-stage, multi-cloud compromise involving identity abuse
  and persistence.
- `win11b` and `it-ws01` as additional affected endpoints.
- Unauthorized compute-resource abuse, potentially including cryptomining.
- Interference with cloud audit visibility.

### Still unknown

- Whether exfiltration completed, what content was transferred, and whether
  an attacker received it.
- Whether cloud objects were completely retrieved or transferred outside
  their cloud platforms.
- Successful lateral movement, ransomware execution, or ransomware impact.
- Takeover of the Priya Sharma or CEO Okta accounts.
- Whether all activity belongs to one campaign or human operator.
- A fully reconciled cross-source incident chronology.

Detection labels, authorization decisions, workflow statuses, and
“Compromised” entity enrichment are not treated as independent proof of
successful attacker outcomes. Conflicting timestamp fields are preserved
rather than silently combined into a plausible but unsupported timeline.

## Incident-grouping approach

The report recommends **one investigation case with separately documented
attack paths**:

1. Mirage / `win11a` / identity and cloud abuse.
2. `jliu` / `it-ws01` and associated server-review hosts.
3. CEO / `win11b` and mailbox activity.
4. `psharma` / `win11d`, where endpoint compromise remains uncertain.
5. Denied or failed `eve.hacker` attempts as a separate suspicious thread.

This preserves useful correlations without asserting that every event belongs
to one proven campaign.

## Viewing the HTML report

The report is a standalone file and requires no build process or external
JavaScript libraries.

To view it locally:

1. Clone or download the repository.
2. Open `report/index.html` in a browser or VS Code preview.
3. Use the **Dark mode** button to switch themes.

Keep `report/` and `evidence/` in their current relative positions so the
screenshot paths continue to work:

`report/index.html` references images using paths such as
`../evidence/screenshots/P2-E04-firewall-c2-alert.png`.

Opening the HTML source through GitHub’s normal file view does not provide the
same rendered website experience. For website deployment, copy the report and
evidence directories together or update the image paths.

## Running the queries

The queries were written for the schemas and data available in this lab.

- Portal: **Microsoft Defender Advanced Hunting**
- Workspace used: `sentinel-lab-main-ws`
- Portal time range used: **Last 30 days**
- Run **one complete Q block at a time**.
- Validate table and column names before adapting queries to another
  environment.

Do not treat guide-expected results as evidence. Record the actual output and
preserve empty results, errors, dispositions, and timestamp limitations.

## Evidence handling and safety

- Only sanitized screenshots were committed.
- Raw evidence remains under `evidence/raw/`, excluded by `.gitignore`.
- Commands, scripts, URLs, domains, hashes, and IP addresses in the evidence
  are investigative artifacts—not instructions to execute or visit them.
- Reserved, synthetic, and example-style identifiers must not be used for
  real-world attribution.
- Review repository visibility and sanitization again before any future
  publication.

## Response planning

The report prioritizes:

1. Containment evaluation for the strongest endpoint and identity-compromise
   paths while preserving evidence.
2. Validation and removal of unauthorized cloud persistence, followed by
   restoration of effective security controls.
3. Cloud data-access validation, victim scoping, and careful review of
   phishing exposure.

Lower-risk automation includes enrichment, telemetry collection,
deduplication, ticketing, evidence preservation, and analyst notification.
Human approval remains necessary for device isolation, identity disablement,
credential revocation, production firewall changes, cloud deletion, instance
termination, and external notification.

## Skills demonstrated

- KQL investigation and scoped telemetry searches
- Endpoint and email analysis
- Network and C2 evidence correlation
- Okta, AWS CloudTrail, and GCP audit-log investigation
- Cloud persistence and privilege analysis
- Multi-host hunting and incident scoping
- Detection-coverage assessment
- Evidence qualification and confidence-based reporting
- Incident-response planning and automation-boundary analysis
- Standalone HTML reporting with accessible light/dark themes
