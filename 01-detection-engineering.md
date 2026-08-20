# Detection Engineering Fundamentals

How to build effective detections for security threats: what makes a good detection, where the data comes from, and how to develop and tune detection logic. This is the foundation of blue-team work.

---

## What Detection Engineering Is

Detection engineering is the practice of building, testing, and maintaining logic that identifies malicious or suspicious activity in an environment. A detection takes in telemetry (logs, events, network data) and raises an alert when it matches a pattern of concern.

Good detection engineering balances two failures:
- **False negatives** — real attacks that go undetected (the detection missed it)
- **False positives** — benign activity that triggers alerts (noise that wastes analyst time)

The goal is high coverage of real threats with low noise. Both extremes fail: a detection that never fires misses attacks; one that fires constantly gets ignored.

---

## The Detection Lifecycle

1. **Identify the behavior** — choose a technique or activity to detect (often mapped to MITRE ATT&CK)
2. **Understand how it works** — study how the technique operates and what traces it leaves
3. **Find the data source** — determine which logs or telemetry capture those traces
4. **Write the logic** — express the pattern as a rule or query
5. **Test** — validate it fires on the real behavior and study what else triggers it
6. **Tune** — reduce false positives by refining conditions and adding context
7. **Deploy and monitor** — put it in production and track its performance
8. **Maintain** — update as the environment and techniques evolve

Detection is never "done" — it is maintained as threats and infrastructure change.

---

## Log Sources: Where Detections Come From

You can only detect what you collect. Key sources:

### Endpoint
- **Windows Security Event Log** — logons, privilege use, account changes, process creation (Event ID 4688)
- **Sysmon** — detailed process creation, network connections, file and registry changes; far richer than default logging
- **EDR telemetry** — process trees, command lines, memory events

### Network
- **Firewall and proxy logs** — connections, allowed and blocked traffic, destinations
- **DNS logs** — domain lookups, useful for spotting command-and-control and exfiltration
- **NetFlow** — traffic volume and flow between hosts

### Identity and Application
- **Authentication logs** — successful and failed logins, from directory services and applications
- **Cloud audit logs** — API calls, resource changes, configuration changes
- **Application logs** — application-specific events and errors

The quality of your detections depends directly on the quality and coverage of these sources.

---

## What Makes a Good Detection

### Behavioral over signature-based
Signatures match known-bad specifics (a file hash, an exact string) and break when attackers change details. Behavioral detections target the *action* — the technique — which is harder for an attacker to avoid. Detecting "a script interpreter spawned by a document application" survives changes that a hash-based rule would miss.

### Robust to evasion
A good detection targets something the attacker must do to achieve their goal, not an incidental detail they can easily alter. Ask: can the attacker accomplish the same objective while avoiding this detection? If yes, the detection is fragile.

### Low false-positive rate
A detection that fires on normal activity trains analysts to ignore it. Add context, scope to unusual conditions, and baseline normal behavior so alerts mean something.

### Clear and actionable
An alert should tell the analyst what happened, why it matters, and what to check next. A detection that fires without context wastes investigation time.

---

## Detection Rule Formats

### Sigma
A generic, tool-agnostic format for describing log-based detections in YAML. Sigma rules can be converted to many SIEM query languages, making detections portable.
```yaml
title: Suspicious Process Spawned by Office Application
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
    Image|endswith:
      - '\powershell.exe'
      - '\cmd.exe'
  condition: selection
level: high
```
This describes the behavior of a document application launching a command interpreter — a common intrusion pattern — without depending on any specific product.

### YARA
Primarily for identifying files by content patterns. Used in malware analysis and file scanning.
```
rule Suspicious_Script_Content
{
    strings:
        $a = "IEX" nocase
        $b = "DownloadString" nocase
    condition:
        $a and $b
}
```

### KQL (Kusto Query Language)
Used in Microsoft Sentinel and Defender to query telemetry.
```
DeviceProcessEvents
| where InitiatingProcessFileName in ("winword.exe", "excel.exe")
| where FileName in ("powershell.exe", "cmd.exe")
```

---

## Baselining and Context

Many attacks look like normal activity in isolation; they stand out against a baseline. Establish what is normal for your environment — which accounts log in where, what processes run on servers, typical traffic patterns — so deviations become detectable. Enrich alerts with context (asset criticality, user role, historical behavior) so analysts can judge severity quickly.

---

## Testing Detections

Before trusting a detection, validate it:
- **Confirm it fires** on the real behavior in a controlled test
- **Study what else triggers it** to understand false-positive sources
- **Check coverage** — does it catch variations of the technique, or only one exact form?

Purple-team exercises, where defenders test detections against emulated techniques in a lab, are the standard way to validate coverage.

---

## Measuring Detection Quality

Track how detections perform:
- **True positive rate** — real threats caught
- **False positive rate** — benign alerts generated
- **Coverage** — which techniques you can detect and which you cannot (map against ATT&CK)
- **Time to detect** — how quickly activity surfaces

Use these to prioritize: close coverage gaps for high-risk techniques, and tune or retire noisy rules.

---

## Principles Summary

- You can only detect what you collect — invest in log sources
- Prefer behavioral detections targeting the technique over fragile signatures
- Target what the attacker must do, not incidental details they can change
- Keep false positives low or alerts get ignored
- Make alerts clear and actionable with context
- Test and tune every detection; validate coverage against variations
- Map coverage to ATT&CK to find and close gaps
- Maintain detections continuously as threats and environments evolve
