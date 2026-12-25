# Attack Simulation Guide — Generating Labeled Data for XGBoost Training

**Target environment:** 3 local servers running Wazuh agents + Zabbix agents, with automatic ticket generation to GLPI.
**Attacking from:** Parrot OS laptop.
**Goal:** Generate diverse, labeled attack telemetry to train an XGBoost classification model.

---

## 1. Scope & Rules of Engagement (do this first, on paper)

- [ ] List the 3 servers by IP/hostname, and confirm Wazuh agent + Zabbix agent are installed and reporting on each
- [ ] Define a time window (e.g., after hours, or a maintenance window) so production isn't disrupted
- [ ] Define what's off-limits (no data destruction, no real credential exfiltration, no DoS unless explicitly approved)
- [ ] Get a named approver to sign off — even an email thread is enough as a paper trail
- [ ] Confirm the 3 servers are isolated from anything else on the network you don't have permission to touch

**Do not proceed past this section without written authorization.**

---

## 2. Instrument Before You Attack

Your real deliverable is labeled data, so logging has to be airtight *before* generating a single event:

- Confirm Wazuh is ingesting syslog/auditd/sysmon-equivalent logs from all 3 hosts, not just agent heartbeat data
- Confirm Zabbix triggers map to GLPI tickets correctly
- Keep a separate **action log** of your own activity (attack type, start/end time, target host, parameters) — this becomes your ground-truth label source, independent of what Wazuh/Zabbix capture

---

## 3. Attack Categories to Simulate

Spread activity across these MITRE ATT&CK-aligned categories for class diversity — a model trained on one attack type will overfit.

### Reconnaissance / Scanning
- `nmap -sS / -sV / -A` sweeps from Parrot against each server
- Masscan for fast full-port sweeps
- Enum4linux / smbclient for SMB enumeration if Windows is in the mix

### Brute Force / Credential Attacks
- Hydra or Medusa against SSH/RDP/FTP with a test account you control
- Throttle attempts so you get both "noisy" and "slow/low" brute-force patterns (helps the model learn stealthy variants too)

### Exploitation / Post-Exploitation Simulation
- Spin up a deliberately outdated service (old Apache, vsftpd 2.3.4, etc.) to exploit safely
- Metasploit auxiliary/exploit modules, logged with timestamps
- Avoid anything that persists or spreads beyond the 3 test hosts

### Malware / Endpoint Behavior (safe simulation only)
- EICAR test file to trigger AV detection events
- Atomic Red Team test cases (MITRE-maintained, mapped to ATT&CK technique IDs) — simulate TTPs like persistence or defense evasion without using real malware

### Denial of Service / Resource Exhaustion
- `stress-ng` (or similar) to spike CPU/RAM on the target — this is your existing stress-test-to-ticket pipeline
- `hping3` flood against a test service, scoped and time-boxed, never against production-facing IPs

### Lateral Movement / Privilege Escalation
*(Riskiest category — only if the 3 servers are fully isolated from anything else)*
- PsExec/WMI or SSH pivoting between the 3 test hosts only
- LinPEAS/WinPEAS for privilege escalation enumeration (read-only, low risk)

---

## 4. Building the Labeled Dataset

- **Features**: pull from Wazuh alerts (rule ID, rule level/severity, srcip, decoder, MITRE technique tag if rules are mapped to ATT&CK) and Zabbix (trigger name, item value, severity)
- **Labels**: join your own action log (timestamp + attack category + target host) against alert timestamps — more reliable than inferring the label from the alert itself
- **Negative class matters as much as positive**: let the servers run normal/idle traffic for stretches too, so the model doesn't just learn "any log entry = attack"
- **Volume**: aim for a few hundred labeled events per category minimum. Repeat each attack type at different times of day/intensity rather than one giant run, so the model doesn't memorize a single traffic shape

---

## 5. Execution Sequence

1. **Confirm authorization and isolation** — signed scope in hand, VLAN/subnet boundaries checked
2. **Snapshot or backup the servers** — quick rollback if anything goes wrong
3. **Baseline idle traffic** — 1-2 hours with no attacks, logged as its own clean negative-class window
4. **Run each attack category in its own labeled window** — log start/end time and parameters before moving to the next; don't overlap categories
5. **Verify tickets and alerts fired as expected** after each run — catch logging gaps early, not after the whole exercise
6. **Export and join the data** — Wazuh alerts + Zabbix events for the full window, joined against the action log by timestamp
7. **Clean up** — kill test services, restore from snapshot if servers are shared, document what was run for the company's records

---

## Note on Production Risk

If these 3 servers do anything production-facing, consider cloning them to a fully isolated sandboxed VLAN with Wazuh/Zabbix/GLPI pointed at the clones instead. Same data quality, zero risk of an exploit or stress test affecting something people rely on.
