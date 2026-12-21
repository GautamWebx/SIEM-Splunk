**SIEM Log Monitoring & Threat Analysis (Splunk Enterprise)**

**Objective**
Use **Splunk Enterprise** to ingest, parse, and analyze network and authentication logs (SSH and DNS) from a SOC L1 perspective. This repository demonstrates writing SPL queries, visualizing attack trends, configuring automated alerts, mapping threats to **MITRE ATT&CK**, and separating True Positives from False Positives.

**Tools & Environment**
* SIEM Platform: Splunk Enterprise (Windows)
* Log Datasets:
  * `ssh_logs.json` — 1,200 Zeek-formatted SSH authentication events (`index="ssh_logs"`)
  * `dns.log.gz` — 422,130 Zeek DNS log events (`sourcetype="DNS_logs"`)
* Frameworks: MITRE ATT&CK (`T1110`, `T1046`, `T1021.004`)

**Projects Included**
| # | Investigation | Dataset Size | Key Outcome | Report |
| :--- | :--- | :--- | :--- | :--- |
| **01** | **SSH Brute Force & Reconnaissance Analysis** | 1,200 events | Detected internal brute-force pairs, a 286-event scanning burst, and configured a scheduled Splunk alert (`Brute_force`). | [Incident Report](https://github.com/GautamWebx/SIEM-Splunk/blob/efbbe9260da240cce9ed3788dd347eeae20cb7a1/SSH%20Login%20Analysis/Incident%20Report) |
| **02** | **DNS Log Analysis & False Positive Triage** | 422,130 events | Investigated 7,156 `NXDOMAIN` alerts for `44.206.168.192.in-addr.arpa` and ruled out C2 by decoding it as an internal Reverse DNS (`PTR`) misconfiguration. | [Incident Report](https://github.com/GautamWebx/SIEM-Splunk/blob/dc90f633187e3ae28ab044ace77a8a4ba7906a0d/DNS%20Log%20Analysis%20%26%20Anomaly%20Triage/Incident%20Report) |

=======================================================================================================================================

**Project 01: SSH Brute Force & Scanning Detection**

**Key Findings**
* Event Breakdown: 306 Successful Logins, 305 Failed Logins, 303 Multiple Failed Authentication Attempts, and 286 Connections Without Authentication.
* Top Failed Login Source: `10.0.0.30` (11 failed SSH logins).
* Top Brute-Force Pair: `10.0.0.28` → `10.0.1.1` (5 repeated multi-failure events).
* Automated Scanning Spike: All 286 unauthenticated SSH connections occurred in a single burst at `2025-04-24 15:50:09`, led by `10.0.0.14` (13) and `10.0.0.18` (13).
* Alerting:** Configured a scheduled Splunk alert (`Brute_force`, Medium severity) to flag repeated authentication failures.

**Key SPL Queries**
1. Categorize all SSH events
index="ssh_logs" sourcetype="ssh_logs" | stats count by event_type

2. Identify top source IPs generating failed logins
index="ssh_logs" event_type="Failed SSH Login" | stats count by id.orig_h | sort - count

3. Map brute-force source-to-destination pairs
index="ssh_logs" event_type="Multiple Failed Authentication Attempts" | stats count by id.orig_h, id.resp_h | sort - count

4. Detect burst SSH scanning over time
index="ssh_logs" event_type="Connection Without Authentication" | timechart count by id.orig_h

=======================================================================================================================================

**Project 02: DNS Log Analysis & False Positive Triage**

**Key Findings**
* Anomaly Flagged: 44.206.168.192.in-addr.arpa generated 7,156 queries (1.69% of all DNS traffic), all returning NXDOMAIN.
* Network Flow: 100% originated from internal host 192.168.202.83 (ephemeral UDP ports) targeting internal DNS server 192.168.207.4 on UDP port 53.
* Analyst Verdict (False Positive Triage): Decoded .in-addr.arpa as a Reverse DNS (PTR) lookup for internal IP 192.168.206.44. Ruled out external malware C2 and recommended adding a valid PTR record or tuning SIEM rules to reduce alert fatigue.

**Key SPL Queries**
# 1. Identify top queried FQDNs and source IPs
index=* sourcetype=DNS_logs | top fqdn, src_ip

# 2. Extract source/destination IP and port metadata for the anomaly
index=* sourcetype=DNS_logs fqdn="44.206.168.192.in-addr.arpa" | table src_ip, src_port, dst_ip, dst_port
