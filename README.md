SIEM Log Monitoring & SSH Threat Analysis (Splunk)

Objective
Ingest and analyze SSH authentication logs (`ssh_logs.json`) in Splunk Enterprise to detect brute-force attacks, identify automated SSH reconnaissance/scanning, visualize attack trends, and build automated SOC L1 alerts mapped to MITRE ATT&CK.

Tools & Environment
* SIEM: Splunk Enterprise (Windows)
* Dataset: `ssh_logs.json` (1,200 Zeek-formatted SSH events)
* Framework: MITRE ATT&CK (`T1110`, `T1046`, `T1021.004`)

Key SPL Queries Used

 1. Event type distribution overview
index="ssh_logs" sourcetype="ssh_logs" | stats count by event_type

 2. Identify top source IPs generating failed SSH logins
index="ssh_logs" event_type="Failed SSH Login" | stats count by id.orig_h | sort - count

 3. Map brute-force source-to-destination pairs
index="ssh_logs" event_type="Multiple Failed Authentication Attempts" | stats count by id.orig_h, id.resp_h | sort - count

 4. Detect burst SSH scanning / unauthenticated connections over time
index="ssh_logs" event_type="Connection Without Authentication" | timechart count by id.orig_h
