# Operation Cyber Watch: Build Your Own SOC

Capstone report, ITMS 448. Wazuh and pfSense in a five-VM VirtualBox lab.

Prepared by Skye Jacobson. Lab work ran from 18 November to 2 December 2026. Submitted 12/2/2026.

## 1. Objectives

This project built a small Security Operations Center for the fictional Cyber Watch Financial Services. Wazuh collects security events from a Windows endpoint, a Linux endpoint and a pfSense firewall. Three harmless incidents were generated and traced through the evidence, one detection rule was adapted and measured before and after, and one reversible response was carried out. The report states what the evidence establishes and where the work falls short of the assignment brief. All times are UTC, and the screenshots in [Appendix D](#appendix-d) are cited as D-n.

## 2. Architecture

Five VirtualBox VMs sit on two internal networks joined only by FW01 ([Figure 1](#fig-1)). SOC01 and SIM01 are on the management network CW-MGMT, and WIN01 and LIN01 are on the user network CW-USERS. Each of these four guests has one adapter, on its internal network, and a static address ([D-2](#fig-d-2) to [D-5](#fig-d-5), [D-8](#fig-d-8) to [D-10](#fig-d-10)). FW01 has an adapter on each network and a third on VirtualBox NAT for downloads during the build ([D-1](#fig-d-1)) [\[1\]](#ref-1). A host only network at 10.10.10.1/24 also exists on the host computer; no VM is attached to it ([D-11](#fig-d-11)).

<a id="fig-1"></a>![Figure 1](images/architecture.png)

**Figure 1.** Lab networks, addresses and roles. VM resources, versions and MAC addresses are in [Appendix A](#appendix-a).

## 3. Setup

### 3.1 Firewall policy and isolation

pfSense interfaces were assigned by MAC address ([D-6](#fig-d-6)). Rules sit on the ingress interface, with specific permits and the test block above a logged final deny ([D-15](#fig-d-15), [D-16](#fig-d-16)). Each control was tested with TCP connections, not ping.

- **LAN, from CW-MGMT.** SIM01 to LIN01 on TCP 22 is allowed, and the port opened. SIM01 to WIN01 on TCP 445 is blocked and logged by `CW_Block_445`, tracker 1796077959, and the test connection timed out ([D-18](#fig-d-18), [D-19](#fig-d-19)).
- **OPT1, from CW-USERS.** The endpoints may reach SOC01 on TCP 1514, and on 1515 only during enrollment ([D-22](#fig-d-22)). Other internal traffic is denied and logged by `CW_DENY_INTERNAL`, tracker 1796077526 ([D-21](#fig-d-21)).
- **WAN and DNS.** WAN has no pass rules ([D-17](#fig-d-17)). Each internal interface allows DNS to the firewall and had a temporary HTTP and HTTPS egress rule for downloads.
- **SOC01 host firewall.** firewalld accepts TCP 1514 from the endpoints, UDP 514 from FW01 and TCP 443 from SIM01 only ([D-24](#fig-d-24)). From SIM01, port 443 was open and the indexer (9200) and API (55000) were refused ([D-25](#fig-d-25)). SOC01 and SIM01 share a subnet, so this is the only control between them.

### 3.2 Telemetry

- **Agents.** WIN01 and LIN01 were enrolled with dashboard-generated commands and verified by restarting each agent and finding its stop and start alerts at the manager ([D-26](#fig-d-26), [D-27](#fig-d-27)).
- **Windows.** Sysmon [\[2\]](#ref-2) records every process creation (Event 1) and files created under `C:\CyberWatch\Evidence\` (Event 11); its configuration and hash are in [D-29](#fig-d-29). The agent collects the Sysmon channel [\[3\]](#ref-3), and a Sysmon record for a `whoami` test was found in the manager's archive ([D-31](#fig-d-31)).
- **Linux.** The agent's journald collection carries the SSH log. A failed login for the disposable account `cwtest` raised rule 5760 with the source address and user decoded ([D-32](#fig-d-32)).
- **pfSense.** Firewall events go by remote syslog (BSD format) [\[4\]](#ref-4) to a Wazuh listener on UDP 514 that accepts only 10.10.10.1 [\[5\]](#ref-5) ([D-37](#fig-d-37)). The lines arrived but were not decoded: pfSense omits the hostname, so Wazuh read `filterlog[36814]:` as the hostname and its built-in decoder never matched. A local decoder, `cw-pf`, extracts the tracker, action, protocol, addresses and port, and local rule 100101 alerts on the tracker of `CW_Block_445`. Both were tested on a captured line with `wazuh-logtest` [\[6\]](#ref-6) before going live ([D-40](#fig-d-40), [D-43](#fig-d-43), [D-44](#fig-d-44)).

### 3.3 Time

Alert times come from SOC01. Before the baseline the clocks were not synchronized, so offsets from SOC01 were measured at 23:36 on 1 December (FW01 +260 s, SIM01 +9 s, LIN01 −1 s, WIN01 −203 s; [Appendix E](#appendix-e)) and baseline start times were converted. Before the tuned trials, four VMs read within 11 seconds when queried in turn, and FW01 ran six hours behind, which affects only the timestamps inside pfSense's own log lines ([D-57](#fig-d-57)).

## 4. Incident results

The designated incident for S1 is a repeated-failure alert (Wazuh rules 5763, 5551 or 40111 at baseline; local rule 100110 after tuning), for S2 rule 92027, and for S3 local rule 100101.

### 4.1 S1, bounded SSH failures (full case)

**Summary and assets.** From SIM01 (10.10.10.50), six SSH connections to the non-privileged test account `cwtest` on LIN01 (10.10.20.30) were made by hand in under a minute, each with one wrong password (`NumberOfPasswordPrompts=1`, `PubkeyAuthentication=no`). This is a benign analogue of password guessing, ATT&amp;CK T1110.001 [\[7\]](#ref-7).

**Table 1. S1 timeline, 2 December (tuned configuration)**

| Time | Where | Event |
| --- | --- | --- |
| 17:30:01 | SIM01 | First of six failed logins ([D-58](#fig-d-58)). |
| 17:30:35 | SOC01 | Rule 100110, level 10: six SSH failures from one source in 120 seconds ([D-63](#fig-d-63)). |
| 17:32:53 | SIM01 | Control: one failure, then a correct login. No further 100110 alert ([D-61](#fig-d-61), [D-63](#fig-d-63)). |

**Severity.** Level 10 of 15. Six failures from one address against one account inside two minutes fits guessing and merits prompt review. It is not rated higher because no login succeeded during the burst, the account has no privileges and the source is an internal test client.

**Corroboration.** Rule 5760 alerts on each failed login and decodes the source and user from the sshd line ([D-32](#fig-d-32), [D-35](#fig-d-35), from earlier runs). SIM01's terminal shows the six denials ([D-58](#fig-d-58)), `faillock` holds no lock on the account ([D-66](#fig-d-66)), and the later correct login succeeded ([D-61](#fig-d-61)).

**Benign explanations and limits.** A mistyped password, a script holding an old password, or an authorized test, which this was, would look the same. The logs show that attempts failed and where they came from, not what was typed or who was at SIM01.

**Response and closure.** SSH from SIM01 to LIN01 was blocked, then restored (section 6). The case was closed as a correct detection of authorized activity.

### 4.2 S2, harmless PowerShell output

On WIN01, the brief's S2 command was run from a PowerShell terminal with the marker `CW-S2-T1`, writing to `C:\CyberWatch\Evidence\S2.txt`. Sysmon recorded the process creation (Event 1) with the full command line, the parent `powershell.exe` (process ID 7404), the user `WIN01\vboxuser` and the process GUID `{21baa4f9-55c1-6b10-ab01-000000000900}`, and the file creation (Event 11) for `S2.txt` under the same GUID ([D-64](#fig-d-64)). Wazuh rule 92027, "Powershell process spawned powershell instance" (level 4), fired about one second later ([D-63](#fig-d-63)). This shows that an interpreter ran a command and wrote a file in a monitored folder (T1059.001 [\[8\]](#ref-8)), which alone does not indicate compromise. The control, `Get-Date` run through a new `powershell.exe`, raised the same rule, so 92027 cannot separate the scenario from ordinary use.

### 4.3 S3, prohibited routed connection

From SIM01, three TCP connections to 10.10.20.20:445 were attempted with a two-second timeout, one second apart, with no payload; each timed out ([D-60](#fig-d-60)). The evidence chain is: pfSense block entries on the LAN interface naming `CW_Block_445`, tracker 1796077959 ([D-19](#fig-d-19)); delivery to Wazuh's syslog listener, which accepts only FW01 ([D-37](#fig-d-37)); decoding by `cw-pf` into action block, protocol tcp, source 10.10.10.50, destination 10.10.20.20 and port 445 ([D-44](#fig-d-44)); and rule 100101 at level 8 ([D-63](#fig-d-63)). TCP retries produced six or seven alerts per trial, counted as one incident. The tracker, not the timeout, proves the firewall block, since a closed port also times out. The probe stopped at the firewall, so it shows an attempt and not lateral movement. The control, a permitted connection to LIN01 port 22, opened and raised no alert ([D-62](#fig-d-62)).

## 5. Tuning and measurements

**Rule adaptation.** Wazuh's stock rule for repeated SSH failures (5763) needs eight failures from one source within 120 seconds, so the six-attempt scenario produced single-failure alerts and no incident. Local rule 100110 lowers the threshold to six rule 5760 events from the same source within 120 seconds, at level 10 ([D-43](#fig-d-43)). Replaying six archived failure lines through `wazuh-logtest` fired it on the sixth ([D-45](#fig-d-45)), and a live trial followed.

**Table 2. Trials (baseline times converted to SOC01's clock)**

| Trial | Action | Start | Designated alert | Time to alert | Result |
| --- | --- | --- | --- | --- | --- |
| **Baseline, 2 December 02:55 to 03:03** |  |  |  |  |  |
| B-S1-1 | Six failed SSH logins | 02:54:59 | none | n/a | Missed |
| B-S2-1 | PowerShell write (CW-S2-01) | 02:57:17 | 92027 at 02:58:15 | 58 s or less (a) | Detected |
| B-S3-1 | Three attempts, WIN01:445 | 02:59:34 | 100101 at 02:59:34 | about 1 s (b) | Detected |
| B-S1-C1 | One failure, then correct login | 03:00:42 | none | n/a | No incident |
| B-S2-C1 | Get-Date typed in the session | 03:01:49 | none | n/a | No incident |
| B-S2-C2 | New powershell.exe, Get-Date | 03:02:09 | 92027 at 03:02:35 | 26 s | Benign trigger |
| **Tuned, 2 December 17:29 to 17:35** |  |  |  |  |  |
| T-S1-1 | Six failed SSH logins | 17:30:01 | 100110 at 17:30:35 | 35 s | Detected |
| T-S2-1 | PowerShell write (CW-S2-T1) | 17:29:41 (c) | 92027 at 17:29:42 | 1 s | Detected |
| T-S2-2 | Same command repeated | 17:30:38 | 92027 at 17:30:42 | 4 s (a) | Detected |
| T-S3-1 | Three attempts, WIN01:445 | 17:30:58 | 100101 at 17:31:31 | 33 s (a) | Detected |
| T-S1-C1 | One failure, then correct login | 17:32:53 | none | n/a | No incident |
| T-S2-C2 | New powershell.exe, Get-Date | 17:32:11 | 92027 at 17:32:12 | 1 s | Benign trigger |
| T-S3-C1 | LIN01:22, permitted | 17:34:59 | none | n/a | No incident |

(a) Start is a clock reading taken before typing the command, so the figure includes typing time. (b) Start inferred from the first blocked packet; the clock was read after the loop ended. (c) Sysmon event time; no clock reading was taken.

**Table 3. Measures against the brief's targets**

| Measure | Baseline | Tuned | Target |
| --- | --- | --- | --- |
| Recall (detected of positives run) | 2 of 3 | 4 of 4 | At least 5 of 6 |
| Scenario families detected | S2 and S3 | S1, S2 and S3 | All three |
| Benign trigger rate | 1 of 3 | 1 of 3 | At most 1 of 6 |
| Detection time, detected trials | Median about 30 s, maximum 58 s (n = 2) | Median about 19 s, maximum 35 s (n = 4) | S1 within 180 s; others within 120 s |
| Misses | 1 (S1) | 0 |  |
| Completeness, canaries received | Not measured | Windows 5 of 5; Linux 5 of 5; pfSense at least 4 of 5 | At least 4 of 5 per source |

Tuning took S1 from missed to detected in 35 seconds and left S2 and S3 unchanged. The benign trigger rate stayed at one in three because the S2 control sets off rule 92027; a rule keyed to the evidence folder or run marker is the next adaptation. Of five canary events sent per source, all Linux and Windows markers reached the manager's archive. The pfSense count, eight distinct blocked connections in the latest twelve lines, includes earlier probes and so shows at least four arrived ([D-67](#fig-d-67)). With one or two trials per scenario, these figures support a comparison inside this lab, not a claim about production performance.

## 6. Response and rollback

After the S1 detection the decision, taken as lab owner, was to contain the source by blocking SSH from SIM01 to LIN01 at pfSense: a narrow, logged and reversible change that leaves telemetry to SOC01 alone, in line with NIST's recommendations on containment [\[9\]](#ref-9).

**Table 4. Response steps, 2 December**

| Step | Time | Evidence |
| --- | --- | --- |
| Before | 17:34:59 | SIM01 reaches LIN01 port 22 ([D-62](#fig-d-62)). |
| Block | 18:21:29 | `CW_TEMP_RESPONSE_BLOCK_SSH`, tracker 1796214055, placed above the SSH permit; two SYN packets from 10.10.10.50 to 10.10.20.30:22 blocked ([D-68](#fig-d-68); 12:21 on FW01's clock). |
| Telemetry | 2 December | Agents 001 and 002 listed Active; the TCP 1514 permit untouched ([D-28](#fig-d-28), [D-16](#fig-d-16)). |
| Rollback | 18:23:40 | Only the temporary rule deleted; port 22 opens again ([D-69](#fig-d-69), [D-15](#fig-d-15)). |

## 7. Deviations and limits

- **Sample size and controls.** Each scenario ran once per phase (S2 twice after tuning), not twice, and observation windows were shorter than five minutes. The baseline S3 control went to the blocked port by mistake and is excluded ([D-55](#fig-d-55)); the typed `Get-Date` control was not repeated after tuning.
- **Clocks.** Baseline Windows timings are uncertain by tens of seconds, because the offsets were measured about three hours before the trials, and the two-second check was not met for the baseline.
- **Wazuh platform.** SOC01 is Wazuh's pre-built 4.14.7 virtual machine [\[10\]](#ref-10) with a 25 GB disk, not Ubuntu with the quickstart installer [\[11\]](#ref-11).
- **Isolation evidence.** LIN01's login banner reports no internet access in both phases ([D-53](#fig-d-53), [D-61](#fig-d-61)), and the final OPT1 listing still shows the temporary egress rule enabled ([D-16](#fig-d-16)).
- **Configuration record.** Hashes exist for the tuned rule and decoder files ([D-47](#fig-d-47)) but not for the baseline rule file. LIN01's kernel also changed from 7.3.0-10 to 7.3.0-11 between phases ([D-53](#fig-d-53), [D-61](#fig-d-61)).

## 8. Lessons learned

- **Receipt, parsing and alerting fail separately.** pfSense logs reached Wazuh without producing an alert. Checking the raw archive and then `wazuh-logtest` showed the fault was in decoding, not collection.
- **A default threshold is not the scenario's threshold.** The stock rule needed eight failures, so a six-failure test passed under it unseen.
- **A broad rule detects and misfires together.** Rule 92027 caught S2 every time and also fired on a harmless command.
- **Synchronize clocks and record the start first.** Unsynchronized clocks and a late clock reading turned a subtraction into an estimate.

## References (accessed November to December 2026)

<a id="ref-1"></a>\[1\] Oracle, "Virtual networking," VirtualBox 7.1 user guide. <https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/networkingdetails.html>

<a id="ref-2"></a>\[2\] Microsoft, "Sysmon," Sysinternals. <https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>

<a id="ref-3"></a>\[3\] Wazuh, "Log data collection: configuration." <https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html>

<a id="ref-4"></a>\[4\] Netgate, "Remote logging with syslog." <https://docs.netgate.com/pfsense/en/latest/monitoring/logs/remote.html>

<a id="ref-5"></a>\[5\] Wazuh, "remote" configuration reference. <https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/remote.html>

<a id="ref-6"></a>\[6\] Wazuh, "Testing decoders and rules." <https://documentation.wazuh.com/current/user-manual/ruleset/testing.html>

<a id="ref-7"></a>\[7\] MITRE ATT&amp;CK, T1110.001, "Brute Force: Password Guessing." <https://attack.mitre.org/techniques/T1110/001/>

<a id="ref-8"></a>\[8\] MITRE ATT&amp;CK, T1059.001, "Command and Scripting Interpreter: PowerShell." <https://attack.mitre.org/techniques/T1059/001/>

<a id="ref-9"></a>\[9\] NIST, SP 800-61 Rev. 3, incident response recommendations. <https://csrc.nist.gov/pubs/sp/800/61/r3/final>

<a id="ref-10"></a>\[10\] Wazuh, "Virtual machine (VM)." <https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html>

<a id="ref-11"></a>\[11\] Wazuh, "Quickstart." <https://documentation.wazuh.com/current/quickstart.html>

<a id="appendix-a"></a>

## Appendix A. Version, address and MAC inventory

| VM | Software and versions | Resources | Interface and MAC | Address |
| --- | --- | --- | --- | --- |
| FW01 | pfSense CE 2.9.0-RELEASE (amd64) on FreeBSD 16.0-CURRENT; host name FW01 | 2 vCPU, 4096 MB RAM, 16 GB disk | em0 (NAT) 08:00:27:B5:47:D2; em1 (CW-MGMT) 08:00:27:93:A6:3C; em2 (CW-USERS) 08:00:27:FB:81:0B | 10.0.2.15 by DHCP; 10.10.10.1/24; 10.10.20.1/24 |
| SOC01 | Wazuh 4.14.7 pre-built virtual machine (manager, indexer, dashboard), which Wazuh builds on Amazon Linux 2023 [\[10\]](#ref-10); firewalld | 4 vCPU, 8192 MB RAM, 25 GB disk | eth0 (CW-MGMT) 08:00:27:5D:00:1B | 10.10.10.10/24, gateway 10.10.10.1 |
| SIM01 | Kali Linux; OpenSSH client; netcat; browser | 4 vCPU, 4852 MB RAM, 100 GB disk | eth0 (CW-MGMT) 08:00:27:9C:1A:CC | 10.10.10.50/24, gateway 10.10.10.1 |
| WIN01 | Windows 11 (installed from Windows11\_Client\_x64\_en-us\_26300\_9457.iso); Windows PowerShell 5.1; Sysmon; Wazuh agent 001 | 2 vCPU, 4096 MB RAM, 80 GB disk | Ethernet (CW-USERS) 08:00:27:6E:61:47 | 10.10.20.20/24, gateway 10.10.20.1 |
| LIN01 | Ubuntu 26.10 (kernel 7.3.0-10, later 7.3.0-11); OpenSSH server; Wazuh agent 002 | 2 vCPU, 4096 MB RAM, 25 GB disk | enp0s3 (CW-USERS) 08:00:27:AF:A1:E1 | 10.10.20.30/24, gateway 10.10.20.1 |

Not recorded: the VirtualBox version, the Sysmon binary version and the installation media checksums. Snapshots named with the pattern VM-pre-trials were taken on 1 December before the trials ([Appendix E](#appendix-e)).

pfSense rule trackers used as evidence: `CW_Block_445` 1796077959; `CW_DENY_INTERNAL` on OPT1 1796077526; `CW_TEMP_RESPONSE_BLOCK_SSH` 1796214055.

<a id="appendix-b"></a>

## Appendix B. Configuration listings

The listings are transcribed from the screenshots cited, with indentation normalized. The screenshots are the authoritative record.

### B.1 pfSense rules at the end of the project

**LAN (see [D-15](#fig-d-15))**

| Action | Protocol | Source | Destination | Port | Description |
| --- | --- | --- | --- | --- | --- |
| Pass | any | any | LAN address | 443, 80 | Anti-Lockout Rule (built in) |
| Pass | IPv4 TCP | SIM01 | LIN01 | 22 | CW\_Allow\_SSH |
| Block, log | IPv4 TCP | SIM01 | WIN01 | 445 | CW\_Block\_445 |
| Pass | IPv4 TCP/UDP | LAN subnets | LAN address | 53 | CW\_Allow\_DNS |
| Block, log | IPv4 any | LAN subnets | CW\_INTERNAL | any | CW\_Deny\_Internal |
| Pass (disabled) | IPv4 TCP | LAN subnets | any | CW\_WEB | CW\_BUILD\_EGRESS (temporary) |
| Block, log | IPv4 any | any | any | any | CW\_FINAL\_DENY |

**OPT1 (see [D-16](#fig-d-16))**

| Action | Protocol | Source | Destination | Port | Description |
| --- | --- | --- | --- | --- | --- |
| Pass (disabled) | IPv4 TCP | ENDPOINTS | SOC01 | 1515 | CW\_ALLOW\_WAZUH\_ENROLL (temporary) |
| Pass | IPv4 TCP | ENDPOINTS | SOC01 | 1514 | CW\_ALLOW\_WAZUH\_DATA |
| Pass | IPv4 TCP/UDP | OPT1 subnets | OPT1 address | 53 | CW\_ALLOW\_DNS |
| Block, log | IPv4 any | OPT1 subnets | CW\_INTERNAL | any | CW\_DENY\_INTERNAL |
| Pass (shown enabled) | IPv4 TCP | OPT1 subnets | any | CW\_WEB | CW\_BUILD\_EGRESS (temporary) |
| Block, log | IPv4 any | any | any | any | CW\_FINAL\_DENY |

Aliases, as configured during setup: SOC01, SIM01, WIN01 and LIN01 are the host addresses in [Appendix A](#appendix-a); ENDPOINTS is WIN01 and LIN01; CW\_INTERNAL is 10.10.10.0/24 and 10.10.20.0/24; CW\_WEB is TCP 80 and 443.

### B.2 SOC01 firewalld, zone public on eth0 ([D-24](#fig-d-24))

```text
rule family="ipv4" source address="10.10.20.30" port port="1514" protocol="tcp" accept
rule family="ipv4" source address="10.10.10.50" port port="443" protocol="tcp" accept
rule family="ipv4" source address="10.10.10.1" port port="514" protocol="udp" accept
rule family="ipv4" source address="10.10.20.20" port port="1514" protocol="tcp" accept
```

### B.3 Wazuh listeners in /var/ossec/etc/ossec.conf ([D-37](#fig-d-37))

```xml
<remote>
  <connection>secure</connection>
  <port>1514</port>
  <protocol>tcp</protocol>
  <queue_size>131072</queue_size>
</remote>

<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>10.10.10.1</allowed-ips>
  <local_ip>10.10.10.10</local_ip>
</remote>
```

### B.4 Local decoder, /var/ossec/etc/decoders/local\_decoder.xml ([D-40](#fig-d-40))

```xml
<decoder name="cw-pf">
  <prematch>,match,block,in,4,</prematch>
</decoder>

<decoder name="cw-pf-fields">
  <parent>cw-pf</parent>
  <regex>\d+,\d*,\w*,(\d+),\w+,match,(\w+),\w+,4,\w+,\w*,\d+,\d+,\d+,\w+,\d+,(\w+),\d+,
         (\d+.\d+.\d+.\d+),(\d+.\d+.\d+.\d+),\d+,(\d+),</regex>
  <order>tracker,action,protocol,srcip,dstip,dstport</order>
</decoder>
```

The regex is a single line in the file and is wrapped here to fit the page. The decoder handles blocked inbound IPv4 traffic only.

### B.5 Local rules, /var/ossec/etc/rules/local\_rules.xml ([D-43](#fig-d-43))

```xml
<group name="cyberwatch,pfsense,">
  <rule id="100100" level="0">
    <decoded_as>cw-pf</decoded_as>
    <description>CyberWatch: pfsense block event</description>
  </rule>

  <rule id="100101" level="8">
    <if_sid>100100</if_sid>
    <field name="tracker">1796077959</field>
    <description>CyberWatch S3: CW_BLOCK_445 blocked SIM01 to WIN01 port 445</description>
  </rule>
</group>

<group name="cyberwatch,sshd,">
  <rule id="100110" level="10" frequency="6" timeframe="120">
    <if_matched_sid>5760</if_matched_sid>
    <same_source_ip />
    <description>CyberWatch S1: six SSH failures from one source in 120 seconds</description>
  </rule>
</group>
```

The file also keeps Wazuh's shipped example rule 100001, which is unused.

### B.6 Sysmon configuration, C:\\Tools\\cw-sysmon.xml ([D-29](#fig-d-29))

```xml
<Sysmon schemaversion="4.90">
  <HashAlgorithms>SHA256</HashAlgorithms>
  <EventFiltering>
    <RuleGroup name="CW_ProcessCreate" groupRelation="or">
      <ProcessCreate onmatch="exclude" />
    </RuleGroup>
    <RuleGroup name="CW_FileCreate" groupRelation="or">
      <FileCreate onmatch="include">
        <TargetFilename condition="begin with">C:\CyberWatch\Evidence\</TargetFilename>
      </FileCreate>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
```

### B.7 SOC01 static address, /etc/systemd/network/10-eth0.network

```ini
[Match]
Name=eth0

[Network]
DHCP=no
Address=10.10.10.10/24
Gateway=10.10.10.1
DNS=10.10.10.1
LinkLocalAddressing=no
IPv6AcceptRA=no
```

### B.8 Recorded SHA-256 values

These values are read from [D-47](#fig-d-47) and [D-29](#fig-d-29). Check them against the screenshots before relying on them.

| File | SHA-256 |
| --- | --- |
| local\_rules.xml (tuned) | `932cbbba9bae48077827b42913510e47611629c8eb70300731da8f1e4b2b7fb3` |
| local\_decoder.xml | `b80824b2d29716f3a48f9db333f0e4cc3bfe1b723e89b8d62f9af94766c7a4ec` |
| fixture\_s1.log | `b070728c19551e40807ca44b0400dbe749d75263c932f4c53425c65073f4fbd6` |
| fixture\_s3.log | `7fbc1f8ed8984fab3d5f65df8dedb2dbdf855747fdcc8b2461dd55c95fc345e7` |
| cw-sysmon.xml (on WIN01) | `C318DAC53A212C20C128C21BEAA245921D12E051E652394993AF3FB474B13B69` |

<a id="appendix-c"></a>

## Appendix C. Trial evidence map

| Trial or activity | Evidence |
| --- | --- |
| Pilot, unscored (2 December, 01:29 to 01:57) | [D-33](#fig-d-33), [D-34](#fig-d-34), [D-35](#fig-d-35), [D-48](#fig-d-48), [D-49](#fig-d-49) |
| B-S1-1 | [D-50](#fig-d-50) (action); [D-56](#fig-d-56) (no repeated-failure alert) |
| B-S2-1 | [D-51](#fig-d-51) (action); [D-56](#fig-d-56) (alert) |
| B-S3-1 | [D-52](#fig-d-52) (action); [D-56](#fig-d-56) (alerts) |
| B-S1-C1 | [D-53](#fig-d-53) (action); [D-56](#fig-d-56) (no alert) |
| B-S2-C1 and B-S2-C2 | [D-54](#fig-d-54) (actions); [D-56](#fig-d-56) (alert for C2 only) |
| Excluded baseline S3 control | [D-55](#fig-d-55) (action); [D-56](#fig-d-56) (alerts at 03:03:29 and 03:03:30) |
| T-S1-1 | [D-58](#fig-d-58) (action); [D-63](#fig-d-63) (alert); [D-45](#fig-d-45) (fixture test) |
| T-S2-1 and T-S2-2 | [D-65](#fig-d-65) and [D-64](#fig-d-64) (Sysmon events); [D-59](#fig-d-59) (action for T-S2-2); [D-63](#fig-d-63) (alerts) |
| T-S3-1 | [D-60](#fig-d-60) (action); [D-63](#fig-d-63) (alerts); [D-44](#fig-d-44) (fixture test) |
| T-S1-C1 | [D-61](#fig-d-61) (action); [D-63](#fig-d-63) (no further 100110 alert) |
| T-S2-C2 | [D-59](#fig-d-59) (action); [D-63](#fig-d-63) (alert at 17:32:12) |
| T-S3-C1 | [D-62](#fig-d-62) (action); [D-63](#fig-d-63) (no 100101 alert after 17:31:38) |
| Clock comparison, 2 December | [D-57](#fig-d-57) |
| Canary completeness check | [D-67](#fig-d-67) |
| Lockout policy check | [D-66](#fig-d-66) |
| Reversible response | [D-62](#fig-d-62) (before); [D-68](#fig-d-68) (block); [D-28](#fig-d-28) (agents); [D-69](#fig-d-69) (recovery); [D-15](#fig-d-15) (final rules) |

The tuned alert listing ([D-63](#fig-d-63)) was taken at about 17:42 UTC on 2 December, after the last tuned trial. The baseline listing ([D-56](#fig-d-56)) was taken after 03:03 UTC.

<a id="appendix-d"></a>

## Appendix D. Evidence screenshots

Every screenshot uploaded to the project folder appears here once. Dashboard screenshots and WIN01's plain Get-Date output display local time (UTC−6); other terminal output is in UTC.

### D.1 Lab build and inventory

<a id="fig-d-1"></a>![Figure D-1](images/FW01.png)

**Figure D-1.** VirtualBox details for FW01: FreeBSD guest, 2 processors, 4096 MB, and three adapters (NAT, CW-MGMT, CW-USERS). File: FW01.png

<a id="fig-d-2"></a>![Figure D-2](images/SOC01.png)

**Figure D-2.** VirtualBox details for SOC01: 4 processors, 8192 MB, the Wazuh 4.14.7 disk (25 GB) and one adapter on CW-MGMT. File: SOC01.png

<a id="fig-d-3"></a>![Figure D-3](images/SIM01.png)

**Figure D-3.** VirtualBox details for SIM01: 4 processors, 4852 MB, a 100 GB disk and one adapter on CW-MGMT. File: SIM01.png

<a id="fig-d-4"></a>![Figure D-4](images/WIN01.png)

**Figure D-4.** VirtualBox details for WIN01: Windows 11, 2 processors, 4096 MB, TPM 2.0 and Secure Boot, one adapter on CW-USERS. File: WIN01.png

<a id="fig-d-5"></a>![Figure D-5](images/LIN01.png)

**Figure D-5.** VirtualBox details for LIN01: Ubuntu, 2 processors, 4096 MB, a 25 GB disk and one adapter on CW-USERS. File: LIN01.png

<a id="fig-d-6"></a>![Figure D-6](images/UpdatedLAN-WAN.png)

**Figure D-6.** pfSense console after interface assignment (18 November): WAN 10.0.2.15 by DHCP, LAN 10.10.10.1/24 and OPT1 10.10.20.1/24. File: UpdatedLAN-WAN.png

<a id="fig-d-7"></a>![Figure D-7](images/FWinfo.png)

**Figure D-7.** pfSense dashboard: host FW01, version 2.9.0-RELEASE (amd64) on FreeBSD 16.0-CURRENT, administered from 10.10.10.50. File: FWinfo.png

<a id="fig-d-8"></a>![Figure D-8](images/CONFIRMpfsense_ALL.png)

**Figure D-8.** Output of arp -a on FW01 (18 November): SIM01 on em1, and WIN01 and LIN01 on em2, with their MAC addresses. SOC01 does not appear in this capture. File: CONFIRMpfsense\_ALL.png

<a id="fig-d-9"></a>![Figure D-9](images/SOC1Network.png)

**Figure D-9.** SOC01: address 10.10.10.10/24 on eth0, replies from the gateway, and the default route (18 November). File: SOC1Network.png

<a id="fig-d-10"></a>![Figure D-10](images/LIN01_CorrectTimeout.png)

**Figure D-10.** LIN01: address 10.10.20.30/24 and default route. The ping to the gateway times out because OPT1 had no rules yet (18 November). File: LIN01\_CorrectTimeout.png

<a id="fig-d-11"></a>![Figure D-11](images/NetworkSettings.png)

**Figure D-11.** VirtualBox host-only network on the host computer at 10.10.10.1/24. No VM adapter is attached to it (see [D-1](#fig-d-1) to [D-5](#fig-d-5)). File: NetworkSettings.png

<a id="fig-d-12"></a>![Figure D-12](images/DHCP%20Server.png)

**Figure D-12.** DHCP settings of the same host-only network. File: DHCP Server.png

### D.2 Firewall policy and connectivity

<a id="fig-d-13"></a>![Figure D-13](images/UpdatedLANRules.png)

**Figure D-13.** LAN rules as first built (30 November). File: UpdatedLANRules.png

<a id="fig-d-14"></a>![Figure D-14](images/UpdatedOPT1Rules.png)

**Figure D-14.** OPT1 rules as first built (30 November). File: UpdatedOPT1Rules.png

<a id="fig-d-15"></a>![Figure D-15](images/LANRULES.png)

**Figure D-15.** LAN rules at the end of the project: the temporary egress rule is disabled and no temporary response rule remains. File: LANRULES.png

<a id="fig-d-16"></a>![Figure D-16](images/OPT1RULES.png)

**Figure D-16.** OPT1 rules at the end of the project: the enrollment rule (TCP 1515) is disabled. The temporary egress rule is shown enabled. File: OPT1RULES.png

<a id="fig-d-17"></a>![Figure D-17](images/CurrentFirewallRules.png)

**Figure D-17.** WAN rules: only the built-in bogon block, and no pass rules. File: CurrentFirewallRules.png

<a id="fig-d-18"></a>![Figure D-18](images/netcat22445test.png)

**Figure D-18.** From SIM01 (30 November): LIN01 port 22 is open and WIN01 port 445 times out. File: netcat22445test.png

<a id="fig-d-19"></a>![Figure D-19](images/pfsenseBlockEntry.png)

**Figure D-19.** pfSense rule detail for the blocked 445 attempt: CW\_Block\_445 on em1, tracker 1796077959. File: pfsenseBlockEntry.png

<a id="fig-d-20"></a>![Figure D-20](images/FWBLOCK_1796077959.png)

**Figure D-20.** Second capture of the same rule detail. File: FWBLOCK\_1796077959.png

<a id="fig-d-21"></a>![Figure D-21](images/FWBLOCK_1796077526.png)

**Figure D-21.** pfSense rule detail for a denied endpoint attempt: CW\_DENY\_INTERNAL on em2, tracker 1796077526. File: FWBLOCK\_1796077526.png

<a id="fig-d-22"></a>![Figure D-22](images/LIN01NETCATtest.png)

**Figure D-22.** From LIN01: SOC01 ports 1514 and 1515 are reachable while enrollment was open. File: LIN01NETCATtest.png

<a id="fig-d-23"></a>![Figure D-23](images/wazuhRules.png)

**Figure D-23.** SOC01 firewalld rules during enrollment: zone bound to eth0, no services, and six source-restricted rules, including TCP 1515 for both endpoints. File: wazuhRules.png

<a id="fig-d-24"></a>![Figure D-24](images/FIREWALLcmd.png)

**Figure D-24.** SOC01 firewalld rules, final: the two 1515 rules are gone, leaving four source-restricted rules. File: FIREWALLcmd.png

<a id="fig-d-25"></a>![Figure D-25](images/SIM01NETCATtest.png)

**Figure D-25.** From SIM01: SOC01 port 443 is open, and ports 9200 and 55000 are refused by the host firewall. File: SIM01NETCATtest.png

### D.3 Telemetry and detection content

<a id="fig-d-26"></a>![Figure D-26](images/WIN01WazuhServiceTest.png)

**Figure D-26.** Manager-side alerts for the WIN01 agent stopping and starting (1 December, 19:46 UTC; the dashboard displays local time, UTC−6). File: WIN01WazuhServiceTest.png

<a id="fig-d-27"></a>![Figure D-27](images/LIN01WazuhServiceTest.png)

**Figure D-27.** Manager-side alerts for the LIN01 agent stopping and starting (1 December, 19:46 UTC). File: LIN01WazuhServiceTest.png

<a id="fig-d-28"></a>![Figure D-28](images/VerifyAGENT.png)

**Figure D-28.** Output of agent\_control -l on SOC01 (2 December): agents 001 (WIN01) and 002 (LIN01) are Active. File: VerifyAGENT.png

<a id="fig-d-29"></a>![Figure D-29](images/WIN01sysmonFILEANDHASH.png)

**Figure D-29.** Sysmon configuration on WIN01 and its SHA-256. File: WIN01sysmonFILEANDHASH.png

<a id="fig-d-30"></a>![Figure D-30](images/SysmonConfigHash.png)

**Figure D-30.** Separate capture of the Sysmon configuration hash. File: SysmonConfigHash.png

<a id="fig-d-31"></a>![Figure D-31](images/WIN01whoamiLog.png)

**Figure D-31.** Manager archive record of a Sysmon event from WIN01 (agent 001) for whoami.exe, decoded by windows\_eventchannel. File: WIN01whoamiLog.png

<a id="fig-d-32"></a>![Figure D-32](images/FailedSSHLogin.png)

**Figure D-32.** Dashboard alert for the first failed SSH login: rule 5760, agent LIN01, source 10.10.10.50, user cwtest, collected from journald. File: FailedSSHLogin.png

<a id="fig-d-33"></a>![Figure D-33](images/sshTEST.png)

**Figure D-33.** Pilot run of S1 on SIM01: five failed logins. File: sshTEST.png

<a id="fig-d-34"></a>![Figure D-34](images/sshTESTlogin.png)

**Figure D-34.** Pilot: a correct login afterwards, showing the account still works. File: sshTESTlogin.png

<a id="fig-d-35"></a>![Figure D-35](images/S1__sshAUTHFAIL.png)

**Figure D-35.** Dashboard list of rule 5760 failures (the first test and the five pilot attempts) and the rule 5715 success that followed (local time, UTC−6). File: S1\_\_sshAUTHFAIL.png

<a id="fig-d-36"></a>![Figure D-36](images/SyslogListener.png)

**Figure D-36.** Wazuh remote blocks in ossec.conf: the agent listener on TCP 1514 and the syslog listener on UDP 514, limited to 10.10.10.1. File: SyslogListener.png

<a id="fig-d-37"></a>![Figure D-37](images/OSSEC.conf.png)

**Figure D-37.** Second capture of the remote blocks, taken at the end of the project. File: OSSEC.conf.png

<a id="fig-d-38"></a>![Figure D-38](images/regexPatternCode.png)

**Figure D-38.** First version of the local decoder, anchored to the start of the line. It did not match and was replaced (see [D-40](#fig-d-40)). File: regexPatternCode.png

<a id="fig-d-39"></a>![Figure D-39](images/correctDecoder.png)

**Figure D-39.** wazuh-logtest on a captured pfSense line: decoded by cw-pf with action, protocol, addresses, port and tracker. File: correctDecoder.png

<a id="fig-d-40"></a>![Figure D-40](images/DECODER.xml.png)

**Figure D-40.** Local decoder, final version. File: DECODER.xml.png

<a id="fig-d-41"></a>![Figure D-41](images/localRulesCUSTOMCode.png)

**Figure D-41.** Local rules file during editing. The mistyped opening tag on the decoded\_as line was corrected before saving (see [D-42](#fig-d-42)). File: localRulesCUSTOMCode.png

<a id="fig-d-42"></a>![Figure D-42](images/localRulesXML.png)

**Figure D-42.** Local rules file after adding the pfSense rules 100100 and 100101. File: localRulesXML.png

<a id="fig-d-43"></a>![Figure D-43](images/RULES.xml.png)

**Figure D-43.** Local rules file, final, including the adapted S1 rule 100110. File: RULES.xml.png

<a id="fig-d-44"></a>![Figure D-44](images/3phasePASS.png)

**Figure D-44.** Fixture test for S3: the captured pfSense line is decoded and raises rule 100101, level 8. File: 3phasePASS.png

<a id="fig-d-45"></a>![Figure D-45](images/logtest_100110.png)

**Figure D-45.** Fixture test for S1: the sixth archived failure line raises rule 100110, level 10. File: logtest\_100110.png

<a id="fig-d-46"></a>![Figure D-46](images/sh256sumHASHES.png)

**Figure D-46.** SHA-256 of the local rules and decoder files (tuned configuration). File: sh256sumHASHES.png

<a id="fig-d-47"></a>![Figure D-47](images/ALLSH256HASHES.png)

**Figure D-47.** SHA-256 of the rules file, the decoder file and the two fixture files. File: ALLSH256HASHES.png

### D.4 Trials

<a id="fig-d-48"></a>![Figure D-48](images/S2__WIN01Cyberwatch.png)

**Figure D-48.** Pilot run of S2 on WIN01 (marker CW-S2-PILOT). File: S2\_\_WIN01Cyberwatch.png

<a id="fig-d-49"></a>![Figure D-49](images/pilotTestSUCCESS.png)

**Figure D-49.** Rules raised during the pilot: 5760 for each SSH failure, 92027 for S2, and no pfSense alert, which exposed the parsing failure. File: pilotTestSUCCESS.png

<a id="fig-d-50"></a>![Figure D-50](images/b-S1-12.png)

**Figure D-50.** B-S1-1: six failed SSH logins from SIM01 between 02:55:08 and 02:56:05 on SIM01's clock. File: b-S1-12.png

<a id="fig-d-51"></a>![Figure D-51](images/B-S2-12.png)

**Figure D-51.** B-S2-1: the S2 command with marker CW-S2-01, after a clock reading of 02:53:54 on WIN01. File: B-S2-12.png

<a id="fig-d-52"></a>![Figure D-52](images/B-S3-12.png)

**Figure D-52.** B-S3-1: three attempts on WIN01 port 445, each timing out. The clock was read afterwards. File: B-S3-12.png

<a id="fig-d-53"></a>![Figure D-53](images/B-S1-C12.png)

**Figure D-53.** B-S1-C1: one failed login followed by a correct login. File: B-S1-C12.png

<a id="fig-d-54"></a>![Figure D-54](images/B-S2-C12.png)

**Figure D-54.** B-S2-C1 and B-S2-C2: Get-Date typed in the session, then run through a new powershell.exe. File: B-S2-C12.png

<a id="fig-d-55"></a>![Figure D-55](images/B-s3-c12.png)

**Figure D-55.** Excluded control: this probe went to WIN01 port 445 instead of LIN01 port 22. File: B-s3-c12.png

<a id="fig-d-56"></a>![Figure D-56](images/4roundSuccess.png)

**Figure D-56.** Baseline alert listing: 92027 for S2 and its control, 100101 for S3, and no repeated-failure alert for S1. The first four lines predate the baseline. File: 4roundSuccess.png

<a id="fig-d-57"></a>![Figure D-57](images/TimeZoneUPDATED.png)

**Figure D-57.** Clock comparison on 2 December: SOC01, LIN01, WIN01 and SIM01 agree within seconds, and FW01 is six hours behind. File: TimeZoneUPDATED.png

<a id="fig-d-58"></a>![Figure D-58](images/T-S1-1.png)

**Figure D-58.** T-S1-1: six failed SSH logins starting at 17:30:01. File: T-S1-1.png

<a id="fig-d-59"></a>![Figure D-59](images/T-S2-1C2.png)

**Figure D-59.** T-S2-2 (marker CW-S2-T1, after a 17:30:38 clock reading) and the control T-S2-C2. File: T-S2-1C2.png

<a id="fig-d-60"></a>![Figure D-60](images/T-S3-1.png)

**Figure D-60.** T-S3-1: three attempts on WIN01 port 445 after a 17:30:58 clock reading. File: T-S3-1.png

<a id="fig-d-61"></a>![Figure D-61](images/T-S1-C.png)

**Figure D-61.** T-S1-C1: one failed login, then a correct login, at 17:32:53. File: T-S1-C.png

<a id="fig-d-62"></a>![Figure D-62](images/T-S3-C1.png)

**Figure D-62.** T-S3-C1: the permitted connection to LIN01 port 22 opens at 17:34:59. File: T-S3-C1.png

<a id="fig-d-63"></a>![Figure D-63](images/Screenshot%202026-12-02%20114225.png)

**Figure D-63.** Tuned alert listing: 100110 for S1 at 17:30:35; 92027 at 17:29:42 and 17:30:42 for the two S2 runs and at 17:32:12 for the control; 100101 for S3 from 17:31:31. File: Screenshot 2026-12-02 114225.png

<a id="fig-d-64"></a>![Figure D-64](images/S2_EVIDENCE.png)

**Figure D-64.** Sysmon Event 11 and Event 1 for the 17:30:41 S2 run: command line, user, process GUID and parent. File: S2\_EVIDENCE.png

<a id="fig-d-65"></a>![Figure D-65](images/S2_EVIDENCE%202.png)

**Figure D-65.** Sysmon events for the earlier S2 run at 17:29:41, with the same command and marker. File: S2\_EVIDENCE 2.png

<a id="fig-d-66"></a>![Figure D-66](images/LockoutCheck.png)

**Figure D-66.** Output of faillock --user cwtest on LIN01: no failure records are held against the account. File: LockoutCheck.png

<a id="fig-d-67"></a>![Figure D-67](images/CANARYlogCheck.png)

**Figure D-67.** Canary counts in the manager archive: 5 Linux markers, 5 Windows markers, and 8 distinct blocked connections in the latest 12 pfSense lines. File: CANARYlogCheck.png

### D.5 Response

<a id="fig-d-68"></a>![Figure D-68](images/TEMP_BLOCK_SSH.png)

**Figure D-68.** pfSense log during the response: SIM01 to LIN01 port 22 blocked by CW\_TEMP\_RESPONSE\_BLOCK\_SSH, tracker 1796214055 (12:21 on FW01's clock, 18:21 UTC). File: TEMP\_BLOCK\_SSH.png

<a id="fig-d-69"></a>![Figure D-69](images/TEMP_SSH_APPROVED.png)

**Figure D-69.** After rollback: LIN01 port 22 is open again at 18:23:40. File: TEMP\_SSH\_APPROVED.png

<a id="appendix-e"></a>

## Appendix E. Action journal

Entries to 1 December 23:49 come from the project's action journal spreadsheet, which was reconstructed from working notes; its times are approximate. Later entries are taken from the timestamps in the screenshots. The status column records what the journal could not confirm.

| Date and time | VM | Action | Result | Status |
| --- | --- | --- | --- | --- |
| 18 Nov 17:22 | LIN01 | First boot hung at vmwgfx graphics errors, then at the Ubuntu logo | Display settings changed and retried; the install later completed | Working notes only |
| 18 Nov 18:27 | LIN01 | Installer hung at reboot with I/O errors after ejecting its disc | VM reset; the installed system booted (Ubuntu 26.10) | Working notes only |
| 18 Nov 19:13 | FW01 | Assigned interfaces at the pfSense console | WAN em0, LAN em1, OPT1 em2 | [D-6](#fig-d-6) |
| 18 Nov 19:16 | Host | Found a VirtualBox host-only network at 10.10.10.1/24 with DHCP enabled | Left in place; no VM attached | [D-11](#fig-d-11), [D-12](#fig-d-12) |
| 18 Nov 19:19 | FW01 | Set LAN 10.10.10.1/24 and OPT1 10.10.20.1/24; WAN on DHCP | Console shows all three interfaces; pfSense 2.9.0-RELEASE | [D-6](#fig-d-6) |
| 18 Nov 19:24 | SOC01 | Identified SOC01 as the Wazuh pre-built VM; eth0 had no IPv4 address | Static address needed through systemd-networkd | Working notes only |
| 18 Nov 19:35 | SOC01 | Network file could not be saved: root disk (25 GB) full | /var/ossec/queue/vd 8.1 GB and vd\_updater 11 GB; space was freed | Method not recorded |
| 18 Nov 19:56 | SOC01 | Static address 10.10.10.10/24 set in 10-eth0.network | Ping to the gateway succeeds | [D-9](#fig-d-9) |
| 18 Nov 20:45 | SIM01 | Replaced mis-named network profiles with one on eth0 at 10.10.10.50/24 | Pings succeed | Working notes only |
| 18 Nov 21:05 | LIN01 | Address first set to 10.10.10.30 by mistake; corrected to 10.10.20.30/24 | Pings to SOC01 and the gateway time out, as expected before OPT1 rules | [D-10](#fig-d-10) |
| 18 Nov 21:18 | WIN01 | Static address 10.10.20.20/24, gateway and DNS 10.10.20.1 | pfSense pings LIN01; WIN01 does not answer ping (Windows Firewall) | Working notes only |
| 18 Nov 21:21 | FW01 | Ran arp -a at the pfSense shell | SIM01, WIN01 and LIN01 visible | [D-8](#fig-d-8) |
| 30 Nov 22:06 | FW01 | Web interface base setup: wizard, admin password, UTC, IPv6 off, DNS Resolver, configuration backup | Reported complete | Individual items not confirmed |
| 30 Nov 22:30 | FW01 | Created aliases and the six OPT1 rules | Order and logging checked | [D-14](#fig-d-14) |
| 30 Nov 22:36 | FW01 | Created the six LAN rules; removed the default allow rules | Checked | [D-13](#fig-d-13) |
| 30 Nov 22:51 | LIN01, FW01 | Install of openssh-server stalled; DNS lookups timed out | DNS Resolver settings corrected; install completed | Exact setting not recorded |
| 30 Nov 22:54 | SIM01 | nc to LIN01:22 and WIN01:445 | Port 22 open; port 445 timed out | [D-18](#fig-d-18) |
| 1 Dec 06:30 | FW01 | Checked the firewall log for the SIM01 to WIN01:445 attempt | Blocked on em1 by CW\_Block\_445, tracker 1796077959 | [D-19](#fig-d-19) |
| 1 Dec 06:34 | FW01, LIN01 | LIN01 tests: SOC01 port 1514, SOC01 port 9200, internet | 1514 open; 9200 blocked by CW\_DENY\_INTERNAL, tracker 1796077526; internet reachable in build mode | [D-21](#fig-d-21), [D-22](#fig-d-22) |
| 1 Dec 06:54 | SOC01 | Installed firewalld and added source-restricted rules | From SIM01: 443 open; 9200 and 55000 refused | [D-23](#fig-d-23), [D-25](#fig-d-25) |
| 1 Dec 19:47 | SOC01, WIN01, LIN01 | Dashboard error 3002 (authorization token) cleared; both agents enrolled | WIN01 is agent 001; LIN01 is agent 002 | [D-26](#fig-d-26), [D-27](#fig-d-27); cause of the error not recorded |
| 1 Dec 20:00 | SOC01, FW01 | Closed enrollment: removed TCP 1515 from firewalld and disabled CW\_ALLOW\_WAZUH\_ENROLL | Port 1515 closed | [D-24](#fig-d-24), [D-16](#fig-d-16) |
| 1 Dec 20:17 | SOC01 | Enabled logall\_json archiving for raw-event checks | Windows events present in archives.json | [D-31](#fig-d-31) |
| 1 Dec 20:44 | WIN01 | Installed Sysmon after fixing two XML typos; corrected a misspelled channel name in the agent configuration | Sysmon events reach the manager | [D-29](#fig-d-29), [D-31](#fig-d-31) |
| 1 Dec 20:57 | LIN01, SIM01 | Confirmed journald collection; created cwtest; one failed SSH login | Rule 5760 alert at the manager | [D-32](#fig-d-32) |
| 1 Dec 23:17 | SOC01, FW01 | Enabled pfSense remote syslog to 10.10.10.10:514; added the syslog listener | The first attempt left the listener in the wrong mode (warning 1213); corrected at 23:46 | [D-36](#fig-d-36) |
| 1 Dec 23:36 | All | Compared clocks | Offsets from SOC01: FW01 +260 s, LIN01 −1 s, SIM01 +9 s, WIN01 −203 s | Readings in working notes; clocks not synchronized |
| 1 Dec 23:49 | All | Took pre-trials snapshots of all five VMs | Named VM-pre-trials | Working notes only |
| 2 Dec 01:29 to 01:57 | SIM01, WIN01, SOC01 | Pilot run of S1, S2 and S3 (unscored) | 5760 and 92027 alerts; no pfSense alert | [D-49](#fig-d-49) |
| 2 Dec 02:10 to 02:45 | SOC01 | Wrote and tested the local decoder cw-pf and rules 100100 and 100101; restarted the manager | Fixture test passes; first live alert at 02:44:34 | [D-44](#fig-d-44), [D-56](#fig-d-56) |
| 2 Dec 02:55 to 03:04 | SIM01, WIN01 | Baseline trials and controls | See Table 2 | [D-56](#fig-d-56) |
| 2 Dec 17:15 | All | Compared clocks | Four VMs within seconds; FW01 six hours behind | [D-57](#fig-d-57) |
| 2 Dec 17:27 | SOC01 | Added rule 100110 and tested it with wazuh-logtest; restarted the manager | Fires on the sixth failure | [D-45](#fig-d-45) |
| 2 Dec 17:29 to 17:35 | SIM01, WIN01 | Tuned trials and controls | See Table 2 | [D-63](#fig-d-63) |
| 2 Dec 18:21 to 18:24 | FW01, SIM01 | Reversible response: temporary SSH block, verification and rollback | Blocked, then restored | [D-68](#fig-d-68), [D-69](#fig-d-69) |
| 2 Dec, about 18:46 | LIN01, WIN01, SIM01 | Sent canary events and counted them in the archive | Counts of 5, 5 and 8 | [D-67](#fig-d-67) |
| 2 Dec, after 18:24 | WIN01, LIN01, SOC01 | Exported the S2 Sysmon events, the lockout check, configuration listings and hashes | Captured | [D-64](#fig-d-64), [D-66](#fig-d-66), [D-47](#fig-d-47) |
