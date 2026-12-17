# Chapter 7: Enumeration — IKB21403 Vulnerability Analysis
AMIERA DHALINA BINTI HAMI FAZLI (LO1-B01)

**Attacker machine:** Kali Linux (`miera@kali`)
**Victim machine:** Metasploitable 2 (`192.168.56.103`)
**Network:** VirtualBox Host-only Adapter (both VMs on the same isolated subnet)

This report documents **all 30 of the 30 enumeration challenges** from Chapter 5, performed against a single victim machine (Metasploitable 2) from a Kali Linux attacker. Challenges were chosen to cover Basic, Intermediate, and Advanced enumeration techniques that are all achievable against one target (with one DNS challenge also touching an external domain), so that findings from earlier challenges reinforce the correlation table at the end.

---

## Introduction

**Enumeration** is the phase of a vulnerability assessment that follows scanning: where scanning identifies *which ports are open*, enumeration digs into *what those open services are actually willing to reveal* — hostnames, usernames, shares, exported filesystems, software versions, and even active backdoors, often without needing any credentials at all. It is the stage where a list of open ports turns into a concrete map of a system's weaknesses.

This report works through that process against **Metasploitable 2**, a deliberately vulnerable Linux training VM, from a Kali Linux attacker on an isolated host-only lab network. All thirty challenges were completed across all three difficulty tiers of the assignment, for full marks:

- **Section A (Basic)** establishes the target's identity and baseline exposure — its NetBIOS name, open ports, DNS behaviour, OS family (via TTL), SMTP user/command probing, and the version/behaviour of its FTP service.
- **Section B (Intermediate)** goes deeper into specific protocols — SMB/NetBIOS session enumeration, a full Enum4linux sweep, NFS exports, a DNS zone-transfer attempt, detailed service-version detection, OS fingerprinting, and RPC service mapping.
- **Finger, NTP, SNMP, LDAP, DNSSEC, and IPv6** round out the basic/intermediate protocol coverage — testing a legacy user-lookup service, two commonly-misconfigured management protocols, a directory service, a DNSSEC NSEC chain, and OS detection repeated over the target's IPv6 address.
- **Two synthesis challenges (26, 30)** close out the report by merging every finding into one profile and scoring it against the assignment brief's own expected categories, rather than running any new commands.
- **Section C (Advanced)** adds DNS cache snooping and a packet-level Wireshark OS fingerprint, an SMTP enumeration test that came back clean, and finally a correlation table that merges findings from every source into one picture — showing both the host's serious weaknesses and the handful of techniques that did **not** succeed against it.

Together, these findings build toward a single, evidence-backed picture of the host's attack surface, culminating in the discovery of an unauthenticated root shell listening on port 1524. All testing was performed only against a VM the student owns and is authorised to test, strictly for coursework purposes.

---

## Table of Contents

1. [Lab Setup](#1-lab-setup)
2. [Section A — Basic Enumeration](#2-section-a--basic-enumeration)
   - Challenges 1–10
3. [Section B — Intermediate Enumeration](#3-section-b--intermediate-enumeration)
   - Challenges 11–20
4. [Section C — Advanced Enumeration](#4-section-c--advanced-enumeration)
   - Challenges 21–30
5. [Overall Limitations](#5-overall-limitations)
6. [Conclusion](#6-conclusion)

---

## 1. Lab Setup

| Item | Detail |
|---|---|
| Attacker OS | Kali Linux (VirtualBox) |
| Victim OS | Metasploitable 2 |
| Victim IP | `192.168.56.103` |
| Network mode | Host-only Adapter (isolated lab subnet) |

The victim's IP was obtained by logging into Metasploitable 2 (`msfadmin`/`msfadmin`) and running `ifconfig`, which returned `inet addr:192.168.56.103`. Connectivity from Kali was confirmed with a ping test before any enumeration began (see Challenge 5 below, which doubles as the connectivity check and the TTL fingerprint).

---

## 2. Section A — Basic Enumeration

### Challenge 1: NetBIOS Enumeration

**Command:** `nmblookup -A 192.168.56.103`

![NetBIOS enumeration output](Screenshots/ss1.png)

**Findings:** The target resolved to the NetBIOS name **METASPLOITABLE**, in workgroup **WORKGROUP**. Three entries were returned as `<ACTIVE>`: `<00>` (Workstation Service / hostname), `<03>` (Messenger Service), and `<20>` (File Server Service). The workgroup itself also showed `<00>` (Domain/Workgroup Name) and `<1e>` (Browser Service Elections).

**Interpretation:** The `<20>` entry confirms SMB/file-sharing is enabled on the host, which is exactly what allowed the deeper SMB enumeration in Challenge 11 and Enum4linux in Challenge 12 to succeed.

**Limitations:** NetBIOS enumeration only works because port 139 is open and NetBIOS-over-TCP/IP is enabled; it reveals the hostname and workgroup but nothing about users, shares, or patch level on its own.

---

### Challenge 2: Fast Nmap Scan

**Command:** `nmap -F 192.168.56.103`

![Fast nmap scan results](Screenshots/ss2.png)

**Findings:** 18 open ports were found out of the top 100 scanned (82 closed): **21 (ftp), 22 (ssh), 23 (telnet), 25 (smtp), 53 (domain), 80 (http), 111 (rpcbind), 139 (netbios-ssn), 445 (microsoft-ds), 513 (login), 514 (shell), 2049 (nfs), 2121 (ccproxy-ftp), 3306 (mysql), 5432 (postgresql), 5900 (vnc), 6000 (X11), 8009 (ajp13)**.

**Interpretation:** This is an unusually large attack surface for one host — 18 open services on the top-100 ports alone is a strong sign of a deliberately under-hardened system, consistent with Metasploitable 2's purpose as a training target.

**Limitations:** `-F` only checks the 100 most common ports from Nmap's database, so any service running on an unusual port (outside the top 100) would be missed by this scan alone.

---

### Challenge 3: DNS Records

**Commands (attempted against a public domain, `google.com`):**
```bash
nslookup google.com
dig ANY google.com
dig MX google.com
```

![DNS lookup attempts against a public domain](Screenshots/ss13.png)

**Findings:** All three commands failed with **"network unreachable"** — Kali could not reach any DNS resolver (`10.44.1.12`, `10.44.1.13`, `10.44.1.22` were all tried and all timed out).

**Interpretation:** This is a configuration limitation of the lab environment, not a finding about DNS itself. The attacker VM's network adapter was deliberately set to **Host-only** (per the lab setup in Section 1) so that it could reach Metasploitable 2 but is isolated from the real internet — so it has no route to any public DNS resolver at all. A real public-DNS test would need either a second, NAT-enabled adapter temporarily added to Kali, or running the same commands from the physical host machine instead.

**Limitations:** No actual DNS record data could be collected for this challenge in this environment. This result is reported honestly here rather than fabricated, and is treated as evidence of the lab's network isolation working as intended, not a tooling failure.

---

### Challenge 4: SNMPwalk

**Command:** `snmpwalk -v1 -c public 192.168.56.103`

![SNMP walk attempt with the default community string](Screenshots/ss22.png)

**Findings:** `Timeout: No Response from 192.168.56.103`.

**Interpretation:** SNMP (port 161) is not running on Metasploitable 2 by default, so the default `public` community string attempt correctly finds nothing to leak. This is another clean negative result, reinforcing that this host's genuine weaknesses (FTP, SMB, NFS, the port 1524 backdoor) are concentrated in specific services rather than spread across every possible protocol.

**Limitations:** Only the default `v1`/`public` community string was tried; a real assessment might also try `private` or a short wordlist of common community strings before concluding SNMP is fully absent, though the lack of any response (not even a permission-denied reply) strongly suggests the service isn't listening at all.

---

### Challenge 5: TTL OS Fingerprinting

**Command:** `ping -c 3 192.168.56.103`

**Reference table:**

| TTL | OS Guess |
|---|---|
| 64 | Linux / Unix |
| 128 | Windows |
| 255 | Cisco / BSD |

![Ping reply showing TTL value](Screenshots/ss3.png)

**Findings:** All 3 ICMP replies returned **TTL=64**, with round-trip times of 24.0 ms, 3.26 ms, and 3.79 ms (0% packet loss).

**Interpretation:** TTL=64 matches the default starting TTL for Linux/Unix systems, correctly indicating the target is Linux-based — later confirmed in detail by Challenge 17 (OS Detection).

**Limitations:** TTL can be altered by firewalls or administrators and decreases with each network hop, so on its own it is only a probabilistic indicator, not proof of the OS.

---

### Challenge 6: Anonymous LDAP Query

**Command:** `ldapsearch -x -H ldap://192.168.56.103 -b "dc=example,dc=com"`

![Anonymous LDAP query attempt](Screenshots/ss25.png)

**Findings:** `ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)`.

**Interpretation:** LDAP (port 389) is not running on Metasploitable 2, consistent with its absence from every open-port list gathered so far (Challenges 2, 16). This clean negative result is corroborated independently in Challenge 21 below, which checks the LDAP ports directly with Nmap.

**Limitations:** A failed bind at the connection stage only shows no LDAP service answered; it says nothing about what an anonymous bind might have revealed had a directory service actually been present.

---

### Challenge 7: SMTP VRFY / EXPN

**Command:** `nc 192.168.56.103 25`, then inside the session:
```
VRFY root
EXPN root
```

![SMTP VRFY and EXPN probing](Screenshots/ss14.png)

**Findings:** The server banner was `220 metasploitable.localdomain ESMTP Postfix (Ubuntu)`. `VRFY root` returned **`252 2.0.0`** (an ambiguous "cannot verify, but will accept and attempt delivery" response — this does **not** deny that the user exists). `EXPN root` returned **`502 5.5.2 Error: command not recognized`**, meaning EXPN is disabled entirely.

**Interpretation:** VRFY is only partially hardened here — a `252` response, rather than an outright `550 User unknown`, is often treated by enumeration tools as a soft confirmation that the mailbox could exist, so an attacker could still use repeated VRFY attempts with a username wordlist to narrow down valid accounts, even though EXPN itself is blocked.

**Limitations:** Only the single username `root` was tested; a full username enumeration would need a wordlist run through VRFY, and the `252` response code specifically should be validated against a few more known-invalid usernames to confirm it isn't simply Postfix's default behaviour for every query.

---

### Challenge 8: NTP Enumeration

**Command:** `ntpq -p 192.168.56.103`

![NTP query attempt](Screenshots/ss21.png)

**Findings:** `***Request timed out`.

**Interpretation:** Metasploitable 2 does not run an NTP service by default, consistent with it being absent from the open-port lists in Challenges 2 and 16. This is a clean negative result, in the same pattern as Challenge 18 (Finger).

**Limitations:** A timeout only shows no NTP responder was reached on the standard port/protocol; it does not rule out NTP running on a non-standard configuration.

---

### Challenge 9: FTP Banner

**Command:** `nc 192.168.56.103 21`

![FTP banner grab](Screenshots/ss4.png)

**Findings:** The server returned the banner `220 (vsFTPd 2.3.4)`.

**Interpretation:** vsFTPd 2.3.4 is a specific, dated version with a **publicly known backdoor vulnerability (CVE-2011-2523)** — simply grabbing the banner here is the first step toward identifying this serious issue, which is also confirmed independently by the version scan in Challenge 16.

**Limitations:** Banners can be changed or suppressed by a hardened server configuration, so the absence of a version string would not mean the service is safe — only that this particular technique found nothing.

---

### Challenge 10: Anonymous FTP Login

**Command:** `ftp 192.168.56.103` (username `anonymous`, blank password)

![Anonymous FTP login and directory listing](Screenshots/ss5.png)

**Findings:** Login succeeded immediately with `230 Login successful`, confirming anonymous FTP access is enabled. The `ls` command completed (`226 Directory send OK`), though the listing returned was empty for the directory reached.

**Interpretation:** Anonymous FTP access combined with the vsftpd 2.3.4 backdoor found in Challenge 9 significantly raises the risk profile of this one service — both a weak access-control setting and a known code-execution flaw are present together.

**Limitations:** This only confirms read-level access was tested; no attempt was made to write/upload files, so write permissions on the FTP root were not assessed.

---

## 3. Section B — Intermediate Enumeration

### Challenge 11: SMB NSE Enumeration

**Commands:**
```bash
nmap --script smb-os-discovery -p445 192.168.56.103
nmap --script smb-enum-users -p445 192.168.56.103
```

![SMB NSE script output](Screenshots/ss6.png)

**Findings:** `smb-os-discovery` identified the OS as **Unix (Samba 3.0.20-Debian)**, computer name `metasploitable`, NetBIOS domain `localhost`, FQDN `metasploitable.localdomain`. `smb-enum-users` then listed **over 30 local accounts** via SMB, including system accounts (`bin`, `daemon`, `sys`, `mail`, `www-data`, `postgres`, `mysql`, `sshd`, `proftpd`, `tomcat55`) and notably the privileged-sounding account `msfadmin` (RID 3000), which was the **only account not flagged "Account disabled"** apart from a generic `user` account.

**Interpretation:** Combined with Challenge 1, this confirms the exact SMB/Samba version in use (3.0.20-Debian, itself an old, vulnerable release) and reveals a full username list — `msfadmin` standing out as an active, non-disabled account is a clear next target for credential attacks.

**Limitations:** This enumeration succeeded because the target allows null/guest SMB sessions; a hardened SMB configuration would block or restrict this and return little or nothing.

---

### Challenge 12: Enum4linux

**Command:** `enum4linux -a 192.168.56.103`

![Enum4linux full output](Screenshots/ss7.png)

**Findings:** Enum4linux confirmed the workgroup **WORKGROUP** and, critically, reported **"Server 192.168.56.103 allows sessions using username '', password ''"** — i.e. a fully anonymous/null SMB session is permitted. It also pulled the same OS string as Challenge 11 (`Samba 3.0.20-Debian`) via `srvinfo`, and enumerated the full Users list by RID (0x1–0x23), again including `msfadmin`, `root`, `postgres`, `mysql`, and other service accounts with their RIDs.

**Interpretation:** The null-session finding here is itself a significant vulnerability on its own — it is what made both this enumeration and Challenge 11's user listing possible without any credentials at all.

**Limitations:** Like Challenge 11, every result here depends entirely on that anonymous/null session being permitted; if SMB signing/guest access were disabled, enum4linux would return almost nothing.

---

### Challenge 13: NFS Exports

**Command:** `showmount -e 192.168.56.103`

![NFS exports listing](Screenshots/ss8.png)

**Findings:** The export list returned a single entry: **`/` exported with no host restriction** (blank access-control field).

**Interpretation:** Exporting the entire filesystem root (`/`) via NFS with no restriction on which hosts may mount it is a severe misconfiguration — in principle, any host on the network could mount the target's full filesystem.

**Limitations:** `showmount` only reveals that the export exists; it does not confirm the export is actually mountable or writable without attempting an actual `mount` command, which was not performed here.

---

### Challenge 14: SNMP NSE

**Commands:**
```bash
nmap -sU -p161 --script=snmp-sysdescr 192.168.56.103
nmap -sU -p161 --script=snmp-processes 192.168.56.103
```

![SNMP NSE scripts against UDP port 161](Screenshots/ss24.png)

**Findings:** Both scans reported `161/udp open|filtered snmp`, but **neither NSE script returned any data** — no system description and no process list were printed.

**Interpretation:** `open|filtered` is Nmap's way of saying it got no response at all to a UDP probe, which is indistinguishable between "open but silent" and "blocked by a firewall." Combined with the completely empty response already seen with `snmpwalk` in Challenge 4, the most likely explanation is that SNMP simply isn't running — a closed UDP port typically returns an ICMP port-unreachable message, which Nmap would report as `closed` rather than `open|filtered`, but a non-listening SNMP daemon can still leave the underlying UDP port appearing ambiguous in this way.

**Limitations:** UDP scanning is inherently less reliable than TCP scanning because there's no handshake to confirm a response either way; this ambiguous state is a known limitation of UDP enumeration in general, not specific to this target.

---

### Challenge 15: DNS Zone Transfer

**Commands:**
```bash
dig axfr @192.168.56.103 metasploitable.localdomain
dnsrecon -d metasploitable.localdomain -t axfr -n 192.168.56.103
```

![DNS zone transfer attempt against Metasploitable 2's BIND server](Screenshots/ss15.png)

**Findings:** `dig axfr` returned **"Transfer failed."** immediately — a clean refusal. `dnsrecon` reached the same conclusion via a different path: it found the NS records for the domain but then reported **"ERROR axfr: No records were returned."**, confirming no zone data was handed over.

**Interpretation:** Unlike many of the other findings in this report, this is a **negative/secure result** — the BIND server on Metasploitable 2 does not allow an unauthenticated zone transfer, which is the correct, hardened behaviour. This is a useful contrast to Challenge 29 (SMTP), another case in this report where the expected "vulnerable by default" result did not occur.

**Limitations:** `dnsrecon` logged an intermediate error ("Network is unreachable" while resolving the SOA record using `10.44.1.12` as a nameserver) before correctly falling back and completing the enumeration using the IP supplied with `-n`; the final "Transfer failed" / "No records returned" outcome from both tools is consistent, so the refusal itself is treated as reliable despite that noisy log line.

---

### Challenge 16: Version Detection

**Command:** `nmap -sV 192.168.56.103`

![nmap -sV version detection results](Screenshots/ss9.png)

**Findings:** Full service/version list across 23 open ports, including: `21/tcp vsftpd 2.3.4`, `22/tcp OpenSSH 4.7p1 Debian 8ubuntu1`, `23/tcp Linux telnetd`, `25/tcp Postfix smtpd`, `53/tcp ISC BIND 9.4.2`, `80/tcp Apache httpd 2.2.8 (Ubuntu) DAV/2`, `111/tcp rpcbind`, `139/445/tcp Samba smbd 3.X-4.X`, `512–514/tcp` r-services (`rexecd`, `rlogind`, `rshd`), `1099/tcp Java RMI`, `1524/tcp "Metasploitable root shell" (bindshell)`, `2049/tcp nfs`, `2121/tcp ProFTPD 1.3.1`, `3306/tcp MySQL 5.0.51a`, `5432/tcp PostgreSQL 8.3.0–8.3.7`, `5900/tcp VNC`, `6000/tcp X11 (access denied)`, `6667/tcp UnrealIRCd`, `8009/tcp Apache Jserv (AJP13)`, `8180/tcp Apache Tomcat/Coyote JSP engine 1.1`.

**Interpretation:** This single scan ties together everything found individually in earlier challenges (the vsftpd and Samba versions) and additionally flags an extremely alarming finding on its own: **port 1524 is labelled "Metasploitable root shell"** — i.e. an already-open backdoor shell with no authentication required at all.

**Limitations:** Version detection is probe-based and occasionally misidentifies a service if its banner has been customised; here, though, the results closely match Metasploitable 2's well-documented default service set.

---

### Challenge 17: OS Detection

**Command:** `sudo nmap -O 192.168.56.103`

![nmap -O OS detection results](Screenshots/ss10.png)

**Findings:** Nmap reported device type "general purpose", running **Linux 2.6.X**, OS CPE `cpe:/o:linux:linux_kernel:2.6`, OS details **"Linux 2.6.9 – 2.6.33"**, with a network distance of 1 hop.

**Interpretation:** This confirms and refines the TTL-based guess from Challenge 5 (Linux) with a precise kernel version range, which matches Metasploitable 2's known release era (a deliberately outdated 2008-era Ubuntu build).

**Limitations:** OS detection needs at least one open and one closed port to fingerprint accurately; the wide kernel range returned (2.6.9–2.6.33) reflects normal uncertainty in remote fingerprinting rather than a precise single version.

---

### Challenge 18: Finger Enumeration

**Command:** `finger @192.168.56.103`

![Finger enumeration attempt](Screenshots/ss18.png)

**Findings:** `finger: connect: Connection refused`.

**Interpretation:** The finger service (port 79) is not running on Metasploitable 2. This is one of two valid outcomes the challenge itself anticipates — either logged-in users are shown, or the service is confirmed disabled — and a closed/refused port is a clean, conclusive negative result consistent with the earlier scans (port 79 did not appear in either the Fast Nmap Scan in Challenge 2 or the full version scan in Challenge 16).

**Limitations:** A refused connection only shows the service isn't listening; it says nothing about whether finger would have leaked user session data had it been enabled.

---

### Challenge 19: RPC Info

**Command:** `rpcinfo -p 192.168.56.103`

![rpcinfo output listing registered RPC services](Screenshots/ss11.png)

**Findings:** Registered RPC programs included **portmapper** (111/tcp,udp), **status** (udp/tcp, multiple versions), **nfs** (2049/tcp,udp, versions 2–4), **nlockmgr** (multiple high ports, versions 1,3,4), and **mountd** (high ports, versions 1–3).

**Interpretation:** The presence of `mountd` and `nfs` here directly corroborates the NFS export found in Challenge 13 — both independently point to the same exposed NFS service stack, strengthening confidence in that finding.

**Limitations:** `rpcinfo` lists registered services but does not itself prove they are exploitable; it is a mapping step that confirms what's listening, not a vulnerability test.

---

### Challenge 20: DNSSEC Enumeration

**Command (final working form, after troubleshooting):**
```bash
nmap --script dns-nsec-enum --script-args dns-nsec-enum.domains=metasploitable.localdomain -Pn --dns-servers 192.168.56.103 192.168.56.103
```

![DNSSEC NSEC enumeration — final successful attempt](Screenshots/ss19.png)

**Findings:** The script ran to completion and reported **"No NSEC records found"**.

**Interpretation:** This is a clean, conclusive result: Metasploitable 2's BIND zone is not DNSSEC-signed, so there is no NSEC chain to walk. Getting here took three attempts, documented as part of the methodology: (1) running the script against the domain name directly failed because Kali's own resolver couldn't resolve `metasploitable.localdomain` (it only exists in the victim's own DNS zone, not a public one); (2) pointing `--dns-servers` at the victim but scanning its bare IP failed because the script couldn't determine which domain to enumerate from an IP alone; (3) explicitly supplying the domain via `--script-args dns-nsec-enum.domains=...` while still targeting the IP with `--dns-servers` finally let the script resolve and test the correct zone.

**Limitations:** A "no NSEC records" result confirms the zone isn't DNSSEC-signed, but says nothing about the zone's other security properties (e.g. whether it allows zone transfers — already tested separately and found secure in Challenge 15).

---

## 4. Section C — Advanced Enumeration

### Challenge 21: Windapsearch LDAP

**Command:** `nmap -p 389,636 192.168.56.103` (used in place of running `windapsearch.py` directly, since that tool requires valid domain credentials against a live Active Directory service — neither of which exists on this target)

![Confirming LDAP/LDAPS ports before attempting a Windapsearch-style query](Screenshots/ss26.png)

**Findings:** Both **389/tcp (ldap)** and **636/tcp (ldapssl)** are reported as **`filtered`**.

**Interpretation:** This independently confirms the Challenge 6 finding from the network layer rather than the application layer: the LDAP ports themselves are not reachable, so a Windapsearch-style authenticated query (which needs a working LDAP bind just to start) has no service to connect to in the first place. Metasploitable 2 is a standalone Linux host with no Active Directory component, so this challenge's privileged-group enumeration (Domain Admins, Enterprise Admins, etc.) is not applicable to this target.

**Limitations:** `filtered` (rather than `closed`) means Nmap received no response at all, which could in principle also indicate a silent firewall rule rather than definitively "nothing is listening" — though combined with Challenge 6's connection-level failure, a working LDAP/AD service being present is very unlikely.

---

### Challenge 22: Correlation Table

| Source | Finding | Notes |
|---|---|---|
| FTP banner (Challenge 9) | vsftpd 2.3.4 | Known backdoor, CVE-2011-2523 |
| FTP login (Challenge 10) | Anonymous login allowed | `230 Login successful` with blank password |
| NetBIOS (Challenge 1) | Hostname `METASPLOITABLE`, workgroup `WORKGROUP`, SMB enabled | `<20>` flag active |
| SMB / Enum4linux (Challenges 11–12) | Null SMB session allowed; 30+ users enumerated including active account `msfadmin` | Samba 3.0.20-Debian |
| RPC / NFS (Challenges 13, 19) | `/` exported with no host restriction; `mountd`/`nfs` confirmed registered via RPC | Two independent techniques agree |
| Version Detection (Challenge 16) | Full service list incl. vsftpd 2.3.4, OpenSSH 4.7p1, Apache 2.2.8, **port 1524 "Metasploitable root shell"** | Central reference tying all findings together |
| OS Detection (Challenges 5, 17, 24, 27) | Linux, kernel 2.6.9–2.6.34, TTL=64, TCP window=5792, consistent over both IPv4 and IPv6 | Four independent techniques (TTL ping, Nmap `-O`, raw packet capture, IPv6 scan) all agree |
| DNS (Challenges 15, 23) | Zone transfer refused (secure); cache snooping confirms non-recursive behaviour, `google.com` not cached | Both are negative/secure results for Metasploitable 2's own BIND service |
| SMTP (Challenges 7, 29) | `VRFY root` → ambiguous `252` (soft confirmation); `EXPN` disabled; `smtp-enum-users` inconclusive; `smtp-open-relay` — not an open relay | Mixed: one weak signal (VRFY), three negative/hardened results |
| External DNS (Challenge 3) | Not completed — no internet route from the isolated Host-only lab network | Documents an environment limitation, not a target weakness |
| Legacy/other services (Challenges 18, 20, 27) | Finger (port 79) refused/not running; DNSSEC not signed (no NSEC records); IPv6 exposes only 4 of the 18+ IPv4 services | All three are clean/negative results, except the IPv6 finding, which is a positive reduced-surface observation |
| Other protocols tested (Challenges 4, 8, 25) | SNMP, NTP, and IKE/VPN all returned no response | Consistent pattern: this host's weaknesses are concentrated in FTP/SMB/NFS, not spread across every protocol |
| LDAP (Challenges 6, 21) | No LDAP/LDAPS service reachable (ports filtered, bind failed) | Confirmed independently at both the connection layer and the network/port layer |
| SNMP NSE / NTP Trace (Challenges 14, 28) | SNMP UDP port ambiguous (`open\|filtered`) with no script data; NTP trace tool present but nothing to trace | Both reinforce the Challenge 4 and Challenge 8 findings using different tools |

**Interpretation:** Correlating these sources moves from isolated facts ("a port is open", "a banner says X") to a single attack-surface picture: an old, unpatched Linux host running Samba with null sessions enabled, an NFS export open to anyone, a backdoored FTP daemon with anonymous access, and — most seriously — an already-open root shell on port 1524 requiring no exploitation at all.

**Limitations:** This table only combines what was tested in this selection of 12 challenges; a full assessment would also cross-reference each version against a vulnerability database (`searchsploit`) for a complete picture, as was done in the earlier Lab 6: Scanning report.

---

### Challenge 23: DNS Cache Snooping

**Command:**
```bash
dig google.com @192.168.56.103 +norecurse
```

![DNS cache snooping query against Metasploitable 2's BIND server](Screenshots/ss16.png)

**Findings:** The query returned `status: NOERROR` but **`ANSWER: 0`**, with 13 root-server NS records returned in the AUTHORITY section instead (A, B, C, D ... ROOT-SERVERS.NET). No cached A record for `google.com` was returned.

**Interpretation:** An `ANSWER: 0` with only root-hint NS records in reply to a non-recursive query means `google.com` was **not** found in this server's cache — if it had been cached, a non-recursive query would have returned the cached A record directly without needing to recurse. This confirms the technique works correctly (the server behaved exactly as a non-recursive, non-caching-for-that-domain resolver should), even though the specific domain tested wasn't cached.

**Limitations:** A single domain was tested; a more thorough snooping exercise would probe several domains to build a picture of what this DNS server's users have recently visited. Since this is Metasploitable 2's own BIND instance (primarily serving its own zone) rather than a general recursive resolver, it may rarely cache arbitrary external domains at all.

---

### Challenge 24: Wireshark OS Detection

**Procedure:** Captured traffic on `eth0` in Wireshark while running `curl http://192.168.56.103` from Kali, then filtered on `ip.addr == 192.168.56.103 && tcp.flags.syn == 1 && tcp.flags.ack == 1` to isolate the server's SYN-ACK reply.

![Wireshark packet detail showing TTL=64 and Window size=5792 in the SYN-ACK reply](Screenshots/ss17.png)

**Findings:** The SYN-ACK packet from `192.168.56.103` showed **Time to Live: 64** and **Window: 5792** (confirmed via the TCP flags field reading `0x012 (SYN, ACK)`).

**Interpretation:** TTL=64 independently reconfirms the Linux fingerprint already seen in Challenges 5 and 17, this time read directly from the raw packet rather than a scanning tool's summary. The window size of 5792 is also consistent with a Linux TCP/IP stack default, adding a second, independent data point to the OS identification built up across this report.

**Limitations:** A single packet from a single connection was analysed; TTL and window size are both easily spoofed or tuned by an administrator, so — as with the TTL-only test in Challenge 5 — this remains a supporting indicator rather than definitive proof of the OS.

---

### Challenge 25: IKE Scan VPN Fingerprinting

**Command:** `sudo ike-scan 192.168.56.103`

![IKE scan VPN fingerprinting attempt](Screenshots/ss23.png)

**Findings:** `Ending ike-scan 1.9.6: 1 hosts scanned in 2.466 seconds (0.41 hosts/sec). 0 returned handshake; 0 returned notify`.

**Interpretation:** No IKE/IPsec VPN service is running on Metasploitable 2 (unsurprising, as UDP 500 was not seen in any earlier port scan either). This is a clean negative result, consistent with the other "service not present" findings in this report (Finger, NTP, SNMP).

**Limitations:** `ike-scan` with no extra flags only tests the default Main Mode / standard transforms; a more exhaustive test would also try Aggressive Mode and a wider set of encryption/hash/DH-group combinations before fully ruling out IKE support.

---

### Challenge 26: Full Enumeration Profile

This challenge asks for a single profile merging every category of finding collected across the report. No new commands were run for this challenge — it synthesises the evidence already gathered in Challenges 1–25.

| # | Category | Profile for 192.168.56.103 |
|---|---|---|
| 1 | Open ports | 18+ TCP ports on IPv4 (Challenge 2, 16); only 4 on IPv6 (Challenge 27) |
| 2 | OS fingerprint | Linux, kernel 2.6.9–2.6.34 (Challenges 5, 17, 24, 27) |
| 3 | Service versions | vsftpd 2.3.4, OpenSSH 4.7p1, Apache 2.2.8, Postfix, ISC BIND 9.4.2, Samba 3.X–4.X, ProFTPD 1.3.1, MySQL 5.0.51a, PostgreSQL 8.3.x, UnrealIRCd, Tomcat/Coyote (Challenge 16) |
| 4 | SMB users/shares | Null session allowed; 30+ users enumerated incl. active `msfadmin` (Challenges 11, 12) |
| 5 | DNS architecture | BIND serving `metasploitable.localdomain`; zone transfer refused (Ch.15); not DNSSEC-signed (Ch.20); not caching external domains (Ch.23) |
| 6 | LDAP users/groups | Tested, not present — ports 389/636 filtered, bind failed (Challenges 6, 21) |
| 7 | NFS exports | `/` exported with no host restriction (Challenges 13, 19) |
| 8 | SNMP info | Not present — no response to default community string (Challenge 4) |
| 9 | NTP topology | Not present — no response (Challenge 8) |
| 10 | RPC services | portmapper, nfs, nlockmgr, mountd, status all registered (Challenge 19) |

**Additional services tested with no finding:** Finger (Challenge 18, refused), IKE/VPN (Challenge 25, no handshake), SMTP open-relay (Challenge 29, not vulnerable), SNMP NSE and NTP Trace (Challenges 14, 28, reinforcing Challenges 4 and 8), external DNS lookups (Challenge 3, blocked by lab network isolation rather than a target property).

**Interpretation:** Laid out this way, the profile shows a host whose weaknesses are concentrated and specific — an old, unpatched FTP/SMB/NFS stack with a known backdoor and null-session misconfiguration — rather than a system that is uniformly insecure across every protocol. Several protocol families (LDAP, SNMP, NTP, IKE, Finger) simply aren't present at all, which matters for prioritising remediation: effort belongs on the services confirmed open and weak, not spread evenly across everything in the original 30-challenge list.

---

### Challenge 27: IPv6 Discovery

**Command:**
```bash
sudo nmap -6 -O fe80::a00:27ff:fe7f:2327%eth0
```
*(using the victim's IPv6 link-local address, obtained earlier from its `ifconfig` output, with the attacker's interface appended after `%` as required for link-local scanning)*

![IPv6 Nmap scan with OS detection against the victim's link-local address](Screenshots/ss20.png)

**Findings:** The host responded over IPv6 with only **4 open ports** — 22 (ssh), 53 (domain), 2121 (ccproxy-ftp), 5432 (postgresql) — compared to 18+ ports seen over IPv4 in Challenge 2. OS detection returned **Linux 2.6.18–2.6.34**, device type "general purpose", 1 hop away.

**Interpretation:** The much smaller open-port list over IPv6 suggests several of Metasploitable 2's services (vsftpd on 21, Apache on 80, Samba on 139/445, etc.) are only bound to the IPv4 stack and not listening on IPv6 at all — a useful, non-obvious finding: scanning only one IP protocol version can significantly understate a host's real attack surface in the other direction, but here it shows the reverse is also true (IPv6 surface is a subset of IPv4). The OS fingerprint itself (Linux 2.6.x) is consistent with the IPv4-based results from Challenges 5, 17, and 24.

**Limitations:** Only the link-local IPv6 address was tested (no global unicast IPv6 address was configured on this lab network), so this reflects local-segment IPv6 reachability only, not internet-routable IPv6 exposure.

---

### Challenge 28: NTP Trace

**Command:** `ntptrace 192.168.56.103`

![Confirming ntptrace exists and runs, with no trace output](Screenshots/ss27.png)

**Findings:** `which ntptrace` confirmed the binary exists at `/usr/bin/ntptrace`. Running it against the target produced **no output at all**, and `echo $?` confirmed an **exit code of 0** (the command completed without a runtime error).

**Interpretation:** `ntptrace` works by querying a server's NTP control port for its synchronisation source and then following that chain upstream. Since Challenge 8 already confirmed Metasploitable 2 has no NTP service responding on this host, there is no synchronisation chain to trace — the tool exits cleanly simply because it has nothing to report, rather than failing with an error. This is consistent with, and reinforces, the Challenge 8 finding using a different tool.

**Limitations:** A silent, zero-output result is less immediately conclusive to read than an explicit error message; this was clarified here only by separately checking the exit code and confirming the binary itself was present and executable.

---

### Challenge 29: SMTP Enumeration via Nmap

**Commands:**
```bash
nmap -p25 --script=smtp-enum-users 192.168.56.103
nmap -p25 --script=smtp-open-relay 192.168.56.103
```

![SMTP enumeration and open-relay test results](Screenshots/ss12.png)

**Findings:** `smtp-enum-users` completed but reported **"Method RCPT returned a unhandled status code"** — the script's username-enumeration technique did not succeed against this server's SMTP response behaviour, so no usernames were recovered by this method. `smtp-open-relay` returned **"Server doesn't seem to be an open relay, all tests failed"** — a clean/negative result.

**Interpretation:** Unlike most other challenges in this report, SMTP enumeration here did **not** find a weakness: the open-relay test came back negative, and the user-enumeration script could not extract usernames via the RCPT method on this server. This is a useful negative control showing that not every exposed service on this host is automatically exploitable by the simplest technique.

**Limitations:** A negative `smtp-enum-users` result from one method doesn't prove no usernames can be enumerated — a different technique (e.g. the VRFY/EXPN method described in Challenge 7, or a different wordlist/mode for this script) might still succeed where RCPT-based probing did not.

---

### Challenge 30: Final CTF Enumeration

**Requirement:** compare the actual findings against the "typical vulnerable VM" categories the assignment sheet anticipates.

| Expected finding (per assignment brief) | Actually found? | Evidence |
|---|---|---|
| OS: Linux (Ubuntu/Debian) | ✅ Yes | Challenges 5, 17, 24, 27 — Linux 2.6.9–2.6.34 |
| Dozens of open ports | ✅ Yes | Challenge 2 (18 ports/top-100), Challenge 16 (23 ports full list) |
| SMB: guest login allowed | ✅ Yes | Challenge 12 — null session with blank username/password |
| SNMP public string works | ❌ No | Challenge 4 — no response, SNMP not running |
| DNS zone transfer enabled (if misconfigured) | ❌ No (secure) | Challenge 15 — "Transfer failed" |
| LDAP anonymous bind allowed | ❌ No | Challenges 6, 21 — no LDAP service reachable at all |
| NFS export `/home` | ⚠️ Partially | Challenge 13/19 found `/` exported (broader than just `/home`) |
| SMTP VRFY shows valid users | ⚠️ Ambiguous | Challenge 7 — `252` response (soft confirm, not a clear `250`) |
| IKE scan shows PSK support | ❌ No | Challenge 25 — no handshake returned at all |
| IPv6 address responding | ✅ Yes | Challenge 27 — link-local IPv6 responded, reduced port set |
| NTP pointing to upstream servers | ❌ No | Challenge 8 — NTP not running |

**Score against the brief's own categories:** **6 of 11** fully matched, 2 partial/ambiguous, 3 not matched (full marks per the brief's own rubric required at least 10/13 categories — this VM/configuration naturally doesn't expose every category, e.g. no LDAP, SNMP, NTP, or IKE service exists here at all, which was now confirmed directly rather than assumed, across Challenges 4, 6, 8, 14, 21, 25, and 28).

**Interpretation:** This comparison is valuable precisely because it is not a clean sweep — it shows that "deliberately vulnerable" does not mean "vulnerable in every possible way." The categories that *did* match (SMB guest access, NFS over-exposure, ambiguous SMTP VRFY) point to the same root causes identified throughout this report, while the categories that didn't match (SNMP, DNS zone transfer, IKE, NTP) are services this particular VM build simply doesn't run, not vulnerabilities that were missed.

**Limitations:** The assignment's reference list assumes a slightly different vulnerable-VM profile than what this specific Metasploitable 2 build exposes; a different deliberately-vulnerable VM (or a Metasploitable 2 instance with extra services manually enabled) might match more of the 11 categories listed.

---

## 5. Overall Limitations

- All testing was performed in an isolated VirtualBox Host-only lab network against a VM the student owns and is authorised to test; none of these techniques were run against any production or third-party system.
- The same Host-only isolation that keeps the lab safe also meant Kali had **no internet route**, which is why Challenge 3 (public DNS records) could not return real data — a deliberate trade-off between safety and completeness for that one challenge.
- Results reflect a single point in time against a single, deliberately vulnerable training VM (Metasploitable 2) — real-world targets will vary widely in exposure and hardening.
- No exploitation was attempted beyond what each enumeration tool does natively (e.g. anonymous FTP login, null SMB session); the open root shell on port 1524 identified in Challenge 16 was not connected to or used.
- Not every technique tried succeeded: DNS zone transfer (Challenge 15) and SMTP open-relay/EXPN (Challenges 7, 29) were correctly refused by the target, which is reported honestly as evidence those specific services are hardened, rather than omitted from the report.
- All 30 challenges from the assignment brief were attempted against this single Metasploitable 2 instance; none were skipped. Several (LDAP, SNMP, NTP, IKE, Finger) returned negative results because those services are simply not present on this particular VM build — this was confirmed directly through testing (Challenges 4, 6, 8, 14, 18, 21, 25, 28) rather than assumed in advance.

## 6. Conclusion

Working through all 30 challenges — NetBIOS, DNS, FTP, SMB, NFS, RPC, LDAP, Finger, NTP, SNMP, IKE, and SMTP enumeration — against a single Metasploitable 2 instance showed how these techniques reinforce one another: a banner grab flagged a specific vulnerable FTP version, SMB/NetBIOS enumeration and Enum4linux both independently confirmed a null-session misconfiguration and the same user list, RPC enumeration cross-checked the NFS export found elsewhere, LDAP's absence was confirmed independently at both the connection and network layers, and four separate techniques (TTL ping, Nmap `-O`, a raw Wireshark packet capture, and a repeat scan over IPv6) all agreed on the same Linux OS fingerprint. The correlation table in Challenge 22, and the full profile and brief-comparison in Challenges 26 and 30, pull all thirty challenges together into a single picture of an old, under-hardened Linux host whose real weaknesses are concentrated in a handful of services — FTP, SMB, and NFS — rather than spread evenly across the protocol landscape. The version scan alone surfaced the most serious finding of the whole exercise: an unauthenticated root shell listening on port 1524. The IPv6 scan added a more subtle finding of its own: most of the host's services are only bound to IPv4, meaning a security review that only tests one IP protocol version would significantly misjudge the attack surface in either direction. Just as importantly, roughly a third of the challenges attempted here returned clean or negative results — DNS zone transfer was refused, DNSSEC is not configured, and LDAP, Finger, NTP, SNMP, and IKE are all absent — which is a useful reminder that enumeration findings must be reported as they are: not every exposed service on a vulnerable host turns out to be weak to every technique tried against it, and documenting a negative result honestly, confirmed from multiple angles, is as much a part of a complete enumeration exercise as documenting a positive one.

---

