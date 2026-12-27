# LookTheShark 7.18.1

**Forensic Network Capture Translator and Protocol Analysis Framework**

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Dependency](https://img.shields.io/badge/Dependency-Tshark%20%2F%20Wireshark-blueviolet.svg?style=for-the-badge&logo=wireshark)](https://www.wireshark.org/)
[![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red.svg?style=for-the-badge)](https://attack.mitre.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg?style=for-the-badge)](#)

</div>

<img width="1672" height="941" alt="image" src="https://github.com/user-attachments/assets/bbe9853e-b229-4a67-97ca-f296d877a54b" />

---

## Overview

**LookTheShark** translates network captures (.pcap, .pcapng, Bluetooth HCI/BLE captures, BlueZ hcidump `.cap` and btsnoop) into a readable story. It does not dump packets at you. It tells you which devices were on the network, what each one did, what does not add up, and what is worth looking at first, with the evidence next to every claim.

The pcap can lie. LookTheShark does not: every finding carries its evidence, a confidence level, and the legitimate alternative when one exists. What it cannot translate, it counts and names. Nothing passes in silence.

All tool output is in English. Captured content (emails, usernames, passwords, texts) is shown verbatim in its original language.

**Current release: LookTheShark 7.18.1.** Versioning follows semantic versioning from the first public release; earlier named releases have been renumbered into the 7.x line to reflect the actual number of major, minor and patch changes shipped. LookTheShark translates captures into evidence-backed findings, with Bluetooth HCI/BLE and botnet/C2 shape detection included.

## What you get

### Summary first: devices to watch

Every run opens with a one-line-per-device summary, split into **DANGEROUS**, **SUSPICIOUS** and **NORMAL**, with the supposed device name, IP/MAC, and what it did in one phrase. An auditor decides in ten seconds where to look. Full detail follows, aggregated without duplicates.

### The capture story

Device by device, in plain language: who talks to whom, what it asks, what it answers. Cleartext protocols are read as stories, not fields:

- Mail: SMTP, POP3 and IMAP with subject and body when the capture contains them.
- FTP, Telnet, HTTP and DNS with the actual commands, paths, credentials and answers.
- DHCP, ARP, ICMP and SNMP with identity, contradictions and monitoring patterns.

Device identity is supposed, never asserted: announced name plus IP/MAC, completed deterministically from the evidence (DHCP fingerprint, OUI, behaviour). When identity and behaviour contradict each other (a "printer" that scans the network and logs in by Telnet), the contradiction is flagged with confidence. No generative AI inside the tool: same capture, same story.

### Aggregation, not spam

The same finding repeated is a pattern, not fifty findings. Up to 10 repeats keep individual detail; beyond that, one aggregated line with a counter and the device list, and a note that there is more in the full-data Markdown. MITRE mapping works the same way: one explanation per technique, with counter and devices.

### The full-data Markdown

Reports are numbered and never overwritten: each run writes `reports/<pcap-name>/<pcap-name>-001.md`, then `-002`, and so on, so every scan keeps its proof. Next to it, `<pcap-name>-001-full.md` carries 100% of the data, repeats included: uncut story, pre-aggregation findings, every extractable file, and every packet on its own line with its classification or named as not translated. The normal output is the readable cut; the giant is there when you need everything. `--no-full-report` turns the giant off, and `--output <path>` keeps your folder and name, still numbered. The same 100% data is also available as an opt-in hyper HTML (`<pcap-name>-001-hyper.html`, searchable, repeats and every packet included) with `--hyper-html` or `--format hyper`; it is off by default and the normal HTML stays the readable cut.

### Protocol coverage, nothing in silence

A `PROTOCOL COVERAGE` section lists protocol families confirmed by payload, response, or recognised structure, with packet count, devices, state (readable, encrypted, counted) and an example. A bare SYN or empty UDP datagram to a known port is not proof the service exists: it is aggregated as `<protocol> (probe only)` with state `probe to known port, service not confirmed`, never as readable traffic. Translators exist per family:

- Authentication: Kerberos, LDAP/LDAPS, RADIUS, TACACS+.
- Mail: SMTP, SMTPS, IMAP, IMAPS, POP3.
- Web: HTTP/1.1, HTTP/2, HTTP/3, WebSocket, gRPC.
- Encryption: TLS 1.2, TLS 1.3, QUIC, SSH, IPsec. Encrypted traffic is counted as encrypted, with version and SNI when visible. Content is never invented.
- Files and directory: SMB2/3, NFS, FTP, SFTP.
- Databases: MySQL, PostgreSQL, Redis, MongoDB, with cleartext queries and commands.
- Infrastructure: DNS, DHCP, NTP, SNMP, Syslog.
- IoT and industrial: MQTT, CoAP, AMQP, Modbus TCP, DNP3, OPC UA, BACnet.
- Routing and media: BGP, OSPF, VRRP, SIP, RTP, RTCP, STUN.
- Tunnels: GRE, VXLAN, Geneve, WireGuard, OpenVPN. Readable tunnel interiors are re-narrated; encrypted interiors are counted.
- Bluetooth: HCI command/event/ACL/SCO/ISO, HCI H4 with pseudo-header, Linux Monitor, BLE link layer with and without radio pseudo-header, L2CAP signaling and dynamic channels, SDP, ATT, SMP, RFCOMM/HID/AVCTP/AVDTP by PSM, and BNEP with readable inner IP re-narrated as network traffic. BlueZ hcidump `.cap` and btsnoop (H4, H1 and Linux Monitor datalinks) open natively. A value visible at HCI is named as visible at HCI; it is not claimed to have crossed the air unencrypted.

Parsers validate structure before claiming a protocol: a known port with broken structure is named `malformed` with the reason and the readable evidence, at low confidence. Unknown traffic is counted by port and protocol under `PRESENT BUT NOT TRANSLATED BY THE STORY ENGINE`.

### Extractable files

When a capture carries files, LookTheShark says so and lists them numbered, with name, size and hash: executables first, images in the middle, text files last. Pick numbers interactively, or from the CLI with `--list-files` and `--extract-files 1,3` (or `all`). Extraction is safe: sanitised names, no executable bit, nothing is ever executed.

### Network attacks, honest confidence

ARP spoofing, DNS spoofing and DHCP rogue are detected by pattern, each with confidence, evidence and the legitimate alternative (failover, migration, conflict). The current release adds ARP storm/sweep detection, SQL Slammer by exact packet shape, and overlapping IP fragments (teardrop). Cleartext credentials are visible by default in your own labs; redaction is optional, never forced.

Botnet and C2 shape detection is generic, not tied to one sample or one port: periodic small bursts over TCP on any port or UDP, with jitter tolerated through median and MAD instead of a rigid clock; possible C2 only when independent signals combine (unnamed destination, non-standard port, small near-fixed size, sustained bursts, opaque payload); several hosts beaconing to one destination with similar periods; one infected host combining fan-out, failed connections, DNS volume, beaconing, SMTP fan-out, readable IRC session commands, or HTTP with long encoded queries on non-standard ports. Periodicity alone is named `periodic_beacon`, never C2. HTTP structure outranks the port label, so an HTTP POST on TCP 6667 is HTTP, not IRC. Bluetooth findings name legacy PIN pairing, link key delivery at HCI, NoInputNoOutput Just Works pairing, ATT values visible at HCI, identity broadcast in advertising data, repeated L2CAP echo requests and malformed Bluetooth frames, without repeating PIN or link key values.

### Covert channels and decryption

LookTheShark hunts what does not belong: anomalous readable text in rare protocols, constant identifiers among random ones, experimental options, orderable fragments, hex tokens decoded wherever they appear, DNS labels reassembled across identities, IP fragments reassembled forwards and backwards, header fields (IP ID, TTL, TCP window) and timing as channels.

When the XOR key is inside the capture itself, it decrypts and shows the evidence. Without a key in the capture, the channel is counted as encrypted without a key. Nothing is invented.

### Flag candidates: real and decoy

Flags are captured, decrypted and decoded, all of them, none hidden. The summary separates real from decoy with evidence:

```text
FLAG CANDIDATES
  possible lab flags: 4
  real flags: 1
  decoys: 3
  real flag: FLAG{...}
  decoy content: FLAG{...}; FLAG{...}; FLAG{...}
```

### Synthetic capture detection

LookTheShark scores how synthetic a capture looks (0-100) from independent signals with evidence: documentation IPs, laboratory DNS names, repeated initial sequence numbers, overly regular timing, uniform windows and TTLs, no background noise. Above the threshold it asks whether to audit it as if it were real; near-total suspicion with many independent signals audits automatically with the warning kept in the report. `--treat-as-real` skips the question. It is a heuristic with evidence, not proof: a laboratory capture can look real and a real one can look tidy.

### Speed

A native frame reader parses only the headers it needs and keeps payloads for TCP/UDP and unknown protocols; tshark runs in streaming mode as background evidence when available, with a Scapy fallback. Measured on the bench corpus: a 7,705-packet lab case in about 3 seconds, 100k packets in about 33 seconds, 500k packets in about 104 seconds, and a real 240k-packet spoofing capture in about 86 seconds. A progress bar shows bytes read, total size and speed, with the ETA marked as an estimate.

## Installation

```bash
git clone https://github.com/Nostraxiten/LookTheShark.git
cd LookTheShark
./install.sh
```

The installer checks that Python 3 exists, warns if tshark is missing, creates the virtual environment, installs the requirements inside it, and prints:

```text
Run LookTheShark to get started now.
```

By hand, if you prefer:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

tshark (Wireshark) is recommended for better precision and used as background evidence when present, but it is not required. Without it, LookTheShark runs in limited mode: the story, synthetic check, covert hunt, flag candidates, extractable files from the built-in engine and the full-data Markdown still run on the native reader and Scapy; tshark-backed modules are skipped with a clear notice, never silently.

### Termux (Android)

Termux has no tshark, and pyshark pulls lxml, which does not build there. The core `requirements.txt` therefore stays lightweight (rich, scapy, jinja2) and installs cleanly:

```bash
pkg install python git
git clone https://github.com/Nostraxiten/LookTheShark.git
cd LookTheShark
./install.sh
source .venv/bin/activate
python lookingtheshark.py --file capture.pcap --deep --mitre
```

The installer detects Termux and explains the limited mode. On systems where tshark exists, optional extras (pyshark, geoip2, python-magic) live in `requirements-full.txt`:

```bash
pip install -r requirements-full.txt
```

## Usage

Interactive menu, with a pcap picker (10 most recent captures, filter by name fragment, or paste a path). Before the scan it asks how to present the analysis, in three segmented modes: super tech (`new`, everything, full technical detail in eight numbered parts), `legacy` (the same eight ordered parts with separated sections and less noise), or `simplified` (for users/teachers; six numbered subsections with few, simplified data in small tables, but it monitors 100% of what is there: spoofing yes/no in plain words, every network attack who-to-whom, every device with name or unknown plus IP and MAC, every user/password in plain sight, every file sent in plain sight grouped by sender, and every IP with all the domains it goes to — no "+N more" cut in any table). The hunt part (anomalous text, flags and covert channels) is always shown in super tech and legacy, even when it is empty. Simplified is only the screen: the full scan still runs as in super tech, and the complete reports are saved to their numbered files, never printed. On narrow terminals such as Termux, lines wrap short instead of being cut:

```bash
python lookingtheshark.py
```

Full analysis from the CLI:

```bash
python lookingtheshark.py --file capture.pcap --deep --mitre --format md
```

Compare two captures, baseline against incident:

```bash
python lookingtheshark.py --diff baseline.pcap incident.pcap
```

List and extract files carried by a capture:

```bash
python lookingtheshark.py --file capture.pcap --list-files
python lookingtheshark.py --file capture.pcap --extract-files 1,3
```

| Option | Description |
| :--- | :--- |
| `--file <path>` | .pcap/.pcapng file to analyze |
| `--modules <list>` | Modules to run, comma-separated |
| `--deep` | Behavioural heuristics (beaconing, DGA, exfiltration) |
| `--mitre` | MITRE ATT&CK mapping, aggregated per technique |
| `--format <format>` | Report formats: `md`, `json`, `html`, `hyper` (opt-in hyper HTML, 100% of the data), comma-combinable |
| `--output <path>` | Base path for the generated report, without extension; numbered, never overwritten. Default: `reports/<pcap-name>/<pcap-name>-001` |
| `--diff <a> <b>` | Compare two captures |
| `--anonymize` | Replace IPs with host-A, host-B in the report |
| `--treat-as-real` | Audit a synthetic-looking capture without asking; the warning stays |
| `--list-files` | List extractable files, numbered, with hash |
| `--extract-files [selection]` | Extract files by number (`1,3`, `2-4`) or `all` |
| `--extract-dir <dir>` | Folder for extracted files; nothing is executed |
| `--no-full-report` | Skip the full-data Markdown; generated by default |
| `--hyper-html` | Also generate the hyper HTML (100% of the data, repeats and every packet); off by default |
| `--presentation <mode>` | `new` (super tech, everything; default), `legacy` (ordered separated sections, less noise) or `simplified` (for users/teachers; few, simplified data). Interactive mode asks before the scan |
| `--menu` | Interactive menu mode |

## Repository structure

```text
LookTheShark/
├── lookingtheshark.py        # Main entrypoint and CLI
├── install.sh                # Installer: checks Python, creates .venv
├── requirements.txt          # Lightweight core (Termux friendly)
├── requirements-full.txt     # Optional extras: pyshark, geoip2, python-magic
├── modules/
│   ├── frames.py             # Native frame reader, payload retention
│   ├── capture.py            # Single shared capture read
│   ├── story.py              # Capture story engine
│   ├── protocol_story.py     # Protocol family translators and coverage
│   ├── synthetic.py          # Synthetic capture scoring with evidence
│   ├── covert.py             # Covert channel hunt and XOR decryption
│   ├── extractable.py        # Extractable files: list and safe extraction
│   ├── full_report.py        # Full-data Markdown, 100% of the data
│   ├── credentials_plain.py  # Cleartext credential detection
│   ├── dns_analysis.py       # DNS, DGA, tunneling and exfiltration
│   ├── layer2_anomalies.py   # ARP/MAC anomalies and spoofing patterns
│   ├── behavior_heuristics.py# Beaconing and interval analysis
│   ├── bluetooth.py          # Bluetooth HCI/BLE/L2CAP/SDP/ATT/SMP/BNEP
│   ├── botnet.py             # Botnet/C2 beacon and infected-host shapes
│   ├── tls_analysis.py       # TLS session audit
│   ├── file_extraction.py    # Object extraction and magic bytes
│   ├── mitre_mapping.py      # MITRE ATT&CK mapping, aggregated
│   ├── diff_engine.py        # Capture comparison
│   └── report_builder.py     # Report compiler
├── ui/                       # Terminal interface and pcap picker
└── tests/                    # Test suite
```

## Offline reputation

The `reputation_offline` module reads plain-text IOC lists from `data/reputation_feeds/` and matches them locally. No traffic leaves the machine. Drop public feed files (for example Feodo Tracker C2 lists) in that folder and LookTheShark loads them on the next run.

## Changelog

### LookTheShark 7.18.1

- **cryptography gate fix**: pure-Python DES now runs in core installs (it was unreachable behind the optional `cryptography` check); supplying keylog/RSA/ESP/keys without `cryptography` emits an explicit `decryption_dependency_missing` finding instead of silently decrypting nothing; crypto-dependent tests skip cleanly in core.

### LookTheShark 7.18.0

- **Offline Reputation overhaul (`modules/reputation_offline.py`, `modules/story.py`)**: supports CIDR subnets (including Spamhaus DROP `;` notes), AlienVault `#`-delimited entries, hosts-file format (`0.0.0.0 domain`), CSV/TSV feeds (e.g. URLhaus), URLs and defanged IOCs (`hxxp://`, `[.]`), and parent-domain/subdomain matching (`c2.evil.example` matches `evil.example`). Extracts DNS answer IPs (`dns.a`/`dns.aaaa`), matches private/doc IPs explicitly listed in local feeds (fixing the old `README.md` example drop), adds feed-file/note/hit-count/peer attribution in a Rich table, reports unreadable feed errors instead of swallowing them, supports configurable `reputation_feeds_dir` / `force_reload`, and adds native `Frame` support (`analyze_frames_reputation`) wired into `story.py` for limited mode.

### LookTheShark 7.17.0

- **Unified decryption engine (`modules/decryptor.py`)**: automatic zero-key decoding/cracking for `Hex`, `Base64`, `ROT13`/Caesar, single-byte XOR, and repeating-key XOR (frequency analysis); native Python key-material decryption via `--keylog` / `SSLKEYLOGFILE` (TLS 1.2 & TLS 1.3 AES-GCM / ChaCha20-Poly1305), `--rsa-key` (TLS 1.2 non-PFS RSA), `--esp-sa` (IPsec ESP), and `--keys` JSON (`RC4`, pure-Python `DES`, `3DES`, `AES-ECB/CBC/CTR/GCM`, `ChaCha20`, `XOR`), plus `--no-auto-decrypt`.
- **SMTP overhaul (`modules/smtp_analysis.py`)**: ports `25`, `587`, and `2525`; `STARTTLS` transition handling (no false malformed alerts on post-`STARTTLS` TLS records, detects rejected upgrades); `AUTH PLAIN`, `AUTH LOGIN`, and `AUTH CRAM-MD5` decoding; `VRFY`/`EXPN` enumeration; `535` brute-force detection; MIME `base64`/`quoted-printable` body decoding; and attachment extraction on `587`/`2525`.
- **VPN crypto audit & ESP decryption (`modules/vpn.py`)**: IKEv1 Aggressive Mode and IKEv1/v2 weak SA proposal audit (`DES`, `3DES`, `MD5`, `SHA1`, `DH-1/2/5`), `PPTP` (TCP/1723) and unencrypted `L2TPv2` (UDP/1701) detection, OpenVPN `cipher none` detection, and native IPsec ESP decryption when an SA is provided.
- **Native TLS/SSH crypto audit (`modules/tls_analysis.py`)**: detects `SSLv3`/`TLS 1.0`/`TLS 1.1`, weak/non-PFS cipher suites (`NULL`, `EXPORT`, `RC4`, `DES`, `3DES`, `TLS_RSA_WITH_*`), `STARTTLS`-wrapped handshakes, `SSH-1.x`, and weak `SSH_MSG_KEXINIT` algorithms.
- **DNS engine overhaul (`modules/dns_analysis.py`, `modules/frames.py`, `modules/capture.py`)**: fixed `_dns_name()` pointer-cycle and truncation edge cases; added native `rcode`/`AA`/`TC`/`TTL`/`TXT`/`MX` parsing; added IPv6 DNS support in both native and `tshark` modes; added `two-part TLD` awareness (`.co.uk`, `.com.es`, etc.), algorithmic label checks, `NXDOMAIN` bursts, subdomain-cardinality tunneling, `NULL`/`TXT`/`ANY` abuse, Fast-Flux DNS, RFC1918-only DNS rebinding (preventing RFC5737/RFC3849 false positives in Python 3.11+), and responder-aware spoofing detection. Verified end-to-end with `tshark` 5.0.1.
- **Terminal presentation upgrade (`ui/presentation.py`, `modules/story.py`, `lookingtheshark.py`)**: Rich tables, panels, and section rules across `simple` (`simplified`), `normal` (`legacy`), and `expert` (`new`) modes; fixed bracket mangling (`[` -> `(`) in `story.run()`; fixed duplicate `DECRYPTED TRAFFIC & PAYLOADS` appending in `story.py`; wired `decrypt_cfg` into the main `shared_capture` CLI path; and fixed `_quiet_console()` missing `SHARK_THEME` in `simple` mode.
- **Multi-cipher test corpus (`tests/make_crypto_pcaps.py`, `tests/test_crypto_smtp_vpn.py`)**: generates 6 PCAPs + keyfiles covering SMTP/STARTTLS, weak encodings/XOR, RC4/DES/AES, TLS 1.0/1.2 RSA, TLS 1.3 GCM/ChaCha20, and VPN/ESP protocols.

### LookTheShark 7.16.3

- OpenVPN polish: ACK_V1 packets (no packet-id) are recognised, tls-auth with SHA256/SHA384/SHA512 HMACs and tls-crypt / tls-crypt-v2 hard resets are detected, hard resets must carry key_id 0 and a non-zero session id, OpenVPN-over-TCP streams are reassembled so coalesced/split/retransmitted records count once each, and a reconnect with a new session id is reported as its own session instead of merging into the previous one.
### LookTheShark 7.16.1

- Chat transcript polish: deterministic field priority (explicit `from`/`to`/`msg`/`seq` beat generic keys), a bare JSON `id` no longer counts as chat evidence, gzip/deflate HTTP bodies are decoded with a decompression cap, and no-sequence deduplication is linear.

### LookTheShark 7.16.0

- Cleartext HTTP chat transcripts: web-chat traffic (POST /send forms, GET /poll JSON, direct IP-to-IP JSON) is reassembled per TCP direction, deduplicated across retransmits and poll repeats, and reordered by application sequence/timestamp, so the story prints the conversation in reading order with sender IPs. Synthetic fixture generator in `tests/make_chat_pcap.py`.

### LookTheShark 7.15.0

- VPN session reconstruction: WireGuard, OpenVPN (UDP/TCP), IKEv1/v2 and ESP/AH (including NAT-T) are identified by structure, including on non-standard ports, with handshake state, per-direction volume, keepalives/rekeys, ESP sequence health, fragmentation, and possible DNS/cleartext leaks beside an active tunnel.
- Renumbered to semantic versioning and removed release codenames from the public surface.
- Fixed stale report version metadata: Markdown, HTML fallback and JSON now use the current release instead of v1.0.

Trained against synthetic fixtures in `tests/fixtures/electricity/`, generated by `tests/make_electricity_fixtures.py`. A third blind-spot pass aimed at the modules previous passes had not touched: STP, SMB lateral movement, rogue RA, Wi-Fi deauth, exfiltration and Kerberos all had single hard thresholds with no degraded path. Eight low-volume attacks produced no findings; The release suspects all eight with corroboration and honest confidence, and pins two already-detected cases, short-label slow DNS tunneling and stealthy ARP conflict, with regression tests.

- Quiet STP root claim: sustained BPDUs claiming root with priority below the default 32768 and no topology-change flood degrade to suspected, since a configured root switch looks identical.
- Encrypted SMB lateral movement: sustained SMB3 encrypted messages to port 445 with encrypted replies and no plaintext markers are suspected by shape only. PsExec is not claimed; encrypted file sharing, backup and deployment are the alternatives.
- Low-volume rogue RA: three to nine advertisements from the only sender degrade to suspected when at least two corroborate: rapid interval, announced prefix used by no host, or a sender seen in almost no other traffic.
- Targeted Wi-Fi deauthentication: eight to nineteen deauth frames aimed at one client degrade to suspected instead of waiting for a flood; band steering is the alternative.
- Fan-out exfiltration: bulk upload split across five or more external destinations is aggregated by source, so staying under the per-pair threshold no longer hides the total. Multi-endpoint backup and peer-to-peer seeding are the alternatives.
- Low-volume Kerberos: three to four RC4 TGS or AS-REP messages and six to nine AS-REQ across distinct names degrade to suspected roasting or spraying instead of silence; legacy RC4 domains and broken logon clients are the alternatives.
- Every new pattern carries a MITRE entry and a regression test, including floors that stay quiet without corroboration. Validated against the benign CTU-Normal-20 control for new false positives.

### Previous major release

Trained against synthetic fixtures in `tests/fixtures/injury/` and public captures kept out of git: Wireshark Sample Captures for Wi-Fi and Kerberos, OTRF Mordor and PCAP-ATTACK samples for PsExec, WMI, Responder-style NTLM and Kerberos spraying, CIC-DDoS2019 subsets for SYN flood and DNS amplification, and a Malware Traffic Analysis Emotet infection. The previous release produced no findings on seven reproduced attacks in limited mode; The release detects all seven with and without tshark.

- Attack detection in the native engine, so limited mode and Termux get it too: brute force against SSH, FTP, RDP, SMB, Telnet and database ports plus HTTP login and Kerberos password spraying; SYN, UDP and ICMP floods; reflection amplification and fragmented floods; IPv4 and IPv6 port scans; rogue Router Advertisements and NDP spoofing. IPv6 is read by the beaconing, portscan and exfiltration paths, not only IPv4.
- Identity attacks: LLMNR, NBNS and mDNS poisoning by answer volume and distinct names; NTLM type 3 authentication named without repeating hashes; Kerberoasting and AS-REP roasting by RC4 ticket shape; SMB lateral movement from admin shares together with DCERPC svcctl, WMI or PsExec service evidence, so `lateral_movement_smb` is emitted; forged STP BPDUs emit `stp_attack`. Both patterns existed in the MITRE map before and were never produced.
- TLS without tshark: JA3, JA3S and JA4 are computed natively from ClientHello and ServerHello, with SNI and ALPN, and certificates are parsed for self-signed, expired, not-yet-valid and SNI name mismatch. The fingerprint database keeps its verified JA3 entries and gains JA3S and JA4 sections for verified hashes.
- Tunnels and web attacks: ICMP echo tunnels by payload size and entropy; SQL injection, XSS, path traversal, webshell, command injection and Log4Shell patterns over the request line and body, plus offensive-tool user-agents. Strong SQL injection, XSS and path traversal patterns also scan Cookie, Referer and forwarding headers; weaker patterns stay out of headers, where cookie separators and session values produced false positives on benign browsing.
- Wi-Fi and linktypes: IEEE 802.11 and radiotap are parsed for beacons, SSID, channel, security, deauthentication reason and EAPOL key messages, with deauth flood, evil twin and WPA handshake findings. PPP, PPP HDLC, raw IPv4 and IPv6, NFLOG, USB Linux mmapped and IEEE 802.15.4 linktypes no longer fail the capture.
- Exfiltration is adaptive and bidirectional: the threshold comes from the median pair volume of the same capture with a 5 MB floor, and a one-way ratio is required, so ordinary downloads do not read as exfiltration.
- Second blind-spot pass, reproduced with fixtures before fixing: slow or jittered brute force below threshold and attempts inside one session degrade to suspicious instead of silence; FIN, NULL, XMAS and ACK stealth scans are named; low-rate SYN, UDP and ICMP bursts degrade only with half-open or many-source corroboration; ICMP data split into small encoded chunks is suspected by flow aggregate; targeted LLMNR, NBNS and mDNS poisoning needs at least two corroborating signals; periodic logins to an authentication service are no longer labeled C2 beaconing.
- Every new pattern carries a MITRE entry and a regression test. Validated against the benign CTU-Normal-20 control for new false positives, and against tshark as ground truth on the public corpus.

### Earlier major release

Trained against public captures kept out of git: Wireshark Sample Captures for Bluetooth (`l2ping.cap`, `Bluetooth1.cap`, `tcpdumpBluetooth.pcap`) and the CTU Malware Capture Facility Neris botnet capture (323,154 packets). The previous release failed on hcidump, counted HCI H4 without translating it, and missed the botnet beacons because beacon detection only looked at TLS payloads to port 443 with a rigid clock.

- Bluetooth reader: HCI H4, HCI H4 with pseudo-header, Linux Monitor, BLE link layer, BLE link layer with radio pseudo-header, BlueZ hcidump and btsnoop. HCI commands and events, LE Meta advertising and connection reports, L2CAP signaling with ACL fragment reassembly, dynamic-channel services by PSM (SDP, RFCOMM, BNEP, HID, AVCTP, AVDTP, ATT, EATT), ATT, SMP and BNEP inner IP are translated and counted in protocol coverage, with devices keyed by BD_ADDR.
- Bluetooth findings with honest limits: legacy PIN pairing and link key delivery at HCI (values never repeated), Just Works pairing from NoInputNoOutput IO capability, ATT values visible at HCI without claiming cleartext over the air, advertising identity broadcast, repeated L2CAP echo requests, and malformed Bluetooth frames named with the reason.
- Botnet/C2 detection: generic periodic-beacon detection over TCP any port and UDP with jitter tolerance, duplicate-capture and response-direction suppression; possible C2 requires independent signals; fleet botnet shape across hosts; single infected-host shape from combined signals; spam-bot SMTP fan-out; readable IRC C2 session shape; HTTP signature outranks port labels such as 6667.
- `--deep` beaconing heuristics now use median/MAD jitter tolerance and cover TCP payload bursts and UDP, not only SYN timing.
- MITRE mapping added for `periodic_beacon`, `c2_beacon`, `botnet_beacon`, `botnet_host`, `smtp_spam_fanout`, `irc_c2` and the Bluetooth patterns.
- Senior corpus pass with tshark as ground truth, captures kept out of git: Cobalt Strike and Hancitor infection, NetSupport RAT ClickFix post-infection traffic, a benign CTU normal-traffic control, a 90+ protocol zoo pcapng, and over-the-air BLE LE Audio broadcast, unicast and periodic advertising with responses. Fixes from that pass: DNS spoofing now keys answers by qtype and requires disjoint answers from at least two responder MACs, so A plus AAAA answers and CDN rotation from one resolver no longer read as spoofing; cleartext HTTP on TCP 443 is named HTTP and counts as an independent C2 signal when it beacons, while opaque TLS on 443 stays periodic only; IEEE 802.3br mPacket linktype 274 in multi-interface pcapng is unwrapped to its inner Ethernet frame, with fragments and verify or respond mPackets named instead of failing the whole capture; BLE extended and periodic advertising is parsed with AdvA, AuxPtr, SyncInfo, BIGInfo and PAwR response correlation, so BIS and AUX_SYNC_IND are named and broadcast devices appear in the simplified view; multicast routing hellos no longer read as fleet botnet beacons, and the covert XOR hunt runs under a work budget with a fast XOR so a 52,243-packet protocol zoo finishes in seconds instead of minutes; high-jitter beacons up to MAD/median 0.30 now degrade to periodic only when at least three independent signals support them, validated against the benign CTU-Normal-20 control with no new findings.
- Banner version fixed: the terminal shows the current release instead of a stale version.

### Earlier corpus-trained release

It was trained blind against 62 public captures (enterprise, attacks, mail, web, VoIP, industrial and IoT traffic): run the capture, read the story, fix the generic cause, keep the corpus out of git.

- Segmented interface in all three modes: super tech and legacy always show eight numbered parts (verdict, devices to watch, story, hunt, coverage, technical modules, findings, extractable files); simplified shows six numbered subsections and still lists 100% with no cuts. Super tech now prints findings too.
- New detections: ARP storm/sweep, SQL Slammer by exact packet shape, and overlapping IP fragments (teardrop).
- NetMon 1.x/2.x `.cap` reader, so older Microsoft captures open instead of failing as unsupported.
- Wider recognition: VNC by RFB banner, TFTP on ephemeral TID ports, SSH/DTLS/TLS by signature on moved ports, AMQPS, and LLDP/STP/MPLS/HSRP/PIM/RSVP/IGMP/EIGRP/MNDP/HTTP-alt named in coverage.
- False positives removed with real traffic: SMB magic after the NetBIOS header and encrypted SMB3 are valid (1,720 false `malformed` in the corpus down to 0); confirmed-flow continuations are no longer malformed; ISP hostnames are not DNS exfiltration; known service ports and common web tokens are not covert identifiers; encrypted SSH is not judged by length; giant mail bodies are trimmed on screen with 100% kept in the full-data Markdown.
- Honest limit kept: Bluetooth/HCI captures are not read yet and fail with a clear error instead of invented output.

LookTheShark is the pioneer of a future security framework: first the translator that makes captures readable with evidence, then the pieces that build on that story.

## Tests

```bash
.venv/bin/python -m pytest tests/ -q
```

The suite covers the story engine against lab cases with known ground truth, synthetic detection, protocol families, Bluetooth HCI/BLE/hcidump/btsnoop parsing, botnet/C2 beacon and infected-host shapes, covert channels with synthetic cases of its own, flag candidates with decoys, aggregation limits and the full-data report.
