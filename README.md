# Suricata Rules Generator — Kiro CLI Agent

An AI-powered Suricata IDS/IPS rule authoring assistant that generates, validates, explains, and optimizes Suricata rules from natural language threat descriptions.

## Features

- **Rule Generation** — Describe a threat in plain English → get a valid, production-ready Suricata rule
- **Rule Validation** — Paste an existing rule → get syntax checks, logic errors, and fixes
- **Rule Explanation** — Paste a complex rule → get a plain English breakdown
- **Performance Optimization** — Improve rule ordering, fast_pattern usage, and content placement
- **CVE/MITRE Detection** — Generate rules for specific CVEs or ATT&CK techniques
- **Ruleset Generation** — Create multiple related rules for comprehensive coverage
- **Snort Conversion** — Convert Snort rules to Suricata-compatible syntax
- **Syntax Reference** — Quick lookup for keywords, buffers, and best practices

## Quick Start

### Prerequisites

- [Kiro IDE](https://kiro.dev) installed (includes `kiro-cli`)

### Clone & Run

```bash
git clone https://github.com/mediboinadp1/suricata-rules-generator.git
cd suricata-rules-generator
kiro-cli chat --agent suricata-rules-generator
```

Classic mode:

```bash
kiro-cli chat --agent suricata-rules-generator --classic
```

## Directory Structure

```
suricata-rules-generator/
├── agent.json          # Agent manifest
├── agent.md            # Agent prompt (rule syntax, keywords, workflows)
├── reference.md        # Rule examples, patterns, MITRE mappings, optimization checklist
└── README.md           # This file
```

## Example Prompts

### Generate Rules
```
Detect HTTP requests to /wp-admin/install.php from external IPs
```
```
Alert on DNS queries for .onion domains
```
```
Detect outbound connections to Cobalt Strike default ports 50050 and 443 with JA3
```
```
Generate a rule to detect Log4Shell exploitation (CVE-2021-44228)
```
```
Detect SSH brute force — more than 5 failed attempts in 60 seconds
```
```
Alert on executable file downloads over HTTP (PE magic bytes)
```
```
Detect SQL injection attempts in HTTP POST bodies
```
```
Generate rules for MITRE T1048 (data exfiltration over DNS)
```

### Validate & Fix
```
Check this rule for errors:
alert tcp any any -> any any (msg:"test"; content:"bad"; sid:1;)
```
```
Why isn't this rule triggering? [paste rule]
```

### Explain
```
Explain what this rule does:
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET TROJAN"; flow:to_server,established; http.uri; content:"/gate.php"; http.host; content:".ru"; endswith; sid:2025001; rev:3;)
```

### Optimize
```
Make this rule faster: [paste rule]
```
```
How should I order content matches for best performance?
```

### Rulesets
```
Generate a complete ruleset for detecting crypto mining activity
```
```
Create rules to detect common web shells (China Chopper, WSO, b374k)
```
```
Build a ruleset for detecting C2 beaconing patterns
```

### Convert
```
Convert this Snort rule to Suricata: [paste Snort rule]
```

## Rule Output Format

Every generated rule includes:

1. **The rule** — valid, parseable Suricata syntax
2. **What it detects** — plain English explanation
3. **How it works** — step-through of matching logic
4. **False positive risk** — potential for benign triggers
5. **Tuning suggestions** — thresholds, scope adjustments

## Supported Protocols

`tcp` · `udp` · `icmp` · `ip` · `http` · `ftp` · `tls` · `smb` · `dns` · `dcerpc` · `ssh` · `smtp` · `imap` · `modbus` · `dnp3` · `nfs` · `ikev2` · `krb5` · `ntp` · `dhcp` · `rdp` · `snmp` · `tftp` · `sip` · `http2` · `mqtt` · `pgsql`

## Custom SID Range

All generated rules use SIDs in the **9000000–9999999** range (reserved for custom/local rules).

## Tips

- Be specific about protocol, direction, and what bytes/patterns to match
- Mention the MITRE ATT&CK technique if you know it — the agent maps it to detection logic
- Ask for "a ruleset" if you want comprehensive coverage with multiple rules
- Use "optimize" after generating to get performance improvements
- Ask "what would cause false positives?" to understand tuning needs

## License

Internal use — Suricata IDS/IPS rule generation and network security tooling.
