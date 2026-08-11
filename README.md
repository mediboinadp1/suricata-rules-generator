# Suricata Rules Generator — Kiro CLI Agent

An AI-powered Suricata IDS/IPS rule authoring assistant that generates, validates, explains, and optimizes Suricata rules from natural language threat descriptions.

## Quick Start

```bash
git clone https://github.com/mediboinadp1/suricata-rules-generator.git
cd suricata-rules-generator
kiro-cli chat --agent suricata-rules-generator
```

Classic mode:

```bash
kiro-cli chat --agent suricata-rules-generator --classic
```

**Important**: Run `kiro-cli` from inside this directory so it discovers the local agent in `.kiro/agents/`.

## Features

- **Rule Generation** — Describe a threat → get a valid Suricata rule
- **Rule Validation** — Check syntax and logic errors
- **Rule Explanation** — Plain English breakdown of complex rules
- **Performance Optimization** — Improve fast_pattern, content ordering
- **CVE/MITRE Detection** — Generate rules for specific CVEs or ATT&CK techniques
- **Ruleset Generation** — Multiple related rules for comprehensive coverage
- **Snort Conversion** — Convert Snort rules to Suricata syntax

## Directory Structure

```
suricata-rules-generator/
├── .kiro/agents/
│   ├── agent.json                      # Agent config (name, prompt, tools)
│   ├── suricata-rules-generator.md     # Agent prompt (full rule syntax, workflows)
│   └── reference.md                    # Rule examples, MITRE mappings, patterns
└── README.md                           # This file
```

## Example Prompts

```
Detect HTTP requests to /wp-admin/install.php from external IPs
```
```
Alert on DNS queries for .onion domains
```
```
Generate a rule to detect Log4Shell (CVE-2021-44228)
```
```
Detect SSH brute force — more than 5 attempts in 60 seconds
```
```
Create rules to detect common web shells
```
```
Explain this rule: [paste rule]
```
```
Make this rule faster: [paste rule]
```
```
Convert this Snort rule to Suricata: [paste rule]
```

## Custom SID Range

All generated rules use SIDs in **9000000–9999999** (reserved for custom/local rules).

## License

Internal use — Suricata IDS/IPS rule generation and network security tooling.
