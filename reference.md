# Suricata Rule Writing Reference

## Quick Syntax Template

```
action protocol src_ip src_port -> dst_ip dst_port (msg:"text"; content:"match"; sid:9000001; rev:1;)
```

## Common Rule Patterns

### Detect HTTP GET to a malicious URI
```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Malicious URI access"; \
    flow:to_server,established; \
    http.method; content:"GET"; \
    http.uri; content:"/malware/beacon"; \
    classtype:trojan-activity; sid:9000001; rev:1;)
```

### Detect DNS query for a suspicious domain
```
alert dns $HOME_NET any -> any any (msg:"DNS query for suspicious domain"; \
    dns.query; content:"evil.example.com"; nocase; endswith; \
    classtype:trojan-activity; sid:9000002; rev:1;)
```

### Detect outbound SSH to non-standard port
```
alert tcp $HOME_NET any -> $EXTERNAL_NET !22 (msg:"SSH on non-standard port"; \
    flow:to_server,established; \
    content:"|53 53 48 2d|"; depth:4; \
    classtype:policy-violation; sid:9000003; rev:1;)
```

### Detect TLS connection with specific JA3 hash
```
alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"Known malware JA3 fingerprint"; \
    tls.ja3.hash; content:"e7d705a3286e19ea42f587b344ee6865"; \
    classtype:trojan-activity; sid:9000004; rev:1;)
```

### Detect file download by magic bytes (PE executable)
```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"PE executable download"; \
    flow:to_client,established; \
    http.response_body; content:"|4d 5a|"; depth:2; \
    classtype:policy-violation; sid:9000005; rev:1;)
```

### Detect brute force (threshold)
```
alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"SSH brute force attempt"; \
    flow:to_server,established; \
    content:"SSH"; depth:3; \
    threshold:type both,track by_src,count 5,seconds 60; \
    classtype:attempted-admin; sid:9000006; rev:1;)
```

### Detect SQL injection in HTTP URI
```
alert http $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"SQL injection attempt in URI"; \
    flow:to_server,established; \
    http.uri; content:"UNION"; nocase; \
    http.uri; content:"SELECT"; nocase; distance:0; \
    classtype:web-application-attack; sid:9000007; rev:1;)
```

### Detect command injection via HTTP POST
```
alert http $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"Command injection in POST body"; \
    flow:to_server,established; \
    http.method; content:"POST"; \
    http.request_body; content:"|3b|"; \
    http.request_body; pcre:"/(?:;|\|)\s*(?:cat|ls|wget|curl|bash|sh|nc)\b/i"; \
    classtype:web-application-attack; sid:9000008; rev:1;)
```

### Detect data exfiltration via DNS TXT query
```
alert dns $HOME_NET any -> any any (msg:"Possible DNS tunneling via TXT"; \
    dns.query; content:"."; offset:50; \
    threshold:type both,track by_src,count 20,seconds 60; \
    classtype:trojan-activity; sid:9000009; rev:1;)
```

### Detect lateral movement via SMB (PsExec pattern)
```
alert smb $HOME_NET any -> $HOME_NET any (msg:"PsExec service installation"; \
    flow:to_server,established; \
    content:"|00|P|00|S|00|E|00|X|00|E|00|S|00|V|00|C|00|"; \
    classtype:attempted-admin; sid:9000010; rev:1;)
```

### Multi-rule correlation with flowbits
```
# Rule 1: Set flowbit on login page access
alert http $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"Login page accessed"; \
    flow:to_server,established; \
    http.uri; content:"/login"; \
    flowbits:set,login_attempt; flowbits:noalert; \
    sid:9000011; rev:1;)

# Rule 2: Alert on rapid POST after login page (credential stuffing)
alert http $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"Credential stuffing attempt"; \
    flow:to_server,established; \
    flowbits:isset,login_attempt; \
    http.method; content:"POST"; \
    http.uri; content:"/login"; \
    threshold:type both,track by_src,count 10,seconds 30; \
    classtype:web-application-attack; sid:9000012; rev:1;)
```

## Sticky Buffers vs Legacy Modifiers

### Preferred (sticky buffers — Suricata 5+)
```
http.uri; content:"/path";
http.host; content:"example.com";
http.method; content:"POST";
http.user_agent; content:"bot";
dns.query; content:"malware.com";
tls.sni; content:"bad.com";
```

### Legacy (avoid — deprecated)
```
content:"/path"; http_uri;    # ← old style
content:"example.com"; http_host;  # ← old style
```

## MITRE ATT&CK Mapping (common techniques)

| Technique | ID | Detection Approach |
|-----------|----|--------------------|
| Phishing | T1566 | HTTP URI patterns, email attachment types |
| Command & Control | T1071 | DNS tunneling, beaconing intervals, JA3 |
| Credential Dumping | T1003 | SMB/DCE-RPC patterns, LSASS access |
| Lateral Movement | T1021 | PsExec, WMI, RDP patterns |
| Data Exfiltration | T1048 | DNS TXT, large POST bodies, unusual ports |
| Web Shell | T1505.003 | URI patterns, response codes, POST with commands |
| Brute Force | T1110 | Login threshold, SSH/RDP connection rates |
| SQL Injection | T1190 | UNION SELECT, OR 1=1, comment sequences |
| Remote Code Execution | T1203 | Exploit payload signatures, shellcode |
| DGA Domains | T1568.002 | High-entropy DNS queries, query length |

## Performance Optimization Checklist

- [ ] Most unique content has `fast_pattern`
- [ ] Content matches ordered: most specific first
- [ ] Protocol buffers used (not raw payload)
- [ ] `depth`/`offset` set where position is known
- [ ] `flow:established` on TCP rules
- [ ] PCRE anchored by preceding content match
- [ ] Threshold added for high-volume alerts
- [ ] No single-byte content without context
- [ ] `startswith`/`endswith` used for known positions
- [ ] Rule tested against benign traffic for false positives
