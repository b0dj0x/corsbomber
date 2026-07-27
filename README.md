![CORSbomber](https://img.shields.io/badge/CORSbomber-v1.0-red?style=for-the-badge&logo=shield&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.8+-blue?style=for-the-badge&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Made By](https://img.shields.io/badge/Made%20By-b0dj0x-purple?style=for-the-badge&logo=github&logoColor=white)

<div align="center">

```
██████╗ ██████╗ ██████╗ ███████╗███████╗████████╗██╗   ██╗███╗   ███╗
██╔══██╗██╔══██╗██╔══██╗██╔════╝██╔════╝╚══██╔══╝██║   ██║████╗ ████║
██████╔╝██████╔╝██████╔╝█████╗  ███████╗   ██║   ██║   ██║██╔████╔██║
██╔═══╝ ██╔══██╗██╔══██╗██╔══╝  ╚════██║   ██║   ██║   ██║██║╚██╔╝██║
██║     ██║  ██║██║  ██║███████╗███████║   ██║   ╚██████╔╝██║ ╚═╝ ██║
╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝   ╚═╝    ╚═════╝ ╚═╝     ╚═╝
  ░░░░░  ░░░░░  ░░░░░░░  ░░░░░░░  ░░░░░░░  ░░░░░  ░░░░░  ░░░░░  ░░░░░
```

**CORS Misconfiguration Scanner · Origin Mutation Testing**

*Detect vulnerable CORS configs that allow cross-origin data theft*

[![Twitter](https://img.shields.io/badge/Twitter-b0dj0x-1DA1F2?style=flat-square&logo=twitter&logoColor=white)](https://x.com/b0dj0x)
[![GitHub](https://img.shields.io/badge/GitHub-b0dj0x-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/b0dj0x)
[![Website](https://img.shields.io/badge/Website-b0dj0x.cc-00ff88?style=flat-square)](https://b0dj0x.cc)

</div>

---

## What is CORSbomber?

CORSbomber is a **CORS misconfiguration scanner** that tests 47+ origin mutation patterns against your target. It detects vulnerable CORS configurations that allow attackers to steal cross-origin data using JavaScript.

### Features

- **47+ origin mutation tests** — prefix, suffix, protocol, special chars, URL parsing tricks
- **Origin reflection detection** — check if server reflects arbitrary origins
- **Credentials flag detection** — detect `Access-Control-Allow-Credentials: true`
- **Null origin testing** — check if null origin is accepted (common bypass)
- **Wildcard detection** — detect `Access-Control-Allow-Origin: *`
- **PoC exploit generation** — auto-generate exploit HTML for confirmed vulns
- **Rich terminal UI** — color-coded results with severity ratings
- **JSON export** — full results for reports

---

## Installation

```bash
git clone https://github.com/b0dj0x/corsbomber.git
cd corsbomber
pip install -r requirements.txt
```

---

## Usage

```bash
# Basic scan
python3 corsbomber.py https://target.com

# Verbose (show all results including safe)
python3 corsbomber.py https://target.com -v

# Export to JSON
python3 corsbomber.py https://target.com --export

# Custom timeout
python3 corsbomber.py https://target.com --timeout 5
```

---

## Test Categories

### Prefix/Suffix Attacks
| Test | Origin | Risk |
|------|--------|------|
| Prefix attack | `https://httpbinorg.attacker.com` | CRITICAL |
| Suffix attack | `https://attackerhttpbin.org` | CRITICAL |
| Subdomain of attacker | `https://httpbin.org.attacker.com` | HIGH |
| Prefix + dash | `https://httpbin-org.attacker.com` | CRITICAL |
| Prefix + dot | `https://httpbin.org.attacker.com` | CRITICAL |
| Suffix + dash | `https://attacker-httpbin.org` | CRITICAL |

### Protocol Attacks
| Test | Origin | Risk |
|------|--------|------|
| HTTP downgrade | `http://https://target.com` | HIGH |
| Protocol-relative | `//attacker.com` | HIGH |

### URL Parsing Tricks
| Test | Origin | Risk |
|------|--------|------|
| At sign | `https://target.com@attacker.com` | CRITICAL |
| Backslash | `https://target.com\@attacker.com` | CRITICAL |
| Hash fragment | `https://target.com#@attacker.com` | HIGH |
| Question mark | `https://target.com?@attacker.com` | HIGH |
| Semicolon | `https://target.com;@attacker.com` | HIGH |
| Port injection | `https://target.com:443@attacker.com` | HIGH |

### Special Characters
| Test | Origin | Risk |
|------|--------|------|
| Underscore | `https://httpbin_org.attacker.com` | HIGH |
| Backtick | `https://httpbin`org.attacker.com` | HIGH |
| Single quote | `https://httpbin'org.attacker.com` | HIGH |
| Double quote | `https://httpbin"org.attacker.com` | HIGH |
| Brackets | `https://httpbin[org].attacker.com` | HIGH |
| Whitespace | `https://httpbin .org.attacker.com` | HIGH |
| Unicode | `https://httpbin②org.attacker.com` | HIGH |

### Other Tests
| Test | Origin | Risk |
|------|--------|------|
| Null origin | `null` | CRITICAL |
| Wildcard | `*` | MEDIUM |
| Localhost | `http://localhost` | MEDIUM |
| Loopback | `http://127.0.0.1` | MEDIUM |
| IPv6 loopback | `http://[::1]` | MEDIUM |
| Decimal IP | `http://2130706433` | MEDIUM |
| Hex IP | `http://0x7f000001` | MEDIUM |
| Subdomain match | `https://evil.target.com` | HIGH |
| Deep subdomain | `https://a.b.c.target.com` | HIGH |

---

## Example Output

```
Target: https://httpbin.org

Baseline CORS Headers
╭────────────────────────────────┬─────────────────────┬────────────╮
│ Header                         │ Value               │ Status     │
├────────────────────────────────┼─────────────────────┼────────────┤
│ Access-Control-Allow-Origin    │ https://httpbin.org │ SET        │
│ Access-Control-Allow-Credenti… │ true                │ RISK       │
│ HTTP Status                    │ 200                 │ OK         │
╰────────────────────────────────┴─────────────────────┴────────────╯

Scan Summary
╭───────────────────────────┬─────────────────────╮
│ Metric                    │ Value               │
├───────────────────────────┼─────────────────────┤
│ Total Tests               │ 44                  │
│ Critical                  │ 1                   │
│ High                      │ 40                  │
│ Vulnerable                │ 42                  │
╰───────────────────────────┴─────────────────────╯

⚠  VULNERABLE — CORS misconfiguration detected!
```

---

## CORS Misconfigurations Explained

| Misconfiguration | Risk | Description |
|-----------------|------|-------------|
| Origin reflected | CRITICAL | Server echoes back any Origin header |
| Null origin | CRITICAL | Server accepts null origin (iframe sandbox) |
| Wildcard + creds | HIGH | * with credentials (browsers block, but risky) |
| Prefix/suffix match | CRITICAL | Naive string matching on domain |
| Subdomain match | HIGH | Any subdomain passes (evil.target.com) |
| HTTP downgrade | HIGH | HTTP origin accepted for HTTPS site |
| Trusted domain | MEDIUM | Third-party domains like jsbin accepted |

---

## Exploit Flow

```
1. Attacker hosts malicious page: https://evil.com/steal.html
2. Victim visits attacker page (or is redirected)
3. JavaScript sends request to target with victim's cookies
4. Target reflects attacker origin → browser sends full response
5. Attacker reads response → data exfiltrated
```

---

## When to Use

- **Bug Bounty** — Find CORS misconfigs for data theft
- **Pentesting** — Audit CORS configuration
- **Code review** — Validate CORS implementation
- **CTF** — Solve CORS-related challenges

---

## Disclaimer

This tool is for **authorized security testing and educational purposes only**. Unauthorized access to computer systems is illegal.

---

## Author

**b0dj0x** — Bug Bounty Hunter · OSINT Researcher · Red Team

- 🌐 [b0dj0x.cc](https://b0dj0x.cc)
- 🐙 [github.com/b0dj0x](https://github.com/b0dj0x)
- 🐦 [@b0dj0x](https://x.com/b0dj0x)

---

<div align="center">

**Made with by [b0dj0x](https://b0dj0x.cc)**

</div>
