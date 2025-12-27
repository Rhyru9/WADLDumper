---

# WADLDumper

Security-focused tool for extracting and testing API endpoints from WADL files. Designed for authorized API reconnaissance, penetration testing, and security assessment of XML-based services.

---

## Overview

Enhanced WADL Path Dumper parses WADL files to discover API endpoints and performs automated security checks such as XXE, IDOR, path traversal, error disclosure, and misconfigured security headers.

---

## Key Features

* WADL parsing with XML namespace support
* Endpoint discovery with methods and parameters
* Multiple scan modes: normal, debug, full scan
* Automated security testing:

  * XXE (XML External Entity)
  * IDOR (Insecure Direct Object Reference)
  * Path traversal
  * Error and stack trace analysis
  * Security headers and CORS checks

---

## Installation

```bash
pip install requests
```

---

## Usage

### Extract Endpoints

```bash
python main.py -t https://api.example.com/application.wadl
```

### Debug Mode

```bash
python main.py -t https://api.example.com/application.wadl -d
```

### Full Security Scan

```bash
python main.py -t https://api.example.com/application.wadl -f
```

### Custom Options

```bash
python main.py -t target.com/api?_wadl -f --no-xxe --no-idor --delay 1 --timeout 15
```

---

## Project Structure

```
wadl-scanner/
├── main.py
├── core/
│   ├── wadl_parser.py
│   └── enhanced_scanner.py
├── utils/
│   ├── cli.py
│   ├── display.py
│   └── enhanced_client.py
└── README.md
```

---

## Legal Notice

This tool is intended for **authorized security testing only**.
Do not use against systems without explicit permission.

---

## References

* OWASP API Security Top 10
* OWASP Web Security Testing Guide
* WADL Specification (W3C)

---

**Version**: 3.0
**License**: Educational and authorized security testing only

---