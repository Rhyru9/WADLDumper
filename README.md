# WADLDumper

Security-focused tool for extracting and testing API endpoints from WADL files. Designed for authorized API reconnaissance, penetration testing, and security assessment of XML-based services.

---

## Overview

Enhanced WADL Path Dumper parses WADL files to discover API endpoints and performs automated security checks such as XXE, IDOR, path traversal, error disclosure, and misconfigured security headers.

---

## Key Features

* **WADL Parsing** - XML namespace support with smart base URL detection
* **Endpoint Discovery** - Extract methods, parameters, and media types
* **Multiple Scan Modes** - Normal, debug, full scan, and path-only modes
* **Smart Internal URL Handling** - Automatically detects and handles localhost/private IPs
* **Automated Security Testing**:
  * XXE (XML External Entity)
  * IDOR (Insecure Direct Object Reference)
  * Path Traversal
  * Error and Stack Trace Analysis
  * Security Headers and CORS Checks
* **Multiple Output Formats** - JSON, TXT, CSV, Markdown

---

## Installation

```bash
pip install requests
```

---

## Usage

### Basic Usage

#### 1. Extract Endpoints Only
```bash
# Show all discovered endpoints
python main.py -t https://api.example.com/application.wadl

# Only show paths (minimal output)
python main.py -t https://api.example.com/application.wadl -op
```

#### 2. Debug Mode (Show Details)
```bash
python main.py -t https://api.example.com/application.wadl -d
```

#### 3. Full Security Scan
```bash
python main.py -t https://api.example.com/application.wadl -f
```

### Output Options

#### Save Results to File
```bash
# JSON format (default)
python main.py -t https://api.example.com/application.wadl -f -o report.json

# Plain text format
python main.py -t https://api.example.com/application.wadl -f -o report.txt

# CSV format (endpoints only)
python main.py -t https://api.example.com/application.wadl -o endpoints.csv

# Markdown format
python main.py -t https://api.example.com/application.wadl -f -o report.md
```

#### Only Paths Mode
```bash
# Print only endpoint URLs, no scan output
python main.py -t https://api.example.com/application.wadl -op

# Save paths to file
python main.py -t https://api.example.com/application.wadl -op -o paths.txt
```

### Advanced Options

```bash
# Custom scan with specific tests disabled
python main.py -t target.com/api?_wadl -f \
  --no-xxe \
  --no-idor \
  --delay 1.0 \
  --timeout 15 \
  -o full_report.json

# Debug mode with full scan and output
python main.py -t target.com/api?_wadl -f -d -o detailed_scan.md
```

---

## Command Line Options

### Required
- `-t, --target` - Target WADL URL

### Modes
- `-d, --debug` - Debug mode (show detailed endpoint info)
- `-f, --full-scan` - Full security scan mode
- `-op, --only-path` - Only show paths without scan output

### Output
- `-o, --output` - Save output to file (format: .json, .txt, .csv, .md)

### Scan Options
- `--no-xxe` - Skip XXE testing
- `--no-idor` - Skip IDOR testing
- `--no-traversal` - Skip path traversal testing
- `--delay` - Delay between requests in seconds (default: 0.5)
- `--timeout` - Request timeout in seconds (default: 10)

---

## Output Formats

### JSON Format
Complete structured data including:
- Scan information
- All endpoints with parameters
- Vulnerabilities with severity levels
- Additional findings
- Summary statistics

### Text Format
Human-readable report with:
- Scan metadata
- Discovered endpoints
- Vulnerabilities by severity
- Additional findings
- Summary

### CSV Format
Spreadsheet-compatible format with:
- Method, Path, Full URL
- Parameters and types
- Request/Response types

### Markdown Format
Documentation-ready format with:
- Formatted headers and tables
- Emoji severity indicators
- Code blocks for endpoints
- Perfect for GitHub/GitLab

---

## Examples

### Example 1: Quick Reconnaissance
```bash
# Just see what endpoints exist
python main.py -t https://api.target.com/application.wadl -op
```

### Example 2: Detailed Discovery
```bash
# See all endpoint details without testing
python main.py -t https://api.target.com/application.wadl -d -o discovery.json
```

### Example 3: Full Security Assessment
```bash
# Complete scan with all tests
python main.py -t https://api.target.com/application.wadl -f -d -o full_assessment.md
```

### Example 4: Targeted Testing
```bash
# Only test for XXE and IDOR
python main.py -t https://api.target.com/application.wadl -f \
  --no-traversal \
  --delay 1.0 \
  -o targeted_scan.json
```

---

## Smart Features

### Internal URL Detection
Tool automatically detects when WADL contains internal URLs (localhost, 127.0.0.1, private IPs) and:
- Uses the target domain as base URL instead
- Skips testing unreachable endpoints
- Provides warnings in verbose mode

**Example:**
```
# WADL contains: https://127.0.0.1:9082/
# Tool uses: https://api.target.com/ (from target URL)
```

### Path Traversal Testing
Handles Windows and Linux path traversal payloads without regex errors:
- `../../../etc/passwd`
- `..\..\..\..\windows\win.ini`
- URL-encoded variations

---

## Security Checks

### Critical
- **XXE Vulnerability** - XML External Entity injection

### High
- **Path Traversal** - File system access
- **IDOR** - Insecure Direct Object Reference

### Medium
- **Information Disclosure** - Stack traces, error messages
- **CORS Misconfiguration** - Wildcard policies

### Low
- **Missing Security Headers** - HSTS, X-Frame-Options
- **Technology Disclosure** - Server headers

---

## Legal Notice

⚠️ **IMPORTANT**: This tool is intended for **authorized security testing only**.

- Only use against systems you own or have explicit written permission to test
- Unauthorized testing may violate laws (Computer Fraud and Abuse Act, etc.)
- User is responsible for compliance with all applicable laws and regulations

---

## References

* [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)
* [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
* [WADL Specification (W3C)](https://www.w3.org/Submission/wadl/)

---

## Version & License

**Version**: 3.1  
**License**: Educational and authorized security testing only  
**Author**: Security Research & Development

---

## Troubleshooting

### Issue: "Connection Error" on all endpoints
**Cause**: WADL contains internal base URL (127.0.0.1, localhost)  
**Solution**: Tool automatically handles this by using target domain

### Issue: "bad escape" error
**Cause**: Older version with regex path traversal bug  
**Solution**: Update to latest version with manual string replacement

### Issue: No vulnerabilities found
**Possible reasons**:
- Endpoints require authentication
- Base URL is internal/unreachable
- Target has proper security controls (good!)

---

## Contributing

Found a bug or want to add a feature? Please follow responsible disclosure practices and test only on authorized targets.