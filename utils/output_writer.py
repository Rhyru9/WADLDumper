import json
import csv
from datetime import datetime
from pathlib import Path

class OutputWriter:
    def __init__(self, output_file=None, format='json'):
        """
        Initialize output writer
        
        Args:
            output_file: Path to output file (optional)
            format: Output format - 'json', 'txt', 'csv', 'md'
        """
        self.output_file = output_file
        self.format = format
        self.data = {
            'scan_info': {},
            'endpoints': [],
            'vulnerabilities': [],
            'findings': [],
            'summary': {}
        }
    
    def set_scan_info(self, target, base_url, total_endpoints):
        """Set scan information"""
        self.data['scan_info'] = {
            'target': target,
            'base_url': base_url,
            'total_endpoints': total_endpoints,
            'scan_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
    
    def add_endpoints(self, endpoints, base_url=''):
        """Add endpoints list"""
        for ep in endpoints:
            full_path = f"{base_url}{ep['path']}" if base_url else ep['path']
            
            endpoint_data = {
                'method': ep['method'],
                'path': ep['path'],
                'full_url': full_path,
                'id': ep.get('id', ''),
                'params': ep.get('params', []),
                'request_types': ep.get('request_types', []),
                'response_types': ep.get('response_types', [])
            }
            self.data['endpoints'].append(endpoint_data)
    
    def add_vulnerabilities(self, vulnerabilities):
        """Add vulnerabilities"""
        self.data['vulnerabilities'] = vulnerabilities
    
    def add_findings(self, findings):
        """Add findings"""
        self.data['findings'] = findings
    
    def set_summary(self, total_tested, vuln_count, findings_count):
        """Set summary information"""
        self.data['summary'] = {
            'total_endpoints_tested': total_tested,
            'vulnerabilities_found': vuln_count,
            'additional_findings': findings_count
        }
    
    def write(self):
        """Write output to file based on format"""
        if not self.output_file:
            return
        
        # Create output directory if needed
        output_path = Path(self.output_file)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        if self.format == 'json':
            self._write_json()
        elif self.format == 'txt':
            self._write_txt()
        elif self.format == 'csv':
            self._write_csv()
        elif self.format == 'md':
            self._write_markdown()
        
        print(f"\n[+] Output saved to: {self.output_file}")
    
    def _write_json(self):
        """Write JSON format"""
        with open(self.output_file, 'w', encoding='utf-8') as f:
            json.dump(self.data, f, indent=2, ensure_ascii=False)
    
    def _write_txt(self):
        """Write plain text format"""
        with open(self.output_file, 'w', encoding='utf-8') as f:
            # Header
            f.write("="*70 + "\n")
            f.write("WADL Security Scan Report\n")
            f.write("="*70 + "\n\n")
            
            # Scan info
            info = self.data['scan_info']
            f.write(f"Target: {info.get('target', 'N/A')}\n")
            f.write(f"Base URL: {info.get('base_url', 'N/A')}\n")
            f.write(f"Scan Date: {info.get('scan_date', 'N/A')}\n")
            f.write(f"Total Endpoints: {info.get('total_endpoints', 0)}\n\n")
            
            # Endpoints
            f.write("="*70 + "\n")
            f.write("DISCOVERED ENDPOINTS\n")
            f.write("="*70 + "\n\n")
            
            for ep in self.data['endpoints']:
                f.write(f"{ep['method']} {ep['full_url']}\n")
                if ep.get('id'):
                    f.write(f"  ID: {ep['id']}\n")
                if ep.get('params'):
                    f.write("  Parameters:\n")
                    for param in ep['params']:
                        f.write(f"    - {param['name']} ({param.get('style', 'query')}) [{param.get('type', 'string')}]\n")
                f.write("\n")
            
            # Vulnerabilities
            if self.data['vulnerabilities']:
                f.write("\n" + "="*70 + "\n")
                f.write("VULNERABILITIES FOUND\n")
                f.write("="*70 + "\n\n")
                
                for vuln in self.data['vulnerabilities']:
                    severity = vuln.get('severity', 'Unknown')
                    f.write(f"[{severity}] {vuln['type']}\n")
                    f.write(f"Endpoint: {vuln['endpoint']}\n")
                    f.write(f"Detail: {vuln['detail']}\n\n")
            
            # Findings
            if self.data['findings']:
                f.write("\n" + "="*70 + "\n")
                f.write("ADDITIONAL FINDINGS\n")
                f.write("="*70 + "\n\n")
                
                for finding in self.data['findings']:
                    f.write(f"[{finding['type']}]\n")
                    f.write(f"Endpoint: {finding['endpoint']}\n")
                    f.write(f"Detail: {finding['detail']}\n\n")
            
            # Summary
            summary = self.data['summary']
            f.write("\n" + "="*70 + "\n")
            f.write("SUMMARY\n")
            f.write("="*70 + "\n\n")
            f.write(f"Total Endpoints Tested: {summary.get('total_endpoints_tested', 0)}\n")
            f.write(f"Vulnerabilities Found: {summary.get('vulnerabilities_found', 0)}\n")
            f.write(f"Additional Findings: {summary.get('additional_findings', 0)}\n")
    
    def _write_csv(self):
        """Write CSV format (endpoints only)"""
        with open(self.output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            
            # Header
            writer.writerow(['Method', 'Path', 'Full URL', 'ID', 'Parameters', 'Request Types', 'Response Types'])
            
            # Data
            for ep in self.data['endpoints']:
                params_str = '; '.join([f"{p['name']}({p.get('style', 'query')})" for p in ep.get('params', [])])
                req_types = ', '.join(ep.get('request_types', []))
                resp_types = ', '.join(ep.get('response_types', []))
                
                writer.writerow([
                    ep['method'],
                    ep['path'],
                    ep['full_url'],
                    ep.get('id', ''),
                    params_str,
                    req_types,
                    resp_types
                ])
    
    def _write_markdown(self):
        """Write Markdown format"""
        with open(self.output_file, 'w', encoding='utf-8') as f:
            # Header
            f.write("# WADL Security Scan Report\n\n")
            
            # Scan info
            info = self.data['scan_info']
            f.write("## Scan Information\n\n")
            f.write(f"- **Target**: `{info.get('target', 'N/A')}`\n")
            f.write(f"- **Base URL**: `{info.get('base_url', 'N/A')}`\n")
            f.write(f"- **Scan Date**: {info.get('scan_date', 'N/A')}\n")
            f.write(f"- **Total Endpoints**: {info.get('total_endpoints', 0)}\n\n")
            
            # Endpoints
            f.write("## Discovered Endpoints\n\n")
            
            for ep in self.data['endpoints']:
                f.write(f"### `{ep['method']} {ep['path']}`\n\n")
                f.write(f"**Full URL**: `{ep['full_url']}`\n\n")
                
                if ep.get('id'):
                    f.write(f"**ID**: {ep['id']}\n\n")
                
                if ep.get('params'):
                    f.write("**Parameters**:\n")
                    for param in ep['params']:
                        req = "✓" if param.get('required') == 'true' else ""
                        f.write(f"- `{param['name']}` ({param.get('style', 'query')}) - {param.get('type', 'string')} {req}\n")
                    f.write("\n")
                
                if ep.get('request_types'):
                    f.write(f"**Request Types**: {', '.join(ep['request_types'])}\n\n")
                
                if ep.get('response_types'):
                    f.write(f"**Response Types**: {', '.join(ep['response_types'])}\n\n")
                
                f.write("---\n\n")
            
            # Vulnerabilities
            if self.data['vulnerabilities']:
                f.write("## 🔴 Vulnerabilities Found\n\n")
                
                # Group by severity
                critical = [v for v in self.data['vulnerabilities'] if v.get('severity') == 'Critical']
                high = [v for v in self.data['vulnerabilities'] if v.get('severity') == 'High']
                medium = [v for v in self.data['vulnerabilities'] if v.get('severity') == 'Medium']
                low = [v for v in self.data['vulnerabilities'] if v.get('severity') == 'Low']
                
                if critical:
                    f.write("### 🔴 Critical\n\n")
                    for v in critical:
                        f.write(f"**{v['type']}**\n")
                        f.write(f"- Endpoint: `{v['endpoint']}`\n")
                        f.write(f"- Detail: {v['detail']}\n\n")
                
                if high:
                    f.write("### 🟠 High\n\n")
                    for v in high:
                        f.write(f"**{v['type']}**\n")
                        f.write(f"- Endpoint: `{v['endpoint']}`\n")
                        f.write(f"- Detail: {v['detail']}\n\n")
                
                if medium:
                    f.write("### 🟡 Medium\n\n")
                    for v in medium:
                        f.write(f"**{v['type']}**\n")
                        f.write(f"- Endpoint: `{v['endpoint']}`\n")
                        f.write(f"- Detail: {v['detail']}\n\n")
                
                if low:
                    f.write("### 🟢 Low\n\n")
                    for v in low:
                        f.write(f"**{v['type']}**\n")
                        f.write(f"- Endpoint: `{v['endpoint']}`\n")
                        f.write(f"- Detail: {v['detail']}\n\n")
            
            # Findings
            if self.data['findings']:
                f.write("## Additional Findings\n\n")
                
                for finding in self.data['findings']:
                    f.write(f"**{finding['type']}**\n")
                    f.write(f"- Endpoint: `{finding['endpoint']}`\n")
                    f.write(f"- Detail: {finding['detail']}\n\n")
            
            # Summary
            summary = self.data['summary']
            f.write("## Summary\n\n")
            f.write(f"- **Total Endpoints Tested**: {summary.get('total_endpoints_tested', 0)}\n")
            f.write(f"- **Vulnerabilities Found**: {summary.get('vulnerabilities_found', 0)}\n")
            f.write(f"- **Additional Findings**: {summary.get('additional_findings', 0)}\n")