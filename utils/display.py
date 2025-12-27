from urllib.parse import urljoin

class Display:
    @staticmethod
    def banner():
        print("\n" + "="*60)
        print("      Enhanced WADL Path Dumper v3.0")
        print("   Extract & Test API Endpoints from WADL")
        print("="*60 + "\n")
    
    @staticmethod
    def section(title):
        print("\n" + "="*60)
        if title:
            print(f"  {title}")
            print("="*60)
    
    @staticmethod
    def info(msg):
        print(f"[*] {msg}")
    
    @staticmethod
    def success(msg):
        print(f"[+] {msg}")
    
    @staticmethod
    def error(msg):
        print(f"[!] {msg}")
    
    @staticmethod
    def warning(msg):
        print(f"[!] {msg}")
    
    @staticmethod
    def debug(msg):
        print(f"[DEBUG] {msg}")
    
    @staticmethod
    def detail(msg):
        print(f"    - {msg}")
    
    @staticmethod
    def show_endpoints(base_url, endpoints, debug=False, full_scan=False):
        """Display extracted endpoints"""
        Display.success(f"Found {len(endpoints)} endpoints")
        print()
        
        if not debug and not full_scan:
            # Normal mode: just paths
            Display.section("")
            unique_paths = set()
            for ep in endpoints:
                full_url = urljoin(base_url, ep['path']) if base_url else ep['path']
                unique_paths.add(full_url)
            
            for path in sorted(unique_paths):
                print(path)
            
            Display.section("")
            Display.info(f"Total unique paths: {len(unique_paths)}")
        
        elif debug and not full_scan:
            # Debug mode without full scan: show details but don't test
            Display.section("")
            for ep in sorted(endpoints, key=lambda x: (x['path'], x['method'])):
                full_url = urljoin(base_url, ep['path']) if base_url else ep['path']
                
                print(f"\n{ep['method']} {full_url}")
                
                if ep['id']:
                    Display.detail(f"ID: {ep['id']}")
                
                if ep['params']:
                    Display.detail("Parameters:")
                    for param in ep['params']:
                        required = "*" if param['required'] == 'true' else ""
                        style = param.get('style', 'query')
                        ptype = param.get('type', 'string')
                        print(f"      - {param['name']} ({style}) [{ptype}] {required}")
                
                if ep['request_types']:
                    Display.detail(f"Request: {', '.join(ep['request_types'])}")
                
                if ep['response_types']:
                    Display.detail(f"Response: {', '.join(ep['response_types'])}")
            
            Display.section("")
            Display.info(f"Total unique paths: {len(set(ep['path'] for ep in endpoints))}")
        
        elif full_scan:
            # Full scan mode: show details + will be tested
            Display.section("")
            for ep in sorted(endpoints, key=lambda x: (x['path'], x['method'])):
                full_url = urljoin(base_url, ep['path']) if base_url else ep['path']
                
                print(f"\n{ep['method']} {full_url}")
                
                if ep['id']:
                    Display.detail(f"ID: {ep['id']}")
                
                if ep['params']:
                    Display.detail("Parameters:")
                    for param in ep['params']:
                        required = "*" if param['required'] == 'true' else ""
                        style = param.get('style', 'query')
                        ptype = param.get('type', 'string')
                        print(f"      - {param['name']} ({style}) [{ptype}] {required}")
                
                if ep['request_types']:
                    Display.detail(f"Request: {', '.join(ep['request_types'])}")
                
                if ep['response_types']:
                    Display.detail(f"Response: {', '.join(ep['response_types'])}")
            
            Display.section("")
            Display.info(f"Total endpoints to be tested: {len(endpoints)}")

