import sys
from pathlib import Path
from core.wadl_parser import WADLParser
from core.enhanced_scanner import EnhancedSecurityScanner
from utils.cli import parse_arguments
from utils.display import Display
from utils.output_writer import OutputWriter

def main():
    Display.banner()
    args = parse_arguments()
    
    # Parse WADL
    try:
        parser = WADLParser(args.target)
        base_url, endpoints = parser.parse(debug=args.debug or args.full_scan)
    except Exception as e:
        Display.error(f"Failed to parse WADL: {str(e)}")
        sys.exit(1)
    
    if not endpoints:
        Display.error("No endpoints found in WADL")
        sys.exit(1)
    
    # Initialize output writer if needed
    output_writer = None
    if args.output:
        # Detect format from extension
        output_format = Path(args.output).suffix[1:].lower()  # Remove the dot
        if output_format not in ['json', 'txt', 'csv', 'md']:
            output_format = 'json'  # Default to JSON
        
        output_writer = OutputWriter(args.output, output_format)
        output_writer.set_scan_info(args.target, base_url, len(endpoints))
        output_writer.add_endpoints(endpoints, base_url)
    
    # Only path mode - minimal output
    if args.only_path:
        Display.success(f"Found {len(endpoints)} endpoints")
        print()
        
        # Just print unique full URLs
        unique_paths = set()
        for ep in endpoints:
            from urllib.parse import urljoin
            full_url = urljoin(base_url, ep['path']) if base_url else ep['path']
            unique_paths.add(full_url)
        
        for path in sorted(unique_paths):
            print(path)
        
        # Save to file if requested
        if output_writer:
            output_writer.set_summary(0, 0, 0)
            output_writer.write()
        
        sys.exit(0)
    
    # Display hasil parsing (normal mode)
    Display.show_endpoints(base_url, endpoints, args.debug, args.full_scan)
    
    # Full scan jika diminta
    if args.full_scan:
        try:
            config = {
                'test_xxe': not args.no_xxe,
                'test_idor': not args.no_idor,
                'test_path_traversal': not args.no_traversal,
                'test_error_analysis': True,
                'rate_limit_delay': args.delay,
                'timeout': args.timeout,
                'verbose': args.debug  # Pass debug flag to scanner
            }
            
            scanner = EnhancedSecurityScanner(base_url, endpoints, config)
            scanner.run()
            
            # Save scan results if output requested
            if output_writer:
                output_writer.add_vulnerabilities(scanner.vulnerabilities)
                output_writer.add_findings(scanner.findings)
                output_writer.set_summary(
                    len(endpoints),
                    len(scanner.vulnerabilities),
                    len(scanner.findings)
                )
                output_writer.write()
        
        except KeyboardInterrupt:
            print("\n\nScan interrupted by user")
            
            # Still save partial results if output requested
            if output_writer:
                output_writer.add_vulnerabilities(scanner.vulnerabilities if 'scanner' in locals() else [])
                output_writer.add_findings(scanner.findings if 'scanner' in locals() else [])
                output_writer.set_summary(
                    len(endpoints),
                    len(scanner.vulnerabilities) if 'scanner' in locals() else 0,
                    len(scanner.findings) if 'scanner' in locals() else 0
                )
                output_writer.write()
            
            sys.exit(0)
        except Exception as e:
            Display.error(f"Scan error: {str(e)}")
            sys.exit(1)
    else:
        # No scan, just endpoint discovery
        if output_writer:
            output_writer.set_summary(0, 0, 0)
            output_writer.write()

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nInterrupted by user. Bye!")
        sys.exit(0)
    except Exception as e:
        Display.error(f"Unexpected error: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)