import sys
from core.wadl_parser import WADLParser
from core.enhanced_scanner import EnhancedSecurityScanner
from utils.cli import parse_arguments
from utils.display import Display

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
    
    # Display hasil parsing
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
        except KeyboardInterrupt:
            print("\n\nScan interrupted by user")
            sys.exit(0)
        except Exception as e:
            Display.error(f"Scan error: {str(e)}")
            sys.exit(1)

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