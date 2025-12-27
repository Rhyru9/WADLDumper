import argparse

def parse_arguments():
    parser = argparse.ArgumentParser(
        description='Enhanced WADL Path Dumper - Extract and test API endpoints from WADL',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic path extraction (show endpoints with details)
  python main.py -t https://api.example.com/application.wadl
  
  # Only show paths (minimal output, no endpoint details)
  python main.py -t https://api.example.com/application.wadl -op
  
  # Debug mode (show detailed endpoint information)
  python main.py -t api.example.com/rest/application.wadl -d
  
  # Full security scan
  python main.py -t target.com/api?_wadl -f
  
  # Full scan with debug/verbose output
  python main.py -t target.com/api?_wadl -f -d
  
  # Save results to file (auto-detect format from extension)
  python main.py -t target.com/api?_wadl -f -o report.json
  python main.py -t target.com/api?_wadl -f -o report.txt
  python main.py -t target.com/api?_wadl -o endpoints.csv
  python main.py -t target.com/api?_wadl -f -o report.md
  
  # Only paths mode with output
  python main.py -t target.com/api?_wadl -op -o paths.txt
  
  # Custom scan with specific tests disabled
  python main.py -t target.com/api?_wadl -f --no-xxe --no-idor
  
  # Custom scan with rate limiting
  python main.py -t target.com/api?_wadl -f --delay 1.0 --timeout 15
        """
    )
    
    # Required arguments
    parser.add_argument('-t', '--target', required=True, 
                       help='Target WADL URL (e.g., https://api.example.com/application.wadl)')
    
    # Mode options
    mode_group = parser.add_argument_group('Mode Options')
    mode_group.add_argument('-d', '--debug', action='store_true', 
                       help='Debug/verbose mode - show detailed endpoint info and verbose scan output')
    
    mode_group.add_argument('-f', '--full-scan', action='store_true', 
                       help='Full security scan mode - test endpoints with XXE, IDOR, path traversal, etc.')
    
    mode_group.add_argument('-op', '--only-path', action='store_true', 
                       help='Only show endpoint paths (minimal output, no details or scanning)')
    
    # Output options
    output_group = parser.add_argument_group('Output Options')
    output_group.add_argument('-o', '--output', type=str, metavar='FILE',
                       help='Save output to file. Format auto-detected from extension (.json, .txt, .csv, .md)')
    
    # Scan configuration
    scan_group = parser.add_argument_group('Scan Configuration')
    scan_group.add_argument('--no-xxe', action='store_true',
                       help='Skip XXE (XML External Entity) testing')
    
    scan_group.add_argument('--no-idor', action='store_true',
                       help='Skip IDOR (Insecure Direct Object Reference) testing')
    
    scan_group.add_argument('--no-traversal', action='store_true',
                       help='Skip path traversal testing')
    
    scan_group.add_argument('--delay', type=float, default=0.5, metavar='SECONDS',
                       help='Delay between requests in seconds (default: 0.5)')
    
    scan_group.add_argument('--timeout', type=int, default=10, metavar='SECONDS',
                       help='Request timeout in seconds (default: 10)')
    
    args = parser.parse_args()
    
    # Validation: --only-path conflicts with --debug and --full-scan
    if args.only_path and (args.debug or args.full_scan):
        parser.error("--only-path cannot be used with --debug or --full-scan")
    
    # Validation: scan options only valid with --full-scan
    if not args.full_scan:
        if args.no_xxe or args.no_idor or args.no_traversal:
            parser.error("Scan options (--no-xxe, --no-idor, --no-traversal) require --full-scan")
    
    return args