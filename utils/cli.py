import argparse

def parse_arguments():
    parser = argparse.ArgumentParser(
        description='Enhanced WADL Path Dumper - Extract and test API endpoints from WADL',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic path extraction
  python main.py -t https://api.example.com/application.wadl
  
  # Debug mode (show details)
  python main.py -t api.example.com/rest/application.wadl -d
  
  # Full security scan
  python main.py -t target.com/api?_wadl -f
  
  # Custom scan with options
  python main.py -t target.com/api?_wadl -f --delay 1.0 --timeout 15
  
  # Skip specific tests
  python main.py -t target.com/api?_wadl -f --no-xxe --no-idor
        """
    )
    
    parser.add_argument('-t', '--target', required=True, 
                       help='Target WADL URL')
    
    parser.add_argument('-d', '--debug', action='store_true', 
                       help='Debug mode (show methods, parameters, etc.)')
    
    parser.add_argument('-f', '--full-scan', action='store_true', 
                       help='Full scan mode (test each endpoint + security checks)')
    
    # Scan options
    parser.add_argument('--no-xxe', action='store_true',
                       help='Skip XXE testing')
    
    parser.add_argument('--no-idor', action='store_true',
                       help='Skip IDOR testing')
    
    parser.add_argument('--no-traversal', action='store_true',
                       help='Skip path traversal testing')
    
    parser.add_argument('--delay', type=float, default=0.5,
                       help='Delay between requests in seconds (default: 0.5)')
    
    parser.add_argument('--timeout', type=int, default=10,
                       help='Request timeout in seconds (default: 10)')
    
    return parser.parse_args()
