import requests
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlparse
from utils.display import Display

# Disable SSL warnings
try:
    requests.packages.urllib3.disable_warnings()
except:
    pass

class WADLParser:
    def __init__(self, target):
        self.target = target
        self.base_url = ''
        self.endpoints = []
        
    def fetch(self):
        """Download WADL from target"""
        # Add http:// if missing
        if not self.target.startswith(('http://', 'https://')):
            self.target = 'http://' + self.target
            Display.info(f"No schema provided, using: {self.target}")
        
        Display.info(f"Fetching WADL from: {self.target}")
        
        # Try primary URL first
        try:
            response = requests.get(self.target, verify=False, timeout=10)
            response.raise_for_status()
            Display.success(f"WADL fetched successfully ({len(response.content)} bytes)")
            return response.content
        except requests.exceptions.RequestException:
            # If failed, try with ?detail=true
            Display.warning(f"Failed to fetch from {self.target}")
            
            # Check if URL already has query parameters
            if '?' in self.target:
                detail_url = self.target + '&detail=true'
            else:
                detail_url = self.target + '?detail=true'
            
            Display.info(f"Trying with detail parameter: {detail_url}")
            
            try:
                response = requests.get(detail_url, verify=False, timeout=10)
                response.raise_for_status()
                Display.success(f"WADL fetched with detail=true ({len(response.content)} bytes)")
                return response.content
            except requests.exceptions.RequestException as e:
                Display.error(f"Error fetching WADL: {str(e)}")
                raise
    
    def _is_internal_url(self, url):
        """Check if URL is internal/localhost"""
        internal_indicators = [
            '127.0.0.1',
            'localhost',
            '0.0.0.0',
            '::1',
        ]
        
        # Also check private IP ranges
        try:
            parsed = urlparse(url)
            hostname = parsed.hostname or parsed.netloc
            
            if any(indicator in hostname for indicator in internal_indicators):
                return True
            
            # Check for private IP ranges
            if hostname.startswith('10.'):
                return True
            if hostname.startswith('172.'):
                parts = hostname.split('.')
                if len(parts) >= 2 and 16 <= int(parts[1]) <= 31:
                    return True
            if hostname.startswith('192.168.'):
                return True
                
        except:
            pass
        
        return False
    
    def _get_smart_base_url(self, wadl_base_url):
        """Get smart base URL - use WADL target domain if base is internal"""
        if not wadl_base_url:
            # No base URL in WADL, use target domain
            parsed = urlparse(self.target)
            return f"{parsed.scheme}://{parsed.netloc}"
        
        if self._is_internal_url(wadl_base_url):
            Display.warning(f"WADL base URL is internal: {wadl_base_url}")
            
            # Extract target domain
            parsed_target = urlparse(self.target)
            target_base = f"{parsed_target.scheme}://{parsed_target.netloc}"
            
            Display.info(f"Using target domain as base: {target_base}")
            return target_base
        
        return wadl_base_url
    
    def parse(self, debug=False):
        """Parse WADL XML and extract paths"""
        content = self.fetch()
        
        try:
            root = ET.fromstring(content)
        except ET.ParseError as e:
            Display.error(f"Error parsing XML: {str(e)}")
            raise
        
        # WADL namespace
        namespaces = {
            'wadl': 'http://wadl.dev.java.net/2009/02',
            'xs': 'http://www.w3.org/2001/XMLSchema',
            'xsi': 'http://www.w3.org/2001/XMLSchema-instance'
        }
        
        # Find namespace in root
        if root.tag.startswith('{'):
            ns = root.tag[1:root.tag.index('}')]
            namespaces['wadl'] = ns
        
        # Find base URL
        wadl_base_url = ''
        resources = root.find('.//wadl:resources', namespaces)
        if resources is not None and 'base' in resources.attrib:
            wadl_base_url = resources.get('base')
            
            # FIX: Preserve HTTPS if WADL was fetched via HTTPS
            if self.target.startswith('https://') and wadl_base_url.startswith('http://'):
                wadl_base_url = wadl_base_url.replace('http://', 'https://')
                if debug:
                    Display.debug(f"Converted base URL to HTTPS: {wadl_base_url}")
        
        # Use smart base URL detection
        self.base_url = self._get_smart_base_url(wadl_base_url)
        
        if debug:
            if wadl_base_url != self.base_url:
                Display.debug(f"Original WADL base: {wadl_base_url}")
            Display.debug(f"Using base URL: {self.base_url}")
            Display.debug(f"Namespace: {namespaces['wadl']}")
        
        # Extract paths
        def extract_paths(element, current_path=''):
            path = element.get('path', '')
            
            if path:
                full_path = current_path + ('/' + path if not path.startswith('/') else path)
            else:
                full_path = current_path
            
            full_path = full_path.replace('//', '/')
            
            # Extract methods
            methods = element.findall('wadl:method', namespaces)
            
            if methods:
                for method in methods:
                    method_name = method.get('name', 'UNKNOWN')
                    method_id = method.get('id', '')
                    
                    # Extract parameters
                    params = []
                    for param in method.findall('.//wadl:param', namespaces):
                        params.append({
                            'name': param.get('name', ''),
                            'style': param.get('style', 'query'),
                            'type': param.get('type', 'string'),
                            'required': param.get('required', 'false')
                        })
                    
                    # Extract request types
                    request_types = []
                    request = method.find('wadl:request', namespaces)
                    if request is not None:
                        for rep in request.findall('wadl:representation', namespaces):
                            media_type = rep.get('mediaType', '')
                            if media_type:
                                request_types.append(media_type)
                    
                    # Extract response types
                    response_types = []
                    for response in method.findall('wadl:response', namespaces):
                        status = response.get('status', '')
                        for rep in response.findall('wadl:representation', namespaces):
                            media_type = rep.get('mediaType', '')
                            if media_type:
                                response_types.append(f"{status}: {media_type}" if status else media_type)
                    
                    self.endpoints.append({
                        'method': method_name,
                        'path': full_path,
                        'id': method_id,
                        'params': params,
                        'request_types': request_types,
                        'response_types': response_types
                    })
            
            # Recursive to child resources
            for resource in element.findall('wadl:resource', namespaces):
                extract_paths(resource, full_path)
        
        # Start extraction
        for resource in root.findall('.//wadl:resources/wadl:resource', namespaces):
            extract_paths(resource)
        
        # Try without namespace if nothing found
        if not self.endpoints:
            Display.warning("No endpoints found with namespace, trying without...")
            for resource in root.findall('.//resources/resource'):
                extract_paths(resource)
        
        return self.base_url, self.endpoints