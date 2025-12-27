import requests
import json
from urllib.parse import urlencode

# Disable SSL warnings
try:
    requests.packages.urllib3.disable_warnings()
except:
    pass

class EnhancedHTTPClient:
    def __init__(self, config=None):
        self.session = requests.Session()
        self.session.verify = False
        self.config = config or {}
        self.timeout = self.config.get('timeout', 10)
        
    def build_request_data(self, method, url, params, request_types):
        """Build request with parameters from WADL"""
        query_params = {}
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        }
        body = None
        template_values = {}
        
        # Process parameters based on style
        for param in params:
            name = param['name']
            style = param.get('style', 'query')
            ptype = param.get('type', 'string')
            
            # Generate test value based on type
            test_value = self._generate_test_value(name, ptype)
            
            if style == 'query':
                query_params[name] = test_value
            elif style == 'header':
                headers[name] = test_value
            elif style == 'template':
                template_values[name] = test_value
        
        # Apply template values to URL
        for name, value in template_values.items():
            url = url.replace(f'{{{name}}}', str(value))
        
        # Build URL with query params
        if query_params:
            separator = '&' if '?' in url else '?'
            url += separator + urlencode(query_params)
        
        # Build body for POST/PUT/PATCH
        if method in ['POST', 'PUT', 'PATCH']:
            body_params = [p for p in params if p.get('style') in ['', 'plain', None]]
            
            if request_types and any('xml' in rt.lower() for rt in request_types):
                headers['Content-Type'] = 'application/xml'
                body = self._build_xml_body(body_params)
            else:
                headers['Content-Type'] = 'application/json'
                body = self._build_json_body(body_params)
        
        return url, headers, body
    
    def _generate_test_value(self, name, ptype):
        """Generate test value based on parameter name and type"""
        name_lower = name.lower()
        
        # ID-related parameters
        if 'id' in name_lower:
            return '1'
        
        # Name-based generation
        if 'email' in name_lower:
            return 'test@example.com'
        elif 'phone' in name_lower:
            return '1234567890'
        elif 'name' in name_lower:
            return 'Test User'
        elif 'password' in name_lower or 'pass' in name_lower:
            return 'Test@123'
        elif 'url' in name_lower:
            return 'https://example.com'
        
        # Type-based generation
        if 'int' in ptype.lower() or 'number' in ptype.lower():
            return '999'
        elif 'bool' in ptype.lower():
            return 'true'
        elif 'date' in ptype.lower():
            return '2024-01-01'
        elif 'time' in ptype.lower():
            return '12:00:00'
        else:
            return 'test123'
    
    def _build_json_body(self, params):
        """Build JSON body from parameters"""
        body = {}
        for param in params:
            name = param['name']
            ptype = param.get('type', 'string')
            body[name] = self._generate_test_value(name, ptype)
        
        return json.dumps(body) if body else '{}'
    
    def _build_xml_body(self, params):
        """Build XML body from parameters"""
        if not params:
            return '<?xml version="1.0"?><request></request>'
        
        xml = '<?xml version="1.0"?><request>'
        for param in params:
            name = param['name']
            value = self._generate_test_value(name, param.get('type', 'string'))
            # Escape XML special characters
            value = str(value).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            xml += f'<{name}>{value}</{name}>'
        xml += '</request>'
        
        return xml
    
    def request(self, method, url, headers=None, data=None):
        """Send HTTP request"""
        if headers is None:
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
        
        try:
            response = self.session.request(
                method=method,
                url=url,
                headers=headers,
                data=data,
                timeout=self.timeout,
                allow_redirects=False
            )
            
            # Try to get response body as text
            try:
                body = response.text
            except:
                body = ''
            
            return {
                'status': response.status_code,
                'reason': response.reason,
                'headers': dict(response.headers),
                'body': body,
                'content_length': len(response.content),
                'response_time': response.elapsed.total_seconds()
            }
        
        except requests.exceptions.Timeout:
            return {'error': 'Timeout'}
        except requests.exceptions.ConnectionError:
            return {'error': 'Connection Error'}
        except requests.exceptions.TooManyRedirects:
            return {'error': 'Too Many Redirects'}
        except Exception as e:
            return {'error': str(e)}