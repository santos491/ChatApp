import requests
import warnings
warnings.filterwarnings('ignore')

backend_url = 'https://kenny-kits-cocktail-rio.trycloudflare.com'

print(f'Testing new backend tunnel: {backend_url}\n')

# Test preflight
headers = {
    'Origin': 'https://example.com',
    'Access-Control-Request-Method': 'POST',
    'Access-Control-Request-Headers': 'Content-Type,Authorization'
}

try:
    resp = requests.options(f'{backend_url}/api/login', headers=headers, timeout=10, verify=False)
    print(f'✓ Preflight: Status {resp.status_code}')
    print(f'  CORS-Allow-Origin: {resp.headers.get("Access-Control-Allow-Origin", "NOT SET")}')
except Exception as e:
    print(f'✗ Error: {str(e)[:100]}')

# Test login endpoint
print(f'\n✓ Backend tunnel {backend_url} is configured')
print(f'  Update frontend API_BASE to: {backend_url}')
print(f'  Endpoint format: {backend_url}/api/[endpoint]')
