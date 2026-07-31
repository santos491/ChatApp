import requests
import warnings
warnings.filterwarnings('ignore')

# Test directo al backend desde localhost (dentro de docker network)
backend_url = 'http://localhost:8001'
frontend_url = 'https://tom-projected-shield-java.trycloudflare.com'

headers = {
    'Origin': frontend_url,
    'Access-Control-Request-Method': 'POST',
    'Access-Control-Request-Headers': 'Content-Type,Authorization'
}

resp = requests.options(f'{backend_url}/api/login', headers=headers, timeout=10)
print(f'Status: {resp.status_code}')
print(f'Allow-Origin: {resp.headers.get("Access-Control-Allow-Origin", "NOT SET")}')
print(f'Available-Headers: {resp.headers.get("Access-Control-Allow-Headers", "NOT SET")}')

# Try actual POST to see if CORS headers are included
print('\n--- Trying POST ---')
resp2 = requests.post(f'{backend_url}/api/login', 
    json={'username': 'test', 'password': 'test'},
    headers={'Origin': frontend_url, 'Content-Type': 'application/json'},
    timeout=10)
print(f'Status: {resp2.status_code}')
print(f'Allow-Origin: {resp2.headers.get("Access-Control-Allow-Origin", "NOT SET")}')
