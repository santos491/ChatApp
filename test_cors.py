import requests
import warnings
warnings.filterwarnings('ignore')

backend_url = 'https://fleet-interface-thehun-baltimore.trycloudflare.com'
frontend_url = 'https://tom-projected-shield-java.trycloudflare.com'

print(f'Testing CORS from new frontend tunnel...\n')
print(f'Frontend: {frontend_url}')
print(f'Backend: {backend_url}\n')

headers = {
    'Origin': frontend_url,
    'Access-Control-Request-Method': 'POST',
    'Access-Control-Request-Headers': 'Content-Type,Authorization'
}

resp = requests.options(f'{backend_url}/api/login', headers=headers, timeout=10, verify=False)
print(f'Preflight Status: {resp.status_code}')
print(f'Allow-Origin: {resp.headers.get("Access-Control-Allow-Origin", "NOT SET")}')
print(f'Allow-Methods: {resp.headers.get("Access-Control-Allow-Methods", "NOT SET")}')
