# Quick Reference - ChatApp Operations

## 🚀 Starting the Application

```bash
cd C:\Users\MI PC\Pictures\final\ChatApp
docker compose up -d
```

Wait for startup:
- Backend: http://localhost:8001 (internal)
- Frontend: http://localhost:3000 (internal)
- Ollama: http://localhost:11434 (internal)

**Cloudflare Tunnels:**
- Frontend: https://heater-duke-clinics-adjacent.trycloudflare.com
- Backend: https://realm-comparison-opponent-promote.trycloudflare.com

## 🧠 Ollama Model Management

### Check Current Models
```bash
docker compose exec -T ollama ollama list
```

### Download Model (if needed)
```bash
docker compose exec -T ollama ollama pull qwen2.5:3b-instruct
```
*Note: First download ~1.9 GB, subsequent starts use cached model*

### Remove Model
```bash
docker compose exec -T ollama ollama rm qwen2.5:3b-instruct
```

## 🔐 User Management

### Default Test Credentials
- Username: `usuario1`
- Password: `usuario1`
- Role: `admin` (first user)

### Create New Users (Admin only)
- Use the "¿Sin cuenta?" button on login page
- Only first user gets admin role, others get user role

## 🔄 Troubleshooting

### Tunnel URL Changed
If login gives CORS error with different URL:
1. Check new tunnel URL from cloudflared logs:
   ```bash
   docker compose logs cloudflared-backend | grep trycloudflare
   docker compose logs cloudflared | grep trycloudflare
   ```

2. Update environment in docker-compose.yml:
   ```yaml
   environment:
     - VITE_API_BASE=https://[NEW-URL]/api
   ```

3. Rebuild frontend:
   ```bash
   docker compose up -d --build frontend
   ```

### Backend Error 500
Check logs:
```bash
docker compose logs backend --tail 50
```

Most common: Ollama model not available
- Solution: Pull model with `docker compose exec -T ollama ollama pull qwen2.5:3b-instruct`

### Frontend Not Loading
1. Check if frontend container is running:
   ```bash
   docker compose ps frontend
   ```

2. Rebuild if needed:
   ```bash
   docker compose up -d --build frontend
   ```

3. Clear browser cache and reload

## 📊 Monitoring

### Check All Containers
```bash
docker compose ps
```

### View Real-time Logs
```bash
# Backend
docker compose logs -f backend

# Frontend  
docker compose logs -f cloudflared

# Backend tunnel
docker compose logs -f cloudflared-backend

# Ollama
docker compose logs -f ollama
```

### Check API Health
```bash
# Stats endpoint (requires auth)
curl -H "Authorization: Bearer <token>" \
  https://realm-comparison-opponent-promote.trycloudflare.com/api/stats

# Login endpoint (no auth)
curl -X POST https://realm-comparison-opponent-promote.trycloudflare.com/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"usuario1","password":"usuario1"}'
```

## 🧹 Cleanup

### Stop All Services
```bash
docker compose down
```

### Remove Volumes (Data Loss Warning!)
```bash
docker compose down -v
```

### Rebuild Everything
```bash
docker compose down
docker compose build --no-cache
docker compose up -d
```

## 📝 File Locations

```
ChatApp/
├── backend/
│   ├── server.py          # FastAPI backend
│   ├── rag_engine.py      # LLM & RAG logic
│   ├── database_manager.py # SQLite management
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── App.jsx        # Main React component
│   │   ├── main.jsx
│   │   └── ...
│   ├── Dockerfile
│   ├── package.json
│   └── vite.config.js
├── docker-compose.yml     # Orchestration config
└── CORS_FIX_SUMMARY.md    # This session's changes
```

## 🔐 Security Notes

- JWT expires: 24 hours
- Login rate limit: 5 attempts per minute
- Brute force protection: 5 failed attempts → 15 min lockout
- All error messages generic: "Acceso denegado."
- HTTPS enforced via Cloudflare tunnels
- CORS allows all origins (use whitelist for production)

## 🔗 Important URLs

```
Frontend (Public):  https://heater-duke-clinics-adjacent.trycloudflare.com
Backend API (Int):  https://realm-comparison-opponent-promote.trycloudflare.com/api
Backend Docs:       https://realm-comparison-opponent-promote.trycloudflare.com/docs
OpenAPI Schema:     https://realm-comparison-opponent-promote.trycloudflare.com/openapi.json
```

## ⚠️ Known Issues

1. **Tunnel URLs expire:** Cloudflare quick tunnels change every 6-8 hours
   - Monitor via: `docker compose logs cloudflared* | grep trycloudflare`
   - Update VITE_API_BASE when URL changes

2. **Ollama startup:** First run downloads ~1.9 GB model
   - Ensure sufficient disk space and bandwidth
   - Monitor with: `docker compose logs ollama`

3. **localStorage keys:** 
   - Auth token: `customllm_auth`
   - Chat history: `customllm_chats`
   - Clear with: `localStorage.clear()` in browser console
