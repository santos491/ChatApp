# ChatApp — Asistente inteligente con RAG e IA local

**ChatApp** es una aplicación full stack de chat empresarial que combina un frontend moderno en React con un backend FastAPI y modelos de lenguaje ejecutados **localmente** mediante [Ollama](https://ollama.com). La plataforma implementa **RAG** (Retrieval-Augmented Generation) sobre documentos propios, gestión de inventario, panel de administración de usuarios y roles, y capas de seguridad listas para producción.

Todo el stack se orquesta con **Docker Compose**, lo que permite levantar frontend, backend, base vectorial, caché y el motor de IA con un solo comando.

---

## Características principales

### Chat inteligente con RAG
- Respuestas contextualizadas a partir de documentos indexados (PDF, DOCX, Excel).
- Embeddings locales con `nomic-embed-text` y almacenamiento vectorial en **ChromaDB**.
- Modelo de chat local `qwen2.5:3b-instruct` vía Ollama — sin dependencia de APIs externas de IA.
- Streaming de respuestas en tiempo real y historial de conversaciones persistente.

### Gestión de datos e inventario
- Carga masiva de datos desde archivos Excel.
- CRUD de inventario con búsqueda, alertas de stock bajo y sincronización con el índice RAG.
- Explorador de chunks indexados y búsqueda semántica sobre la base de conocimiento.

### Administración y seguridad
- Autenticación JWT con cookies `httpOnly`, refresh tokens y revocación en Redis.
- Roles (`admin` / `user`) con panel de administración de usuarios.
- Rate limiting progresivo en login y registro.
- Protección anti-bot con **ALTCHA** (CAPTCHA proof-of-work, sin tracking).
- Detección de prompt injection y sanitización de salidas del LLM.
- Content Security Policy (CSP) configurable y headers de seguridad.

### Infraestructura
- Frontend servido con **nginx** y proxy same-origin hacia `/api`.
- **Redis** para rate limiting y denylist de tokens.
- Túneles **Cloudflare** opcionales para exposición HTTPS sin configurar DNS.
- Variables de entorno centralizadas para desarrollo y producción.

---

## Requisitos previos

Antes de comenzar, asegúrate de contar con:

| Requisito | Versión mínima recomendada |
|-----------|----------------------------|
| [Docker](https://docs.docker.com/get-docker/) | 24.x o superior |
| [Docker Compose](https://docs.docker.com/compose/install/) | v2 (incluido en Docker Desktop) |
| Git | Cualquier versión reciente |
| RAM disponible | 8 GB (16 GB recomendado para Ollama) |
| Espacio en disco | ~5 GB (modelos de IA + imágenes Docker) |

> **Nota:** En Windows, se recomienda [Docker Desktop](https://www.docker.com/products/docker-desktop/) con WSL 2 habilitado.

---

## Instalación y puesta en marcha

### 1. Clonar el repositorio

```bash
git clone https://github.com/<tu-usuario>/ChatApp.git
cd ChatApp
```

### 2. Configurar variables de entorno

Copia el archivo de ejemplo y edítalo con tus valores:

```bash
cp .env.example .env
```

Variables **obligatorias** antes del primer arranque:

```env
JWT_SECRET=genera-un-secreto-aleatorio-de-al-menos-32-caracteres
```

Para **desarrollo local** (sin HTTPS estricto), añade o descomenta:

```env
APP_ENV=development
ALTCHA_HMAC_KEY=dev-local-altcha-hmac-key-min-32-chars!!
ALTCHA_SKIP_VERIFY=true
COOKIE_SECURE=false
COOKIE_SAMESITE=strict
CSP_CONNECT_SRC='self' https://challenges.cloudflare.com http://localhost:8001 http://127.0.0.1:8001
```

En **producción**, genera una clave HMAC real (mínimo 32 caracteres) y no uses `ALTCHA_SKIP_VERIFY`:

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

### 3. Levantar los servicios

```bash
docker compose up -d --build
```

El primer arranque puede tardar varios minutos mientras se construyen las imágenes y se descargan los modelos de Ollama.

### 4. Descargar los modelos de IA

Una vez que el contenedor `ollama` esté en ejecución, descarga los modelos necesarios:

```bash
docker compose exec ollama ollama pull qwen2.5:3b-instruct
docker compose exec ollama ollama pull nomic-embed-text
```

Verifica que estén disponibles:

```bash
docker compose exec ollama ollama list
```

### 5. Crear el usuario administrador

```bash
docker compose exec backend python setup_admin.py admin
```

Introduce una contraseña segura (mínimo 12 caracteres, con mayúsculas, minúsculas, números y símbolos).

### 6. Acceder a la aplicación

| Servicio | URL local |
|----------|-----------|
| **Frontend (UI)** | http://localhost:3000 |
| **Backend (API)** | http://localhost:8001 |
| **Ollama** | http://localhost:11434 |

Inicia sesión con las credenciales del administrador creado en el paso anterior.

### Comandos útiles

```bash
# Ver logs de todos los servicios
docker compose logs -f

# Ver logs de un servicio específico
docker compose logs -f backend

# Detener todos los contenedores
docker compose down

# Detener y eliminar volúmenes (resetea datos)
docker compose down -v

# Reconstruir solo el frontend tras cambios
docker compose up -d --build frontend
```

---

## Estructura del proyecto

```
ChatApp/
├── docker-compose.yml          # Orquestación de todos los servicios
├── .env.example                # Plantilla de variables de entorno
│
├── backend/                    # API REST (FastAPI + RAG)
│   ├── server.py               # Punto de entrada — rutas, auth, middleware
│   ├── rag_engine.py           # Motor RAG (LangChain + Ollama + ChromaDB)
│   ├── document_processor.py   # Procesamiento de PDF, DOCX y Excel
│   ├── database_manager.py     # SQLite — usuarios, chats, inventario
│   ├── auth.py                 # JWT, cookies y refresh tokens
│   ├── altcha_captcha.py       # Generación y verificación de retos ALTCHA (PoW)
│   ├── security.py             # Rate limiting, prompt injection, CSP helpers
│   ├── config.py               # Configuración centralizada
│   ├── setup_admin.py          # Script CLI para crear administradores
│   ├── requirements.txt        # Dependencias Python
│   ├── Dockerfile
│   ├── chroma_db/              # Persistencia vectorial (volumen Docker)
│   └── chat_history.db         # Base SQLite (volumen Docker)
│
├── frontend/                   # Interfaz de usuario (React + Vite)
│   ├── src/
│   │   ├── App.jsx             # Componente principal — chat, auth, navegación
│   │   ├── components/
│   │   │   └── AltchaWidget.jsx # Wrapper React del web component ALTCHA
│   │   ├── UserAdmin.jsx       # Panel de administración de usuarios
│   │   ├── RoleManager.jsx     # Gestión de roles
│   │   ├── InventoryCRUD.jsx   # CRUD de inventario
│   │   ├── ExcelUploader.jsx   # Carga masiva desde Excel
│   │   └── services/           # Cliente API, streaming, sesión de chat
│   ├── nginx/                  # Plantilla de configuración nginx (proxy /api)
│   ├── Dockerfile              # Build multi-stage: Node → nginx
│   └── package.json
│
└── tests/                      # Pruebas de seguridad y endpoints
    ├── test_security_patches.py
    └── test_security_unit.py
```

---

## Arquitectura de contenedores

```
┌─────────────────────────────────────────────────────────────────┐
│                        Docker Compose                           │
│                                                                 │
│  ┌──────────────┐    proxy /api    ┌──────────────────────────┐ │
│  │   frontend   │ ───────────────► │         backend          │ │
│  │  React/nginx │                  │  FastAPI + LangChain     │ │
│  │  :3000 → :80 │                  │       :8001              │ │
│  └──────┬───────┘                  └─────┬──────────┬─────────┘ │
│         │                                │          │           │
│  ┌──────▼───────┐                  ┌─────▼───┐  ┌───▼────┐     │
│  │ cloudflared  │                  │  ollama  │  │ redis  │     │
│  │  (túnel UI)  │                  │ LLM +    │  │ rate   │     │
│  └──────────────┘                  │ embeds   │  │ limit  │     │
│                                    │ :11434   │  │ :6379  │     │
│  ┌──────────────┐                  └──────────┘  └────────┘     │
│  │cloudflared-  │                                                │
│  │  backend     │                  Volúmenes persistentes:       │
│  │ (túnel API)  │                  • ollama_data (modelos)        │
│  └──────────────┘                  • backend_data (ChromaDB)    │
│                                    • redis_data (caché AOF)     │
└─────────────────────────────────────────────────────────────────┘
```

| Contenedor | Imagen / Build | Puerto | Función |
|------------|----------------|--------|---------|
| `chatapp-frontend` | Build `./frontend` | `3000 → 80` | UI React servida por nginx; proxy inverso a `/api` |
| `chatapp-backend` | Build `./backend` | `8001` | API REST, RAG, autenticación y gestión de datos |
| `chatapp-ollama` | `ollama/ollama:latest` | `11434` | Inferencia local del LLM y generación de embeddings |
| `chatapp-redis` | `redis:7.4-alpine` | interno | Rate limiting y revocación de tokens JWT |
| `chatapp-cloudflared-frontend` | `cloudflare/cloudflared` | — | Túnel HTTPS público hacia el frontend |
| `chatapp-cloudflared-backend` | `cloudflare/cloudflared` | — | Túnel HTTPS público hacia el backend |

---

## Stack tecnológico

| Capa | Tecnologías |
|------|-------------|
| **Frontend** | React 19, Vite 8, Tailwind CSS 4, nginx |
| **Backend** | Python 3.11, FastAPI, Uvicorn, LangChain, ChromaDB |
| **IA local** | Ollama — `qwen2.5:3b-instruct`, `nomic-embed-text` |
| **Datos** | SQLite (relacional), ChromaDB (vectores), Redis (caché) |
| **Seguridad** | JWT, ALTCHA (PoW), SlowAPI, CSP |
| **DevOps** | Docker, Docker Compose, Cloudflare Tunnel |

---

## ALTCHA — CAPTCHA anti-bot

La aplicación usa [ALTCHA](https://altcha.org/) como CAPTCHA **privacy-first** basado en proof-of-work (PoW). No depende de servicios externos de terceros ni rastrea al usuario. Sustituye la integración legacy de Cloudflare Turnstile.

### Dónde se aplica

| Acción | ¿Requiere ALTCHA? |
|--------|-------------------|
| **Inicio de sesión** (`POST /api/auth/login`) | Sí |
| Registro de cuenta | No |
| Chat / mensajes | No |

En la pantalla de login el widget aparece como **checkbox desmarcado**. El usuario debe marcarlo manualmente; solo entonces se ejecuta el PoW en el navegador (~1 s) y se habilita el botón **Entrar**.

### Versiones y dependencias

| Componente | Versión / origen | Ubicación |
|------------|------------------|-----------|
| **Widget (frontend)** | ALTCHA **v3** vía jsDelivr | `frontend/index.html` |
| **Librería Python (backend)** | `altcha>=2.0.0` | `backend/requirements.txt` |

**Script del widget (CDN):**

```html
<script async defer type="module"
  src="https://cdn.jsdelivr.net/npm/altcha@3/dist/main/altcha.js">
</script>
```

> **Importante:** no uses `dist/altcha.min.js` en jsDelivr. Esa ruta sirve el bundle **v2** (atributo `challengeurl`) y es incompatible con la integración v3 de este proyecto (atributo `challenge`).

Para fijar una versión concreta, sustituye `@3` por `@3.2.1` (o la última publicada en [npm](https://www.npmjs.com/package/altcha)).

### Flujo de verificación

```
Usuario marca checkbox
        │
        ▼
Widget GET /api/altcha-challenge  ──►  Backend genera reto HMAC (PBKDF2/SHA-256)
        │
        ▼
Navegador resuelve PoW (Web Workers)
        │
        ▼
POST /api/auth/login  { username, password, altcha: "<payload base64>" }
        │
        ▼
Backend verify_solution() con ALTCHA_HMAC_KEY
```

### Archivos relevantes

| Archivo | Rol |
|---------|-----|
| `frontend/index.html` | Carga el script oficial del widget v3 |
| `frontend/src/components/AltchaWidget.jsx` | Monta `<altcha-widget>` con `challenge`, `auto="off"`, `type="checkbox"` |
| `frontend/src/App.jsx` | Muestra el widget solo en login; envía el payload en el body |
| `backend/altcha_captcha.py` | `build_altcha_challenge()` y `verify_altcha()` |
| `backend/server.py` | Endpoint `GET /api/altcha-challenge` y verificación en login |
| `frontend/nginx/default.conf.template` | CSP: `script-src` + `worker-src 'self' blob:` para jsDelivr y workers PoW |

### Variables de entorno

```env
# Secreto HMAC para firmar retos y verificar soluciones (≥ 32 caracteres en producción)
ALTCHA_HMAC_KEY=genera-un-secreto-aleatorio-de-al-menos-32-caracteres

# Solo desarrollo / CI — omite verificación (NO usar en producción)
# ALTCHA_SKIP_VERIFY=true
```

Docker Compose exige `ALTCHA_HMAC_KEY` definida en `.env` antes de levantar el backend.

### Content Security Policy (CSP)

nginx incluye en el frontend:

- `script-src … https://cdn.jsdelivr.net` — script del widget
- `worker-src 'self' blob:` — Web Workers del PoW
- `connect-src` — debe incluir `'self'` para que el widget pueda llamar a `/api/altcha-challenge`

El aviso en consola sobre un `.map` bloqueado desde jsDelivr es inofensivo (source map de depuración).

### Desarrollo local

Con `APP_ENV=development` y `ALTCHA_SKIP_VERIFY=true`, el backend acepta login sin payload válido. El widget sigue visible en la UI para probar el flujo completo.

Para probar verificación real en local, define una `ALTCHA_HMAC_KEY` válida y deja `ALTCHA_SKIP_VERIFY=false`.

### Referencias

- Documentación: [altcha.org/docs](https://altcha.org/docs/v2/widget-integration/)
- Migración v2 → v3: [Migrating from Widget v2](https://altcha.org/docs/v2/migration/widget-v2/)
- Paquete npm: [altcha](https://www.npmjs.com/package/altcha)
- Paquete Python: [altcha (PyPI)](https://pypi.org/project/altcha/)

---

## Licencia

Este proyecto es de uso privado. Consulta con el propietario del repositorio antes de redistribuir o desplegar en producción.
