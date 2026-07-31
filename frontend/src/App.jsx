import React, { useState, useEffect, useRef } from 'react';
import UserAdmin from './UserAdmin';
import ProductAdmin from './ProductAdmin';
import RoleManager from './RoleManager';
import ExcelUploader from './ExcelUploader';
import InventoryCRUD from './InventoryCRUD';
import AltchaWidget, { resetAltchaWidget } from './components/AltchaWidget';
import { apiFetch } from './services/apiClient';
import { consumeChatStream } from './services/chatStream';
import {
  purgeLegacyChatStorage,
  capConversations,
  capMessages,
  toConversationStub,
  unloadInactiveMessages,
} from './services/chatSession';

const PUBLIC_REGISTRATION_ENABLED = import.meta.env.VITE_PUBLIC_REGISTRATION === 'true';

const parseApiError = (data) => {
  if (!data?.detail) return 'Acceso denegado.';
  if (typeof data.detail === 'string') return data.detail;
  if (Array.isArray(data.detail)) {
    return data.detail.map((item) => item.msg || item.message || String(item)).join(' ');
  }
  return 'Acceso denegado.';
};
const newConversation = () => ({
  id: crypto.randomUUID(),
  title: 'Nuevo chat',
  messages: [],
  messagesLoaded: true,
});

const tw = {
  btn: {
    primary: 'rounded-full bg-[#2563eb] px-3 py-2 text-xs font-semibold text-white transition hover:bg-[#1d4ed8]',
    secondary: 'rounded-full border border-[#334155] px-3 py-2 text-xs font-semibold bg-transparent text-[#94a3b8] hover:border-[#38bdf8]',
    red: 'rounded-full bg-red-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-red-700',
  },
  input: 'w-full bg-[#1e293b] text-white border border-[#334155] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-[#38bdf8]',
  card: 'rounded-3xl border border-[#1e293b] bg-[#0b1120] p-4',
  badge: 'rounded-full px-2 py-0.5 text-[11px] font-semibold',
};

export default function App() {
  const [auth, setAuth] = useState({
    isLoggedIn: false, username: '', password: '', email: '', website: '',
    altchaPayload: '', verificationCode: '', pendingVerification: false,
    role: 'user', isRegistering: false, error: ''
  });
  const [admin, setAdmin] = useState({ users: [], section: 'roles', status: '', loading: false });
  const [chat, setChat] = useState(() => {
    const initial = newConversation();
    return { conversations: [initial], activeId: initial.id, input: '', loading: false, sources: [], isListening: false };
  });
  const [database, setDatabase] = useState({ chunks: [], search: '', loading: false, status: '' });
  const [ui, setUI] = useState({ view: 'chat', compactMode: false, uploadStatus: '', dbStats: { num_chunks: 0 }, mobileMenuOpen: false, showConversations: false });
  const chatEndRef = useRef(null);
  const authAltchaHostRef = useRef(null);

  const activeConv = chat.conversations.find(c => c.id === chat.activeId) || chat.conversations[0];
  const updateConv = (updater) => setChat(p => ({ ...p, conversations: p.conversations.map(c => c.id === p.activeId ? { ...c, ...updater(c) } : c) }));
  const setAuthField = (field, value) => setAuth(p => ({ ...p, [field]: value }));
  const setChatField = (field, value) => setChat(p => ({ ...p, [field]: value }));
  const setUIField = (field, value) => setUI(p => ({ ...p, [field]: value }));

  // C-07: eliminar historial legacy en localStorage; rehidratar sesión desde el servidor.
  // El JWT vive exclusivamente en la cookie httpOnly; JS nunca lo ve.
  useEffect(() => {
    purgeLegacyChatStorage();
    apiFetch('/auth/me')
      .then(r => r.ok ? r.json() : null)
      .then(data => {
        if (data?.authenticated && data?.username) {
          setAuth(a => ({ ...a, isLoggedIn: true, username: data.username, role: data.role }));
          loadConversations();
        }
      })
      .catch(() => {});
  }, []);

  // Auto-scroll & fetch stats with security
  useEffect(() => { chatEndRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [activeConv.messages]);
  
  useEffect(() => {
    if (auth.isLoggedIn && auth.role === 'admin') {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 10000);

      apiFetch('/stats', { signal: controller.signal })
        .then(r => {
          if (r.status === 401) { handleLogout(); return null; }
          if (r.status === 403 || r.status === 404) return null;
          return r.ok ? r.json() : null;
        })
        .then(d => d && setUIField('dbStats', d))
        .catch(e => { if (e.name !== 'AbortError') console.warn('Stats fetch error'); })
        .finally(() => clearTimeout(timeoutId));
    }
  }, [auth.isLoggedIn, auth.role]);

  // API helper: usa cookies httpOnly automáticamente mediante credentials:'include'.
  // Nunca se adjunta el JWT en headers desde JS (elimina la superficie de ataque XSS).
  const apiCall = async (endpoint, opts = {}) => {
    const { timeout = 15000, headers, ...rest } = opts;

    try {
      const res = await apiFetch(endpoint, {
        timeout,
        headers: { 'Content-Type': 'application/json', ...headers },
        ...rest,
      });

      if (res.status === 401) {
        handleLogout();
        throw new Error('Session expired');
      }

      return res;
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('Request timeout');
      throw e;
    }
  };

  // Carga metadatos de conversaciones desde el backend (sin mensajes en memoria).
  // Los mensajes se obtienen bajo demanda al activar cada conversación.
  const loadConversationMessages = async (conversationId, signal) => {
    try {
      const msgRes = await apiFetch(`/conversations/${conversationId}`, {
        signal,
        timeout: 15000,
      });
      if (msgRes.status === 401) { handleLogout(); return; }
      if (!msgRes.ok) return;

      const msgData = await msgRes.json();
      const messages = capMessages(msgData.messages || []);

      setChat((p) => ({
        ...p,
        conversations: unloadInactiveMessages(
          p.conversations.map((c) =>
            c.id === conversationId ? { ...c, messages, messagesLoaded: true } : c,
          ),
          conversationId,
        ),
      }));
    } catch (e) {
      if (e.name !== 'AbortError' && e.message !== 'Session expired') {
        console.warn('Load conversation messages error');
      }
    }
  };

  const loadConversations = async () => {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 15000);

      const res = await apiFetch('/conversations', {
        signal: controller.signal,
        timeout: 15000,
      });

      if (res.status === 401) { handleLogout(); return; }

      if (res.ok) {
        const data = await res.json();
        if (data.conversations?.length > 0) {
          const stubs = capConversations(data.conversations).map(toConversationStub);
          setChatField('conversations', stubs);
          setChatField('activeId', stubs[0].id);
          await loadConversationMessages(stubs[0].id, controller.signal);
        }
      }
      clearTimeout(timeoutId);
    } catch (e) {
      if (e.message !== 'Session expired') console.warn('Load conversations error');
    }
  };

  const selectConversation = (conversationId, messagesLoaded) => {
    setChat((p) => ({ ...p, activeId: conversationId, sources: [] }));
    setUIField('view', 'chat');
    setUIField('showConversations', false);
    if (!messagesLoaded) {
      loadConversationMessages(conversationId);
    }
  };

  // Auth handler with input sanitization (OWASP A03:2021 - Injection)
  const handleAuth = async (e) => {
    e.preventDefault();
    
    // Input validation
    const username = auth.username.trim();
    const password = auth.password.trim();
    
    if (!username || !password || username.length < 3 || password.length < (auth.isRegistering ? 12 : 8)) {
      setAuthField('error', 'Acceso denegado.');
      return;
    }

    // Registro exige contraseña fuerte (backend lo valida igualmente).
    if (auth.isRegistering) {
      const required = [/[A-Z]/, /[a-z]/, /\d/, /[^A-Za-z0-9]/];
      if (!required.every((re) => re.test(password))) {
        setAuthField('error', 'La contraseña debe tener al menos 12 caracteres e incluir mayúsculas, minúsculas, números y símbolos.');
        return;
      }
      if (!auth.email.trim()) {
        setAuthField('error', 'Indica un correo electrónico válido.');
        return;
      }
    }

    if (!auth.altchaPayload) {
      setAuthField('error', 'Marca la verificación anti-bot antes de continuar.');
      return;
    }
    
    const endpoint = auth.isRegistering ? 'auth/register' : 'auth/login';
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 10000);
      
      const res = await apiFetch(`/${endpoint}`, {
        method: 'POST',
        signal: controller.signal,
        timeout: 10000,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: username.toLowerCase(), 
          password,
          ...(auth.isRegistering ? {
            email: auth.email.trim().toLowerCase(),
            website: auth.website || '',
            altcha: auth.altchaPayload,
          } : {
            altcha: auth.altchaPayload,
          }),
        }) 
      });
      
      const data = await res.json();
      clearTimeout(timeoutId);
      
      if (res.ok) {
        resetAltchaWidget(authAltchaHostRef.current);
        setAuthField('altchaPayload', '');
        if (auth.isRegistering) {
          setAuth(p => ({
            ...p,
            pendingVerification: true,
            isRegistering: false,
            password: '',
            error: ''
          }));
        } else {
          // El JWT ya quedó en la cookie httpOnly. Solo guardamos datos no sensibles en memoria.
          setAuth(p => ({
            ...p,
            isLoggedIn: true,
            username: data.username || p.username,
            role: data.role || 'user',
            password: '',
            error: ''
          }));
          loadConversations();
        }
      } else {
        setAuthField('error', parseApiError(data));
      }
    } catch (e) { 
      setAuthField('error', 'No se pudo conectar con el servidor. Inténtalo de nuevo.'); 
    }
  };

  const handleEmailVerification = async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/register/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: auth.email.trim().toLowerCase(),
          code: auth.verificationCode.trim()
        })
      });
      if (!res.ok) {
        setAuthField('error', 'Código inválido o expirado.');
        return;
      }
      setAuth(p => ({
        ...p,
        pendingVerification: false,
        verificationCode: '',
        error: ''
      }));
    } catch {
      setAuthField('error', 'No fue posible verificar la cuenta.');
    }
  };

  const handleLogout = async () => {
    try {
      await apiFetch('/auth/logout', { method: 'POST', timeout: 8000 });
    } catch {
      // Red caída o sesión ya inválida: limpiar estado local de todos modos.
    }
    purgeLegacyChatStorage();
    setAuth({
      isLoggedIn: false, username: '', password: '', email: '', website: '',
      altchaPayload: '', verificationCode: '', pendingVerification: false,
      role: 'user', isRegistering: false, error: ''
    });
    const initial = newConversation();
    setChat(p => ({ ...p, conversations: [initial], activeId: initial.id }));
    setUIField('view', 'chat');
  };

  // Admin fetch: el RBAC lo aplica el backend (403); aquí solo UX de carga/errores.
  const adminFetch = async (endpoint, key, opts = {}) => {
    setAdmin(p => ({ ...p, loading: true, status: 'Cargando...' }));
    
    try {
      const res = await apiCall(endpoint, { ...opts, timeout: 20000 });
      
      if (res.status === 401) {
        handleLogout();
        setAdmin(p => ({ ...p, status: 'Acceso denegado.' }));
        return;
      }

      if (res.status === 403) {
        setAdmin(p => ({ ...p, status: 'Acceso denegado — permisos insuficientes.' }));
        return;
      }
      
      const data = await res.json();
      
      if (!res.ok) {
        setAdmin(p => ({ ...p, status: `Acceso denegado.` }));
        return;
      }
      
      setAdmin(p => ({ ...p, [key]: data[key] || [], status: `✅ ${(data[key] || []).length} registros` }));
    } catch (e) {
      if (e.message === 'Session expired') {
        handleLogout();
      }
      setAdmin(p => ({ ...p, status: `Acceso denegado.` }));
    } finally {
      setAdmin(p => ({ ...p, loading: false }));
    }
  };

  // Chat
  const handleNewConv = () => {
    const newId = crypto.randomUUID();
    setChat((p) => {
      const next = capConversations([
        { id: newId, title: `Chat ${p.conversations.length + 1}`, messages: [], messagesLoaded: true },
        ...unloadInactiveMessages(p.conversations, newId),
      ]);
      return { ...p, conversations: next, activeId: newId, sources: [] };
    });
    setUIField('view', 'chat');
  };

  // Handle send message with timeout and security (OWASP A03:2021 - Input Validation)
  const CHAT_TIMEOUT_MS = 180000;

  const handleSendMessage = async (e) => {
    if (e) e.preventDefault();
    if (!chat.input.trim() || chat.loading || chat.isListening) return;
    
    // Validate input length
    if (chat.input.length > 5000) {
      updateConv(c => ({ messages: [...c.messages, { role: 'assistant', content: 'El mensaje es demasiado largo (máximo 5000 caracteres).' }] }));
      return;
    }
    
    const msg = { role: 'user', content: chat.input };
    updateConv((c) => ({ messages: capMessages([...c.messages, msg, { role: 'assistant', content: '' }]), messagesLoaded: true }));
    setChatField('input', '');
    setChatField('loading', true);
    
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), CHAT_TIMEOUT_MS);

      let assistantText = '';
      const syncConversationId = (nextId) => {
        if (!nextId) return;
        setChat((prev) => {
          if (prev.activeId === nextId) return prev;
          return {
            ...prev,
            activeId: nextId,
            conversations: prev.conversations.map((conv) =>
              conv.id === prev.activeId ? { ...conv, id: nextId } : conv
            ),
          };
        });
      };

      await consumeChatStream(
        {
          username: auth.username.toLowerCase() || 'user',
          question: msg.content,
          conversation_id: chat.activeId?.toString() || null,
        },
        {
          signal: controller.signal,
          onMeta: (meta) => syncConversationId(meta?.conversation_id),
          onDone: (conversationId) => syncConversationId(conversationId),
          onError: (message) => {
            assistantText = message;
            updateConv((c) => {
              const msgs = [...c.messages];
              const last = msgs.length - 1;
              if (last >= 0 && msgs[last].role === 'assistant') {
                msgs[last] = { ...msgs[last], content: message };
              }
              return { messages: capMessages(msgs), messagesLoaded: true };
            });
          },
          onToken: (token) => {
            assistantText += token;
            updateConv((c) => {
              const msgs = [...c.messages];
              const last = msgs.length - 1;
              if (last >= 0 && msgs[last].role === 'assistant') {
                msgs[last] = { ...msgs[last], content: assistantText };
              }
              return { messages: msgs, messagesLoaded: true };
            });
          },
          onFinal: (finalText) => {
            assistantText = (finalText || assistantText).trim();
            updateConv((c) => {
              const msgs = [...c.messages];
              const last = msgs.length - 1;
              if (last >= 0 && msgs[last].role === 'assistant') {
                msgs[last] = {
                  ...msgs[last],
                  content: assistantText || 'No recibí respuesta del asistente. Intenta de nuevo en unos segundos.',
                };
              }
              return { messages: capMessages(msgs), messagesLoaded: true };
            });
          },
          onSources: (sources) => {
            if (sources?.length) setChatField('sources', sources);
          },
        },
      );

      clearTimeout(timeoutId);
    } catch (e) {
      if (e.status === 401) {
        handleLogout();
        updateConv(c => ({ messages: [...c.messages, { role: 'assistant', content: 'Tu sesión expiró. Inicia sesión de nuevo.' }] }));
        return;
      }
      const errMsg = e.name === 'AbortError'
        ? 'La consulta tardó demasiado (más de 3 minutos). El modelo puede estar ocupado; intenta de nuevo.'
        : (e.message || 'No se pudo conectar con el servidor. Verifica tu conexión e intenta de nuevo.');
      updateConv((c) => {
        const msgs = [...c.messages];
        const last = msgs.length - 1;
        if (last >= 0 && msgs[last].role === 'assistant' && !msgs[last].content.trim()) {
          msgs[last] = { ...msgs[last], content: errMsg };
          return { messages: capMessages(msgs) };
        }
        return { messages: capMessages([...c.messages, { role: 'assistant', content: errMsg }]) };
      });
    } finally {
      setChatField('loading', false);
    }
  };

  const handleSpeech = () => {
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SR) { alert("No soportado"); return; }
    const rec = new SR();
    rec.lang = 'es-MX';
    rec.onstart = () => setChatField('isListening', true);
    rec.onresult = (e) => setChatField('input', e.results[0][0].transcript);
    rec.onend = () => setChatField('isListening', false);
    rec.onerror = () => alert("Error audio");
    rec.start();
  };

  // File & DB upload with security
  const handleFileUpload = async (e) => {
    const files = e.target.files;
    if (!files) return;
    
    // Validate file count
    if (files.length > 5) {
      setUIField('uploadStatus', '❌ Acceso denegado.');
      return;
    }
    
    setUIField('uploadStatus', `📥 Indexando...`);
    const fd = new FormData();
    Array.from(files).forEach(f => fd.append('files', f));
    
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 120000);

      const res = await apiFetch('/upload', {
        method: 'POST',
        signal: controller.signal,
        timeout: 120000,
        body: fd,
      });

      clearTimeout(timeoutId);

      if (res.status === 401) { handleLogout(); setUIField('uploadStatus', '❌ Acceso denegado.'); return; }
      if (res.status === 403) { setUIField('uploadStatus', '❌ Acceso denegado — permisos insuficientes.'); return; }

      const data = await res.json();
      if (res.ok) {
        const msg = `✅ ${data.chunks_added} chunks${data.products_inserted ? ` + ${data.products_inserted} productos` : ''}`;
        setUIField('uploadStatus', msg);

        const controller2 = new AbortController();
        const timeoutId2 = setTimeout(() => controller2.abort(), 10000);
        apiFetch('/stats', { signal: controller2.signal })
          .then(r => {
            if (r.status === 401) { handleLogout(); return null; }
            if (r.status === 403 || r.status === 404) return null;
            return r.ok ? r.json() : null;
          })
          .then(d => d && setUIField('dbStats', d))
          .finally(() => clearTimeout(timeoutId2));

        fetchInventory();
        setTimeout(() => setUIField('uploadStatus', ''), 5000);
      } else {
        setUIField('uploadStatus', '❌ Acceso denegado.');
      }
    } catch (e) {
      setUIField('uploadStatus', '❌ Acceso denegado.');
    }
  };

  // Admin operations
  const fetchUsers = () => adminFetch('/users', 'users');
  const fetchExcel = (query = '') => {
    setAdmin(p => ({ ...p, loading: true }));
    const path = query
      ? `/excel_rows?q=${encodeURIComponent(query.substring(0, 500))}`
      : '/excel_rows';

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);

    apiFetch(path, { signal: controller.signal, timeout: 15000 })
      .then(r => {
        if (r.status === 401) { handleLogout(); throw new Error('Unauthorized'); }
        return r.json();
      })
      .then(d => setAdmin(p => ({ ...p, excel: { ...p.excel, rows: d.rows || [] }, loading: false, status: `${d.rows?.length || 0} filas` })))
      .catch(() => setAdmin(p => ({ ...p, loading: false, status: 'Acceso denegado.' })))
      .finally(() => clearTimeout(timeoutId));
  };

  // Database operations
  const fetchDatabaseChunks = () => {
    setDatabase(p => ({ ...p, loading: true }));
    apiFetch('/database/chunks')
      .then(r => {
        if (r.status === 401) { handleLogout(); throw new Error('Unauthorized'); }
        if (r.status === 403) throw new Error('Forbidden');
        return r.json();
      })
      .then(d => setDatabase(p => ({ ...p, chunks: d.chunks || [], loading: false, status: `${d.chunks?.length || 0} fragmentos` })))
      .catch(e => setDatabase(p => ({ ...p, loading: false, status: e.message === 'Forbidden' ? 'Acceso denegado.' : 'Error' })));
  };

  const searchDatabase = (query) => {
    if (!query.trim()) return fetchDatabaseChunks();
    setDatabase(p => ({ ...p, loading: true }));
    apiFetch(`/database/search?q=${encodeURIComponent(query)}`)
      .then(r => {
        if (r.status === 401) { handleLogout(); throw new Error('Unauthorized'); }
        if (r.status === 403) throw new Error('Forbidden');
        return r.json();
      })
      .then(d => setDatabase(p => ({ ...p, chunks: d.chunks || [], loading: false, status: `${d.chunks?.length || 0} resultados` })))
      .catch(e => setDatabase(p => ({ ...p, loading: false, status: e.message === 'Forbidden' ? 'Acceso denegado.' : 'Error' })));
  };

  // Inventory operations
  const fetchInventory = () => {
    setAdmin(p => ({ ...p, inventory: { ...p.inventory, loading: true } }));
    apiFetch('/inventory/all?limit=50')
      .then(r => {
        if (r.status === 401) { handleLogout(); throw new Error('Unauthorized'); }
        if (r.status === 403) throw new Error('Forbidden');
        return r.json();
      })
      .then(d => setAdmin(p => ({ ...p, inventory: { ...p.inventory, products: d.products || [], loading: false, status: `${d.count || 0} productos` } })))
      .catch(e => setAdmin(p => ({ ...p, inventory: { ...p.inventory, loading: false, status: e.message === 'Forbidden' ? 'Acceso denegado.' : 'Error' } })));
  };

  const searchInventory = (query) => {
    if (!query.trim()) return fetchInventory();
    setAdmin(p => ({ ...p, inventory: { ...p.inventory, loading: true } }));
    apiFetch(`/inventory/search?q=${encodeURIComponent(query)}&limit=100`)
      .then(r => {
        if (r.status === 401) { handleLogout(); throw new Error('Unauthorized'); }
        if (r.status === 403) throw new Error('Forbidden');
        return r.json();
      })
      .then(d => setAdmin(p => ({ ...p, inventory: { ...p.inventory, products: d.products || [], loading: false, status: `${d.count || 0} resultados` } })))
      .catch(e => setAdmin(p => ({ ...p, inventory: { ...p.inventory, loading: false, status: e.message === 'Forbidden' ? 'Acceso denegado.' : 'Error' } })));
  };

  const handleRoleChange = async () => {
    if (!admin.form.roleTarget.trim()) return;
    const fd = new FormData();
    fd.append('target_username', admin.form.roleTarget.toLowerCase());
    fd.append('new_role', admin.form.newRole);
    try {
      const res = await apiFetch('/user/role', { method: 'POST', body: fd });
      if (res.status === 401) { handleLogout(); return; }
      if (res.status === 403) { setAdmin(p => ({ ...p, status: 'Acceso denegado — permisos insuficientes.' })); return; }
      if (res.ok) { setAdmin(p => ({ ...p, status: 'Rol actualizado', form: { ...p.form, roleTarget: '' } })); fetchUsers(); }
    } catch (e) { }
  };

  const selectExcelRow = (row) => setAdmin(p => ({ ...p, excel: { ...p.excel, selected: row, editor: JSON.stringify(row.row_json || {}, null, 2) } }));
  
  const updateExcelRow = async () => {
    if (!admin.excel.selected) return;
    try {
      const parsed = JSON.parse(admin.excel.editor);
      const res = await apiCall(`/excel_rows/${admin.excel.selected.id}`, { method: 'POST', body: JSON.stringify({ row_json: parsed }) });
      if (res.ok) { setAdmin(p => ({ ...p, status: 'Actualizado' })); fetchExcel(); }
    } catch (e) { setAdmin(p => ({ ...p, status: e instanceof SyntaxError ? 'JSON invalido' : 'Error' })); }
  };

  // UI - Login
  if (!auth.isLoggedIn) return (
    <div className="flex h-screen w-full items-center justify-center bg-[#0f172a] text-[#f1f5f9] p-4">
      <div className="w-full max-w-sm bg-[#0b0f19] border border-[#1e293b] rounded-2xl p-6 shadow-xl space-y-6">
        <div className="text-center">
          <h2 className="text-2xl font-bold text-[#38bdf8]">🛠️ CustomLLM</h2>
          <p className="text-xs text-[#94a3b8] mt-1">{auth.isRegistering ? 'Crear cuenta' : 'Ingresar'}</p>
        </div>
        <form onSubmit={auth.pendingVerification ? handleEmailVerification : handleAuth} className="space-y-4">
          {auth.pendingVerification ? (
            <>
              <p className="text-xs text-[#94a3b8] text-center">
                Ingresa el código de 6 dígitos enviado a {auth.email}.
              </p>
              <input
                type="text"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                required
                value={auth.verificationCode}
                onChange={(e) => setAuthField('verificationCode', e.target.value.replace(/\D/g, ''))}
                placeholder="Código de verificación"
                className={tw.input}
              />
            </>
          ) : (
            <>
          <input type="text" required value={auth.username} onChange={(e) => setAuthField('username', e.target.value)} placeholder="Usuario" className={tw.input} />
          <input type="password" required value={auth.password} onChange={(e) => setAuthField('password', e.target.value)} placeholder="Contraseña" className={tw.input} />
          {auth.isRegistering && (
            <input type="email" required value={auth.email} onChange={(e) => setAuthField('email', e.target.value)} placeholder="Correo electrónico" className={tw.input} />
          )}
          {!auth.pendingVerification && (
            <div ref={authAltchaHostRef}>
              <AltchaWidget
                challengeUrl="/api/altcha-challenge"
                onVerified={(payload) => {
                  setAuthField('altchaPayload', payload);
                  setAuth((prev) => (
                    prev.error?.includes('anti-bot') ? { ...prev, error: '' } : prev
                  ));
                }}
                onExpire={() => {
                  setAuthField('altchaPayload', '');
                  setAuthField('error', 'La verificación anti-bot expiró. Vuelve a marcarla.');
                }}
                onError={() => {
                  setAuthField('altchaPayload', '');
                  setAuthField('error', 'No se pudo cargar la verificación anti-bot. Recarga la página.');
                }}
              />
            </div>
          )}
          {/* Honeypot anti-bot: oculto visualmente, nunca debe rellenarlo un usuario real */}
          <input
            type="text"
            name="website"
            value={auth.website}
            onChange={(e) => setAuthField('website', e.target.value)}
            tabIndex={-1}
            autoComplete="off"
            aria-hidden="true"
            style={{ position: 'absolute', left: '-9999px', width: '1px', height: '1px', opacity: 0 }}
          />
          {auth.isRegistering && (
            <p className="text-[11px] text-[#64748b] -mt-2">
              Mínimo 12 caracteres, con mayúsculas, minúsculas, números y símbolos.
            </p>
          )}
            </>
          )}
          {auth.error && <p className="text-xs text-red-400 text-center">{auth.error}</p>}
          <button type="submit" className="w-full bg-[#1e3a8a] hover:bg-[#2563eb] text-white font-bold py-2 rounded-lg text-sm transition-all">
            {auth.pendingVerification ? 'Verificar cuenta' : auth.isRegistering ? 'Registrarse' : 'Entrar'}
          </button>
        </form>
        {!auth.pendingVerification && (auth.isRegistering || PUBLIC_REGISTRATION_ENABLED) && (
          <button onClick={() => setAuth(p => ({ ...p, isRegistering: !p.isRegistering, altchaPayload: '', error: '' }))} className="w-full text-xs text-[#38bdf8] hover:underline">{auth.isRegistering ? '¿Tienes cuenta?' : '¿Sin cuenta?'}</button>
        )}
      </div>
    </div>
  );

  // UI - Main
  return (
    <div className="flex h-screen w-full bg-[#0f172a] text-[#f1f5f9] overflow-hidden">
      {/* Sidebar Fijo */}
      <aside className="hidden lg:flex w-72 shrink-0 flex-col gap-4 border-r border-[#1e293b] bg-[#09101c] p-4 overflow-y-auto">
        <h1 className="text-lg font-bold">CustomLLM</h1>
        <div className="rounded-3xl border border-[#1e293b] bg-[#0b1120] p-3 space-y-2">
          {[{ l: 'Items', v: ui.dbStats.activeItems ?? ui.dbStats.num_chunks ?? 0, c: (ui.dbStats.activeItems ?? ui.dbStats.num_chunks ?? 0) > 0 ? 'bg-emerald-500/10 text-emerald-300' : 'bg-amber-500/10 text-amber-300' }, { l: 'Rol', v: auth.role }, { l: 'Chat', v: activeConv.title }].map(({ l, v, c }) => (
            <div key={l} className="flex items-center justify-between text-xs text-[#94a3b8]"><span>{l}</span><span className={`${tw.badge} ${c || 'bg-[#1e293b] text-[#38bdf8]'}`}>{v}</span></div>
          ))}
        </div>
        <div className="flex flex-col gap-2">
          {[{ label: 'Chat', view: 'chat' }, ...(auth.role === 'admin' ? [{ label: 'Admin', view: 'admin' }] : [])].map(({ label, view }) => (
            <button key={view} onClick={() => setUIField('view', view)} className={ui.view === view ? tw.btn.primary : tw.btn.secondary}>{label}</button>
          ))}
          <button onClick={handleNewConv} className={tw.btn.primary}>Nuevo chat</button>
          <button onClick={handleLogout} className={tw.btn.red}>Salir</button>
        </div>
        {chat.sources.length > 0 && <div className="rounded-3xl border border-[#1e293b] bg-[#0b1120] p-3 space-y-2 max-h-48 overflow-y-auto">
          <p className="text-xs font-bold text-[#38bdf8]">Fuentes ({chat.sources.length})</p>
          {chat.sources.map((s, i) => <div key={i} className="text-[11px] text-[#cbd5e1] bg-[#0f172a] p-2 rounded-lg border border-[#334155]"><p className="font-semibold text-[#38bdf8]">F{i+1}</p><p className="text-[10px] text-[#94a3b8]">{s.source}</p><p className="text-[10px] mt-1 line-clamp-2">{s.snippet}</p></div>)}
        </div>}
      </aside>

      <div className="flex-1 flex flex-col h-full min-w-0 relative">
        {/* Header Móvil */}
        <header className="p-3 bg-[#0b0f19] border-b border-[#1e293b] lg:hidden flex items-center justify-between sticky top-0 z-50">
          <h1 className="text-base font-bold">CustomLLM</h1>
          <div className="flex gap-2 items-center">
            {ui.view === 'admin' && auth.role === 'admin' && <button onClick={() => setUIField('view', 'chat')} className="text-[11px] px-2 py-1 rounded bg-[#1e293b] hover:bg-[#334155] text-[#38bdf8]">Chat</button>}
            {auth.role === 'admin' && ui.view === 'chat' && <button onClick={() => setUIField('view', 'admin')} className="text-[11px] px-2 py-1 rounded bg-[#1e293b] hover:bg-[#334155] text-[#38bdf8]">Admin</button>}
            <button onClick={handleLogout} className="text-[11px] px-2 py-1 rounded bg-red-900/30 hover:bg-red-900/50 text-red-300">Salir</button>
          </div>
        </header>

        {/* VISTA DE ADMIN */}
        {auth.role === 'admin' && ui.view === 'admin' && (
          <div className="flex-1 overflow-y-auto p-3 sm:p-6 pb-24">
            <div className="rounded-3xl border border-[#1e293b] bg-[#0b1120] p-3 sm:p-6 space-y-6">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                <h2 className="text-base sm:text-lg font-bold text-[#38bdf8]">👨‍💼 Panel de Administración</h2>
                <div className="flex gap-2 flex-wrap">
                  {[
                    { label: '👥 Usuarios', section: 'usuarios' },
                    { label: '📤 Cargar', section: 'upload' },
                    { label: '📦 Inventario', section: 'inventory' },
                    { label: '🔐 Roles', section: 'roles' },
                  ].map(({ label, section }) => (
                    <button
                      key={section}
                      onClick={() => setAdmin(p => ({ ...p, section }))}
                      className={`text-xs sm:text-sm ${admin.section === section ? tw.btn.primary : tw.btn.secondary}`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {/* SECCIÓN USUARIOS (CRUD) */}
              {admin.section === 'usuarios' && (
                <UserAdmin
                  currentAdminUsername={auth.username}
                  onLogout={handleLogout}
                />
              )}

              {/* SECCIÓN ROLES */}
              {admin.section === 'roles' && (
                <RoleManager
                  users={admin.users}
                  loading={admin.loading}
                  status={admin.status}
                  onFetch={fetchUsers}
                  onRoleChange={handleRoleChange}
                />
              )}

              {/* SECCIÓN CARGAR */}
              {admin.section === 'upload' && (
                <ExcelUploader
                  onSuccess={() => {
                    setAdmin(p => ({ ...p, status: '✅ Archivo procesado' }));
                    setTimeout(() => setAdmin(p => ({ ...p, status: '' })), 2000);
                  }}
                />
              )}

              {/* SECCIÓN INVENTARIO */}
              {admin.section === 'inventory' && (
                <div>
                  <h3 className="text-lg font-bold text-[#38bdf8] mb-4">📦 Gestión de Inventario</h3>
                  <InventoryCRUD />
                </div>
              )}
            </div>
          </div>
        )}

        {/* VISTA PRINCIPAL DE CHAT ESTABILIZADA */}
        {ui.view === 'chat' && (
          <div className="flex-1 overflow-hidden p-4 sm:p-6 pb-28">
            <div className="mx-auto flex h-full max-w-6xl flex-col gap-4">
              
              {/* Encabezado */}
              <div className="rounded-3xl border border-[#1e293b] bg-[#0b1120] p-5 shrink-0">
                <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between">
                  <div>
                    <p className="text-xs uppercase text-[#64748b]">Chat</p>
                    <h2 className="text-2xl font-semibold text-white">Soporte inteligente</h2>
                  </div>
                  <button onClick={handleNewConv} className={tw.btn.primary}>Nueva conversación</button>
                </div>
              </div>

              {/* Grid Principal de Mensajes + Historial */}
              <div className="grid flex-1 min-h-0 gap-4 grid-cols-1 lg:grid-cols-[1.9fr_0.9fr]">
                
                {/* Panel de Mensajes (Izquierda) */}
                <div className="flex min-w-0 flex-col overflow-hidden rounded-3xl border border-[#1e293b] bg-[#090f18]">
                  <div className="flex-1 overflow-y-auto p-5 space-y-4">
                    {activeConv.messages.length === 0 ? (
                      <div className="h-full flex items-center justify-center rounded-3xl border border-dashed border-[#334155] bg-[#090f18] p-6 text-center text-sm text-[#64748b] italic">
                        Escribe o usa voz para iniciar.
                      </div>
                    ) : (
                      activeConv.messages.map((msg, idx) => (
                        <div key={idx} className={`flex w-full ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                          <div className={`max-w-[85%] rounded-3xl px-5 py-3.5 text-sm leading-6 wrap-break-word ${msg.role === 'user' ? 'bg-[#2563eb] text-white' : 'bg-[#111827] text-[#e2e8f0] border border-[#1f2937]'}`}>
                            {msg.content}
                          </div>
                        </div>
                      ))
                    )}
                    {chat.loading && (
                      <div className="rounded-3xl border border-dashed border-[#334155] bg-[#09101c] px-4 py-3 text-xs text-[#94a3b8] animate-pulse">
                        ⚙️ Generando...
                      </div>
                    )}
                    <div ref={chatEndRef} />
                  </div>

                  <div className="border-t border-[#1e293b] bg-[#0b1120] p-3 flex items-center justify-between shrink-0">
                    <p className="text-xs text-[#94a3b8] truncate">
                      Último: {activeConv.messages.length > 0 ? activeConv.messages[activeConv.messages.length - 1].content : 'Sin mensajes'}
                    </p>
                    <button
                      onClick={() => setUIField('showConversations', !ui.showConversations)}
                      className="lg:hidden text-xs px-2 py-1 rounded bg-[#1e293b] hover:bg-[#334155] text-[#38bdf8]"
                    >
                      {ui.showConversations ? '✕' : '💬'} Chats
                    </button>
                  </div>
                </div>

                {/* Sidebar Derecho de Conversaciones */}
                <aside className={`flex flex-col min-w-0 rounded-3xl border border-[#1e293b] bg-[#0b1120] p-4 overflow-hidden ${ui.showConversations ? 'flex' : 'hidden lg:flex'}`}>
                  <div className="flex items-center justify-between mb-4 shrink-0">
                    <h3 className="text-sm font-bold text-[#38bdf8]">Conversaciones</h3>
                    <button onClick={handleNewConv} className={tw.btn.primary}>Nuevo</button>
                  </div>
                  <div className="space-y-2 flex-1 overflow-y-auto pr-1">
                    {chat.conversations.map((c) => (
                      <button 
                        key={c.id} 
                        onClick={() => selectConversation(c.id, c.messagesLoaded)} 
                        className={`w-full text-left rounded-2xl border px-4 py-3 transition ${c.id === chat.activeId ? 'bg-[#141b2d] border-[#38bdf8] text-white' : 'bg-[#0f172a] border-[#334155] text-[#cbd5e1] hover:border-[#38bdf8]'}`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-sm truncate">{c.title}</span>
                          <span className="text-[10px] text-[#94a3b8] shrink-0">{c.messages.length}</span>
                        </div>
                        <p className="mt-1 overflow-hidden text-ellipsis whitespace-nowrap text-[11px] text-[#94a3b8]">
                          {c.messages.length > 0 ? c.messages[c.messages.length - 1].content : 'Sin mensajes'}
                        </p>
                      </button>
                    ))}
                  </div>
                </aside>

              </div>
            </div>
          </div>
        )}

        {/* Input Inferior Fijo */}
        <div className="absolute bottom-0 left-0 right-0 bg-[#0b0f19] border-t border-[#1e293b] p-3 sm:p-4 z-10">
          <form onSubmit={handleSendMessage} className="max-w-3xl mx-auto flex w-full gap-2 flex-wrap sm:flex-nowrap">
            <input 
              type="text" 
              value={chat.input} 
              disabled={chat.isListening} 
              onChange={(e) => setChatField('input', e.target.value)} 
              placeholder={chat.isListening ? "🎙️ Escuchando..." : "Escribe tu consulta..."} 
              className={`${tw.input} flex-1 min-w-0`} 
            />
            <button 
              type="button" 
              onClick={handleSpeech} 
              className={`border font-bold h-10 px-3 sm:px-4 rounded-lg text-xs flex items-center justify-center transition-all w-full sm:w-auto ${chat.isListening ? 'bg-red-950 border-red-500 text-red-400 animate-pulse' : 'bg-[#1e293b] hover:bg-[#2e3e5a] text-[#38bdf8] border-[#334155]'}`}
            >
              {chat.isListening ? '🛑' : '🎤 Voz'}
            </button>
            <button type="submit" className="flex items-center bg-[#2563eb] hover:bg-[#1d4ed8] text-white px-4 sm:px-5 py-2 rounded-lg text-xs font-semibold shrink-0 w-full sm:w-auto justify-center sm:justify-start">
              Enviar
            </button>
          </form>
        </div>

      </div>
    </div>
  );
}