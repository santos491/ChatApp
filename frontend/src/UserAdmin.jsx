import React, { useState, useEffect } from 'react';
import { apiFetch } from './services/apiClient';

const tw = {
  btn: {
    primary:   'rounded-lg bg-[#2563eb] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#1d4ed8] disabled:opacity-50',
    secondary: 'rounded-lg border border-[#334155] px-3 py-1.5 text-xs font-semibold text-[#94a3b8] hover:border-[#38bdf8] disabled:opacity-50',
    danger:    'rounded-lg bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-600 disabled:opacity-50',
    warning:   'rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-500 disabled:opacity-50',
    privileged:'rounded-lg bg-red-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-800 disabled:opacity-50 border border-red-600',
  },
  input: 'w-full bg-[#0f172a] text-white border border-[#334155] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-[#38bdf8]',
  select: 'bg-[#0f172a] text-white border border-[#334155] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-[#38bdf8]',
  label: 'block text-[11px] text-[#64748b] mb-1 uppercase tracking-wide',
};

const EMPTY_FORM = { username: '', password: '', email: '' };
const EMPTY_ADMIN_FORM = { username: '', password: '', email: '', current_admin_password: '' };

export default function UserAdmin({ currentAdminUsername, onLogout }) {
  const [users, setUsers]           = useState([]);
  const [loading, setLoading]       = useState(false);
  const [status, setStatus]         = useState('');
  const [form, setForm]             = useState(EMPTY_FORM);
  const [adminForm, setAdminForm]   = useState(EMPTY_ADMIN_FORM);
  const [showAdminForm, setShowAdminForm] = useState(false);
  const [formError, setFormError]   = useState('');
  const [adminFormError, setAdminFormError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [adminSubmitting, setAdminSubmitting] = useState(false);

  // { username, mode: 'role'|'password', value }
  const [editing, setEditing]       = useState(null);
  const [editValue, setEditValue]   = useState('');
  const [editRole, setEditRole]     = useState('user');
  const [reauthPassword, setReauthPassword] = useState('');
  const [editLoading, setEditLoading] = useState(false);

  const [confirmDelete, setConfirmDelete] = useState(null);

  const flash = (msg, delay = 3500) => {
    setStatus(msg);
    setTimeout(() => setStatus(''), delay);
  };

  const fetchUsers = async () => {
    setLoading(true);
    try {
      const res = await apiFetch('/users');
      if (!res.ok) throw new Error(res.status);
      const data = await res.json();
      setUsers(data.users || []);
    } catch {
      flash('❌ Error al cargar usuarios.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchUsers(); }, []);

  // --- Crear usuario estándar (rol user) ---
  const handleCreate = async (e) => {
    e.preventDefault();
    setFormError('');
    if (!form.username.trim() || !form.password.trim()) {
      setFormError('Usuario y contraseña son obligatorios.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiFetch('/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: form.username.trim().toLowerCase(),
          password: form.password,
          email: form.email.trim() || null,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFormError(data.detail || 'Error al crear usuario.');
      } else {
        setForm(EMPTY_FORM);
        flash('✅ Usuario creado correctamente.');
        fetchUsers();
      }
    } catch {
      setFormError('Error de conexión.');
    } finally {
      setSubmitting(false);
    }
  };

  // --- Crear administrador (flujo privilegiado) ---
  const handleCreateAdmin = async (e) => {
    e.preventDefault();
    setAdminFormError('');
    if (!adminForm.username.trim() || !adminForm.password.trim() || !adminForm.current_admin_password.trim()) {
      setAdminFormError('Usuario, contraseña y su contraseña de administrador son obligatorios.');
      return;
    }
    setAdminSubmitting(true);
    try {
      const res = await apiFetch('/admin/system/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: adminForm.username.trim().toLowerCase(),
          password: adminForm.password,
          email: adminForm.email.trim() || null,
          current_admin_password: adminForm.current_admin_password,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setAdminFormError(data.detail || 'Error al crear administrador.');
      } else {
        setAdminForm(EMPTY_ADMIN_FORM);
        setShowAdminForm(false);
        flash('✅ Administrador creado correctamente.');
        fetchUsers();
      }
    } catch {
      setAdminFormError('Error de conexión.');
    } finally {
      setAdminSubmitting(false);
    }
  };

  // --- Cambiar rol ---
  const startEditRole = (user) => {
    setEditing({ username: user.username, mode: 'role' });
    setEditRole(user.role);
    setReauthPassword('');
  };

  const handleRoleChange = async () => {
    if (!editing) return;
    setEditLoading(true);
    try {
      if (editRole === 'admin') {
        if (!reauthPassword.trim()) {
          flash('❌ Se requiere su contraseña de administrador para promover.');
          setEditLoading(false);
          return;
        }
        const res = await apiFetch('/admin/roles/promote', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target_username: editing.username,
            current_admin_password: reauthPassword,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          flash(`❌ ${data.detail || 'Error al promover.'}`);
        } else {
          flash(`✅ ${editing.username} promovido a administrador.`);
          setEditing(null);
          setReauthPassword('');
          fetchUsers();
        }
      } else {
        const res = await apiFetch('/user/role', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ target_username: editing.username, new_role: editRole }),
        });
        const data = await res.json();
        if (!res.ok) {
          flash(`❌ ${data.detail || 'Error al cambiar rol.'}`);
        } else {
          flash(`✅ Rol de ${editing.username} → ${editRole}`);
          setEditing(null);
          fetchUsers();
        }
      }
    } catch {
      flash('❌ Error de conexión.');
    } finally {
      setEditLoading(false);
    }
  };

  // --- Reset password ---
  const startEditPassword = (user) => {
    setEditing({ username: user.username, mode: 'password' });
    setEditValue('');
  };

  const handlePasswordReset = async () => {
    if (!editing || !editValue.trim()) return;
    if (editValue.length < 8) { flash('❌ Mínimo 8 caracteres.'); return; }
    setEditLoading(true);
    try {
      const res = await apiFetch(`/users/${editing.username}/password`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: editValue }),
      });
      const data = await res.json();
      if (!res.ok) {
        flash(`❌ ${data.detail || 'Error.'}`);
      } else {
        flash(`✅ Contraseña de ${editing.username} actualizada.`);
        setEditing(null);
        setEditValue('');
      }
    } catch {
      flash('❌ Error de conexión.');
    } finally {
      setEditLoading(false);
    }
  };

  // --- Eliminar usuario ---
  const handleDelete = async (username) => {
    setConfirmDelete(null);
    try {
      const res = await apiFetch(`/users/${username}`, { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) {
        flash(`❌ ${data.detail || 'Error al eliminar.'}`);
      } else {
        flash(`✅ Usuario '${username}' eliminado.`);
        fetchUsers();
      }
    } catch {
      flash('❌ Error de conexión.');
    }
  };

  const cancelEdit = () => { setEditing(null); setEditValue(''); setReauthPassword(''); };

  return (
    <div className="space-y-6">

      {/* STATUS */}
      {status && (
        <div className={`rounded-lg px-4 py-2 text-sm font-medium ${
          status.startsWith('❌') ? 'bg-red-900/40 text-red-300 border border-red-700' : 'bg-emerald-900/40 text-emerald-300 border border-emerald-700'
        }`}>
          {status}
        </div>
      )}

      {/* CREAR USUARIO ESTÁNDAR */}
      <div className="rounded-2xl border border-[#1e293b] bg-[#111827] p-4 sm:p-5">
        <h3 className="font-semibold text-[#38bdf8] mb-4 text-sm">➕ Crear usuario</h3>
        <form onSubmit={handleCreate} className="space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className={tw.label}>Usuario *</label>
              <input
                className={tw.input}
                placeholder="nombre_usuario"
                value={form.username}
                onChange={e => setForm(p => ({ ...p, username: e.target.value }))}
                autoComplete="off"
              />
            </div>
            <div>
              <label className={tw.label}>Contraseña * (mín. 8 chars)</label>
              <input
                type="password"
                className={tw.input}
                placeholder="••••••••"
                value={form.password}
                onChange={e => setForm(p => ({ ...p, password: e.target.value }))}
                autoComplete="new-password"
              />
            </div>
            <div className="sm:col-span-2">
              <label className={tw.label}>Email (opcional)</label>
              <input
                type="email"
                className={tw.input}
                placeholder="usuario@ejemplo.com"
                value={form.email}
                onChange={e => setForm(p => ({ ...p, email: e.target.value }))}
              />
            </div>
          </div>
          {formError && <p className="text-xs text-red-400">{formError}</p>}
          <button type="submit" className={tw.btn.primary} disabled={submitting}>
            {submitting ? '⏳ Creando...' : '✓ Crear usuario (rol: user)'}
          </button>
        </form>
      </div>

      {/* CREAR ADMINISTRADOR — FLUJO PRIVILEGIADO */}
      <div className="rounded-2xl border border-red-900/50 bg-[#111827] p-4 sm:p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="font-semibold text-red-400 text-sm">🔒 Crear administrador (flujo privilegiado)</h3>
          <button
            type="button"
            className={tw.btn.secondary}
            onClick={() => { setShowAdminForm(v => !v); setAdminFormError(''); }}
          >
            {showAdminForm ? 'Ocultar' : 'Mostrar'}
          </button>
        </div>
        {showAdminForm && (
          <form onSubmit={handleCreateAdmin} className="space-y-3">
            <p className="text-xs text-[#64748b]">
              Requiere re-autenticación con su contraseña de administrador actual.
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className={tw.label}>Usuario admin *</label>
                <input
                  className={tw.input}
                  placeholder="nuevo_admin"
                  value={adminForm.username}
                  onChange={e => setAdminForm(p => ({ ...p, username: e.target.value }))}
                  autoComplete="off"
                />
              </div>
              <div>
                <label className={tw.label}>Contraseña * (mín. 8 chars)</label>
                <input
                  type="password"
                  className={tw.input}
                  placeholder="••••••••"
                  value={adminForm.password}
                  onChange={e => setAdminForm(p => ({ ...p, password: e.target.value }))}
                  autoComplete="new-password"
                />
              </div>
              <div>
                <label className={tw.label}>Email (opcional)</label>
                <input
                  type="email"
                  className={tw.input}
                  placeholder="admin@ejemplo.com"
                  value={adminForm.email}
                  onChange={e => setAdminForm(p => ({ ...p, email: e.target.value }))}
                />
              </div>
              <div>
                <label className={tw.label}>Su contraseña de admin *</label>
                <input
                  type="password"
                  className={tw.input}
                  placeholder="Re-autenticación requerida"
                  value={adminForm.current_admin_password}
                  onChange={e => setAdminForm(p => ({ ...p, current_admin_password: e.target.value }))}
                  autoComplete="current-password"
                />
              </div>
            </div>
            {adminFormError && <p className="text-xs text-red-400">{adminFormError}</p>}
            <button type="submit" className={tw.btn.privileged} disabled={adminSubmitting}>
              {adminSubmitting ? '⏳ Creando admin...' : '🔐 Crear administrador'}
            </button>
          </form>
        )}
      </div>

      {/* LISTA DE USUARIOS */}
      <div className="rounded-2xl border border-[#1e293b] bg-[#111827] p-4 sm:p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="font-semibold text-[#38bdf8] text-sm">👥 Usuarios registrados</h3>
          <button className={tw.btn.secondary} onClick={fetchUsers} disabled={loading}>
            {loading ? '⏳' : '🔄 Recargar'}
          </button>
        </div>

        {loading ? (
          <p className="text-center text-[#64748b] py-8 text-sm">Cargando...</p>
        ) : users.length === 0 ? (
          <p className="text-center text-[#64748b] py-8 text-sm">Sin usuarios</p>
        ) : (
          <div className="space-y-2">
            {users.map(user => (
              <div key={user.username}>
                {/* Fila principal */}
                <div className="flex flex-wrap items-center gap-2 rounded-xl bg-[#0b1120] border border-[#1e293b] px-3 py-2.5">
                  <div className="flex-1 min-w-0">
                    <span className="font-semibold text-white text-sm">{user.username}</span>
                    {user.username === currentAdminUsername && (
                      <span className="ml-2 text-[10px] text-[#64748b]">(tú)</span>
                    )}
                    {user.created_at && (
                      <span className="ml-2 text-[10px] text-[#4b5563]">
                        {new Date(user.created_at).toLocaleDateString('es-ES')}
                      </span>
                    )}
                  </div>
                  <span className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
                    user.role === 'admin' ? 'bg-red-500/20 text-red-300' : 'bg-blue-500/20 text-blue-300'
                  }`}>
                    {user.role}
                  </span>
                  {/* Acciones */}
                  {user.username !== currentAdminUsername && (
                    <div className="flex gap-1.5 flex-wrap">
                      <button
                        className={tw.btn.secondary}
                        onClick={() => editing?.username === user.username && editing.mode === 'role' ? cancelEdit() : startEditRole(user)}
                      >
                        {editing?.username === user.username && editing.mode === 'role' ? '✕' : '🔐 Rol'}
                      </button>
                      <button
                        className={tw.btn.warning}
                        onClick={() => editing?.username === user.username && editing.mode === 'password' ? cancelEdit() : startEditPassword(user)}
                      >
                        {editing?.username === user.username && editing.mode === 'password' ? '✕' : '🔑 Pass'}
                      </button>
                      <button
                        className={tw.btn.danger}
                        onClick={() => setConfirmDelete(user.username)}
                      >
                        🗑
                      </button>
                    </div>
                  )}
                </div>

                {/* Panel inline: cambio de rol */}
                {editing?.username === user.username && editing.mode === 'role' && (
                  <div className="mt-1 ml-4 flex flex-wrap items-center gap-2 bg-[#0b1120] border border-[#334155] rounded-xl px-3 py-2">
                    <select
                      className={tw.select}
                      value={editRole}
                      onChange={e => setEditRole(e.target.value)}
                    >
                      <option value="user">Usuario (solo chat)</option>
                      <option value="admin">Administrador</option>
                    </select>
                    {editRole === 'admin' && (
                      <input
                        type="password"
                        className={`${tw.input} max-w-xs`}
                        placeholder="Su contraseña de admin *"
                        value={reauthPassword}
                        onChange={e => setReauthPassword(e.target.value)}
                        autoComplete="current-password"
                      />
                    )}
                    <button className={tw.btn.primary} onClick={handleRoleChange} disabled={editLoading}>
                      {editLoading ? '⏳' : '✓ Guardar'}
                    </button>
                    <button className={tw.btn.secondary} onClick={cancelEdit}>Cancelar</button>
                  </div>
                )}

                {/* Panel inline: reset password */}
                {editing?.username === user.username && editing.mode === 'password' && (
                  <div className="mt-1 ml-4 flex items-center gap-2 bg-[#0b1120] border border-[#334155] rounded-xl px-3 py-2">
                    <input
                      type="password"
                      className={`${tw.input} max-w-xs`}
                      placeholder="Nueva contraseña (mín. 8)"
                      value={editValue}
                      onChange={e => setEditValue(e.target.value)}
                      autoComplete="new-password"
                    />
                    <button className={tw.btn.warning} onClick={handlePasswordReset} disabled={editLoading}>
                      {editLoading ? '⏳' : '✓ Cambiar'}
                    </button>
                    <button className={tw.btn.secondary} onClick={cancelEdit}>Cancelar</button>
                  </div>
                )}

                {/* Confirmación de borrado */}
                {confirmDelete === user.username && (
                  <div className="mt-1 ml-4 flex items-center gap-2 bg-red-950/40 border border-red-800 rounded-xl px-3 py-2 text-sm text-red-300">
                    <span>¿Eliminar <strong>{user.username}</strong>? Esta acción no se puede deshacer.</span>
                    <button className={tw.btn.danger} onClick={() => handleDelete(user.username)}>Confirmar</button>
                    <button className={tw.btn.secondary} onClick={() => setConfirmDelete(null)}>Cancelar</button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* NOTA DE ACCESO */}
      <div className="rounded-xl border border-[#1e293b] bg-[#0b1120] px-4 py-3 text-xs text-[#64748b]">
        <span className="text-amber-400 font-semibold">ℹ Permisos:</span>{' '}
        Los usuarios con rol <span className="text-blue-300">usuario</span> solo pueden acceder al chat de consultas de inventario.
        Los <span className="text-red-300">administradores</span> tienen acceso al panel completo.
        La creación o promoción a administrador requiere re-autenticación.
      </div>
    </div>
  );
}
