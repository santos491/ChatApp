import React, { useState, useEffect } from 'react';
import { apiFetch } from './services/apiClient';

const tw = {
  btn: {
    primary: 'rounded-full bg-[#2563eb] px-3 py-2 text-xs font-semibold text-white transition hover:bg-[#1d4ed8]',
    secondary: 'rounded-full border border-[#334155] px-3 py-2 text-xs font-semibold bg-transparent text-[#94a3b8] hover:border-[#38bdf8]',
    danger: 'rounded-full bg-red-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-red-700',
  },
  input: 'w-full bg-[#1e293b] text-white border border-[#334155] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-[#38bdf8]',
  table: 'w-full text-left text-xs border-collapse',
  th: 'bg-[#0f172a] border border-[#334155] px-3 py-2 font-semibold text-[#38bdf8]',
  td: 'border border-[#334155] px-3 py-2 text-[#cbd5e1]',
};

export default function RoleManager({ users, loading, status, onFetch, onRoleChange }) {
  const [roleTarget, setRoleTarget] = useState('');
  const [newRole, setNewRole] = useState('user');
  const [updating, setUpdating] = useState(false);

  // Cargar usuarios al montar el componente
  useEffect(() => {
    onFetch?.();
  }, []);

  const handleChangeRole = async (e) => {
    e.preventDefault();
    if (!roleTarget.trim()) return;
    
    setUpdating(true);
    try {
      const res = await apiFetch('/user/role', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          target_username: roleTarget.toLowerCase(),
          new_role: newRole,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        alert(`✅ ${roleTarget} ahora es ${newRole}`);
        setRoleTarget('');
        setNewRole('user');
        onFetch();
      } else {
        alert(`❌ ${data.detail || 'Error'}`);
      }
    } catch (e) {
      alert('❌ Error de conexión');
    } finally {
      setUpdating(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-2xl border border-[#334155] bg-[#111827] p-3 sm:p-4">
        <h3 className="font-semibold text-[#38bdf8] mb-3 sm:mb-4 text-sm sm:text-base">🔐 Cambiar Rol de Usuario</h3>
        <form onSubmit={handleChangeRole} className="space-y-3">
          <input
            type="text"
            value={roleTarget}
            onChange={(e) => setRoleTarget(e.target.value)}
            placeholder="Nombre de usuario..."
            className={tw.input}
          />
          <div className="flex flex-col sm:flex-row gap-2">
            <select value={newRole} onChange={(e) => setNewRole(e.target.value)} className={`${tw.input} flex-1`}>
              <option value="user">Usuario</option>
              <option value="admin">Administrador</option>
            </select>
            <button 
              type="submit" 
              disabled={updating}
              className={`${tw.btn.primary} w-full sm:w-auto`}
            >
              {updating ? '⏳ Procesando...' : '✓ Cambiar'}
            </button>
          </div>
        </form>
      </div>

      <div className="space-y-2">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <h3 className="font-semibold text-[#38bdf8] text-sm sm:text-base">📋 Lista de Usuarios</h3>
          <button onClick={onFetch} className={tw.btn.secondary}>🔄 Recargar</button>
        </div>
        <p className="text-xs text-[#94a3b8]">{status}</p>
      </div>

      {loading ? (
        <div className="text-center text-[#94a3b8] py-8">⏳ Cargando usuarios...</div>
      ) : users.length === 0 ? (
        <div className="text-center text-[#94a3b8] py-8">No hay usuarios</div>
      ) : (
        <>
          {/* Vista Desktop - Tabla */}
          <div className="hidden sm:block rounded-2xl border border-[#334155] bg-[#111827] overflow-hidden">
            <table className={tw.table}>
              <thead>
                <tr>
                  <th className={tw.th}>Usuario</th>
                  <th className={tw.th}>Rol</th>
                </tr>
              </thead>
              <tbody>
                {users.map((user) => (
                  <tr key={user.username} className="hover:bg-[#0f172a]">
                    <td className={tw.td}>{user.username}</td>
                    <td className={tw.td}>
                      <span className={`px-2 py-1 rounded-full text-[10px] font-semibold ${
                        user.role === 'admin' 
                          ? 'bg-red-500/20 text-red-300' 
                          : 'bg-blue-500/20 text-blue-300'
                      }`}>
                        {user.role}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Vista Móvil - Cards */}
          <div className="sm:hidden grid grid-cols-1 gap-3">
            {users.map((user) => (
              <div key={user.username} className="bg-[#111827] border border-[#334155] rounded-lg p-4 flex items-center justify-between">
                <div>
                  <p className="font-semibold text-white">{user.username}</p>
                  <p className="text-xs text-[#94a3b8]">Usuario</p>
                </div>
                <span className={`px-3 py-1 rounded-full text-xs font-semibold ${
                  user.role === 'admin' 
                    ? 'bg-red-500/20 text-red-300' 
                    : 'bg-blue-500/20 text-blue-300'
                }`}>
                  {user.role}
                </span>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
