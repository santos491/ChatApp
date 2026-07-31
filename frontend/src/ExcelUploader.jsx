import React, { useState } from 'react';
import { apiFetch } from './services/apiClient';

const tw = {
  btn: {
    primary: 'rounded-full bg-[#2563eb] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#1d4ed8]',
    secondary: 'rounded-full border border-[#334155] px-3 py-2 text-xs font-semibold bg-transparent text-[#94a3b8] hover:border-[#38bdf8]',
  },
  input: 'w-full bg-[#1e293b] text-white border border-[#334155] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-[#38bdf8]',
};

export default function ExcelUploader({ onSuccess }) {
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState('');

  const handleFileUpload = async (e) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;

    setLoading(true);
    setStatus('📤 Subiendo...');

    const formData = new FormData();
    Array.from(files).forEach(file => formData.append('files', file));

    try {
      const res = await apiFetch('/upload', {
        method: 'POST',
        body: formData,
      });

      const data = await res.json();

      if (res.status === 403) {
        setStatus('❌ Acceso denegado — permisos insuficientes.');
        return;
      }
      if (res.ok) {
        const msg = `✅ ${data.chunks_added || 0} fragmentos + ${data.products_inserted || 0} productos`;
        setStatus(msg);
        setTimeout(() => setStatus(''), 3000);
        onSuccess?.();
      } else {
        setStatus(`❌ ${data.detail || 'Error al subir'}`);
      }
    } catch (e) {
      setStatus('❌ Error de conexión');
    } finally {
      setLoading(false);
      e.target.value = '';
    }
  };

  return (
    <div className="rounded-3xl border border-[#1e293b] bg-[#0b1120] p-3 sm:p-6 space-y-4">
      <h2 className="text-base sm:text-lg font-bold text-[#38bdf8]">📤 Cargar Archivos</h2>
      
      <div className="space-y-3">
        <p className="text-xs text-[#94a3b8]">
          📝 Formatos soportados: PDF, TXT, Excel (.xlsx, .xls)
        </p>

        <label className="cursor-pointer inline-flex rounded-2xl border border-[#334155] bg-[#111827] px-3 sm:px-4 py-2 sm:py-3 text-xs sm:text-sm text-[#f1f5f9] hover:border-[#38bdf8] transition">
          <span>📁 Seleccionar archivos</span>
          <input 
            type="file" 
            multiple 
            accept=".pdf,.txt,.xlsx,.xls" 
            onChange={handleFileUpload}
            disabled={loading}
            className="hidden" 
          />
        </label>
      </div>

      {status && (
        <div className={`p-2 sm:p-3 rounded-lg text-xs font-semibold ${
          status.includes('✅') 
            ? 'bg-emerald-500/20 text-emerald-300' 
            : 'bg-red-500/20 text-red-300'
        }`}>
          {status}
        </div>
      )}

      {loading && (
        <div className="text-center text-[#38bdf8] text-sm font-semibold">⏳ Procesando...</div>
      )}
    </div>
  );
}
