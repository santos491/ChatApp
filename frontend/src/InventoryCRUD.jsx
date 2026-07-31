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

export default function InventoryCRUD() {
  const [products, setProducts] = useState([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState('');
  
  // Modal para editar
  const [editingProduct, setEditingProduct] = useState(null);
  const [editData, setEditData] = useState({});
  const [editLoading, setEditLoading] = useState(false);

  // Campos del inventario
  const fields = [
    'sku', 'producto', 'categoria', 'descripcion', 'precio_unitario', 
    'cantidad_disponible', 'stock_minimo', 'stock_maximo', 'ubicacion', 
    'fecha_ingreso', 'estado', 'proveedor', 'notas'
  ];

  useEffect(() => {
    fetchProducts();
  }, []);

  const fetchProducts = async (query = '') => {
    setLoading(true);
    try {
      const endpoint = query
        ? `/inventory/search?q=${encodeURIComponent(query)}`
        : '/inventory/all?limit=50';

      const res = await apiFetch(endpoint);
      
      if (res.status === 403) {
        setStatus('❌ Acceso denegado — permisos insuficientes.');
        setProducts([]);
        return;
      }
      if (res.ok) {
        const data = await res.json();
        setProducts(data.products || []);
        setStatus(`${data.count || 0} productos`);
      } else {
        setStatus('❌ Error al cargar');
      }
    } catch (e) {
      setStatus('❌ Error de conexión');
    } finally {
      setLoading(false);
    }
  };

  const handleSearch = (e) => {
    const query = e.target.value;
    setSearch(query);
    if (query.trim()) {
      fetchProducts(query);
    } else {
      fetchProducts();
    }
  };

  const openEdit = (product) => {
    setEditingProduct(product);
    setEditData({ ...product });
  };

  const closeEdit = () => {
    setEditingProduct(null);
    setEditData({});
  };

  const handleEditChange = (field, value) => {
    setEditData(p => ({ ...p, [field]: value }));
  };

  const handleSaveEdit = async () => {
    if (!editingProduct || !editData.sku) return;
    
    setEditLoading(true);
    try {
      const res = await apiFetch(`/inventory/${editingProduct.sku}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(editData),
      });

      if (res.status === 403) {
        setStatus('❌ Acceso denegado — permisos insuficientes.');
        closeEdit();
        return;
      }
      if (res.ok) {
        setStatus('✅ Producto actualizado');
        closeEdit();
        fetchProducts(search);
        setTimeout(() => setStatus(''), 2000);
      } else {
        setStatus('❌ Error al actualizar');
      }
    } catch (e) {
      setStatus('❌ Error de conexión');
    } finally {
      setEditLoading(false);
    }
  };

  const handleDelete = async (sku) => {
    if (!window.confirm(`¿Eliminar producto ${sku}?`)) return;

    setLoading(true);
    try {
      const res = await apiFetch(`/inventory/${sku}`, {
        method: 'DELETE',
      });

      if (res.status === 403) {
        setStatus('❌ Acceso denegado — permisos insuficientes.');
        return;
      }
      if (res.ok) {
        setStatus('✅ Producto eliminado');
        fetchProducts(search);
        setTimeout(() => setStatus(''), 2000);
      } else {
        setStatus('❌ Error al eliminar');
      }
    } catch (e) {
      setStatus('❌ Error de conexión');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-center">
        <input 
          type="text" 
          value={search}
          onChange={handleSearch}
          placeholder="🔍 Buscar por nombre, categoría..."
          className={tw.input}
        />
        <button onClick={() => fetchProducts()} className={`${tw.btn.secondary} w-full sm:w-auto`}>🔄 Recargar</button>
        <span className="text-xs text-[#94a3b8] whitespace-nowrap">{status || `${products.length} productos`}</span>
      </div>

      {loading ? (
        <div className="text-center text-[#94a3b8] py-8">⏳ Cargando...</div>
      ) : products.length === 0 ? (
        <div className="text-center text-[#94a3b8] py-8">No hay productos</div>
      ) : (
        <>
          {/* Vista Desktop - Tabla */}
          <div className="hidden sm:block rounded-2xl border border-[#334155] bg-[#111827] overflow-x-auto">
            <table className={tw.table}>
              <thead>
                <tr>
                  <th className={tw.th}>SKU</th>
                  <th className={tw.th}>Producto</th>
                  <th className={tw.th}>Categoría</th>
                  <th className={tw.th}>Stock</th>
                  <th className={tw.th}>Precio</th>
                  <th className={tw.th}>Acciones</th>
                </tr>
              </thead>
              <tbody>
                {products.map((product) => (
                  <tr key={product.sku} className="hover:bg-[#0f172a]">
                    <td className={tw.td}><span className="font-mono text-[10px]">{product.sku}</span></td>
                    <td className={tw.td}>{product.producto}</td>
                    <td className={tw.td}>{product.categoria}</td>
                    <td className={tw.td}>
                      <span className={`px-2 py-1 rounded text-[10px] font-semibold ${
                        (product.cantidad_disponible || 0) < (product.stock_minimo || 5)
                          ? 'bg-red-500/20 text-red-300'
                          : 'bg-emerald-500/20 text-emerald-300'
                      }`}>
                        {product.cantidad_disponible || 0}
                      </span>
                    </td>
                    <td className={tw.td}>${product.precio_unitario || 0}</td>
                    <td className={tw.td}>
                      <div className="flex gap-1">
                        <button 
                          onClick={() => openEdit(product)}
                          className="px-2 py-1 rounded text-[10px] bg-blue-500/20 text-blue-300 hover:bg-blue-500/30"
                        >
                          ✏️ Editar
                        </button>
                        <button 
                          onClick={() => handleDelete(product.sku)}
                          className="px-2 py-1 rounded text-[10px] bg-red-500/20 text-red-300 hover:bg-red-500/30"
                        >
                          🗑️ Eliminar
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Vista Móvil - Cards */}
          <div className="sm:hidden grid grid-cols-1 gap-3">
            {products.map((product) => (
              <div key={product.sku} className="bg-[#111827] border border-[#334155] rounded-xl p-4 space-y-2">
                <div className="flex items-start justify-between">
                  <div>
                    <p className="font-mono text-xs text-[#38bdf8] font-bold">{product.sku}</p>
                    <p className="text-sm font-semibold text-white">{product.producto}</p>
                  </div>
                  <span className="text-xs bg-[#1e293b] text-[#94a3b8] px-2 py-1 rounded">{product.categoria}</span>
                </div>
                <div className="grid grid-cols-2 gap-2 text-sm">
                  <div>
                    <p className="text-xs text-[#94a3b8]">Stock</p>
                    <p className={`font-bold ${(product.cantidad_disponible || 0) > 0 ? 'text-emerald-400' : 'text-red-400'}`}>{product.cantidad_disponible || 0}</p>
                  </div>
                  <div>
                    <p className="text-xs text-[#94a3b8]">Precio</p>
                    <p className="font-bold text-blue-300">${product.precio_unitario || 0}</p>
                  </div>
                </div>
                <div className="flex gap-2">
                  <button 
                    onClick={() => openEdit(product)}
                    className="flex-1 px-3 py-2 rounded text-xs bg-blue-500/20 text-blue-300 hover:bg-blue-500/30 font-semibold"
                  >
                    ✏️ Editar
                  </button>
                  <button 
                    onClick={() => handleDelete(product.sku)}
                    className="flex-1 px-3 py-2 rounded text-xs bg-red-500/20 text-red-300 hover:bg-red-500/30 font-semibold"
                  >
                    🗑️ Eliminar
                  </button>
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      {/* MODAL EDITAR */}
      {editingProduct && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-3 sm:p-4">
          <div className="bg-[#0b1120] border border-[#334155] rounded-2xl max-w-2xl w-full max-h-[90vh] overflow-y-auto p-3 sm:p-6 space-y-4">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-base sm:text-lg font-bold text-[#38bdf8]">✏️ Editar Producto</h3>
              <button onClick={closeEdit} className="text-[#94a3b8] hover:text-white">✕</button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {fields.map((field) => (
                <div key={field} className="space-y-1">
                  <label className="text-xs font-semibold text-[#38bdf8]">
                    {field.replace(/_/g, ' ').toUpperCase()}
                  </label>
                  <input
                    type={field.includes('precio') || field.includes('cantidad') || field.includes('stock') ? 'number' : 'text'}
                    value={editData[field] || ''}
                    onChange={(e) => handleEditChange(field, e.target.value)}
                    disabled={field === 'sku'}
                    className={tw.input}
                  />
                </div>
              ))}
            </div>

            <div className="flex flex-col-reverse sm:flex-row gap-2 justify-end">
              <button onClick={closeEdit} className={`${tw.btn.secondary} w-full sm:w-auto`}>Cancelar</button>
              <button 
                onClick={handleSaveEdit}
                disabled={editLoading}
                className={`${tw.btn.primary} w-full sm:w-auto`}
              >
                {editLoading ? '⏳ Guardando...' : '✓ Guardar'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
