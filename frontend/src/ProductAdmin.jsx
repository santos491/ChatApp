import React from 'react';

export default function ProductAdmin({
  excelRows,
  excelSearch,
  selectedExcelRow,
  rowJsonEditor,
  excelStatus,
  adminLoading,
  fetchExcelRows,
  setExcelSearch,
  selectExcelRow,
  setRowJsonEditor,
  updateSelectedExcelRow,
}) {
  return (
    <div className="space-y-4">
      <div className="rounded-2xl border border-[#1e293b] bg-[#111827] p-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white">Editar filas de Excel</h3>
            <p className="text-[11px] text-[#94a3b8] mt-1">Busca la fila del inventario y edita sus valores directamente.</p>
          </div>
          <button
            onClick={() => fetchExcelRows(excelSearch)}
            className="text-xs bg-[#1e293b] hover:bg-[#2e3e5a] text-[#38bdf8] border border-[#334155] rounded-lg px-3 py-2"
            disabled={adminLoading}
          >
            {adminLoading ? 'Cargando...' : 'Buscar filas'}
          </button>
        </div>

        <div className="mt-3 grid gap-4 lg:grid-cols-2">
          <div className="space-y-3">
            <input
              type="text"
              value={excelSearch}
              onChange={(e) => setExcelSearch(e.target.value)}
              placeholder="Buscar producto / descripción..."
              className="w-full bg-[#1e293b] text-white border border-[#334155] rounded-lg px-3 py-2 text-xs focus:outline-none focus:border-[#38bdf8]"
            />

            <div className="max-h-60 overflow-y-auto rounded-2xl border border-[#1e293b] bg-[#0b1221] p-3 text-[11px] text-[#cbd5e1]">
              {excelRows.length === 0 ? (
                <p className="text-[#94a3b8]">No hay filas cargadas. Presiona Buscar filas.</p>
              ) : (
                excelRows.map((row) => (
                  <button
                    key={row.id}
                    onClick={() => selectExcelRow(row)}
                    className={`w-full text-left rounded-xl border px-3 py-2 ${selectedExcelRow?.id === row.id ? 'border-cyan-500 bg-[#142335]' : 'border-[#1f2937] bg-[#111827] hover:border-[#38bdf8]'}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-white">Fila {row.id}</span>
                      <span className="text-[10px] uppercase text-[#94a3b8]">{row.source}</span>
                    </div>
                    <p className="mt-2 text-[11px] text-[#cbd5e1] truncate">{row.row_text}</p>
                  </button>
                ))
              )}
            </div>
          </div>

          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3">
              <h4 className="text-sm font-semibold text-white">Editor JSON</h4>
              <button
                onClick={updateSelectedExcelRow}
                className="text-xs bg-[#1e3a8a] hover:bg-[#2563eb] text-white rounded-lg px-3 py-2"
              >
                Guardar cambios
              </button>
            </div>
            <textarea
              value={rowJsonEditor}
              onChange={(e) => setRowJsonEditor(e.target.value)}
              placeholder="Selecciona una fila para editar su JSON..."
              rows={12}
              className="w-full resize-none rounded-2xl border border-[#334155] bg-[#0b1221] p-3 text-xs text-[#e2e8f0] focus:border-[#38bdf8] focus:outline-none"
            />
            {excelStatus && <p className="text-[11px] text-[#94a3b8]">{excelStatus}</p>}
          </div>
        </div>
      </div>
    </div>
  );
}
