import pandas as pd
import sqlite3

# Leer el Excel
df = pd.read_excel(r'C:\Users\Fluxi\Downloads\Libro1.xlsx', sheet_name='Hoja1')

# Normalizar nombres de columnas
df.columns = df.columns.str.lower().str.replace(' ', '_').str.replace('á', 'a').str.replace('é', 'e').str.replace('í', 'i').str.replace('ó', 'o').str.replace('ú', 'u')

# Conectar a BD
conn = sqlite3.connect('chat_history.db')
cursor = conn.cursor()

print("📥 Importando datos del Excel a la BD...")
print(f"Total de productos: {len(df)}\n")

# Eliminar productos existentes para hacer limpieza
cursor.execute('DELETE FROM inventario')
conn.commit()

# Insertar nuevos datos
inserted = 0
for idx, row in df.iterrows():
    try:
        cursor.execute('''
            INSERT INTO inventario 
            (sku, producto, categoria, tipo, especificacion, compatibilidad, stock, precio_venta, 
             ubicacion_almacen, estado_producto, descripcion, sugerencias_alternativas)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            str(row.get('sku', f'SKU_{idx}')).strip(),
            str(row.get('producto', 'Sin nombre')).strip(),
            str(row.get('categoria', 'Sin categoría')).strip(),
            str(row.get('tipo', '')).strip(),
            str(row.get('especificacion', '')).strip(),
            str(row.get('compatibilidad', '')).strip(),
            int(row.get('stock', 0)) if pd.notna(row.get('stock')) else 0,
            float(row.get('precio_venta', 0)) if pd.notna(row.get('precio_venta')) else 0,
            str(row.get('ubicacion_almacen', '')).strip(),
            str(row.get('estado_producto', '')).strip(),
            str(row.get('descripcion', '')).strip(),
            str(row.get('sugerencias_alternativas', '')).strip() if pd.notna(row.get('sugerencias_alternativas')) else ''
        ))
        inserted += 1
        print(f"  ✅ {row['sku']}: {row['producto']}")
    except Exception as e:
        print(f"  ❌ Error en fila {idx}: {e}")

conn.commit()

print(f"\n✅ Importados {inserted} productos correctamente")

# Verificar
cursor.execute('SELECT COUNT(*) FROM inventario')
total = cursor.fetchone()[0]
print(f"📊 Total en BD: {total}")

cursor.execute('SELECT sku, producto, categoria, stock, precio_venta FROM inventario')
print("\n📋 Productos en BD:")
for sku, prod, cat, stock, precio in cursor.fetchall():
    print(f"  {sku}: {prod} | {cat} | Stock: {stock} | ${precio}")

conn.close()
print("\n✅ Importación completada")
