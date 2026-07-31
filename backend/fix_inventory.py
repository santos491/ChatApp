#!/usr/bin/env python3
"""Script para llenar campos faltantes en la tabla de inventario"""

import sqlite3

conn = sqlite3.connect('chat_history.db')
cursor = conn.cursor()

print("📊 Antes de actualizar:")
cursor.execute('SELECT COUNT(*) FROM inventario')
total = cursor.fetchone()[0]
print(f"Total de productos: {total}\n")

# Actualizar campos vacíos
updates = [
    ("UPDATE inventario SET producto = 'Producto sin nombre' WHERE producto IS NULL OR producto = ''", "producto"),
    ("UPDATE inventario SET categoria = 'Sin categoría' WHERE categoria IS NULL OR categoria = ''", "categoria"),
    ("UPDATE inventario SET descripcion = 'Sin descripción' WHERE descripcion IS NULL OR descripcion = ''", "descripcion"),
    ("UPDATE inventario SET tipo = 'Estándar' WHERE tipo IS NULL OR tipo = ''", "tipo"),
    ("UPDATE inventario SET stock = 0 WHERE stock IS NULL", "stock"),
    ("UPDATE inventario SET precio_venta = 0 WHERE precio_venta IS NULL", "precio_venta"),
]

print("✅ Actualizando campos vacíos:")
for sql, field in updates:
    cursor.execute(sql)
    rows_updated = cursor.rowcount
    if rows_updated > 0:
        print(f"  - {field}: {rows_updated} registros")

conn.commit()

print("\n📋 Primeros 5 productos después:")
cursor.execute('SELECT sku, producto, categoria, stock, precio_venta FROM inventario LIMIT 5')
for sku, prod, cat, stock, precio in cursor.fetchall():
    print(f"  {sku}: {prod} | {cat} | Stock: {stock} | ${precio}")

# Ver COM-015 específicamente
print("\n🔍 Buscando COM-015:")
cursor.execute('SELECT sku, producto, categoria, descripcion, stock, precio_venta FROM inventario WHERE sku = "COM-015"')
row = cursor.fetchone()
if row:
    sku, prod, cat, desc, stock, precio = row
    print(f"  SKU: {sku}")
    print(f"  Producto: {prod}")
    print(f"  Categoría: {cat}")
    print(f"  Descripción: {desc}")
    print(f"  Stock: {stock}")
    print(f"  Precio: ${precio}")
else:
    print("  ❌ COM-015 no encontrado")

conn.close()
print("\n✅ Actualización completada")


