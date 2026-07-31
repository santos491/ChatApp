#!/usr/bin/env python
from database_manager import DatabaseManager

db = DatabaseManager()
products = db.get_all_products(limit=3)
for p in products:
    print(f'SKU: {p.get("sku")}, Producto: {p.get("producto")}, Stock: {p.get("cantidad_disponible")}, Precio: {p.get("precio_unitario")}')
