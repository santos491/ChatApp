import pandas as pd
import os

try:
    # Leer el Excel desde Downloads
    file_path = r'C:\Users\Fluxi\Downloads\Libro1.xlsx'
    
    if not os.path.exists(file_path):
        print(f"❌ Archivo no encontrado: {file_path}")
        exit(1)
    
    # Ver todas las hojas
    excel_file = pd.ExcelFile(file_path)
    print("📋 Hojas disponibles:")
    for sheet in excel_file.sheet_names:
        print(f"  - {sheet}")
    
    # Leer la primera hoja
    df = pd.read_excel(file_path, sheet_name=0)
    
    print(f"\n📊 Estructura del Excel:")
    print(f"  Filas: {len(df)}")
    print(f"  Columnas: {len(df.columns)}")
    
    print(f"\n📝 Nombres de columnas:")
    for i, col in enumerate(df.columns, 1):
        print(f"  {i}. {col}")
    
    print(f"\n📈 Primeras 5 filas:")
    print(df.head(5).to_string())
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()
