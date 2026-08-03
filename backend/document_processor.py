"""
Módulo de Procesamiento de Documentos para el Sistema RAG Local.
Soporta lectura de PDF, TXT y planillas de Excel (.xlsx / .xls).
"""

import os
import logging
from typing import List
import pandas as pd
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_core.documents import Document
from pypdf import PdfReader
from docx import Document as DocxDocument

from config import CHUNK_SIZE, CHUNK_OVERLAP
from security import detect_prompt_injection, format_public_inventory_record


logger = logging.getLogger(__name__)


class DocumentProcessor:
    """Controla la carga de archivos y su fragmentación inteligente."""
    
    def __init__(self, chunk_size: int = CHUNK_SIZE, chunk_overlap: int = CHUNK_OVERLAP):
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        
        self.text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=chunk_size,
            chunk_overlap=chunk_overlap,
            length_function=len,
            separators=["\n\n", "\n", ". ", " ", ""]
        )
    
    def load_pdf(self, file_path: str) -> str:
        reader = PdfReader(file_path)
        text = ""
        for page_num, page in enumerate(reader.pages):
            page_text = page.extract_text()
            if page_text:
                text += f"\n[Página {page_num + 1}]\n{page_text}"
        return text
    
    def load_docx(self, file_path: str) -> str:
        doc = DocxDocument(file_path)
        text = ""
        for para in doc.paragraphs:
            text += para.text + "\n"
        return text
    
    def load_txt(self, file_path: str) -> str:
        with open(file_path, 'r', encoding='utf-8') as f:
            return f.read()

    def _normalize_value(self, value):
        if pd.isna(value):
            return ''
        return str(value)

    def load_excel_rows(self, file_io_or_path) -> list:
        """Lee un Excel y devuelve un listado de filas con texto y JSON estructurado."""
        try:
            df = pd.read_excel(file_io_or_path)
            df = df.dropna(how='all').fillna('')

            rows = []
            for idx, row in df.iterrows():
                row_json = {col: self._normalize_value(val) for col, val in row.items() if str(val).strip() != ""}
                # SEG-AI-01: solo campos públicos en indexación RAG (sin P.Compra ni ubicación).
                public_line = format_public_inventory_record(row_json)
                row_text = public_line or f"[Registro Inventario Fila {idx + 1}]"
                rows.append({"row_text": row_text, "row_json": row_json})
            return rows
        except Exception as e:
            raise ValueError(f"Error al procesar el archivo Excel: {str(e)}")

    def load_excel(self, file_io_or_path) -> str:
        """
        Lee un archivo Excel y convierte cada fila en texto explícito y estructurado
        para evitar confusiones o alucinaciones de columnas cruzadas.
        """
        rows = self.load_excel_rows(file_io_or_path)
        return "\n\n".join([row["row_text"] for row in rows])
    
    def load_document(self, file_path: str) -> str:
        ext = os.path.splitext(file_path)[1].lower()
        
        if ext == '.pdf':
            return self.load_pdf(file_path)
        elif ext == '.docx':
            return self.load_docx(file_path)
        elif ext == '.txt':
            return self.load_txt(file_path)
        elif ext in ['.xlsx', '.xls']:
            return self.load_excel(file_path)
        else:
            raise ValueError(f"Formato de archivo no soportado por el sistema: {ext}")
    
    def load_from_uploaded_file(self, uploaded_file) -> str:
        file_ext = os.path.splitext(uploaded_file.name)[1].lower()
        
        if file_ext == '.pdf':
            reader = PdfReader(uploaded_file)
            text = ""
            for page_num, page in enumerate(reader.pages):
                page_text = page.extract_text()
                if page_text:
                    text += f"\n[Página {page_num + 1}]\n{page_text}"
            return text
        elif file_ext == '.txt':
            return uploaded_file.read().decode('utf-8')
        elif file_ext in ['.xlsx', '.xls']:
            return self.load_excel(uploaded_file)
        else:
            raise ValueError(f"Formato de archivo no soportado en la carga web: {file_ext}")
    
    def chunk_text(self, text: str, source: str = "documento_subido") -> List[Document]:
        chunks = self.text_splitter.split_text(text)

        for i, chunk in enumerate(chunks):
            blocked, pattern = detect_prompt_injection(chunk)
            if blocked:
                logger.warning(
                    "Documento rechazado por instrucciones no confiables "
                    "(source=%s, chunk=%s, pattern=%s)",
                    os.path.basename(str(source)),
                    i,
                    pattern,
                )
                raise ValueError(
                    "El documento contiene instrucciones no permitidas y no fue indexado."
                )

        documents = []
        for i, chunk in enumerate(chunks):
            doc = Document(
                page_content=chunk,
                metadata={
                    "source": source,
                    "chunk_id": i,
                    "total_chunks": len(chunks)
                }
            )
            documents.append(doc)
        return documents
    
    def process_document(self, file_path: str = None, uploaded_file = None, source_name: str = None) -> List[Document]:
        if uploaded_file is not None:
            text = self.load_from_uploaded_file(uploaded_file)
            source = source_name or uploaded_file.name
        elif file_path is not None:
            text = self.load_document(file_path)
            source = source_name or os.path.basename(file_path)
        else:
            raise ValueError("Falta información: Se debe proporcionar 'file_path' o 'uploaded_file'.")
        
        return self.chunk_text(text, source)