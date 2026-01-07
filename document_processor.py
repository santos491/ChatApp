"""
Document Processing Module for Local RAG System.

This module handles the ingestion and intelligent chunking of documents.
The key insight here is that we don't just split text arbitrarily - we use
RecursiveCharacterTextSplitter to respect semantic boundaries.
"""

import os
from typing import List
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_core.documents import Document
from pypdf import PdfReader
from docx import Document as DocxDocument

from config import CHUNK_SIZE, CHUNK_OVERLAP


class DocumentProcessor:
    """
    Handles document loading and intelligent chunking.
    
    The chunking strategy is critical for RAG quality:
    - Too large chunks: Retrieval becomes imprecise, context gets diluted
    - Too small chunks: Loses important context, fragments meaning
    - No overlap: Risk cutting sentences mid-thought where answers lie
    """
    
    def __init__(
        self,
        chunk_size: int = CHUNK_SIZE,
        chunk_overlap: int = CHUNK_OVERLAP
    ):
        """
        Initialize the document processor.
        
        Args:
            chunk_size: Target size for each chunk in characters
            chunk_overlap: Number of overlapping characters between chunks
        """
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        
        # RecursiveCharacterTextSplitter tries to split on natural boundaries
        # It attempts splits in this order: paragraphs, sentences, words, characters
        self.text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=chunk_size,
            chunk_overlap=chunk_overlap,
            length_function=len,
            separators=["\n\n", "\n", ". ", " ", ""]  # Priority order for splitting
        )
    
    def load_pdf(self, file_path: str) -> str:
        """
        Extract text from a PDF file.
        
        Args:
            file_path: Path to the PDF file
            
        Returns:
            Extracted text as a single string
        """
        reader = PdfReader(file_path)
        text = ""
        for page_num, page in enumerate(reader.pages):
            page_text = page.extract_text()
            if page_text:
                # Add page markers for citation purposes
                text += f"\n[Page {page_num + 1}]\n{page_text}"
        return text
    
    def load_docx(self, file_path: str) -> str:
        """
        Extract text from a DOCX file.
        
        Args:
            file_path: Path to the DOCX file
            
        Returns:
            Extracted text as a single string
        """
        doc = DocxDocument(file_path)
        text = ""
        for para in doc.paragraphs:
            text += para.text + "\n"
        return text
    
    def load_txt(self, file_path: str) -> str:
        """
        Load text from a plain text file.
        
        Args:
            file_path: Path to the text file
            
        Returns:
            File contents as a string
        """
        with open(file_path, 'r', encoding='utf-8') as f:
            return f.read()
    
    def load_document(self, file_path: str) -> str:
        """
        Load a document based on its file extension.
        
        Args:
            file_path: Path to the document
            
        Returns:
            Extracted text content
            
        Raises:
            ValueError: If file type is not supported
        """
        ext = os.path.splitext(file_path)[1].lower()
        
        if ext == '.pdf':
            return self.load_pdf(file_path)
        elif ext == '.docx':
            return self.load_docx(file_path)
        elif ext == '.txt':
            return self.load_txt(file_path)
        else:
            raise ValueError(f"Unsupported file type: {ext}")
    
    def load_from_uploaded_file(self, uploaded_file) -> str:
        """
        Load document from a Streamlit uploaded file object.
        
        Args:
            uploaded_file: Streamlit UploadedFile object
            
        Returns:
            Extracted text content
        """
        file_ext = os.path.splitext(uploaded_file.name)[1].lower()
        
        if file_ext == '.pdf':
            reader = PdfReader(uploaded_file)
            text = ""
            for page_num, page in enumerate(reader.pages):
                page_text = page.extract_text()
                if page_text:
                    text += f"\n[Page {page_num + 1}]\n{page_text}"
            return text
        elif file_ext == '.txt':
            return uploaded_file.read().decode('utf-8')
        else:
            raise ValueError(f"Unsupported file type: {file_ext}")
    
    def chunk_text(self, text: str, source: str = "uploaded_document") -> List[Document]:
        """
        Split text into semantically meaningful chunks.
        
        This is where the "researcher's approach" comes in:
        - We don't just arbitrarily split at character counts
        - RecursiveCharacterTextSplitter tries paragraph boundaries first
        - Overlap ensures context flows between chunks
        
        Args:
            text: The full document text
            source: Source identifier for metadata
            
        Returns:
            List of Document objects with text and metadata
        """
        # Create documents with metadata for citation
        chunks = self.text_splitter.split_text(text)
        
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
    
    def process_document(
        self, 
        file_path: str = None, 
        uploaded_file = None,
        source_name: str = None
    ) -> List[Document]:
        """
        Complete pipeline: load and chunk a document.
        
        Args:
            file_path: Path to document file (optional)
            uploaded_file: Streamlit uploaded file (optional)
            source_name: Custom name for the source
            
        Returns:
            List of chunked Document objects
        """
        if uploaded_file is not None:
            text = self.load_from_uploaded_file(uploaded_file)
            source = source_name or uploaded_file.name
        elif file_path is not None:
            text = self.load_document(file_path)
            source = source_name or os.path.basename(file_path)
        else:
            raise ValueError("Either file_path or uploaded_file must be provided")
        
        return self.chunk_text(text, source)