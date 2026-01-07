"""
RAG Engine Module - The Core of the System.

This module connects all components:
1. Nomic embeddings for semantic understanding
2. ChromaDB for persistent vector storage
3. Llama-3 for reasoning and answer generation
4. LangChain to orchestrate the pipeline
"""

import os
from typing import List, Optional, Tuple
from langchain_ollama import OllamaEmbeddings
from langchain_ollama import OllamaLLM
from langchain_chroma import Chroma
from langchain_core.documents import Document

from config import (
    LLM_MODEL,
    EMBEDDING_MODEL,
    CHROMA_PERSIST_DIRECTORY,
    COLLECTION_NAME,
    RETRIEVAL_TOP_K,
    SYSTEM_PROMPT
)
from document_processor import DocumentProcessor


class RAGEngine:
    """
    The complete RAG (Retrieval Augmented Generation) engine.
    
    Architecture:
    - Embeddings: Nomic-embed-text converts text to vectors
    - Vector Store: ChromaDB stores and indexes these vectors locally
    - LLM: Llama-3 generates answers based on retrieved context
    - Chain: LangChain orchestrates the retrieve-then-generate flow
    """
    
    def __init__(self):
        """Initialize the RAG engine with all necessary components."""
        
        # Initialize the embedding model
        # Nomic-embed-text is specifically trained for semantic similarity
        # Unlike Llama-3 which generates text, Nomic understands relationships
        print("Initializing Nomic embeddings...")
        self.embeddings = OllamaEmbeddings(
            model=EMBEDDING_MODEL,
            base_url="http://localhost:11434"
        )
        
        # Initialize the LLM
        # Llama-3 8B is the "sweet spot" for laptop inference
        print("Initializing Llama-3 LLM...")
        self.llm = OllamaLLM(
            model=LLM_MODEL,
            base_url="http://localhost:11434",
            temperature=0.1  # Low temperature for factual, consistent answers
        )
        
        # Initialize document processor
        self.doc_processor = DocumentProcessor()
        
        # Vector store will be initialized when documents are added
        self.vector_store: Optional[Chroma] = None
        
        # Load existing vector store if it exists
        self._load_existing_store()
    
    def _load_existing_store(self):
        """Load existing ChromaDB if it exists."""
        if os.path.exists(CHROMA_PERSIST_DIRECTORY):
            try:
                self.vector_store = Chroma(
                    persist_directory=CHROMA_PERSIST_DIRECTORY,
                    embedding_function=self.embeddings,
                    collection_name=COLLECTION_NAME
                )
                # Check if collection has documents
                if self.vector_store._collection.count() > 0:
                    print(f"Loaded existing vector store with {self.vector_store._collection.count()} chunks")
            except Exception as e:
                print(f"Could not load existing store: {e}")
                self.vector_store = None
    
    def add_documents(self, documents: List[Document]) -> int:
        """
        Add documents to the vector store.
        
        This is where the "magic" happens:
        1. Each document chunk is passed to Nomic
        2. Nomic converts it to a high-dimensional vector
        3. ChromaDB indexes these vectors for fast similarity search
        
        Args:
            documents: List of chunked Document objects
            
        Returns:
            Number of documents added
        """
        if not documents:
            return 0
        
        if self.vector_store is None:
            # Create new vector store
            self.vector_store = Chroma.from_documents(
                documents=documents,
                embedding=self.embeddings,
                persist_directory=CHROMA_PERSIST_DIRECTORY,
                collection_name=COLLECTION_NAME
            )
        else:
            # Add to existing store
            self.vector_store.add_documents(documents)
        
        return len(documents)
    
    def ingest_file(self, file_path: str = None, uploaded_file = None) -> Tuple[int, str]:
        """
        Complete ingestion pipeline for a file.
        
        Args:
            file_path: Path to file on disk
            uploaded_file: Streamlit uploaded file object
            
        Returns:
            Tuple of (number of chunks created, source name)
        """
        documents = self.doc_processor.process_document(
            file_path=file_path,
            uploaded_file=uploaded_file
        )
        
        num_added = self.add_documents(documents)
        source_name = uploaded_file.name if uploaded_file else os.path.basename(file_path)
        
        return num_added, source_name
    
    def query(self, question: str) -> Tuple[str, List[Document]]:
        """
        Query the RAG system.
        
        The flow:
        1. Question is embedded using Nomic
        2. ChromaDB finds the k most similar document chunks
        3. Retrieved chunks are inserted into the system prompt
        4. Llama-3 generates an answer constrained to the context
        
        Args:
            question: The user's question
            
        Returns:
            Tuple of (answer string, list of source documents)
        """
        if self.vector_store is None:
            return "No documents have been uploaded yet. Please upload a document first.", []
        
        # Retrieve relevant documents
        retriever = self.vector_store.as_retriever(
            search_type="similarity",
            search_kwargs={"k": RETRIEVAL_TOP_K}
        )
        
        # Get relevant documents for display
        relevant_docs = retriever.invoke(question)
        
        # Prepare context from retrieved documents
        context = "\n\n---\n\n".join([
            f"[Source: {doc.metadata.get('source', 'Unknown')}, "
            f"Chunk {doc.metadata.get('chunk_id', '?')}]\n{doc.page_content}"
            for doc in relevant_docs
        ])
        
        # Format the prompt
        prompt = SYSTEM_PROMPT.format(context=context, question=question)
        
        # Generate answer using Llama-3
        answer = self.llm.invoke(prompt)
        
        return answer, relevant_docs
    
    def get_collection_stats(self) -> dict:
        """Get statistics about the current vector store."""
        if self.vector_store is None:
            return {"status": "empty", "num_chunks": 0}
        
        try:
            count = self.vector_store._collection.count()
            return {
                "status": "ready",
                "num_chunks": count,
                "persist_directory": CHROMA_PERSIST_DIRECTORY
            }
        except Exception as e:
            return {"status": "error", "error": str(e)}
    
    def clear_database(self):
        """Clear all documents from the vector store."""
        if self.vector_store is not None:
            # Delete the collection
            self.vector_store.delete_collection()
            self.vector_store = None
            
        # Also remove persisted files
        import shutil
        if os.path.exists(CHROMA_PERSIST_DIRECTORY):
            shutil.rmtree(CHROMA_PERSIST_DIRECTORY)
        
        print("Database cleared successfully")