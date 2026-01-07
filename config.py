"""
Configuration settings for the Local RAG System.
Modify these values to experiment with different parameters.
"""

# Ollama Model Configuration
LLM_MODEL = "llama3.1"  # The reasoning model
EMBEDDING_MODEL = "nomic-embed-text"  # The embedding model for semantic search

# Chunking Configuration
# These are critical parameters that affect retrieval quality
CHUNK_SIZE = 1000  # Characters per chunk - balances context vs specificity
CHUNK_OVERLAP = 200  # Overlap between chunks - preserves context at boundaries

# ChromaDB Configuration
CHROMA_PERSIST_DIRECTORY = "./chroma_db"
COLLECTION_NAME = "local_documents"

# Retrieval Configuration
RETRIEVAL_TOP_K = 4  # Number of relevant chunks to retrieve

# System Prompt - The "Soul" of the RAG system
# 2. If the context doesn't contain enough information to answer, say "I don't have enough information in the provided documents to answer this question."
# 3. Be concise but thorough.
SYSTEM_PROMPT = """You are a precise and helpful assistant for question-answering tasks. 
Your role is to act as a research assistant, not a creative writer.

INSTRUCTIONS:
1. Use ONLY the retrieved context below to answer the question.
2. Always cite which part of the context your answer comes from.
3. If the question asks for specific details (like error codes, definitions, or procedures), quote the relevant text directly.

RETRIEVED CONTEXT:
{context}

QUESTION: {question}

ANSWER:"""