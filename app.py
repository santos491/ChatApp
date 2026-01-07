"""
Streamlit Application for Local RAG System.

This provides a clean, user-friendly interface for:
1. Uploading documents (PDFs, TXT files)
2. Asking questions about the documents
3. Viewing retrieved sources and answers
"""

import streamlit as st
import time
from rag_engine import RAGEngine
from config import CHUNK_SIZE, CHUNK_OVERLAP, LLM_MODEL, EMBEDDING_MODEL

# Page configuration
st.set_page_config(
    page_title="Local RAG System",
    page_icon="🦙",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for better styling
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        color: #1E88E5;
        margin-bottom: 0.5rem;
    }
    .sub-header {
        font-size: 1.1rem;
        color: #666;
        margin-bottom: 2rem;
    }
    .source-box {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        margin-bottom: 0.5rem;
        border-left: 4px solid #1E88E5;
    }
    .stats-card {
        background-color: #e8f4f8;
        padding: 1rem;
        border-radius: 0.5rem;
        text-align: center;
    }
    .answer-box {
        background-color: #f8f9fa;
        padding: 1.5rem;
        border-radius: 0.5rem;
        border: 1px solid #dee2e6;
    }
</style>
""", unsafe_allow_html=True)


@st.cache_resource
def initialize_rag_engine():
    """Initialize the RAG engine (cached to avoid reloading)."""
    return RAGEngine()


def main():
    """Main application function."""
    
    # Header
    st.markdown('<p class="main-header">🦙 Private Local RAG System</p>', unsafe_allow_html=True)
    st.markdown(
        '<p class="sub-header">Chat with your documents using Llama-3 • 100% Private • No Internet Required</p>',
        unsafe_allow_html=True
    )
    
    # Initialize RAG engine
    try:
        rag_engine = initialize_rag_engine()
    except Exception as e:
        st.error(f"""
        **Failed to initialize RAG engine.**
        
        Make sure Ollama is running and you have pulled the required models:
        ```bash
        ollama pull llama3.1
        ollama pull nomic-embed-text
        ```
        
        Error: {str(e)}
        """)
        return
    
    # Sidebar for document management
    with st.sidebar:
        st.header("📄 Document Management")
        
        # File uploader
        uploaded_files = st.file_uploader(
            "Upload Documents",
            type=['pdf', 'txt'],
            accept_multiple_files=True,
            help="Upload PDF or TXT files to add to your knowledge base"
        )
        
        if uploaded_files:
            if st.button("📥 Process Documents", type="primary"):
                with st.spinner("Processing documents..."):
                    total_chunks = 0
                    for uploaded_file in uploaded_files:
                        try:
                            num_chunks, source = rag_engine.ingest_file(
                                uploaded_file=uploaded_file
                            )
                            total_chunks += num_chunks
                            st.success(f"✅ {source}: {num_chunks} chunks")
                        except Exception as e:
                            st.error(f"❌ {uploaded_file.name}: {str(e)}")
                    
                    if total_chunks > 0:
                        st.success(f"Total: {total_chunks} chunks added to knowledge base")
        
        st.divider()
        
        # Database statistics
        st.header("📊 Knowledge Base Stats")
        stats = rag_engine.get_collection_stats()
        
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Status", stats["status"].upper())
        with col2:
            st.metric("Chunks", stats.get("num_chunks", 0))
        
        st.divider()
        
        # Configuration display
        st.header("⚙️ Configuration")
        st.caption(f"**LLM:** {LLM_MODEL}")
        st.caption(f"**Embeddings:** {EMBEDDING_MODEL}")
        st.caption(f"**Chunk Size:** {CHUNK_SIZE}")
        st.caption(f"**Chunk Overlap:** {CHUNK_OVERLAP}")
        
        st.divider()
        
        # Clear database button
        if st.button("🗑️ Clear Knowledge Base", type="secondary"):
            rag_engine.clear_database()
            st.cache_resource.clear()
            st.success("Knowledge base cleared!")
            st.rerun()
    
    # Main chat interface
    st.header("💬 Ask Your Documents")
    
    # Initialize chat history
    if "messages" not in st.session_state:
        st.session_state.messages = []
    
    # Display chat history
    for message in st.session_state.messages:
        with st.chat_message(message["role"]):
            st.markdown(message["content"])
            if "sources" in message and message["sources"]:
                with st.expander("📚 View Sources"):
                    for i, source in enumerate(message["sources"]):
                        st.markdown(f"""
                        <div class="source-box">
                            <strong>Source {i+1}:</strong> {source['metadata'].get('source', 'Unknown')} 
                            (Chunk {source['metadata'].get('chunk_id', '?')})
                            <br><br>
                            <em>{source['content'][:500]}{'...' if len(source['content']) > 500 else ''}</em>
                        </div>
                        """, unsafe_allow_html=True)
    
    # Chat input
    if prompt := st.chat_input("Ask a question about your documents..."):
        # Add user message to chat history
        st.session_state.messages.append({"role": "user", "content": prompt})
        
        # Display user message
        with st.chat_message("user"):
            st.markdown(prompt)
        
        # Generate response
        with st.chat_message("assistant"):
            with st.spinner("Thinking..."):
                start_time = time.time()
                answer, sources = rag_engine.query(prompt)
                elapsed_time = time.time() - start_time
            
            st.markdown(answer)
            st.caption(f"⏱️ Response generated in {elapsed_time:.2f} seconds")
            
            # Show sources
            if sources:
                with st.expander("📚 View Sources"):
                    for i, doc in enumerate(sources):
                        st.markdown(f"""
                        <div class="source-box">
                            <strong>Source {i+1}:</strong> {doc.metadata.get('source', 'Unknown')} 
                            (Chunk {doc.metadata.get('chunk_id', '?')})
                            <br><br>
                            <em>{doc.page_content[:500]}{'...' if len(doc.page_content) > 500 else ''}</em>
                        </div>
                        """, unsafe_allow_html=True)
        
        # Add assistant message to chat history
        st.session_state.messages.append({
            "role": "assistant",
            "content": answer,
            "sources": [
                {"content": doc.page_content, "metadata": doc.metadata}
                for doc in sources
            ]
        })
    
    # Example questions section
    if stats.get("num_chunks", 0) > 0 and len(st.session_state.messages) == 0:
        st.markdown("---")
        st.subheader("💡 Example Questions")
        st.markdown("""
        Try asking questions like:
        - "What are the main concepts discussed in this document?"
        - "Can you explain [specific topic] from the text?"
        - "What does the document say about [specific term]?"
        - "Summarize the key points from [section/page]."
        """)


if __name__ == "__main__":
    main()