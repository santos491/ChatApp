# 🦙 CustomLLM - Local RAG System

A fully private, local Retrieval-Augmented Generation (RAG) system that runs entirely on your machine. Chat with your documents using Llama-3, with zero cloud dependencies and complete data privacy.


## 🏗️ Architecture

```
┌─────────────┐
│  Documents  │
└──────┬──────┘
       │
       ▼
┌─────────────────────┐
│ Document Processor  │  (Intelligent chunking)
└──────┬──────────────┘
       │
       ▼
┌─────────────────────┐
│ Nomic Embeddings    │  (Semantic understanding)
└──────┬──────────────┘
       │
       ▼
┌─────────────────────┐
│   ChromaDB Store    │  (Vector storage)
└──────┬──────────────┘
       │
       ▼
┌─────────────────────┐
│    Llama-3 LLM      │  (Answer generation)
└─────────────────────┘
```

## 🚀 Quick Start

### Prerequisites

- Python 3.10+
- [Ollama](https://ollama.ai/) installed and running

### Installation

1. **Clone the repository**
```bash
git clone https://github.com/Zaharah/CustomLLM.git
cd local-rag-system
```

2. **Install dependencies**
```bash
pip install -r requirements.txt
```

3. **Pull required models**
```bash
ollama pull llama3.1
ollama pull nomic-embed-text
```

### Usage

1. **Start the application**
```bash
streamlit run app.py
```

2. **Upload documents** via the sidebar (PDF)

3. **Ask questions** about your documents in the chat interface

## 📁 Project Structure

```
local-rag-system/
│
├── app.py                  # Streamlit UI
├── rag_engine.py          # Core RAG orchestration
├── document_processor.py  # Document loading & chunking
├── config.py             # Configuration settings
└── chroma_db/            # Persistent vector storage (auto-created)
```

## ⚙️ Configuration

Edit `config.py` to customize

## 🧠 How It Works

1. **Document Ingestion**: Documents are loaded and split into semantic chunks with overlap
2. **Embedding**: Each chunk is converted to a vector using Nomic embeddings
3. **Storage**: Vectors are stored in ChromaDB for fast similarity search
4. **Retrieval**: Questions are embedded and matched against stored chunks
5. **Generation**: Llama-3 generates answers based on retrieved context

## 🔧 Troubleshooting

**"Failed to initialize RAG engine"**
- Ensure Ollama is running: `ollama serve`
- Verify models are pulled: `ollama list`

**Slow responses**
- Reduce `RETRIEVAL_TOP_K` in config.py
- Use a smaller model (though Llama-3.1 8B is already optimized for local use)

**Out of memory**
- Reduce `CHUNK_SIZE` to create smaller chunks
- Close other applications to free up RAM

## 📝 License

MIT License - feel free to use this project however you'd like!
