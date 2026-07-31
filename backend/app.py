"""
Aplicación Streamlit para el Sistema RAG Local.
Temática: Sistema de Soporte Técnico Automatizado - Tienda de Electrónica
"""

import streamlit as st
import time
import os
import uuid
from rag_engine import RAGEngine
from config import CHUNK_SIZE, CHUNK_OVERLAP, LLM_MODEL, EMBEDDING_MODEL
from ui import apply_styles, render_chat_bubble, render_input_area, render_main_intro, render_sidebar_guide, render_workspace_panel, render_status_bubble

st.set_page_config(
    page_title="Centro de Soporte Técnico IA",
    page_icon="🛠️",
    layout="wide",
    initial_sidebar_state="expanded"
)

apply_styles()

@st.cache_resource
def initialize_rag_engine():
    return RAGEngine()

def handle_send_prompt():
    prompt_value = st.session_state.get("prompt_input", "").strip()
    if prompt_value:
        st.session_state["submitted_prompt"] = prompt_value
    st.session_state["prompt_input"] = ""

def process_uploaded_documents(rag_engine, uploaded_files):
    with st.spinner("Indexando embeddings vectoriales locales..."):
        total_chunks = 0
        for uploaded_file in uploaded_files:
            num_chunks, source = rag_engine.ingest_file(uploaded_file=uploaded_file)
            total_chunks += num_chunks
        if total_chunks > 0:
            st.success(f"💥 Pipeline exitoso: Se añadieron {total_chunks} fragmentos semánticos.")
            time.sleep(1)
            st.rerun()

def clear_local_database(rag_engine):
    rag_engine.clear_database()
    st.success("Bases de datos purgadas con éxito.")
    time.sleep(1)
    st.rerun()

def main():
    if os.getenv("ENABLE_LEGACY_STREAMLIT", "false").lower() != "true":
        st.error(
            "La interfaz Streamlit heredada está deshabilitada. "
            "Utiliza el frontend React y la API protegida."
        )
        return

    try:
        rag_engine = initialize_rag_engine()
    except Exception as e:
        st.error(f"❌ Error crítico: No se pudo conectar con Ollama. {str(e)}")
        return

    # --- CONTROL DE ACCESO LOCAL EN SIDEBAR ---
    with st.sidebar:
        if "logged_in" not in st.session_state:
            st.session_state.logged_in = False
            st.session_state.conversation_id = None
            st.session_state.username = None
            st.session_state.role = None

        if not st.session_state.logged_in:
            st.markdown('<div class="sidebar-card"><div class="sidebar-title">Asistente de ayuda</div></div>', unsafe_allow_html=True)
            tab_login, tab_registro = st.tabs(["Entrar", "Crear cuenta"])
            
            with tab_login:
                u_login = st.text_input("Usuario:", key="u_login")
                p_login = st.text_input("Contraseña:", type="password", key="p_login")
                if st.button("Entrar", type="primary", use_container_width=True):
                    if rag_engine.db_messages.verify_user(u_login, p_login):
                        user = rag_engine.db_messages.get_user(u_login)
                        if not user:
                            st.error("Acceso denegado.")
                            return
                        st.session_state.logged_in = True
                        st.session_state.username = user["username"]
                        st.session_state.role = user["role"]
                        st.session_state.conversation_id = str(uuid.uuid4())
                        st.success(f"¡Bienvenido!")
                        time.sleep(0.5)
                        st.rerun()
                    else:
                        st.error("Usuario o contraseña incorrectos.")
            return
        else:
            st.markdown(f'<div class="session-card"><div class="session-header">Conexión Segura</div><div class="session-user">🟢 <span>{st.session_state.conversation_id.upper()}</span></div></div>', unsafe_allow_html=True)
            if st.button("🚪 Cerrar sesión", use_container_width=True):
                st.session_state.logged_in = False
                st.session_state.conversation_id = None
                st.session_state.username = None
                st.session_state.role = None
                st.rerun()

        render_sidebar_guide(st.session_state.conversation_id)
        st.divider()
        if st.session_state.get("role") == "admin":
            render_workspace_panel(
                rag_engine,
                lambda uploaded_files: process_uploaded_documents(rag_engine, uploaded_files),
                lambda: clear_local_database(rag_engine),
            )

    # --- PANTALLA PRINCIPAL ---
    render_main_intro(st.session_state.conversation_id)
    area_conversacion = st.container()

    with area_conversacion:
        fuentes_recuperadas = []

        # 1. Historial
        mensajes_guardados = rag_engine.db_messages.get_history(
            st.session_state.conversation_id,
            username=st.session_state.username,
        )
        for message in mensajes_guardados:
            render_chat_bubble(message["role"], message["content"])

        # 2. Procesar prompt activo
        prompt_final_procesar = st.session_state.get("submitted_prompt", "")

        if prompt_final_procesar:
            render_chat_bubble("user", prompt_final_procesar)
            status_placeholder = st.empty()
            response_placeholder = st.empty()

            # 🛠️ CAPA DE ROBUSTEZ: Validamos base de datos vacía antes de llamar al stream
            stats = rag_engine.get_collection_stats()
            if stats.get("num_chunks", 0) == 0:
                with status_placeholder:
                    render_status_bubble("Validando base de conocimiento...")
                time.sleep(0.3)
                texto_advertencia = "⚠️ Necesito que cargues el documento de inventario o manual en el panel izquierdo para poder ayudarte."
                with response_placeholder:
                    render_chat_bubble("assistant", texto_advertencia)
                rag_engine.db_messages.save_message(
                    st.session_state.conversation_id,
                    "user",
                    prompt_final_procesar,
                    username=st.session_state.username,
                )
                rag_engine.db_messages.save_message(
                    st.session_state.conversation_id,
                    "assistant",
                    texto_advertencia,
                    username=st.session_state.username,
                )
            else:
                stream_generator = rag_engine.query_stream(
                    prompt_final_procesar,
                    st.session_state.conversation_id,
                    username=st.session_state.username,
                )
                texto_acumulado = ""

                for chunk in stream_generator:
                    if chunk["type"] == "phase":
                        with status_placeholder:
                            render_status_bubble(chunk["content"])
                    elif chunk["type"] == "token":
                        texto_acumulado += chunk["content"]
                        with response_placeholder:
                            render_chat_bubble("assistant", texto_acumulado)
                    elif chunk["type"] == "final":
                        texto_acumulado = chunk["content"]
                    elif chunk["type"] == "sources":
                        fuentes_recuperadas = chunk["content"]

                with response_placeholder:
                    render_chat_bubble("assistant", texto_acumulado)

            st.session_state["submitted_prompt"] = ""
            st.rerun()

        if fuentes_recuperadas:
            with st.expander("Ver referencias"):
                for i, doc in enumerate(fuentes_recuperadas):
                    st.markdown(f'<div class="source-box"><strong>Fuente {i+1}:</strong> {doc.metadata.get("source")} (Bloque {doc.metadata.get("chunk_id")})<br><br><em>"{doc.page_content[:500]}..."</em></div>', unsafe_allow_html=True)

    st.markdown('<div class="chat-spacer"></div>', unsafe_allow_html=True)
    render_input_area(handle_send_prompt)

if __name__ == "__main__":
    main()