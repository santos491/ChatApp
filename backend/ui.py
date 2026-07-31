"""Componentes visuales optimizados para la interfaz Streamlit - Edición Minimalista Dark."""

import html
import streamlit as st

APP_STYLE = """
<style>
    /* Ajustes de Layout Global de Streamlit para dar espacio */
    [data-testid="stAppViewBlockContainer"] {
        padding-top: 2rem !important;
        padding-bottom: 8rem !important;
        max-width: 54rem !important; /* Estrecha el canal de chat para que no se estire feo */
        margin: 0 auto;
    }

    /* Estilos globales en Modo Oscuro Limpio */
    .stApp {
        background: #0f172a; /* Azul grisáceo profundo (Slate 900) más moderno y limpio */
        color: #f1f5f9; 
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    
    /* Barra lateral izquierda fija - Dark Estilizada */
    section[data-testid="stSidebar"] {
        background: #0b0f19 !important; 
        border-right: 1px solid #1e293b;
        width: 22rem !important;
        min-width: 22rem !important;
        max-width: 22rem !important;
    }
    section[data-testid="stSidebar"] .stMarkdown, section[data-testid="stSidebar"] p {
        color: #94a3b8 !important; 
    }
    section[data-testid="stSidebar"] h1, section[data-testid="stSidebar"] h2, section[data-testid="stSidebar"] h3 {
        color: #f1f5f9 !important;
    }
    section[data-testid="stSidebar"] > div {
        width: 22rem !important;
        min-width: 22rem !important;
        max-width: 22rem !important;
    }

    /* Contenedor superior de bienvenida plano */
    .hero-card {
        border-bottom: 1px solid #1e293b;
        padding-bottom: 1rem;
        margin-bottom: 1.5rem;
    }
    .hero-name {
        font-size: 1.5rem;
        font-weight: 700;
        color: #38bdf8; /* Azul cielo tecnológico */
    }
    .hero-subname {
        color: #94a3b8;
        font-size: 0.85rem;
    }

    /* Panel de control de infraestructura más plano y compacto */
    .control-panel {
        background: #0b0f19;
        padding: 0.8rem;
        border-radius: 8px;
        border: 1px solid #1e293b;
        margin-bottom: 1rem;
    }
    .panel-card {
        background-color: #141b2d; 
        border: 1px solid #1e293b;
        border-radius: 6px;
        padding: 0.6rem;
    }

    /* Referencias del RAG minimalistas */
    .source-box {
        background-color: #141b2d !important;
        border-left: 3px solid #38bdf8 !important;
        padding: 0.7rem;
        border-radius: 6px;
        margin-bottom: 0.5rem;
        font-size: 0.85rem;
        color: #cbd5e1 !important;
        border-top: 1px solid #1e293b;
        border-right: 1px solid #1e293b;
        border-bottom: 1px solid #1e293b;
    }

    /* BARRA INFERIOR DE CHAT TOTALMENTE FIJADA AL FONDO ABSOLUTO */
    .chat-composer {
        position: fixed !important;
        left: 22rem !important; /* Alineado exacto con tu sidebar de 22rem */
        right: 0rem !important;
        bottom: 0rem !important;
        background: #0b0f19 !important; /* Color sólido idéntico al fondo para tapar texto de atrás */
        border-top: 1px solid #1e293b !important;
        padding: 0.8rem 2rem !important;
        z-index: 999999 !important; /* Prioridad máxima sobre cualquier burbuja */
        box-shadow: 0 -4px 12px rgba(0,0,0,0.4); /* Sombra sutil hacia arriba para dar profundidad */
    }
    
    .input-shell {
        display: flex;
        align-items: center;
        width: 100%;
        max-width: 54rem;
        margin: 0 auto;
        gap: 0.5rem;
    }

    /* Tarjetas de pasos en la barra lateral */
    .sidebar-card {
        background: #141b2d;
        border: 1px solid #1e293b;
        border-radius: 8px;
        padding: 0.8rem;
        margin-bottom: 0.6rem;
    }
    .sidebar-title {
        font-size: 0.9rem;
        font-weight: 700;
        color: #f1f5f9;
    }
    .sidebar-step {
        margin-top: 0.5rem;
        color: #94a3b8;
        font-size: 0.82rem;
    }
    .step-header {
        font-weight: 700;
        color: #38bdf8;
    }

    .session-card {
        background: #141b2d;
        border: 1px solid #1e293b;
        border-radius: 8px;
        padding: 0.6rem 0.8rem;
        margin-bottom: 0.5rem;
    }
    .session-header {
        font-size: 0.75rem;
        color: #64748b;
        font-weight: 700;
    }
    .session-user {
        font-size: 0.95rem;
        font-weight: 600;
        color: #f1f5f9;
    }

    /* Burbujas de chat compactas y con bordes limpios */
    .chat-row {
        display: flex;
        width: 100%;
        margin: 0.3rem 0;
    }
    .chat-row.user {
        justify-content: flex-end;
    }
    .chat-row.assistant {
        justify-content: flex-start;
    }
    .chat-bubble {
        max-width: 75%;
        padding: 0.5rem 0.8rem;
        font-size: 0.9rem;
        line-height: 1.35;
        border-radius: 10px;
    }
    .chat-user {
        background: #1e3a8a !important; /* Azul rey elegante para el usuario */
        color: #f1f5f9 !important;
        border-bottom-right-radius: 2px !important;
    }
    .chat-assistant {
        background: #1e293b !important; /* Gris Slate intermedio para el asistente */
        color: #f1f5f9 !important;
        border-bottom-left-radius: 2px !important;
    }

    /* Inputs nativos limpios */
    div[data-testid="stTextInput"] input {
        background: #1e293b !important;
        color: #f1f5f9 !important;
        border: 1px solid #334155 !important;
        border-radius: 6px !important;
        min-height: 38px !important;
        font-size: 0.9rem !important;
    }
    
    @keyframes pulse-recording {
        0% { background-color: #ef4444; }
        50% { background-color: #b91c1c; }
        100% { background-color: #ef4444; }
    }
    .btn-escuchando {
        animation: pulse-recording 1.2s infinite !important;
        color: white !important;
    }
    
    .chat-spacer {
        height: 100px;
    }
</style>
"""

def apply_styles():
    st.markdown(APP_STYLE, unsafe_allow_html=True)

def render_main_intro(conversation_id: str):
    st.markdown('<div class="hero-card">', unsafe_allow_html=True)
    st.markdown('<div class="hero-name">🛠️ Centro de Soporte IA</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="hero-subname">Línea de soporte asignada al operador: <b>{conversation_id}</b></div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)

def render_sidebar_guide(conversation_id: str):
    st.markdown('<div class="sidebar-card">', unsafe_allow_html=True)
    st.markdown('<div class="sidebar-title">Guía de Uso Rápido</div>', unsafe_allow_html=True)
    st.markdown('<div class="sidebar-step"><span class="step-header">Paso 1:</span> Cargar archivos Excel, PDF o TXT.</div>', unsafe_allow_html=True)
    st.markdown('<div class="sidebar-step"><span class="step-header">Paso 2:</span> Escriba su consulta o use la voz.</div>', unsafe_allow_html=True)
    st.markdown('<div class="sidebar-step"><span class="step-header">Paso 3:</span> Revise la respuesta y sus fuentes.</div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)

def render_workspace_panel(rag_engine, on_process_documents, on_clear_database):
    st.markdown('<div class="control-panel">', unsafe_allow_html=True)
    col_upload, col_stats = st.columns([1, 1])

    with col_upload:
        st.markdown('<div class="panel-card">', unsafe_allow_html=True)
        st.markdown('<p style="font-weight: 700; margin-bottom: 0.2rem; color: #f1f5f9; font-size:0.8rem;">📥 Cargar Manuales</p>', unsafe_allow_html=True)
        uploaded_files = st.file_uploader(
            "Cargar archivos",
            type=['pdf', 'txt', 'xlsx', 'xls'],
            accept_multiple_files=True,
            label_visibility="collapsed",
        )
        if uploaded_files:
            if st.button("Procesar", type="primary", use_container_width=True):
                on_process_documents(uploaded_files)
        st.markdown('</div>', unsafe_allow_html=True)

    with col_stats:
        st.markdown('<div class="panel-card">', unsafe_allow_html=True)
        st.markdown('<p style="font-weight: 700; margin-bottom: 0.2rem; color: #f1f5f9; font-size:0.8rem;">🗑️ Purgar Datos</p>', unsafe_allow_html=True)
        st.caption("Limpiar base local.")
        if st.button("Purgar ahora", type="secondary", use_container_width=True):
            on_clear_database()
        st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)

def render_input_area(on_send_prompt):
    """Dibuja la barra compositora fija envolviendo los elementos nativos de Streamlit."""
    # Envolvemos todo en un contenedor nativo al que le aplicamos la clase CSS fija
    with st.container():
        st.markdown('<div class="chat-composer"><div class="input-shell">', unsafe_allow_html=True)

        col_prompt, col_voice, col_send = st.columns([7.5, 1.2, 0.8])
        
        with col_prompt:
            st.text_input(
                "Consulta",
                key="prompt_input",
                placeholder="Escribe un mensaje aquí...",
                label_visibility="collapsed",
            )
            
        with col_voice:
            st.components.v1.html(
                """
                <button id="btn-microfono" onclick="iniciarVoz()" style="background-color: #1e293b; color: #f1f5f9; border: 1px solid #334155; padding: 8px 10px; border-radius: 6px; font-weight: 600; font-size: 0.85rem; cursor: pointer; width: 100%; height: 38px; display: flex; align-items: center; justify-content: center; transition: all 0.2s ease;">
                    🎤 Voz
                </button>

                <script>
                var recognition;
                if ('webkitSpeechRecognition' in window || 'SpeechRecognition' in window) {
                    recognition = new (window.SpeechRecognition || window.webkitSpeechRecognition)();
                    recognition.lang = 'es-MX';
                    recognition.interimResults = false;

                    recognition.onresult = function(event) {
                        var texto = event.results[0][0].transcript;
                        var inputNativo = window.parent.document.querySelector('input[placeholder="Escribe un mensaje aquí..."]');
                        if (inputNativo) {
                            var valueSetter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
                            valueSetter.call(inputNativo, texto);
                            inputNativo.dispatchEvent(new Event('input', { bubbles: true }));
                            inputNativo.dispatchEvent(new Event('change', { bubbles: true }));
                            
                            setTimeout(function() {
                                var botones = window.parent.document.querySelectorAll('button');
                                for (var i = 0; i < botones.length; i++) {
                                    if (botones[i].innerText && botones[i].innerText.includes("➤")) {
                                        botones[i].click();
                                        break;
                                    }
                                }
                            }, 200);
                        }
                    };
                    
                    recognition.onend = function() {
                        var btn = document.getElementById("btn-microfono");
                        btn.classList.remove("btn-escuchando");
                        btn.innerHTML = "🎤 Voz";
                        btn.style.backgroundColor = "#1e293b";
                        
                        var inputNativo = window.parent.document.querySelector('input[placeholder="Escribe un mensaje aquí..."]');
                        if (inputNativo && inputNativo.placeholder.includes("Escuchando")) {
                            inputNativo.placeholder = "Escribe un mensaje aquí...";
                        }
                    };
                }

                function iniciarVoz() {
                    if (recognition) {
                        var btn = document.getElementById("btn-microfono");
                        btn.classList.add("btn-escuchando");
                        btn.innerHTML = "🛑 Grabando";
                        
                        var inputNativo = window.parent.document.querySelector('input[placeholder="Escribe un mensaje aquí..."]');
                        if (inputNativo) inputNativo.placeholder = "🎙️ Escuchando... Hable ahora.";
                        
                        recognition.start();
                    } else {
                        alert("Tu navegador no soporta reconocimiento de voz.");
                    }
                }
                </script>
                """,
                height=40,
            )
            
        with col_send:
            st.button("➤", type="primary", use_container_width=True, on_click=on_send_prompt)
            
        st.markdown('</div></div>', unsafe_allow_html=True)

def render_chat_bubble(role: str, content: str):
    safe_content = html.escape(content).replace("\n", "<br>")
    row_class = "user" if role == "user" else "assistant"
    bubble_class = "chat-user" if role == "user" else "chat-assistant"
    st.markdown(
        f'<div class="chat-row {row_class}"><div class="chat-bubble {bubble_class}"><div class="bubble-text">{safe_content}</div></div></div>',
        unsafe_allow_html=True,
    )

def render_status_bubble(content: str):
    safe_content = html.escape(content).replace("\n", "<br>")
    st.markdown(
        f'<div class="chat-row assistant"><div class="chat-bubble chat-assistant" style="font-style: italic; color: #94a3b8; background-color: #0f172a !important; border: 1px dashed #1e293b; box-shadow: none;"><div class="bubble-text">⚙️ {safe_content}</div></div></div>',
        unsafe_allow_html=True,
    )