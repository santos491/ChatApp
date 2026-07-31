/**
 * Gestión segura del historial de chat en memoria (fix C-07).
 * No persiste conversaciones en localStorage; el backend es la fuente de verdad.
 */

/** Claves legacy que podían almacenar historial o tokens en texto plano. */
export const LEGACY_STORAGE_KEYS = ['customllm_chats', 'customllm_auth'];

/** Máximo de conversaciones mantenidas en memoria simultáneamente. */
export const MAX_CONVERSATIONS = 50;

/** Máximo de mensajes por conversación cargados en memoria. */
export const MAX_MESSAGES_PER_CONVERSATION = 200;

/** Elimina datos legacy de localStorage al iniciar o cerrar sesión. */
export function purgeLegacyChatStorage() {
  if (typeof localStorage === 'undefined') return;
  for (const key of LEGACY_STORAGE_KEYS) {
    try {
      localStorage.removeItem(key);
    } catch {
      // QuotaExceededError o modo privado estricto — ignorar.
    }
  }
}

/** Recorta la lista de conversaciones al límite configurado. */
export function capConversations(conversations) {
  if (!Array.isArray(conversations)) return [];
  return conversations.slice(0, MAX_CONVERSATIONS);
}

/** Conserva solo los mensajes más recientes dentro del límite de memoria. */
export function capMessages(messages) {
  if (!Array.isArray(messages)) return [];
  if (messages.length <= MAX_MESSAGES_PER_CONVERSATION) return messages;
  return messages.slice(-MAX_MESSAGES_PER_CONVERSATION);
}

/** Metadatos de conversación sin mensajes en memoria (carga diferida). */
export function toConversationStub(conv) {
  return {
    id: conv.id,
    title: conv.title || 'Chat',
    created_at: conv.created_at,
    updated_at: conv.updated_at,
    messages: [],
    messagesLoaded: false,
  };
}

/** Descarga mensajes de conversaciones inactivas para liberar memoria. */
export function unloadInactiveMessages(conversations, activeId) {
  return conversations.map((c) =>
    c.id === activeId
      ? c
      : { ...c, messages: [], messagesLoaded: false },
  );
}
