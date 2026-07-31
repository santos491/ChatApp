import { apiUrl } from './apiClient';

/**
 * Consume POST /api/chat/stream (SSE) y devuelve callbacks por tipo de evento.
 * Mantiene la conexión activa para evitar timeout 524 de Cloudflare Tunnel.
 */
export async function consumeChatStream(body, { signal, onPhase, onToken, onFinal, onSources } = {}) {
  const res = await fetch(apiUrl('/chat/stream'), {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  });

  if (!res.ok) {
    let detail = '';
    try {
      const payload = await res.json();
      detail = payload.detail || payload.message || '';
    } catch {
      detail = '';
    }
    const err = new Error(typeof detail === 'string' ? detail : 'Chat stream failed');
    err.status = res.status;
    throw err;
  }

  const reader = res.body?.getReader();
  if (!reader) {
    throw new Error('Streaming no soportado en este navegador.');
  }

  const decoder = new TextDecoder();
  let buffer = '';

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;

    buffer += decoder.decode(value, { stream: true });
    const events = buffer.split('\n\n');
    buffer = events.pop() || '';

    for (const raw of events) {
      const line = raw.trim();
      if (!line.startsWith('data:')) continue;
      let chunk;
      try {
        chunk = JSON.parse(line.slice(5).trim());
      } catch {
        continue;
      }

      if (chunk.type === 'phase' && onPhase) onPhase(chunk.content);
      if (chunk.type === 'token' && onToken) onToken(chunk.content || '');
      if (chunk.type === 'final' && onFinal) onFinal(chunk.content || '');
      if (chunk.type === 'sources' && onSources) onSources(chunk.content || []);
      if (chunk.type === 'error') {
        const err = new Error(chunk.content || 'Error en el stream de chat.');
        err.status = 500;
        throw err;
      }
    }
  }
}
