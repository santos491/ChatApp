const PLACEHOLDER_KEY_PATTERN = /^replace-with-/i;

/** Site keys de prueba oficiales de Cloudflare (solo válidas en desarrollo). */
const TURNSTILE_TEST_SITE_KEYS = new Set([
  '1x00000000000000000000AA',
  '2x00000000000000000000AB',
  '3x00000000000000000000FF',
]);

/** Site key pública de Cloudflare Turnstile (Vite: VITE_TURNSTILE_SITE_KEY). */
export const TURNSTILE_SITE_KEY = (import.meta.env.VITE_TURNSTILE_SITE_KEY || '').trim();

/** True cuando Turnstile está configurado con una site key real de producción. */
export const isTurnstileConfigured = () => {
  if (!TURNSTILE_SITE_KEY || PLACEHOLDER_KEY_PATTERN.test(TURNSTILE_SITE_KEY)) {
    return false;
  }
  if (TURNSTILE_TEST_SITE_KEYS.has(TURNSTILE_SITE_KEY)) {
    return false;
  }
  return true;
};
