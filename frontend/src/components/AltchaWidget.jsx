import { useEffect, useRef } from 'react';

/**
 * Wrapper React para <altcha-widget>. El script oficial debe cargarse en index.html.
 * Emite el payload base64 vía onVerified cuando el usuario completa el reto PoW.
 */
export default function AltchaWidget({
  challengeUrl = '/api/altcha-challenge',
  auto = 'off',
  type = 'checkbox',
  onVerified,
  onExpire,
  onError,
  className = '',
}) {
  const hostRef = useRef(null);
  const widgetRef = useRef(null);
  const onVerifiedRef = useRef(onVerified);
  const onExpireRef = useRef(onExpire);
  const onErrorRef = useRef(onError);

  onVerifiedRef.current = onVerified;
  onExpireRef.current = onExpire;
  onErrorRef.current = onError;

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    let cancelled = false;
    let widget = null;

    const handleStateChange = (event) => {
      const { state, payload } = event.detail || {};
      if (state === 'verified') {
        onVerifiedRef.current?.(payload || '');
      } else if (state === 'expired') {
        onExpireRef.current?.();
      } else if (state === 'error') {
        onErrorRef.current?.();
      }
    };

    customElements.whenDefined('altcha-widget').then(() => {
      if (cancelled || !hostRef.current) return;

      widget = document.createElement('altcha-widget');
      // v3: "challenge" accepts a URL or inline JSON (replaces v2 challengeurl/challengejson)
      widget.setAttribute('challenge', challengeUrl);
      widget.setAttribute('auto', auto);
      widget.setAttribute('type', type);

      widget.addEventListener('statechange', handleStateChange);
      host.appendChild(widget);
      widgetRef.current = widget;
    }).catch(() => {
      onErrorRef.current?.();
    });

    return () => {
      cancelled = true;
      if (widget) {
        widget.removeEventListener('statechange', handleStateChange);
        widget.remove();
        widgetRef.current = null;
      }
    };
  }, [challengeUrl, auto, type]);

  return <div ref={hostRef} className={className} data-altcha-host />;
}

/** Reinicia el widget tras un envío exitoso (p. ej. chat). */
export function resetAltchaWidget(hostElement) {
  const widget = hostElement?.querySelector?.('altcha-widget')
    ?? hostElement?.closest?.('[data-altcha-host]')?.querySelector?.('altcha-widget');
  if (widget && typeof widget.reset === 'function') {
    widget.reset();
  }
}
