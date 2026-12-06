"""
Cabeceras de seguridad HTTP (OWASP A05 - Configuración de seguridad incorrecta).

- Content-Security-Policy (CSP): el navegador solo ejecuta scripts propios del
  sistema que lleven un "nonce" (número aleatorio distinto en cada respuesta).
  Si alguien lograra inyectar un <script> o un onclick="..." en la página
  (XSS), el navegador lo bloquea.
- Permissions-Policy: desactiva cámara, micrófono y ubicación, que el sistema
  no usa.
"""
import secrets

CDN_ICONOS = 'https://cdn.jsdelivr.net'
GOOGLE_FONTS_CSS = 'https://fonts.googleapis.com'
GOOGLE_FONTS_ARCHIVOS = 'https://fonts.gstatic.com'


class CabecerasSeguridadMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.csp_nonce = secrets.token_urlsafe(16)
        response = self.get_response(request)

        politica = '; '.join([
            "default-src 'self'",
            f"script-src 'self' 'nonce-{request.csp_nonce}'",
            f"style-src 'self' {CDN_ICONOS} {GOOGLE_FONTS_CSS}",
            f"font-src 'self' {CDN_ICONOS} {GOOGLE_FONTS_ARCHIVOS}",
            "img-src 'self' data:",
            "connect-src 'self'",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
        ])
        response.setdefault('Content-Security-Policy', politica)
        response.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
        return response


def csp_nonce(request):
    """Deja disponible {{ csp_nonce }} en todas las plantillas."""
    return {'csp_nonce': getattr(request, 'csp_nonce', '')}
