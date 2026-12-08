from pathlib import Path

from fastapi import FastAPI, HTTPException
from starlette.datastructures import MutableHeaders
from starlette.responses import FileResponse, HTMLResponse, Response

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)
HEADERS = {
    'Content-Security-Policy': CSP,
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Cross-Origin-Embedder-Policy': 'require-corp',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
}


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message['type'] == 'http.response.start':
                headers = MutableHeaders(scope=message)
                for name, value in HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


DOCS_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel SOC API</title>
<link rel="stylesheet" href="/docs-assets/swagger-ui.css">
</head>
<body>
<div id="swagger-ui"></div>
<script src="/docs-assets/swagger-ui-bundle.js"></script>
<script src="/docs-assets/init.js"></script>
</body>
</html>'''
DOCS_INIT = '''SwaggerUIBundle({
  url: "/openapi.json",
  dom_id: "#swagger-ui",
  deepLinking: true,
  validatorUrl: null,
  layout: "BaseLayout",
  presets: [SwaggerUIBundle.presets.apis]
});'''
ASSET_TYPES = {
    'swagger-ui.css': 'text/css',
    'swagger-ui-bundle.js': 'application/javascript',
}


def register_local_docs(app: FastAPI, assets_dir: Path = Path('/app/swagger-dist')):
    @app.get('/docs', include_in_schema=False)
    def docs():
        return HTMLResponse(DOCS_HTML)

    @app.get('/docs-assets/{name}', include_in_schema=False)
    def docs_asset(name: str):
        if name == 'init.js':
            return Response(DOCS_INIT, media_type='application/javascript')
        if name not in ASSET_TYPES:
            raise HTTPException(404, 'Asset not found')
        asset = assets_dir / name
        if not asset.is_file():
            raise HTTPException(503, 'Swagger assets not installed')
        return FileResponse(asset, media_type=ASSET_TYPES[name])
