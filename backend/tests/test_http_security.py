from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

from app.http_security import SecurityHeadersMiddleware, HEADERS, register_local_docs


def client(tmp_path):
    app = FastAPI(docs_url=None, redoc_url=None)
    app.add_middleware(CORSMiddleware, allow_origins=['http://localhost:5174'],
                       allow_credentials=True, allow_methods=['GET', 'POST', 'PUT'],
                       allow_headers=['Content-Type'])
    app.add_middleware(SecurityHeadersMiddleware)
    register_local_docs(app, tmp_path)

    @app.get('/api/example')
    def example():
        return {'ok': True}

    @app.get('/api/denied')
    def denied():
        raise HTTPException(403, 'Denied')

    return TestClient(app)


def test_headers_and_cors(tmp_path):
    r = client(tmp_path).get('/api/example', headers={'Origin': 'http://localhost:5174'})
    assert r.status_code == 200
    assert r.headers['access-control-allow-origin'] == 'http://localhost:5174'
    assert r.headers['access-control-allow-credentials'] == 'true'
    for name, value in HEADERS.items():
        assert r.headers[name] == value


def test_error_headers(tmp_path):
    c = client(tmp_path)
    for path, status in [('/api/denied', 403), ('/unknown', 404)]:
        r = c.get(path)
        assert r.status_code == status
        assert r.headers['cache-control'] == 'no-store'
        assert r.headers['x-content-type-options'] == 'nosniff'


def test_preflight(tmp_path):
    r = client(tmp_path).options('/api/example', headers={
        'Origin': 'http://localhost:5174', 'Access-Control-Request-Method': 'GET'})
    assert r.status_code == 200
    assert r.headers['access-control-allow-origin'] == 'http://localhost:5174'
    assert r.headers['x-frame-options'] == 'DENY'


def test_docs_no_external_assets(tmp_path):
    c = client(tmp_path)
    r = c.get('/docs')
    assert r.status_code == 200
    assert 'https://' not in r.text
    assert '/docs-assets/swagger-ui-bundle.js' in r.text
    assert '/docs-assets/init.js' in r.text
    assert "'unsafe-inline'" not in r.headers['content-security-policy']
    assert 'validatorUrl: null' in c.get('/docs-assets/init.js').text
    assert c.get('/openapi.json').status_code == 200
    assert c.get('/redoc').status_code == 404


def test_only_known_assets_served(tmp_path):
    (tmp_path / 'swagger-ui.css').write_text('body {}')
    (tmp_path / 'package.json').write_text('{}')
    c = client(tmp_path)
    assert c.get('/docs-assets/swagger-ui.css').status_code == 200
    assert c.get('/docs-assets/package.json').status_code == 404
    assert c.get('/docs-assets/swagger-ui-bundle.js').status_code == 503
