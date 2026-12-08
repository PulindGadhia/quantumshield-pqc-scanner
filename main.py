"""QuantumShield local application. Serve the dashboard and API from one origin."""
from contextlib import asynccontextmanager
import hmac
import os

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from sqlalchemy import text

import config
from db import init_db, engine
import scan
import dashboard
import artifacts
from quantum_validator import POLICY_VERSION


@asynccontextmanager
async def lifespan(app):
    if os.getenv('RAILWAY_ENVIRONMENT_ID') and not config.API_KEY:
        raise RuntimeError('Set QUANTUMSHIELD_API_KEY in Railway service variables before deployment')
    init_db()
    yield


app = FastAPI(title='QuantumShield', description='Evidence-based TLS inventory and PQC migration assessment', version=POLICY_VERSION, lifespan=lifespan)
railway_domain = os.getenv('RAILWAY_PUBLIC_DOMAIN')
allowed_hosts = [host.strip() for host in os.getenv(
    'QUANTUMSHIELD_ALLOWED_HOSTS', 'localhost,127.0.0.1,::1,testserver'
).split(',') if host.strip()]
if os.getenv('RAILWAY_ENVIRONMENT_ID'):
    allowed_hosts.append('healthcheck.railway.app')
if railway_domain:
    allowed_hosts.append(railway_domain)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)


@app.middleware('http')
async def security(request: Request, call_next):
    if request.url.path.startswith('/api/'):
        if config.API_KEY and not hmac.compare_digest(request.headers.get('x-api-key', '').encode(), config.API_KEY.encode()):
            return JSONResponse({'detail': 'A valid API key is required'}, status_code=401)
        origin = request.headers.get('origin')
        allowed_origin = f'{request.url.scheme}://{request.url.netloc}'
        if railway_domain and request.url.netloc == railway_domain:
            allowed_origin = f'https://{railway_domain}'
        if origin and origin != allowed_origin:
            return JSONResponse({'detail': 'Cross-origin API requests are disabled'}, status_code=403)
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    if request.url.path == '/' or request.url.path.startswith('/static/'):
        response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    if request.url.path.startswith('/api/'):
        response.headers['Cache-Control'] = 'no-store'
    return response


app.include_router(scan.router, prefix='/api/scan', tags=['Scanner'])
app.include_router(dashboard.router, prefix='/api/dashboard', tags=['Dashboard'])
app.include_router(artifacts.router, prefix='/api', tags=['Artifacts'])
app.mount('/static', StaticFiles(directory=config.ROOT / 'static'), name='static')


@app.get('/', include_in_schema=False)
def root():
    return FileResponse(config.ROOT / 'index.html')


@app.get('/health')
def health():
    with engine.connect() as connection:
        connection.execute(text('SELECT 1'))
    return {'status': 'ok', 'version': POLICY_VERSION, 'api_key_required': bool(config.API_KEY),
            'private_targets_enabled': config.ALLOW_PRIVATE_TARGETS}


if __name__ == '__main__':
    import uvicorn
    uvicorn.run('main:app', host='127.0.0.1', port=8000)
