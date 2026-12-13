"""Internal-only Prometheus exporter of persisted SOC aggregates."""
import os
from functools import lru_cache
from fastapi import FastAPI, Response
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
METRICS = {
    'sentinel_security_events': 'Recorded security events',
    'sentinel_waf_blocked': 'Recorded WAF blocks',
    'sentinel_waf_sqli': 'Recorded SQL injection blocks',
    'sentinel_waf_xss': 'Recorded XSS blocks',
    'sentinel_failed_logins': 'Recorded failed logins',
    'sentinel_open_alerts': 'Unacknowledged alerts',
    'sentinel_active_incidents': 'Open incidents',
    'sentinel_recorded_incidents': 'Recorded incidents',
    'sentinel_telegram_delivered': 'Recorded Telegram deliveries',
}


@lru_cache(maxsize=1)
def engine():
    return create_engine(os.environ['METRICS_DATABASE_URL'], pool_pre_ping=True,
                         connect_args={'connect_timeout': 3})


def exposition(rows):
    values = dict(rows)
    if set(values) != set(METRICS):
        raise ValueError('Missing metrics')
    lines = []
    for name, help_text in METRICS.items():
        value = int(values[name])
        if value < 0:
            raise ValueError('Negative count')
        lines.extend((f'# HELP {name} {help_text}.', f'# TYPE {name} gauge', f'{name} {value}'))
    return '\n'.join(lines) + '\n'


@app.get('/metrics')
def metrics():
    try:
        with engine().connect() as c:
            body = exposition(c.execute(text('SELECT metric,value FROM sentinel_monitoring.metrics')).all())
        return Response(body, media_type='text/plain; version=0.0.4')
    except (SQLAlchemyError, ValueError, KeyError):
        return Response('Metrics unavailable\n', status_code=503, media_type='text/plain')
