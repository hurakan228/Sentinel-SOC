"""Deliver incident metadata to an explicitly configured private Telegram chat."""
import logging
import os
import re
import time
from uuid import uuid4

import httpx
from sqlalchemy import create_engine, text

logger = logging.getLogger(__name__)


def init_delivery(engine):
    with engine.begin() as c:
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_telegram_state (
          singleton BOOLEAN PRIMARY KEY CHECK(singleton), started_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_telegram_deliveries (
          incident_id BIGINT PRIMARY KEY REFERENCES soc_incidents(id), attempts INTEGER NOT NULL DEFAULT 0,
          next_attempt TIMESTAMPTZ NOT NULL DEFAULT now(), sent_at TIMESTAMPTZ, message_id BIGINT)'''))
        first = c.execute(text('INSERT INTO soc_telegram_state(singleton) VALUES(true) ON CONFLICT DO NOTHING RETURNING singleton')).first()
        if first:
            c.execute(text('''INSERT INTO soc_telegram_deliveries(incident_id)
              SELECT id FROM soc_incidents WHERE closed_at IS NULL ON CONFLICT DO NOTHING'''))


def message_for(row):
    return (f"SENTINEL SOC | SECURITY INCIDENT\nIncident: INC-{row['incident_id']:03d}\n"
            f"Alert: AL-{row['alert_id']:03d}\nSeverity: {row['severity']}\n"
            f"Rule: {row['rule_id']} | {row['title']}\n"
            f"Detected: {row['detected_at']}\nReview the case in Sentinel SOC. A rule match is not proof of compromise.")


def send_message(client, token, chat_id, message):
    # Never log the request URL, which contains the bot credential.
    try:
        response = client.post(f'https://api.telegram.org/bot{token}/sendMessage',
                               json={'chat_id': chat_id, 'text': message})
        if response.status_code != 200:
            return None
        body = response.json()
        if body.get('ok') is True and isinstance(body['result']['message_id'], int):
            return body['result']['message_id']
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


def process_one(engine, client, token, chat_id):
    with engine.begin() as c:
        c.execute(text('''INSERT INTO soc_telegram_deliveries(incident_id)
          SELECT i.id FROM soc_incidents i CROSS JOIN soc_telegram_state s
          WHERE i.created_at >= s.started_at ON CONFLICT DO NOTHING'''))
        row = c.execute(text('''SELECT d.incident_id,d.attempts,i.alert_id,a.title,a.rule_id,a.severity,a.detected_at
          FROM soc_telegram_deliveries d JOIN soc_incidents i ON i.id=d.incident_id
          JOIN soc_alerts a ON a.id=i.alert_id WHERE d.sent_at IS NULL AND d.next_attempt <= now()
          ORDER BY d.incident_id LIMIT 1 FOR UPDATE OF d SKIP LOCKED''')).mappings().first()
        if row is None:
            return False
        incident_id = row['incident_id']
        message_id = send_message(client, token, chat_id, message_for(row))
        if message_id is None:
            delay = min(300, 30 * 2 ** min(row['attempts'], 4))
            c.execute(text('''UPDATE soc_telegram_deliveries SET attempts=attempts+1,
              next_attempt=now()+make_interval(secs => :delay) WHERE incident_id=:id'''),
                      dict(id=incident_id, delay=delay))
            logger.warning('Telegram delivery failed for INC-%03d; retry scheduled', incident_id)
        else:
            c.execute(text('''UPDATE soc_telegram_deliveries SET attempts=attempts+1,
              sent_at=now(),message_id=:mid WHERE incident_id=:id'''), dict(id=incident_id, mid=message_id))
            c.execute(text('''INSERT INTO soc_audit(id,actor,event,source_ip,result,request_id)
              VALUES(:id,'notification-worker',:event,'internal','success',:rid)'''),
                      dict(id=uuid4(), event=f'telegram_sent:{incident_id}', rid=uuid4()))
            logger.info('Telegram delivered INC-%03d', incident_id)
        return True


def main():
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(message)s')
    for name in ('httpx', 'httpcore'):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    token = os.environ.get('TELEGRAM_BOT_TOKEN', '')
    chat_id = os.environ.get('TELEGRAM_CHAT_ID', '')
    if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', token) or not re.fullmatch(r'[1-9][0-9]*', chat_id):
        logger.error('Telegram credentials missing or invalid; run scripts/setup-telegram.ps1')
        return 2
    engine = create_engine(os.environ['DATABASE_URL'], pool_pre_ping=True)
    initialized = False
    with httpx.Client(timeout=10, trust_env=False) as client:
        while True:
            try:
                if not initialized:
                    init_delivery(engine)
                    initialized = True
                    logger.info('Telegram incident worker ready')
                worked = process_one(engine, client, token, int(chat_id))
                time.sleep(1 if worked else 5)
            except Exception as exc:
                logger.error('Notification worker error (%s); retrying', type(exc).__name__)
                time.sleep(10)


if __name__ == '__main__':
    raise SystemExit(main())
