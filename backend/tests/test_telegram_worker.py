import httpx
from app.telegram_worker import message_for, send_message


def test_message_only_incident_metadata():
    row = dict(incident_id=2, alert_id=53, severity='High', rule_id='W-001',
               title='WAF blocked SQL injection', detected_at='2026-12-13 19:37:37 UTC', actor='private', payload='secret')
    msg = message_for(row)
    assert 'INC-002' in msg and 'AL-053' in msg and 'High' in msg
    assert 'private' not in msg and 'secret' not in msg


def test_success():
    def handler(request):
        assert request.url.host == 'api.telegram.org'
        assert request.method == 'POST'
        assert b'"chat_id":123' in request.content
        return httpx.Response(200, json={'ok': True, 'result': {'message_id': 42}})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert send_message(client, 'example', 123, 'test') == 42


def test_rate_limit():
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(429))) as client:
        assert send_message(client, 'example', 123, 'test') is None


def test_network_failure():
    def handler(request):
        raise httpx.ConnectError('offline', request=request)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert send_message(client, 'example', 123, 'test') is None
