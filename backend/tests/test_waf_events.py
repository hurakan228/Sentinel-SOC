import json
from app.waf_events import parse_block


def fixture(tag='attack-sqli', code=403, interrupted=True):
    return json.dumps({'transaction': {'unique_id': 'test-transaction-1', 'client_ip': '172.31.0.3',
        'is_interrupted': interrupted, 'response': {'http_code': code},
        'request': {'uri': '/not-copied'}, 'messages': [{'details': {'tags': [tag]}}]}})


def test_blocked_sqli():
    event = parse_block(fixture())
    assert event['event'] == 'waf_blocked:sqli'
    assert event['actor'] == 'waf:172.31.0.3'
    assert event['id'] == parse_block(fixture())['id']
    assert 'uri' not in event


def test_only_interrupted_403():
    assert parse_block(fixture(code=200)) is None
    assert parse_block(fixture(interrupted=False)) is None
    assert parse_block('invalid') is None


def test_categories():
    assert parse_block(fixture('attack-xss'))['event'] == 'waf_blocked:xss'
    assert parse_block(fixture('other'))['event'] == 'waf_blocked:other'
