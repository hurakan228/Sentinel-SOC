from datetime import datetime, timedelta, timezone
from uuid import UUID
import pytest
from app.audit_archive import fingerprint, compare


def event():
    return dict(id=UUID(int=1), occurred_at=datetime(2026, 12, 8, tzinfo=timezone.utc), actor='test', event='login_success', source_ip='local', result='success', request_id=UUID(int=2))


def archived(r):
    return dict(r, sha256=fingerprint(r))


def test_timezone_canonical():
    r = event()
    assert fingerprint(r) == fingerprint(dict(r, occurred_at=r['occurred_at'].astimezone(timezone(timedelta(hours=5)))))


def test_naive_timestamp_rejected():
    with pytest.raises(ValueError):
        fingerprint(dict(event(), occurred_at=datetime(2026, 12, 8)))


@pytest.mark.parametrize('field,value', [('actor','other'),('event','logout'),('result','denied'),('source_ip','different'),('request_id',UUID(int=3)),('id',UUID(int=4)),('occurred_at',datetime(2026,12,9,tzinfo=timezone.utc))])
def test_changed_field(field,value):
    r=event()
    assert fingerprint(r) != fingerprint(dict(r, **{field:value}))


def test_match():
    r=event()
    assert compare([r],[archived(r)]) == dict(source_rows=1,archive_rows=1,missing_from_archive=0,archive_only=0,changed=0,invalid_hashes=0)


def test_missing_and_removed():
    r=event()
    assert compare([r],[])['missing_from_archive']==1
    assert compare([],[archived(r)])['archive_only']==1


def test_modified_source():
    r=event()
    assert compare([dict(r, result='denied')],[archived(r)])['changed']==1


def test_modified_archive():
    r=event()
    result=compare([r],[dict(archived(r),actor='changed')])
    assert result['changed']==1 and result['invalid_hashes']==1
