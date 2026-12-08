import pytest
from pydantic import ValidationError
from app.threats import ThreatInput

BASE = dict(asset_id=1,name='Database destruction',technique='T1485',actor='Unauthorized insider',weakness='Restore process not verified',consequence='Security records become unavailable',mitigation='Restrict writes and test restore',owner='Test Owner',cia='Availability')

def test_valid_threat():
    assert ThreatInput(**BASE).technique == 'T1485'

@pytest.mark.parametrize('change',[{'asset_id':0},{'technique':'T0000'},{'owner':'team'},{'cia':'Other'},{'weakness':' '},{'unexpected':True}])
def test_invalid_threat(change):
    with pytest.raises(ValidationError):
        ThreatInput(**(BASE|change))
