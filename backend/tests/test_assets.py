import pytest
from pydantic import ValidationError
from app.assets import AssetInput

BASE = dict(name='Local PostgreSQL',category='Data stores',detail='PostgreSQL 16 in Docker',owner='Named Person',criticality='Critical',impact='Loss of investigation records')

def test_valid_asset():
    assert AssetInput(**BASE).owner == 'Named Person'

@pytest.mark.parametrize('change',[{'owner':'team'},{'criticality':'Extreme'},{'category':'Invalid'},{'gap':'Restore untested'},{'name':'  '}])
def test_reject_invalid(change):
    with pytest.raises(ValidationError):
        AssetInput(**{**BASE,**change})
