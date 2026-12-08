import pytest
from pydantic import ValidationError
from app.risks import RiskInput, score, band, enrich
BASE=dict(threat_id=1,likelihood=4,financial=2,operational=4,legal=3,reputational=2,safety=1,rationale='Estimated project impact',treatment='Test database recovery',owner='Test Owner',review_date='2026-12-10')
def test_maximum_impact():
    assert score(RiskInput(**BASE))==16

def test_residual_not_reduced():
    result=enrich(BASE)
    assert result['inherent']==result['residual']==16

@pytest.mark.parametrize('n,expected',[(4,'Low'),(5,'Medium'),(9,'Medium'),(10,'High'),(16,'High'),(17,'Critical'),(25,'Critical')])
def test_bands(n,expected):
    assert band(n)==expected

@pytest.mark.parametrize('change',[{'likelihood':6},{'safety':0},{'owner':'team'},{'threat_id':0},{'residual':1}])
def test_invalid_risk(change):
    with pytest.raises(ValidationError): RiskInput(**(BASE|change))
