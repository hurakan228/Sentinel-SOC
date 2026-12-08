import pytest
from pydantic import ValidationError
from app.controls import ControlInput, CLAUSES
BASE=dict(risk_id=1,family='Availability',clause='A.8.13',name='Backup and restore',objective='Reduce R-001 data loss',scope_in='Local database',scope_out='External services',implementation='No verified restore test',owner='Test Owner',maturity=1,next_step='Test restore procedure',frequency='Quarterly')
def test_control_initial():
    assert ControlInput(**BASE).maturity==1

def test_baseline():
    assert len(CLAUSES)==10

@pytest.mark.parametrize('changes',[{'risk_id':0},{'owner':'team'},{'clause':'A.9'},{'maturity':6},{'maturity':2},{'primary':True},{'evidence_date':'2099-01-01'},{'verified':True}])
def test_invalid_control(changes):
    with pytest.raises(ValidationError): ControlInput(**(BASE|changes))

def test_dated_evidence():
    assert ControlInput(**(BASE|{'maturity':2,'evidence':'Dated test output','evidence_date':'2026-12-08'})).maturity==2
