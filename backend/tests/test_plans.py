import pytest
from pydantic import ValidationError
from app.plans import Plan, Task, KPI, Measurement

def task(): return dict(task='Review access',tool='Sentinel',owner='Test Owner',due='2026-12-10',exit_criterion='All accounts reviewed')
def test_plan():
    assert Plan(control_id=1,target_level=3,design='Document review',tasks=[task()],operation='Review monthly').target_level==3

def test_empty_tasks():
    with pytest.raises(ValidationError): Plan(control_id=1,target_level=3,design='Document review',tasks=[],operation='Review monthly')

def test_bad_level():
    with pytest.raises(ValidationError): Plan(control_id=1,target_level=6,design='Document review',tasks=[task()],operation='Review monthly')

def test_empty_evidence():
    with pytest.raises(ValidationError): Measurement(value=10,evidence='')

def test_nonfinite():
    with pytest.raises(ValidationError): Measurement(value=float('nan'),evidence='Observed output')
