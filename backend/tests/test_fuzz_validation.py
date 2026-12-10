"""Generated input validation tests: isolated from operational data and accounts."""
from datetime import date
from string import ascii_letters, digits

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from hypothesis import given, settings, strategies as st
from pydantic import ValidationError

from app.auth import router as auth_router
from app.assets import AssetInput
from app.incidents import StepInput
from app.risks import RiskInput, score

# Include the actual auth router, without the production app or database lifecycle.
validation_app = FastAPI()
validation_app.include_router(auth_router)


def risk_payload(**changes):
    return dict(threat_id=1, likelihood=3, financial=2, operational=3,
                legal=2, reputational=1, safety=1, rationale='Test rationale',
                treatment='Test treatment', owner='Test Owner',
                review_date=date(2027, 1, 1)) | changes


@settings(max_examples=100, derandomize=True, database=None, deadline=None)
@given(prefix=st.text(alphabet=ascii_letters + digits + '_.-', max_size=30),
       invalid=st.sampled_from([' ', '/', '@', '!', ':', '\t']),
       suffix=st.text(alphabet=ascii_letters + digits + '_.-', max_size=30))
def test_fuzz_login_invalid_username(prefix, invalid, suffix):
    # Request validation must reject the payload before the real login handler.
    with TestClient(validation_app) as client:
        response = client.post('/api/auth/login',
                               json={'username': prefix + invalid + suffix, 'password': 'x'})
    assert response.status_code == 422
    assert any(e['loc'] == ['body', 'username'] for e in response.json()['detail'])


@settings(max_examples=100, derandomize=True, database=None, deadline=None)
@given(field=st.sampled_from(['likelihood', 'financial', 'operational', 'legal', 'reputational', 'safety']),
       invalid=st.one_of(st.integers(max_value=0), st.integers(min_value=6),
                         st.booleans(), st.text(max_size=20)))
def test_fuzz_risk_invalid_score(field, invalid):
    with pytest.raises(ValidationError):
        RiskInput.model_validate(risk_payload(**{field: invalid}))


@settings(max_examples=100, derandomize=True, database=None, deadline=None)
@given(likelihood=st.integers(1, 5), impacts=st.lists(st.integers(1, 5), min_size=5, max_size=5))
def test_fuzz_risk_valid_score(likelihood, impacts):
    fields = dict(zip(['financial', 'operational', 'legal', 'reputational', 'safety'], impacts))
    model = RiskInput.model_validate(risk_payload(likelihood=likelihood, **fields))
    assert score(model) == likelihood * max(impacts)
    assert 1 <= score(model) <= 25


@settings(max_examples=100, derandomize=True, database=None, deadline=None)
@given(name=st.text(alphabet=ascii_letters + digits, min_size=161, max_size=220))
def test_fuzz_asset_oversized_name(name):
    with pytest.raises(ValidationError) as exc:
        AssetInput(name=name, category='Hardware', detail='Test hardware',
                   owner='Test Owner', criticality='Low', impact='Test impact')
    assert any(e['loc'] == ('name',) for e in exc.value.errors())


@settings(max_examples=100, derandomize=True, database=None, deadline=None)
@given(step=st.one_of(st.integers(max_value=0), st.integers(min_value=7)))
def test_fuzz_incident_invalid_step(step):
    with pytest.raises(ValidationError) as exc:
        StepInput(step=step, note='Generated test note')
    assert any(e['loc'] == ('step',) for e in exc.value.errors())
