import pytest
from fastapi import HTTPException
from app.engineering import Card,validate_card

def card(**kw):
    return Card(**dict(title='Check access',owner='Test Owner',lane='Platform / Security',epic='Defined',criterion='Review signed record',**kw))
def test_board_backlog():
    assert card().status=='Backlog'
def test_wip():
    with pytest.raises(HTTPException): validate_card(card(status='Doing'),2)
def test_wip_allowed():
    validate_card(card(status='Doing'),1)
def test_done_needs_evidence():
    with pytest.raises(HTTPException): validate_card(card(status='Done'),0)
def test_done_with_evidence():
    validate_card(card(status='Done',evidence='Verified review record'),0)
