import pytest
from pydantic import ValidationError
from app.incidents import STEPS, next_step, IncidentInput, StepInput

def test_steps():
    assert STEPS == ('Detect','Declare','Contain','Eradicate','Recover','Learn')
    assert [next_step(i) for i in range(7)] == [1,2,3,4,5,6,None]

def test_distinct_lead_responder():
    with pytest.raises(ValidationError):
        IncidentInput(alert_id=1,lead='Same person',responder='same person',communicator='Other person',scenario='Password guessing exercise')

def test_valid_incident():
    assert IncidentInput(alert_id=1,lead='Lead name',responder='Responder name',communicator='Communicator name',scenario='Password guessing exercise').alert_id==1

@pytest.mark.parametrize('step,note',[(0,'A valid action record'),(7,'A valid action record'),(1,'short')])
def test_invalid_step(step,note):
    with pytest.raises(ValidationError): StepInput(step=step,note=note)
