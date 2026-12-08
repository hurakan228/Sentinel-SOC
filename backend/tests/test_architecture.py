import pytest
from pydantic import ValidationError
from app.architecture import ZoneAssignment

@pytest.mark.parametrize('zone', ['external','edge','internal','data',None])
def test_zone_valid(zone):
    assert ZoneAssignment(zone=zone).zone == zone


def test_zone_invalid():
    with pytest.raises(ValidationError):
        ZoneAssignment(zone='internet')
