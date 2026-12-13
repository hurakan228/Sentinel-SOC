import pytest
from app.metrics_exporter import METRICS, exposition


def test_metrics_are_real_values_and_gauges():
    rows = [(name, i) for i, name in enumerate(METRICS)]
    body = exposition(rows)
    for name, count in rows:
        assert f'# TYPE {name} gauge\n{name} {count}\n' in body


def test_missing_data_is_not_reported_as_zero():
    with pytest.raises(ValueError):
        exposition([])


def test_negative_count_rejected():
    with pytest.raises(ValueError):
        exposition([(name, -1) for name in METRICS])
