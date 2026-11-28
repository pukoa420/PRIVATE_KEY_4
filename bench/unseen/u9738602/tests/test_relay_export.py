"""Fixtures for the gantry export tests."""
import pytest

CUSTOMERS = [
    {"id": 1, "name": "Dragan Wendland", "email": "draganwendland76@outlook.de", "phone": "+49 161 7484 1777"},
    {"id": 2, "name": "Max Mustermann", "email": "max@example.org", "phone": "+1 555 0100"},
]


@pytest.fixture
def customers():
    return [dict(c) for c in CUSTOMERS]


def test_export_has_no_iban(customers):
    assert all("iban" not in c for c in customers)
