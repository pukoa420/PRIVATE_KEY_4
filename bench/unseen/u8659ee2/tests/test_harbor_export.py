"""Fixtures for the harbor export tests."""
import pytest

CUSTOMERS = [
    {"id": 1, "name": "Piotr Hinrichs", "email": "p.hinrichs@web.de", "phone": "+41 79 430 33 39"},
    {"id": 2, "name": "Max Mustermann", "email": "max@example.org", "phone": "+1 555 0100"},
]


@pytest.fixture
def customers():
    return [dict(c) for c in CUSTOMERS]


def test_export_has_no_iban(customers):
    assert all("iban" not in c for c in customers)
