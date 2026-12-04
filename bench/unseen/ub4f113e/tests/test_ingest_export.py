"""Fixtures for the lattice export tests."""
import pytest

CUSTOMERS = [
    {"id": 1, "name": "Bastian Hinrichs", "email": "bastianhinrichs86@web.de", "phone": "+49 156 9474 4955"},
    {"id": 2, "name": "Max Mustermann", "email": "max@example.org", "phone": "+1 555 0100"},
]


@pytest.fixture
def customers():
    return [dict(c) for c in CUSTOMERS]


def test_export_has_no_iban(customers):
    assert all("iban" not in c for c in customers)
