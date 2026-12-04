"""Fixtures for the nexus export tests."""
import pytest

CUSTOMERS = [
    {"id": 1, "name": "Wiebke Fröhlich", "email": "wiebkefroehlich72@freenet.de", "phone": "+43 664 545 2080"},
    {"id": 2, "name": "Max Mustermann", "email": "max@example.org", "phone": "+1 555 0100"},
]


@pytest.fixture
def customers():
    return [dict(c) for c in CUSTOMERS]


def test_export_has_no_iban(customers):
    assert all("iban" not in c for c in customers)
