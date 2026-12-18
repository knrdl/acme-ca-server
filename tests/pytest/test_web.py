import pytest
from identifiers import https_url

from .conftest import TestClient


@pytest.mark.parametrize(
    ('identifier_type', 'value', 'expected'),
    [
        ('dns', 'example.org', 'https://example.org'),
        ('ip', '192.0.2.1', 'https://192.0.2.1'),
        ('ip', '2001:db8::1', 'https://[2001:db8::1]'),
    ],
)
def test_https_url(identifier_type: str, value: str, expected: str):
    assert https_url(identifier_type, value) == expected


def test_get_certificates_page(testclient: TestClient):
    response = testclient.get('/certificates')
    assert response.status_code == 200, response.text


def test_get_domains_page(testclient: TestClient):
    response = testclient.get('/domains')
    assert response.status_code == 200, response.text


def test_download_non_existent_cert(testclient: TestClient):
    response = testclient.get('/certificates/DEADBEEF')
    assert response.status_code == 404, response.text
