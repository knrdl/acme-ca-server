import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from identifiers import https_url
from jinja2 import Environment, FileSystemLoader

from .conftest import TestClient

template_engine = Environment(
    loader=FileSystemLoader(Path(__file__).resolve().parents[2] / 'app' / 'web' / 'templates'),
    enable_async=True,
    autoescape=True,
)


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


def test_certificate_log_template_renders_all_identifiers_without_types():
    now = datetime.now(timezone.utc)
    identifier_links = [
        {'identifier_type': identifier_type, 'value': value, 'url': https_url(identifier_type, value)}
        for identifier_type, value in [
            ('dns', '192.0.2.1'),
            ('dns', 'example.org'),
            ('ip', '192.0.2.1'),
            ('ip', '2001:db8::1'),
        ]
    ]
    cert = {
        'serial_number': 'ABCD',
        'not_valid_before': now,
        'not_valid_after': now + timedelta(days=30),
        'revoked_at': None,
        'is_valid': True,
        'lifetime': timedelta(days=30),
        'age': timedelta(days=1),
        'identifier_links': identifier_links,
    }

    rendered = asyncio.run(
        template_engine.get_template('cert-log.html').render_async(
            app_title='ACME CA',
            certs=[cert],
            certstatus='all',
            domainfilter='',
        )
    )

    assert '>example.org</a>' in rendered
    assert rendered.count('>192.0.2.1</a>') == 2
    assert '>2001:db8::1</a>' in rendered
    assert 'href="https://[2001:db8::1]"' in rendered
    assert '>dns:' not in rendered
    assert '>ip:' not in rendered


def test_get_domains_page(testclient: TestClient):
    response = testclient.get('/domains')
    assert response.status_code == 200, response.text


def test_domain_log_template_renders_all_identifiers_without_types():
    now = datetime.now(timezone.utc)
    domains = [
        {
            'identifier_type': identifier_type,
            'domain_name': value,
            'url': https_url(identifier_type, value),
            'first_requested_at': now,
            'expires_at': now + timedelta(days=30),
            'is_valid': True,
        }
        for identifier_type, value in [
            ('dns', '192.0.2.1'),
            ('dns', 'example.org'),
            ('ip', '192.0.2.1'),
            ('ip', '2001:db8::1'),
        ]
    ]

    rendered = asyncio.run(
        template_engine.get_template('domain-log.html').render_async(
            app_title='ACME CA',
            domains=domains,
            domainstatus='all',
            domainfilter='',
        )
    )

    assert '>example.org</a>' in rendered
    assert rendered.count('>192.0.2.1</a>') == 2
    assert '>2001:db8::1</a>' in rendered
    assert 'href="https://[2001:db8::1]"' in rendered
    assert '>dns:' not in rendered
    assert '>ip:' not in rendered


def test_download_non_existent_cert(testclient: TestClient):
    response = testclient.get('/certificates/DEADBEEF')
    assert response.status_code == 404, response.text
