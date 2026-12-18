import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from identifiers import https_url
from jinja2 import Environment, FileSystemLoader


@pytest.mark.parametrize('template_name', ['cert-expired-info', 'cert-expires-warning'])
def test_certificate_mail_templates_render_all_identifiers_without_types(template_name: str):
    template_engine = Environment(
        loader=FileSystemLoader(Path(__file__).resolve().parents[2] / 'app' / 'mail' / 'templates'),
        enable_async=True,
        autoescape=True,
    )
    identifiers = [
        {'identifier_type': identifier_type, 'value': value, 'url': https_url(identifier_type, value)}
        for identifier_type, value in [
            ('dns', '192.0.2.1'),
            ('dns', 'example.org'),
            ('ip', '192.0.2.1'),
            ('ip', '2001:db8::1'),
        ]
    ]
    expires_at = datetime.now(timezone.utc) + timedelta(days=2)
    rendered = asyncio.run(
        template_engine.get_template(f'{template_name}/body.html').render_async(
            app_title='ACME CA',
            expires_at=expires_at,
            expires_in_days=2,
            identifiers=identifiers,
        )
    )

    assert '>example.org</a>' in rendered
    assert rendered.count('>192.0.2.1</a>') == 2
    assert '>2001:db8::1</a>' in rendered
    assert 'href="https://[2001:db8::1]"' in rendered
    assert '>dns:' not in rendered
    assert '>ip:' not in rendered
