import asyncio
import json
import os
import shutil
import subprocess
from collections.abc import Generator
from pathlib import Path

import jwcrypto.jwk
import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope='session')
def testclient() -> Generator[TestClient, None, None]:
    os.environ['ca_encryption_key'] = 'M8L6RSYPiHHr6GogXmkQIs7gVia_K5fDDJiNK7zUt0k='
    os.environ['external_url'] = 'http://localhost:8000/'
    os.environ['acme_mail_required'] = 'False'
    os.environ['WEB_ENABLE_PUBLIC_LOG'] = 'True'

    ca_dir = Path(__file__).parent / 'import-ca'
    os.environ['ca_import_dir'] = str(ca_dir)
    shutil.rmtree(ca_dir, ignore_errors=True)
    ca_dir.mkdir()
    subprocess.call(['openssl', 'genrsa', '-out', ca_dir / 'ca.key', '4096'])
    subprocess.call(['openssl', 'req', '-new', '-x509', '-nodes', '-days', '3650', '-subj', '/C=DE/O=Demo', '-key', ca_dir / 'ca.key', '-out', ca_dir / 'ca.pem'])

    async def noop():
        pass

    import main

    # cronjobs are disabled because they would keep the test run going even if all tests are done
    main.ca.cronjob.start = noop
    main.acme.start_cronjobs = noop

    with TestClient(main.app) as tc:
        yield tc


@pytest.fixture(scope='session')
def directory(testclient: TestClient) -> dict[str, str]:
    return testclient.get('/acme/directory').json()


@pytest.fixture
def account_jwk() -> jwcrypto.jwk.JWK:
    jwk_key = jwcrypto.jwk.JWK.generate(kty='EC', crv='P-256')

    return jwk_key


@pytest.fixture
def signed_request(testclient: TestClient, account_jwk: jwcrypto.jwk.JWK, directory):
    class SignedRequest:
        @property
        def account_jwk(self):
            return account_jwk

        @property
        def nonce(self):
            return testclient.head(directory['newNonce']).headers['Replay-Nonce']

        def __call__(
            self,
            url: str,
            nonce: str,
            payload: dict | str,
            account_url: str | None = None,
            key: jwcrypto.jwk.JWK | None = None,
            alg: str = 'ES256',
        ):
            signing_key = key if key is not None else account_jwk
            jws = jwcrypto.jws.JWS('' if payload == '' else json.dumps(payload))
            protected = {'alg': alg, 'nonce': nonce, 'url': url}
            if account_url is None:
                protected['jwk'] = signing_key.export_public(as_dict=True)
            else:
                protected['kid'] = account_url

            jws.add_signature(signing_key, protected=protected)

            return testclient.post(url, content=jws.serialize(), headers={'Content-Type': 'application/jose+json'})

    return SignedRequest()


@pytest.fixture
def allowed_ip_subnets():
    from ipaddress import ip_network

    import config

    original = config.settings.acme.target_ip_subnets
    config.settings.acme.target_ip_subnets = frozenset({ip_network('192.0.2.0/24'), ip_network('2001:db8::/32')})
    try:
        yield
    finally:
        config.settings.acme.target_ip_subnets = original


@pytest.fixture(scope='session')
def db():
    import asyncpg

    class DbConnector:
        @staticmethod
        def fetch_row(*args):
            import config

            async def do():
                connection = await asyncpg.connect(str(config.settings.db_dsn))
                stored_row = await connection.fetchrow(*args)
                await connection.close()
                return stored_row

            return asyncio.run(do())

    return DbConnector()
