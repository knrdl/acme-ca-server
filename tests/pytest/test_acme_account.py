import re
from email.utils import parseaddr

import jwcrypto.jwk
import pytest

_mail_address = 'mailto:dummy@example.com'


def test_should_return_error_for_non_existing_accounts(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'onlyReturnExisting': True})

    assert response.status_code == 400
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json()['type'] == 'urn:ietf:params:acme:error:accountDoesNotExist'


def test_should_accept_and_lowercase_uppercase_contact(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': ['MAILTO:USER@EXAMPLE.COM']})

    assert response.status_code == 201, response.json()
    assert response.json()['contact'] == ['mailto:user@example.com']

    account_url = response.headers['Location']
    response = signed_request(account_url, response.headers['Replay-Nonce'], {'contact': ['mailto:User.Name+Tag@Example.ORG']}, account_url)

    assert response.status_code == 200, response.json()
    assert response.json()['contact'] == ['mailto:user.name+tag@example.org']


@pytest.mark.parametrize(
    'contact',
    [
        'mailto:user@example.com (Name)',
        'mailto:user@example.com\nBcc: victim@example.com',
        'mailto:user@example.com\r\nX-Injected: 1',
        'mailto:user name@example.com',
        'mailto:user@@example.com',
        'mailto:.user@example.com',
        'mailto:user..name@example.com',
        'mailto:user@example..com',
        'mailto:user@-example.com',
        'mailto:user@example-.com',
        'mailto:user@',
        'mailto:user@.local',
        'mailto:user@example.com.',
        'mailto:user@exam_ple.com',
        'mailto:foo@example.com<bar@example.com>',
        'tel:1234',
    ],
)
def test_should_not_accept_malformed_or_non_mailto_contacts(signed_request, directory, contact):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [contact]})

    assert response.status_code == 422
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json()['type'] == 'urn:ietf:params:acme:error:malformed'


@pytest.mark.parametrize(
    'contact',
    [
        'mailto:user@exam_ple.com',
        'mailto:user!tag@example.com',
    ],
)
def test_should_reject_contact_when_parseaddr_accepts_but_mail_regex_rejects(signed_request, directory, contact):
    from acme.account.router import MAIL_ADDR_REGEX

    value = contact.strip().lower()
    assert value == f'mailto:{parseaddr(value)[1]}'
    assert re.fullmatch(MAIL_ADDR_REGEX, value) is None

    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [contact]})

    assert response.status_code == 422
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json()['type'] == 'urn:ietf:params:acme:error:malformed'


def test_should_not_reflect_illegal_fields(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [_mail_address], 'unknown': 'dummy', 'onlyReturnExisting': False})
    assert response.status_code == 201
    assert 'unknown' not in response.json()
    assert 'onlyReturnExisting' not in response.json()


def test_should_ignore_orders(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [_mail_address], 'orders': 'http://localhost/dummy'})
    assert response.status_code == 201
    assert response.json()['orders'] != 'http://localhost/dummy'


def test_should_return_created_new_account_if_not_exist(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [_mail_address]})
    assert response.status_code == 201
    assert response.headers['Location'].startswith('http://localhost:8000/acme/accounts/')
    assert len(response.headers['Location']) == len('http://localhost:8000/acme/accounts/') + 22

    assert response.json()['status'] == 'valid'
    assert response.json()['contact'] == [_mail_address]
    assert response.json()['orders'] == response.headers['Location'] + '/orders'


def test_should_create_account_with_p384_key(signed_request, directory):
    key = jwcrypto.jwk.JWK.generate(kty='EC', crv='P-384')
    response = signed_request(directory['newAccount'], signed_request.nonce, {}, key=key, alg='ES384')

    assert response.status_code == 201, response.json()


def test_should_create_account_with_empty_contact(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': []})
    assert response.status_code == 201
    assert response.json()['contact'] == []


def test_should_create_account_with_missing_contact(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': None})
    assert response.status_code == 201
    assert response.json()['contact'] == []


def test_should_create_account_without_contact(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {})
    assert response.status_code == 201
    assert response.json()['contact'] == []


def test_should_update_account_contact(signed_request, directory):
    # create account without mail
    response = signed_request(directory['newAccount'], signed_request.nonce, {})
    assert response.status_code == 201
    assert response.json()['contact'] == []

    account_url = response.headers['Location']

    # set a mail addr and check
    response = signed_request(account_url, signed_request.nonce, {'contact': ['mailto:test123@example.com']}, account_url)
    assert response.status_code == 200, response.json()

    response = signed_request(account_url, signed_request.nonce, {}, account_url)
    assert response.status_code == 200
    assert response.json()['contact'] == ['mailto:test123@example.com']

    # don't remove mail addr and check is unchanged
    response = signed_request(account_url, signed_request.nonce, {}, account_url)
    assert response.status_code == 200, response.json()

    response = signed_request(account_url, signed_request.nonce, {}, account_url)
    assert response.status_code == 200
    assert response.json()['contact'] == ['mailto:test123@example.com']

    # remove mail addr and check
    response = signed_request(account_url, signed_request.nonce, {'contact': None}, account_url)
    assert response.status_code == 200, response.json()

    response = signed_request(account_url, signed_request.nonce, {}, account_url)
    assert response.status_code == 200
    assert response.json()['contact'] == []


def test_should_not_create_account_with_invalid_contact(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': ['tel:1234']})
    assert response.status_code == 422
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json()['type'] == 'urn:ietf:params:acme:error:malformed'


def test_should_not_update_account_with_invalid_contact(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {})
    assert response.status_code == 201
    assert response.json()['contact'] == []
    account_url = response.headers['Location']

    response = signed_request(account_url, signed_request.nonce, {'contact': ['tel:1234']}, account_url)
    assert response.status_code == 422
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json()['type'] == 'urn:ietf:params:acme:error:malformed'


def test_should_return_existing_account(signed_request, directory):
    # signed_request uses both times the same jwk
    response1 = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [_mail_address]})
    response2 = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [_mail_address]})

    assert response1.status_code == 201
    assert response2.status_code == 200
    assert response1.headers['Location'] == response2.headers['Location']
    assert response1.json() == response2.json()


def test_should_update_account(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [_mail_address]})
    assert response.status_code == 201
    account_url = response.headers['Location']

    response = signed_request(account_url, signed_request.nonce, {'contact': ['mailto:test@example.com'], 'status': 'deactivated'}, account_url)
    assert response.status_code == 200, response.json()

    response = signed_request(account_url, signed_request.nonce, {}, account_url)
    assert response.status_code == 200
    assert response.json()['status'] == 'deactivated'
    assert response.json()['contact'] == ['mailto:test@example.com']


def test_account_deactivation_invalidates_related_resources(signed_request, directory, db):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [_mail_address]})
    assert response.status_code == 201
    account_url = response.headers['Location']
    account_id = account_url.rsplit('/', 1)[-1]

    response = signed_request(
        directory['newOrder'],
        response.headers['Replay-Nonce'],
        {'identifiers': [{'type': 'dns', 'value': 'deactivation.example.org'}]},
        account_url,
    )
    assert response.status_code == 201, response.json()

    response = signed_request(account_url, response.headers['Replay-Nonce'], {'status': 'deactivated'}, account_url)
    assert response.status_code == 200, response.json()

    row = db.fetch_row(
        """
        select ord.status, authz.status, chal.status
        from orders ord
        join authorizations authz on authz.order_id = ord.id
        join challenges chal on chal.authz_id = authz.id
        where ord.account_id = $1
        """,
        account_id,
    )
    assert tuple(row) == ('invalid', 'invalid', 'invalid')


def test_should_handle_account_mismatch(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [_mail_address]})
    assert response.status_code == 201
    account_url = response.headers['Location']

    response = signed_request('http://localhost:8000/acme/accounts/hello123', signed_request.nonce, {}, account_url)
    assert response.status_code == 403
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json()['type'] == 'urn:ietf:params:acme:error:unauthorized'

    response = signed_request(account_url, signed_request.nonce, {}, 'http://localhost:8000/acme/accounts/hello123')
    assert response.status_code == 400
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json()['type'] == 'urn:ietf:params:acme:error:accountDoesNotExist'


def test_should_show_account_orders(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [_mail_address]})
    assert response.status_code == 201
    account_url = response.headers['Location']
    orders_url = response.json()['orders']

    response = signed_request(directory['newOrder'], response.headers['Replay-Nonce'], {'identifiers': [{'type': 'dns', 'value': 'test.example.org'}]}, account_url)

    response = signed_request(orders_url, response.headers['Replay-Nonce'], '', account_url)
    assert response.status_code == 200
    assert len(response.json()['orders']) == 1
    assert response.json()['orders'][0].startswith('http://localhost:8000/acme/orders/'), response.json()


def test_should_reject_jws_with_signatures_array(testclient, signed_request, directory):
    import json

    import jwcrypto.jws
    from jwcrypto.common import base64url_encode

    response = signed_request(directory['newAccount'], signed_request.nonce, {'contact': [_mail_address]})
    assert response.status_code == 201
    account_url = response.headers['Location']

    captured_jws = jwcrypto.jws.JWS(json.dumps({'status': 'deactivated'}))
    captured_jws.add_signature(
        signed_request.account_jwk,
        protected={
            'alg': 'ES256',
            'kid': account_url,
            'nonce': 'old-spent-nonce',
            'url': 'http://localhost:8000/acme/authorizations/authz-1',
        },
    )
    captured = json.loads(captured_jws.serialize())
    forged_protected = base64url_encode(json.dumps({'alg': 'ES256', 'kid': account_url, 'nonce': signed_request.nonce, 'url': account_url}).encode())
    forged_body = {
        'protected': forged_protected,
        'payload': captured['payload'],
        'signature': 'AAAA',
        'signatures': [{'protected': captured['protected'], 'signature': captured['signature']}],
    }

    response = testclient.post(account_url, content=json.dumps(forged_body), headers={'Content-Type': 'application/jose+json'})
    assert response.status_code == 400
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json()['type'] == 'urn:ietf:params:acme:error:malformed'

    response = signed_request(account_url, response.headers['Replay-Nonce'], {}, account_url)
    assert response.status_code == 200
    assert response.json()['status'] == 'valid'
