def test_should_return_malformed_for_invalid_json_body(testclient):
    response = testclient.post('/acme/new-account', content=b'not-json', headers={'Content-Type': 'application/jose+json'})

    assert response.status_code == 400
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json() == {'type': 'urn:ietf:params:acme:error:malformed', 'detail': 'malformed request'}
    assert '/app/' not in response.text


def test_should_return_malformed_for_missing_jws_fields(testclient):
    response = testclient.post('/acme/new-account', json={}, headers={'Content-Type': 'application/jose+json'})

    assert response.status_code == 400
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json() == {'type': 'urn:ietf:params:acme:error:malformed', 'detail': 'malformed request'}


def test_should_return_malformed_for_invalid_protected_header(testclient):
    response = testclient.post(
        '/acme/new-account',
        json={'protected': '%%%', 'payload': '', 'signature': 'AA'},
        headers={'Content-Type': 'application/jose+json'},
    )

    assert response.status_code == 400
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json() == {'type': 'urn:ietf:params:acme:error:malformed', 'detail': 'malformed protected header'}


def test_should_return_malformed_for_non_object_payload(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {})
    account_id = response.headers['Location']

    response = signed_request(directory['newOrder'], response.headers['Replay-Nonce'], [], account_id)

    assert response.status_code == 400
    assert response.headers['Content-Type'] == 'application/problem+json'
    assert response.json() == {'type': 'urn:ietf:params:acme:error:malformed', 'detail': 'malformed request payload'}
