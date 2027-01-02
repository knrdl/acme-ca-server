import json
from typing import Annotated, Generic, Literal, TypeVar

import db
import jwcrypto.jwk
import jwcrypto.jws
from config import settings
from fastapi import Body, Header, Request, Response, status
from jwcrypto.common import JWException, base64url_decode
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, StringConstraints, ValidationError, model_validator


from .exceptions import ACMEException
from .nonce import service as nonce_service


class RsaJwk(BaseModel):
    n: Annotated[str, StringConstraints(min_length=1)]
    e: Annotated[str, StringConstraints(min_length=1)]
    kty: Literal['RSA']


class EcJwk(BaseModel):
    crv: Literal['P-256', 'P-384', 'P-521']
    x: Annotated[str, StringConstraints(min_length=1)]
    y: Annotated[str, StringConstraints(min_length=1)]
    kty: Literal['EC']


PayloadT = TypeVar('PayloadT')


class RequestData(BaseModel, Generic[PayloadT]):
    payload: PayloadT
    key: jwcrypto.jwk.JWK
    account_id: str | None = None  # None if account does not exist
    new_nonce: str

    model_config = ConfigDict(arbitrary_types_allowed=True)


class Protected(BaseModel):
    # see https://www.rfc-editor.org/rfc/rfc8555#section-6.2
    alg: Literal['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512']
    jwk: RsaJwk | EcJwk | None = None  # new user
    kid: str | None = None  # existing user
    nonce: Annotated[str, StringConstraints(min_length=1)]
    url: AnyHttpUrl

    @model_validator(mode='after')
    def valid_check(self) -> 'Protected':
        if not self.jwk and not self.kid:
            raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='malformed', detail='either jwk or kid must be set')
        if self.jwk and self.kid:
            raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='malformed', detail='the fields jwk and kid are mutually exclusive')
        return self


class SignedRequest:  # pylint: disable=too-few-public-methods
    def __init__(
        self,
        payload_model: type[BaseModel] | None = None,
        *,
        allow_new_account: bool = False,
        allow_blocked_account: bool = False,
    ):
        self.allow_new_account = allow_new_account
        self.allow_blocked_account = allow_blocked_account
        self.payload_model = payload_model

    @staticmethod
    def _schemeless_url(url: str):
        if url.startswith('https://'):
            return url.removeprefix('https://')
        elif url.startswith('http://'):
            return url.removeprefix('http://')
        return url

    async def __call__(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals,too-many-statements
        self,
        request: Request,
        response: Response,
        content_type: str = Header(..., pattern=r'^application/jose\+json$', description='Content Type must be "application/jose+json"'),
        protected: Annotated[str, StringConstraints(min_length=1)] = Body(...),
        signature: Annotated[str, StringConstraints(min_length=1)] = Body(...),
        payload: Annotated[str, StringConstraints(min_length=0)] = Body(...),
    ):
        try:
            protected_data = Protected(**json.loads(base64url_decode(protected)))
        except (ValueError, TypeError, ValidationError) as exc:
            raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='malformed', detail='malformed protected header') from exc

        # Scheme might be different because of reverse proxy forwarding
        if self._schemeless_url(str(protected_data.url)) != self._schemeless_url(str(request.url)):
            raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='unauthorized', detail='Requested URL does not match with actually called URL')

        if protected_data.kid:  # account exists
            base_url = f'{settings.external_url}acme/accounts/'
            if not protected_data.kid.startswith(base_url):
                raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='malformed', detail=f'JWS invalid: kid must start with: "{base_url}"')

            account_id = protected_data.kid.split('/')[-1]
            if account_id:
                async with db.transaction(readonly=True) as sql:
                    if self.allow_blocked_account:
                        key_data = await sql.value("""select jwk from accounts where id = $1""", account_id)
                    else:
                        key_data = await sql.value("""select jwk from accounts where id = $1 and status = 'valid'""", account_id)
            else:
                key_data = None
            if not key_data:
                raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='accountDoesNotExist', detail='unknown, deactivated or revoked account')
            key = jwcrypto.jwk.JWK()
            try:
                key.import_key(**key_data)
            except (JWException, ValueError, TypeError) as exc:
                raise ACMEException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, exctype='serverInternal', detail='stored account key is invalid') from exc
        elif self.allow_new_account:
            if not protected_data.jwk:
                raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='badPublicKey', detail='JWK must be RSA or EC P-256, P-384 or P-521')
            account_id = None
            key = jwcrypto.jwk.JWK()
            try:
                key.import_key(**protected_data.jwk.model_dump())
            except (JWException, ValueError, TypeError) as exc:
                raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='badPublicKey', detail='invalid public key') from exc
        else:
            raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='accountDoesNotExist', detail='unknown account. not accepting new accounts')

        raw_obj = json.loads(await request.body())
        if not isinstance(raw_obj, dict) or 'signatures' in raw_obj:
            raise ACMEException(
                status_code=status.HTTP_400_BAD_REQUEST,
                exctype='malformed',
                detail='only flattened JWS JSON serialization is allowed',
            )

        jws = jwcrypto.jws.JWS()
        if 'none' in jws.allowed_algs:
            raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='badSignatureAlgorithm', detail='forbidden JWS algorithm')
        try:
            # Verify the same flattened fields used for URL, key, and nonce validation.
            flattened_jws = json.dumps({'protected': protected, 'payload': payload, 'signature': signature})
            jws.deserialize(flattened_jws, key)
        except jwcrypto.jws.InvalidJWSSignature as exc:
            raise ACMEException(status_code=status.HTTP_403_FORBIDDEN, exctype='unauthorized', detail='signature check failed') from exc
        except jwcrypto.jws.InvalidJWSOperation as exc:
            raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='badSignatureAlgorithm', detail='unsupported signature algorithm') from exc
        except (JWException, ValueError, TypeError) as exc:
            raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='malformed', detail='malformed JWS object') from exc

        if self.payload_model:
            try:
                decoded_payload = base64url_decode(payload) if payload else b'{}'
                payload_json = json.loads(decoded_payload)
            except (ValueError, TypeError) as exc:
                raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='malformed', detail='malformed request payload') from exc
            if not isinstance(payload_json, dict):
                raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='malformed', detail='malformed request payload')
            payload_data = self.payload_model(**payload_json)
        else:
            payload_data = None

        new_nonce = await nonce_service.refresh(protected_data.nonce)

        response.headers['Replay-Nonce'] = new_nonce
        # use append because there can be multiple Link-Headers with different rel targets
        response.headers.append('Link', f'<{settings.external_url}acme/directory>;rel="index"')

        return RequestData[self.payload_model](payload=payload_data, key=key, account_id=account_id, new_nonce=new_nonce)  # type: ignore[name-defined]
