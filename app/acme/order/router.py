import asyncio
import secrets
from datetime import datetime
from typing import Annotated, Literal

import db
from ca import service as ca_service
from config import settings
from fastapi import APIRouter, Depends, Response, status
from identifiers import Identifier, parse_ip
from jwcrypto.common import base64url_decode
from logger import logger
from pydantic import BaseModel, Field, StringConstraints, ValidationError, model_validator

from ..certificate.service import SerialNumberConverter, check_csr
from ..exceptions import ACMEException
from ..middleware import RequestData, SignedRequest
from .service import validate_dns_name


class NewOrderDomain(BaseModel):
    type: Literal['dns', 'ip']  # noqa: A003 (allow shadowing builtin "type")
    value: Annotated[str, StringConstraints(to_lower=True)]

    @model_validator(mode='after')
    def check_identifier(self) -> 'NewOrderDomain':
        if self.type == 'ip':
            # normalize to the canonical (compressed) representation
            try:
                ip = parse_ip(self.value)
            except ValidationError:
                # raise an ACMEException (instead of a pydantic error) so the client receives a proper ACME error response
                raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='malformed', detail=f'invalid ip address: {self.value!r}') from None
            self.value = str(ip)
            # ACME_TARGET_IP_SUBNETS gates ip identifiers; it is empty by default, so no ip certificates without opt-in
            if not settings.acme.is_ip_allowed(ip):
                raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='rejectedIdentifier', detail=f'ip address not within acme_target_ip_subnets: {self.value!r}')
        else:
            # a dns identifier is a domain name; the declared type is kept as-is (an IP literal may also be a valid DNS name)
            if not settings.acme.target_domain_regex_pattern.fullmatch(self.value):
                raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='malformed', detail=f'domain does not match acme_target_domain_regex: {self.value!r}')
            try:
                validate_dns_name(self.value)
            except ValueError as exc:
                raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='malformed', detail=f'invalid DNS name: {exc}') from None
        return self


class NewOrderPayload(BaseModel):
    identifiers: Annotated[list[NewOrderDomain], Field(min_length=1)]
    notBefore: datetime | None = None
    notAfter: datetime | None = None


class FinalizeOrderPayload(BaseModel):
    csr: Annotated[str, StringConstraints(min_length=1, max_length=1 * 1024**2)]


def order_response(
    *,
    status: str,
    expires_at: datetime,
    identifiers: list[Identifier],
    authz_ids: list[str],
    order_id: str,
    error: ACMEException | None = None,
    not_valid_before: datetime | None = None,
    not_valid_after: datetime | None = None,
    cert_serial_number: str | None = None,
):
    return {
        'status': status,
        'expires': expires_at,
        'identifiers': [{'type': identifier_type, 'value': value} for identifier_type, value in identifiers],
        'authorizations': [f'{settings.external_url}acme/authorizations/{authz_id}' for authz_id in authz_ids],
        'finalize': f'{settings.external_url}acme/orders/{order_id}/finalize',
        'error': error.value if error else None,
        'notBefore': not_valid_before,
        'notAfter': not_valid_after,
        'certificate': f'{settings.external_url}acme/certificates/{cert_serial_number}' if cert_serial_number else None,
    }


api = APIRouter(tags=['acme:order'])


@api.post('/new-order', status_code=status.HTTP_201_CREATED)
async def submit_order(response: Response, data: Annotated[RequestData[NewOrderPayload], Depends(SignedRequest(NewOrderPayload))]):
    if data.payload.notBefore is not None or data.payload.notAfter is not None:
        raise ACMEException(
            exctype='malformed',
            detail='Parameter notBefore and notAfter may not be specified as the constraints might cannot be enforced.',
            new_nonce=data.new_nonce,
        )

    # deduplicate identifiers while keeping order
    identifiers = list(dict.fromkeys((identifier.type, identifier.value) for identifier in data.payload.identifiers))

    def generate_tokens_sync(identifiers: list[Identifier]):
        order_id = secrets.token_urlsafe(16)
        authz_ids = {identifier: secrets.token_urlsafe(16) for identifier in identifiers}
        chal_ids = {identifier: secrets.token_urlsafe(16) for identifier in identifiers}
        chal_tkns = {identifier: secrets.token_urlsafe(32) for identifier in identifiers}
        return order_id, authz_ids, chal_ids, chal_tkns

    order_id, authz_ids, chal_ids, chal_tkns = await asyncio.to_thread(generate_tokens_sync, identifiers)

    # identifiers which are whitelisted for this account are validated without a challenge
    account_thumbprint = data.key.thumbprint()
    allowed_prevalid_domains = settings.acme.prevalidated_domains.get(account_thumbprint, frozenset())

    def is_prevalidated(identifier: Identifier) -> bool:
        identifier_type, value = identifier
        if identifier_type == 'ip':
            return settings.acme.is_ip_prevalidated(account_thumbprint, parse_ip(value))
        return value.lower() in allowed_prevalid_domains

    prevalidated_identifiers = frozenset(identifier for identifier in identifiers if is_prevalidated(identifier))
    initial_order_status = 'pending' if any(identifier not in prevalidated_identifiers for identifier in identifiers) else 'ready'
    logger.debug(
        'new order (account: %s, jwk thumbprint: %s, prevalidated domains/ips: %s, initial order status: %s)',
        data.account_id,
        account_thumbprint,
        sorted(prevalidated_identifiers),
        initial_order_status,
    )

    async with db.transaction() as sql:
        order_status, expires_at = await sql.record(
            """insert into orders (id, account_id, status) values ($1, $2, $3) returning status, expires_at""",
            order_id,
            data.account_id,
            initial_order_status,
        )
        await sql.execmany(
            """insert into authorizations (id, order_id, identifier_value, identifier_type, status) values ($1, $2, $3, $4, $5)""",
            *[
                (
                    authz_ids[(identifier_type, value)],
                    order_id,
                    value,
                    identifier_type,
                    'valid' if (identifier_type, value) in prevalidated_identifiers else 'pending',
                )
                for identifier_type, value in identifiers
            ],
        )
        await sql.execmany(
            """
            insert into challenges (id, authz_id, token, status, validated_at) values ($1, $2, $3, $4, case when $5 then now() end)
            """,
            *[
                (
                    chal_ids[identifier],
                    authz_ids[identifier],
                    chal_tkns[identifier],
                    'valid' if identifier in prevalidated_identifiers else 'pending',
                    identifier in prevalidated_identifiers,
                )
                for identifier in identifiers
            ],
        )

    if prevalidated_identifiers:
        async with db.transaction(readonly=True) as sql:
            mail_addr = await sql.value("""select mail from accounts where id = $1""", data.account_id)
        logger.info(
            'order with prevalidated domains/ips submitted (order: %s, account: %s, mail address: %s, jwk thumbprint: %s, prevalidated domains/ips: %s)',
            order_id,
            data.account_id,
            mail_addr,
            account_thumbprint,
            ', '.join(value for _, value in sorted(prevalidated_identifiers)),
        )

    response.headers['Location'] = f'{settings.external_url}acme/orders/{order_id}'
    return order_response(
        status=order_status,
        expires_at=expires_at,
        identifiers=identifiers,
        authz_ids=list(authz_ids.values()),
        order_id=order_id,
    )


@api.post('/orders/{order_id}')
async def view_order(response: Response, order_id: str, data: Annotated[RequestData, Depends(SignedRequest())]):
    async with db.transaction(readonly=True) as sql:
        record = await sql.record(
            """select status, expires_at, error from orders where id = $1 and account_id = $2""",
            order_id,
            data.account_id,
        )
        if not record:
            raise ACMEException(status_code=status.HTTP_404_NOT_FOUND, exctype='malformed', detail='Unknown order for current account.', new_nonce=data.new_nonce)
        order_status, expires_at, err = record
        authzs = [row async for row in sql("""select id, identifier_value, identifier_type from authorizations where order_id = $1""", order_id)]
        cert_record = await sql.record("""select serial_number, not_valid_before, not_valid_after from certificates where order_id = $1""", order_id)
    if cert_record:
        cert_sn, not_valid_before, not_valid_after = cert_record
    if err:
        acme_error = ACMEException(exctype=err.get('type'), detail=err.get('detail'), new_nonce=data.new_nonce)
    else:
        acme_error = None

    response.headers['Location'] = f'{settings.external_url}acme/orders/{order_id}'  # see #139
    return order_response(
        status=order_status,
        expires_at=expires_at,
        identifiers=[(identifier_type, value) for _, value, identifier_type in authzs],
        authz_ids=[authz_id for authz_id, _, _ in authzs],
        order_id=order_id,
        not_valid_before=not_valid_before if cert_record else None,
        not_valid_after=not_valid_after if cert_record else None,
        cert_serial_number=cert_sn if cert_record else None,
        error=acme_error,
    )


@api.post('/orders/{order_id}/finalize')
async def finalize_order(response: Response, order_id: str, data: Annotated[RequestData[FinalizeOrderPayload], Depends(SignedRequest(FinalizeOrderPayload))]):
    async with db.transaction(readonly=True) as sql:
        record = await sql.record(
            """
            select status, expires_at, expires_at <= now() as is_expired from orders ord
            where ord.id = $1 and ord.account_id = $2
            """,
            order_id,
            data.account_id,
        )
    if not record:
        raise ACMEException(status_code=status.HTTP_404_NOT_FOUND, exctype='malformed', detail='Unknown order for current account.', new_nonce=data.new_nonce)
    order_status, expires_at, is_expired = record
    if order_status != 'ready':
        raise ACMEException(status_code=status.HTTP_403_FORBIDDEN, exctype='orderNotReady', detail=f'order status is: {order_status}', new_nonce=data.new_nonce)
    if is_expired:
        async with db.transaction() as sql:
            await sql.exec(
                """
                update orders set status='invalid', error=row('unauthorized','order expired')
                where id = $1 and status <> 'invalid'
                """,
                order_id,
            )
            await sql.exec("""update authorizations set status='expired' where order_id = $1""", order_id)
        raise ACMEException(status_code=status.HTTP_403_FORBIDDEN, exctype='orderNotReady', detail='order expired', new_nonce=data.new_nonce)

    async with db.transaction(readonly=True) as sql:
        records = [
            (authz_id, value, identifier_type)
            async for authz_id, value, identifier_type in sql(
                """select id, identifier_value, identifier_type from authorizations where order_id = $1 and status = 'valid'""", order_id
            )
        ]
    ordered_identifiers = [(identifier_type, value) for _, value, identifier_type in records]
    authz_ids = [authz_id for authz_id, _, _ in records]

    try:
        csr_bytes = base64url_decode(data.payload.csr)
        csr, csr_pem, subject, san_identifiers = await check_csr(csr_bytes, ordered_identifiers=ordered_identifiers, new_nonce=data.new_nonce)
    except ACMEException:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.warning('check csr failed (account: %s)', data.account_id, exc_info=True)
        raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='badCSR', detail='invalid CSR', new_nonce=data.new_nonce) from exc

    async with db.transaction() as sql:
        processing = await sql.value(
            """update orders set status='processing' where id = $1 and status = 'ready' returning status""",
            order_id,
        )
    if not processing:
        raise ACMEException(status_code=status.HTTP_403_FORBIDDEN, exctype='orderNotReady', detail='order status is not ready', new_nonce=data.new_nonce)

    # after the order is marked as processing no error should be returned by this endpoint but instead written as order failure reason
    err: None | ACMEException = None

    try:
        signed_cert = await ca_service.sign_csr(csr, subject, san_identifiers)
        err = None
    except ACMEException as e:
        err = e
    except Exception:  # noqa: BLE001
        err = ACMEException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, exctype='serverInternal', detail='internal server error', new_nonce=data.new_nonce)
        logger.warning('sign csr failed (account: %s)', data.account_id, exc_info=True)

    if err is None:
        cert_sn = SerialNumberConverter.int2hex(signed_cert.cert.serial_number)

        async with db.transaction() as sql:
            not_valid_before, not_valid_after = await sql.record(
                """
                insert into certificates (serial_number, csr_pem, chain_pem, order_id, not_valid_before, not_valid_after)
                values ($1, $2, $3, $4, $5, $6) returning not_valid_before, not_valid_after
                """,
                cert_sn,
                csr_pem,
                signed_cert.cert_chain_pem,
                order_id,
                signed_cert.cert.not_valid_before_utc,
                signed_cert.cert.not_valid_after_utc,
            )
            order_status = await sql.value(
                """update orders set status='valid' where id = $1 and status='processing' returning status""",
                order_id,
            )
        logger.info(
            'certificate issued (serial: %s, order: %s, account: %s, identifiers: %s, not valid before: %s, not valid after: %s)',
            cert_sn,
            order_id,
            data.account_id,
            ', '.join(f'{identifier_type}:{value}' for identifier_type, value in ordered_identifiers),
            not_valid_before,
            not_valid_after,
        )
    else:
        cert_sn = not_valid_before = not_valid_after = None
        async with db.transaction() as sql:
            order_status = await sql.value(
                """update orders set status='invalid', error=row($2,$3) where id = $1 returning status""",
                order_id,
                err.exc_type,
                err.detail,
            )

    response.headers['Location'] = f'{settings.external_url}acme/orders/{order_id}'  # see #139
    return order_response(
        status=order_status,
        expires_at=expires_at,
        identifiers=ordered_identifiers,
        authz_ids=authz_ids,
        order_id=order_id,
        not_valid_before=not_valid_before,
        not_valid_after=not_valid_after,
        cert_serial_number=cert_sn,
        error=err,
    )
