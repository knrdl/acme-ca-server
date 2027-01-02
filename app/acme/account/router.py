import re
import secrets
from email.utils import parseaddr
from typing import Annotated, Any, Literal

import db
import mail
from config import settings
from fastapi import APIRouter, Depends, Response, status
from logger import logger
from pydantic import BaseModel, BeforeValidator, Field, StringConstraints

from ..exceptions import ACMEException
from ..middleware import RequestData, SignedRequest

TosAgreedType = Literal[True] if settings.acme.terms_of_service_url else (bool | None)

MAIL_ADDR_REGEX = re.compile(r'^[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$')


def _normalize_contact(value: Any) -> Any:
    if isinstance(value, str):
        v = value.strip().lower()
        parsed_addr = parseaddr(v)[1]
        if v == f'mailto:{parsed_addr}' and re.fullmatch(MAIL_ADDR_REGEX, parsed_addr):
            return v

    raise ValueError('invalid contact')


EmailType = Annotated[str, BeforeValidator(_normalize_contact), StringConstraints(pattern=settings.acme.mailto_target_regex_pattern)]

ContactType = Annotated[list[EmailType], Field(min_length=1, max_length=1)]
if not settings.acme.mail_required:
    EmptyContactType = Annotated[list[str], Field(min_length=0, max_length=0)]
    ContactType = ContactType | EmptyContactType | None  # type: ignore[assignment, misc]


class NewOrViewAccountPayload(BaseModel):
    contact: list[str] | None = None
    termsOfServiceAgreed: bool | None = None  # just to view the account no TOS agreement is required
    onlyReturnExisting: bool = False


class NewAccountPayload(BaseModel):
    contact: ContactType = []  # type: ignore[valid-type]
    termsOfServiceAgreed: TosAgreedType = None  # type: ignore[valid-type]
    onlyReturnExisting: Literal[False] = False

    @property
    def mail_addr(self) -> str | None:
        return self.contact[0].removeprefix('mailto:') if self.contact else None  # type: ignore[index]


class UpdateAccountPayload(BaseModel):
    status: Literal['deactivated'] | None = None
    contact: ContactType | None = None  # type: ignore[valid-type]

    @property
    def mail_addr(self) -> str | None:
        return self.contact[0].removeprefix('mailto:') if self.contact else None


api = APIRouter(tags=['acme:account'])


@api.post('/new-account')
async def create_or_view_account(
    response: Response,
    data: Annotated[RequestData[NewOrViewAccountPayload], Depends(SignedRequest(NewOrViewAccountPayload, allow_new_account=True))],
):
    """
    https://www.rfc-editor.org/rfc/rfc8555.html#section-7.3
    """
    jwk_json: dict = data.key.export(as_dict=True)

    async with db.transaction() as sql:
        result = await sql.record("""select id, mail, status from accounts where jwk=$1 and (id=$2 or $2::text is null)""", jwk_json, data.account_id)
    account_exists = bool(result)

    if account_exists:
        account_id, account_status, mail_addr = result['id'], result['status'], result['mail']
    else:
        if data.payload.onlyReturnExisting:
            raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='accountDoesNotExist', detail='Account does not exist', new_nonce=data.new_nonce)
        else:  # create new account
            # NewAccountPayload contains more checks than NewOrViewAccountPayload
            payload = NewAccountPayload(**data.payload.model_dump())
            mail_addr = payload.mail_addr
            account_id = secrets.token_urlsafe(16)
            async with db.transaction() as sql:
                account_status = await sql.value(
                    """insert into accounts (id, mail, jwk) values ($1, $2, $3) returning status""",
                    account_id,
                    mail_addr,
                    jwk_json,
                )
            logger.info('new account created (id: %s, mail address: %s, jwk thumbprint: %s)', account_id, mail_addr, data.key.thumbprint())
            if mail_addr:
                try:
                    await mail.send_new_account_info_mail(mail_addr)
                except Exception:  # noqa: BLE001
                    logger.error('could not send new account mail to "%s"', mail_addr, exc_info=True)

    response.status_code = 200 if account_exists else 201
    response.headers['Location'] = f'{settings.external_url}acme/accounts/{account_id}'
    return {
        'status': account_status,
        'contact': ['mailto:' + mail_addr] if mail_addr else [],
        'orders': f'{settings.external_url}acme/accounts/{account_id}/orders',
    }


@api.post('/key-change')
async def change_key(data: Annotated[RequestData, Depends(SignedRequest())]):
    """not implemented"""
    raise ACMEException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, exctype='serverInternal', detail='not implemented', new_nonce=data.new_nonce)


@api.post('/accounts/{acc_id}')
async def view_or_update_account(
    acc_id: str,
    data: Annotated[RequestData[UpdateAccountPayload], Depends(SignedRequest(UpdateAccountPayload, allow_blocked_account=True))],
):
    if acc_id != data.account_id:
        raise ACMEException(status_code=status.HTTP_403_FORBIDDEN, exctype='unauthorized', detail='wrong kid', new_nonce=data.new_nonce)

    if 'contact' in data.payload.model_fields_set:  # contact has been set explicitly and is not the default `None` from model definition
        async with db.transaction() as sql:
            result = await sql.exec("""update accounts set mail=$1 where id = $2 and status = 'valid'""", data.payload.mail_addr, acc_id)
        account_is_valid = result == 'UPDATE 1'
        if data.payload.mail_addr and account_is_valid:
            try:
                await mail.send_new_account_info_mail(data.payload.mail_addr)
            except Exception:  # noqa: BLE001
                logger.error('could not send new account mail to "%s"', data.payload.mail_addr, exc_info=True)

    if data.payload.status == 'deactivated':  # https://www.rfc-editor.org/rfc/rfc8555#section-7.3.6
        async with db.transaction() as sql:
            await sql.exec("""update accounts set status='deactivated' where id = $1""", acc_id)
            await sql.exec(
                """
                update orders set status='invalid', error=row('unauthorized','account deactivated')
                where account_id = $1 and status <> 'invalid'
                """,
                acc_id,
            )
            await sql.exec(
                """
                update authorizations set status='invalid'
                where order_id in (select id from orders where account_id = $1)
                    and status = 'pending'
                """,
                acc_id,
            )
            await sql.exec(
                """
                update challenges set status='invalid', error=row('unauthorized','account deactivated')
                where authz_id in (
                    select authz.id
                    from authorizations authz
                    join orders ord on ord.id = authz.order_id
                    where ord.account_id = $1
                ) and status in ('pending', 'processing')
                """,
                acc_id,
            )

    async with db.transaction(readonly=True) as sql:
        account_status, mail_addr = await sql.record("""select status, mail from accounts where id = $1""", acc_id)

    return {
        'status': account_status,
        'contact': ['mailto:' + mail_addr] if mail_addr else [],
        'orders': f'{settings.external_url}acme/accounts/{acc_id}/orders',
    }


@api.post('/accounts/{acc_id}/orders', tags=['acme:order'])
async def view_orders(acc_id: str, data: Annotated[RequestData, Depends(SignedRequest())]):
    if acc_id != data.account_id:
        raise ACMEException(status_code=status.HTTP_403_FORBIDDEN, exctype='unauthorized', detail='wrong account id provided', new_nonce=data.new_nonce)
    async with db.transaction(readonly=True) as sql:
        orders = [order_id async for order_id, *_ in sql("""select id from orders where account_id = $1 and status <> 'invalid'""", acc_id)]
    return {
        'orders': [f'{settings.external_url}acme/orders/{order_id}' for order_id in orders],
    }
