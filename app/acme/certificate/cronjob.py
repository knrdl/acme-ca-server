import asyncio

import db
import mail
from config import settings
from identifiers import Identifier
from logger import logger


async def start():
    async def run():
        while True:
            try:
                async with db.transaction(readonly=True) as sql:
                    results = [
                        record
                        async for record in sql(
                            """
                            with
                                expiring_identifiers as (
                                    select authz.identifier_type, authz.identifier_value, acc.mail, cert.serial_number, cert.not_valid_after from certificates cert
                                        join orders ord on cert.order_id = ord.id
                                        join accounts acc on ord.account_id = acc.id
                                        join authorizations authz on authz.order_id = ord.id
                                    where acc.status = 'valid' and ord.status = 'valid' and cert.revoked_at is null and (
                                        ($1::interval is not null and cert.not_valid_after > now() and cert.not_valid_after < now()+$1 and not cert.user_informed_cert_will_expire)
                                        or
                                        (cert.not_valid_after < now() and not cert.user_informed_cert_has_expired)
                                    )
                                    order by authz.identifier_type, authz.identifier_value
                                ),
                                newest_identifiers as (
                                    select authz.identifier_type, authz.identifier_value, max(cert.not_valid_after) as not_valid_after from orders ord
                                        join authorizations authz on authz.order_id = ord.id
                                        join certificates cert on cert.order_id = ord.id
                                        join expiring_identifiers exp on
                                            exp.identifier_type = authz.identifier_type and exp.identifier_value = authz.identifier_value
                                    group by authz.identifier_type, authz.identifier_value
                                )
                            select
                                expd.mail,
                                expd.serial_number,
                                expd.not_valid_after,
                                expd.not_valid_after < now() as is_expired,
                                array_agg(expd.identifier_type order by expd.identifier_type, expd.identifier_value) as identifier_types,
                                array_agg(expd.identifier_value order by expd.identifier_type, expd.identifier_value) as identifier_values
                                from expiring_identifiers expd
                                join newest_identifiers newd on
                                    expd.identifier_type = newd.identifier_type and
                                    expd.identifier_value = newd.identifier_value and
                                    expd.not_valid_after = newd.not_valid_after
                            group by expd.mail, expd.serial_number, expd.not_valid_after
                                having array_length(array_agg(expd.identifier_type), 1) > 0 and expd.mail is not null
                            """,
                            settings.mail.warn_before_cert_expires,
                        )
                    ]
                for mail_addr, serial_number, expires_at, is_expired, identifier_types, identifier_values in results:
                    identifiers: list[Identifier] = list(zip(identifier_types, identifier_values))
                    if not is_expired and settings.mail.warn_before_cert_expires:
                        try:
                            await mail.send_certs_will_expire_warn_mail(receiver=mail_addr, identifiers=identifiers, expires_at=expires_at, serial_number=serial_number)
                            ok = True
                        except Exception:  # noqa: BLE001
                            logger.error('could not send_certs_will_expire_warn_mail for "%s"', mail_addr, exc_info=True)
                            ok = False
                        if ok:
                            async with db.transaction() as sql:
                                await sql.exec("""update certificates set user_informed_cert_will_expire=true where serial_number=$1""", serial_number)
                    if is_expired and settings.mail.notify_when_cert_expired:
                        try:
                            await mail.send_certs_expired_info_mail(receiver=mail_addr, identifiers=identifiers, expires_at=expires_at, serial_number=serial_number)
                            ok = True
                        except Exception:  # noqa: BLE001
                            logger.error('could not send_certs_expired_info_mail for "%s"', mail_addr, exc_info=True)
                            ok = False
                        if ok:
                            async with db.transaction() as sql:
                                await sql.exec("""update certificates set user_informed_cert_has_expired=true where serial_number=$1""", serial_number)
            except Exception:  # noqa: BLE001
                logger.error('could not inform about expiring certificates', exc_info=True)
            finally:
                await asyncio.sleep(1 * 60 * 60)

    if settings.mail.notify_when_cert_expired or settings.mail.warn_before_cert_expires:
        asyncio.create_task(run())
