from pathlib import Path
from typing import Annotated, Literal

import db
from config import settings
from fastapi import APIRouter, HTTPException, Response, status
from fastapi.responses import HTMLResponse
from identifiers import https_url
from jinja2 import Environment, FileSystemLoader
from pydantic import StringConstraints

template_engine = Environment(loader=FileSystemLoader(Path(__file__).parent / 'templates'), enable_async=True, autoescape=True)

default_params = {  # pylint: disable=duplicate-code
    'app_title': settings.web.app_title,
    'app_desc': settings.web.app_description,
    'web_url': str(settings.external_url),
    'acme_url': str(settings.external_url).removesuffix('/') + '/acme/directory',
}


api = APIRouter(tags=['web'])


@api.get('/', response_class=HTMLResponse)
async def index():
    return await template_engine.get_template('index.html').render_async(**default_params)


if settings.web.enable_public_log:

    @api.get('/certificates', response_class=HTMLResponse)
    async def certificate_log(domainfilter: str = '', certstatus: Literal['all', 'valid', 'invalid'] = 'all'):
        async with db.transaction(readonly=True) as sql:
            cert_records = [
                record
                async for record in sql(
                    """
                    with data as (
                        select
                            serial_number, not_valid_before, not_valid_after, revoked_at,
                            (not_valid_after > now() and revoked_at is null) as is_valid,
                            (not_valid_after - not_valid_before) as lifetime,
                            (now() - not_valid_before) as age,
                            array_agg(identifier_type order by identifier_type, identifier_value) as identifier_types,
                            array_agg(identifier_value order by identifier_type, identifier_value) as domains
                        from certificates cert
                        join authorizations authz on authz.order_id = cert.order_id
                        where ($1::text = '' or authz.identifier_value ilike '%' || $1::text || '%')
                        group by serial_number
                    )
                    select * from data
                    where ($2 = 'all' or ($2 = 'valid' and is_valid) or ($2 = 'invalid' and not is_valid))
                    order by not_valid_after desc
                    limit 1000
                    """,
                    domainfilter.replace('*', '%'),
                    certstatus,
                )
            ]
            certs = [
                {
                    **record,
                    'identifier_links': [
                        {'value': value, 'url': https_url(identifier_type, value)} for identifier_type, value in zip(record['identifier_types'], record['domains'])
                    ],
                }
                for record in cert_records
            ]
        return await template_engine.get_template('cert-log.html').render_async(**default_params, certs=certs, certstatus=certstatus, domainfilter=domainfilter)

    @api.get('/certificates/{serial_number}', response_class=Response, responses={200: {'content': {'application/pem-certificate-chain': {}}}})
    async def download_certificate(serial_number: Annotated[str, StringConstraints(pattern='^[0-9A-F]+$')]):
        async with db.transaction(readonly=True) as sql:
            pem_chain = await sql.value("""select chain_pem from certificates where serial_number = $1""", serial_number)
        if not pem_chain:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail='unknown certificate')
        return Response(content=pem_chain, media_type='application/pem-certificate-chain')

    @api.get('/domains', response_class=HTMLResponse)
    async def domain_log(domainfilter: str = '', domainstatus: Literal['all', 'valid', 'invalid'] = 'all'):
        async with db.transaction(readonly=True) as sql:
            domain_records = [
                record
                async for record in sql(
                    """
                    with data as (
                        select
                            authz.identifier_type,
                            authz.identifier_value,
                            min(cert.not_valid_before) as first_requested_at,
                            max(cert.not_valid_after) as expires_at,
                            (max(cert.not_valid_after) FILTER (WHERE revoked_at is null)) > now() AS is_valid
                        from orders ord
                        join authorizations authz on authz.order_id = ord.id
                        join certificates cert on cert.order_id = ord.id
                        where ($1::text = '' or authz.identifier_value ilike '%' || $1::text || '%')
                        group by authz.identifier_type, authz.identifier_value
                    )
                    select * from data
                    where ($2 = 'all' or ($2 = 'valid' and is_valid) or ($2 = 'invalid' and not is_valid))
                    order by identifier_type, identifier_value
                    """,
                    domainfilter.replace('*', '%'),
                    domainstatus,
                )
            ]
            domains = [{**record, 'url': https_url(record['identifier_type'], record['identifier_value'])} for record in domain_records]
        return await template_engine.get_template('domain-log.html').render_async(**default_params, domains=domains, domainstatus=domainstatus, domainfilter=domainfilter)
else:

    @api.get('/certificates')
    async def certificate_log_disabled():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail='This page is disabled')

    @api.get('/domains')
    async def domain_log_disabled():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail='This page is disabled')
