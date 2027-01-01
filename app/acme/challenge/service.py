import asyncio
from typing import Literal
from urllib.parse import urljoin

import httpx2
import jwcrypto.jwk
from config import USER_AGENT, settings
from fastapi import status
from logger import logger

from ..exceptions import ACMEException

CHALLENGE_VALIDATION_DEADLINE = 30
MAX_CHALLENGE_RESPONSE_SIZE = 1024


class UnallowedRedirect(Exception):
    pass


def redirect_is_allowed(*, domain: str, response: httpx2.Response) -> bool:
    if not response.is_redirect:
        return True

    location = response.headers.get('location')
    if not location:
        return False

    target = httpx2.URL(urljoin(str(response.request.url), location))
    target_host = target.host.lower() if target.host else ''

    if not target_host:
        return False

    if target_host in settings.acme.validation_redirect_hosts:
        return True

    # Always allow an HTTP-to-HTTPS upgrade on the challenged domain.
    # port 443 is the default and therefore set to None by httpx2.
    return target.scheme == 'https' and target.port is None and target_host == domain.lower()


def check_redirect(*, domain: str, response: httpx2.Response) -> None:
    if not response.is_redirect:
        return

    logger.debug(
        'redirect: %s -> %s (status %s)',
        response.request.url if response.request is not None else None,
        response.headers.get('location'),
        response.status_code,
    )

    if not redirect_is_allowed(domain=domain, response=response):
        location = response.headers.get('location')
        target = str(httpx2.URL(urljoin(str(response.request.url), location))) if location else '<missing Location>'
        logger.warning(
            'ACME HTTP-01 validation redirect blocked | challenged_domain=%s | redirect_target=%s | reason: host not in ACME_VALIDATION_REDIRECT_HOSTS',
            domain,
            target,
        )
        raise UnallowedRedirect


def _challenge_host(identifier_type: str, identifier: str) -> str:
    """IPv6 literals must be enclosed in square brackets when used as a hostname."""
    return f'[{identifier}]' if identifier_type == 'ip' and ':' in identifier else identifier


async def check_challenge_is_fulfilled(*, identifier_type: str = 'dns', domain: str, token: str, jwk: jwcrypto.jwk.JWK, new_nonce: str | None = None):
    try:
        await asyncio.wait_for(
            _check_challenge_is_fulfilled(identifier_type=identifier_type, domain=domain, token=token, jwk=jwk, new_nonce=new_nonce),
            timeout=CHALLENGE_VALIDATION_DEADLINE,
        )
    except asyncio.TimeoutError:
        logger.debug('overall deadline of %ss exceeded for %s', CHALLENGE_VALIDATION_DEADLINE, domain)
        raise ACMEException(
            status_code=status.HTTP_400_BAD_REQUEST,
            exctype='connection',
            detail='challenge validation deadline exceeded',
            new_nonce=new_nonce,
        ) from None


async def _check_challenge_is_fulfilled(*, identifier_type: str = 'dns', domain: str, token: str, jwk: jwcrypto.jwk.JWK, new_nonce: str | None = None):
    url = f'http://{_challenge_host(identifier_type, domain)}:80/.well-known/acme-challenge/{token}'
    logger.debug(
        'start: type=%s domain=%s url=%s expected_body=%s',
        identifier_type,
        domain,
        url,
        f'{token}.{jwk.thumbprint()}',
    )

    for attempt in range(3):  # 3x retry
        err: Literal[False] | ACMEException
        try:

            async def check_redirect_hook(response: httpx2.Response) -> None:
                check_redirect(domain=domain, response=response)

            async with httpx2.AsyncClient(
                timeout=httpx2.Timeout(5, connect=3, read=10),
                headers={'User-Agent': USER_AGENT},
                verify=False,  # noqa: S501 (https cert check is intentionally disabled)
                http1=True,
                http2=False,
                follow_redirects=True,  # see redirect_is_allowed()
                max_redirects=10,
                trust_env=False,  # do not load proxy information from env vars
                limits=httpx2.Limits(max_connections=1, max_keepalive_connections=1),
                event_hooks={'response': [check_redirect_hook]},
            ) as client:
                async with client.stream('GET', url) as res:
                    check_redirect(domain=domain, response=res)
                    response_body = bytearray()
                    response_too_large = False
                    if res.status_code == 200:
                        async for chunk in res.aiter_bytes(chunk_size=MAX_CHALLENGE_RESPONSE_SIZE + 1):
                            if len(response_body) + len(chunk) > MAX_CHALLENGE_RESPONSE_SIZE:
                                response_too_large = True
                                break
                            response_body.extend(chunk)
                    logger.debug(
                        'attempt %s: final_url=%s status=%s http_version=%s history=%s headers=%s body=%s too_large=%s',
                        attempt + 1,
                        str(res.request.url) if getattr(res, 'history', None) else url,
                        res.status_code,
                        getattr(res, 'http_version', None),
                        [(r.status_code, str(r.url)) for r in getattr(res, 'history', [])],
                        dict(getattr(res, 'headers', {})),
                        bytes(response_body)[:300],
                        response_too_large,
                    )
                if res.status_code == 200 and not response_too_large and bytes(response_body).rstrip() == f'{token}.{jwk.thumbprint()}'.encode():
                    err = False
                else:
                    err = ACMEException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        exctype='incorrectResponse',
                        detail='presented token does not match challenge',
                        new_nonce=new_nonce,
                    )
        except httpx2.TimeoutException as exc:
            logger.debug('attempt %s: timeout %r', attempt + 1, exc)
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='connection', detail='timeout', new_nonce=new_nonce)
        except httpx2.TooManyRedirects as exc:
            logger.debug('attempt %s: too many redirects %r', attempt + 1, exc)
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='incorrectResponse', detail='too many redirects', new_nonce=new_nonce)
        except httpx2.ConnectError as exc:
            logger.debug('attempt %s: connect error %r (cause: %r)', attempt + 1, exc, exc.__cause__)
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='dns', detail='could not resolve address', new_nonce=new_nonce)
        except UnallowedRedirect:
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='incorrectResponse', detail='redirect is not allowed', new_nonce=new_nonce)
        except Exception as exc:  # noqa: BLE001
            logger.debug('attempt %s: unexpected error %r', attempt + 1, exc, exc_info=True)
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='serverInternal', detail='could not validate challenge', new_nonce=new_nonce)
        if err is False:
            logger.debug('attempt %s: success for %s', attempt + 1, domain)
            return  # check successful
        if attempt < 2:
            await asyncio.sleep(3)
    logger.debug('giving up for %s: %s', domain, err.value if isinstance(err, ACMEException) else err)
    raise err  # type: ignore[misc]
