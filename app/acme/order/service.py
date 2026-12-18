import re

_DNS_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def validate_dns_name(value: str) -> str:
    if not isinstance(value, str) or not value.isascii() or len(value) > 253:
        raise ValueError('must be an ASCII DNS name no longer than 253 characters')

    labels = value.split('.')
    if any(not label or len(label) > 63 or not _DNS_LABEL.fullmatch(label) for label in labels):
        raise ValueError('DNS labels must be 1-63 ASCII letters, digits, or internal hyphens')
    return value
