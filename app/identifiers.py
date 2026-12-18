from ipaddress import IPv4Address, IPv6Address
from typing import Literal

from pydantic import IPvAnyAddress, TypeAdapter

IdentifierType = Literal['dns', 'ip']
Identifier = tuple[IdentifierType, str]

_ip_address_adapter: TypeAdapter[IPv4Address | IPv6Address] = TypeAdapter(IPvAnyAddress)


def parse_ip(value: str) -> IPv4Address | IPv6Address:
    """Parse and normalize an IPv4/IPv6 address using pydantic (raises pydantic.ValidationError if invalid)."""
    return _ip_address_adapter.validate_python(value)


def https_url(identifier_type: IdentifierType, value: str) -> str:
    """Build an HTTPS URL for an identifier, bracketing IPv6 literals as required."""
    host = f'[{value}]' if identifier_type == 'ip' and ':' in value else value
    return f'https://{host}'
