from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.verification import PolicyBuilder, Store

from .utils import build_csr

_host = 'example.com'


def _build_ca(with_ski: bool):
    ca_key = rsa.generate_private_key(65537, 2048)
    ca_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Test CA')])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder(
            issuer_name=ca_name,
            subject_name=ca_name,
            serial_number=x509.random_serial_number(),
            not_valid_before=now - timedelta(minutes=5),
            not_valid_after=now + timedelta(days=1),
            public_key=ca_key.public_key(),
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if with_ski:
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
    return builder.sign(ca_key, hashes.SHA256()), ca_key


@pytest.mark.parametrize('ca_with_ski', [True, False])
def test_should_add_key_identifiers_to_issued_certificate(testclient, ca_with_ski):
    from ca.service import generate_cert_sync

    ca_cert, ca_key = _build_ca(with_ski=ca_with_ski)
    csr = build_csr([_host, _host])

    cert, _ = generate_cert_sync(ca_key=ca_key, ca_cert=ca_cert, csr=csr, subject=('dns', _host), san_identifiers=[('dns', _host)])

    ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    assert not ski.critical
    assert ski.value == x509.SubjectKeyIdentifier.from_public_key(csr.public_key())

    aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    assert not aki.critical
    # without a CA SKI, the key identifier is derived from the CA public key (RFC 5280 section 4.2.1.2 method 1), which yields the same value
    assert aki.value.key_identifier == x509.SubjectKeyIdentifier.from_public_key(ca_cert.public_key()).digest
    if ca_with_ski:
        assert aki.value.key_identifier == ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest


def test_issued_certificate_should_pass_strict_chain_verification(testclient):
    from ca.service import generate_cert_sync

    ca_cert, ca_key = _build_ca(with_ski=True)

    cert, _ = generate_cert_sync(ca_key=ca_key, ca_cert=ca_cert, csr=build_csr([_host, _host]), subject=('dns', _host), san_identifiers=[('dns', _host)])

    # the RFC 5280 / CA/B Forum profile enforced by cryptography requires the AKI on end-entity certificates
    verifier = PolicyBuilder().store(Store([ca_cert])).build_server_verifier(x509.DNSName(_host))
    chain = verifier.verify(cert, [])
    assert chain == [cert, ca_cert]
