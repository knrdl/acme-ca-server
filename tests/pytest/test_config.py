from typing import Literal

import pytest
from pydantic import ValidationError


def test_should_parse_prevalidated_domains(testclient):
    from config import AcmeSettings

    settings = AcmeSettings(prevalidated_domains='acc1:Host1.example.org, host2.example.org\n\nacc2:host3.example.org\nacc1:host4.example.org\n')

    assert settings.prevalidated_domains == {
        'acc1': frozenset({'host1.example.org', 'host2.example.org', 'host4.example.org'}),
        'acc2': frozenset({'host3.example.org'}),
    }


def test_acme_redirect_hosts_are_disabled_by_default(monkeypatch):
    from config import AcmeSettings

    monkeypatch.delenv('ACME_VALIDATION_REDIRECT_HOSTS', raising=False)

    assert AcmeSettings().validation_redirect_hosts == frozenset()


def test_acme_redirect_hosts_env_var(monkeypatch):
    from config import AcmeSettings

    monkeypatch.setenv('ACME_VALIDATION_REDIRECT_HOSTS', 'certmgr.example.org, certmgr2.example.org')

    assert AcmeSettings().validation_redirect_hosts == frozenset({'certmgr.example.org', 'certmgr2.example.org'})


@pytest.mark.parametrize('value', ['acc1', 'acc1:', ':host1.example.org', 'acc1:host1.example.org\nbroken'])
def test_should_reject_malformed_prevalidated_domains(testclient, value):
    from config import AcmeSettings

    with pytest.raises(ValidationError, match='Invalid entry'):
        AcmeSettings(prevalidated_domains=value)


def test_should_reject_multiple_accounts_on_one_prevalidated_domain_line(testclient):
    from config import AcmeSettings

    with pytest.raises(ValidationError, match='not a valid DNS hostname'):
        AcmeSettings(prevalidated_domains='acc1:host1.example.org,acc2:host2.example.org')


@pytest.mark.parametrize(
    'address',
    [
        'mailto:user@example.org',
        'mailto:user.name+tag@sub.example.org',
        'mailto:a@b.co',
        'mailto:user@example',
        'mailto:user@localhost',
    ],
)
def test_default_mail_target_regex_accepts_valid_addresses(testclient, address):
    from config import AcmeSettings

    assert AcmeSettings().mailto_target_regex_pattern.fullmatch(address)


@pytest.mark.parametrize(
    'address',
    [
        'mailto:user@example.org\nBcc: victim@example.org',
        'mailto:user@example.org\r\nX-Injected: 1',
        'mailto:user name@example.org',
        'mailto:user@@example.org',
        'mailto:.user@example.org',
        'mailto:user..name@example.org',
        'mailto:user@example..org',
        'mailto:user@-example.org',
        'mailto:user@example-.org',
        'mailto:user@',
        'mailto:user@.local',
        'mailto:user@example.org.',
        'mailto:user@exam_ple.org',
        'mailto:user@example.org\n',
    ],
)
def test_default_mail_target_regex_rejects_invalid_addresses(testclient, address):
    from config import AcmeSettings

    assert not AcmeSettings().mailto_target_regex_pattern.fullmatch(address)


@pytest.mark.parametrize('field', ['mail_target_regex', 'target_domain_regex'])
def test_should_warn_about_regex_patterns_that_are_not_lowercase(field: Literal['mail_target_regex', 'target_domain_regex'], caplog):
    from config import AcmeSettings

    settings = AcmeSettings(**{field: r'[A-Z]+\.example\.org'})

    assert getattr(settings, field).pattern == r'[A-Z]+\.example\.org'
    assert 'Regex pattern should be lowercase only' in caplog.text


@pytest.mark.parametrize(
    ('pattern', 'expected'),
    [
        (r'[^@]+@example\.org', r'^mailto:[^@]+@example\.org$'),
        (r' ^[^@]+@example\.org$ ', r'^mailto:[^@]+@example\.org$'),
    ],
)
def test_mailto_target_regex_pattern_is_anchored(pattern: str, expected: str):
    from config import AcmeSettings

    settings = AcmeSettings(mail_target_regex=pattern)

    assert settings.mailto_target_regex_pattern.pattern == expected
    assert settings.mailto_target_regex_pattern.fullmatch('mailto:user@example.org')
    assert not settings.mailto_target_regex_pattern.fullmatch('mailto:user@example.org.attacker')


@pytest.mark.parametrize(
    ('pattern', 'expected'),
    [
        (r'[a-z]+\.example\.org', r'^[a-z]+\.example\.org$'),
        (r' ^[a-z]+\.example\.org$ ', r'^[a-z]+\.example\.org$'),
    ],
)
def test_target_domain_regex_pattern_is_anchored(pattern: str, expected: str):
    from config import AcmeSettings

    settings = AcmeSettings(target_domain_regex=pattern)

    assert settings.target_domain_regex_pattern.pattern == expected
    assert settings.target_domain_regex_pattern.fullmatch('host.example.org')
    assert not settings.target_domain_regex_pattern.fullmatch('evilhost.example.org.attacker.net')


def test_should_reject_prevalidated_domains_not_matching_target_domain_regex(testclient):
    from config import AcmeSettings

    # default regex disallows wildcards and domains without a dot
    for domain in ['*.example.org', 'localhost']:
        with pytest.raises(ValidationError, match='does not match acme_target_domain_regex'):
            AcmeSettings(prevalidated_domains=f'acc1:host1.example.org,{domain}')

    with pytest.raises(ValidationError, match='does not match acme_target_domain_regex'):
        AcmeSettings(target_domain_regex=r'[^\*]+\.example\.org', prevalidated_domains='acc1:host1.example.net')


def test_should_default_to_no_ip_subnets(testclient):
    from config import AcmeSettings

    assert AcmeSettings().target_ip_subnets == frozenset()


def test_should_parse_target_ip_subnets(testclient):
    from ipaddress import ip_address

    from config import AcmeSettings

    settings = AcmeSettings(target_ip_subnets='192.168.1.0/24, fd00:db8::/64')

    assert {str(subnet) for subnet in settings.target_ip_subnets} == {'192.168.1.0/24', 'fd00:db8::/64'}
    assert settings.is_ip_allowed(ip_address('192.168.1.5'))
    assert settings.is_ip_allowed(ip_address('fd00:db8::5'))
    assert not settings.is_ip_allowed(ip_address('10.0.0.1'))


@pytest.mark.parametrize('value', ['not-a-subnet', '192.168.1.0/33', 'fd00:db8::/129'])
def test_should_reject_invalid_target_ip_subnets(testclient, value):
    from config import AcmeSettings

    with pytest.raises(ValidationError, match='acme_target_ip_subnets'):
        AcmeSettings(target_ip_subnets=value)


def test_should_reject_ip_in_prevalidated_domains(testclient):
    from config import AcmeSettings

    # prevalidated_domains only contains domains; an IP must use prevalidated_ip_subnets instead
    with pytest.raises(ValidationError, match='acme_prevalidated_ip_subnets'):
        AcmeSettings(prevalidated_domains='acc1:192.0.2.1')

    with pytest.raises(ValidationError, match='acme_prevalidated_ip_subnets'):
        AcmeSettings(target_ip_subnets='192.0.2.0/24', prevalidated_domains='acc1:192.0.2.1')


def test_should_default_to_no_prevalidated_ip_subnets(testclient):
    from config import AcmeSettings

    assert AcmeSettings().prevalidated_ip_subnets == {}


def test_should_parse_prevalidated_ip_subnets(testclient):
    from config import AcmeSettings

    settings = AcmeSettings(
        target_ip_subnets='192.168.0.0/16, fd00::/8, 10.0.0.0/8',
        prevalidated_ip_subnets='acc1:192.168.1.0/24, fd00:db8::/64\nacc2:10.0.0.0/8',
    )

    assert {str(subnet) for subnet in settings.prevalidated_ip_subnets['acc1']} == {'192.168.1.0/24', 'fd00:db8::/64'}
    assert {str(subnet) for subnet in settings.prevalidated_ip_subnets['acc2']} == {'10.0.0.0/8'}


@pytest.mark.parametrize(
    ('target_ip_subnets', 'prevalidated_ip_subnets'),
    [
        ('', 'acc1:192.0.2.0/24'),
        ('192.0.2.0/24', 'acc1:192.0.3.0/24'),
        ('192.0.2.0/24', 'acc1:192.0.0.0/16'),
        ('192.0.2.0/24', 'acc1:2001:db8::/32'),
    ],
)
def test_should_reject_prevalidated_ip_subnets_outside_target_ip_subnets(monkeypatch, target_ip_subnets, prevalidated_ip_subnets):
    monkeypatch.setenv('ca_enabled', 'false')
    monkeypatch.setenv('external_url', 'https://localhost/')
    monkeypatch.setenv('db_dsn', 'postgresql://test:test@localhost/test')

    from config import AcmeSettings

    with pytest.raises(ValidationError, match='not within acme_target_ip_subnets'):
        AcmeSettings(target_ip_subnets=target_ip_subnets, prevalidated_ip_subnets=prevalidated_ip_subnets)


@pytest.mark.parametrize('value', ['acc1', 'acc1:', ':192.168.1.0/24', 'acc1:192.168.1.0/24\nbroken', 'acc1:not-a-subnet'])
def test_should_reject_malformed_prevalidated_ip_subnets(testclient, value):
    from config import AcmeSettings

    with pytest.raises(ValidationError, match='Invalid entry'):
        AcmeSettings(prevalidated_ip_subnets=value)


@pytest.mark.parametrize(
    'domain',
    [
        'bad label.example.org',
        '-host.example.org',
        'host-.example.org',
        'host..example.org',
        'host.example.org.',
        'a' * 64 + '.example.org',
        'host.example.org' + 'a' * 240,
        'host_name.example.org',
    ],
)
def test_should_reject_invalid_prevalidated_dns_names(domain):
    from config import AcmeSettings

    with pytest.raises(ValidationError, match='DNS'):
        AcmeSettings(prevalidated_domains=f'acc1:{domain}')


def test_should_accept_valid_prevalidated_dns_name():
    from config import AcmeSettings

    settings = AcmeSettings(prevalidated_domains='acc1:host-1.example.org\nacc2:xn--mnchen-3ya.example.org\nacc3:münchen.example.org')

    assert settings.prevalidated_domains == {
        'acc1': frozenset({'host-1.example.org'}),
        'acc2': frozenset({'xn--mnchen-3ya.example.org'}),
        'acc3': frozenset({'xn--mnchen-3ya.example.org'}),
    }


def test_should_normalize_directly_provided_prevalidated_domains():
    from config import AcmeSettings

    settings = AcmeSettings(prevalidated_domains={'acc1': frozenset({'HOST-1.example.org', 'München.example.org'})})

    assert settings.prevalidated_domains == {'acc1': frozenset({'host-1.example.org', 'xn--mnchen-3ya.example.org'})}


@pytest.mark.parametrize('domain', ['a' * 63 + '.example.org', '.'.join(['a' * 63] * 3 + ['a' * 61])])
def test_should_accept_dns_name_length_limits(domain):
    from config import AcmeSettings

    settings = AcmeSettings(prevalidated_domains=f'acc1:{domain}')

    assert settings.prevalidated_domains == {'acc1': frozenset({domain})}


def test_should_accept_prevalidated_domains_matching_custom_target_domain_regex(testclient):
    from config import AcmeSettings

    settings = AcmeSettings(target_domain_regex=r'[^\*]+\.example\.org', prevalidated_domains='acc1:host1.example.org')

    assert settings.prevalidated_domains == {'acc1': frozenset({'host1.example.org'})}


def test_should_match_whole_domain_against_target_domain_regex(testclient):
    from config import AcmeSettings

    with pytest.raises(ValidationError, match='does not match acme_target_domain_regex'):
        AcmeSettings(target_domain_regex=r'host1\.example\.org', prevalidated_domains='acc1:evilhost1.example.org.attacker.net')
