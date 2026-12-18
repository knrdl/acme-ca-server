-- support IP addresses as ACME identifiers
alter table authorizations rename column domain to identifier_value;
alter table authorizations rename constraint authorizations_domain_lowercase to authorizations_identifier_value_lowercase;

alter table authorizations alter column identifier_value type text using identifier_value::text;

drop domain domain_name;

alter table authorizations
    add column identifier_type text not null default 'dns',
    add constraint authorizations_identifier_type_check check (identifier_type in ('dns', 'ip'));

alter table authorizations alter column identifier_type drop default;

alter table authorizations
    add constraint authorizations_identifier_value_check check (
        case identifier_type
            when 'dns' then identifier_value ~ '^.+\.[^\.]+$'
            -- disallowing slash to exclude subnets, only real ips.
            when 'ip' then identifier_value !~ '/' and family(identifier_value::inet) in (4, 6)
            else false
        end
    );
