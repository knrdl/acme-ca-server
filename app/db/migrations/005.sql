-- allow storing badCSR errors on invalid certificate signing requests
alter type acme_error_type add value if not exists 'badCSR';
