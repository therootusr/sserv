#!/bin/sh

# <container>:/app/{config,static} is to be made available externally.
# SEE ALSO: Dockerfile header comment (#5).

chown -R sserv:sserv /app
# gosu dep avoidable with changes suggested in Dockerfile header comment (#5).
# master.key is only read if --log_encrypted_creds is passed (via "$@").
exec /tmp/gosu sserv:sserv /app/sserv \
    --log_dir=/app/logs \
    --server_cert_file=/app/config/server.cert \
    --server_key_file=/app/config/server.key \
    --master_key_file=/app/config/master.key \
    --server_asset_dir=/app/static "$@"
