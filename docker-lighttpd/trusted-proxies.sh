#!/bin/sh

set -eu
set -f

IFS=', '

printf 'extforward.forwarder = (\n'

for ip in ${TRUSTED_PROXIES:-}; do
    case "$ip" in
        *[!0-9a-fA-F:./]*)
            echo "Invalid proxy address: $ip" >&2
            exit 1
            ;;
    esac

    printf '    "%s" => "trust",\n' "$ip"
done

printf ')\n'