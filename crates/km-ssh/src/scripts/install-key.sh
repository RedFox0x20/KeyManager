#!/bin/sh
# Lets a key log in to the account on a host. Runs on the host.
#
# Reads:  the public key, as one line
# Prints: keymanager-end, once the list has the key

umask 077
list=~/.ssh/authorized_keys

mkdir -p ~/.ssh && touch "$list" && IFS= read -r key || exit

if ! grep -qxF -- "$key" "$list"; then
    # The last line may have no end.
    if [ -n "$(tail -c1 "$list")" ]; then
        echo >>"$list"
    fi
    printf '%s\n' "$key" >>"$list" || exit
fi
echo keymanager-end
