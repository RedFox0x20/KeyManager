#!/bin/sh
# Adds lines to the list of keys of the account on a host, unless they are there
# already. Runs on the host.
#
# Reads:  the lines
# Prints: keymanager-start, and keymanager-end once the list has all lines
# Ends with 5 if the list is missing or cannot be changed.

echo keymanager-start
umask 077
list=~/.ssh/authorized_keys
[ -f "$list" ] || exit 5

# A line without an end was cut off on the way, and is left out.
while IFS= read -r line; do
    if grep -qxF -- "$line" "$list"; then
        continue
    fi
    # The last line of the list may have no end either.
    if [ -n "$(tail -c1 "$list")" ]; then
        echo >>"$list" || exit 5
    fi
    printf '%s\n' "$line" >>"$list" || exit 5
done
echo keymanager-end
