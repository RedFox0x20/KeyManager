#!/bin/sh
# Deletes a key that the account on a host has itself. Runs on the host.
#
# Reads:  the name of the file in ~/.ssh, and the public key in Base64, each on a line
# Prints: keymanager-end, once the files are gone
# Ends with 3 if the file holds another key or is missing, 4 if the input is not
# complete, and 5 if a file cannot be deleted.

LC_ALL=C
export LC_ALL
read -r name && read -r key && [ -n "$name" ] && [ -n "$key" ] || exit 4
file=~/.ssh/$name

[ -f "$file.pub" ] && grep -qF -- "$key" "$file.pub" || exit 3
# The public key goes last. If something fails before, the key is still found.
for ending in '' -cert.pub .pub; do
    rm -f -- "$file$ending" || exit 5
done
echo keymanager-end
