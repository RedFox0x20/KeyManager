#!/bin/sh
# Replaces the SSH configuration of the account on a host, and keeps a copy of the
# old one in ~/.ssh/backups. Runs on the host.
#
# Reads:  what read-config.sh printed about the file, on one line
#         the number of bytes of the new contents, on one line
#         the new contents
# Prints: keymanager-end once the file has the new contents
# Ends with 4 if the input is not complete, 5 if the file cannot be changed, and
# 6 if it is not the same any more.

umask 077
IFS= read -r before && read -r size || exit 4
folder=~/.ssh
config=$folder/config
mkdir -p "$folder" || exit 5

new=$(mktemp "$folder/.km-XXXXXX") || exit 5
trap 'rm -f "$new"' EXIT
trap 'exit 5' HUP INT TERM
if [ -e "$config" ]; then
    # The new file gets the same permissions.
    cp -p "$config" "$new" || exit 5
fi
cat >"$new" || exit 5
[ "$(wc -c <"$new")" -eq "$size" ] || exit 4

if [ -L "$config" ]; then
    now=linked
elif [ ! -e "$config" ]; then
    now=missing
else
    now=$(cksum <"$config") || exit 5
fi
[ "$now" = "$before" ] || exit 6

if [ -e "$config" ]; then
    mkdir -p "$folder/backups" &&
        cp -p "$config" "$folder/backups/config.$(date +%Y%m%d-%H%M%S)" || exit 5
fi
mv -f "$new" "$config" || exit 5
echo keymanager-end
