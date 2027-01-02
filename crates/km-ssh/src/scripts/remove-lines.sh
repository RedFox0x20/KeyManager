#!/bin/sh
# Removes lines from the list of keys of the account on a host. Runs on the host.
#
# Reads:  the lines exactly as they are in the list, and then keymanager-end
# Prints: keymanager-end, once the lines are gone
# Ends with 3 if a line is not in the list, 4 if the input is not complete, and 5
# if the list cannot be changed. The list stays as it is then.

umask 077
# In other languages, grep leaves out lines with letters that are not UTF-8.
LC_ALL=C
export LC_ALL

list=~/.ssh/authorized_keys
if [ -L "$list" ]; then
    # The link stays, and the file behind it changes.
    list=$(readlink -f "$list")
fi
[ -f "$list" ] && [ -w "$list" ] || exit 5

lines=$(mktemp "$list.XXXXXX") || exit 5
changed=$(mktemp "$list.XXXXXX") || {
    rm -f "$lines"
    exit 5
}
trap 'rm -f "$lines" "$changed"' EXIT
trap 'exit 5' HUP INT TERM

complete=
while IFS= read -r line; do
    if [ "$line" = keymanager-end ]; then
        complete=yes
        break
    fi
    grep -qxF -- "$line" "$list" || exit 3
    printf '%s\n' "$line" >>"$lines" || exit 5
done
[ -n "$complete" ] && [ -s "$lines" ] || exit 4

# The new file gets the same permissions. The number of lines is compared, so that
# no other key gets lost.
cp -p "$list" "$changed" || exit 5
grep -vxF -f "$lines" "$list" >"$changed"
# 1 means that no line is left.
[ $? -le 1 ] || exit 5
[ "$(grep -cvxF -f "$lines" "$list")" -eq "$(wc -l <"$changed")" ] || exit 5
mv -f "$changed" "$list" || exit 5
echo keymanager-end
