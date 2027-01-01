#!/bin/sh
# Removes an old key from the list of the account on a host, if its successor is
# there. Runs on the host.
#
# Reads:  the old key and the new one in Base64, each on a line
# Prints: keymanager-end, once the old key is gone
#         keymanager-authority, if nothing was done because of `cert-authority`
# Ends with 3 if the new key is not in the list, 4 if the input is not complete,
# 5 if the list cannot be changed, and 6 if the old key is an authority.
#
# A line with `cert-authority` lets the holders of certificates log in, not the
# key itself. For the new key it does not count. With one for the old key nothing
# is changed, because others may need it.

umask 077
# In other languages, grep leaves out lines with letters that are not UTF-8.
LC_ALL=C
export LC_ALL

list=~/.ssh/authorized_keys
if [ -L "$list" ]; then
    # The link stays, and the file behind it changes.
    list=$(readlink -f "$list")
fi

read -r old && read -r new && [ -n "$old" ] && [ -n "$new" ] || exit 4

# Prints the lines of file $2 that contain $1, without comments.
find_lines() {
    grep -F -- "$1" "$2" | grep -v '^[[:space:]]*#'
}

# Whether the new key can log in with file $1.
new_key_works() {
    find_lines "$new" "$1" | grep -qvi cert-authority
}

# Writes all lines but those of the old key to file $1, which gets the same
# permissions. Their number is compared, so that no other key gets lost.
write_others() {
    cp -p "$list" "$1" || return 1
    grep -vF -- "$old" "$list" >"$1"
    # 1 means that no line is left.
    [ $? -le 1 ] || return 1
    [ "$(grep -cvF -- "$old" "$list")" -eq "$(wc -l <"$1")" ]
}

new_key_works "$list" || exit 3
if find_lines "$old" "$list" | grep -qi cert-authority; then
    echo keymanager-authority
    exit 6
fi

changed=$(mktemp "$list.XXXXXX") || exit 5
if write_others "$changed" && new_key_works "$changed" && mv -f "$changed" "$list"; then
    echo keymanager-end
else
    rm -f "$changed"
    exit 5
fi
