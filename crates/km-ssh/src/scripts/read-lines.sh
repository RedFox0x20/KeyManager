#!/bin/sh
# Prints the lines of two keys in the list of the account on a host, so that the
# new key can get the same restrictions as the old one. Runs on the host.
#
# Reads:  the old key and the new one in Base64, each on a line
# Prints: keymanager-old, and the lines of the old key
#         keymanager-new, and the lines of the new key
#         keymanager-more, and the lines of the old key in the other file that
#         servers read by default
#         keymanager-end
# Ends with 4 if the input is not complete, and 5 if a list cannot be read.

# In other languages, grep leaves out lines with letters that are not UTF-8.
LC_ALL=C
export LC_ALL
list=~/.ssh/authorized_keys

read -r old && read -r new && [ -n "$old" ] && [ -n "$new" ] || exit 4

# Prints the lines of file $2 that contain $1.
find_lines() {
    [ -e "$2" ] || return 0
    grep -F -- "$1" "$2"
    # 1 means that there are none.
    [ $? -le 1 ] || exit 5
}

echo keymanager-old
find_lines "$old" "$list"
echo keymanager-new
find_lines "$new" "$list"
echo keymanager-more
find_lines "$old" "${list}2"
echo keymanager-end
