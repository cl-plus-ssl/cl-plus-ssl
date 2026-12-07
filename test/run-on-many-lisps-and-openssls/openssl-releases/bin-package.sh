# Simple way:
#tar -czvf openssl-releases-bin.tgz bin/

# Instead of packaging everything like above, let's
# exclude the <release>/share/doc/, <release>/share/man/,
# <release>/include/ and all *.a files.
#
# This reduces the .tgz package by two thirds.
#
# How the command works:
#
# --exclude excludes files and directories
# that match the patter. The --anchored, --no-anchored
# and --no-wildcards-match-slash modify how the patterns
# work in the --exclude parameters that follow.
#
# --no-wildcards-match-slash means the * does not match
# the directory separator, in result it only matches
# one level.
#
# --anchored means the patter must match from the
# file name beginnning, as a prefix.
#
# --no-anchored allows the pattern to start at any /

tar \
    --anchored --no-wildcards-match-slash \
    --exclude='bin/*/share/doc' \
    --exclude='bin/*/share/man' \
    --exclude='bin/*/include' \
    --no-anchored \
    --exclude='*.a' \
    -czvf openssl-releases-bin.tgz bin/

# for dry run replace the last line with:
#    -cvf /dev/null bin/

