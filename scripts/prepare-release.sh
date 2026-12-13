#!/usr/bin/env bash
#
# Sets the release version in bar-descriptor.xml and prints the normalized
# version (without a leading "v") on stdout.
#
set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <version>" >&2
    exit 2
fi

version="${1#v}"

if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "error: version must be MAJOR.MINOR.PATCH (got '$1')" >&2
    exit 2
fi

descriptor="$(git rev-parse --show-toplevel)/bar-descriptor.xml"
if [ ! -f "$descriptor" ]; then
    echo "error: bar-descriptor.xml not found" >&2
    exit 1
fi

sed -i -E \
    -e "s#(<versionNumber>)[^<]*(</versionNumber>)#\1${version}\2#" \
    -e "s#(<versionLabel>)[^<]*(</versionLabel>)#\1${version}\2#" \
    "$descriptor"

printf '%s\n' "$version"
