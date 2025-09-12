#!/usr/bin/env sh

MYDIR="$(dirname ${0})"
cd "${MYDIR}"

git subtree pull --squash --prefix=qhexedit2 'https://github.com/Simsys/qhexedit2.git' master
