# safe-grep is a hardened, deny-by-default ripgrep wrapper.
# See LICENSE for copyright and license details.

PREFIX = /usr/local

all: lint test

install:
	mkdir -p ${DESTDIR}${PREFIX}/bin
	cp -f safe-grep ${DESTDIR}${PREFIX}/bin/safe-grep
	chmod 755 ${DESTDIR}${PREFIX}/bin/safe-grep

uninstall:
	rm -f ${DESTDIR}${PREFIX}/bin/safe-grep

test:
	bash test/canary.sh

lint:
	shellcheck safe-grep test/canary.sh
	bash -n safe-grep
	bash -n test/canary.sh

.PHONY: all install uninstall test lint
