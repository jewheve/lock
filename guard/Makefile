# Installation is deliberately offline. No service starts and no firewall commands.
DESTDIR ?=
LIB = $(DESTDIR)/usr/local/lib/lock-guard
BIN = $(DESTDIR)/usr/local/bin
SBIN = $(DESTDIR)/usr/local/sbin
UNITS = $(DESTDIR)/etc/systemd/system
.PHONY: install test lab verify-units

install:
	@test ! -e "$(DESTDIR)/run/allow-network/guard" || { echo "Retire the previous firewall installation before replacing allow-network" >&2; exit 1; }
	@test ! -e "$(SBIN)/lock-guard" || test "$$(readlink "$(SBIN)/lock-guard")" = /usr/local/lib/lock-guard/lock-guard
	install -d -m 0755 $(LIB) $(SBIN) $(BIN) $(UNITS)
	install -d -m 0700 $(DESTDIR)/etc/lock-guard $(DESTDIR)/var/lib/lock-guard
	install -m 0755 ../allow-network $(BIN)/allow-network
	install -m 0755 lock-guard $(LIB)/lock-guard
	install -m 0644 nf.py runtime.py policy.py engine.nft $(LIB)/
	install -m 0644 systemd/lock-guard.socket systemd/lock-guard.service systemd/lock-guard-boot.service $(UNITS)/
	ln -sfn /usr/local/lib/lock-guard/lock-guard $(SBIN)/lock-guard

test:
	$(CC) -std=gnu11 -Wall -Werror -fsyntax-only tests/check_uapi.c
	/usr/bin/python3 -IBS -m unittest discover -s tests -p 'test_*.py' -v
	/usr/bin/python3 -IBS ../tests/test_2.py -v
	/usr/bin/python3 -IBS ../tests/test_goal2.py -v

lab:
	/usr/bin/python3 -IBS ../tests/test_2.py --ownership

verify-units:
	systemd-analyze verify --generators=no --man=no systemd/lock-guard.socket systemd/lock-guard.service systemd/lock-guard-boot.service
