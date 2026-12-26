# Installation is deliberately offline. No service starts and no firewall commands.
DESTDIR ?=
.PHONY: install check-uapi test lab verify-units

install:
	../jail install --destdir "$(if $(DESTDIR),$(DESTDIR),/)"

check-uapi:
	$(CC) -std=gnu11 -Wall -Werror -fsyntax-only tests/check_uapi.c

test: check-uapi
	/usr/bin/python3 -IBS -m unittest discover -s tests -p 'test_*.py' -v
	/usr/bin/python3 -IBS ../tests/test_2.py -v
	/usr/bin/python3 -IBS ../tests/test_goal2.py -v

lab:
	/usr/bin/python3 -IBS ../tests/test_2.py --ownership

verify-units:
	systemd-analyze verify --generators=no --man=no systemd/jail-network.socket systemd/jail-network.service systemd/jail-network-boot.service
