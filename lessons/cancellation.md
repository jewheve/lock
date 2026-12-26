# Track descendants before cancelling the launcher

The [stalled output test](../tests/test_jail.py) waits for the forked producer's first byte, then records the launcher's descendants with `ps`. Looking them up after cancellation could miss an orphan. The local test kernel lacked [`/proc/.../children`](https://man7.org/linux/man-pages/man5/proc_tid_children.5.html), which depends on `CONFIG_PROC_CHILDREN`.

Open a [PID file descriptor](https://man7.org/linux/man-pages/man2/pidfd_open.2.html) for each process while the workload is stable. Check that each is alive before signalling only the launcher, then wait for each descriptor to report exit. This verifies the observed processes even if a PID is reused. A snapshot cannot account for processes created later.
