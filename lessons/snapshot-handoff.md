# Rewind sealed snapshots before handing them to Bubblewrap

In Bubblewrap 0.12.0, [`--ro-bind-data` copies the descriptor into a temporary file](https://github.com/containers/bubblewrap/blob/v0.12.0/bubblewrap.c#L1549-L1579). Its [copy loop](https://github.com/containers/bubblewrap/blob/v0.12.0/utils.c#L550-L575) calls `read` at the current offset until EOF. A descriptor left at the end of a nonempty snapshot would produce an empty file.

In [`jail`](../jail), keep the seek to offset zero in `seal()` after the last write. Copying inputs in chunks bounds the launcher's read buffer. The sealed snapshot and Bubblewrap's temporary copy still need storage during setup.
