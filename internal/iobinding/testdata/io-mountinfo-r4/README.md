# Public I/O R4 host inventory regression

This is the complete failure-time host mountinfo from the frozen native candidate
`db5af63bfe4f1a42600c488ba904b5d9a15d53f2`, VM
`5e1d5dbe-2318-4db3-a6b9-888a957be981`, boot
`b161c1dc-a628-445f-94c8-6b21eec41218`. Create failed in the separate iobinding
parser with `invalid mountinfo field shape`; it did not reach Start. The nsfs row
is kernel evidence, not a path or live authority for a test or cleanup operation.

Original archive: `acceptance-public-io-low-impact-20261030-r4/runs/public-io/after-teardown.tar.gz`.
Member: `opt/m5-public-io/evidence/failure-host-mountinfo.raw`.
Archive SHA256: `1b7326c9aa2874ffc29506e69ac093db9a7af463847474b11bec438a17c8da37`.
Raw SHA256: `0ff1eeac7b7712007c15002091f29ff5ac4072d3ba1bfd8fa1c11697afc99632`.

Ubuntu kernel `Ubuntu-6.8.0-138.138`, `fs/nsfs.c:249`, `nsfs_show_path`
[emits the namespace type and inode](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/tree/fs/nsfs.c?h=Ubuntu-6.8.0-138.138#n249).
The source SHA256 previously retained in the mountroots research archive is
`6c301a7a9efc1df69b85c56dcb729de1fa09b44993796bfd81619cf20a0f1c97`.
Tests retain the original raw line digest; no normalization creates source authority.
