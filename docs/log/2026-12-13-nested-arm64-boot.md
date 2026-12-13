# Nested sandbox boot on arm64

## Reason

`airlock start` inside an arm64 Linux sandbox (KVM enabled) failed after
the disk creation:

```
vsock connect to port 1024 failed after 7 attempts in 30s:
vsock CONNECT to port 1024: no answer in time
```

The `serial.log` of the inner VM was empty. The cloud-hypervisor backend
gave `console=ttyS0` to the kernel, but on arm64 the cloud-hypervisor
serial device is a PL011 UART (`ttyAMA0`). The kernel output went
nowhere.

With `ttyAMA0`, the log showed that the guest boots, but slowly. The
slowdown is spread over all of the boot, and it grows with the VM
memory size. Manual cloud-hypervisor boots (2 vCPUs, time to
`Run /init`):

| Memory | Time to `/init` |
| ------ | --------------- |
| 1 GiB  | ~2.5 s          |
| 2 GiB  | ~7 s            |
| 4 GiB  | ~14-19 s        |
| 16 GiB | not in 30 s     |

The vCPU count and `shared=on|off` had no effect. The default memory is
half of the host RAM (16 GiB here), so the boot did not complete before
the 30 s vsock deadline. With `[vm] memory = "1 GB"` the nested sandbox
started in ~3.5 s, also with 18 vCPUs.

The outer sandbox runs the airlock arm64 kernel. Its config has no
transparent huge pages (the arm64 config is a minimal fragment, and THP
is off by default in Kconfig; the x86_64 config has it). cloud-hypervisor
logs "Failed to mark pages as THP eligible". Without THP, the outer
kernel maps the inner guest memory in 4 KiB pages. Under nested
virtualization each such mapping is expensive, so the cost grows with
the memory size. The measurements below confirm that huge pages remove
the slowdown.

## Changes

* The cloud-hypervisor backend uses `console=ttyAMA0` on arm64 and
  `console=ttyS0` on x86_64.
* The arm64 kernel config enables `CONFIG_TRANSPARENT_HUGEPAGE` with
  the `madvise` mode. cloud-hypervisor asks for huge pages with
  `madvise`.
* The guest kernel command line of all backends has
  `transparent_hugepage_shmem=advise`, so THP also applies to the shared
  memory of a nested VM.

## Verification

* The serial log of the inner VM now shows the kernel output on arm64.
* With the rebuilt kernel, THP alone was not sufficient. Private memory
  booted fast (16 GiB: `/init` at 0.9 s), but the VM memory of airlock
  is shared memory (`shared=on`). THP for shared memory has a separate
  setting, and its default is `never`. 16 GiB shared memory still took
  ~20 s to `/init`.
* After `echo advise > /sys/kernel/mm/transparent_hugepage/shmem_enabled`
  in the outer sandbox, 16 GiB shared memory reached `/init` in 1.1 s,
  and `airlock start -- echo hello` with the default memory (16 GiB,
  18 vCPUs) completed in 1.9 s.
* The kernel command line now has `transparent_hugepage_shmem=advise`
  (Linux 6.13 and later), so the outer sandbox has this setting at boot.
  This step needs a new outer airlock binary to verify.
