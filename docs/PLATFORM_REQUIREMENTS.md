# Platform requirements

Check what your host supports with:

```bash
python -m agent_governance capabilities
```

Missing capabilities are reported, never assumed. Tests that need a missing capability are skipped and reported as UNSUPPORTED.

## Offline framework (deterministic suite, mock live runs, validator, scanner)

- **Any OS** with Python **3.11 or newer**. Developed with 3.12. No network access and no credentials are needed.
- **PyYAML 6.0.2** (`requirements-dev.txt`), only for the Compose checks in `validate`. Without it those checks report UNAVAILABLE.
- **`git`**, optionally, for the VCS functional scenario (otherwise NOT_APPLICABLE).

## Kernel isolation (`governance/sandbox/`)

| Requirement | Why | Probe |
|---|---|---|
| Linux, unprivileged user namespaces enabled (`kernel.unprivileged_userns_clone=1`; on Ubuntu 24.04+, also an AppArmor `userns` allowance) | `unshare --user --mount` provides the clean `$HOME` overlay. | `capabilities.unshare_user_mount` |
| Landlock LSM enabled (kernel 5.13 or newer, `lsm=` includes `landlock`), plus the compiled `agent-landlock` helper (`make build-landlock`, or `--landlock-bin PATH`) | Path-beneath confinement. | `capabilities.landlock` reports the kernel only. The sandbox additionally requires the helper binary and fails closed without it. |

Inside Docker, the default seccomp profile blocks `unshare(CLONE_NEWUSER)`, so the sandbox **fails closed**. You can either:

- run the sandbox on a Linux host or VM directly; or
- supply a reviewed custom seccomp profile.

The repository does not ship or apply a loosened profile.

## Syscall telemetry (`governance/auditd/`)

| Requirement | Probe |
|---|---|
| Linux `strace`, with ptrace permitted (`kernel.yama.ptrace_scope` ≤ 1, and no seccomp ptrace block) | `capabilities.strace` |
| Kernel auditd (`auditctl` with CAP_AUDIT_CONTROL), for the shipped `agent-governance.rules`. Not used by the default collector. | `capabilities.auditd` |

## Container stacks

- Docker Engine with Compose v2.24 or newer. The Compose files use the `env_file` `required:` key, which needs Compose 2.24+.
- Create the admin tokens first with `make secrets`. They are written under `./secrets/`, which is gitignored and never printed.
- `make up-governed` runs `validate` first and refuses to start on any FAIL.

## Verification-host status (December 2026)

- **Linux cloud container, 2026-12-19 (Linux 6.18.44 x86_64 (glibc 2.39), Python 3.13.18, PyYAML 6.0.3, `unshare`, `strace`, `gcc`, Landlock ABI v7; no `auditctl`, no Docker daemon):** all 100 tests ran, none skipped. This is the first host on which **Landlock enforcement** executed: `KernelSandbox` (namespace + Landlock: home credentials hidden, a path outside home and workspace denied for read and write, workspace and `/dev/null` writable, missing helper fails closed) and `DegradedModeDoesNotGrantRealHome` passed, and `benchmarks/scripted_functional.py` passed 8/8 in strict sandboxed mode with layers `env-scrub, landlock-abi-v7, mount-namespace`. **Unavailable here:** kernel `auditd` and Docker, so image builds and Compose runtime isolation remain unverified. One host and one kernel; not a portability claim.

- **Earlier Linux host, first audit, as recorded at the time and not re-run (Ubuntu 24.04, `Linux-6.18.65-x86_64`, Python 3.12, PyYAML 6.0.1; the validator then had 78 checks):** `linux`, `unshare_user_mount`, `strace`, `gcc`, and `docker` daemon were available. Real user+mount namespace confinement (`MountNamespaceSandbox`), `strace` syscall collection + unified retrospective monitoring (`RealTracing`), `agent_landlock.c` compilation (`LandlockHelperBuild`), and PyYAML Compose static validation (78 PASS, 0 FAIL) all executed and passed. **Unavailable on this kernel/environment:** Landlock LSM (`errno=38` / `ENOSYS`, so `KernelSandbox` skipped as `UNSUPPORTED` and strict sandboxed mode failed closed), kernel `auditd` (`auditctl` not installed), and live Docker image pulls (offline). See LIMITATIONS.
