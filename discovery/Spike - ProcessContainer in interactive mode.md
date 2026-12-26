# ProcessContainer in interactive mode

Investigated: 2026-11-12 on the host (Windows 11 26300, `wxc-exec.exe` 1.0.1, VS Code
1.146). Updates [MXC host plan](MXC-Host-Plan.md): the plan's PSEC startup gate passes in
`--mode interactive`. The session-0 console blocker was not retested.

## Goal

Run an account entirely inside a container that bounds the whole profile, without making
the profile Low integrity.

## Why not the launch-as AppContainer

`--appcontainer-experimental` relies on DACL grants for a package SID. For a whole profile
that breaks down:

- A Low-IL container cannot write through a Medium no-write-up label despite a Modify
  ACE, so the profile must be labelled Low.
- Non-AppContainer Low-IL processes get no access at all to objects whose DACL holds a
  package-SID ACE. The VS Code installer failed this way: its second stage starts Low
  because the extracted file inherits the profile's Low label.
- Installers set protected DACLs (VS Code: `D:PAI`), which cut the inherited grant.
- `C:\Users` grants no AppContainer access. pwsh `cd` and Node's `fs.realpathSync` fail on
  every profile path. Only a non-inheritable `(RA)` grant on `C:\Users` fixes it.
- The container name hashes the working directory, so package ACEs accumulate on the
  profile (four seen).
- Crashpad cannot create its global named pipe, and Chromium's sandbox fails.

## Result

This works and starts VS Code:

```text
launch-as.exe --user AgentSandbox --working-directory C:\AgentSandbox --mode interactive
    --allow-container-creation -- C:\AgentSandbox\mxc\wxc-exec.exe --config <policy>
  -> contained pwsh -> Code.exe --no-sandbox
```

| Observation | Evidence |
| --- | --- |
| The contained process is an AppContainer token | Low IL, package SID, three capability SIDs |
| Path policy overrides integrity labels | A file was written to `AppData\Roaming` (inherited Medium NW, no container ACE). Its label and the folder's DACL were unchanged |
| No ACL changes | `wxc-exec --probe`: `needsDaclAugmentation: false`; `fallback.allowDaclMutation: false` |
| Crashpad works | A crash dump was written from inside the container |

Requirements found:

- **`--allow-container-creation`.** Without it, `CreateProcessW` with
  `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT` fails with error 5. Presumably the
  window-station ACE is missing; not isolated.
- **Profile variables with `inheritDefaultEnv: false`.** VS Code throws on a missing
  `USERPROFILE`. `APPDATA`, `HOMEDRIVE`/`HOMEPATH` and `TEMP`/`TMP` must point to rw paths.
- **`ALL APPLICATION PACKAGES` (`S-1-15-2-1`) RX on the Electron install folder.** Electron
  aborts otherwise (`install_dir_access.cc`). Updates probably reset the grant.
- **`--no-sandbox`.** Without it the Chromium sandbox hits a `CHECK` (`0x80000003`,
  undiagnosed). Accepted: the container already bounds the whole process tree.

## Integration options

MXC creates the container from the calling identity (plain `CreateProcessW`). The caller
must therefore run as the account, not inside the SYSTEM broker.

| Option | Assessment |
| --- | --- |
| `wxc-exec.exe` as the target | Works today without code changes. Microsoft-signed, MIT, versioned JSON schema, `--config-base64` |
| Own host on MXC (`mxc_ffi.dll` C ABI, or the Rust crates as in the plan) | Same mechanism, own process. Worth it for PSEC-only guards, stdio/terminal control or no extra CLI layer |
| `processmodel.dll` directly | No. Absent from SDK headers 10.0.26100 and 10.0.28000, partly `Experimental_*`, binary PSEC spec |

Recommendation: start with `wxc-exec.exe` and move to an own host only for a concrete
need. Both keep MXC as the abstraction over the undocumented OS API.

## Policy ownership

The plan accepts user-editable policy. The playground shows what that costs: the policy
granted rw on `C:\AgentSandbox`, which also holds `wxc.config` and `wxc-exec.exe`. The
container can broaden its own policy for the next start, or replace the executor.

To make the bound hold across starts:

- install `wxc-exec.exe` under `Program Files`,
- keep policies where the account cannot write,
- have the broker pass the policy itself (`--config-base64`),
- reject policies whose writable paths cover the executor or the policies.

## launch-as integration (considerations, not decisions)

agent-win-sandbox orchestrates launch-as, `wfp-lock`, `allowproxy` and the startup checks.
It already enrols per-account configuration, so the container policy can be one more
enrolled entry.

**Fixed wiring.** For a container account, launch-as starts its own `wxc-exec.exe` from
the install directory and takes no free command line. It passes the enrolled policy via
`--config-base64` and checks the executor's signature or hash. A per-call `--config` would
not hold: AgentSandbox is in `LaunchAs Access` and could relaunch itself with a broader
policy. Before launch, the broker rejects policies whose writable paths cover the launch-as
install, the executor or the policy store.

**Other modes for maintenance.** Plain interactive and console modes could stay so the
human user can install software or do work that fails inside the container. The account
is then no longer always contained, so the bound depends on who may request those modes:

- Gate modes per caller in the enrollment: the human caller may use uncontained modes, the
  account itself may only use the container. Otherwise an agent inside the container can
  open its own uncontained session. Check why AgentSandbox is in `LaunchAs Access` at all.
- Reverse persistence: the container can write the whole profile. Anything an uncontained
  session runs automatically becomes an escape once maintenance starts, such as PowerShell
  profiles, VS Code extensions, settings and tasks, git hooks and config, npm/pip scripts,
  and `HKCU` Run keys or shell extensions if the container can write HKCU.

Mitigations against reverse persistence, by effort:

1. Discipline: start maintenance sessions with `-NoProfile` and do not open
   container-edited workspaces there.
2. launch-as starts uncontained modes for container accounts with fixed, profile-free
   defaults (for example `pwsh -NoProfile`).
3. Install from a separate account into `Program Files`, so the container only reads it.
   This does not cover per-user installs such as VS Code's user setup.

**Window borders.** Not needed: the unthemed frame already marks sandbox windows.

## runas instead of launch-as

`runas /user:agentsandbox "wxc-exec.exe --config …"` also starts the container. runas
shares the caller's logon SID, which launch-as was built to avoid. Probe
(`OpenProcess` on the caller's `explorer.exe`):

| Caller | Result |
| --- | --- |
| AgentSandbox via runas, uncontained (Medium) | Query and `VM_READ` granted; `VM_WRITE`, `CREATE_THREAD` denied |
| AgentSandbox via runas, inside wxc (Low, AppContainer) | All denied, including `QUERY_LIMITED_INFORMATION` |
| fmuec on the container's own processes | `VM_READ` granted (via the shared logon SID; harmless direction) |

The AppContainer access check, not the integrity level, blocks the contained tree. runas
is therefore safe only for the container path. `wxc-exec.exe` itself still runs
uncontained with read access to the caller's processes, so the executor and policy must
be outside the account's write reach. Maintenance sessions without a container still
need launch-as. Do not use `/savecred`: it lets any caller process start anything as the
account.

Contained processes can outlive their starter: windowless `explorer.exe` instances
remained after use.

## Open

- Whether the window-station ACE is the only reason `--allow-container-creation` is needed.
  If so, a container option could set it implicitly.
- Teardown when launch-as or `wxc-exec` dies early (job ownership, orphaned containers).
- Console mode (session 0) against [MXC issue #1465][mxc-session-zero].
- Network: the configured proxy covers only WinHTTP; Node and Electron traffic may bypass
  it. The egress default was `deny`, so this concerns proxy-mediated access, not leaks.

[mxc-session-zero]: https://github.com/microsoft/mxc/issues/1465
