# Changelog

## [Unreleased]

- **Breaking change.** Replace `--working-directory` with `--workspace` to set the child's initial
  current directory.
- Added: `launch-as-admin workspace provision|revoke` manages account grants on a specified
  directory. Restricted and AppContainer launches require an explicit workspace and check its ACLs.
- Security: `--restrict-access` rejects workspace paths the managed account can replace by
  renaming or deleting directories, and reports the unsafe permissions.
- Added: `--share-logon-sid` opts interactive launches into the caller's logon SID for native theming and best-effort orange borders; console mode rejects it. It needs no desktop/directory lease.
- Security: These launches use a restricted token that denies caller processes and named objects reachable only through the shared SID. Programs with their own sandbox may not start under it; VS Code needs `--no-sandbox`. The clipboard, screen, keyboard hooks and window messages remain exposed.
- Added: `--allow-caller-access` opts out of that token and prints a warning. It is required to combine `--share-logon-sid` with `--restrict-access` or `--allow-container-creation`. One account cannot run shared-SID sessions with and without it at the same time.
- Security: With `--allow-caller-access`, caller-process memory/termination and named-object access are exposed where ACLs admit the SID. Mitigate untrusted workloads separately with AppContainer or a validated MXC setup; `--restrict-access`, `--low-integrity` and `--allow-container-creation` do not restore that separation. Interactive AppContainer validation remains mandatory when requested.
- Added: `launch-as-borders.exe` colours the borders of every window whose process runs as a specified account. It is a visual aid, not a security boundary.
  - `start --user <account>` runs it in the background without a console; `run --user <account>` runs it until Ctrl+C.
  - `stop` terminates instances of the same executable path that the caller can inspect and terminate. Other users' instances may need an elevated stop.
- Added: `--mode interactive --appcontainer-experimental` runs the GUI target in an AppContainer that carries the caller's logon SID, so its windows are themed. The launcher colours the borders of the account's windows orange. This mode takes no desktop lease and rejects `--restrict-access`, `--low-integrity` and `--allow-container-creation`. The interactive broker request accepts the `appContainer` and `capabilities` fields.
- Security: In this mode the child token holds the caller's logon SID, logged on through a broker-owned trusted LSA connection under a thread-scoped TCB privilege. The broker terminates a child that is not an AppContainer in the caller's session. The AppContainer check denied the caller's processes and session objects in testing, and UIPI blocked messages to caller windows. Objects that grant both the caller's logon SID and all application packages remain reachable. The clipboard and low-level keyboard hooks remain exposed. The container name is registered for SYSTEM only around process creation.
- Tests: Added option and protocol coverage, an interactive AppContainer acceptance case that runs after the other scope tests, and AppContainer read access to the acceptance work directory. The target probe also reports theming and AppContainer state.
- Fixed AppContainer profile navigation in console and interactive launches. The broker leases
  traversal on the profile's parent, typically `C:\Users`, and inheritable Modify access on
  the profile and workspace. Grants respect inherited denies and are released after the last
  job sharing them exits. Abrupt broker termination or moving files outside the leased trees
  can leave grants behind.
- Fixed lease propagation to existing caller-owned workspace contents. The SYSTEM broker
  updates checked objects by handle and skips protected ACLs, reparse points, and multiply linked files.
- Added: `--allow-container-creation` for console and interactive launches. It lets the child start AppContainer-based sandboxes, such as wxc-exec process containers, including targets that load `user32`, such as PowerShell.
  - Console: the console host grants `S-1-15-2-2` (all restricted application packages) access to the launch's hidden session-0 window station and desktop. Without it, container processes fail with `STATUS_DLL_INIT_FAILED (0xC0000142)`. The broker request carries a new console-only `allowContainerCreation` field.
  - Interactive: the lease also grants `READ_CONTROL` on the caller session's `BaseNamedObjects` directory and query, traverse, create object and create subdirectory on `AppContainerNamedObjects`. Without these grants, creating the container fails with `ERROR_ACCESS_DENIED`.
- Security: Interactive: the child can create objects and subdirectories in the caller session's `AppContainerNamedObjects` directory, including pre-creating the namespace of an AppContainer app that has not started yet. Console: every AppContainer process can read and write objects on the launch's hidden desktop; this lasts until the launch's window station is destroyed. Both are opt-in.
- Changed: `--appcontainer-experimental` also grants its container SID `DESKTOP_WRITEOBJECTS` on the console desktop, matching `--allow-container-creation`. Without it, container processes that load `user32` were measured to fail initialization.
- Limitation: wxc-exec fails to create its container at Low integrity, so `--low-integrity` does not combine with it.
- Tests: Added option-parsing, protocol and console-host argument coverage, plus an `--allow-container-creation` mode for the interactive ACL lease probe, which both interactive Sandbox acceptance workflows now also run.

## [1.5.0] - 2026-10-19

- Added: Experimental console-only AppContainer confinement for commands and descendants through `--appcontainer-experimental`, with zero capabilities by default. Repeat `--appcontainer-capability <name-or-SID>` to grant capabilities explicitly.
- Security: AppContainer profiles and inheritable Modify grants on the managed profile and workspace persist after exit, including failed launches. Existing descendants receive grants using the managed account's metadata permissions; protected child ACLs remain unchanged. This is not an exact filesystem allowlist.
- Limitations: AppContainer cannot combine with `--restrict-access` or `--low-integrity`. Network capabilities can permit DNS-service requests; WFP policy and loopback exemptions remain separate controls.
- Tests: Added AppContainer option, protocol, identity and filesystem-scope tests, plus a Windows Sandbox acceptance script.
- Fixed: Re-enabled list-folder on --restrict-access (was too restrictive)

## [1.4.1] - 2026-10-19

- Security: Interactive mode now permits named-object and subdirectory creation in the caller's shared namespace. Predictable names may allow IPC spoofing or denial of service. The grant is non-inheritable, leaves existing object ACLs unchanged, and is removed after the target process tree exits.
- Fixed: Interactive launches temporarily lease the caller session's `BaseNamedObjects` directory to the child's logon SID, restoring named mutex and event access needed by PSReadLine and other applications.
- Fixed: Shared-scope diagnostics follow active logged requests, so a failed or closing launch cannot take final restoration out of another session's text log.
- Clarified: Directory pins prevent rename/deletion by every user until scope restoration; added focused coverage for pin lifetime.

## [1.4.0] - 2026-10-17

- Added: `--restrict-access` for console and interactive launches. It adds a write-restricted token, ensures temporary account-SID denies on each launch, and removes them after the account's last session tree exits. Concurrent restricted sessions share their working directories. `--low-integrity` remains independently available. Read restriction skips empty optical/removable drives reporting "not ready"; other volume and ACL failures still reject launch. Inserted media is considered at the next launch.
- Added: `--log` appends launch steps and read-scope deny/exclusion decisions to the caller's `%LOCALAPPDATA%\launch-as\launch-as.log`. Broker diagnostics also use the Application event log (`launch-as-broker`, event ID 7).
- Security: Read restriction changes only folder DACLs. Tokens lose traversal bypass so base-folder denies also block protected children through ordinary paths. File-ID opens bypass these denies; loose ancestor files and allowed system trees retain normal ACLs. New base folders and mounts need another launch. Remote shares, unmounted volumes, existing handles, and hard-link aliases in allowed trees remain outside this path restriction. Abrupt broker termination can leave temporary denies behind.
- Security: `--low-integrity` labels the profile and working tree using the account's permissions. Labels persist and may be partially applied on failure. This is not a directory allowlist: other writable Low objects remain accessible; remote shares, network access, and services acting on the workload's behalf are outside this control. Access restriction still permits writes granted to its restricting SIDs within accessible paths.
- Fixed: Read-scope enumeration counts loose files against its work budget and checks its deadline during enumeration, bounding preparation work between filesystem calls even in large ancestor folders.
- Fixed: Shared-scope diagnostics follow active logged requests, so a failed or closing launch cannot take final restoration out of another session's text log.
- Tests: Added option/protocol and read/write-scope tests, plus installed-broker Windows Sandbox acceptance for both launch modes, runtime compatibility, descendants, shared-scope lifetime, and failed-launch restoration.

## [1.3.0] - 2026-09-21

- Fixed: Resizing the terminal no longer duplicates or overwrites earlier output (visible with
  full-width content such as Claude Code diffs). `launch-as-conhost.exe` now hosts the target with
  Microsoft's ConPTY 1.24 (`conpty.dll` and `OpenConsole.exe`), which setup installs beside it,
  instead of the inbox Windows ConPTY, which repaints its whole viewport on every resize.
- Security: The installed trust boundary now includes the bundled `conpty.dll` and
  `OpenConsole.exe`; updates to them ship with launch-as, not Windows Update.
- Added: Public `--mode interactive` launches GUI targets on the authenticated caller's shared
  `WinSta0\Default` desktop while retaining an independent managed-account logon SID.
- Security: The launcher holds an exact child-logon-SID desktop ACL lease until the broker reports
  the complete interactive process tree exited; the installed service now retains and enables
  `SeTcbPrivilege` only for cross-session token assignment.
- Tests: Added one fresh Windows Sandbox installed-service acceptance path through the public CLI,
  including caller-session placement, a visible GUI window, independent logon SID, and lease
  release. Crash recovery, RDP, Fast User Switching, launcher disappearance, and broker restart
  remain additional acceptance cases.
- Changed: (internal) Modfying integration tests are now encapsulated by using the Windows Sandbox as
  as test environment.
- Changed: (internal) Restructured source according to the different aspects (admin, broker, common,
  conhost, launcher, protocol, and terminal) to improve maintainability.
- Added: full automated github release workflow

## [1.2.0-preview] - 2026-09-15

- Changed: Setup installs, updates, and uninstalls `launch-as.exe` and `launch-as-admin.exe`
  alongside the broker and console host in `%ProgramFiles%\launch-as`.
- Added: `Setup-LaunchAs.ps1 -Command Install|Update|Uninstall` supports explicit automation;
  `-Force` accepts the corresponding confirmation.
- Security: Setup compares the source and installed `launch-as.exe` product versions as SemVer and
  refuses a downgrade.
- Fixed: A service update preserves an existing authorised caller policy instead of silently
  transferring launch authority to the account that ran the update.

## [1.1.0] - 2026-09-14

- Added: `launch-as-admin create`, explicit `create <account> --takeover`, `list`, `forget`, and
  `delete` for launch-as-managed accounts. Ownership is SID-pinned; forced takeover creates a
  missing account, while unforced takeover rejects it. `delete` affects only accounts owned by
  launch-as, while `forget` leaves the Windows account unchanged.
- Changed: Managed accounts support up to two concurrent sessions each and the broker supports
  four globally. Further launches fail with `session_limit_reached` / `ERROR_BUSY`.
- Changed: The broker rotates each managed-account password per launch, uses it to reset and log
  on to the account, then clears its plaintext copy from memory.
- Changed: `Setup-LaunchAs.ps1` creates or explicitly takes over its default managed account only
  after a successful install or update; takeover replaces the broker-owned password.
- Security: Hardened broker startup and storage against control-pipe squatting, untrusted
  `%ProgramData%` ownership, reparse points, environment-derived data paths, and tampered account
  configuration records.
- Security: Rejects managed accounts with administrative or non-standard privileges, uses a
  privilege-restricted Medium-integrity logon token, validates local working directories before
  launch, and clears generated password buffers.
- Security: Setup self-elevation validates the default account name, preserves paths with spaces,
  and launches PowerShell from `PSHOME` rather than a user-controlled `PATH` lookup.
- Security: Hardened terminal and service boundaries with programmatic pipe ACLs, bounded control
  connections and resize handling, audit-field validation, a dedicated service SID, the service
  privileges required for profile loading, and native binary mitigations.
- Fixed: Setup repairs the enrollment directory before broker startup.
- Fixed: Preserved target exit codes in broker mode; redirected stdin EOF no longer cancels the
  target; terminal shutdown no longer waits indefinitely for console input.
- Fixed: Drains job trees before profile cleanup, bounds failed-session teardown, and always
  releases session and worker capacity.
- Fixed: Correct Windows command-line quoting, immediate Win32 error capture, fail-fast handling
  of failed impersonation reverts, and strict null-terminated Win32 path boundaries.
- Changed: Removed obsolete Credential Manager implementation code. Local CTest no longer registers
  privileged tests, `build.ps1 -RunAllTests` runs their automated coverage in Windows Sandbox and
  offers automated interactive acceptance from a fresh standard guest caller, and no test requires
  a host-installed broker or managed account.

## [1.0.0-preview] - 2026-08-09

- Added: Passwordless, same-pane console launches as an enrolled local standard account.
- Added: Separate logon sessions and a noninteractive desktop for launched console tools; they
  cannot read or terminate the caller's processes or inspect the caller's windows.
- Added: `launch-as-admin` to enroll, list, and unenroll multiple local accounts.
- Changed: An enrolled account runs one session at a time. Its password is generated for each
  launch, used only to log on, then discarded; a second launch fails immediately.
- Added: `Setup-LaunchAs.ps1` for interactive install, update, uninstall, and optional default
  account enrollment.
- Changed: Existing Credential Manager registrations and credential-mode options no longer work;
  enroll accounts through `launch-as-admin` instead.

## [0.3.2] - 2026-07-30

- Changed: Clarified that the returned error code messages are only corresponding win32 codes
- Changed: Using standard Win32 codes to reduce collisions with pass-through child exit codes.
- Fixed: Resizing in `--terminal` sessions
- Fixed: UTF-8 output configuration now runs before internal pseudoconsole-host dispatch.

## [0.3.1] - 2026-07-29

- Changed: Nonzero child exit codes now include the corresponding Windows message.
- Changed: `--terminal` is the sole current-pane option.
- Changed: Saving a prompted credential is opt-in.
- Fixed: Closing the host terminal now ends the related `--terminal` session.
- Fixed: Error codes of launch-as are now propagated properly

## [0.3.0] - 2026-07-28

- Added: First standalone release for launching a program as another local standard user.
- Added: Credential Manager support for remembered, prompted, and unattended starts.
- Added: `--terminal` for Windows Terminal and VS Code panes.
- Changed: Direct invocation is supported alongside the explicit `run` subcommand.

[1.3.0]: https://github.com/fmuecke/launch-as/releases/tag/v1.3.0-preview
[1.2.0-preview]: https://github.com/fmuecke/launch-as/releases/tag/v1.2.0-preview
[1.1.0]: https://github.com/fmuecke/launch-as/releases/tag/v1.1.0
[1.1.0-preview]: https://github.com/fmuecke/launch-as/releases/tag/v1.1.0-preview
[1.0.0-preview]: https://github.com/fmuecke/launch-as/releases/tag/v1.0.0-preview
[0.3.2]: https://github.com/fmuecke/launch-as/releases/tag/v0.3.2
[0.3.1]: https://github.com/fmuecke/launch-as/releases/tag/v0.3.1
[0.3.0]: https://github.com/fmuecke/launch-as/releases/tag/v0.3.0
