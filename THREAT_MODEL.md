<!-- Project URL: https://github.com/fmuecke/launch-as -->

# Threat model and security assessment

Assessment date: 2026-09-15. Source baseline:
`45209b376a59c673592e80002202513c77917304`.

Interactive-path update: 2026-09-23, working tree based on
`6a8d5582a3e2133076e5da43ae475bc3b146a731`.

## 1. Assessment summary

`launch-as` reduces the damage a workload can cause by running it under a managed local
account, with an independent logon SID by default and reduced token privileges. A LocalSystem broker
owns password generation, logon, and process creation. The public client receives console terminal
I/O and status, or coordinates a temporary interactive-desktop ACL lease, without receiving the
account password or a reusable primary token. Public interactive mode can place a GUI target on the
caller's shared desktop while preserving broker ownership of those secrets and handles.

The central security claim is conditional: the workload should not gain access to the caller's
processes through the caller's logon SID unless `--allow-caller-access` is used without separate
confinement. Console mode also keeps the workload off the caller's
interactive desktop; interactive mode deliberately opens that UI surface. Files, services, network
endpoints, and other objects that already admit the managed account remain accessible. A distinct
logon SID does not override permissive object ACLs.

This is an alternate-account launcher with blast-radius controls. It provides no VM, container,
filesystem allow-list, network isolation, or isolation between workloads sharing
one managed account. The privileged broker is part of the trusted computing base: a broker
compromise can compromise the host.

The optional `--restrict-access` flag adds a write-restricted token, including the target
user, logon SID, and Everyone for Windows runtime compatibility. It leaves integrity unchanged
and permits writes wherever those SIDs have write access within accessible paths.
The broker rejects existing reparse components and checks the permanent workspace and ancestor
ACLs before widening the read scope. It rejects rights that let the managed account rename or
delete path components or change their ACLs. Workspace contents can remain writable and
deletable. The replacement check protects directory names against rename and deletion.
A writable workspace can still permit in-place reparse changes. The broker opens workspace
components without following reparse points for validation and filesystem preparation.
Both `--restrict-access` and AppContainer reject workspaces at or below the managed user's profile.
Both require an explicit workspace path with a valid ACL. Only the authenticated elevated
administrator can provision or revoke a workspace grant. SYSTEM applies durable root grants
directly to the managed account SID and propagates their inheritance on checked descendant handles.
Revocation requires the account's broker sessions to finish. The broker tracks sessions by SID
across account name variants and records workspace directory identities and original grants in
its protected data directory. Revocation can resolve a renamed directory by identity. Existing
handles and independent Windows grants can still permit access.
The broker checks for namespace changes during revocation and keeps cleanup pending if the
workspace changes during the walk.
Objects that leave the workspace, become multiply linked, or acquire protected ACLs can retain
account grants. An identical inherited entry carried in from outside the tree can be removed
when the workspace's inheritance is revoked.
The independent `--low-integrity` flag lowers integrity to Low. Both flags can be combined.

In console mode, `--appcontainer-experimental` instead applies Windows AppContainer security capabilities to
the command created by the terminal host. Descendants inherit confinement. The terminal host
remains outside the container. In interactive mode the broker confines the target itself, and
the token carries the caller's logon SID so the Themes service serves it. The AppContainer
check, not an independent logon SID, then separates the target from the caller's processes and
session objects; objects that also grant all application packages remain reachable. The broker
terminates a target that is not an AppContainer in the caller's session, and takes no desktop
lease. The default capability list is empty; explicit capabilities
expand access, and network capabilities can authorize DNS-service requests. It cannot combine
with the other token restriction flags. The broker leases inheritable Modify access on the
managed profile and selected workspace roots, plus non-inheriting traverse and read-attributes
access on the profile's parent. Each grant is shared by directory and package SID and released
after the last job using it exits. The AppContainer profile persists and is keyed by account,
workspace path and resolved capabilities. Explicit inheritable Medium labels can still block
new-file creation. Existing Windows AppContainer grants remain effective.
Preparation verifies the managed account's read/write/execute access on the registered
workspace handle before changing its ACL. The broker checks the path against that
directory identity without following reparse points before and after suspended process creation.
The SYSTEM broker updates each descendant on a handle opened relative to its pinned parent.
It skips reparse points, multiply linked files, and protected child ACLs. Each update adds or
removes the package ACE on that object and preserves existing denies. Setup limits the
walk's size and duration. Cleanup traverses deeper trees in bounded batches, with ACL
edits locked one object at a time. The broker repeats cleanup if names change during the walk
and defers remaining batches when teardown reaches its budget or another operation holds the ACL
lock. New children inherit normally. Objects
can retain grants if they leave the tree, acquire another hard link, or become protected.
Objects moved into the tree during the lease can lose matching independently inherited package
grants. Abrupt broker termination can leave grants behind.
External WFP policy and separately prepared loopback exemptions remain the
network boundary. A reachable service resolving attacker-controlled names on behalf of the
workload can still provide an exfiltration path. Never run unrelated unconfined programs as the
managed account.
Interactive `--share-logon-sid` explicitly opts out of the independent-logon-SID separation even
without an AppContainer. It enables native theming and best-effort orange borders, and requires
interactive mode. The broker derives the shared SID from the authenticated caller and validates
the child's SID and session before resume. Shared-SID launches take no desktop/directory lease.
By default the broker gives the child a fully restricted token whose restricting SIDs omit the
shared logon SID, and verifies this before resume. Objects that admit the child only through that
SID, including default caller processes, events and sections, then deny all access. The restricting
SIDs include `RESTRICTED` for the desktop and the window manager's SIDs for theming and the session
named-object directory. These depend on undocumented object DACLs. Remaining limits:

- An object that grants both the logon SID and a restricting SID (for example `Everyone`, `Users`,
  `RESTRICTED` or a window manager SID) stays accessible.
- The clipboard, screen contents, keyboard hooks and window messages stay exposed.
- Same-account processes can control each other. The broker rejects overlapping restricted and
  `--allow-caller-access` sessions of one account, but cannot see processes that outlive a session
  outside its Job, such as ones created through WMI or Task Scheduler.

The explicit `--allow-caller-access` opt-out removes this token.
Without separate confinement, caller-SID ACL grants can allow caller-process memory reads,
termination and named-object read/write access, as demonstrated by the theming probes.
Neither `--restrict-access` nor `--low-integrity` restores this separation. Deployments must mitigate
it separately for untrusted workloads, such as with an AppContainer or a workload-validated MXC
configuration. `--allow-container-creation` does not itself confine anything; the initial process
and any unconfined children retain this access even if a descendant later enters a container.
The launcher does not establish or verify MXC confinement. An explicit `--share-logon-sid` alongside
interactive AppContainer mode does not relax the broker's AppContainer validation.

Access restriction also adds temporary account-SID denies on existing
excluded base folders of mounted local volumes. Individual file DACLs are never changed,
and the added ACEs do not propagate into child trees. The profile, accumulated working directories,
Windows, and both Program Files trees retain their normal ACL permissions. Denies also cover
siblings along allowed-path ancestors. The token permanently loses `SeChangeNotifyPrivilege`,
making base-folder traversal denies effective for ordinary paths even with protected child DACLs.
Temporary traversal grants preserve access to allowed roots and their ancestors where needed.
The account's existing working-set privilege is retained disabled for runtime compatibility;
all other privileges are removed. Working-set adjustment does not bypass file ACLs.
Interactive startup gets account-scoped traversal grants on the native `\Sessions`,
`\Sessions\<id>`, and `\Sessions\<id>\Windows` directories. These grant no object creation or
enumeration and are removed with the account scope.
Owner-rights denies prevent the target from removing folder denies through implicit `WRITE_DAC` access.
The broker pins modified objects, ensures denies on each launch, and removes its entries only
after the account's last session tree exits. Mixed restricted/unrestricted sessions are rejected.
Directory pins also prevent every user from renaming or deleting visited directories until
restoration releases the handles. This host-wide sharing restriction includes allowed roots,
their ancestors, and denied base folders; it prevents path replacement while ACLs are leased.
This is a local path restriction: loose files in allowed-path ancestors, remote shares,
unmounted volumes, file-ID opens, pre-opened handles, hard-link aliases in allowed trees,
and services acting for the workload are outside it.
New base folders, mounts, and media inserted into a skipped empty optical or removable drive
are not covered until another launch. Loaded
filesystems without persistent ACL support still fail preparation. Same-account sessions share
the union of working directories until the final close. Allowed system trees may still contain
writable objects. Abrupt broker termination can leave the temporary denies behind; restoration
failure is audited and the account scope remains reserved until restoration can succeed.
With `--low-integrity`, the broker prepares Low labels on the managed account's profile and
working tree while impersonating that account, without granting new DACL
rights. Labels persist; inaccessible existing children and links are skipped. Preparation rejects
system roots and fails if either selected root cannot be labelled or verified. This is a label
boundary, not a path allowlist: other writable Low objects, previously prepared directories,
remote shares, and deputies remain outside the two-tree claim. Unconfined programs of the same
account must not later execute workload-controlled profile content.

**Assessment status:** the original assessment was source-based, with deployment assumptions and
open validation items below. The interactive-path update passed the 44-test host suite plus one
fresh installed-service end-to-end Windows Sandbox acceptance through the public CLI. That run
covered normal completion, not crash recovery, RDP, Fast User Switching, launcher disappearance,
or broker restart, and it does not establish that every deployed installation satisfies the full
model.

## 2. Scope and assumptions

### In scope

- `launch-as.exe`, `launch-as-admin.exe`, `launch-as-broker.exe`, and `launch-as-conhost.exe`.
- The bundled Microsoft ConPTY: `launch-as-conhost.exe` loads `conpty.dll` by absolute path from
  the protected install directory (its dependencies only from System32), and `conpty.dll` starts
  the `OpenConsole.exe` beside it as the target account. Both files inherit the install-directory
  protection; their security fixes ship only with a launch-as update, not with Windows Update.
- Installation and update through `Setup-LaunchAs.ps1` and the native installer.
- Local control and terminal pipes, request parsing, caller authorization, account management,
  password handling, token validation, profile loading, ConPTY, and job teardown.
- Protected installation files and `%ProgramData%\launch-as` configuration.
- A hostile console or GUI program, including its dependencies, scripts, descendants, terminal
  output, and windows.

The [broker specification](launch-as-broker-spec.md) contains future design work as well as the
current contract. This assessment follows the source where they differ. The private GUI request
path is implemented but is not exposed by the public CLI and has not passed one installed-service
end-to-end acceptance test. Proposed profile-specific executable policies are not implemented.

### Required deployment assumptions

1. Windows, its kernel, account database, Service Control Manager, and privileged administrators
   are trusted. Administrator, SYSTEM, kernel, and offline disk attackers are outside the boundary.
2. Installation uses trusted package contents. The source directory cannot be modified by an
   untrusted principal during elevated installation. Installed files and their ancestors remain
   protected against replacement, ownership changes, and redirection.
3. Each managed account has only the groups, object permissions, and application credentials
   appropriate for its workload. An account used for unrelated privileged services or tasks is
   unsuitable even if it is not in Administrators.
4. The authorized caller account is trusted to select any managed account and arbitrary executable.
   Authorization identifies an account, not a particular signed client binary or a human gesture.
5. Filesystem ACLs, network policy, local service authorization, and secret provisioning are
   configured separately wherever workload access must be restricted.

## 3. Assets and adversaries

| Asset | Required protection |
| --- | --- |
| Host and LocalSystem broker | Untrusted requests and workloads must not obtain privileged execution or handles. |
| Caller processes, tokens, desktop, and private files | Avoid inherited caller identity and unintended access through UI, IPC, or object permissions. |
| Managed-account passwords and live tokens | Keep them inside the privileged logon path; do not expose them through supported client interfaces. |
| Caller policy, account SID records, ownership flags, and HMAC key | Prevent unauthorized changes that redirect launches or destructive account operations. |
| Installed executables and service configuration | Prevent unprivileged replacement or reconfiguration. |
| Workload state and terminal input/output | Keep unrelated accounts out; treat workload output and same-account peers as untrusted. |
| Session availability and cleanup | Bound admission and terminate processes associated with disconnected sessions. |
| Audit events | Record useful attribution without account passwords or sensitive command lines. |

Relevant adversaries are a malicious managed-account workload; another unprivileged local
account; a compromised authorized caller; and malicious files, packages, or remote responses
consumed by the workload. A compromised authorized caller already has the documented launch
authority, but must not gain account-management authority without elevation. Remote users are
not intended control-pipe clients; a network attacker can still influence network-connected
workloads.

## 4. Data flow and trust boundaries

```mermaid
flowchart TD
    Admin[Elevated administrator and setup] -->|Install binaries and service; set caller policy| Broker[LocalSystem broker]
    Admin -->|Elevated management requests| Control[Local control pipe]
    Client[Authorized caller: launch-as.exe] -->|Account, argv, working directory, pipe names| Control
    Control -->|Capture actual caller token; authorize; parse| Broker
    Store[Protected caller policy and HMAC account records] --> Broker
    Broker -->|Reset password; independent logon| Windows[Windows account and token APIs]
    Windows -->|Validated restricted token| Broker
    Broker -->|Create suspended; assign job; validate logon SID; resume| Host[Managed-account console host]
    Host -->|ConPTY and process creation| Workload[Console workload and descendants]
    Client <-->|Input, output, resize: separate named pipes| Host
    Workload <-->|Managed-account permissions| Resources[Files, profile, local services, network]
    Broker -->|Allow, reject, configuration, teardown events| Audit[Windows Application Event Log]
```

The important boundaries are:

- **Installation to privileged execution:** administrator-selected files become service code.
- **Caller to broker:** requests cross from a normal process into LocalSystem. Pipe names,
  request IDs, account names, arguments, and paths are untrusted input.
- **Broker to managed account:** only the fixed installed console host is created by the broker;
  that host starts the requested executable under the managed account.
- **Workload to human terminal:** terminal bytes intentionally cross back into the caller's UI.
- **Managed account to host resources:** Windows object permissions and external policy determine
  access. The launcher does not add a workspace or network boundary.

## 5. Implemented controls and their limits

### Caller authorization and protocol

[BrokerServiceRuntime.cpp](src/BrokerServiceRuntime.cpp),
[BrokerPipeServer.cpp](src/BrokerPipeServer.cpp), and
[BrokerCallerPolicy.cpp](src/BrokerCallerPolicy.cpp) implement:

- A local message-mode control pipe with remote-client rejection and a protected DACL.
- SYSTEM/Administrators access plus the configured caller's explicit `0x0012008B` rights. These
  caller rights omit permission to create additional server instances. Windows aliases
  `FILE_APPEND_DATA` and `FILE_CREATE_PIPE_INSTANCE`, so generic write access requires care.
  See [Microsoft's named-pipe access rules](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights).
- First-instance creation for the initial broker pipe.
- Pipe-client impersonation to capture user SID, logon SID, session ID, and elevation; immediate
  reversion; and a cross-check against the connecting process's primary-token user SID.
  Failed reversion triggers process fail-fast.
- Exact caller-SID authorization for launch and management. Management changes additionally
  require elevation and confirmation; listing does not require elevation. Confirmation is a
  protocol intent flag, not an independent security boundary.

[BrokerProtocol.cpp](src/BrokerProtocol.cpp) uses a versioned, bounded parser: 64 KiB messages,
at most 64 arguments, and validated identifiers and pipe names. The interactive object
accepts only a lease pipe and nonce; attempts to supply session or SID identity are rejected as
unknown fields. The broker instead supplies caller session and logon SID from pipe-client
impersonation. Request IDs correlate responses; they do not authenticate the server.

### Account ownership, secrets, and token creation

[BrokerRegistration.cpp](src/BrokerRegistration.cpp) requires a managed ownership record and
matches the current account SID before resetting its password or deleting it. Reusing a deleted
account's name does not automatically transfer ownership. Records in
[BrokerEnrollmentStore.cpp](src/BrokerEnrollmentStore.cpp) authenticate their header, SID, and
ownership flags with HMAC-SHA256; legacy records do not confer managed ownership. The key is a
local protected file, so HMAC does not protect against administrators or compromise of both the
store and key. It is not a rollback-prevention mechanism.

[BrokerDataDirectory.cpp](src/BrokerDataDirectory.cpp) creates protected directories admitting
SYSTEM, Administrators, and the service SID when available. Existing directories must have a
trusted owner and must not themselves be reparse points. These checks are stronger than simply
applying a new DACL to an attacker-owned directory.

[BrokerPassword.cpp](src/BrokerPassword.cpp) generates 32-character passwords using the Windows
cryptographic RNG and explicitly clears its password buffers. A launch serializes password reset,
`LogonUserW`, and process creation against other launches and management operations. The temporary
plaintext is cleared after the logon attempt. This does not erase Windows-owned authentication
state or invalidate already running sessions.

[BrokerLogonToken.cpp](src/BrokerLogonToken.cpp) validates the local account SID, rejects any
Administrators SID in the token, checks directly assigned privileges and minted-token privileges
against an allow-list, and applies `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`. It requires
Medium integrity and no enabled privilege other than `SeChangeNotifyPrivilege` afterward.
No restricting SID list or general group-removal policy is supplied. Privilege reduction therefore
does not remove access granted by an account SID or retained group SID. See
[Microsoft's restricted-token API](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken).

### Process, desktop, and handle separation

[BrokerProcessLauncher.cpp](src/BrokerProcessLauncher.cpp) creates the fixed installed console
host with `CreateProcessAsUserW`, a target-user environment, and a loaded target profile. The
broker supplies no interactive desktop and performs no hop into the caller's session. Before
resume it assigns the host to a job and rejects a host logon SID equal to the captured caller SID
for that logon session. The runtime check compares extracted logon SIDs; the installed probe must
also verify absence of the caller's logon SID from the complete child `TokenGroups`.

The explicit inherited-handle list contains only NUL input and the exit-report/diagnostic pipe
writers. It does not contain a primary token or the broker control pipe. The deprivileged
[console host](src/PseudoConsoleHost.cpp) opens terminal pipes by name and starts the requested
executable without general handle inheritance.

The public interactive path assigns the restricted target token to the authenticated caller's
captured session, acquires a nonce-bound lease for the target token's own logon SID, and creates the
target suspended on `WinSta0\\Default`. The broker, not the coordinator, retains the target token,
process, profile, Job, and lease connection. At service startup, before accepting requests, the
broker disables `SeTcbPrivilege` on its process token and stops if that adjustment fails. This
establishes a disabled baseline because LocalSystem starts with TCB enabled; the privilege remains
present so temporary thread-token copies can enable it. Session assignment enables TCB on a
temporary self-impersonation token belonging only to the worker thread. The worker reverts before
leasing the desktop, loading the profile, or creating the process, including on assignment failure;
it never re-enables TCB on the shared process token. Existing impersonation is rejected, and failed
reversion terminates the broker rather than continuing with the temporary privileged identity.
This follows [Microsoft's thread-token privilege guidance](https://devblogs.microsoft.com/oldnewthing/20190531-00/?p=102532).
The SYSTEM Sandbox regression starts with TCB enabled, calls the production startup adjustment,
then overlaps two assignments and checks that the process privilege stays disabled and both
successful and denied assignments revert. Installed-service acceptance also inspects the running
broker's process token after the GUI launch and requires TCB to remain present but disabled.

The temporary, non-inheriting logon-SID ACEs grant this tested compatibility set:

| Object | Mask | Granted rights |
| --- | --- | --- |
| `WinSta0` | `0x00020366` | `READ_CONTROL`, `WINSTA_READATTRIBUTES`, `WINSTA_ACCESSCLIPBOARD`, `WINSTA_ACCESSGLOBALATOMS`, `WINSTA_EXITWINDOWS`, `WINSTA_ENUMERATE`, `WINSTA_READSCREEN` |
| `Default` desktop | `0x000200CF` | `READ_CONTROL`, `DESKTOP_CREATEMENU`, `DESKTOP_CREATEWINDOW`, `DESKTOP_ENUMERATE`, `DESKTOP_HOOKCONTROL`, `DESKTOP_READOBJECTS`, `DESKTOP_WRITEOBJECTS` |
| `\Sessions\<caller-session>\BaseNamedObjects` | `0x0000000F` | `DIRECTORY_QUERY`, `DIRECTORY_TRAVERSE`, `DIRECTORY_CREATE_OBJECT`, `DIRECTORY_CREATE_SUBDIRECTORY` |

`--allow-container-creation` changes the interactive lease:

| Object | Mask | Granted rights |
| --- | --- | --- |
| `\Sessions\<caller-session>\BaseNamedObjects` | `0x0002000F` | The default rights plus `READ_CONTROL` |
| `\Sessions\<caller-session>\AppContainerNamedObjects` | `0x0000000F` | `DIRECTORY_QUERY`, `DIRECTORY_TRAVERSE`, `DIRECTORY_CREATE_OBJECT`, `DIRECTORY_CREATE_SUBDIRECTORY` |

Without both grants, a child that creates an AppContainer (lowbox) token fails `CreateProcess`
with `ERROR_ACCESS_DENIED`; wxc-exec process containers are one example. On 2026-11-11 a fresh
Sandbox measured this minimum by varying each grant in an interactive session.
`READ_CONTROL` on `BaseNamedObjects` alone failed, the `AppContainerNamedObjects` grant alone
failed, and `WRITE_DAC`, `WRITE_OWNER` or `DELETE` could not replace `READ_CONTROL`. The
window-station and desktop masks needed no change. The installed broker then ran wxc-exec through
`launch-as --mode interactive`: it failed without the switch and succeeded with it.

In console mode the child stays in session 0 on a hidden per-logon window station
(`Service-0x0-<logon>$`) whose DACL grants only the managed account and Administrators. Container
processes need an AppContainer ACE there as well, or `user32` initialization fails with
`STATUS_DLL_INIT_FAILED`. Targets that never load `user32`, such as `cmd.exe`, are unaffected.
With the switch, the broker passes `--allow-container-creation` to the console host. The host runs
as the managed account, which has `WRITE_DAC` on its own window station, and before starting the
target it adds these ACEs:

| Object | Trustee | Mask | Granted rights |
| --- | --- | --- | --- |
| Console window station | `S-1-15-2-2` | `0x00020023` | `READ_CONTROL`, `WINSTA_ENUMDESKTOPS`, `WINSTA_READATTRIBUTES`, `WINSTA_ACCESSGLOBALATOMS` |
| Its `Default` desktop | `S-1-15-2-2` | `0x00020081` | `READ_CONTROL`, `DESKTOP_READOBJECTS`, `DESKTOP_WRITEOBJECTS` |

`--appcontainer-experimental` grants its own container SID the same window-station and desktop
masks; it previously granted only `DESKTOP_READOBJECTS` on the desktop.

`S-1-15-2-2` (all restricted application packages) also matches least-privilege containers. On
2026-11-11 a fresh Sandbox measured these masks with PowerShell inside wxc-exec. Desktop masks
without `DESKTOP_WRITEOBJECTS` failed, and no hook, journal, switch-desktop or create-window right
was needed. PowerShell 7.6 inside wxc-exec then failed without the switch and succeeded with it,
in console mode (session 0) and interactive mode (session 1). With `--low-integrity`, wxc-exec
failed earlier, at `CreateProcessSecurityEnvironment` with access denied.

**Security limitation: console window station.** Any AppContainer process that can reach the
launch's hidden window station can read and write objects on its desktop, including the managed
account's console-host windows. The ACEs grant no hooks, journaling, desktop switching or DAC
changes. User Interface Privilege Isolation (UIPI) still applies between Low-integrity containers
and Medium-integrity windows. The ACEs are not removed explicitly; they disappear when the
window station is destroyed at the end of the launch's logon.

**Security limitation: AppContainer namespace.** With the switch, the child can create objects
and subdirectories in the caller session's `AppContainerNamedObjects` directory. It can pre-create
`AppContainerNamedObjects\<package-SID>` for an AppContainer app of the caller's that has not
started yet, potentially spoofing that app's IPC or denying it service. `READ_CONTROL` on
`BaseNamedObjects` discloses only that directory's DACL. These directory grants are opt-in,
apply only to interactive leases, don't inherit, and are removed with the rest of the lease. They
grant no `WRITE_DAC` or `WRITE_OWNER`. Without the switch, the lease is unchanged.

**Security limitation: shared named-object namespace.** Win32 needs directory creation rights
before resolving named mutexes and events, including `Global\` event opens. Interactive mode
leases these rights to the child's independent logon SID so applications such as PSReadLine can
initialize. This lets the child create objects or subdirectories in the caller's session namespace.
It can pre-create predictable names, potentially spoofing IPC or causing denial of service in
applications that trust those names. The grant is non-inheritable and does not change existing
object ACLs, grant directory `WRITE_DAC`/`WRITE_OWNER`, or add the caller's logon SID to the child.
Removal deletes only the lease ACE after the target tree exits; it does not revoke acquired
handles or delete objects kept alive elsewhere. This is a compatibility tradeoff, not kernel-object
namespace isolation. Use a separate session or VM when that isolation is required.
Abrupt coordinator termination can leave the grant in place; crash cleanup remains unverified.
The caller must already have `READ_CONTROL` and `WRITE_DAC` on the leased objects. A different
account started inside someone else's desktop session may lack these rights; acquisition then
fails. Sandbox fixtures explicitly provision these coordinator rights for their synthetic caller.

On 2026-09-26, each candidate right was removed individually and checked through
`Invoke-LauncherAcceptanceInWindowsSandbox.ps1`, including the installed broker and public GUI
launch. Successful reductions accumulated; the rejected reduction was restored before continuing.

| Right removed | Installed GUI acceptance result |
| --- | --- |
| `WINSTA_EXITWINDOWS` | Failed: the GUI target exited without writing its report. Restoring the right restored passing acceptance; retained. |
| `DESKTOP_JOURNALRECORD` | Passed; removed. |
| `DESKTOP_JOURNALPLAYBACK` | Passed; removed. |
| `DESKTOP_SWITCHDESKTOP` | Passed; removed. |
| `WINSTA_CREATEDESKTOP` | Passed; removed. |
| `WINSTA_WRITEATTRIBUTES` | Passed; removed. |
| `WINSTA_ENUMDESKTOPS` | Passed; removed. |

The ACL probe checks the exact masks and cleanup, including the named-object directory; the GUI
probe checks caller-session placement, independent logon SID, named mutex and global event access,
visible window creation, normal exit, and lease release. These results do
not prove a universal minimum or compatibility with every GUI application. The grant omits
`WRITE_DAC`, `WRITE_OWNER`, and `DELETE`; it does not negate permissions supplied by other ACEs.
Remaining rights still expose clipboard, screen, hooks, and window-station logoff capabilities;
see Microsoft's [window-station rights](https://learn.microsoft.com/en-us/windows/win32/winstation/window-station-security-and-access-rights)
and [desktop rights](https://learn.microsoft.com/en-us/windows/win32/winstation/desktop-security-and-access-rights).
Shared-desktop UI interaction is explicitly accepted in this mode;
the independent target logon SID is intended to keep the caller-process surface closed.

The independent token removes the intended path through the caller's logon-SID default ACEs.
It does not prove denial against processes with permissive custom DACLs, account/group grants,
or other accessible IPC endpoints. Noninteractive placement must likewise be validated by actual
window-station and desktop access probes, not by a desktop name or an empty window list alone.

### Terminal and lifecycle

[TerminalBridge.cpp](src/TerminalBridge.cpp) creates random, first-instance, single-instance
terminal pipes restricted to SYSTEM, the caller, and the managed account. The host connects with
anonymous security quality of service, preventing the terminal server from obtaining its logon
identity through pipe impersonation. The control client uses identification-only quality of
service. These levels limit impersonation; they do not authenticate the opposite endpoint. See
[Microsoft's CreateFile security flags](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew).

Each console session has a kill-on-close job. Control disconnect, service stop, and launch failure
drive job termination. The implementation admits four sessions globally, two per account, and
eight pipe workers, with bounded request I/O waits. These bounds limit broker admission, not
workload CPU, memory, disk, process count, network use, or repeated launch frequency.

For an interactive launch, control disconnect does not end the session. The broker worker
owns the detached Job until the complete tree exits; service stop or another teardown path
terminates and waits for the Job before releasing the desktop lease. This normal ordering is
covered by focused worker tests and a fresh installed-service Sandbox acceptance through the public
CLI. Coordinator or broker crash recovery, RDP, Fast User Switching, and launcher disappearance
remain open.

Jobs cover associated processes. Work delegated to another service or mechanism outside the job
is not automatically contained; Microsoft explicitly documents exceptions to child association.
See [job-object behavior](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects).

## 6. Threat assessment

Priorities are qualitative remediation/validation priorities, not CVSS scores or claims of a
reproduced exploit. **High** means host privilege or major data exposure if the stated condition
holds; **Medium** means meaningful disclosure, interference, or availability loss; **Low** means
limited impact or an assurance gap. Accepted limits still require deployment decisions.

| ID | Threat and consequence | Controls and residual assessment |
| --- | --- | --- |
| T1 | Another account sends forged launch or elevated management requests. | Pipe ACL, actual-token identity, caller-SID comparison, elevation checks, and strict parsing address this boundary. Direct clients must be tested; CLI validation is insufficient. **High impact; controlled in source, live enforcement unverified.** |
| T2 | A local process impersonates the broker while its pipe is absent. | First-instance creation prevents the real service from joining an existing name; identification-only client access limits token misuse. The client does not authenticate the server before sending the request. **Medium; open gap G1.** |
| T3 | Malicious input exploits broker parsing, account operations, path handling, or Windows APIs. | Bounded protocol, local SID checks, privilege reduction, and fixed host path reduce exposure. Broker code still processes attacker-influenced data as SYSTEM. **High impact; residual trusted-code risk, with G3 requiring targeted validation.** |
| T4 | A workload reads caller memory or controls the interactive desktop. | Independent logon, suspended-host validation, and noninteractive placement address inherited identity/UI access. Explicit object grants and unrelated local-service weaknesses remain. **High impact; installed negative-access probes required.** |
| T5 | A workload reads/exfiltrates accessible files, attacks localhost services, or modifies a shared repository later executed by the caller. | The managed account's ACLs and external network/service policies govern access. No launcher allow-list prevents these actions. **High where sensitive resources are exposed; accepted scope limit.** |
| T6 | One session steals another session's data or interferes with its terminal. | Different accounts have different identities; same-account sessions share account permissions, profile, HKCU, and account-scoped terminal-pipe access. Fresh logon SIDs do not make them mutually distrustful tenants. **Medium or higher depending on shared secrets; accepted limit, G4.** |
| T7 | Malicious package contents, redirected install paths, or writable service files become SYSTEM code. | Elevated setup, quoted service path, protected install DACLs, and restricted service rights help after trusted installation. Artifact authenticity and pre-existing path trust need separate assurance. **High conditional impact; G2.** |
| T8 | Passwords or reusable tokens leak; account-name reuse redirects management. | Broker-owned generated passwords, buffer clearing, token checks, HMAC records, and SID matching address supported flows. Administrators, OS credential state, privileged dumps, and user-provided command-line secrets remain outside that promise. **High impact; controlled in source with deployment limits.** |
| T9 | A workload persists or exhausts resources; disconnect fails to drain all work. | Jobs, bounded admission, and disconnect teardown help. No resource quotas or general persistence cleanup exist; indirect service-created work may lie outside the job. **Medium; accepted availability limit plus G5.** |
| T10 | Terminal output spoofs a trusted prompt or triggers terminal-supported actions. | Output is intentionally relayed to the caller and is not a trusted UI. Account separation does not sanitize terminal control sequences or prevent social engineering. **Medium; accepted interaction risk.** |
| T11 | Account management or update fails halfway, or retirement leaves useful state behind. | Delete checks ownership and active sessions; record writes use a temporary file and replacement. Account changes and metadata changes are not one transaction. Forget does not revoke existing processes; uninstall retains accounts/configuration and profiles remain. **Medium; G5 and G6.** |
| T12 | Actions cannot be reconstructed from logs, or a local actor forges apparent attribution. | Event fields omit passwords and command lines, but writes are best-effort and early parse/identity failures bypass normal request auditing. Source labels alone are not tamper-proof actor identity. **Low to Medium; G7.** |

## 7. Open gaps and recommended work

### G1. Authenticate the broker endpoint — Medium

`OpenBrokerControlPipe` returns a handle immediately after opening the fixed name; it does not
verify the pipe server against the installed service. When the service is stopped, an attacker
who can create that name could receive executable arguments, working directory, and terminal pipe
names, spoof responses, or hold the client. No account password is sent, and identification-only
access blocks the original full-impersonation route.

Add server authentication tied to the expected service process and trusted identity before
transmitting requests. Validate races across service startup/restart and PID reuse. Reproduce the
stopped-service case with an unrelated standard account in a disposable test environment before
assigning exploitability beyond this source observation.

### G2. Make installation path and artifact trust explicit — High conditional impact

`CreateOrSecureBrokerInstallDirectory` applies a DACL to an existing install directory without
the owner/reparse rejection present in `CreateSecureDirectory` for ProgramData. File copying and
ACL application also use paths. A trusted, normally protected Program Files hierarchy is therefore
an important precondition; this observation alone does not establish an ordinary user's ability
to plant a hostile directory there.

Reject untrusted ownership and redirection at the install directory and destination files; inspect
ancestor permissions and test replacement races. Setup's SemVer downgrade guard is not artifact
authentication and is not a security boundary against an administrator using native installation.
The inspected installation path does not enforce a trusted signature or package hash. Define and
verify the package provenance policy before elevation.

### G3. Bound privileged filesystem resolution — Medium, validation needed

`ResolveBrokerWorkingDirectory` rejects literal network/device prefixes before filesystem access,
canonicalizes the path, and checks the result again. Canonicalization itself occurs as SYSTEM.
A local-looking path may contain a reparse point leading elsewhere, and path replacement can race
validation. The final prefix check does not prove that earlier resolution performed no network
access. This is a residual question, not a reproduced credential-disclosure finding.

Test local junction/symlink chains to UNC destinations and concurrent replacement while observing
network access. Consider resolving under an appropriately limited identity or using handle-based
validation that prevents unwanted redirection. Keep arbitrary executable selection an explicit
product decision; it is not an allow-list bypass.

### G4. Keep account-scoped terminal access out of tenant-isolation claims — Medium

Terminal ACLs grant the managed account read/write access. Connection completion does not bind
the peer to the newly launched host process or logon session. Random names and a single server
instance reduce accidental collision, but do not authenticate a same-account peer that discovers
a name and races the host. Generic write rights also merit review under named-pipe access rules.

Use separate managed accounts for mutually untrusted workloads. If per-session confidentiality
becomes a requirement, design authenticated session binding and narrower pipe rights, with race
tests. Do not infer that an additional pipe instance is currently exploitable despite the
single-instance limit.

### G5. Complete profile and draining semantics — Medium

Each `BrokerChildProcess` independently loads/unloads its profile; there is no account-scoped
profile lease. `Reset` ignores profile-unload errors. When process-tree termination is not confirmed
within five seconds, the broker emits an error event and the worker retries without a time limit,
keeping the Job, desktop lease, and session slot until exit is confirmed. A released slot therefore
means the Job's process tree has exited. The cost is availability: an unkillable process or a
persistently failing Job query holds one of four session slots and one of eight pipe workers, and
can block service stop, which joins the workers.

Validate overlapping sessions, retained registry handles, teardown timeout/query failures, and
cross-account operations. Define explicit draining behavior and shared-profile lifetime. Delete
blocks counted active sessions; takeover and forget do not implement equivalent account draining.
Document forget as removal of management metadata, not immediate revocation of existing activity.

### G6. Define recovery and retirement — Medium

Account creation/password reset can succeed before writing ownership metadata fails. Account
deletion can succeed before metadata removal fails. Installation can stop the service and replace
some files before a later operation fails. The store's temporary-file replacement does not make
these multi-object operations transactional.

Add failure-injection coverage and a documented recovery procedure. Define operator verification
of the actual account SID, ownership record, installed file set, and service state after failure.
Retirement must separately address retained accounts, profile secrets, user-created persistence,
and external credentials; uninstall alone is not secure erasure.

### G7. Treat audit as best-effort telemetry — Low to Medium

`AuditRequest` ignores event-write failures, and malformed requests or failed identity capture can
return before it is called. Request IDs are caller-supplied. Event-source names do not establish
cryptographic provenance, and local administrators remain able to alter audit evidence.

If complete security auditing is required, record bounded early-rejection events, expose logging
failure health, and test forwarding/retention. Preserve the current exclusion of passwords,
tokens, full arguments, and environment contents.

## 8. Validation plan

All checks below are **pending for this assessment**. Use disposable accounts and an isolated
installation for destructive, elevated, network-redirection, and failure-injection probes.

| Boundary | Existing coverage to inspect/run | Additional acceptance evidence required |
| --- | --- | --- |
| Protocol and caller authorization | `BrokerProtocolTests`, `BrokerPipeTests`, `BrokerCallerPolicyTests`, `BrokerCommandTests` | Unrelated-account and managed-account direct clients denied; spoofed identities rejected; management denied without actual elevation; stopped-service fake-server test. |
| Account, password, and token | `BrokerPasswordTests`, `BrokerEnrollmentStoreTests`, `BrokerAccountProvisioningTests` | SID replacement, record/key tampering, direct powerful privilege and privileged-group cases; secret absence from IPC/logs; inspect complete minted token. |
| Installation and storage | `BrokerDataDirectoryTests`, `BrokerServiceInstallerTests`, setup contract tests | Actual file/directory owners and ACLs, service change rights, policy/key read/write denial, reparse/ownership cases, partial update recovery. |
| Process and UI separation | `BrokerProcessLauncherTests`, `BrokerChildIdentityProbeTests`, `InteractiveLeaseHandshakeProbe`; `Invoke-BrokerProbeAcceptanceTest.ps1`, installed interactive Sandbox acceptance | Console: distinct logon SID, caller's logon SID absent from child `TokenGroups`, and denied `PROCESS_VM_READ`/`PROCESS_TERMINATE` against controlled caller targets. Interactive normal completion now combines installed control-pipe dispatch with real GUI launch and lease cleanup; add crash, RDP, Fast User Switching, launcher-disappearance, and broker-restart cases. |
| Terminal and disconnect | `BrokerTerminalBridgeTests`, `TerminalDisconnectTests`; `Invoke-BrokerConsoleAcceptanceTest.ps1` | Installed exit-code/resize behavior, abrupt client death, service stop, descendants, inherited-handle audit, terminal connection races. |
| Concurrency and profile lifetime | `Invoke-BrokerSameAccountConcurrencyTest.ps1` | Two-account overlap, fifth global launch rejection, independent teardown, held profile handles, unconfirmed termination, management during draining. |
| Host-resource exposure | Deployment-specific probes | Managed-account filesystem and local-service access, outbound/loopback connectivity, same-account interference, indirect process creation, persistence and resource exhaustion. |
| Audit | `BrokerAuditTests` | Real event fields, malformed/unauthorized traffic, unavailable Event Log, forwarding and retention behavior. |

Build/test entry points are documented in [README.md](README.md). Use `build.ps1 -RunTests` for
host-safe CTest coverage and `-RunSandboxTests` for the privileged subset. `-RunAllTests` runs both
and offers the separate interactive acceptance workflow in a fresh Windows Sandbox. The workflow
automatically creates an authorized caller, removes its temporary administrator membership, and
uses a fresh non-elevated logon with a real visible console. A SYSTEM run, parser pass, elevated
Sandbox token, or redirected-stdin launch does not substitute for that environment.

## 9. Security invariants for future changes

- Authenticate actual callers and enforce management elevation in the broker, even for direct IPC.
- Keep account passwords and reusable primary tokens out of client IPC, arguments, environment,
  diagnostics, and audit records.
- Preserve SID-pinned ownership, non-administrative token validation, privilege reduction, and
  independent logon creation. Recheck group-based permissions when changing account eligibility.
- Create only trusted broker helper code with the privileged launch path; keep arbitrary workload
  execution under the managed identity with an explicit inherited-handle set.
- Assign the job and validate identity before resuming untrusted execution. Preserve disconnect
  cleanup and report uncertainty when complete teardown cannot be established.
- Treat terminal output, shared writable files, and same-account peers as untrusted.
- Reassess this model after changes to IPC, install paths, account ownership, token creation,
  inherited handles, profiles, networking, or session lifetime.
- Treat public GUI mode as a shared-desktop compatibility path, not an isolation boundary. Preserve
  authenticated session selection and exact child-logon-SID ACL cleanup. Add RDP/session switching,
  crash cleanup, launcher-disappearance, and broker-restart evidence before making claims about
  those lifecycles; the normal-completion acceptance does not establish them.
