# Interactive theming and the caller logon SID

Investigated: 2026-11-11 to 2026-11-12 in disposable Windows Sandbox guests (Windows 11
26100, 150% scaling). Decision: keep the independent logon SID and accept unthemed windows.

## Symptom

`--mode interactive` GUI targets render without visual styles: classic controls, a basic
DWM frame, and, at high DPI, undersized or misplaced caption buttons. The same account started
through `runas` (seclogon) renders normally.

## Cause

The Themes service serves visual styles only to processes that hold the caller's interactive
logon SID. The broker deliberately gives the target an independent logon SID.

| Probe | Result |
| --- | --- |
| launch-as child connects to `\ThemeApiPort` (ALPC) | `STATUS_ACCESS_DENIED` |
| caller or `runas` child connects to `\ThemeApiPort` | Reaches the server (`STATUS_PORT_CONNECTION_REFUSED` for the probe's empty message) |
| launch-as child opens `\Sessions\N\Windows\ThemeSection` | `STATUS_ACCESS_DENIED` |
| launch-as child `OpenThemeData` | Fails with `0x80070490` |

`ThemeSection` and the theme data section `Theme<id>` grant read and map rights only to the
caller logon SID, SYSTEM, DWM, all application packages, and one capability SID.

Impersonating the target account as SYSTEM with tokens built by `LogonUserExExW` isolated the
deciding group. Only the real caller logon SID opened the port and section. No extra group,
`LOCAL` (`S-1-2-0`), and a made-up logon SID were all denied.

Ruled out:

- Full `WinSta0` and `Default` desktop rights for the account.
- Read and map grants for the account on `ThemeSection` and `Theme<id>`: the sections opened,
  but `OpenThemeData` still failed because the ALPC port remained denied.
- Token privileges removed by `DISABLE_MAX_PRIVILEGE`: themed `runas` children hold only
  standard-user privileges.
- DPI handling: the caller, a `runas` child, and a launch-as child report the same system DPI,
  per-monitor-v2 awareness, window DPI (144), and console font scale. The visible DPI defect is
  the unthemed non-client rendering path.

`DwmSetWindowAttribute` with `DWMWA_BORDER_COLOR` or `DWMWA_CAPTION_COLOR` succeeds
cross-process from the caller, but only changes themed frames.

## Sharing the logon SID at lower integrity

A native probe ran against a controlled Medium-integrity caller process, its window, its named
event and section, and shell objects in the session `BaseNamedObjects`. Shared-SID children
were started through seclogon and then lowered by the probe itself.

| Child token | Theming | Caller process | Caller named objects | Messages to caller window | `WH_KEYBOARD_LL` hook | Clipboard read |
| --- | --- | --- | --- | --- | --- | --- |
| launch-as today (Medium, own logon SID) | No | All denied | Denied | Allowed | Installed | Allowed |
| Shared SID, Medium | Yes | Query, `VM_READ`, terminate | Read and write | Allowed | Installed | Allowed |
| Shared SID, Low | Yes | Query, terminate; `VM_READ` blocked | Read; write blocked | Blocked (UIPI) | Installed | Allowed |
| Shared SID, AppContainer | Yes | All denied | All denied | Blocked (UIPI) | Installed | Allowed |
| Shared SID, Untrusted | — | GUI start fails with `0xC0000142` | | | | |

- The caller's process DACL grants its logon SID `0x121411`: query, `VM_READ`, terminate, and
  synchronize. Low integrity removes only `VM_READ` (no-read-up). Caller objects carry the
  default no-write-up label, so Low can still read them.
- An AppContainer passes theming because the theme objects grant all application packages.
  Caller objects and processes do not, so the AppContainer check denies them.
- Every variant could read the clipboard and install a low-level keyboard hook. The probe did
  not verify that the hook receives keystrokes typed into caller windows.

The probe's caller was an elevated guest token lowered to Medium. Its object and process DACLs
had the same logon-SID grant as a standard user's. `--low-integrity` interactive without a
shared SID failed with access denied in this ad-hoc setup and was not measured.

## Options considered

1. **Opt-in shared logon SID:** themed, but at Medium integrity it reopens the caller-process
   and object surface that interactive mode is designed to close.
2. **Shared logon SID with Low:** UIPI blocks injected messages, but the child can still
   terminate caller processes and read caller sections.
3. **Shared logon SID inside an AppContainer:** themed, with no caller process or object access.
   It requires interactive AppContainer support, which is currently console-only, and targets
   that run in an AppContainer.
4. **Launcher-drawn coloured frame:** keeps the boundary; windows stay classic.
5. **Modify the Themes service port DACL:** rejected; it tampers with a system service.

## Decision (2026-11-12)

Option 3 was adopted as `--mode interactive --appcontainer-experimental`; plain interactive mode
is unchanged. Implementation findings:

- The broker logs on with the caller's logon SID as a logon-ID group. It uses its own trusted
  LSA connection (`LsaRegisterLogonProcess`, `LsaLogonUser`) under a thread-scoped TCB.
  `LogonUserExExW` failed with `ERROR_ACCESS_DENIED` once a plain `LogonUserW` had run first in
  the broker: advapi32 keeps the process's first, untrusted LSA connection.
- `CreateProcessAsUserW` with `SECURITY_CAPABILITIES` resolves the container name in the
  creating identity's profile. From the session-0 broker it failed with `ERROR_FILE_NOT_FOUND`
  until the name was also registered for SYSTEM. The broker registers it only around creation of
  the suspended child and deletes it before the child runs; the child keeps the account's
  container folders.
- The child must be an AppContainer in the caller's session or it is terminated. The mode takes
  no desktop lease: the shared logon SID already has desktop access, and the AppContainer check
  limits it to what packaged apps receive.
- The launcher colours the account's AppContainer windows with `DWMWA_BORDER_COLOR`. It reads each
  window's process token; the caller can open it with query-limited access.
- Theming needs the desktop owner's logon SID. The acceptance suite's synthetic caller is not that
  owner, so the suite asserts confinement and the shared SID; theming was verified as the guest's
  signed-in user.
- Running an AppContainer launch before the write-scope acceptance makes its `--low-integrity`
  console check fail. The baseline reproduces this with the existing console AppContainer phase
  moved first, so the interactive case runs last.

## Restricted token that keeps theming (2026-12-26)

Question: can Anthropic `sandbox-runtime`'s token filtering harden `--share-logon-sid`? Measured in
a disposable Windows Sandbox guest (26100). Implemented as the default for `--share-logon-sid`;
`--allow-caller-access` opts out.

A deny-only logon SID does not work: GUI startup fails with `0xC0000142` because the desktop is
granted through that SID. A restricted token does. The logon SID stays enabled but is left out of
the restricting list, so objects granted only to the caller and its logon SID fail the second check.

Working restricting list (no `WRITE_RESTRICTED`): the account SID, `Everyone`, `Users`,
`Authenticated Users`, `INTERACTIVE`, `LOCAL`, plus:

| Restricting SID | Needed because |
| --- | --- |
| `S-1-5-12` (`RESTRICTED`) | `WinSta0` and `Default` grant it. Without it: `0xC0000142`. |
| `S-1-5-90-0` (Window Manager group) | `ThemeSection` grants it. |
| `S-1-5-90-0-<session>` (DWM-*n*) | The session `BaseNamedObjects` grants it create access. |

The two window-manager SIDs were only tested together; the reasons come from the object DACLs.
`ALL APPLICATION PACKAGES` cannot be used: `CreateRestrictedToken` fails with error 87.

| Child token (shared SID) | Theming | Caller `VM_READ` | Terminate caller process | Caller event/section | Create named object |
| --- | --- | --- | --- | --- | --- |
| Unrestricted (today) | Yes | Yes | Yes | Read and write | Yes |
| Token shape of `--restrict-access` | Yes | Yes | Yes | Read and write | Yes |
| Same, Low integrity | Yes | No | Yes | Read | Yes |
| `WRITE_RESTRICTED`, no logon SID, `RESTRICTED` | Yes | Yes | Yes | Denied | No |
| Same, Low integrity | Yes | No | Yes | Denied | No |
| Full, `RESTRICTED` only | No | No | No | Denied | No |
| **Full, `RESTRICTED` + window-manager SIDs** | **Yes** | **No** | **No** | **Denied** | **Yes** |

Compatibility of the last row: Windows PowerShell (including `Add-Type` and CIM), PowerShell 7, Node
child processes and named pipes, Character Map, WinForms, DPAPI, and loopback TCP worked. VS Code
crashes in Chromium's sandbox (`0x80000003`) and works only with `--no-sandbox`. The
`--restrict-access` token shape has the same VS Code failure.

Remaining exposure:

- The child still read and wrote the clipboard, captured the caller's window pixels, sent messages
  to its window, and saw its keystrokes through a `WH_KEYBOARD_LL` hook.
- Job UI restrictions blocked the messages and clipboard, but not the hook or screen capture.
- The child can open an unrestricted process of the same account for memory writes and thread
  creation. The broker therefore rejects overlapping restricted and unrestricted shared-SID
  sessions of one account.
- A process created through WMI kept the restrictions. Task Scheduler, other COM servers, and
  logons with known credentials were not tested.

Limits of the evidence: the tables come from tokens derived from a seclogon child. The installed
broker's own token was then checked for theming, caller event and caller process access only. The
probe caller was an elevated guest token filtered to Medium with a standard-user default DACL. Reuse of
the window-manager SIDs relies on undocumented object DACLs that may change between Windows builds.
