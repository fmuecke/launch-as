# Blocking low-level keyboard hooks in launch-as

26 December 2026

## Decision

Remove DESKTOP_HOOKCONTROL from the independent logon lease as a narrow hardening change. Treat every mode that shares the caller's desktop as potentially able to observe input. For confidential input, prefer console mode in session 0 or a separate session or VM for a GUI.

## Evidence

The [earlier shared-SID probe](../shared-sid-probe/round1/tokens-Q-full-RC-DWM-dirAce-jobUI.txt) counted ten synthetic F13 events with the job UI limits enabled. That probe used a seclogon-derived child.

The new checks used fresh, inactive desktops with synthetic ACLs. Each child verified the desktop name and inactive state, created a hidden STATIC window, tested registration and immediately unregistered. No message pump ran and no input data was read. The guest tests used the existing guest login and a restricted copy of its token with the nine restricting SIDs from CreateCallerObjectRestrictedToken. They did not run the installed broker, test AppContainer, change the input desktop, or establish compatibility with themed applications.

Two Windows Sandbox guests on build 26100 completed with exit 0 and PASS markers. The guest list was empty after each run. Each row below refers to a restricted child in the [first guest](runs/cff2756e567b4775acaef26127f37660/log.txt). The full grant in the table is 0xf01ff. The limited grant is 0x200c7. The synthetic user grant models the lease mask, while the actual independent lease targets the child logon SID.

| Case | Desktop grants | Hook registration | WRITE_DAC and WRITE_OWNER |
| --- | --- | --- | --- |
| 0 | Current mask 0x200cf | Allowed | Denied |
| 1 | Limited | Denied, error 5 | Denied |
| 2 | Limited plus full logon SID and RESTRICTED | Allowed | Allowed |
| 3 | Full logon SID and RESTRICTED with user hook deny | Denied, error 5 | Allowed |
| 4 | Same grants with user deny 0xc0038 | Denied, error 5 | Denied |
| 5 | Limited plus full logon SID | Denied, error 5 | Denied |
| 6 | Case 5 plus full RESTRICTED | Allowed | Allowed |
| 7 | Case 5 plus full session DWM SID | Allowed | Allowed |

The [second guest](runs/68f603d5a19f4a3e837b1f2df4a58bff/log.txt) added a test-only restricting SID. Cases 3 and 4 used full logon SID, RESTRICTED and session DWM grants. An explicit deny of hook control, both journal rights, WRITE_DAC and WRITE_OWNER (0xc0038) targeted the user in case 3 and the extra restricting SID in case 4. Both blocked hook installation and both ACL control rights for the restricted child. The unrestricted control retained hook access in case 4. Background keyboard Raw Input registration succeeded in all 16 cases. Delivery remains untested. See [Raw Input flags](https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-rawinputdevice).

The [host control](registration.txt) on build 26300 confirmed the mask change with ordinary children. A separate restricted host attempt failed during process initialization with 0xc0000142. The restricted results above come from the guests alone.

## Implementation implications

- Change src/launcher/InteractiveDesktopAclLease.cpp and the exact mask in tests/InteractiveAclLeaseProbe.cpp. Add a negative registration check for the real broker child and its descendant alongside a positive GUI check. Require access denied, keeping a working positive control.
- Shared logon and interactive AppContainer skip that lease in src/broker/BrokerProcessLauncher.cpp. The [observed guest ACL](../shared-sid-probe/round1/caller-apps.txt) grants broad rights to the logon SID, RESTRICTED and session DWM. The last two participate in the [second access check](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens). A smaller allow entry cannot override those grants.
- Avoid relying on a deny scoped only to a restricting SID. [Further token filtering](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken) intersects the restricting lists. The deny's persistence for descendants is unproven. Never deny the caller's own logon SID. A dedicated child account deny needs coordinated lifetime, cleanup, ACL control checks and an assessment of other processes under that account.
- [Hook control](https://learn.microsoft.com/en-us/windows/win32/winstation/desktop-security-and-access-rights) and [asynchronous key state](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getasynckeystate) have related permission checks. Keep journal recording out of the effective grants too. Neither check establishes Raw Input confidentiality.
- A [separate Windows desktop](https://learn.microsoft.com/en-us/windows/win32/winstation/desktops) limits hook scope only if children cannot obtain access back to the caller's desktop. Check inherited handles, reopening and ACL control. This loses seamless side-by-side GUI use. Test any privacy claim with controlled input and real broker tokens in an isolated guest.
