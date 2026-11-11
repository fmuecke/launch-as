// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include <Windows.h>
#include <vector>

namespace launch_as
{

struct InteractiveObjectAclLeaseStatus
{
    DWORD openError = ERROR_INVALID_DATA;
    DWORD readError = ERROR_INVALID_DATA;
    DWORD addError = ERROR_INVALID_DATA;
    DWORD verifyAddError = ERROR_INVALID_DATA;
    DWORD removeError = ERROR_INVALID_DATA;
    DWORD verifyRemoveError = ERROR_INVALID_DATA;
    bool added = false;
    bool removed = false;
    bool restored = false;
};

class InteractiveDesktopAclLease final
{
  public:
    InteractiveDesktopAclLease() = default;
    ~InteractiveDesktopAclLease();

    InteractiveDesktopAclLease(const InteractiveDesktopAclLease&) = delete;
    InteractiveDesktopAclLease& operator=(const InteractiveDesktopAclLease&) = delete;

    // allowContainerCreation additionally leases the directory rights CreateProcess needs to
    // create AppContainer-based (lowbox) tokens in the caller's session.
    [[nodiscard]] DWORD Acquire(PSID childLogonSid, bool allowContainerCreation);
    [[nodiscard]] DWORD Release();
    [[nodiscard]] const InteractiveObjectAclLeaseStatus& windowStationStatus() const noexcept;
    [[nodiscard]] const InteractiveObjectAclLeaseStatus& desktopStatus() const noexcept;
    [[nodiscard]] const InteractiveObjectAclLeaseStatus& namedObjectDirectoryStatus()
        const noexcept;
    [[nodiscard]] const InteractiveObjectAclLeaseStatus& appContainerNamedObjectDirectoryStatus()
        const noexcept;

  private:
    using AceFingerprint = std::vector<BYTE>;

    struct ObjectLease
    {
        HANDLE object = nullptr;
        ACCESS_MASK accessMask = 0;
        bool leased = false;
        bool kernelObject = false;
        InteractiveObjectAclLeaseStatus status;
    };

    [[nodiscard]] DWORD Apply(ObjectLease& lease);
    [[nodiscard]] DWORD Remove(ObjectLease& lease);
    void CloseHandles() noexcept;

    HWINSTA windowStation_ = nullptr;
    HDESK desktop_ = nullptr;
    HANDLE namedObjectDirectory_ = nullptr;
    HANDLE appContainerNamedObjectDirectory_ = nullptr;
    std::vector<BYTE> childLogonSid_;
    ObjectLease windowStationLease_;
    ObjectLease desktopLease_;
    ObjectLease namedObjectDirectoryLease_;
    ObjectLease appContainerNamedObjectDirectoryLease_;
};

} // namespace launch_as
