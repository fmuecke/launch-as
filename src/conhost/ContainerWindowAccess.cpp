// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "ContainerWindowAccess.h"

#include "Win32Support.h"

#include <Aclapi.h>
#include <sddl.h>

namespace launch_as
{
namespace
{
DWORD GrantWindowObject(HANDLE object, PSID sid, DWORD mask)
{
    PACL oldDacl = nullptr;
    LocalAllocation<PSECURITY_DESCRIPTOR> descriptor;
    DWORD error = GetSecurityInfo(object,
        SE_WINDOW_OBJECT,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        &oldDacl,
        nullptr,
        descriptor.address());
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    if (!oldDacl)
    {
        return ERROR_INVALID_ACL;
    }
    for (DWORD index = 0; index < oldDacl->AceCount; ++index)
    {
        void* raw = nullptr;
        if (!GetAce(oldDacl, index, &raw))
        {
            return GetLastError();
        }
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
        if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            (ace->Header.AceFlags & INHERIT_ONLY_ACE) == 0 && (ace->Mask & mask) == mask &&
            EqualSid(const_cast<DWORD*>(&ace->SidStart), sid))
        {
            return ERROR_SUCCESS;
        }
    }
    EXPLICIT_ACCESSW access {};
    access.grfAccessPermissions = mask;
    access.grfAccessMode = GRANT_ACCESS;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    access.Trustee.ptstrName = static_cast<LPWSTR>(sid);
    LocalAllocation<PACL> dacl;
    error = SetEntriesInAclW(1, &access, oldDacl, dacl.address());
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    return SetSecurityInfo(
        object, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl.get(), nullptr);
}
} // namespace

DWORD GrantContainerWindowAccess(std::wstring& failureContext)
{
    // All restricted application packages. This also covers least-privilege containers.
    failureContext = L"resolve the container SID";
    LocalAllocation<PSID> containers;
    if (!ConvertStringSidToSidW(L"S-1-15-2-2", containers.address()))
    {
        return GetLastError();
    }
    failureContext = L"grant container window-station access";
    const DWORD error = GrantWindowObject(GetProcessWindowStation(),
        containers.get(),
        WINSTA_ACCESSGLOBALATOMS | WINSTA_READATTRIBUTES | WINSTA_ENUMDESKTOPS | READ_CONTROL);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    failureContext = L"grant container desktop access";
    // Measured minimum: user32 initialization in a container fails without DESKTOP_WRITEOBJECTS.
    return GrantWindowObject(GetThreadDesktop(GetCurrentThreadId()),
        containers.get(),
        DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | READ_CONTROL);
}

} // namespace launch_as
