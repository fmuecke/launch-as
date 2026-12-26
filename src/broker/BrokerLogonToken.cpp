// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerLogonToken.h"

#include "Win32Support.h"

#include <Aclapi.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <ntsecapi.h>
#include <sddl.h>
#include <span>
#include <string>
#include <vector>

namespace launch_as::broker
{
namespace
{

[[nodiscard]] LSA_STRING MakeLsaString(const char* text) noexcept
{
    LSA_STRING value {};
    value.Buffer = const_cast<char*>(text);
    value.Length = static_cast<USHORT>(std::strlen(text));
    value.MaximumLength = static_cast<USHORT>(value.Length + 1);
    return value;
}

// Interactive logon whose token uses sharedLogonSid as its logon SID, as seclogon does. Adding a
// logon group needs a trusted LSA connection. LogonUserExExW would reuse advapi32's process-wide
// connection, which stays untrusted when the broker's first logon ran without TCB, so this logon
// registers its own connection.
[[nodiscard]] DWORD LogOnWithSharedLogonSid(std::wstring_view accountName,
    const SecurePassword& password, PSID sharedLogonSid, HANDLE& token)
{
    token = nullptr;
    const std::span<const wchar_t> secret = password.characters();
    constexpr std::wstring_view domain = L".";
    const std::size_t domainBytes = domain.size() * sizeof(wchar_t);
    const std::size_t userBytes = accountName.size() * sizeof(wchar_t);
    const std::size_t passwordBytes = secret.size() * sizeof(wchar_t);
    if (userBytes > std::numeric_limits<USHORT>::max() ||
        passwordBytes > std::numeric_limits<USHORT>::max())
    {
        return ERROR_INVALID_PARAMETER;
    }
    return RunWithThreadTcbPrivilege(
        [&]() -> DWORD
        {
            LSA_STRING processName = MakeLsaString("launch-as-broker");
            HANDLE lsa = nullptr;
            LSA_OPERATIONAL_MODE mode = 0;
            NTSTATUS status = LsaRegisterLogonProcess(&processName, &lsa, &mode);
            if (status != 0)
            {
                return LsaNtStatusToWinError(status);
            }
            struct Deregister final
            {
                HANDLE handle;
                ~Deregister() { LsaDeregisterLogonProcess(handle); }
            } deregister {lsa};
            LSA_STRING packageName = MakeLsaString(MSV1_0_PACKAGE_NAME);
            ULONG package = 0;
            status = LsaLookupAuthenticationPackage(lsa, &packageName, &package);
            if (status != 0)
            {
                return LsaNtStatusToWinError(status);
            }

            // The logon buffer holds a copy of the password; it is zeroed before release.
            std::vector<BYTE> buffer(
                sizeof(MSV1_0_INTERACTIVE_LOGON) + domainBytes + userBytes + passwordBytes);
            struct ZeroOnExit final
            {
                std::vector<BYTE>& bytes;
                ~ZeroOnExit() { SecureZeroMemory(bytes.data(), bytes.size()); }
            } zeroOnExit {buffer};
            auto* logon = reinterpret_cast<MSV1_0_INTERACTIVE_LOGON*>(buffer.data());
            logon->MessageType = MsV1_0InteractiveLogon;
            BYTE* next = buffer.data() + sizeof(MSV1_0_INTERACTIVE_LOGON);
            const auto place = [&next](
                                   UNICODE_STRING& target, const wchar_t* text, std::size_t bytes)
            {
                std::memcpy(next, text, bytes);
                target.Buffer = reinterpret_cast<PWSTR>(next);
                target.Length = static_cast<USHORT>(bytes);
                target.MaximumLength = static_cast<USHORT>(bytes);
                next += bytes;
            };
            place(logon->LogonDomainName, domain.data(), domainBytes);
            place(logon->UserName, accountName.data(), userBytes);
            place(logon->Password, secret.data(), passwordBytes);

            TOKEN_GROUPS groups {};
            groups.GroupCount = 1;
            groups.Groups[0].Sid = sharedLogonSid;
            groups.Groups[0].Attributes = SE_GROUP_LOGON_ID | SE_GROUP_MANDATORY |
                                          SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
            TOKEN_SOURCE source {};
            std::memcpy(source.SourceName, "launchas", TOKEN_SOURCE_LENGTH);
            if (!AllocateLocallyUniqueId(&source.SourceIdentifier))
            {
                return GetLastError();
            }
            LSA_STRING origin = MakeLsaString("launch-as");
            PVOID profile = nullptr;
            ULONG profileBytes = 0;
            LUID logonId {};
            QUOTA_LIMITS quotas {};
            NTSTATUS subStatus = 0;
            status = LsaLogonUser(lsa,
                &origin,
                Interactive,
                package,
                buffer.data(),
                static_cast<ULONG>(buffer.size()),
                &groups,
                &source,
                &profile,
                &profileBytes,
                &logonId,
                &token,
                &quotas,
                &subStatus);
            if (profile != nullptr)
            {
                LsaFreeReturnBuffer(profile);
            }
            return status == 0 ? ERROR_SUCCESS : LsaNtStatusToWinError(status);
        });
}

[[nodiscard]] DWORD LookupLocalUserSid(std::wstring_view accountName, std::vector<BYTE>& sid)
{
    std::array<wchar_t, MAX_COMPUTERNAME_LENGTH + 1> computerName {};
    DWORD computerNameCharacters = static_cast<DWORD>(computerName.size());
    if (!GetComputerNameW(computerName.data(), &computerNameCharacters))
    {
        const DWORD computerNameError = GetLastError();
        return computerNameError;
    }
    const std::wstring qualifiedName = std::wstring(computerName.data(), computerNameCharacters) +
                                       L"\\" + std::wstring(accountName);
    DWORD sidBytes = 0;
    DWORD domainCharacters = 0;
    SID_NAME_USE sidType {};
    LookupAccountNameW(
        nullptr, qualifiedName.c_str(), nullptr, &sidBytes, nullptr, &domainCharacters, &sidType);
    const DWORD lookupSizeError = GetLastError();
    if (lookupSizeError != ERROR_INSUFFICIENT_BUFFER || sidBytes == 0 || domainCharacters == 0)
    {
        return lookupSizeError;
    }
    sid.resize(sidBytes);
    std::vector<wchar_t> domain(domainCharacters);
    if (!LookupAccountNameW(nullptr,
            qualifiedName.c_str(),
            sid.data(),
            &sidBytes,
            domain.data(),
            &domainCharacters,
            &sidType))
    {
        const DWORD lookupError = GetLastError();
        return lookupError;
    }
    if (sidType != SidTypeUser || !IsValidSid(sid.data()))
    {
        return ERROR_INVALID_SID;
    }
    return ERROR_SUCCESS;
}

[[nodiscard]] DWORD ValidateTokenUser(HANDLE token, std::vector<BYTE>& expectedSid)
{
    std::vector<BYTE> tokenUserBuffer;
    const DWORD tokenUserError = QueryTokenInformation(token, TokenUser, tokenUserBuffer);
    if (tokenUserError != ERROR_SUCCESS)
    {
        return tokenUserError;
    }
    const auto* tokenUser = reinterpret_cast<const TOKEN_USER*>(tokenUserBuffer.data());
    if (!IsValidSid(tokenUser->User.Sid) ||
        EqualSid(tokenUser->User.Sid, reinterpret_cast<PSID>(expectedSid.data())) == FALSE)
    {
        return ERROR_ACCESS_DENIED;
    }
    return ERROR_SUCCESS;
}

[[nodiscard]] DWORD ValidateNonAdministrativeToken(HANDLE token)
{
    std::array<BYTE, SECURITY_MAX_SID_SIZE> administratorsSid {};
    DWORD administratorsSidBytes = static_cast<DWORD>(administratorsSid.size());
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid,
            nullptr,
            administratorsSid.data(),
            &administratorsSidBytes))
    {
        const DWORD administratorsSidError = GetLastError();
        return administratorsSidError;
    }
    std::vector<BYTE> tokenGroupsBuffer;
    const DWORD tokenGroupsError = QueryTokenInformation(token, TokenGroups, tokenGroupsBuffer);
    if (tokenGroupsError != ERROR_SUCCESS)
    {
        return tokenGroupsError;
    }
    const auto* tokenGroups = reinterpret_cast<const TOKEN_GROUPS*>(tokenGroupsBuffer.data());
    for (DWORD index = 0; index < tokenGroups->GroupCount; ++index)
    {
        if (EqualSid(tokenGroups->Groups[index].Sid, administratorsSid.data()))
        {
            return ERROR_ACCESS_DENIED;
        }
    }
    return ERROR_SUCCESS;
}

// Membership-based rejection only ever covers the groups it explicitly names (Administrators),
// so Backup Operators, Hyper-V Administrators, and any locally-granted powerful privilege sail
// through. Enumerate what the minted token can actually do instead, and allow only the handful
// of privileges every standard token carries. Well-known privilege LUIDs are not exposed to
// user-mode code as constants (only the SE_xxx_NAME strings are), so each name is resolved via
// LookupPrivilegeValueW.
constexpr std::array<LPCWSTR, 5> AllowedTokenPrivilegeNames {
    SE_CHANGE_NOTIFY_NAME,
    SE_INC_WORKING_SET_NAME,
    SE_SHUTDOWN_NAME,
    SE_UNDOCK_NAME,
    SE_TIME_ZONE_NAME,
};

[[nodiscard]] bool IsAllowedTokenPrivilege(std::wstring_view privilegeName) noexcept
{
    return std::any_of(AllowedTokenPrivilegeNames.begin(),
        AllowedTokenPrivilegeNames.end(),
        [privilegeName](LPCWSTR allowedPrivilege) { return privilegeName == allowedPrivilege; });
}

[[nodiscard]] bool LuidEqual(const LUID& a, const LUID& b) noexcept
{
    return a.LowPart == b.LowPart && a.HighPart == b.HighPart;
}

[[nodiscard]] DWORD ValidateTokenPrivilegeAllowList(HANDLE token)
{
    std::array<LUID, AllowedTokenPrivilegeNames.size()> allowedPrivileges {};
    for (std::size_t index = 0; index < AllowedTokenPrivilegeNames.size(); ++index)
    {
        if (!LookupPrivilegeValueW(
                nullptr, AllowedTokenPrivilegeNames[index], &allowedPrivileges[index]))
        {
            const DWORD lookupError = GetLastError();
            return lookupError;
        }
    }

    std::vector<BYTE> tokenPrivilegesBuffer;
    const DWORD tokenPrivilegesError =
        QueryTokenInformation(token, TokenPrivileges, tokenPrivilegesBuffer);
    if (tokenPrivilegesError != ERROR_SUCCESS)
    {
        return tokenPrivilegesError;
    }
    const auto* tokenPrivileges =
        reinterpret_cast<const TOKEN_PRIVILEGES*>(tokenPrivilegesBuffer.data());
    for (DWORD index = 0; index < tokenPrivileges->PrivilegeCount; ++index)
    {
        const LUID& privilege = tokenPrivileges->Privileges[index].Luid;
        const bool allowed = std::any_of(allowedPrivileges.begin(),
            allowedPrivileges.end(),
            [&privilege](const LUID& allowedPrivilege)
            { return LuidEqual(allowedPrivilege, privilege); });
        if (!allowed)
        {
            return ERROR_ACCESS_DENIED;
        }
    }
    return ERROR_SUCCESS;
}

[[nodiscard]] DWORD ValidateMediumIntegrityLevel(HANDLE token)
{
    std::vector<BYTE> integrityBuffer;
    const DWORD integrityError = QueryTokenInformation(token, TokenIntegrityLevel, integrityBuffer);
    if (integrityError != ERROR_SUCCESS)
    {
        return integrityError;
    }
    const auto* integrity = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(integrityBuffer.data());
    if (!IsValidSid(integrity->Label.Sid))
    {
        return ERROR_INVALID_SID;
    }
    const PUCHAR subAuthorityCount = GetSidSubAuthorityCount(integrity->Label.Sid);
    if (subAuthorityCount == nullptr || *subAuthorityCount == 0)
    {
        return ERROR_INVALID_SID;
    }
    const PDWORD integrityRid =
        GetSidSubAuthority(integrity->Label.Sid, static_cast<DWORD>(*subAuthorityCount - 1));
    if (integrityRid == nullptr || *integrityRid != SECURITY_MANDATORY_MEDIUM_RID)
    {
        return ERROR_ACCESS_DENIED;
    }
    return ERROR_SUCCESS;
}

[[nodiscard]] DWORD ValidateRestrictedTokenPrivileges(HANDLE token)
{
    LUID changeNotifyPrivilege {};
    if (!LookupPrivilegeValueW(nullptr, SE_CHANGE_NOTIFY_NAME, &changeNotifyPrivilege))
    {
        const DWORD lookupError = GetLastError();
        return lookupError;
    }
    std::vector<BYTE> tokenPrivilegesBuffer;
    const DWORD tokenPrivilegesError =
        QueryTokenInformation(token, TokenPrivileges, tokenPrivilegesBuffer);
    if (tokenPrivilegesError != ERROR_SUCCESS)
    {
        return tokenPrivilegesError;
    }
    const auto* tokenPrivileges =
        reinterpret_cast<const TOKEN_PRIVILEGES*>(tokenPrivilegesBuffer.data());
    for (DWORD index = 0; index < tokenPrivileges->PrivilegeCount; ++index)
    {
        const LUID_AND_ATTRIBUTES& privilege = tokenPrivileges->Privileges[index];
        if ((privilege.Attributes & SE_PRIVILEGE_ENABLED) != 0 &&
            !LuidEqual(privilege.Luid, changeNotifyPrivilege))
        {
            return ERROR_ACCESS_DENIED;
        }
    }
    return ERROR_SUCCESS;
}

[[nodiscard]] DWORD RestrictToken(HANDLE sourceToken, HANDLE& restrictedToken)
{
    restrictedToken = nullptr;
    if (!CreateRestrictedToken(sourceToken,
            DISABLE_MAX_PRIVILEGE,
            0,
            nullptr,
            0,
            nullptr,
            0,
            nullptr,
            &restrictedToken))
    {
        const DWORD restrictionError = GetLastError();
        return restrictionError;
    }
    const DWORD integrityError = ValidateMediumIntegrityLevel(restrictedToken);
    if (integrityError != ERROR_SUCCESS)
    {
        CloseHandle(restrictedToken);
        restrictedToken = nullptr;
        return integrityError;
    }
    const DWORD privilegesError = ValidateRestrictedTokenPrivileges(restrictedToken);
    if (privilegesError != ERROR_SUCCESS)
    {
        CloseHandle(restrictedToken);
        restrictedToken = nullptr;
        return privilegesError;
    }
    return ERROR_SUCCESS;
}

[[nodiscard]] DWORD ValidateAccountPrivilegeAllowList(PSID accountSid)
{
    LSA_OBJECT_ATTRIBUTES attributes {};
    LSA_HANDLE policy = nullptr;
    const NTSTATUS openStatus = LsaOpenPolicy(nullptr, &attributes, POLICY_LOOKUP_NAMES, &policy);
    if (openStatus != 0)
    {
        return LsaNtStatusToWinError(openStatus);
    }

    PLSA_UNICODE_STRING accountRights = nullptr;
    ULONG accountRightCount = 0;
    const NTSTATUS enumerateStatus =
        LsaEnumerateAccountRights(policy, accountSid, &accountRights, &accountRightCount);
    LsaClose(policy);
    if (enumerateStatus != 0)
    {
        const DWORD enumerateError = LsaNtStatusToWinError(enumerateStatus);
        return enumerateError == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : enumerateError;
    }

    DWORD validationError = ERROR_SUCCESS;
    for (ULONG index = 0; index < accountRightCount; ++index)
    {
        const LSA_UNICODE_STRING& right = accountRights[index];
        if (right.Buffer == nullptr || right.Length % sizeof(wchar_t) != 0)
        {
            validationError = ERROR_INVALID_DATA;
            break;
        }
        const std::wstring_view rightName(right.Buffer, right.Length / sizeof(wchar_t));
        constexpr std::wstring_view PrivilegePrefix = L"Se";
        constexpr std::wstring_view PrivilegeSuffix = L"Privilege";
        const bool isPrivilege =
            rightName.size() >= PrivilegePrefix.size() + PrivilegeSuffix.size() &&
            rightName.starts_with(PrivilegePrefix) && rightName.ends_with(PrivilegeSuffix);
        if (isPrivilege && !IsAllowedTokenPrivilege(rightName))
        {
            validationError = ERROR_ACCESS_DENIED;
            break;
        }
    }
    if (accountRights != nullptr)
    {
        LsaFreeMemory(accountRights);
    }
    return validationError;
}

} // namespace

BrokerLogonToken::~BrokerLogonToken() { Reset(); }

HANDLE BrokerLogonToken::get() const noexcept { return token_; }

BrokerLogonToken::operator bool() const noexcept { return token_ != nullptr; }

void BrokerLogonToken::Reset(HANDLE token) noexcept
{
    if (token_ != nullptr)
    {
        CloseHandle(token_);
    }
    token_ = token;
}

DWORD RunWithThreadTcbPrivilege(const std::function<DWORD()>& action)
{
    // Do not replace an existing thread identity, or enable TCB on the process token shared by
    // other workers.
    HANDLE existingToken = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &existingToken))
    {
        CloseHandle(existingToken);
        return ERROR_BAD_IMPERSONATION_LEVEL;
    }
    const DWORD threadTokenError = GetLastError();
    if (threadTokenError != ERROR_NO_TOKEN)
    {
        return threadTokenError;
    }
    if (!ImpersonateSelf(SecurityImpersonation))
    {
        return GetLastError();
    }
    struct RevertOnExit final
    {
        ~RevertOnExit()
        {
            if (!RevertToSelf())
            {
                // Never continue a service worker with the temporary privileged identity.
                RaiseFailFastException(nullptr, nullptr, 0);
            }
        }
    } revertOnExit;

    HANDLE rawThreadToken = nullptr;
    if (!OpenThreadToken(
            GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, TRUE, &rawThreadToken))
    {
        return GetLastError();
    }
    UniqueHandle threadToken(rawThreadToken);
    TOKEN_PRIVILEGES requested {};
    requested.PrivilegeCount = 1;
    requested.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueW(nullptr, SE_TCB_NAME, &requested.Privileges[0].Luid))
    {
        const DWORD lookupError = GetLastError();
        return lookupError;
    }
    const BOOL adjusted =
        AdjustTokenPrivileges(threadToken.get(), FALSE, &requested, 0, nullptr, nullptr);
    const DWORD adjustmentError = GetLastError();
    threadToken.reset();
    if (!adjusted || adjustmentError != ERROR_SUCCESS)
    {
        return adjustmentError;
    }
    return action();
}

DWORD GetBrokerAccountSid(std::wstring_view accountName, std::vector<BYTE>& sid)
{
    return LookupLocalUserSid(accountName, sid);
}

DWORD LogOnBrokerAccount(std::wstring_view accountName, const SecurePassword& password,
    BrokerLogonToken& token, bool restrictAccess, PSID sharedLogonSid)
{
    token.Reset();
    if (accountName.empty() || password.characters().empty() ||
        (sharedLogonSid != nullptr && !IsValidSid(sharedLogonSid)))
    {
        return ERROR_INVALID_PARAMETER;
    }
    std::vector<BYTE> expectedSid;
    const DWORD expectedSidError = LookupLocalUserSid(accountName, expectedSid);
    if (expectedSidError != ERROR_SUCCESS)
    {
        return expectedSidError;
    }
    const DWORD accountPrivilegeError = ValidateAccountPrivilegeAllowList(expectedSid.data());
    if (accountPrivilegeError != ERROR_SUCCESS)
    {
        return accountPrivilegeError;
    }
    HANDLE rawToken = nullptr;
    DWORD logonError = ERROR_SUCCESS;
    if (sharedLogonSid != nullptr)
    {
        logonError = LogOnWithSharedLogonSid(accountName, password, sharedLogonSid, rawToken);
    }
    else if (!LogonUserW(std::wstring(accountName).c_str(),
                 L".",
                 password.c_str(),
                 LOGON32_LOGON_INTERACTIVE,
                 LOGON32_PROVIDER_DEFAULT,
                 &rawToken))
    {
        logonError = GetLastError();
    }
    if (logonError != ERROR_SUCCESS)
    {
        return logonError;
    }
    token.Reset(rawToken);

    const DWORD tokenUserError = ValidateTokenUser(token.get(), expectedSid);
    if (tokenUserError != ERROR_SUCCESS)
    {
        token.Reset();
        return tokenUserError;
    }
    const DWORD tokenGroupsError = ValidateNonAdministrativeToken(token.get());
    if (tokenGroupsError != ERROR_SUCCESS)
    {
        token.Reset();
        return tokenGroupsError;
    }
    const DWORD tokenPrivilegeError = ValidateTokenPrivilegeAllowList(token.get());
    if (tokenPrivilegeError != ERROR_SUCCESS)
    {
        token.Reset();
        return tokenPrivilegeError;
    }
    const DWORD sourceIntegrityError = ValidateMediumIntegrityLevel(token.get());
    if (sourceIntegrityError != ERROR_SUCCESS)
    {
        token.Reset();
        return sourceIntegrityError;
    }

    // Read launches prepare their scoped token at child creation. Do not discard the
    // existing working-set privilege here before that compatibility token is built.
    if (!restrictAccess)
    {
        HANDLE restrictedToken = nullptr;
        const DWORD restrictionError = RestrictToken(token.get(), restrictedToken);
        if (restrictionError != ERROR_SUCCESS)
        {
            token.Reset();
            return restrictionError;
        }
        token.Reset(restrictedToken);
    }

    const DWORD restrictedTokenUserError = ValidateTokenUser(token.get(), expectedSid);
    if (restrictedTokenUserError != ERROR_SUCCESS)
    {
        token.Reset();
        return restrictedTokenUserError;
    }
    const DWORD restrictedTokenGroupsError = ValidateNonAdministrativeToken(token.get());
    if (restrictedTokenGroupsError != ERROR_SUCCESS)
    {
        token.Reset();
        return restrictedTokenGroupsError;
    }
    return ERROR_SUCCESS;
}

namespace
{
// Descendant token objects must allow the user's restricting SID to adjust privileges
// and mandatory groups; otherwise whoami and common runtimes fail.
DWORD AllowUserTokenAdjustment(HANDLE token, PSID user)
{
    std::vector<BYTE> defaultDaclBuffer;
    DWORD error = QueryTokenInformation(token, TokenDefaultDacl, defaultDaclBuffer);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    const auto* defaultDacl = reinterpret_cast<TOKEN_DEFAULT_DACL*>(defaultDaclBuffer.data());
    if (defaultDacl->DefaultDacl == nullptr)
    {
        return ERROR_INVALID_ACL;
    }
    EXPLICIT_ACCESSW access {};
    access.grfAccessPermissions = TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_GROUPS;
    access.grfAccessMode = GRANT_ACCESS;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.ptstrName = reinterpret_cast<LPWSTR>(user);
    LocalAllocation<PACL> dacl;
    error = SetEntriesInAclW(1, &access, defaultDacl->DefaultDacl, dacl.address());
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    TOKEN_DEFAULT_DACL newDefault {dacl.get()};
    if (!SetTokenInformation(token, TokenDefaultDacl, &newDefault, sizeof(newDefault)))
    {
        return GetLastError();
    }
    return ERROR_SUCCESS;
}

// Windows checks a restricted token twice: against its groups and against its restricting SIDs.
// The caller's processes and objects admit the child only through the shared logon SID, so
// leaving that SID out of the second list denies them.
DWORD CreateCallerObjectRestrictedToken(HANDLE token, UniqueHandle& restrictedToken)
{
    restrictedToken.reset();
    std::vector<BYTE> userBuffer;
    DWORD error = QueryTokenInformation(token, TokenUser, userBuffer);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    DWORD sessionId = 0;
    DWORD returnedBytes = 0;
    if (!GetTokenInformation(token, TokenSessionId, &sessionId, sizeof(sessionId), &returnedBytes))
    {
        return GetLastError();
    }
    const std::array<std::wstring, 8> sidTexts {
        L"S-1-1-0",      // Everyone
        L"S-1-5-32-545", // Users
        L"S-1-5-11",     // Authenticated Users
        L"S-1-5-4",      // INTERACTIVE
        L"S-1-2-0",      // LOCAL
        L"S-1-5-12",     // RESTRICTED: admitted by the interactive window station and desktop
        L"S-1-5-90-0",   // Window Manager group: admitted by the theme objects
        // This session's window manager: admitted by the session BaseNamedObjects directory
        L"S-1-5-90-0-" + std::to_wstring(sessionId),
    };
    PSID user = reinterpret_cast<TOKEN_USER*>(userBuffer.data())->User.Sid;
    std::array<LocalAllocation<PSID>, sidTexts.size()> sids;
    std::vector<SID_AND_ATTRIBUTES> restricting {{user, 0}};
    for (std::size_t index = 0; index < sidTexts.size(); ++index)
    {
        if (!ConvertStringSidToSidW(sidTexts[index].c_str(), sids[index].address()))
        {
            return GetLastError();
        }
        restricting.push_back({sids[index].get(), 0});
    }
    HANDLE rawToken = nullptr;
    if (!CreateRestrictedToken(token,
            DISABLE_MAX_PRIVILEGE,
            0,
            nullptr,
            0,
            nullptr,
            static_cast<DWORD>(restricting.size()),
            restricting.data(),
            &rawToken))
    {
        return GetLastError();
    }
    UniqueHandle restricted(rawToken);
    error = AllowUserTokenAdjustment(restricted.get(), user);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    restrictedToken = std::move(restricted);
    return ERROR_SUCCESS;
}

DWORD CreateAccessRestrictedToken(HANDLE token, UniqueHandle& restrictedToken)
{
    restrictedToken.reset();
    std::vector<BYTE> userBuffer;
    std::vector<BYTE> groupsBuffer;
    DWORD error = QueryTokenInformation(token, TokenUser, userBuffer);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    error = QueryTokenInformation(token, TokenGroups, groupsBuffer);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(groupsBuffer.data());
    std::vector<SID_AND_ATTRIBUTES> restricting {
        {reinterpret_cast<TOKEN_USER*>(userBuffer.data())->User.Sid, 0}
    };
    for (DWORD index = 0; index < groups->GroupCount; ++index)
    {
        const auto& group = groups->Groups[index];
        // TOKEN_ADJUST_GROUPS must not permit removing a group to bypass a deny ACE.
        if ((group.Attributes &
                (SE_GROUP_MANDATORY | SE_GROUP_USE_FOR_DENY_ONLY | SE_GROUP_INTEGRITY)) == 0)
        {
            return ERROR_ACCESS_DENIED;
        }
        if ((group.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID)
        {
            restricting.push_back({group.Sid, 0});
        }
    }
    std::array<BYTE, SECURITY_MAX_SID_SIZE> everyone {};
    DWORD everyoneBytes = static_cast<DWORD>(everyone.size());
    if (!CreateWellKnownSid(WinWorldSid, nullptr, everyone.data(), &everyoneBytes))
    {
        return GetLastError();
    }
    restricting.push_back({everyone.data(), 0});
    std::vector<LUID_AND_ATTRIBUTES> removePrivileges;
    {
        // Keep an existing working-set privilege for tools such as whoami, which fail with
        // an empty privilege list. It will be disabled and cannot bypass file ACLs.
        LUID workingSet {};
        if (!LookupPrivilegeValueW(nullptr, SE_INC_WORKING_SET_NAME, &workingSet))
        {
            return GetLastError();
        }
        std::vector<BYTE> privileges;
        error = QueryTokenInformation(token, TokenPrivileges, privileges);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        const auto* values = reinterpret_cast<const TOKEN_PRIVILEGES*>(privileges.data());
        for (DWORD index = 0; index < values->PrivilegeCount; ++index)
        {
            const auto& value = values->Privileges[index];
            if (value.Luid.LowPart != workingSet.LowPart ||
                value.Luid.HighPart != workingSet.HighPart)
            {
                removePrivileges.push_back(value);
            }
        }
    }
    HANDLE rawToken = nullptr;
    if (!CreateRestrictedToken(token,
            WRITE_RESTRICTED,
            0,
            nullptr,
            static_cast<DWORD>(removePrivileges.size()),
            removePrivileges.data(),
            static_cast<DWORD>(restricting.size()),
            restricting.data(),
            &rawToken))
    {
        return GetLastError();
    }
    UniqueHandle restricted(rawToken);
    error = AllowUserTokenAdjustment(restricted.get(), restricting.front().Sid);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    restrictedToken = std::move(restricted);
    return ERROR_SUCCESS;
}
} // namespace

DWORD ValidateCallerObjectRestriction(HANDLE token, PSID logonSid)
{
    std::vector<BYTE> buffer;
    const DWORD error = QueryTokenInformation(token, TokenRestrictedSids, buffer);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    const auto* restricting = reinterpret_cast<const TOKEN_GROUPS*>(buffer.data());
    if (restricting->GroupCount == 0)
    {
        return ERROR_ACCESS_DENIED;
    }
    for (DWORD index = 0; index < restricting->GroupCount; ++index)
    {
        if (EqualSid(restricting->Groups[index].Sid, logonSid))
        {
            return ERROR_ACCESS_DENIED;
        }
    }
    return ERROR_SUCCESS;
}

DWORD CreateBrokerLaunchToken(
    HANDLE token, TokenRestriction restriction, bool lowIntegrity, UniqueHandle& launchToken)
{
    launchToken.reset();
    const bool restrictAccess = restriction == TokenRestriction::FileAccess;
    UniqueHandle prepared;
    if (restriction == TokenRestriction::CallerObjects)
    {
        const DWORD error = CreateCallerObjectRestrictedToken(token, prepared);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    else if (restrictAccess)
    {
        const DWORD error = CreateAccessRestrictedToken(token, prepared);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    else
    {
        HANDLE rawToken = nullptr;
        if (!CreateRestrictedToken(
                token, DISABLE_MAX_PRIVILEGE, 0, nullptr, 0, nullptr, 0, nullptr, &rawToken))
        {
            return GetLastError();
        }
        prepared.reset(rawToken);
    }
    if (restrictAccess)
    {
        // The traversal privilege was permanently removed by CreateRestrictedToken.
        // Disable the retained working-set privilege before launching the workload.
        if (!AdjustTokenPrivileges(prepared.get(), TRUE, nullptr, 0, nullptr, nullptr))
        {
            return GetLastError();
        }
        const DWORD error = GetLastError();
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    if (lowIntegrity)
    {
        std::array<BYTE, SECURITY_MAX_SID_SIZE> lowSid {};
        DWORD lowSidBytes = static_cast<DWORD>(lowSid.size());
        if (!CreateWellKnownSid(WinLowLabelSid, nullptr, lowSid.data(), &lowSidBytes))
        {
            return GetLastError();
        }
        TOKEN_MANDATORY_LABEL integrity {{lowSid.data(), SE_GROUP_INTEGRITY}};
        if (!SetTokenInformation(prepared.get(),
                TokenIntegrityLevel,
                &integrity,
                static_cast<DWORD>(sizeof(integrity)) + lowSidBytes))
        {
            return GetLastError();
        }
    }
    launchToken = std::move(prepared);
    return ERROR_SUCCESS;
}

} // namespace launch_as::broker
