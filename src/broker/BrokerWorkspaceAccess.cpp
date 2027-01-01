// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerWorkspaceAccess.h"

#include "BrokerLogonToken.h"
#include "BrokerReadScope.h"
#include "BrokerWorkspaceCatalog.h"
#include "BrokerWorkspaceGrant.h"
#include "FileSystemAccess.h"

#include <Userenv.h>
#include <algorithm>
#include <array>
#include <filesystem>
#include <utility>

namespace launch_as::broker
{
namespace
{

bool SamePath(std::wstring_view left, std::wstring_view right)
{
    return CompareStringOrdinal(left.data(),
               static_cast<int>(left.size()),
               right.data(),
               static_cast<int>(right.size()),
               TRUE) == CSTR_EQUAL;
}

bool Within(std::wstring_view path, std::wstring_view parent)
{
    return path.size() >= parent.size() && SamePath(path.substr(0, parent.size()), parent) &&
           (path.size() == parent.size() || path[parent.size()] == L'\\');
}

DWORD FinalPath(HANDLE object, DWORD volumeFormat, std::wstring& path)
{
    path.resize(32'768);
    const DWORD length = GetFinalPathNameByHandleW(
        object, path.data(), static_cast<DWORD>(path.size()), volumeFormat);
    if (length == 0)
    {
        return GetLastError();
    }
    if (length >= path.size())
    {
        return ERROR_FILENAME_EXCED_RANGE;
    }
    path.resize(length);
    return ERROR_SUCCESS;
}

bool HasPlainComponents(std::wstring_view input)
{
    const std::filesystem::path requested(input);
    // A dot component can hide a reparse point when a caller normalizes the string.
    return std::ranges::none_of(input, [](wchar_t character) { return character < L' '; }) &&
           std::ranges::none_of(requested.relative_path(),
               [](const auto& component) { return component == L"." || component == L".."; });
}

struct OpenWorkspace
{
    std::vector<UniqueHandle> pins;
    std::wstring path;
    std::wstring volume;
    std::wstring volumePath;

    DWORD Open(std::wstring_view input)
    {
        if (!HasPlainComponents(input))
        {
            return ERROR_BAD_PATHNAME;
        }
        DWORD error = OpenPlainDirectoryPath(input, READ_CONTROL | FILE_READ_ATTRIBUTES, pins);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        error = FinalPath(pins.front().get(), VOLUME_NAME_GUID, volume);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        if (pins.size() < 2 || !volume.ends_with(L"}\\"))
        {
            return ERROR_BAD_PATHNAME;
        }
        error = FinalPath(pins.back().get(), VOLUME_NAME_DOS, path);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        path.erase(0, 4); // A plain local DOS path has the \\?\ prefix.
        if (path.size() > 32 * 1024)
        {
            return ERROR_FILENAME_EXCED_RANGE;
        }
        return FinalPath(pins.back().get(), VOLUME_NAME_GUID, volumePath);
    }
};

std::wstring WorkspacePathForLookup(std::wstring_view input)
{
    auto path = std::filesystem::path(input).lexically_normal();
    if (!path.has_filename() && path.has_relative_path())
    {
        path = path.parent_path();
    }
    auto spelling = path.native();
    // Drive letters are case-insensitive even when a directory on the drive is not.
    if (spelling.size() >= 2 && spelling[1] == L':' && spelling[0] >= L'a' && spelling[0] <= L'z')
    {
        spelling[0] -= L'a' - L'A';
    }
    return spelling;
}

bool MatchesDirectory(const WorkspaceGrantRecord& record, const OpenWorkspace& workspace,
    const FILE_ID_INFO& identity)
{
    return SamePath(record.volume, workspace.volume) &&
           SameWorkspaceIdentity(record.identity, identity);
}

DWORD ValidateLocation(const OpenWorkspace& workspace, HANDLE token, std::wstring_view accountName,
    std::wstring& detail)
{
    std::array<wchar_t, 32'768> profile {};
    DWORD characters = static_cast<DWORD>(profile.size());
    std::wstring profilePath;
    if (token && GetUserProfileDirectoryW(token, profile.data(), &characters))
    {
        profilePath = profile.data();
    }
    else
    {
        characters = static_cast<DWORD>(profile.size());
        if (!GetProfilesDirectoryW(profile.data(), &characters))
        {
            return GetLastError();
        }
        profilePath = (std::filesystem::path(profile.data()) / accountName).native();
    }
    std::vector<std::wstring> protectedRoots;
    protectedRoots.push_back(profilePath);
    std::array<wchar_t, MAX_PATH> windows {};
    const UINT windowsLength =
        GetWindowsDirectoryW(windows.data(), static_cast<UINT>(windows.size()));
    if (windowsLength == 0 || windowsLength >= windows.size())
    {
        return ERROR_BAD_ENVIRONMENT;
    }
    protectedRoots.emplace_back(windows.data());
    for (const wchar_t* name : {L"ProgramFiles", L"ProgramFiles(x86)", L"ProgramData", L"PUBLIC"})
    {
        characters =
            GetEnvironmentVariableW(name, profile.data(), static_cast<DWORD>(profile.size()));
        if (characters == 0 || characters >= profile.size())
        {
            return ERROR_BAD_ENVIRONMENT;
        }
        protectedRoots.push_back(std::wstring_view(name) == L"PUBLIC"
                                     ? std::filesystem::path(profile.data()).parent_path().native()
                                     : std::wstring(profile.data()));
    }
    for (size_t index = 0; index < protectedRoots.size(); ++index)
    {
        const bool profilesRoot = index + 1 == protectedRoots.size();
        const auto prohibited = [&](std::wstring_view actual, std::wstring_view reserved)
        {
            return (profilesRoot ? SamePath(actual, reserved) : Within(actual, reserved)) ||
                   Within(reserved, actual);
        };
        OpenWorkspace reserved;
        if (prohibited(workspace.path, protectedRoots[index]) ||
            (reserved.Open(protectedRoots[index]) == ERROR_SUCCESS &&
                prohibited(workspace.volumePath, reserved.volumePath)))
        {
            detail = index == 0
                         ? L"A workspace must be outside the managed account's profile."
                         : L"Protected Windows directories cannot be provisioned as workspaces.";
            return ERROR_ACCESS_DENIED;
        }
    }
    return ERROR_SUCCESS;
}

DWORD VerifyAcl(BrokerReadScope& scope, const OpenWorkspace& workspace, HANDLE token,
    bool requireAccess, std::wstring_view account, std::vector<std::wstring>& lines)
{
    const DWORD error = scope.ValidateWorkspace(token, workspace.pins, requireAccess);
    if (error != ERROR_SUCCESS)
    {
        auto detail = scope.WorkspaceAclDiagnostic(error, account);
        lines.push_back(detail.empty() ? L"Cannot validate the workspace ACL." : std::move(detail));
    }
    return error;
}

} // namespace

DWORD OpenBrokerWorkspace(HANDLE token, std::wstring_view accountName, std::wstring_view path,
    std::vector<UniqueHandle>& pins, std::wstring& directory)
{
    OpenWorkspace workspace;
    const DWORD openError = workspace.Open(path);
    if (openError != ERROR_SUCCESS)
    {
        return openError;
    }
    std::wstring detail;
    const DWORD location = ValidateLocation(workspace, token, accountName, detail);
    if (location != ERROR_SUCCESS)
    {
        return location == ERROR_ACCESS_DENIED ? ERROR_BAD_PATHNAME : location;
    }
    directory = std::move(workspace.path);
    pins = std::move(workspace.pins);
    return ERROR_SUCCESS;
}

DWORD ProvisionBrokerWorkspace(PSID account, std::wstring_view accountName,
    const SecurePassword& password, std::wstring_view path, std::vector<std::wstring>& lines)
{
    OpenWorkspace workspace;
    DWORD error = workspace.Open(path);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    WorkspaceGrantRecord fresh;
    fresh.path = workspace.path;
    fresh.volume = workspace.volume;
    error = IdentifyWorkspace(workspace.pins.back().get(), fresh);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    std::vector<WorkspaceGrantRecord> records;
    error = LoadWorkspaceGrants(account, records);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    const WorkspaceGrantRecord* existing = nullptr;
    for (const auto& record : records)
    {
        if (MatchesDirectory(record, workspace, fresh.identity))
        {
            existing = &record;
        }
        else if (record.path == workspace.path)
        {
            lines.emplace_back(
                L"Revoke the grant on the original workspace before provisioning this path.");
            return ERROR_ALREADY_EXISTS;
        }
    }
    if (existing && existing->revoking)
    {
        lines.emplace_back(L"Retry workspace revoke before provisioning this workspace.");
        return ERROR_BUSY;
    }
    BrokerLogonToken token;
    error = LogOnBrokerAccount(accountName, password, token);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    std::wstring detail;
    error = ValidateLocation(workspace, token.get(), accountName, detail);
    if (error != ERROR_SUCCESS)
    {
        if (!detail.empty())
        {
            lines.push_back(std::move(detail));
        }
        return error;
    }
    BrokerReadScope scope;
    error = VerifyAcl(scope, workspace, token.get(), false, accountName, lines);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    DWORD rollbackError = ERROR_SUCCESS;
    bool recorded = false;
    error = ApplyWorkspaceAccountGrant(
        workspace.pins.back().get(),
        token.get(),
        account,
        [&] { return VerifyAcl(scope, workspace, token.get(), true, accountName, lines); },
        rollbackError,
        existing ? &existing->ownership : nullptr,
        [&](const WorkspaceGrantOwnership& ownership)
        {
            if (ownership.rules == 0)
            {
                return DWORD {ERROR_SUCCESS};
            }
            fresh.ownership = ownership;
            const DWORD storeError = StoreWorkspaceGrant(account, fresh);
            recorded = storeError == ERROR_SUCCESS;
            return storeError;
        });
    if (error != ERROR_SUCCESS && rollbackError == ERROR_SUCCESS && recorded)
    {
        const DWORD deleteError = DeleteWorkspaceGrant(fresh);
        if (deleteError != ERROR_SUCCESS)
        {
            lines.emplace_back(L"The workspace record could not be removed after rollback.");
        }
    }
    if (rollbackError != ERROR_SUCCESS)
    {
        constexpr std::wstring_view advice =
            L"Could not undo the workspace ACL changes. Run workspace revoke to finish.";
        if (lines.empty())
        {
            lines.emplace_back(advice);
        }
        else
        {
            lines.front().append(L" ").append(advice);
        }
    }
    else if (error == ERROR_BUSY && lines.empty())
    {
        lines.emplace_back(L"Retry workspace revoke before provisioning this workspace.");
    }
    else if (error == ERROR_RETRY)
    {
        lines.emplace_back(L"The workspace changed during provisioning. Retry when file moves "
                           L"and other directory changes have finished.");
    }
    return error;
}

DWORD RevokeBrokerWorkspace(PSID account, std::wstring_view path, std::vector<std::wstring>& lines)
{
    if (!HasPlainComponents(path))
    {
        return ERROR_BAD_PATHNAME;
    }
    std::vector<WorkspaceGrantRecord> records;
    DWORD error = LoadWorkspaceGrants(account, records);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    OpenWorkspace workspace;
    const DWORD openError = workspace.Open(path);
    const auto lookupPath =
        openError == ERROR_SUCCESS ? workspace.path : WorkspacePathForLookup(path);
    FILE_ID_INFO identity {};
    if (openError == ERROR_SUCCESS &&
        !GetFileInformationByHandleEx(
            workspace.pins.back().get(), FileIdInfo, &identity, sizeof(identity)))
    {
        return GetLastError();
    }
    auto found = std::ranges::find_if(records,
        [&](const WorkspaceGrantRecord& record)
        { return openError == ERROR_SUCCESS && MatchesDirectory(record, workspace, identity); });
    if (found == records.end())
    {
        // A former path can now identify a replacement. Only the recorded spelling can
        // select the old directory once the file identity no longer matches.
        found = std::ranges::find(records, lookupPath, &WorkspaceGrantRecord::path);
    }
    if (found == records.end())
    {
        if (openError != ERROR_SUCCESS && std::ranges::any_of(records,
                                              [&](const WorkspaceGrantRecord& record)
                                              { return SamePath(record.path, lookupPath); }))
        {
            lines.emplace_back(L"Use the original workspace path with its recorded spelling, "
                               L"or the directory's current path.");
            return ERROR_NOT_FOUND;
        }
        return openError == ERROR_FILE_NOT_FOUND || openError == ERROR_PATH_NOT_FOUND
                   ? ERROR_SUCCESS
                   : openError;
    }
    if (openError != ERROR_SUCCESS || !MatchesDirectory(*found, workspace, identity))
    {
        UniqueHandle original;
        error = OpenRecordedWorkspace(*found, original);
        if (error == ERROR_FILE_NOT_FOUND)
        {
            return DeleteWorkspaceGrant(*found);
        }
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        std::wstring actual;
        error = FinalPath(original.get(), VOLUME_NAME_DOS, actual);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        workspace = {};
        error = workspace.Open(std::wstring_view(actual).substr(4));
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        if (!GetFileInformationByHandleEx(
                workspace.pins.back().get(), FileIdInfo, &identity, sizeof(identity)))
        {
            return GetLastError();
        }
        if (!MatchesDirectory(*found, workspace, identity))
        {
            return ERROR_BAD_PATHNAME;
        }
    }
    // The verified directory identity authorizes removal of this recorded grant even
    // after a move. Provisioning location rules apply when granting new access.
    if (!found->revoking)
    {
        found->revoking = true;
        error = StoreWorkspaceGrant(account, *found);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    error = RemoveWorkspaceAccountGrant(workspace.pins.back().get(), account, &found->ownership);
    if (error == ERROR_SUCCESS)
    {
        error = DeleteWorkspaceGrant(*found);
    }
    if (error == ERROR_RETRY)
    {
        lines.emplace_back(L"The workspace changed during cleanup. Wait for file moves and "
                           L"other directory changes to finish, then retry workspace revoke.");
    }
    else if (error != ERROR_SUCCESS)
    {
        lines.emplace_back(L"Retry workspace revoke to finish removing the grant.");
    }
    return error;
}

} // namespace launch_as::broker
