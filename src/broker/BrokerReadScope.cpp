// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerReadScope.h"

#include "FileSystemAccess.h"

#include <Aclapi.h>
#include <algorithm>
#include <array>
#include <shlobj.h>
#include <utility>
#include <winternl.h>

namespace launch_as::broker
{
namespace
{
#ifdef LAUNCH_AS_TESTING
thread_local DWORD (*volumeProbeForTesting)(std::wstring_view, UINT&) = nullptr;
#endif

// Runtimes can need ancestor listings to normalize otherwise accessible paths.
// Keep create/delete and ACL changes denied; excluded sibling folders retain full denies.
constexpr DWORD AncestorDeny =
    FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;

bool Within(std::wstring_view path, std::wstring_view root)
{
    return path == root ||
           (path.size() > root.size() && path.starts_with(root) && path[root.size()] == L'\\');
}

DWORD OpenVolumeRoot(const std::wstring& path, UniqueHandle& object, DWORD& flags, UINT& driveType)
{
    driveType = GetDriveTypeW(path.c_str());
#ifdef LAUNCH_AS_TESTING
    if (volumeProbeForTesting != nullptr)
    {
        const DWORD error = volumeProbeForTesting(path, driveType);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
#endif
    object.reset(CreateFileW(path.c_str(),
        READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!object)
    {
        return GetLastError();
    }
    if (!GetVolumeInformationByHandleW(
            object.get(), nullptr, 0, nullptr, nullptr, &flags, nullptr, 0))
    {
        return GetLastError();
    }
    return ERROR_SUCCESS;
}

DWORD CanonicalName(HANDLE object, std::wstring& name, DWORD flags = VOLUME_NAME_GUID)
{
    std::vector<wchar_t> buffer(32'768);
    const DWORD length =
        GetFinalPathNameByHandleW(object, buffer.data(), static_cast<DWORD>(buffer.size()), flags);
    if (length == 0)
    {
        return GetLastError();
    }
    if (length >= buffer.size())
    {
        return ERROR_FILENAME_EXCED_RANGE;
    }
    name.assign(buffer.data(), length);
    while (name.ends_with(L'\\'))
    {
        name.pop_back();
    }
    return ERROR_SUCCESS;
}

DWORD CanonicalDirectory(
    std::wstring_view directory, std::wstring& name, std::vector<UniqueHandle>* pins = nullptr)
{
    const DWORD access =
        pins ? READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY : FILE_READ_ATTRIBUTES;
    std::vector<UniqueHandle> components;
    DWORD error = OpenPlainDirectoryPath(directory, access, components);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    if (components.size() == 1)
    {
        return ERROR_BAD_PATHNAME;
    }
    error = CanonicalName(components.back().get(), name);
    if (error == ERROR_SUCCESS && pins)
    {
        *pins = std::move(components);
    }
    return error;
}

bool IsAccessAce(const void* raw, PSID sid, DWORD mask, bool grant = false)
{
    const auto* ace = static_cast<const ACCESS_DENIED_ACE*>(raw);
    return ace->Header.AceType == (grant ? ACCESS_ALLOWED_ACE_TYPE : ACCESS_DENIED_ACE_TYPE) &&
           ace->Header.AceFlags == 0 && ace->Mask == mask &&
           EqualSid(const_cast<DWORD*>(&ace->SidStart), sid);
}
} // namespace

BrokerReadScope::~BrokerReadScope() { static_cast<void>(Restore()); }

void BrokerReadScope::SetObserver(Observer observer)
{
    std::lock_guard lock(brokerReadScopeAclMutex);
    observer_ = std::move(observer);
}

DWORD BrokerReadScope::SetAccess(Entry& entry, DWORD mask, bool readableRoot)
{
    const bool wantTraverse = !entry.namespaceDirectory && (readableRoot || mask == AncestorDeny);
    if (mask == 0 && entry.addedMask == 0 && !entry.addedOwnerDeny && !entry.addedTraverseGrant &&
        !wantTraverse)
    {
        return ERROR_SUCCESS;
    }
    LocalAllocation<PSECURITY_DESCRIPTOR> descriptor;
    PACL original = nullptr;
    PSID owner = nullptr;
    DWORD error = GetSecurityInfo(entry.object.get(),
        entry.namespaceDirectory ? SE_KERNEL_OBJECT : SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
        &owner,
        nullptr,
        &original,
        nullptr,
        descriptor.address());
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    // Null DACLs cannot be made selective without also changing everyone else's permissions.
    if (original == nullptr)
    {
        return ERROR_INVALID_ACL;
    }
    std::array<BYTE, SECURITY_MAX_SID_SIZE> ownerRights {};
    DWORD sidBytes = static_cast<DWORD>(ownerRights.size());
    if (!CreateWellKnownSid(WinCreatorOwnerRightsSid, nullptr, ownerRights.data(), &sidBytes))
    {
        return GetLastError();
    }
    // Owners otherwise retain implicit WRITE_DAC, even with a deny for their user SID.
    const bool denyOwner = !entry.namespaceDirectory && mask != 0 && owner != nullptr &&
                           EqualSid(owner, userSid_.data());
    bool existingUserAce = false;
    bool existingOwnerDeny = false;
    bool existingTraverse = false;
    std::vector<BYTE> aclBuffer(
        original->AclSize + 3 * (sizeof(ACCESS_DENIED_ACE) + SECURITY_MAX_SID_SIZE));
    auto* updated = reinterpret_cast<PACL>(aclBuffer.data());
    const DWORD revision = original->AclRevision;
    if (!InitializeAcl(updated, static_cast<DWORD>(aclBuffer.size()), revision))
    {
        return GetLastError();
    }
    // Remove only ACEs this lease added. Keep all pre-existing and unrelated ACEs verbatim.
    std::vector<void*> preserved;
    for (DWORD index = 0; index < original->AceCount; ++index)
    {
        void* raw = nullptr;
        if (!GetAce(original, index, &raw))
        {
            return GetLastError();
        }
        if ((entry.addedMask != 0 &&
                IsAccessAce(raw, userSid_.data(), entry.addedMask, entry.namespaceDirectory)) ||
            (entry.addedOwnerDeny && IsAccessAce(raw, ownerRights.data(), WRITE_DAC)) ||
            (entry.addedTraverseGrant && IsAccessAce(raw, userSid_.data(), FILE_TRAVERSE, true)))
        {
            continue;
        }
        existingUserAce =
            existingUserAce ||
            (mask != 0 && IsAccessAce(raw, userSid_.data(), mask, entry.namespaceDirectory));
        existingOwnerDeny = existingOwnerDeny || IsAccessAce(raw, ownerRights.data(), WRITE_DAC);
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
        if (wantTraverse && ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            (ace->Header.AceFlags & INHERIT_ONLY_ACE) == 0 && (ace->Mask & FILE_TRAVERSE) != 0)
        {
            PSID sid = const_cast<DWORD*>(&ace->SidStart);
            existingTraverse = existingTraverse || EqualSid(sid, userSid_.data());
            const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(groups_.data());
            for (DWORD group = 0; group < groups->GroupCount; ++group)
            {
                const auto& value = groups->Groups[group];
                if ((value.Attributes & SE_GROUP_ENABLED) != 0 &&
                    (value.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0 &&
                    EqualSid(sid, value.Sid))
                {
                    existingTraverse = true;
                }
            }
        }
        preserved.push_back(raw);
    }
    const bool addUser = mask != 0 && !existingUserAce;
    const bool addOwner = denyOwner && !existingOwnerDeny;
    const bool addTraverse = wantTraverse && !existingTraverse;
    if (mask == 0 && entry.addedMask == 0 && !entry.addedOwnerDeny && !entry.addedTraverseGrant &&
        !addTraverse)
    {
        return ERROR_SUCCESS;
    }
    if ((addUser && !entry.namespaceDirectory &&
            !AddAccessDeniedAce(updated, revision, mask, userSid_.data())) ||
        (addOwner && !AddAccessDeniedAce(updated, revision, WRITE_DAC, ownerRights.data())))
    {
        return GetLastError();
    }
    for (const auto* raw : preserved)
    {
        const auto* header = static_cast<const ACE_HEADER*>(raw);
        if (!AddAce(updated, revision, MAXDWORD, const_cast<void*>(raw), header->AceSize))
        {
            return GetLastError();
        }
    }
    // Namespace traversal grants must not override an existing explicit deny.
    if (addUser && entry.namespaceDirectory &&
        !AddAccessAllowedAce(updated, revision, mask, userSid_.data()))
    {
        return GetLastError();
    }
    if (addTraverse && !AddAccessAllowedAce(updated, revision, FILE_TRAVERSE, userSid_.data()))
    {
        return GetLastError();
    }
    SECURITY_DESCRIPTOR_CONTROL control {};
    DWORD descriptorRevision = 0;
    if (!GetSecurityDescriptorControl(descriptor.get(), &control, &descriptorRevision))
    {
        return GetLastError();
    }
    if (!entry.namespaceDirectory && !entry.writable)
    {
        // Allowed roots normally need inspection only. Acquire DACL-edit access only when
        // an ACE must change: unnecessary writer opens can conflict with Windows servicing.
        // Reopen the pinned object by handle, preserving no-follow and no-delete sharing.
        UniqueHandle writable;
        error = ReopenPinnedFile(entry.object.get(),
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
            writable);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        entry.object = std::move(writable);
        entry.writable = true;
    }
    error = SetObjectDacl(entry.object.get(), updated, control);
    if (error == ERROR_SUCCESS)
    {
        entry.addedMask = addUser ? mask : 0;
        entry.addedOwnerDeny = addOwner;
        entry.addedTraverseGrant = addTraverse;
    }
    return error;
}

DWORD BrokerReadScope::Restore()
{
    std::lock_guard lock(brokerReadScopeAclMutex);
    DWORD firstError = ERROR_SUCCESS;
    for (auto& [path, entry] : entries_)
    {
        if (entry.addedMask != 0 || entry.addedOwnerDeny || entry.addedTraverseGrant)
        {
            const DWORD error = SetAccess(entry, 0);
            if (observer_)
            {
                observer_(L"read.restore", path, error);
            }
            if (firstError == ERROR_SUCCESS)
            {
                firstError = error;
            }
        }
    }
    if (firstError == ERROR_SUCCESS)
    {
        entries_.clear();
        volumes_.clear();
        allowed_.clear();
        userSid_.clear();
        groups_.clear();
        observer_ = {};
    }
    return firstError;
}

DWORD BrokerReadScope::Visit(
    std::wstring_view path, UniqueHandle object, DWORD depth, DWORD& remaining, ULONGLONG deadline)
{
    failurePath_ = path;
    if (GetTickCount64() >= deadline)
    {
        return ERROR_TIMEOUT;
    }
    if (depth > 128 || remaining == 0)
    {
        return ERROR_NOT_ENOUGH_QUOTA;
    }
    --remaining;
    auto [position, inserted] = entries_.try_emplace(std::wstring(path));
    if (entries_.size() > 10'000)
    {
        return ERROR_NOT_ENOUGH_QUOTA;
    }
    auto& entry = position->second;
    if (inserted)
    {
        entry.object = std::move(object);
    }
    FILE_ATTRIBUTE_TAG_INFO attributes {};
    if (!GetFileInformationByHandleEx(
            entry.object.get(), FileAttributeTagInfo, &attributes, sizeof(attributes)))
    {
        return GetLastError();
    }
    // Enumeration and opening are separate operations. A raced replacement must never
    // turn a folder-only ACL operation into a change to an individual file.
    if ((attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
    {
        return ERROR_DIRECTORY;
    }
    bool ancestor = false;
    bool readable = false;
    for (const auto& allowed : allowed_)
    {
        readable = readable || Within(path, allowed);
        ancestor = ancestor || Within(allowed, path);
    }
    if (readable)
    {
        DWORD error = SetAccess(entry, 0, true);
        if (observer_)
        {
            observer_(L"read.excluded_from_deny", path, error);
        }
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        // A new workspace can contain folders denied by an earlier launch.
        // Remove those lease-owned denies too, without walking any filesystem children.
        for (auto child = entries_.lower_bound(std::wstring(path) + L"\\");
            child != entries_.end() && Within(child->first, path);)
        {
            error = SetAccess(child->second, 0, true);
            if (error != ERROR_SUCCESS)
            {
                failurePath_ = child->first;
                return error;
            }
            // These folders are now within an allowed tree. Keeping their handles would
            // needlessly prevent ordinary rename/deletion there for the rest of the scope.
            if (child->second.addedTraverseGrant)
            {
                // A formerly allowed path can still need traversal through this folder.
                ++child;
            }
            else
            {
                child = entries_.erase(child);
            }
        }
        return ERROR_SUCCESS;
    }
    if (!ancestor)
    {
        if (observer_)
        {
            observer_(L"read.deny_selected", path, ERROR_SUCCESS);
        }
        return SetAccess(entry, FILE_ALL_ACCESS);
    }
    if (observer_)
    {
        observer_(L"read.ancestor_traverse", path, ERROR_SUCCESS);
    }
    if ((attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        return ERROR_ACCESS_DENIED;
    }
    // Deny siblings first before making a previously blocked ancestor traversable.
    std::vector<BYTE> buffer(64 * 1024);
    bool restart = true;
    for (;;)
    {
        if (GetTickCount64() >= deadline)
        {
            return ERROR_TIMEOUT;
        }
        if (!GetFileInformationByHandleEx(entry.object.get(),
                restart ? FileIdBothDirectoryRestartInfo : FileIdBothDirectoryInfo,
                buffer.data(),
                static_cast<DWORD>(buffer.size())))
        {
            const DWORD enumerationError = GetLastError();
            return enumerationError == ERROR_NO_MORE_FILES ? SetAccess(entry, AncestorDeny)
                                                           : enumerationError;
        }
        restart = false;
        const auto* child = reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(buffer.data());
        for (;;)
        {
            if (GetTickCount64() >= deadline)
            {
                return ERROR_TIMEOUT;
            }
            // Even skipped files cost enumeration work. Bound every record, not just
            // recursive directory visits, while holding the broker's launch mutex.
            if (remaining == 0)
            {
                return ERROR_NOT_ENOUGH_QUOTA;
            }
            --remaining;
            const std::wstring_view name(child->FileName, child->FileNameLength / sizeof(wchar_t));
            if (name != L"." && name != L".." &&
                (child->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
            {
                const auto childPath = std::wstring(path) + L"\\" + std::wstring(name);
                UniqueHandle handle;
                DWORD error = ERROR_SUCCESS;
                if (!entries_.contains(childPath))
                {
                    failurePath_ = childPath;
                    // No data writes or deletion: other programs may hold these folders open.
                    constexpr DWORD access =
                        READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY;
                    error = OpenRelativeFile(entry.object.get(), name, access, handle);
                }
                if (error == ERROR_SUCCESS)
                {
                    error = Visit(childPath, std::move(handle), depth + 1, remaining, deadline);
                }
                if (error != ERROR_SUCCESS)
                {
                    return error;
                }
            }
            if (child->NextEntryOffset == 0)
            {
                break;
            }
            child = reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(
                reinterpret_cast<const BYTE*>(child) + child->NextEntryOffset);
        }
    }
}

std::wstring BrokerReadScope::WorkspaceAclDiagnostic(DWORD error, std::wstring_view account) const
{
    if (workspaceAclError_.empty())
    {
        return {};
    }
    return workspaceAclError_ + (error == ERROR_INVALID_ACL ? L" to '" : L" for '") +
           std::wstring(account) + L"'.";
}

DWORD BrokerReadScope::ValidateWorkspace(
    HANDLE token, const std::vector<UniqueHandle>& pins, bool requireRootAccess)
{
    HANDLE raw = nullptr;
    if (!DuplicateToken(token, SecurityIdentification, &raw))
    {
        return GetLastError();
    }
    const UniqueHandle account(raw);
    std::array<BYTE, SECURITY_MAX_SID_SIZE> ownerRights {};
    DWORD sidBytes = static_cast<DWORD>(ownerRights.size());
    if (!CreateWellKnownSid(WinCreatorOwnerRightsSid, nullptr, ownerRights.data(), &sidBytes))
    {
        return GetLastError();
    }
    GENERIC_MAPPING mapping {
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS
    };
    for (size_t index = 0; index < pins.size(); ++index)
    {
        const HANDLE object = pins[index].get();
        DWORD error = CanonicalName(object, failurePath_);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        if (index == 0 && failurePath_.find(L'\\', 4) != std::wstring::npos)
        {
            // A substituted drive can skip ancestors that also need validation.
            return ERROR_BAD_PATHNAME;
        }
        LocalAllocation<PSECURITY_DESCRIPTOR> descriptor;
        PACL dacl = nullptr;
        error = GetSecurityInfo(object,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            nullptr,
            nullptr,
            &dacl,
            nullptr,
            descriptor.address());
        if (error != ERROR_SUCCESS)
        {
            failurePath_ += L" (cannot read directory ACL)";
            return error;
        }

        // Check the permanent grants even if an existing launch temporarily denies them.
        const auto lease = entries_.find(failurePath_);
        if (dacl && lease != entries_.end())
        {
            const auto& entry = lease->second;
            for (DWORD next = dacl->AceCount; next > 0; --next)
            {
                void* ace = nullptr;
                if (!GetAce(dacl, next - 1, &ace))
                {
                    return GetLastError();
                }
                if (((entry.addedMask && IsAccessAce(ace, userSid_.data(), entry.addedMask)) ||
                        (entry.addedOwnerDeny &&
                            IsAccessAce(ace, ownerRights.data(), WRITE_DAC))) &&
                    !DeleteAce(dacl, next - 1))
                {
                    return GetLastError();
                }
            }
        }
        PRIVILEGE_SET privileges {};
        DWORD size = sizeof(privileges);
        DWORD granted = 0;
        BOOL allowed = FALSE;
        if (!AccessCheck(descriptor.get(),
                account.get(),
                MAXIMUM_ALLOWED,
                &mapping,
                &privileges,
                &size,
                &granted,
                &allowed))
        {
            error = GetLastError();
            failurePath_ += L" (cannot check directory ACL)";
            return error;
        }
        granted = allowed ? granted : 0;
        constexpr DWORD requiredRootAccess =
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE;
        const bool missingRootAccess = requireRootAccess && index + 1 == pins.size() &&
                                       (granted & requiredRootAccess) != requiredRootAccess;
        std::wstring_view right;
        if (granted & WRITE_DAC)
        {
            right = L"WRITE_DAC";
        }
        else if (granted & WRITE_OWNER)
        {
            right = L"WRITE_OWNER";
        }
        else if (index != 0 && (granted & DELETE))
        {
            right = L"DELETE";
        }
        else if (index + 1 < pins.size() && (granted & FILE_DELETE_CHILD))
        {
            right = L"FILE_DELETE_CHILD";
        }
        else if (!missingRootAccess)
        {
            continue;
        }
        std::wstring displayPath = failurePath_;
        if (CanonicalName(object, displayPath, VOLUME_NAME_DOS) == ERROR_SUCCESS &&
            displayPath.starts_with(L"\\\\?\\"))
        {
            displayPath.erase(0, 4);
        }
        if (displayPath.size() == 2 && displayPath[1] == L':')
        {
            displayPath += L'\\';
        }
        if (right.empty())
        {
            constexpr std::array<std::pair<DWORD, std::wstring_view>, 3> accessNames {
                {{FILE_GENERIC_READ, L"read"},
                    {FILE_GENERIC_WRITE, L"write"},
                    {FILE_GENERIC_EXECUTE, L"execute"}}
            };
            std::wstring missing;
            for (const auto& [mask, name] : accessNames)
            {
                if ((granted & mask) != mask)
                {
                    if (!missing.empty())
                    {
                        missing += L", ";
                    }
                    missing += name;
                }
            }
            workspaceAclError_ =
                L"Workspace '" + displayPath + L"' is missing " + missing + L" access";
            failurePath_ += L" (missing " + missing + L" access)";
            return ERROR_ACCESS_DENIED;
        }
        workspaceAclError_ = L"Folder '" + displayPath + L"' grants ";
        workspaceAclError_ += right;
        failurePath_ += L" (directory grants ";
        failurePath_ += right;
        failurePath_ += L')';
        return ERROR_INVALID_ACL;
    }
    return ERROR_SUCCESS;
}

DWORD BrokerReadScope::EnsureRoots(HANDLE token, std::span<const std::wstring> volumes,
    std::span<const std::wstring> readable, std::wstring_view profile, std::wstring_view work,
    DWORD maximumObjects, DWORD timeoutMilliseconds, bool validateWorkspace)
{
    std::lock_guard lock(brokerReadScopeAclMutex);
    ClearFailurePath();
    std::vector<BYTE> user;
    DWORD error = QueryTokenInformation(token, TokenUser, user);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    PSID sid = reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
    if (!userSid_.empty() && !EqualSid(userSid_.data(), sid))
    {
        return ERROR_ACCESS_DENIED;
    }
    userSid_.assign(static_cast<BYTE*>(sid), static_cast<BYTE*>(sid) + GetLengthSid(sid));
    error = QueryTokenInformation(token, TokenGroups, groups_);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    auto allowed = allowed_;
    for (const auto& root : readable)
    {
        failurePath_ = root;
        std::wstring canonical;
        error = CanonicalDirectory(root, canonical);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        allowed.push_back(std::move(canonical));
    }
    std::wstring profilePath, workspacePath;
    failurePath_ = profile;
    error = CanonicalDirectory(profile, profilePath);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    std::vector<UniqueHandle> pins;
    failurePath_ = work;
    error = CanonicalDirectory(work, workspacePath, validateWorkspace ? &pins : nullptr);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    if (validateWorkspace)
    {
        if (Within(workspacePath, profilePath))
        {
            failurePath_ += L" (workspace is inside the managed account profile)";
            return ERROR_BAD_PATHNAME;
        }
        error = ValidateWorkspace(token, pins, true);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    allowed.push_back(std::move(profilePath));
    allowed.push_back(std::move(workspacePath));
    std::ranges::sort(allowed);
    // Keep only the broadest roots. Repeated launches beneath the profile or an existing
    // working tree do not need an ever-growing list of redundant descendants.
    std::vector<std::wstring> roots;
    for (auto& root : allowed)
    {
        if (!std::ranges::any_of(roots, [&](const auto& parent) { return Within(root, parent); }))
        {
            roots.push_back(std::move(root));
        }
    }
    allowed_ = std::move(roots);
    DWORD remaining = maximumObjects;
    const ULONGLONG deadline = GetTickCount64() + timeoutMilliseconds;
    for (const auto& volume : volumes)
    {
        failurePath_ = volume;
        const auto existing = volumes_.find(volume);
        if (existing != volumes_.end())
        {
            error = Visit(existing->second, {}, 0, remaining, deadline);
            if (error != ERROR_SUCCESS)
            {
                return error;
            }
            continue;
        }
        UniqueHandle object;
        DWORD flags = 0;
        UINT driveType = DRIVE_UNKNOWN;
        error = OpenVolumeRoot(volume, object, flags, driveType);
        if (error != ERROR_SUCCESS)
        {
            // Empty drives expose no filesystem to restrict. Inserted media is considered
            // at the next launch, like a newly mounted volume; other failures stay fatal.
            if (error == ERROR_NOT_READY &&
                (driveType == DRIVE_CDROM || driveType == DRIVE_REMOVABLE))
            {
                if (observer_)
                {
                    observer_(L"read.skip_empty_drive", volume, error);
                }
                continue;
            }
            return error;
        }
        if ((flags & FILE_PERSISTENT_ACLS) == 0)
        {
            return ERROR_NOT_SUPPORTED;
        }
        std::wstring canonical;
        error = CanonicalName(object.get(), canonical);
        if (error == ERROR_SUCCESS)
        {
            error = Visit(canonical, std::move(object), 0, remaining, deadline);
            if (error == ERROR_SUCCESS)
            {
                // An early visit failure may not have retained the root handle for reuse.
                volumes_.emplace(volume, canonical);
            }
        }
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    failurePath_.clear();
    return ERROR_SUCCESS;
}

DWORD BrokerReadScope::EnsureWindowsNamespace(HANDLE token)
{
    DWORD sessionId = 0;
    DWORD bytes = 0;
    if (!GetTokenInformation(token, TokenSessionId, &sessionId, sizeof(sessionId), &bytes))
    {
        return GetLastError();
    }
    if (sessionId == 0)
    {
        return ERROR_SUCCESS;
    }
    // KERNELBASE opens SharedSection by this absolute native path during GUI startup.
    // With traversal bypass removed, the account needs DIRECTORY_TRAVERSE on its parents.
    const std::wstring session = L"\\Sessions\\" + std::to_wstring(sessionId);
    const std::array directories {std::wstring(L"\\Sessions"), session, session + L"\\Windows"};
    return EnsureNamespaceDirectories(directories);
}

DWORD BrokerReadScope::EnsureNamespaceDirectories(std::span<const std::wstring> directories)
{
    std::lock_guard lock(brokerReadScopeAclMutex);
    if (userSid_.empty())
    {
        return ERROR_INVALID_STATE;
    }
    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr)
    {
        return GetLastError();
    }
    using OpenDirectory = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    const auto openDirectory =
        reinterpret_cast<OpenDirectory>(GetProcAddress(ntdll, "NtOpenDirectoryObject"));
    if (openDirectory == nullptr)
    {
        return GetLastError();
    }
    const auto statusToError = reinterpret_cast<decltype(&RtlNtStatusToDosError)>(
        GetProcAddress(ntdll, "RtlNtStatusToDosError"));
    if (statusToError == nullptr)
    {
        return GetLastError();
    }
    for (const auto& path : directories)
    {
        failurePath_ = path;
        auto [position, inserted] = entries_.try_emplace(path);
        if (entries_.size() > 10'000)
        {
            return ERROR_NOT_ENOUGH_QUOTA;
        }
        auto& entry = position->second;
        entry.namespaceDirectory = true;
        if (inserted || !entry.object)
        {
            UNICODE_STRING name {};
            name.Length = static_cast<USHORT>(path.size() * sizeof(wchar_t));
            name.MaximumLength = name.Length;
            name.Buffer = const_cast<PWSTR>(path.data());
            OBJECT_ATTRIBUTES attributes {};
            attributes.Length = sizeof(attributes);
            attributes.ObjectName = &name;
            HANDLE raw = nullptr;
            const NTSTATUS status = openDirectory(&raw, READ_CONTROL | WRITE_DAC, &attributes);
            if (status < 0)
            {
                return statusToError(status);
            }
            entry.object.reset(raw);
        }
        constexpr DWORD DirectoryTraverse = 0x0002;
        const DWORD error = SetAccess(entry, DirectoryTraverse);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    failurePath_.clear();
    return ERROR_SUCCESS;
}

DWORD BrokerReadScope::Ensure(HANDLE token, std::wstring_view profile, std::wstring_view work)
{
    std::vector<std::wstring> readable;
    std::array<wchar_t, 32'768> windows {};
    const UINT length = GetWindowsDirectoryW(windows.data(), static_cast<UINT>(windows.size()));
    if (length == 0)
    {
        return GetLastError();
    }
    readable.emplace_back(windows.data(), length);
    for (const auto& id : {FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86})
    {
        PWSTR path = nullptr;
        const HRESULT result = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &path);
        if (FAILED(result))
        {
            return HRESULT_CODE(result);
        }
        readable.emplace_back(path);
        CoTaskMemFree(path);
    }
    // Enumerate mounted local volumes. Canonical GUID paths avoid granting a second spelling
    // of a blocked drive. Unmounted volumes and UNC/remote filesystems are out of scope.
    std::vector<std::wstring> volumes;
    std::array<wchar_t, MAX_PATH> volume {};
    const HANDLE search = FindFirstVolumeW(volume.data(), static_cast<DWORD>(volume.size()));
    if (search == INVALID_HANDLE_VALUE)
    {
        return GetLastError();
    }
    DWORD error = ERROR_SUCCESS;
    do
    {
        DWORD characters = 0;
        const BOOL pathsResult =
            GetVolumePathNamesForVolumeNameW(volume.data(), nullptr, 0, &characters);
        const DWORD pathsError = pathsResult ? ERROR_SUCCESS : GetLastError();
        if (pathsError != ERROR_MORE_DATA && pathsError != ERROR_SUCCESS)
        {
            error = pathsError;
            break;
        }
        if (characters > 1)
        {
            volumes.emplace_back(volume.data());
        }
        if (!FindNextVolumeW(search, volume.data(), static_cast<DWORD>(volume.size())))
        {
            error = GetLastError();
            break;
        }
    } while (true);
    FindVolumeClose(search);
    if (error != ERROR_NO_MORE_FILES)
    {
        return error;
    }
    error = EnsureRoots(token, volumes, readable, profile, work);
    return error == ERROR_SUCCESS ? EnsureWindowsNamespace(token) : error;
}

#ifdef LAUNCH_AS_TESTING
void SetBrokerReadScopeVolumeProbeForTesting(
    DWORD (*probe)(std::wstring_view, UINT& driveType)) noexcept
{
    volumeProbeForTesting = probe;
}
DWORD BrokerReadScope::EnsureForTesting(HANDLE token, std::span<const std::wstring> volumes,
    std::span<const std::wstring> readable, std::wstring_view profile, std::wstring_view work,
    DWORD maximumObjects, DWORD timeoutMilliseconds)
{
    return EnsureRoots(
        token, volumes, readable, profile, work, maximumObjects, timeoutMilliseconds, false);
}
DWORD BrokerReadScope::EnsureNamespaceForTesting(std::span<const std::wstring> directories)
{
    return EnsureNamespaceDirectories(directories);
}
#endif

} // namespace launch_as::broker
