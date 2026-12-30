// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerAppContainerScope.h"

#include "AppContainerIdentity.h"
#include "BrokerReadScope.h"
#include "FileSystemAccess.h"

#include <Aclapi.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <exception>
#include <filesystem>
#include <list>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <utility>

namespace launch_as::broker
{
namespace
{
constexpr DWORD ModifyAccess =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
constexpr BYTE InheritToChildren = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
// AppContainer directory opens also need attribute access and synchronization.
constexpr DWORD TraverseAccess = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
constexpr DWORD DefaultAppContainerReleaseBatches = 8;
std::mutex appContainerLeaseMutex;

#ifdef LAUNCH_AS_TESTING
thread_local DWORD appContainerTreeLimit = MaximumWorkspaceTreeObjects;
thread_local DWORD appContainerReleaseBatches = DefaultAppContainerReleaseBatches;
thread_local void (*preparationObserver)(void*) = nullptr;
thread_local void* preparationContext = nullptr;
thread_local void (*workspacePropagationObserver)(void*) = nullptr;
thread_local void* workspacePropagationContext = nullptr;
thread_local void (*cleanupObserver)(void*) = nullptr;
thread_local void* cleanupContext = nullptr;
#else
constexpr DWORD appContainerTreeLimit = MaximumWorkspaceTreeObjects;
constexpr DWORD appContainerReleaseBatches = DefaultAppContainerReleaseBatches;
#endif

class AccountImpersonation final
{
  public:
    ~AccountImpersonation()
    {
        if (active_ && !RevertToSelf())
        {
            std::terminate();
        }
    }
    DWORD Begin(HANDLE token)
    {
        if (!ImpersonateLoggedOnUser(token))
        {
            return GetLastError();
        }
        active_ = true;
        return ERROR_SUCCESS;
    }

  private:
    bool active_ = false;
};

DWORD OpenAsAccount(
    HANDLE token, HANDLE parent, std::wstring_view name, DWORD access, UniqueHandle& object)
{
    AccountImpersonation account;
    DWORD error = account.Begin(token);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    return OpenRelativeFile(parent, name, access, object);
}

struct DirectoryDacl
{
    LocalAllocation<PSECURITY_DESCRIPTOR> descriptor;
    PACL acl = nullptr;
    SECURITY_DESCRIPTOR_CONTROL control {};

    DWORD Read(HANDLE object)
    {
        const DWORD error = GetSecurityInfo(object,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            nullptr,
            nullptr,
            &acl,
            nullptr,
            descriptor.address());
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        DWORD revision = 0;
        return GetSecurityDescriptorControl(descriptor.get(), &control, &revision) ? ERROR_SUCCESS
                                                                                   : GetLastError();
    }
};

template <typename MatchesTrustee>
bool HasMatchingInheritedDeny(
    const ACE_HEADER& header, DWORD access, BYTE inheritance, MatchesTrustee matchesTrustee)
{
    if ((header.AceFlags & INHERITED_ACE) == 0 ||
        ((header.AceFlags & INHERIT_ONLY_ACE) != 0 && (header.AceFlags & inheritance) == 0))
    {
        return false;
    }
    const bool objectAce = header.AceType == ACCESS_DENIED_OBJECT_ACE_TYPE ||
                           header.AceType == ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE;
    if (!objectAce && header.AceType != ACCESS_DENIED_ACE_TYPE &&
        header.AceType != ACCESS_DENIED_CALLBACK_ACE_TYPE)
    {
        return false;
    }
    const auto& ace = reinterpret_cast<const ACCESS_DENIED_ACE&>(header);
    DWORD mask = ace.Mask;
    GENERIC_MAPPING mapping {
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS
    };
    MapGenericMask(&mask, &mapping);
    if ((mask & access) == 0)
    {
        return false;
    }
    if (objectAce)
    {
        // Do not move an allow ahead of an object-specific deny whose scope may match.
        return true;
    }
    return matchesTrustee(const_cast<DWORD*>(&ace.SidStart));
}

bool MatchesPackageTrustee(PSID trustee, const SECURITY_CAPABILITIES& security)
{
    constexpr SID_IDENTIFIER_AUTHORITY packageAuthority = SECURITY_APP_PACKAGE_AUTHORITY;
    const bool anyRestrictedPackage =
        *GetSidSubAuthorityCount(trustee) == 2 &&
        *GetSidSubAuthority(trustee, 0) == SECURITY_APP_PACKAGE_BASE_RID &&
        *GetSidSubAuthority(trustee, 1) == SECURITY_BUILTIN_PACKAGE_ANY_RESTRICTED_PACKAGE &&
        std::memcmp(
            GetSidIdentifierAuthority(trustee), &packageAuthority, sizeof(packageAuthority)) == 0;
    if (EqualSid(trustee, security.AppContainerSid) ||
        IsWellKnownSid(trustee, WinBuiltinAnyPackageSid) || anyRestrictedPackage ||
        IsWellKnownSid(trustee, WinWorldSid))
    {
        return true;
    }
    for (DWORD index = 0; index < security.CapabilityCount; ++index)
    {
        if (EqualSid(trustee, security.Capabilities[index].Sid))
        {
            return true;
        }
    }
    return false;
}

bool IsTrusteeAllow(const ACCESS_ALLOWED_ACE& ace, PSID sid)
{
    return ace.Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
           EqualSid(const_cast<DWORD*>(&ace.SidStart), sid);
}

DWORD AddAllowAce(HANDLE object, const DirectoryDacl& original, PSID sid, DWORD access, BYTE flags,
    DWORD insertBefore)
{
    ACL_SIZE_INFORMATION size {};
    if (!GetAclInformation(original.acl, &size, sizeof(size), AclSizeInformation))
    {
        return GetLastError();
    }
    std::vector<BYTE> buffer(
        size.AclBytesInUse + offsetof(ACCESS_ALLOWED_ACE, SidStart) + GetLengthSid(sid));
    auto* updated = reinterpret_cast<PACL>(buffer.data());
    const DWORD revision = original.acl->AclRevision;
    if (!InitializeAcl(updated, static_cast<DWORD>(buffer.size()), revision) ||
        !AddAccessAllowedAceEx(updated, revision, flags, access, sid))
    {
        return GetLastError();
    }
    for (DWORD index = 0; index < original.acl->AceCount; ++index)
    {
        void* raw = nullptr;
        if (!GetAce(original.acl, index, &raw) || !AddAce(updated,
                                                      revision,
                                                      index < insertBefore ? index : MAXDWORD,
                                                      raw,
                                                      static_cast<ACE_HEADER*>(raw)->AceSize))
        {
            return GetLastError();
        }
    }
    return SetObjectDacl(object, updated, original.control);
}

using FileId = WorkspaceFileId;

struct TreeGrant
{
    // Keep entries already present when the first job arrived. The tracked additions
    // also let us undo a partial walk before the root begins handing out the grant.
    std::set<FileId> existing;
    std::set<FileId> added;
    bool rootApplied = false;
};

struct TreeWalk
{
    TreeGrant* tree;
    PSID sid;
    const SECURITY_CAPABILITIES* security;
    bool removing;
    bool first;
    bool workspace = false;
    bool inventory = false;
    DWORD remaining = appContainerTreeLimit;
    ULONGLONG deadline = GetTickCount64() + 30'000;

    DWORD Update(HANDLE object, const BY_HANDLE_FILE_INFORMATION& information,
        const DirectoryDacl& dacl, bool* inheritedAddition = nullptr)
    {
        FileId id {};
        if (tree)
        {
            FILE_ID_INFO file {};
            if (!GetFileInformationByHandleEx(object, FileIdInfo, &file, sizeof(file)))
            {
                return GetLastError();
            }
            std::memcpy(id.data(), file.FileId.Identifier, id.size());
        }
        const BYTE flags =
            INHERITED_ACE |
            ((information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ? InheritToChildren
                                                                            : 0);
        DWORD match = dacl.acl->AceCount;
        bool inheritedDeny = false;
        for (DWORD index = 0; index < dacl.acl->AceCount; ++index)
        {
            void* raw = nullptr;
            if (!GetAce(dacl.acl, index, &raw))
            {
                return GetLastError();
            }
            const auto& ace = *static_cast<const ACCESS_ALLOWED_ACE*>(raw);
            if (IsTrusteeAllow(ace, sid) && ace.Header.AceFlags == flags &&
                ace.Mask == ModifyAccess)
            {
                match = index;
                break;
            }
            inheritedDeny =
                inheritedDeny ||
                (security != nullptr && !removing &&
                    HasMatchingInheritedDeny(ace.Header,
                        ModifyAccess,
                        flags,
                        [&](PSID trustee) { return MatchesPackageTrustee(trustee, *security); }));
        }
        const bool present = match != dacl.acl->AceCount;
        if (inventory)
        {
            if (present)
            {
                tree->existing.insert(id);
            }
            return ERROR_SUCCESS;
        }
        if (removing)
        {
            if (tree && inheritedAddition)
            {
                *inheritedAddition = !tree->existing.contains(id) &&
                                     (*inheritedAddition || tree->added.contains(id));
            }
            if (!present || (tree && (tree->existing.contains(id) ||
                                         (!tree->rootApplied && !tree->added.contains(id) &&
                                             !(inheritedAddition && *inheritedAddition)))))
            {
                return ERROR_SUCCESS;
            }
        }
        else if (present)
        {
            if (first && tree)
            {
                if (!tree->added.contains(id))
                {
                    tree->existing.insert(id);
                }
            }
            return ERROR_SUCCESS;
        }
        else if (inheritedDeny)
        {
            return ERROR_SUCCESS;
        }

        // Reopen the exact object checked by the walk, with metadata access only.
        UniqueHandle writable;
        const DWORD error = ReopenPinnedFile(object, WRITE_DAC, writable);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        if (removing)
        {
            if (!DeleteAce(dacl.acl, match))
            {
                return GetLastError();
            }
            return SetObjectDacl(writable.get(), dacl.acl, dacl.control);
        }
        if (tree && !tree->rootApplied)
        {
            if (tree->added.size() == MaximumWorkspaceTreeObjects && !tree->added.contains(id))
            {
                return ERROR_NOT_ENOUGH_QUOTA;
            }
            tree->added.insert(id);
        }
        // Keep the new inherited allow behind existing ACEs, including inherited denies.
        return AddAllowAce(writable.get(), dacl, sid, ModifyAccess, flags, dacl.acl->AceCount);
    }

    DWORD Visit(HANDLE parent, std::wstring_view name, DWORD depth,
        UniqueHandle* cleanupDirectory = nullptr, bool* inheritedAddition = nullptr)
    {
        if (!removing)
        {
            if (depth > 128 || remaining == 0)
            {
                return ERROR_NOT_ENOUGH_QUOTA;
            }
            --remaining;
        }
        UniqueHandle object;
        const DWORD error =
            OpenRelativeFile(parent, name, READ_CONTROL | FILE_READ_ATTRIBUTES, object);
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ||
            error == ERROR_DELETE_PENDING)
        {
            return ERROR_SUCCESS;
        }
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        BY_HANDLE_FILE_INFORMATION info {};
        if (!GetFileInformationByHandle(object.get(), &info))
        {
            return GetLastError();
        }
        const bool directory = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (!directory && info.nNumberOfLinks != 1))
        {
            return ERROR_SUCCESS;
        }
        DirectoryDacl acl;
        const DWORD readError = acl.Read(object.get());
        if (readError != ERROR_SUCCESS || !acl.acl || (acl.control & SE_DACL_PROTECTED) != 0)
        {
            return readError;
        }
        if (directory)
        {
            if (workspace)
            {
                for (DWORD index = 0; index < acl.acl->AceCount; ++index)
                {
                    void* raw = nullptr;
                    if (!GetAce(acl.acl, index, &raw))
                    {
                        return GetLastError();
                    }
                    const auto& ace = *static_cast<const ACCESS_ALLOWED_ACE*>(raw);
                    if (IsTrusteeAllow(ace, sid) && ace.Mask == ModifyAccess &&
                        (ace.Header.AceFlags & ~INHERIT_ONLY_ACE) == InheritToChildren)
                    {
                        // Its children inherit an independent grant. The directory itself
                        // can still carry a broker grant, especially for an inherit-only ACE.
                        return Update(object.get(), info, acl, inheritedAddition);
                    }
                }
            }
            if (removing)
            {
                // Remove the directory grant before visiting its children so new entries
                // can no longer inherit that grant from this directory.
                const DWORD grantError = Update(object.get(), info, acl, inheritedAddition);
                *cleanupDirectory = std::move(object);
                return grantError;
            }
            // In the first walk, visit children before adding an inheritable grant here.
            const DWORD childrenError = Children(object.get(), depth + 1);
            if (childrenError != ERROR_SUCCESS)
            {
                return childrenError;
            }
            DirectoryDacl current;
            const DWORD currentError = current.Read(object.get());
            if (currentError != ERROR_SUCCESS || !current.acl ||
                (current.control & SE_DACL_PROTECTED) != 0)
            {
                return currentError;
            }
            return Update(object.get(), info, current);
        }
        return Update(object.get(), info, acl, inheritedAddition);
    }

    DWORD Children(HANDLE directory, DWORD depth)
    {
        UniqueHandle entries;
        const DWORD error = ReopenPinnedFile(directory, FILE_LIST_DIRECTORY, entries);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        constexpr DWORD bufferSize = 64 * 1024;
        std::unique_ptr<BYTE[]> buffer(new (std::nothrow) BYTE[bufferSize]);
        if (!buffer)
        {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        for (;;)
        {
            if (GetTickCount64() >= deadline)
            {
                return ERROR_TIMEOUT;
            }
            if (!GetFileInformationByHandleEx(
                    entries.get(), FileIdBothDirectoryInfo, buffer.get(), bufferSize))
            {
                const DWORD enumerationError = GetLastError();
                return enumerationError == ERROR_NO_MORE_FILES ? ERROR_SUCCESS : enumerationError;
            }
            const auto* entry = reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(buffer.get());
            for (;;)
            {
                const std::wstring_view name(
                    entry->FileName, entry->FileNameLength / sizeof(wchar_t));
                if (name != L"." && name != L"..")
                {
                    if (GetTickCount64() >= deadline)
                    {
                        return ERROR_TIMEOUT;
                    }
                    const DWORD childError = Visit(directory, name, depth);
                    if (childError != ERROR_SUCCESS)
                    {
                        return childError;
                    }
                }
                if (entry->NextEntryOffset == 0)
                {
                    break;
                }
                entry = reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(
                    reinterpret_cast<const BYTE*>(entry) + entry->NextEntryOffset);
            }
        }
    }
};

// Keep each directory's enumeration position while visiting its children. Each batch
// can resume at the next entry without repeating work through the top of a large tree.
struct TreeCleanup
{
    DWORD NextBatch(HANDLE root, TreeWalk& walk, bool& more, bool waitForAcl = true)
    {
        more = false;
        if (directories.empty())
        {
            const DWORD error = Enter(root);
            if (error != ERROR_SUCCESS)
            {
                return error;
            }
        }

        const ULONGLONG deadline = GetTickCount64() + 100;
        for (DWORD remaining = 256; !directories.empty(); --remaining)
        {
            if (remaining == 0 || GetTickCount64() >= deadline)
            {
                more = true;
                return ERROR_SUCCESS;
            }
            auto& current = directories.back();
            if (current.next == nullptr)
            {
                if (!GetFileInformationByHandleEx(current.entries.get(),
                        FileIdBothDirectoryInfo,
                        current.buffer.get(),
                        BufferSize))
                {
                    const DWORD error = GetLastError();
                    if (error != ERROR_NO_MORE_FILES)
                    {
                        Remember(error);
                    }
                    directories.pop_back();
                    continue;
                }
                current.next = reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(current.buffer.get());
            }
            const auto* entry = current.next;
            const std::wstring_view name(entry->FileName, entry->FileNameLength / sizeof(wchar_t));
            UniqueHandle child;
            bool inheritedAddition = current.inheritedAddition;
            if (name != L"." && name != L"..")
            {
                std::unique_lock aclLock(brokerReadScopeAclMutex, std::defer_lock);
                if (waitForAcl)
                {
                    aclLock.lock();
                }
                else if (!aclLock.try_lock())
                {
                    return ERROR_BUSY;
                }
                Remember(walk.Visit(current.entries.get(), name, 0, &child, &inheritedAddition));
            }
            // Advance only after visiting this entry so a contended ACL lock leaves it queued.
            current.next = entry->NextEntryOffset == 0
                               ? nullptr
                               : reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(
                                     reinterpret_cast<const BYTE*>(entry) + entry->NextEntryOffset);
            if (child)
            {
                Remember(Enter(child.get(), inheritedAddition));
            }
        }
        return std::exchange(firstError, ERROR_SUCCESS);
    }

  private:
    static constexpr DWORD BufferSize = 4096;
    struct Directory
    {
        UniqueHandle entries;
        std::unique_ptr<BYTE[]> buffer;
        const FILE_ID_BOTH_DIR_INFO* next = nullptr;
        bool inheritedAddition = false;
    };

    DWORD Enter(HANDLE directory, bool inheritedAddition = false)
    {
        Directory state;
        state.inheritedAddition = inheritedAddition;
        const DWORD error = ReopenPinnedFile(directory, FILE_LIST_DIRECTORY, state.entries);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        state.buffer.reset(new (std::nothrow) BYTE[BufferSize]);
        if (!state.buffer)
        {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        try
        {
            directories.push_back(std::move(state));
        }
        catch (const std::bad_alloc&)
        {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        return ERROR_SUCCESS;
    }

    void Remember(DWORD error)
    {
        if (firstError == ERROR_SUCCESS)
        {
            firstError = error;
        }
    }

    std::vector<Directory> directories;
    DWORD firstError = ERROR_SUCCESS;
};

DWORD ValidateScopeRoot(HANDLE object)
{
    FILE_ATTRIBUTE_TAG_INFO info {};
    if (!GetFileInformationByHandleEx(object, FileAttributeTagInfo, &info, sizeof(info)))
    {
        return GetLastError();
    }
    if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        return ERROR_ACCESS_DENIED;
    }
    if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
    {
        return ERROR_DIRECTORY;
    }
    DWORD flags = 0;
    if (!GetVolumeInformationByHandleW(object, nullptr, 0, nullptr, nullptr, &flags, nullptr, 0))
    {
        return GetLastError();
    }
    return (flags & FILE_PERSISTENT_ACLS) != 0 ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED;
}

DWORD OpenRoot(HANDLE token, const std::filesystem::path& path,
    std::vector<UniqueHandle>& components, std::wstring& context)
{
    context = L"validate and open preparation root '" + path.native() + L"'";
    if (!path.is_absolute() || path == path.root_path() || path.native().starts_with(L"\\\\") ||
        path.native().find(L':', 2) != std::wstring::npos ||
        GetDriveTypeW(path.root_path().c_str()) == DRIVE_REMOTE)
    {
        return ERROR_BAD_PATHNAME;
    }
    const auto within = [&](const std::filesystem::path& root)
    {
        const auto prefix = root.native();
        return _wcsicmp(path.c_str(), prefix.c_str()) == 0 ||
               (path.native().size() > prefix.size() &&
                   _wcsnicmp(path.c_str(), prefix.c_str(), prefix.size()) == 0 &&
                   path.native()[prefix.size()] == L'\\');
    };
    std::array<wchar_t, MAX_PATH> windows {};
    if (!GetWindowsDirectoryW(windows.data(), static_cast<UINT>(windows.size())))
    {
        return GetLastError();
    }
    if (within(windows.data()))
    {
        return ERROR_ACCESS_DENIED;
    }
    for (const auto* variable : {L"ProgramFiles", L"ProgramFiles(x86)", L"ProgramData", L"PUBLIC"})
    {
        std::vector<wchar_t> value(32'768);
        const DWORD characters =
            GetEnvironmentVariableW(variable, value.data(), static_cast<DWORD>(value.size()));
        if (!characters || characters >= value.size())
        {
            return ERROR_BAD_ENVIRONMENT;
        }
        const std::filesystem::path protectedPath(value.data());
        if (std::wstring_view(variable) == L"PUBLIC")
        {
            if (_wcsicmp(path.c_str(), protectedPath.parent_path().c_str()) == 0)
            {
                return ERROR_ACCESS_DENIED;
            }
        }
        else if (within(protectedPath))
        {
            return ERROR_ACCESS_DENIED;
        }
    }
    // Hold every ancestor against replacement and reject junctions before opening the tree.
    UniqueHandle volume;
    {
        AccountImpersonation account;
        const DWORD impersonationError = account.Begin(token);
        if (impersonationError != ERROR_SUCCESS)
        {
            return impersonationError;
        }
        volume.reset(CreateFileW(path.root_path().c_str(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr));
        if (!volume)
        {
            return GetLastError();
        }
    }
    components.push_back(std::move(volume));
    for (const auto& component : path.relative_path().parent_path())
    {
        UniqueHandle ancestor;
        DWORD error = OpenAsAccount(
            token, components.back().get(), component.native(), FILE_READ_ATTRIBUTES, ancestor);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        FILE_ATTRIBUTE_TAG_INFO info {};
        if (!GetFileInformationByHandleEx(
                ancestor.get(), FileAttributeTagInfo, &info, sizeof(info)))
        {
            return GetLastError();
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            return ERROR_ACCESS_DENIED;
        }
        components.push_back(std::move(ancestor));
    }
    UniqueHandle object;
    context = L"verify managed account read/write/execute access on '" + path.native() + L"'";
    DWORD error = OpenAsAccount(token,
        components.back().get(),
        path.filename().native(),
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
        object);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    error = ValidateScopeRoot(object.get());
    if (error == ERROR_SUCCESS)
    {
        components.push_back(std::move(object));
    }
    return error;
}

} // namespace

namespace
{

constexpr DWORD WorkspaceRootAccess = ModifyAccess & ~DELETE;
constexpr BYTE WorkspaceContentsFlags = InheritToChildren | INHERIT_ONLY_ACE;

enum WorkspaceRootRule : DWORD
{
    WorkspaceRoot = WorkspaceRootGrant,
    WorkspaceContents = WorkspaceContentsGrant,
    WorkspaceCleanupPending = 4,
};

DWORD IdentifyWorkspaceRule(const ACCESS_ALLOWED_ACE& ace, PSID sid)
{
    if (!IsTrusteeAllow(ace, sid))
    {
        return 0;
    }
    if (ace.Header.AceFlags == 0)
    {
        if (ace.Mask == WorkspaceRootAccess)
        {
            return WorkspaceRoot;
        }
        // A zero-mask ACE carries no rights and stays with the directory across moves
        // and broker restarts. It is never inherited.
        return ace.Mask == 0 ? WorkspaceCleanupPending : 0;
    }
    return ace.Mask == ModifyAccess && ace.Header.AceFlags == WorkspaceContentsFlags
               ? WorkspaceContents
               : 0;
}

DWORD EditWorkspaceRoot(
    HANDLE writable, DirectoryDacl& dacl, PSID sid, DWORD remove, bool markCleanup = false)
{
    bool changed = false;
    for (DWORD next = dacl.acl->AceCount; next > 0; --next)
    {
        void* raw = nullptr;
        if (!GetAce(dacl.acl, next - 1, &raw))
        {
            return GetLastError();
        }
        auto& ace = *static_cast<ACCESS_ALLOWED_ACE*>(raw);
        const DWORD rule = IdentifyWorkspaceRule(ace, sid);
        if ((rule & remove) != 0)
        {
            if (markCleanup)
            {
                ace.Mask = 0;
                ace.Header.AceFlags = 0;
                markCleanup = false;
            }
            else if (!DeleteAce(dacl.acl, next - 1))
            {
                return GetLastError();
            }
            changed = true;
        }
    }
    return changed ? SetObjectDacl(writable, dacl.acl, dacl.control) : ERROR_SUCCESS;
}

DWORD CleanWorkspaceTree(HANDLE root, PSID sid, const WorkspaceGrantOwnership* ownership)
{
    TreeWalk walk {nullptr, sid, nullptr, true, false, true};
    TreeGrant tree;
    if (ownership)
    {
        tree.existing = ownership->existingChildren;
        tree.rootApplied = true;
        walk.tree = &tree;
    }
    TreeCleanup cleanup;
    bool more = false;
    DWORD error;
    do
    {
        error = cleanup.NextBatch(root, walk, more);
    } while (more);
    return error;
}

class WorkspaceTreeWatch final
{
  public:
    ~WorkspaceTreeWatch()
    {
        if (watching_)
        {
            static_cast<void>(Finish());
        }
    }

    DWORD Start(HANDLE root)
    {
        const DWORD openError = ReopenPinnedFile(root, FILE_LIST_DIRECTORY, directory_, true);
        if (openError != ERROR_SUCCESS)
        {
            return openError;
        }
        event_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!event_)
        {
            return GetLastError();
        }
        operation_.hEvent = event_.get();
        if (!ReadDirectoryChangesW(directory_.get(),
                changes_.data(),
                sizeof(changes_),
                TRUE,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME,
                nullptr,
                &operation_,
                nullptr))
        {
            const DWORD error = GetLastError();
            if (error != ERROR_IO_PENDING)
            {
                return error;
            }
        }
        watching_ = true;
        return ERROR_SUCCESS;
    }

    DWORD Finish()
    {
        // A completed read, including buffer overflow, means the walk may have missed an entry.
        // Drain the operation even when cancellation races with a notification.
        const BOOL canceled = CancelIoEx(directory_.get(), &operation_);
        DWORD bytes = 0;
        const BOOL completed = GetOverlappedResult(directory_.get(), &operation_, &bytes, TRUE);
        const DWORD error = completed ? ERROR_SUCCESS : GetLastError();
        watching_ = false;
        if (error == ERROR_OPERATION_ABORTED)
        {
            // A worker can retire between batches and Windows can cancel its outstanding I/O.
            return canceled ? ERROR_SUCCESS : ERROR_RETRY;
        }
        return error == ERROR_SUCCESS || error == ERROR_NOTIFY_ENUM_DIR ? ERROR_RETRY : error;
    }

  private:
    UniqueHandle directory_;
    UniqueHandle event_;
    OVERLAPPED operation_ {};
    std::array<DWORD, 1024> changes_ {};
    bool watching_ = false;
};

} // namespace

struct AppContainerFilesystemLease::Grant
{
    FILE_ID_INFO file;
    std::vector<BYTE> sid;
    UniqueHandle directory;
    std::optional<TreeGrant> tree;
    bool ownsRoot = true;
    unsigned references = 1;
    bool preparing = false;
    bool cleaning = false;
    TreeCleanup cleanup;
    std::optional<WorkspaceTreeWatch> cleanupChanges;
    bool workspaceRollback = false;
    DWORD workspaceRollbackRules = 0;
    bool workspaceRollbackNeedsMarker = false;

    static std::list<Grant>& Active()
    {
        static std::list<Grant> grants;
        return grants;
    }

    static DWORD CheckWorkspaceRollback(HANDLE root, PSID sid, FILE_ID_INFO& file)
    {
        if (!GetFileInformationByHandleEx(root, FileIdInfo, &file, sizeof(file)))
        {
            return GetLastError();
        }
        std::lock_guard lock(appContainerLeaseMutex);
        return std::ranges::any_of(Active(),
                   [&](const Grant& grant)
                   { return grant.workspaceRollback && grant.Matches(file, sid); })
                   ? ERROR_BUSY
                   : ERROR_SUCCESS;
    }

    bool Matches(const FILE_ID_INFO& other, PSID trustee) const noexcept
    {
        return file.VolumeSerialNumber == other.VolumeSerialNumber &&
               std::memcmp(&file.FileId, &other.FileId, sizeof(file.FileId)) == 0 &&
               EqualSid(const_cast<BYTE*>(sid.data()), trustee);
    }

    DWORD Refresh(const SECURITY_CAPABILITIES& security, bool first = false)
    {
        TreeWalk walk {&*tree, sid.data(), &security, false, first};
        return walk.Children(directory.get(), 1);
    }

    DWORD Prepare(HANDLE root, const SECURITY_CAPABILITIES& security);

    DWORD RemoveRoot(bool waitForAcl, bool clearWorkspaceMarker = false) noexcept
    {
        std::unique_lock lock(brokerReadScopeAclMutex, std::defer_lock);
        if (waitForAcl)
        {
            lock.lock();
        }
        else if (!lock.try_lock())
        {
            return ERROR_BUSY;
        }
        DirectoryDacl current;
        const DWORD error = current.Read(directory.get());
        if (error != ERROR_SUCCESS || !current.acl)
        {
            return error;
        }
        if (workspaceRollback)
        {
            return EditWorkspaceRoot(directory.get(),
                current,
                sid.data(),
                clearWorkspaceMarker ? WorkspaceCleanupPending : workspaceRollbackRules,
                !clearWorkspaceMarker && workspaceRollbackNeedsMarker);
        }
        const DWORD access = tree ? ModifyAccess : TraverseAccess;
        const BYTE flags = tree ? InheritToChildren : 0;
        for (DWORD index = 0; index < current.acl->AceCount; ++index)
        {
            void* raw = nullptr;
            if (!GetAce(current.acl, index, &raw))
            {
                return GetLastError();
            }
            const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
            if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Header.AceFlags == flags &&
                ace->Mask == access && EqualSid(const_cast<DWORD*>(&ace->SidStart), sid.data()))
            {
                if (!DeleteAce(current.acl, index))
                {
                    return GetLastError();
                }
                return SetObjectDacl(directory.get(), current.acl, current.control);
            }
        }
        return ERROR_SUCCESS;
    }

    DWORD RemoveBatch(bool& more, bool waitForAcl) noexcept
    {
        more = false;
        const bool watchTree =
            tree && (tree->rootApplied || (!workspaceRollback && !tree->added.empty()));
        if (watchTree && !cleanupChanges)
        {
            const DWORD watchError = cleanupChanges.emplace().Start(directory.get());
            if (watchError != ERROR_SUCCESS)
            {
                cleanupChanges.reset();
                return watchError;
            }
        }
        const DWORD rootError = ownsRoot ? RemoveRoot(waitForAcl) : ERROR_SUCCESS;
        if (rootError != ERROR_SUCCESS)
        {
            return rootError;
        }
        ownsRoot = false;
        if (!tree || (!tree->rootApplied && tree->added.empty()))
        {
            return ERROR_SUCCESS;
        }
        TreeWalk walk {&*tree, sid.data(), nullptr, true, false, workspaceRollback};
        const DWORD error = cleanup.NextBatch(directory.get(), walk, more, waitForAcl);
        if (cleanupChanges && !more && error != ERROR_BUSY)
        {
            const DWORD changeError = cleanupChanges->Finish();
            cleanupChanges.reset();
            if (error == ERROR_SUCCESS && changeError == ERROR_RETRY)
            {
                // A moved entry can carry its grant into a directory already visited.
                more = true;
                return ERROR_SUCCESS;
            }
            if (error == ERROR_SUCCESS && changeError != ERROR_SUCCESS)
            {
                return changeError;
            }
        }
        return error == ERROR_SUCCESS && !more && workspaceRollbackNeedsMarker
                   ? RemoveRoot(waitForAcl, true)
                   : error;
    }

    static DWORD Clean(std::list<Grant>::iterator grant, std::unique_lock<std::mutex>& leaseLock,
        DWORD batches, bool waitForAcl = false) noexcept
    {
        Grant& entry = *grant;
        if (entry.cleaning)
        {
            return ERROR_BUSY;
        }
        entry.cleaning = true;
        leaseLock.unlock();
        bool more = false;
        DWORD error = ERROR_SUCCESS;
        do
        {
            error = entry.RemoveBatch(more, waitForAcl);
#ifdef LAUNCH_AS_TESTING
            if (more && cleanupObserver)
            {
                cleanupObserver(cleanupContext);
            }
#endif
        } while (more && --batches != 0);
        leaseLock.lock();
        entry.cleaning = false;
        if (error == ERROR_SUCCESS && !more)
        {
            Active().erase(grant);
        }
        return more ? ERROR_IO_PENDING : error;
    }
};

DWORD ApplyWorkspaceAccountGrant(HANDLE root, HANDLE accountToken, PSID sid,
    const std::function<DWORD()>& verify, DWORD& rollbackError,
    const WorkspaceGrantOwnership* ownership,
    const std::function<DWORD(const WorkspaceGrantOwnership&)>& recordGrant)
{
    using Grant = AppContainerFilesystemLease::Grant;
    rollbackError = ERROR_SUCCESS;
    FILE_ID_INFO file {};
    DWORD error = Grant::CheckWorkspaceRollback(root, sid, file);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    std::unique_lock lock(brokerReadScopeAclMutex);
    DirectoryDacl dacl;
    error = dacl.Read(root);
    if (error != ERROR_SUCCESS || !dacl.acl)
    {
        return error == ERROR_SUCCESS ? ERROR_INVALID_ACL : error;
    }

    std::vector<BYTE> user, groups;
    error = QueryTokenInformation(accountToken, TokenUser, user);
    if (error == ERROR_SUCCESS)
    {
        error = QueryTokenInformation(accountToken, TokenGroups, groups);
    }
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    const auto* tokenGroups = reinterpret_cast<const TOKEN_GROUPS*>(groups.data());
    const auto* tokenUser = reinterpret_cast<const TOKEN_USER*>(user.data());
    const auto matchesAccount = [&](PSID trustee)
    {
        return EqualSid(trustee, sid) || EqualSid(trustee, tokenUser->User.Sid) ||
               std::any_of(tokenGroups->Groups,
                   tokenGroups->Groups + tokenGroups->GroupCount,
                   [&](const SID_AND_ATTRIBUTES& group) { return EqualSid(trustee, group.Sid); });
    };
    DWORD present = 0, firstInherited = 0;
    const auto inspect = [&](const DirectoryDacl& current) -> DWORD
    {
        if (!current.acl)
        {
            return ERROR_INVALID_ACL;
        }
        present = 0;
        firstInherited = current.acl->AceCount;
        for (DWORD index = 0; index < current.acl->AceCount; ++index)
        {
            void* raw = nullptr;
            if (!GetAce(current.acl, index, &raw))
            {
                return GetLastError();
            }
            const auto& ace = *static_cast<const ACCESS_ALLOWED_ACE*>(raw);
            if ((ace.Header.AceFlags & INHERITED_ACE) != 0)
            {
                firstInherited = (std::min)(firstInherited, index);
            }
            // An explicit root grant must not override an existing inherited denial.
            if (HasMatchingInheritedDeny(
                    ace.Header, ModifyAccess, InheritToChildren, matchesAccount))
            {
                return ERROR_ACCESS_DENIED;
            }
            present |= IdentifyWorkspaceRule(ace, sid);
        }
        return (present & WorkspaceCleanupPending) != 0 ? ERROR_BUSY : ERROR_SUCCESS;
    };
    error = inspect(dacl);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }

    DWORD ownedRules = ownership ? ownership->rules : WorkspaceGrantMask;
    if (recordGrant && !ownership)
    {
        WorkspaceGrantOwnership proposed;
        proposed.rules = WorkspaceGrantMask & ~present;
        if ((proposed.rules & WorkspaceContents) != 0)
        {
            TreeGrant original;
            TreeWalk inventory {&original, sid, nullptr, false, false, true, true};
            error = inventory.Children(root, 1);
            if (error != ERROR_SUCCESS)
            {
                return error;
            }
            proposed.existingChildren = std::move(original.existing);
            // Merge with the current root policy after scanning the descendants.
            DirectoryDacl current;
            error = current.Read(root);
            if (error == ERROR_SUCCESS)
            {
                error = inspect(current);
            }
            if (error != ERROR_SUCCESS)
            {
                return error;
            }
            dacl = std::move(current);
            proposed.rules = WorkspaceGrantMask & ~present;
            if ((proposed.rules & WorkspaceContents) == 0)
            {
                proposed.existingChildren.clear();
            }
        }
        error = recordGrant(proposed);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        ownedRules = proposed.rules;
    }
    if (ownedRules == 0)
    {
        return verify();
    }

    // Keep watching until the root can pass on its grant. Entries missed by the first
    // walk may have been created before inheritance was available on their parent.
    WorkspaceTreeWatch changes;
    error = changes.Start(root);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    std::list<Grant> transaction;
    auto& grant = transaction.emplace_back();
    grant.file = file;
    grant.sid.resize(GetLengthSid(sid));
    if (!CopySid(static_cast<DWORD>(grant.sid.size()), grant.sid.data(), sid))
    {
        return GetLastError();
    }
    grant.workspaceRollback = true;
    grant.references = 0;
    auto& additions = grant.tree.emplace();
    error = ReopenPinnedFile(root, READ_CONTROL | WRITE_DAC, grant.directory);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    const bool addRoot = (ownedRules & WorkspaceRoot) != 0 && (present & WorkspaceRoot) == 0;
    if (addRoot)
    {
        error =
            AddAllowAce(grant.directory.get(), dacl, sid, WorkspaceRootAccess, 0, firstInherited);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    error = verify();
    if (error == ERROR_SUCCESS && (ownedRules & WorkspaceContents) != 0)
    {
        TreeWalk walk {&additions, sid, nullptr, false, true, true};
        error = walk.Children(root, 1);
#ifdef LAUNCH_AS_TESTING
        if (error == ERROR_SUCCESS && workspacePropagationObserver)
        {
            workspacePropagationObserver(workspacePropagationContext);
        }
#endif
    }
    if (error == ERROR_SUCCESS && (ownedRules & WorkspaceContents) != 0 &&
        (present & WorkspaceContents) == 0)
    {
        DirectoryDacl current;
        error = current.Read(root);
        if (error == ERROR_SUCCESS)
        {
            error = inspect(current);
        }
        if (error == ERROR_SUCCESS && (present & WorkspaceContents) == 0)
        {
            error = AddAllowAce(grant.directory.get(),
                current,
                sid,
                ModifyAccess,
                WorkspaceContentsFlags,
                firstInherited);
            additions.rootApplied = error == ERROR_SUCCESS;
        }
    }
    const DWORD changeError = changes.Finish();
    if (error == ERROR_SUCCESS && (ownedRules & WorkspaceContents) != 0)
    {
        error = changeError;
        if (changeError == ERROR_RETRY)
        {
            WorkspaceTreeWatch reconciliation;
            error = reconciliation.Start(root);
            if (error == ERROR_SUCCESS)
            {
                TreeWalk walk {&additions, sid, nullptr, false, false, true};
                error = walk.Children(root, 1);
                const DWORD reconciliationError = reconciliation.Finish();
                if (error == ERROR_SUCCESS)
                {
                    error = reconciliationError;
                }
            }
        }
    }
    const bool addedContents = additions.rootApplied;
    const bool cleanChildren = addedContents || !additions.added.empty();
    if (error != ERROR_SUCCESS && (addRoot || cleanChildren))
    {
        grant.workspaceRollbackRules =
            (addRoot ? DWORD {WorkspaceRoot} : 0) | (addedContents ? DWORD {WorkspaceContents} : 0);
        grant.ownsRoot = grant.workspaceRollbackRules != 0;
        grant.workspaceRollbackNeedsMarker = grant.ownsRoot && cleanChildren;
        lock.unlock();
        std::unique_lock leaseLock(appContainerLeaseMutex);
        auto& pending = Grant::Active();
        const auto entry = transaction.begin();
        pending.splice(pending.end(), transaction, entry);
        if (!cleanChildren)
        {
            grant.tree.reset();
        }
        rollbackError = Grant::Clean(
            entry, leaseLock, addedContents ? appContainerReleaseBatches : MAXDWORD, true);
    }
    return error;
}

DWORD RemoveWorkspaceAccountGrant(HANDLE root, PSID sid, const WorkspaceGrantOwnership* ownership)
{
    FILE_ID_INFO file {};
    DWORD error = AppContainerFilesystemLease::Grant::CheckWorkspaceRollback(root, sid, file);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    std::unique_lock lock(brokerReadScopeAclMutex);
    DirectoryDacl dacl;
    error = dacl.Read(root);
    if (error != ERROR_SUCCESS || !dacl.acl)
    {
        return error == ERROR_SUCCESS ? ERROR_INVALID_ACL : error;
    }
    DWORD present = 0;
    for (DWORD index = 0; index < dacl.acl->AceCount; ++index)
    {
        void* raw = nullptr;
        if (!GetAce(dacl.acl, index, &raw))
        {
            return GetLastError();
        }
        present |= IdentifyWorkspaceRule(*static_cast<const ACCESS_ALLOWED_ACE*>(raw), sid);
    }
    const DWORD ownedRules = ownership ? ownership->rules : WorkspaceGrantMask;
    if (ownedRules == 0 || (present == 0 && !ownership))
    {
        return ERROR_SUCCESS;
    }
    UniqueHandle writable;
    error = ReopenPinnedFile(root, WRITE_DAC, writable);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    error = EditWorkspaceRoot(writable.get(),
        dacl,
        sid,
        ownedRules,
        (ownedRules & WorkspaceContents) != 0 && (present & WorkspaceCleanupPending) == 0);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    if (ownership && (ownedRules & WorkspaceContents) == 0)
    {
        return ERROR_SUCCESS;
    }

    // The non-inheriting root grant can be the only one present after interrupted provisioning.
    // Leave the marker in place until the walk completes without a namespace change.
    lock.unlock();
    WorkspaceTreeWatch changes;
    error = changes.Start(root);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
#ifdef LAUNCH_AS_TESTING
    if (cleanupObserver)
    {
        cleanupObserver(cleanupContext);
    }
#endif
    error = CleanWorkspaceTree(root, sid, ownership);
    const DWORD changeError = changes.Finish();
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    if (changeError != ERROR_SUCCESS)
    {
        return changeError;
    }
    lock.lock();
    DirectoryDacl current;
    error = current.Read(root);
    if (error != ERROR_SUCCESS || !current.acl)
    {
        return error == ERROR_SUCCESS ? ERROR_INVALID_ACL : error;
    }
    return EditWorkspaceRoot(writable.get(), current, sid, WorkspaceCleanupPending);
}

AppContainerFilesystemLease::~AppContainerFilesystemLease() { static_cast<void>(Release()); }

DWORD AppContainerFilesystemLease::Acquire(
    HANDLE directory, const SECURITY_CAPABILITIES& security, bool tree)
{
    if (grantCount_ == grants_.size())
    {
        return ERROR_INVALID_STATE;
    }
    FILE_ID_INFO file {};
    if (!GetFileInformationByHandleEx(directory, FileIdInfo, &file, sizeof(file)))
    {
        return GetLastError();
    }
    std::unique_lock leaseLock(appContainerLeaseMutex);
    auto& grants = Grant::Active();
    const PSID package = security.AppContainerSid;
    for (auto it = grants.begin(); it != grants.end();)
    {
        if (it->workspaceRollback || it->tree.has_value() != tree || !it->Matches(file, package))
        {
            ++it;
            continue;
        }
        if (it->preparing)
        {
            return ERROR_BUSY;
        }
        if (it->references == 0)
        {
            // Clear failed cleanup before adding more grants to this directory.
            const DWORD error = Grant::Clean(it, leaseLock, 1);
            if (error != ERROR_SUCCESS)
            {
                return error == ERROR_IO_PENDING ? ERROR_BUSY : error;
            }
            break;
        }
        // Pin the grant while refreshing it. A failed refresh can still require cleanup.
        ++it->references;
        grants_[grantCount_++] = &*it;
        leaseLock.unlock();
        std::lock_guard lock(brokerReadScopeAclMutex);
        return tree ? it->Refresh(security) : ERROR_SUCCESS;
    }

    const DWORD sidSize = GetLengthSid(package);
    std::vector<BYTE> savedSid(sidSize);
    if (!CopySid(sidSize, savedSid.data(), package))
    {
        return GetLastError();
    }
    // Reserve this directory and package before unlocking. No filesystem walk holds the lease mutex.
    const auto reserved = grants.emplace(grants.end());
    reserved->file = file;
    reserved->sid = std::move(savedSid);
    if (tree)
    {
        reserved->tree.emplace();
    }
    reserved->ownsRoot = false;
    reserved->preparing = true;
    leaseLock.unlock();
    const DWORD error = reserved->Prepare(directory, security);
    leaseLock.lock();
    reserved->preparing = false;
    if (reserved->ownsRoot || (tree && (error == ERROR_SUCCESS || !reserved->tree->added.empty())))
    {
        grants_[grantCount_++] = &*reserved;
    }
    else
    {
        grants.erase(reserved);
    }
    return error;
}

DWORD AppContainerFilesystemLease::Grant::Prepare(
    HANDLE root, const SECURITY_CAPABILITIES& security)
{
    std::lock_guard lock(brokerReadScopeAclMutex);
#ifdef LAUNCH_AS_TESTING
    if (preparationObserver)
    {
        preparationObserver(preparationContext);
    }
#endif
    DWORD error = ReopenPinnedFile(root, READ_CONTROL | WRITE_DAC, directory);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    DirectoryDacl original;
    error = original.Read(directory.get());
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    if (!original.acl)
    {
        return tree ? ERROR_INVALID_ACL : ERROR_SUCCESS;
    }
    const PSID package = sid.data();
    const DWORD access = tree ? ModifyAccess : TraverseAccess;
    const BYTE flags = tree ? InheritToChildren : 0;
    bool preexisting = false;
    DWORD firstInherited = 0;
    const auto inspect = [&](PACL acl) -> DWORD
    {
        preexisting = false;
        bool inheritedDeny = false;
        firstInherited = acl->AceCount;
        for (DWORD index = 0; index < acl->AceCount; ++index)
        {
            void* raw = nullptr;
            if (!GetAce(acl, index, &raw))
            {
                return GetLastError();
            }
            const auto& ace = *static_cast<const ACCESS_ALLOWED_ACE*>(raw);
            const auto& header = ace.Header;
            if (IsTrusteeAllow(ace, package) && (header.AceFlags & INHERIT_ONLY_ACE) == 0 &&
                (header.AceFlags & flags) == flags && (ace.Mask & access) == access)
            {
                preexisting = true;
                return ERROR_SUCCESS;
            }
            if ((header.AceFlags & INHERITED_ACE) != 0 && firstInherited == acl->AceCount)
            {
                firstInherited = index;
            }
            inheritedDeny =
                inheritedDeny ||
                HasMatchingInheritedDeny(header,
                    access,
                    flags,
                    [&](PSID trustee) { return MatchesPackageTrustee(trustee, security); });
        }
        // A new explicit allow would be evaluated before an applicable inherited deny.
        return inheritedDeny ? ERROR_ACCESS_DENIED : ERROR_SUCCESS;
    };
    error = inspect(original.acl);
    if (error != ERROR_SUCCESS || (preexisting && !tree))
    {
        return error;
    }

    DirectoryDacl current;
    const DirectoryDacl* rootDacl = &original;
    if (tree)
    {
        error = Refresh(security, true);
        if (error != ERROR_SUCCESS || preexisting)
        {
            return error;
        }
        // The walk can take time. Merge the root grant with the live policy.
        error = current.Read(directory.get());
        if (error != ERROR_SUCCESS || !current.acl)
        {
            return error == ERROR_SUCCESS ? ERROR_INVALID_ACL : error;
        }
        error = inspect(current.acl);
        if (error != ERROR_SUCCESS || preexisting)
        {
            return error;
        }
        rootDacl = &current;
    }
    error = AddAllowAce(directory.get(), *rootDacl, package, access, flags, firstInherited);
    if (error == ERROR_SUCCESS)
    {
        ownsRoot = true;
        if (tree)
        {
            tree->rootApplied = true;
            tree->added.clear();
        }
    }
    return error;
}

DWORD AppContainerFilesystemLease::Release() noexcept
{
    if (grantCount_ == 0)
    {
        return ERROR_SUCCESS;
    }
    std::unique_lock leaseLock(appContainerLeaseMutex);
    DWORD firstError = ERROR_SUCCESS;
    while (grantCount_ != 0)
    {
        Grant* grant = std::exchange(grants_[--grantCount_], nullptr);
        if (--grant->references != 0)
        {
            continue;
        }
        auto& active = Grant::Active();
        const auto found =
            std::ranges::find_if(active, [&](const Grant& entry) { return &entry == grant; });
        const DWORD cleanup = Grant::Clean(found, leaseLock, appContainerReleaseBatches);
        const DWORD error = cleanup == ERROR_BUSY ? ERROR_IO_PENDING : cleanup;
        if (firstError == ERROR_SUCCESS ||
            (firstError == ERROR_IO_PENDING && error != ERROR_SUCCESS))
        {
            firstError = error;
        }
    }
    return firstError;
}

bool AppContainerFilesystemLease::RetryPendingCleanup() noexcept
{
    std::unique_lock leaseLock(appContainerLeaseMutex);
    auto& active = Grant::Active();
    const auto pending = std::ranges::find_if(
        active, [](const Grant& grant) { return grant.references == 0 && !grant.cleaning; });
    if (pending != active.end())
    {
        // Rotate through failed grants even if the first one cannot be cleaned yet.
        active.splice(active.end(), active, pending);
        return Grant::Clean(pending, leaseLock, 1) == ERROR_IO_PENDING;
    }
    return false;
}

bool AppContainerFilesystemLease::HasPendingCleanup() noexcept
{
    std::lock_guard leaseLock(appContainerLeaseMutex);
    return std::ranges::any_of(
        Grant::Active(), [](const Grant& grant) { return grant.references == 0; });
}

DWORD PrepareBrokerAppContainerScope(HANDLE token, const std::wstring& profileDirectory,
    const std::wstring& workspaceDirectory, HANDLE workspaceRoot,
    const AppContainerOptions& options, std::wstring& context, AppContainerIdentity& identity,
    AppContainerFilesystemLease& lease)
{
    if (workspaceRoot == nullptr)
    {
        return ERROR_INVALID_PARAMETER;
    }
    std::vector<UniqueHandle> profile;
    DWORD error = OpenRoot(token, profileDirectory, profile, context);
    if (error == ERROR_SUCCESS)
    {
        context = L"validate the workspace root '" + workspaceDirectory + L"'";
        error = ValidateScopeRoot(workspaceRoot);
    }
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    context = L"check that the AppContainer workspace is outside the managed profile";
    const auto canonicalPath = [](HANDLE object, std::wstring& path)
    {
        path.resize(32'768);
        const DWORD length = GetFinalPathNameByHandleW(
            object, path.data(), static_cast<DWORD>(path.size()), VOLUME_NAME_GUID);
        if (length == 0)
        {
            return GetLastError();
        }
        if (length >= path.size())
        {
            return static_cast<DWORD>(ERROR_FILENAME_EXCED_RANGE);
        }
        path.resize(length);
        return static_cast<DWORD>(ERROR_SUCCESS);
    };
    std::wstring profilePath, workspacePath;
    error = canonicalPath(profile.back().get(), profilePath);
    if (error == ERROR_SUCCESS)
    {
        error = canonicalPath(workspaceRoot, workspacePath);
    }
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    if (_wcsnicmp(profilePath.c_str(), workspacePath.c_str(), profilePath.size()) == 0 &&
        (workspacePath.size() == profilePath.size() || workspacePath[profilePath.size()] == L'\\'))
    {
        return ERROR_BAD_PATHNAME;
    }
    {
        // CreateAppContainerProfile is per user, even though filesystem metadata preparation
        // below uses the broker identity after each account access check.
        AccountImpersonation account;
        error = account.Begin(token);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        context =
            L"verify managed account read/write/execute access on '" + workspaceDirectory + L"'";
        UniqueHandle asAccount;
        error = ReopenPinnedFile(workspaceRoot,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
            asAccount);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        error = identity.Initialize(token, workspaceDirectory, options);
        if (error != ERROR_SUCCESS)
        {
            context = identity.failureContext();
            return error;
        }
    }
    const auto& security = *identity.security();
    if (profile.size() > 2)
    {
        context = L"lease AppContainer traversal on '" +
                  std::filesystem::path(profileDirectory).parent_path().native() + L"'";
        error = lease.Acquire(profile[profile.size() - 2].get(), security);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    context = L"lease AppContainer access on '" + profileDirectory + L"'";
    error = lease.Acquire(profile.back().get(), security, true);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    context = L"lease AppContainer access on '" + workspaceDirectory + L"'";
    return lease.Acquire(workspaceRoot, security, true);
}

#ifdef LAUNCH_AS_TESTING
void SetAppContainerTreeLimitForTesting(DWORD maximumObjects) noexcept
{
    appContainerTreeLimit = maximumObjects;
}

void SetAppContainerReleaseBatchesForTesting(DWORD batches) noexcept
{
    appContainerReleaseBatches = batches;
}

void SetAppContainerPreparationObserverForTesting(void (*observer)(void*), void* context) noexcept
{
    preparationObserver = observer;
    preparationContext = context;
}

void SetAppContainerCleanupObserverForTesting(void (*observer)(void*), void* context) noexcept
{
    cleanupObserver = observer;
    cleanupContext = context;
}

void SetWorkspacePropagationObserverForTesting(void (*observer)(void*), void* context) noexcept
{
    workspacePropagationObserver = observer;
    workspacePropagationContext = context;
}

DWORD PrepareBrokerAppContainerRootForTesting(HANDLE token, const std::wstring& directory, PSID sid,
    std::wstring& context, AppContainerFilesystemLease& lease)
{
    std::vector<UniqueHandle> components;
    const DWORD error = OpenRoot(token, directory, components, context);
    SECURITY_CAPABILITIES security {};
    security.AppContainerSid = sid;
    return error == ERROR_SUCCESS ? lease.Acquire(components.back().get(), security, true) : error;
}

#endif

} // namespace launch_as::broker
