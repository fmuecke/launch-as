// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerWorkspaceGrant.h"

#include "BrokerReadScope.h"
#include "FileSystemAccess.h"

#include <Aclapi.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <utility>
#include <vector>

namespace launch_as::broker
{
namespace
{
constexpr DWORD ModifyAccess =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
constexpr BYTE InheritToChildren = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
constexpr DWORD MaximumRollbackPasses = 3;
constexpr DWORD MaximumRollbackMilliseconds = 30'000;

#ifdef LAUNCH_AS_TESTING
thread_local DWORD workspaceTreeLimit = MaximumWorkspaceTreeObjects;
thread_local DWORD workspaceRollbackTime = MaximumRollbackMilliseconds;
thread_local void (*workspacePropagationObserver)(void*) = nullptr;
thread_local void* workspacePropagationContext = nullptr;
thread_local void (*workspaceCleanupObserver)(void*) = nullptr;
thread_local void* workspaceCleanupContext = nullptr;
#else
constexpr DWORD workspaceTreeLimit = MaximumWorkspaceTreeObjects;
constexpr DWORD workspaceRollbackTime = MaximumRollbackMilliseconds;
#endif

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

struct TreeGrant
{
    // Keep entries that already carried the grant. The tracked additions also let us undo
    // a partial walk before the root begins handing out the grant.
    std::set<WorkspaceFileId> existing;
    std::set<WorkspaceFileId> added;
    bool rootApplied = false;
};

enum class TreePass
{
    Inventory, // Record entries that already carry the grant.
    Grant,     // Add the grant and record entries that already carried it.
    Reconcile, // Add the grant to entries missed by the first walk.
    Remove
};

struct TreeWalk
{
    TreeGrant& tree;
    PSID sid;
    TreePass pass;
    DWORD remaining = workspaceTreeLimit;
    ULONGLONG deadline = GetTickCount64() + 30'000;

    DWORD Update(HANDLE object, const BY_HANDLE_FILE_INFORMATION& information,
        const DirectoryDacl& dacl, bool* inheritedAddition = nullptr)
    {
        FILE_ID_INFO file {};
        if (!GetFileInformationByHandleEx(object, FileIdInfo, &file, sizeof(file)))
        {
            return GetLastError();
        }
        WorkspaceFileId id {};
        std::memcpy(id.data(), file.FileId.Identifier, id.size());
        const BYTE flags =
            INHERITED_ACE |
            ((information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ? InheritToChildren
                                                                            : 0);
        DWORD match = dacl.acl->AceCount;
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
        }
        const bool present = match != dacl.acl->AceCount;
        if (pass == TreePass::Inventory)
        {
            if (present)
            {
                tree.existing.insert(id);
            }
            return ERROR_SUCCESS;
        }
        if (pass == TreePass::Remove)
        {
            const bool existing = tree.existing.contains(id);
            if (inheritedAddition)
            {
                *inheritedAddition = !existing && (*inheritedAddition || tree.added.contains(id));
            }
            if (!present || existing ||
                (!tree.rootApplied && !tree.added.contains(id) &&
                    !(inheritedAddition && *inheritedAddition)))
            {
                return ERROR_SUCCESS;
            }
        }
        else if (present)
        {
            if (pass == TreePass::Grant && !tree.added.contains(id))
            {
                tree.existing.insert(id);
            }
            return ERROR_SUCCESS;
        }

        // Reopen the exact object checked by the walk, with metadata access only.
        UniqueHandle writable;
        const DWORD error = ReopenPinnedFile(object, WRITE_DAC, writable);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        if (pass == TreePass::Remove)
        {
            if (!DeleteAce(dacl.acl, match))
            {
                return GetLastError();
            }
            return SetObjectDacl(writable.get(), dacl.acl, dacl.control);
        }
        if (!tree.rootApplied)
        {
            if (tree.added.size() == MaximumWorkspaceTreeObjects && !tree.added.contains(id))
            {
                return ERROR_NOT_ENOUGH_QUOTA;
            }
            tree.added.insert(id);
        }
        // Keep the new inherited allow behind existing ACEs, including inherited denies.
        return AddAllowAce(writable.get(), dacl, sid, ModifyAccess, flags, dacl.acl->AceCount);
    }

    DWORD Visit(HANDLE parent, std::wstring_view name, DWORD depth,
        UniqueHandle* cleanupDirectory = nullptr, bool* inheritedAddition = nullptr)
    {
        if (pass != TreePass::Remove)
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
            if (pass == TreePass::Remove)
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

// Remove the grant below a directory without limiting depth or object count. Other ACL work can
// run between entries. The first error is reported after visiting the remaining entries or
// reaching the deadline.
class TreeCleanup final
{
  public:
    DWORD Run(HANDLE root, TreeWalk& walk)
    {
        Remember(Enter(root, false));
        while (!directories_.empty())
        {
            if (GetTickCount64() >= walk.deadline)
            {
                Remember(ERROR_TIMEOUT);
                break;
            }
            auto& current = directories_.back();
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
                    directories_.pop_back();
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
                std::lock_guard lock(brokerReadScopeAclMutex);
                Remember(walk.Visit(current.entries.get(), name, 0, &child, &inheritedAddition));
            }
            current.next = entry->NextEntryOffset == 0
                               ? nullptr
                               : reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(
                                     reinterpret_cast<const BYTE*>(entry) + entry->NextEntryOffset);
            if (child)
            {
                Remember(Enter(child.get(), inheritedAddition));
            }
        }
        return firstError_;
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

    DWORD Enter(HANDLE directory, bool inheritedAddition)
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
            directories_.push_back(std::move(state));
        }
        catch (const std::bad_alloc&)
        {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        return ERROR_SUCCESS;
    }

    void Remember(DWORD error)
    {
        if (firstError_ == ERROR_SUCCESS)
        {
            firstError_ = error;
        }
    }

    std::vector<Directory> directories_;
    DWORD firstError_ = ERROR_SUCCESS;
};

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

// Remove the selected rules. With markCleanup, leave one marker in their place unless the
// directory already has one.
DWORD EditWorkspaceRoot(
    HANDLE writable, DirectoryDacl& dacl, PSID sid, DWORD remove, bool markCleanup = false)
{
    for (DWORD index = 0; markCleanup && index < dacl.acl->AceCount; ++index)
    {
        void* raw = nullptr;
        if (!GetAce(dacl.acl, index, &raw))
        {
            return GetLastError();
        }
        markCleanup = IdentifyWorkspaceRule(*static_cast<const ACCESS_ALLOWED_ACE*>(raw), sid) !=
                      WorkspaceCleanupPending;
    }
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

DWORD RemoveGrant(
    HANDLE root, PSID sid, DWORD rules, TreeGrant& tree, bool cleanChildren, ULONGLONG deadline)
{
    UniqueHandle writable;
    DWORD error = ReopenPinnedFile(root, WRITE_DAC, writable);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    const auto editRoot = [&](DWORD remove, bool markCleanup) -> DWORD
    {
        std::lock_guard lock(brokerReadScopeAclMutex);
        DirectoryDacl dacl;
        const DWORD readError = dacl.Read(root);
        if (readError != ERROR_SUCCESS || !dacl.acl)
        {
            return readError == ERROR_SUCCESS ? ERROR_INVALID_ACL : readError;
        }
        return EditWorkspaceRoot(writable.get(), dacl, sid, remove, markCleanup);
    };
    error = editRoot(rules, cleanChildren);
    if (error != ERROR_SUCCESS || !cleanChildren)
    {
        return error;
    }

    // Leave the marker in place until the walk completes without a namespace change. A moved
    // entry can carry its grant into a directory already visited.
    WorkspaceTreeWatch changes;
    error = changes.Start(root);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
#ifdef LAUNCH_AS_TESTING
    if (workspaceCleanupObserver)
    {
        workspaceCleanupObserver(workspaceCleanupContext);
    }
#endif
    TreeWalk walk {tree, sid, TreePass::Remove};
    walk.deadline = deadline;
    TreeCleanup cleanup;
    error = cleanup.Run(root, walk);
    const DWORD changeError = changes.Finish();
    if (error == ERROR_SUCCESS)
    {
        error = changeError;
    }
    return error == ERROR_SUCCESS ? editRoot(WorkspaceCleanupPending, false) : error;
}

} // namespace

DWORD ApplyWorkspaceAccountGrant(HANDLE root, HANDLE accountToken, PSID sid,
    const std::function<DWORD()>& verify, DWORD& rollbackError,
    const WorkspaceGrantOwnership* ownership,
    const std::function<DWORD(const WorkspaceGrantOwnership&)>& recordGrant)
{
    rollbackError = ERROR_SUCCESS;
    std::unique_lock lock(brokerReadScopeAclMutex);
    DirectoryDacl dacl;
    DWORD error = dacl.Read(root);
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
            TreeWalk inventory {original, sid, TreePass::Inventory};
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

    const bool contentsGranted = (present & WorkspaceContents) != 0;

    // Keep watching until the root can pass on its grant. Entries missed by the first
    // walk may have been created before inheritance was available on their parent.
    WorkspaceTreeWatch changes;
    error = changes.Start(root);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    TreeGrant additions;
    UniqueHandle writable;
    error = ReopenPinnedFile(root, WRITE_DAC, writable);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    const bool addRoot = (ownedRules & WorkspaceRoot) != 0 && (present & WorkspaceRoot) == 0;
    if (addRoot)
    {
        error = AddAllowAce(writable.get(), dacl, sid, WorkspaceRootAccess, 0, firstInherited);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    error = verify();
    if (error == ERROR_SUCCESS && (ownedRules & WorkspaceContents) != 0)
    {
        TreeWalk walk {additions, sid, TreePass::Grant};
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
            error = AddAllowAce(
                writable.get(), current, sid, ModifyAccess, WorkspaceContentsFlags, firstInherited);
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
                TreeWalk walk {additions, sid, TreePass::Reconcile};
                error = walk.Children(root, 1);
                const DWORD reconciliationError = reconciliation.Finish();
                if (error == ERROR_SUCCESS)
                {
                    error = reconciliationError;
                }
            }
        }
    }
    // Children repaired under an inheritable root grant that was already present belong to that
    // grant. Keep them, so a failed retry needs no cleanup and the next one continues from here.
    const bool cleanChildren =
        additions.rootApplied || (!contentsGranted && !additions.added.empty());
    if (error != ERROR_SUCCESS && (addRoot || cleanChildren))
    {
        const DWORD addedRules = (addRoot ? DWORD {WorkspaceRoot} : 0) |
                                 (additions.rootApplied ? DWORD {WorkspaceContents} : 0);
        lock.unlock();
        // Concurrent directory changes can require another pass. All passes share one deadline so
        // they cannot hold the request or service shutdown indefinitely. The caller reports a
        // rollback that still fails, and workspace revoke can finish it.
        const ULONGLONG deadline = GetTickCount64() + workspaceRollbackTime;
        DWORD passes = MaximumRollbackPasses;
        do
        {
            rollbackError = RemoveGrant(root, sid, addedRules, additions, cleanChildren, deadline);
        } while (rollbackError == ERROR_RETRY && --passes != 0);
    }
    return error;
}

DWORD RemoveWorkspaceAccountGrant(HANDLE root, PSID sid, const WorkspaceGrantOwnership* ownership)
{
    const DWORD ownedRules = ownership ? ownership->rules : WorkspaceGrantMask;
    if (ownedRules == 0)
    {
        return ERROR_SUCCESS;
    }
    // The non-inheriting root grant can be the only one present after interrupted provisioning,
    // so clean the children whenever this grant covers them.
    TreeGrant tree;
    tree.rootApplied = true;
    if (ownership)
    {
        tree.existing = ownership->existingChildren;
    }
    return RemoveGrant(
        root, sid, ownedRules, tree, (ownedRules & WorkspaceContents) != 0, MAXULONGLONG);
}

#ifdef LAUNCH_AS_TESTING
void SetWorkspaceTreeLimitForTesting(DWORD maximumObjects) noexcept
{
    workspaceTreeLimit = maximumObjects;
}

void SetWorkspaceRollbackTimeForTesting(DWORD milliseconds) noexcept
{
    workspaceRollbackTime = milliseconds;
}

void SetWorkspaceCleanupObserverForTesting(void (*observer)(void*), void* context) noexcept
{
    workspaceCleanupObserver = observer;
    workspaceCleanupContext = context;
}

void SetWorkspacePropagationObserverForTesting(void (*observer)(void*), void* context) noexcept
{
    workspacePropagationObserver = observer;
    workspacePropagationContext = context;
}
#endif

} // namespace launch_as::broker
