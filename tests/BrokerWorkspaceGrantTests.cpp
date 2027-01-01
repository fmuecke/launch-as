// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerWorkspaceGrant.h"
#include "FileSystemAccess.h"
#include "ScopeTestSupport.h"
#include "TestSupport.h"

#include <Aclapi.h>
#include <filesystem>
#include <fstream>
#include <sddl.h>

using namespace launch_as;
using namespace launch_as::broker;

namespace
{
std::wstring Permissions(const std::filesystem::path& path, bool labelOnly = false)
{
    LocalAllocation<PSECURITY_DESCRIPTOR> descriptor;
    const DWORD information = labelOnly ? LABEL_SECURITY_INFORMATION
                                        : DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
    if (GetNamedSecurityInfoW(path.c_str(),
            SE_FILE_OBJECT,
            information,
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            descriptor.address()) != ERROR_SUCCESS)
    {
        return {};
    }
    LocalAllocation<LPWSTR> text;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.get(), SDDL_REVISION_1, information, text.address(), nullptr))
    {
        return {};
    }
    return text.get();
}

UniqueHandle OpenDirectory(const std::filesystem::path& path, DWORD access, DWORD sharing)
{
    return UniqueHandle(CreateFileW(path.c_str(),
        access,
        sharing,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr));
}

bool CheckWorkspaceRevokeRetry(const std::filesystem::path& work, HANDLE token, PSID sid,
    std::wstring_view account, bool interruptedProvision = false)
{
    const auto blocked = work / L"blocked";
    std::filesystem::create_directories(blocked);
    const auto oldChild = blocked / L"old.txt";
    std::ofstream(oldChild) << "existing file to receive workspace access";
    auto pinned = OpenDirectory(work, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE);
    LocalAllocation<PSECURITY_DESCRIPTOR> beforePropagation;
    PACL rootOnly = nullptr;
    const auto verify = [&]() -> DWORD
    {
        return interruptedProvision ? GetSecurityInfo(pinned.get(),
                                          SE_FILE_OBJECT,
                                          DACL_SECURITY_INFORMATION,
                                          nullptr,
                                          nullptr,
                                          &rootOnly,
                                          nullptr,
                                          beforePropagation.address())
                                    : ERROR_SUCCESS;
    };
    DWORD rollback = ERROR_SUCCESS;
    if (!Expect(pinned && ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback) ==
                              ERROR_SUCCESS,
            L"Could not grant the workspace for revoke testing."))
    {
        return false;
    }
    if (interruptedProvision)
    {
        // Recreate the state after descendant edits, before the inheritable root grant commits.
        auto writable = OpenDirectory(work, WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE);
        SECURITY_DESCRIPTOR_CONTROL control {};
        DWORD revision = 0;
        if (!Expect(
                writable && rootOnly &&
                    GetSecurityDescriptorControl(beforePropagation.get(), &control, &revision) &&
                    SetObjectDacl(writable.get(), rootOnly, control) == ERROR_SUCCESS &&
                    Permissions(oldChild).find(account) != std::wstring::npos,
                L"Could not recreate an interrupted workspace provision."))
        {
            return false;
        }
    }
    auto denyListing = OpenDirectory(blocked, FILE_LIST_DIRECTORY, FILE_SHARE_WRITE);
    const auto newChild = work / L"new.txt";
    auto createDuringRevoke = newChild;
    SetWorkspaceCleanupObserverForTesting(
        [](void* context)
        {
            std::ofstream(*static_cast<std::filesystem::path*>(context)) << "created during revoke";
        },
        &createDuringRevoke);
    const DWORD first = RemoveWorkspaceAccountGrant(pinned.get(), sid);
    SetWorkspaceCleanupObserverForTesting(nullptr, nullptr);
    if (first != ERROR_SHARING_VIOLATION)
    {
        std::wcerr << L"First workspace revoke returned " << first << L".\n";
    }
    denyListing.reset();
    const auto newAcl = Permissions(newChild);
    const auto oldAcl = Permissions(oldChild);
    pinned.reset();
    pinned = OpenDirectory(work, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE);
    const DWORD retry = pinned ? RemoveWorkspaceAccountGrant(pinned.get(), sid) : ERROR_OPEN_FAILED;
    return Expect(first == ERROR_SHARING_VIOLATION,
               L"The first revoke did not report blocked cleanup.") &&
           Expect(!newAcl.empty() && newAcl.find(account) == std::wstring::npos,
               L"A file created during revoke inherited the workspace grant.") &&
           Expect(oldAcl.find(account) != std::wstring::npos && retry == ERROR_SUCCESS &&
                      Permissions(oldChild).find(account) == std::wstring::npos &&
                      Permissions(work).find(account) == std::wstring::npos,
               L"Retry did not finish removing inherited access after the root grant was removed.");
}

bool CheckWorkspaceProvisionRollback(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view account)
{
    const auto work = root / L"workspace-rollback";
    const auto source = root / L"workspace-source";
    std::filesystem::create_directory(work);
    std::filesystem::create_directory(source);
    auto pinned = OpenDirectory(work, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE);
    auto sourcePin = OpenDirectory(source, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE);
    const auto verify = [] { return DWORD {ERROR_SUCCESS}; };
    DWORD rollback = ERROR_SUCCESS;
    if (!Expect(pinned && sourcePin &&
                    ApplyWorkspaceAccountGrant(sourcePin.get(), token, sid, verify, rollback) ==
                        ERROR_SUCCESS,
            L"Could not prepare an independent inherited grant."))
    {
        return false;
    }
    const auto independent = work / L"a-independent.txt";
    std::ofstream(source / independent.filename()) << "independent grant";
    std::filesystem::rename(source / independent.filename(), independent);
    const auto grantedBefore = Permissions(independent);
    const auto workBefore = Permissions(work);
    const auto touched = work / L"b-candidate.txt";
    const auto extra = work / L"c-over-limit.txt";
    std::ofstream(touched) << "candidate for provisioning";
    std::ofstream(extra) << "forces a partial failure";
    const auto touchedBefore = Permissions(touched);
    const auto extraBefore = Permissions(extra);
    SetWorkspaceTreeLimitForTesting(2);
    const DWORD apply = ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback);
    SetWorkspaceTreeLimitForTesting(MaximumWorkspaceTreeObjects);
    const DWORD revokeSource = RemoveWorkspaceAccountGrant(sourcePin.get(), sid);
    const auto restored = [&]
    {
        return Permissions(independent) == grantedBefore && Permissions(work) == workBefore &&
               Permissions(touched) == touchedBefore && Permissions(extra) == extraBefore;
    };
    if (!Expect(grantedBefore.find(account) != std::wstring::npos,
            L"The moved file did not keep its independent inherited grant.") ||
        !Expect(apply == ERROR_NOT_ENOUGH_QUOTA && rollback == ERROR_SUCCESS &&
                    revokeSource == ERROR_SUCCESS,
            L"The partial application did not roll back cleanly.") ||
        !Expect(
            restored(), L"Rollback changed an original grant or left an attempted grant behind."))
    {
        return false;
    }

    // A directory change during rollback needs another pass.
    auto created = work / L"d-created.txt";
    SetWorkspaceCleanupObserverForTesting([](void* context)
        { std::ofstream(*static_cast<std::filesystem::path*>(context)) << "created in rollback"; },
        &created);
    SetWorkspaceTreeLimitForTesting(2);
    const DWORD changedApply =
        ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback);
    SetWorkspaceTreeLimitForTesting(MaximumWorkspaceTreeObjects);
    SetWorkspaceCleanupObserverForTesting(nullptr, nullptr);
    if (!Expect(changedApply == ERROR_NOT_ENOUGH_QUOTA && rollback == ERROR_SUCCESS &&
                    std::filesystem::exists(created) && restored(),
            L"Rollback did not recover from a concurrent directory change."))
    {
        return false;
    }

    const auto blocked = work / L"z-blocked";
    std::filesystem::create_directory(blocked);
    UniqueHandle denyListing;
    WorkspaceGrantOwnership ownership;
    const DWORD failedApply = ApplyWorkspaceAccountGrant(pinned.get(),
        token,
        sid,
        verify,
        rollback,
        nullptr,
        [&](const WorkspaceGrantOwnership& proposed)
        {
            ownership = proposed;
            denyListing = OpenDirectory(blocked, FILE_LIST_DIRECTORY, FILE_SHARE_WRITE);
            return denyListing ? DWORD {ERROR_SUCCESS} : DWORD {ERROR_OPEN_FAILED};
        });
    const DWORD failedRollback = rollback;
    const auto pendingAcl = Permissions(work);
    const DWORD repeated = ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback);
    denyListing.reset();
    const DWORD revoke = RemoveWorkspaceAccountGrant(pinned.get(), sid, &ownership);
    return Expect(failedApply == ERROR_SHARING_VIOLATION &&
                      failedRollback == ERROR_SHARING_VIOLATION && repeated == ERROR_BUSY &&
                      pendingAcl.find(account) != std::wstring::npos,
               L"A failed workspace rollback was not reported and marked for cleanup.") &&
           Expect(revoke == ERROR_SUCCESS && restored(),
               L"Revoke did not finish the failed rollback while preserving the original ACLs.");
}

bool CheckFailedRetryKeepsExistingGrant(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view account)
{
    const auto work = root / L"workspace-failed-retry";
    std::filesystem::create_directory(work);
    const auto granted = work / L"z-granted.txt";
    std::ofstream(granted) << "already provisioned";
    const auto pinned = OpenDirectory(work, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE);
    const auto verify = [] { return DWORD {ERROR_SUCCESS}; };
    WorkspaceGrantOwnership ownership;
    DWORD rollback = ERROR_SUCCESS;
    if (!Expect(pinned && ApplyWorkspaceAccountGrant(pinned.get(),
                              token,
                              sid,
                              verify,
                              rollback,
                              nullptr,
                              [&](const WorkspaceGrantOwnership& proposed)
                              {
                                  ownership = proposed;
                                  return DWORD {ERROR_SUCCESS};
                              }) == ERROR_SUCCESS,
            L"Could not provision the workspace for a failed retry."))
    {
        return false;
    }
    const auto workBefore = Permissions(work);
    const auto grantedBefore = Permissions(granted);
    // A moved file keeps its ACL, so the retry has a grant to add before it reaches the limit.
    const auto moved = work / L"a-moved.txt";
    std::ofstream(root / moved.filename()) << "moved into the workspace";
    std::filesystem::rename(root / moved.filename(), moved);
    const bool movedWithoutGrant = Permissions(moved).find(account) == std::wstring::npos;
    SetWorkspaceTreeLimitForTesting(1);
    const DWORD failed =
        ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback, &ownership);
    SetWorkspaceTreeLimitForTesting(MaximumWorkspaceTreeObjects);
    const DWORD failedRollback = rollback;
    const bool kept = Permissions(work) == workBefore && Permissions(granted) == grantedBefore &&
                      Permissions(moved).find(account) != std::wstring::npos;
    const DWORD retry =
        ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback, &ownership);
    const DWORD revoke = RemoveWorkspaceAccountGrant(pinned.get(), sid, &ownership);
    return Expect(movedWithoutGrant && failed == ERROR_NOT_ENOUGH_QUOTA &&
                      failedRollback == ERROR_SUCCESS && kept,
               L"A failed retry changed the existing workspace grant or required cleanup.") &&
           Expect(retry == ERROR_SUCCESS && revoke == ERROR_SUCCESS &&
                      Permissions(work).find(account) == std::wstring::npos &&
                      Permissions(granted).find(account) == std::wstring::npos &&
                      Permissions(moved).find(account) == std::wstring::npos,
               L"Provision and revoke did not finish after a failed retry.");
}

bool CheckRollbackDeadline(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view account)
{
    const auto work = root / L"workspace-rollback-deadline";
    std::filesystem::create_directory(work);
    auto created = work / L"first.txt";
    const auto second = work / L"second.txt";
    const auto pinned = OpenDirectory(work, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE);
    if (!pinned)
    {
        return false;
    }
    // Exceed the limit during reconciliation, after the inheritable root grant is installed.
    SetWorkspacePropagationObserverForTesting(
        [](void* context)
        {
            const auto& path = *static_cast<std::filesystem::path*>(context);
            std::ofstream(path) << "first file";
            std::ofstream(path.parent_path() / L"second.txt") << "second file";
        },
        &created);
    SetWorkspaceTreeLimitForTesting(1);
    SetWorkspaceRollbackTimeForTesting(0);
    const auto verify = [] { return DWORD {ERROR_SUCCESS}; };
    DWORD rollback = ERROR_SUCCESS;
    const DWORD failed = ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback);
    SetWorkspaceRollbackTimeForTesting(30'000);
    SetWorkspaceTreeLimitForTesting(MaximumWorkspaceTreeObjects);
    SetWorkspacePropagationObserverForTesting(nullptr, nullptr);
    const DWORD failedRollback = rollback;
    const bool pending = Permissions(created).find(account) != std::wstring::npos;
    const auto late = work / L"late.txt";
    std::ofstream(late) << "created after the rollback stopped";
    const bool inheritsNothing = Permissions(late).find(account) == std::wstring::npos;
    const DWORD repeated = ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback);
    const DWORD revoke = RemoveWorkspaceAccountGrant(pinned.get(), sid);
    return Expect(failed == ERROR_NOT_ENOUGH_QUOTA && failedRollback == ERROR_TIMEOUT && pending,
               L"Rollback did not stop at its deadline.") &&
           Expect(inheritsNothing && repeated == ERROR_BUSY,
               L"An unfinished rollback left the root grant active or unmarked.") &&
           Expect(revoke == ERROR_SUCCESS &&
                      Permissions(work).find(account) == std::wstring::npos &&
                      Permissions(created).find(account) == std::wstring::npos &&
                      Permissions(second).find(account) == std::wstring::npos,
               L"Revoke did not finish a rollback that reached its deadline.");
}

bool CheckWorkspaceRevokeDuringMove(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view account)
{
    const auto work = root / L"workspace-revoke-move";
    std::filesystem::create_directories(work / L"destination");
    struct Move
    {
        std::filesystem::path source;
        std::filesystem::path destination;
        std::error_code result;
    } move {work / L"before.txt", work / L"destination" / L"after.txt", {}};
    std::ofstream(move.source) << "workspace file";
    auto pinned = OpenDirectory(work, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE);
    const auto verify = [] { return DWORD {ERROR_SUCCESS}; };
    DWORD rollback = ERROR_SUCCESS;
    if (!Expect(pinned &&
                    ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback) ==
                        ERROR_SUCCESS &&
                    Permissions(move.source).find(account) != std::wstring::npos,
            L"Could not grant access to the moved-file fixture."))
    {
        return false;
    }

    SetWorkspaceCleanupObserverForTesting(
        [](void* context)
        {
            auto& operation = *static_cast<Move*>(context);
            std::filesystem::rename(operation.source, operation.destination, operation.result);
        },
        &move);
    const DWORD first = RemoveWorkspaceAccountGrant(pinned.get(), sid);
    SetWorkspaceCleanupObserverForTesting(nullptr, nullptr);
    const DWORD provision = ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback);
    const DWORD retry = RemoveWorkspaceAccountGrant(pinned.get(), sid);
    const auto movedAcl = Permissions(move.destination);
    return Expect(!move.result && first == ERROR_RETRY && provision == ERROR_BUSY,
               L"The broker did not keep revocation pending when the tree changed.") &&
           Expect(retry == ERROR_SUCCESS && !movedAcl.empty() &&
                      movedAcl.find(account) == std::wstring::npos &&
                      Permissions(work).find(account) == std::wstring::npos,
               L"Retry did not finish revocation on the stable tree.");
}

bool CheckWorkspaceProvisionDuringCreation(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view account)
{
    const auto work = root / L"workspace-provision-create";
    std::filesystem::create_directory(work);
    auto file = work / L"created-after-walk.txt";
    const auto pinned = OpenDirectory(work, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE);
    if (!pinned)
    {
        return false;
    }
    SetWorkspacePropagationObserverForTesting(
        [](void* context)
        {
            std::ofstream(*static_cast<std::filesystem::path*>(context))
                << "created during provision";
        },
        &file);
    DWORD rollback = ERROR_SUCCESS;
    const DWORD provision = ApplyWorkspaceAccountGrant(
        pinned.get(), token, sid, [] { return DWORD {ERROR_SUCCESS}; }, rollback);
    SetWorkspacePropagationObserverForTesting(nullptr, nullptr);
    const auto acl = Permissions(file);
    const DWORD revoke = RemoveWorkspaceAccountGrant(pinned.get(), sid);
    if (!Expect(provision == ERROR_SUCCESS && rollback == ERROR_SUCCESS && !acl.empty() &&
                    acl.find(account) != std::wstring::npos,
            L"Provisioning missed a file created after its first walk.") ||
        !Expect(revoke == ERROR_SUCCESS && Permissions(file).find(account) == std::wstring::npos,
            L"Revocation did not remove the reconciled grant."))
    {
        return false;
    }

    std::filesystem::remove(file);
    auto overflow = work / L"over-limit.txt";
    SetWorkspacePropagationObserverForTesting(
        [](void* context)
        {
            const auto& path = *static_cast<std::filesystem::path*>(context);
            std::ofstream(path) << "first file";
            std::ofstream(path.parent_path() / L"second.txt") << "second file";
        },
        &overflow);
    SetWorkspaceTreeLimitForTesting(1);
    const DWORD failed = ApplyWorkspaceAccountGrant(
        pinned.get(), token, sid, [] { return DWORD {ERROR_SUCCESS}; }, rollback);
    SetWorkspacePropagationObserverForTesting(nullptr, nullptr);
    SetWorkspaceTreeLimitForTesting(MaximumWorkspaceTreeObjects);
    return Expect(failed == ERROR_NOT_ENOUGH_QUOTA && rollback == ERROR_SUCCESS &&
                      Permissions(work).find(account) == std::wstring::npos &&
                      Permissions(overflow).find(account) == std::wstring::npos &&
                      Permissions(work / L"second.txt").find(account) == std::wstring::npos,
        L"A failed reconciliation did not roll back the root and descendant grants.");
}

bool CheckWorkspaceRevokeAfterGrowth(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view account)
{
    const auto work = root / L"growing-workspace";
    std::filesystem::create_directory(work);
    const auto pinned = OpenDirectory(work, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE);
    DWORD rollback = ERROR_SUCCESS;
    SetWorkspaceTreeLimitForTesting(1);
    const DWORD provision = ApplyWorkspaceAccountGrant(
        pinned.get(), token, sid, [] { return DWORD {ERROR_SUCCESS}; }, rollback);
    auto deepest = std::filesystem::path(L"\\\\?\\" + work.native());
    for (unsigned depth = 0; depth < 130; ++depth)
    {
        deepest /= L"d";
        std::filesystem::create_directory(deepest);
    }
    const auto file = deepest / L"file.txt";
    std::ofstream(file) << "created after provisioning";
    const bool inherited = Permissions(file).find(account) != std::wstring::npos;
    const DWORD revoke = RemoveWorkspaceAccountGrant(pinned.get(), sid);
    SetWorkspaceTreeLimitForTesting(MaximumWorkspaceTreeObjects);
    const auto acl = Permissions(file);
    return Expect(provision == ERROR_SUCCESS && inherited,
               L"The new files did not inherit the workspace grant.") &&
           Expect(revoke == ERROR_SUCCESS && !acl.empty() &&
                      acl.find(account) == std::wstring::npos &&
                      Permissions(work).find(account) == std::wstring::npos,
               L"Revoke left access beyond the provisioning depth or object limit.");
}
} // namespace

int wmain()
{
    test::TemporaryDirectory temporary;
    if (!Expect(temporary.created() && test::GrantScopeFixtureAccess(temporary.path()),
            L"Could not create inheritance fixture."))
    {
        return 1;
    }
    const auto root = temporary.path();
    const auto work = root / L"work";
    const auto child = work / L"existing" / L"old.txt";
    const auto protectedChild = work / L"protected.txt";
    std::filesystem::create_directories(child.parent_path());
    std::ofstream(child) << "existing";
    std::ofstream(protectedChild) << "keep protected ACL";
    std::ofstream(root / L"shared.txt") << "hard link outside the checked tree";
    if (!CreateHardLinkW((work / L"alias.txt").c_str(), (root / L"shared.txt").c_str(), nullptr))
    {
        return 1;
    }
    const auto sharedBefore = Permissions(root / L"shared.txt");

    LocalAllocation<PSID> sid;
    HANDLE rawToken = nullptr;
    if (!ConvertStringSidToSidW(L"S-1-5-21-101-202-303-4040", sid.address()) ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &rawToken))
    {
        return 1;
    }
    UniqueHandle token(rawToken);
    std::vector<BYTE> user;
    LocalAllocation<LPWSTR> userSid;
    LocalAllocation<PSECURITY_DESCRIPTOR> protectedDescriptor;
    if (QueryTokenInformation(token.get(), TokenUser, user) != ERROR_SUCCESS ||
        !ConvertSidToStringSidW(
            reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid, userSid.address()))
    {
        return 1;
    }
    const std::wstring sddl = L"D:P(A;;FA;;;" + std::wstring(userSid.get()) + L")";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, protectedDescriptor.address(), nullptr) ||
        !SetFileSecurityW(protectedChild.c_str(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            protectedDescriptor.get()))
    {
        return 1;
    }
    const auto protectedBefore = Permissions(protectedChild);
    const auto rootLabel = Permissions(work, true);
    const auto childLabel = Permissions(child, true);
    const auto workBefore = Permissions(work);
    const auto childBefore = Permissions(child);
    const std::wstring account = L"S-1-5-21-101-202-303-4040";
    if (!CheckWorkspaceRevokeRetry(root / L"workspace-revoke", token.get(), sid.get(), account) ||
        !CheckWorkspaceRevokeRetry(
            root / L"workspace-interrupted", token.get(), sid.get(), account, true) ||
        !CheckWorkspaceProvisionRollback(root, token.get(), sid.get(), account) ||
        !CheckFailedRetryKeepsExistingGrant(root, token.get(), sid.get(), account) ||
        !CheckRollbackDeadline(root, token.get(), sid.get(), account) ||
        !CheckWorkspaceProvisionDuringCreation(root, token.get(), sid.get(), account) ||
        !CheckWorkspaceRevokeDuringMove(root, token.get(), sid.get(), account) ||
        !CheckWorkspaceRevokeAfterGrowth(root, token.get(), sid.get(), account))
    {
        return 1;
    }
    const auto pinned = OpenDirectory(work, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE);
    DWORD rollback = ERROR_SUCCESS;
    const DWORD provision = ApplyWorkspaceAccountGrant(
        pinned.get(), token.get(), sid.get(), [] { return DWORD {ERROR_SUCCESS}; }, rollback);
    std::ofstream(work / L"new.txt") << "new child";
    if (!Expect(provision == ERROR_SUCCESS &&
                    Permissions(child).find(account) != std::wstring::npos &&
                    Permissions(work / L"new.txt").find(account) != std::wstring::npos,
            L"The workspace grant did not reach existing and new children.") ||
        !Expect(Permissions(root / L"shared.txt") == sharedBefore &&
                    Permissions(protectedChild) == protectedBefore && !protectedBefore.empty(),
            L"Provisioning changed a hard link or protected child.") ||
        !Expect(Permissions(work, true) == rootLabel && Permissions(child, true) == childLabel,
            L"Provisioning changed filesystem integrity labels."))
    {
        return 1;
    }
    return Expect(RemoveWorkspaceAccountGrant(pinned.get(), sid.get()) == ERROR_SUCCESS &&
                      Permissions(work) == workBefore && Permissions(child) == childBefore &&
                      Permissions(work / L"new.txt").find(account) == std::wstring::npos &&
                      Permissions(protectedChild) == protectedBefore,
               L"Revoke did not restore the workspace ACLs.")
               ? 0
               : 1;
}
