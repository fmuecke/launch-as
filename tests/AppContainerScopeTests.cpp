// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerAppContainerScope.h"
#include "FileSystemAccess.h"
#include "ScopeTestSupport.h"
#include "TestSupport.h"

#include <Aclapi.h>
#include <filesystem>
#include <fstream>
#include <sddl.h>
#include <thread>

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
    std::wstring_view package, bool interruptedProvision = false)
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
                    Permissions(oldChild).find(package) != std::wstring::npos,
                L"Could not recreate an interrupted workspace provision."))
        {
            return false;
        }
    }
    auto denyListing = OpenDirectory(blocked, FILE_LIST_DIRECTORY, FILE_SHARE_WRITE);
    const auto newChild = work / L"new.txt";
    auto createDuringRevoke = newChild;
    SetAppContainerCleanupObserverForTesting(
        [](void* context)
        {
            std::ofstream(*static_cast<std::filesystem::path*>(context)) << "created during revoke";
        },
        &createDuringRevoke);
    const DWORD first = RemoveWorkspaceAccountGrant(pinned.get(), sid);
    SetAppContainerCleanupObserverForTesting(nullptr, nullptr);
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
           Expect(!newAcl.empty() && newAcl.find(package) == std::wstring::npos,
               L"A file created during revoke inherited the workspace grant.") &&
           Expect(oldAcl.find(package) != std::wstring::npos && retry == ERROR_SUCCESS &&
                      Permissions(oldChild).find(package) == std::wstring::npos &&
                      Permissions(work).find(package) == std::wstring::npos,
               L"Retry did not finish removing inherited access after the root grant was removed.");
}

bool CheckWorkspaceProvisionRollback(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view package)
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
    SetAppContainerTreeLimitForTesting(2);
    const DWORD apply = ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback);
    SetAppContainerTreeLimitForTesting(MaximumWorkspaceTreeObjects);
    const DWORD revokeSource = RemoveWorkspaceAccountGrant(sourcePin.get(), sid);
    const auto restored = [&]
    {
        return Permissions(independent) == grantedBefore && Permissions(work) == workBefore &&
               Permissions(touched) == touchedBefore && Permissions(extra) == extraBefore;
    };
    if (!Expect(grantedBefore.find(package) != std::wstring::npos,
            L"The moved file did not keep its independent inherited grant.") ||
        !Expect(apply == ERROR_NOT_ENOUGH_QUOTA && rollback == ERROR_SUCCESS &&
                    revokeSource == ERROR_SUCCESS,
            L"The partial application did not roll back cleanly.") ||
        !Expect(
            restored(), L"Rollback changed an original grant or left an attempted grant behind."))
    {
        return false;
    }

    const auto blocked = work / L"z-blocked";
    std::filesystem::create_directory(blocked);
    auto denyListing = OpenDirectory(blocked, FILE_LIST_DIRECTORY, FILE_SHARE_WRITE);
    const DWORD failedApply =
        ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback);
    const bool pending = AppContainerFilesystemLease::HasPendingCleanup();
    const auto pendingAcl = Permissions(work);
    const DWORD pendingRevoke = RemoveWorkspaceAccountGrant(pinned.get(), sid);
    denyListing.reset();
    AppContainerFilesystemLease::RetryPendingCleanup();
    return Expect(failedApply == ERROR_SHARING_VIOLATION && rollback == ERROR_SHARING_VIOLATION &&
                      pending && pendingRevoke == ERROR_BUSY &&
                      pendingAcl.find(package) != std::wstring::npos,
               L"A failed workspace rollback did not retain its pending changes.") &&
           Expect(!AppContainerFilesystemLease::HasPendingCleanup() && restored(),
               L"Retry did not finish workspace rollback while preserving the original ACLs.");
}

bool CheckWorkspaceRevokeDuringMove(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view package)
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
                    Permissions(move.source).find(package) != std::wstring::npos,
            L"Could not grant access to the moved-file fixture."))
    {
        return false;
    }

    SetAppContainerCleanupObserverForTesting(
        [](void* context)
        {
            auto& operation = *static_cast<Move*>(context);
            std::filesystem::rename(operation.source, operation.destination, operation.result);
        },
        &move);
    const DWORD first = RemoveWorkspaceAccountGrant(pinned.get(), sid);
    SetAppContainerCleanupObserverForTesting(nullptr, nullptr);
    const DWORD provision = ApplyWorkspaceAccountGrant(pinned.get(), token, sid, verify, rollback);
    const DWORD retry = RemoveWorkspaceAccountGrant(pinned.get(), sid);
    const auto movedAcl = Permissions(move.destination);
    return Expect(!move.result && first == ERROR_RETRY && provision == ERROR_BUSY,
               L"The broker did not keep revocation pending when the tree changed.") &&
           Expect(retry == ERROR_SUCCESS && !movedAcl.empty() &&
                      movedAcl.find(package) == std::wstring::npos &&
                      Permissions(work).find(package) == std::wstring::npos,
               L"Retry did not finish revocation on the stable tree.");
}

bool CheckWorkspaceProvisionDuringCreation(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view package)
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
                    acl.find(package) != std::wstring::npos,
            L"Provisioning missed a file created after its first walk.") ||
        !Expect(revoke == ERROR_SUCCESS && Permissions(file).find(package) == std::wstring::npos,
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
    SetAppContainerTreeLimitForTesting(1);
    const DWORD failed = ApplyWorkspaceAccountGrant(
        pinned.get(), token, sid, [] { return DWORD {ERROR_SUCCESS}; }, rollback);
    SetWorkspacePropagationObserverForTesting(nullptr, nullptr);
    SetAppContainerTreeLimitForTesting(MaximumWorkspaceTreeObjects);
    return Expect(failed == ERROR_NOT_ENOUGH_QUOTA && rollback == ERROR_SUCCESS &&
                      Permissions(work).find(package) == std::wstring::npos &&
                      Permissions(overflow).find(package) == std::wstring::npos &&
                      Permissions(work / L"second.txt").find(package) == std::wstring::npos,
        L"A failed reconciliation did not roll back the root and descendant grants.");
}

bool CheckLeaseCleanupRetry(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view package)
{
    const auto work = root / L"lease-retry";
    const auto blocked = work / L"blocked";
    std::filesystem::create_directories(blocked);
    const auto child = blocked / L"child.txt";
    std::ofstream(child) << "leased file";
    AppContainerFilesystemLease lease;
    std::wstring context;
    if (!Expect(PrepareBrokerAppContainerRootForTesting(
                    token, work.native(), sid, context, lease) == ERROR_SUCCESS,
            L"Could not lease the retry fixture."))
    {
        return false;
    }
    auto denyListing = OpenDirectory(blocked, FILE_LIST_DIRECTORY, FILE_SHARE_WRITE);
    const DWORD release = lease.Release();
    denyListing.reset();
    const bool pending = AppContainerFilesystemLease::HasPendingCleanup();
    const auto before = Permissions(child);
    AppContainerFilesystemLease::RetryPendingCleanup();
    return Expect(release == ERROR_SHARING_VIOLATION && pending &&
                      before.find(package) != std::wstring::npos,
               L"The failed lease cleanup was not retained for retry.") &&
           Expect(!AppContainerFilesystemLease::HasPendingCleanup() &&
                      Permissions(child).find(package) == std::wstring::npos,
               L"Maintenance did not release a failed grant without another launch.");
}

bool CheckCleanupAfterGrowth(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view package)
{
    const auto work = root / L"growing-workspace";
    std::filesystem::create_directory(work);
    AppContainerFilesystemLease lease;
    std::wstring context;
    SetAppContainerTreeLimitForTesting(1);
    const DWORD acquire =
        PrepareBrokerAppContainerRootForTesting(token, work.native(), sid, context, lease);
    if (!Expect(acquire == ERROR_SUCCESS, L"Could not lease the growing workspace."))
    {
        SetAppContainerTreeLimitForTesting(MaximumWorkspaceTreeObjects);
        return false;
    }

    const auto first = work / L"first.txt";
    const auto visited = work / L"a-visited";
    std::filesystem::create_directory(visited);
    const auto moved = visited / L"moved.txt";
    auto deepest = std::filesystem::path(L"\\\\?\\" + work.native());
    for (unsigned depth = 0; depth < 130; ++depth)
    {
        deepest /= L"d";
        std::filesystem::create_directory(deepest);
    }
    const auto second = deepest / L"second.txt";
    const auto third = deepest / L"third.txt";
    std::ofstream(first) << "first child";
    std::ofstream(second) << "second child";
    std::ofstream(third) << "third child";
    const bool inherited = Permissions(first).find(package) != std::wstring::npos &&
                           Permissions(second).find(package) != std::wstring::npos;

    struct BatchPause
    {
        UniqueHandle started {CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        UniqueHandle resume {CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        DWORD wait = WAIT_FAILED;
    } pause;
    if (!Expect(pause.started && pause.resume, L"Could not create cleanup synchronization events."))
    {
        SetAppContainerTreeLimitForTesting(MaximumWorkspaceTreeObjects);
        return false;
    }
    const auto other = root / L"unrelated-workspace";
    std::filesystem::create_directory(other);
    DWORD release = ERROR_GEN_FAILURE;
    std::thread cleanup(
        [&]
        {
            SetAppContainerReleaseBatchesForTesting(1);
            SetAppContainerCleanupObserverForTesting(
                [](void* context)
                {
                    auto& batch = *static_cast<BatchPause*>(context);
                    SetAppContainerCleanupObserverForTesting(nullptr, nullptr);
                    SetEvent(batch.started.get());
                    batch.wait = WaitForSingleObject(batch.resume.get(), 5000);
                },
                &pause);
            release = lease.Release();
        });
    const bool paused = WaitForSingleObject(pause.started.get(), 5000) == WAIT_OBJECT_0;
    std::error_code moveError;
    if (paused)
    {
        std::filesystem::rename(second, moved, moveError);
    }
    const auto movedBefore = Permissions(moved);
    AppContainerFilesystemLease unrelated;
    const DWORD takeUnrelated = paused ? PrepareBrokerAppContainerRootForTesting(
                                             token, other.native(), sid, context, unrelated)
                                       : ERROR_TIMEOUT;
    SetEvent(pause.resume.get());
    cleanup.join();
    SetAppContainerTreeLimitForTesting(MaximumWorkspaceTreeObjects);
    const bool deferred = AppContainerFilesystemLease::HasPendingCleanup();
    const auto rootAcl = Permissions(work);
    for (unsigned attempt = 0; attempt < 16 && AppContainerFilesystemLease::HasPendingCleanup();
        ++attempt)
    {
        AppContainerFilesystemLease::RetryPendingCleanup();
    }
    const auto deepAcl = Permissions(third);
    const auto movedAfter = Permissions(moved);
    return Expect(inherited, L"The new files did not inherit package access.") &&
           Expect(paused && takeUnrelated == ERROR_SUCCESS && pause.wait == WAIT_OBJECT_0 &&
                      unrelated.Release() == ERROR_SUCCESS,
               L"Cleanup blocked an unrelated lease between batches.") &&
           Expect(release == ERROR_IO_PENDING && deferred && !rootAcl.empty() &&
                      rootAcl.find(package) == std::wstring::npos,
               L"The final job did not stop inheritance and defer cleanup at the batch limit.") &&
           Expect(!moveError && movedBefore.find(package) != std::wstring::npos &&
                      !movedAfter.empty() && movedAfter.find(package) == std::wstring::npos,
               L"Cleanup missed a grant moved into an already visited directory.") &&
           Expect(!AppContainerFilesystemLease::HasPendingCleanup() &&
                      Permissions(first).find(package) == std::wstring::npos && !deepAcl.empty() &&
                      deepAcl.find(package) == std::wstring::npos,
               L"Cleanup left package access beyond the setup depth or object limit.");
}

bool CheckReleaseDuringPreparation(
    const std::filesystem::path& root, HANDLE token, PSID sid, std::wstring_view package)
{
    const auto work = root / L"release-during-preparation";
    const auto other = root / L"paused-preparation";
    std::filesystem::create_directory(work);
    std::filesystem::create_directory(other);
    AppContainerFilesystemLease lease;
    std::wstring context;
    if (!Expect(PrepareBrokerAppContainerRootForTesting(
                    token, work.native(), sid, context, lease) == ERROR_SUCCESS,
            L"Could not lease the workspace for the contention check."))
    {
        return false;
    }
    struct PreparationPause
    {
        UniqueHandle started {CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        UniqueHandle resume {CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    } pause;
    UniqueHandle released(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!Expect(pause.started && pause.resume && released,
            L"Could not create preparation synchronization events."))
    {
        return false;
    }
    AppContainerFilesystemLease unrelated;
    DWORD prepare = ERROR_GEN_FAILURE;
    std::thread preparation(
        [&]
        {
            SetAppContainerPreparationObserverForTesting(
                [](void* context)
                {
                    auto& state = *static_cast<PreparationPause*>(context);
                    SetEvent(state.started.get());
                    WaitForSingleObject(state.resume.get(), 5000);
                },
                &pause);
            std::wstring preparationContext;
            prepare = PrepareBrokerAppContainerRootForTesting(
                token, other.native(), sid, preparationContext, unrelated);
        });
    const bool paused = WaitForSingleObject(pause.started.get(), 5000) == WAIT_OBJECT_0;
    DWORD release = ERROR_GEN_FAILURE;
    std::thread teardown(
        [&]
        {
            release = lease.Release();
            SetEvent(released.get());
        });
    const bool returnedDuringPreparation =
        WaitForSingleObject(released.get(), 1000) == WAIT_OBJECT_0;
    SetEvent(pause.resume.get());
    teardown.join();
    preparation.join();
    const bool queued = AppContainerFilesystemLease::HasPendingCleanup();
    for (unsigned attempt = 0; attempt < 4 && AppContainerFilesystemLease::HasPendingCleanup();
        ++attempt)
    {
        AppContainerFilesystemLease::RetryPendingCleanup();
    }
    return Expect(paused && returnedDuringPreparation && release == ERROR_IO_PENDING && queued,
               L"Unrelated preparation blocked teardown instead of deferring cleanup.") &&
           Expect(prepare == ERROR_SUCCESS && unrelated.Release() == ERROR_SUCCESS &&
                      !AppContainerFilesystemLease::HasPendingCleanup() &&
                      Permissions(work).find(package) == std::wstring::npos,
               L"Cleanup did not finish after the ACL lock became available.");
}

bool CheckTraverseLease(const std::filesystem::path& root, PSID sid, std::wstring_view package,
    std::wstring_view userSid)
{
    const auto parent = root / L"profile-parent";
    const auto profile = parent / L"profile";
    const auto deniedAncestor = root / L"denied-ancestor";
    const auto deniedParent = deniedAncestor / L"profile-parent";
    std::filesystem::create_directories(profile);
    std::filesystem::create_directories(deniedParent);

    const auto pin = [](const std::filesystem::path& path)
    {
        return UniqueHandle(CreateFileW(path.c_str(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr));
    };
    const auto setDacl = [](const std::filesystem::path& path,
                             const std::wstring& sddl,
                             SECURITY_INFORMATION information)
    {
        LocalAllocation<PSECURITY_DESCRIPTOR> descriptor;
        PACL dacl = nullptr;
        BOOL present = FALSE, defaulted = FALSE;
        return ConvertStringSecurityDescriptorToSecurityDescriptorW(
                   sddl.c_str(), SDDL_REVISION_1, descriptor.address(), nullptr) &&
               GetSecurityDescriptorDacl(descriptor.get(), &present, &dacl, &defaulted) &&
               SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()),
                   SE_FILE_OBJECT,
                   information,
                   nullptr,
                   nullptr,
                   dacl,
                   nullptr) == ERROR_SUCCESS;
    };
    auto pinned = pin(parent);
    const auto parentBefore = Permissions(parent);
    const auto profileBefore = Permissions(profile);
    SECURITY_CAPABILITIES security {};
    security.AppContainerSid = sid;
    AppContainerFilesystemLease first;
    AppContainerFilesystemLease second;
    if (!Expect(pinned && !parentBefore.empty() && !profileBefore.empty() &&
                    first.Acquire(pinned.get(), security) == ERROR_SUCCESS,
            L"Could not take the initial profile-parent lease."))
    {
        return false;
    }
    const auto leased = Permissions(parent);
    if (!Expect(leased.find(package) != std::wstring::npos && Permissions(profile) == profileBefore,
            L"The traversal grant was absent or propagated to the profile.") ||
        !Expect(second.Acquire(pinned.get(), security) == ERROR_SUCCESS &&
                    Permissions(parent) == leased && first.Release() == ERROR_SUCCESS &&
                    Permissions(parent) == leased,
            L"Overlapping jobs did not share one grant through the first release.") ||
        !Expect(second.Release() == ERROR_SUCCESS && Permissions(parent) == parentBefore,
            L"The last release did not restore the parent DACL."))
    {
        return false;
    }
    if (!Expect(setDacl(parent, leased, DACL_SECURITY_INFORMATION),
            L"Could not provision the existing traversal grant fixture."))
    {
        return false;
    }
    const auto existing = Permissions(parent);
    if (!Expect(existing.find(package) != std::wstring::npos &&
                    first.Acquire(pinned.get(), security) == ERROR_SUCCESS &&
                    first.Release() == ERROR_SUCCESS && Permissions(parent) == existing,
            L"The lease changed or removed an existing grant."))
    {
        return false;
    }

    // Let Windows inherit a package traverse deny from the next ancestor.
    const std::wstring sddl = L"D:P(D;CIIO;0x20;;;" + std::wstring(package) + L")(A;OICI;FA;;;" +
                              std::wstring(userSid) + L")";
    if (!Expect(setDacl(deniedAncestor,
                    sddl,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION),
            L"Could not provision the inherited-deny fixture."))
    {
        return false;
    }
    const auto deniedBefore = Permissions(deniedParent);
    auto deniedPin = pin(deniedParent);
    if (!Expect(deniedPin && deniedBefore.find(L"(D;CIID;") != std::wstring::npos &&
                    deniedBefore.find(package) != std::wstring::npos,
            L"The denied fixture did not inherit the package deny."))
    {
        std::wcerr << L"Denied parent DACL: " << deniedBefore << L"\n";
        return false;
    }
    return Expect(first.Acquire(deniedPin.get(), security) == ERROR_ACCESS_DENIED &&
                      Permissions(deniedParent) == deniedBefore,
        L"The broker changed a parent with an inherited traversal deny.");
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
    std::ofstream(root / L"late.txt") << "moved in after preparation";
    std::ofstream(root / L"shared.txt") << "hard link outside the checked tree";
    if (!CreateHardLinkW((work / L"alias.txt").c_str(), (root / L"shared.txt").c_str(), nullptr))
    {
        return 1;
    }
    const auto sharedBefore = Permissions(root / L"shared.txt");

    LocalAllocation<PSID> sid;
    HANDLE rawToken = nullptr;
    if (!ConvertStringSidToSidW(L"S-1-15-2-101-202-303-404-505-606-707", sid.address()) ||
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
    std::wstring context;
    AppContainerFilesystemLease first, second;
    const auto prepare = [&](AppContainerFilesystemLease& lease)
    {
        return PrepareBrokerAppContainerRootForTesting(
            token.get(), work.native(), sid.get(), context, lease);
    };
    const std::wstring package = L"S-1-15-2-101-202-303-404-505-606-707";
    if (!CheckWorkspaceRevokeRetry(root / L"workspace-revoke", token.get(), sid.get(), package) ||
        !CheckWorkspaceRevokeRetry(
            root / L"workspace-interrupted", token.get(), sid.get(), package, true) ||
        !CheckWorkspaceProvisionRollback(root, token.get(), sid.get(), package) ||
        !CheckWorkspaceProvisionDuringCreation(root, token.get(), sid.get(), package) ||
        !CheckWorkspaceRevokeDuringMove(root, token.get(), sid.get(), package) ||
        !CheckLeaseCleanupRetry(root, token.get(), sid.get(), package) ||
        !CheckTraverseLease(root, sid.get(), package, userSid.get()) ||
        !CheckCleanupAfterGrowth(root, token.get(), sid.get(), package) ||
        !CheckReleaseDuringPreparation(root, token.get(), sid.get(), package))
    {
        return 1;
    }
    const DWORD preparationError = prepare(first);
    if (preparationError != ERROR_SUCCESS)
    {
        std::wcerr << L"Preparation error=" << preparationError << L", " << context << L"\n";
    }
    bool passed = Expect(preparationError == ERROR_SUCCESS, L"Root inheritance setup failed.");
    passed = Expect(Permissions(child).find(package) != std::wstring::npos &&
                        Permissions(root / L"shared.txt") == sharedBefore &&
                        Permissions(protectedChild) == protectedBefore && !protectedBefore.empty(),
                 L"Tree propagation failed or changed a hard link or protected child.") &&
             passed;
    passed = Expect(Permissions(work, true) == rootLabel && Permissions(child, true) == childLabel,
                 L"AppContainer setup changed filesystem integrity labels.") &&
             passed;

    std::filesystem::create_directories(work / L"new");
    std::ofstream(work / L"new" / L"inherited.txt") << "new child";
    passed =
        Expect(Permissions(work / L"new" / L"inherited.txt").find(package) != std::wstring::npos,
            L"New children did not inherit package access.") &&
        passed;

    const auto late = work / L"late.txt";
    std::filesystem::rename(root / L"late.txt", late);
    // Model an unprotected moved-in file explicitly. Elevated runners can leave this
    // fixture's retained DACL protected; protected children are checked separately above.
    LocalAllocation<PSECURITY_DESCRIPTOR> movedDescriptor;
    PACL movedDacl = nullptr;
    UniqueHandle moved(CreateFileW(late.c_str(),
        READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    if (!moved ||
        GetSecurityInfo(moved.get(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            nullptr,
            nullptr,
            &movedDacl,
            nullptr,
            movedDescriptor.address()) != ERROR_SUCCESS ||
        SetObjectDacl(moved.get(), movedDacl, 0) != ERROR_SUCCESS)
    {
        return 1;
    }
    moved.reset();
    const auto before = Permissions(late);
    passed = Expect(!before.empty() && !before.starts_with(L"D:P") &&
                        before.find(package) == std::wstring::npos,
                 L"The moved-in fixture must be unprotected and lack package access.") &&
             passed;
    const DWORD repeatError = prepare(second);
    const auto after = Permissions(late);
    if (repeatError != ERROR_SUCCESS)
    {
        std::wcerr << L"Repeated preparation error=" << repeatError << L", " << context << L"\n";
    }
    if (after.find(package) == std::wstring::npos)
    {
        std::wcerr << L"Moved-in DACL before: " << before << L"\nAfter: " << after << L"\nRoot: "
                   << Permissions(work) << L"\n";
    }
    passed = Expect(repeatError == ERROR_SUCCESS && after.find(package) != std::wstring::npos,
                 L"An existing root grant prevented propagation to a moved-in file.") &&
             passed;
    const auto propagated = Permissions(late);
    passed = Expect(first.Release() == ERROR_SUCCESS && Permissions(late) == propagated &&
                        Permissions(child).find(package) != std::wstring::npos &&
                        Permissions(work).find(package) != std::wstring::npos,
                 L"Releasing one job removed another job's tree grant.") &&
             passed;
    const std::wstring otherPackage = L"S-1-15-2-101-202-303-404-505-606-708";
    LocalAllocation<PSID> otherSid;
    if (!ConvertStringSidToSidW(otherPackage.c_str(), otherSid.address()) ||
        !Expect(PrepareBrokerAppContainerRootForTesting(
                    token.get(), work.native(), otherSid.get(), context, first) == ERROR_SUCCESS,
            L"Could not lease the same tree for a different package."))
    {
        return 1;
    }
    passed = Expect(second.Release() == ERROR_SUCCESS &&
                        Permissions(work).find(package) == std::wstring::npos &&
                        Permissions(child).find(package) == std::wstring::npos &&
                        Permissions(late).find(package) == std::wstring::npos &&
                        Permissions(work / L"new" / L"inherited.txt").find(package) ==
                            std::wstring::npos &&
                        Permissions(root / L"shared.txt").find(package) == std::wstring::npos &&
                        Permissions(protectedChild) == protectedBefore,
                 L"The last release left inherited access or changed another grant.") &&
             passed;
    passed = Expect(Permissions(child).find(otherPackage) != std::wstring::npos &&
                        first.Release() == ERROR_SUCCESS && Permissions(work) == workBefore &&
                        Permissions(child).find(otherPackage) == std::wstring::npos,
                 L"Different packages sharing the tree did not release independently.") &&
             passed;

    std::filesystem::rename(work, root / L"retired");
    std::filesystem::create_directories(work / L"replacement");
    std::ofstream(work / L"replacement" / L"child.txt") << "replacement";
    passed = Expect(prepare(first) == ERROR_SUCCESS &&
                        Permissions(work).find(package) != std::wstring::npos &&
                        Permissions(work / L"replacement" / L"child.txt").find(package) !=
                            std::wstring::npos,
                 L"A replacement root did not propagate access to existing descendants.") &&
             passed;
    passed = Expect(first.Release() == ERROR_SUCCESS &&
                        Permissions(work / L"replacement" / L"child.txt").find(package) ==
                            std::wstring::npos,
                 L"Replacement root cleanup left inherited access.") &&
             passed;
    return passed ? 0 : 1;
}
