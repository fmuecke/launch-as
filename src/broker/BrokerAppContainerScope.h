// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "AppContainerIdentity.h"
#include "AppContainerOptions.h"
#include "Win32Support.h"

#include <array>
#include <functional>
#include <set>
#include <vector>

namespace launch_as::broker
{

inline constexpr DWORD MaximumWorkspaceTreeObjects = 100'000;

using WorkspaceFileId = std::array<BYTE, sizeof(FILE_ID_128::Identifier)>;
inline constexpr DWORD WorkspaceRootGrant = 1;
inline constexpr DWORD WorkspaceContentsGrant = 2;
inline constexpr DWORD WorkspaceGrantMask = WorkspaceRootGrant | WorkspaceContentsGrant;

struct WorkspaceGrantOwnership
{
    DWORD rules = 0;
    std::set<WorkspaceFileId> existingChildren;
};

[[nodiscard]] DWORD ApplyWorkspaceAccountGrant(HANDLE root, HANDLE accountToken, PSID sid,
    const std::function<DWORD()>& verify, DWORD& rollbackError,
    const WorkspaceGrantOwnership* ownership = nullptr,
    const std::function<DWORD(const WorkspaceGrantOwnership&)>& recordGrant = {});
[[nodiscard]] DWORD RemoveWorkspaceAccountGrant(
    HANDLE root, PSID sid, const WorkspaceGrantOwnership* ownership = nullptr);

class AppContainerFilesystemLease final
{
  public:
    AppContainerFilesystemLease() = default;
    ~AppContainerFilesystemLease();
    AppContainerFilesystemLease(const AppContainerFilesystemLease&) = delete;
    AppContainerFilesystemLease& operator=(const AppContainerFilesystemLease&) = delete;

    // Lease Modify throughout a checked tree, or traversal on the pinned directory itself.
    [[nodiscard]] DWORD Acquire(
        HANDLE directory, const SECURITY_CAPABILITIES& security, bool tree = false);
    // ERROR_IO_PENDING means the broker will finish the remaining cleanup in the background.
    [[nodiscard]] DWORD Release() noexcept;
    // Retry one batch and return true if the walk can continue immediately.
    static bool RetryPendingCleanup() noexcept;
    [[nodiscard]] static bool HasPendingCleanup() noexcept;

  private:
    struct Grant;
    friend DWORD ApplyWorkspaceAccountGrant(HANDLE, HANDLE, PSID, const std::function<DWORD()>&,
        DWORD&, const WorkspaceGrantOwnership*,
        const std::function<DWORD(const WorkspaceGrantOwnership&)>&);
    friend DWORD RemoveWorkspaceAccountGrant(HANDLE, PSID, const WorkspaceGrantOwnership*);
    // The profile parent, profile and workspace.
    std::array<Grant*, 3> grants_ {};
    std::size_t grantCount_ = 0;
};

// Create the profile as the account and lease package access on the pinned directories.
// The broker propagates tree grants and removal with pinned, non-propagating ACL edits.
// Root and ancestor reparse points are rejected. Integrity labels are preserved.
[[nodiscard]] DWORD PrepareBrokerAppContainerScope(HANDLE token,
    const std::wstring& profileDirectory, const std::wstring& workspaceDirectory,
    HANDLE workspaceRoot, const AppContainerOptions& options, std::wstring& context,
    AppContainerIdentity& identity, AppContainerFilesystemLease& lease);

#ifdef LAUNCH_AS_TESTING
void SetAppContainerTreeLimitForTesting(DWORD maximumObjects) noexcept;
void SetAppContainerReleaseBatchesForTesting(DWORD batches) noexcept;
void SetAppContainerPreparationObserverForTesting(void (*observer)(void*), void* context) noexcept;
void SetAppContainerCleanupObserverForTesting(void (*observer)(void*), void* context) noexcept;
void SetWorkspacePropagationObserverForTesting(void (*observer)(void*), void* context) noexcept;
[[nodiscard]] DWORD PrepareBrokerAppContainerRootForTesting(HANDLE token,
    const std::wstring& directory, PSID sid, std::wstring& context,
    AppContainerFilesystemLease& lease);
#endif

} // namespace launch_as::broker
