// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "Win32Support.h"

#include <array>
#include <functional>
#include <set>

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

// Grants Modify throughout a pinned workspace with non-propagating ACL edits. Protected ACLs,
// reparse points and multiply linked files are skipped. A failure is rolled back before returning,
// except for children repaired under an inheritable root grant that was already present. If
// rollbackError is set, RemoveWorkspaceAccountGrant must finish the cleanup.
[[nodiscard]] DWORD ApplyWorkspaceAccountGrant(HANDLE root, HANDLE accountToken, PSID sid,
    const std::function<DWORD()>& verify, DWORD& rollbackError,
    const WorkspaceGrantOwnership* ownership = nullptr,
    const std::function<DWORD(const WorkspaceGrantOwnership&)>& recordGrant = {});
// ERROR_RETRY means the tree changed during cleanup. Repeat the call to finish.
[[nodiscard]] DWORD RemoveWorkspaceAccountGrant(
    HANDLE root, PSID sid, const WorkspaceGrantOwnership* ownership = nullptr);

#ifdef LAUNCH_AS_TESTING
void SetWorkspaceTreeLimitForTesting(DWORD maximumObjects) noexcept;
void SetWorkspaceRollbackTimeForTesting(DWORD milliseconds) noexcept;
void SetWorkspaceCleanupObserverForTesting(void (*observer)(void*), void* context) noexcept;
void SetWorkspacePropagationObserverForTesting(void (*observer)(void*), void* context) noexcept;
#endif

} // namespace launch_as::broker
