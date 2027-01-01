// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "BrokerWorkspaceGrant.h"

#include <string>
#include <vector>

namespace launch_as::broker
{

struct WorkspaceGrantRecord
{
    FILE_ID_INFO identity {};
    FILE_ID_DESCRIPTOR openId {};
    std::wstring path;
    std::wstring volume;
    std::wstring recordPath;
    WorkspaceGrantOwnership ownership;
    bool revoking = false;
};

[[nodiscard]] bool SameWorkspaceIdentity(const FILE_ID_INFO& left, const FILE_ID_INFO& right);
[[nodiscard]] DWORD IdentifyWorkspace(HANDLE root, WorkspaceGrantRecord& record);
[[nodiscard]] DWORD LoadWorkspaceGrants(PSID sid, std::vector<WorkspaceGrantRecord>& records);
[[nodiscard]] DWORD StoreWorkspaceGrant(PSID sid, WorkspaceGrantRecord& record);
[[nodiscard]] DWORD DeleteWorkspaceGrant(const WorkspaceGrantRecord& record);
[[nodiscard]] DWORD OpenRecordedWorkspace(const WorkspaceGrantRecord& record, UniqueHandle& root);

} // namespace launch_as::broker
