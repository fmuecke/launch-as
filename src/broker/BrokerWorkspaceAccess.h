// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "BrokerPassword.h"
#include "Win32Support.h"

#include <string>
#include <string_view>
#include <vector>

namespace launch_as::broker
{

[[nodiscard]] DWORD OpenBrokerWorkspace(HANDLE token, std::wstring_view accountName,
    std::wstring_view path, std::vector<UniqueHandle>& pins, std::wstring& directory);
[[nodiscard]] DWORD ProvisionBrokerWorkspace(PSID account, std::wstring_view accountName,
    const SecurePassword& password, std::wstring_view path, std::vector<std::wstring>& lines);
[[nodiscard]] DWORD RevokeBrokerWorkspace(
    PSID account, std::wstring_view path, std::vector<std::wstring>& lines);

} // namespace launch_as::broker
