// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "BrokerPassword.h"
#include "Win32Support.h"

#include <Windows.h>
#include <functional>
#include <string_view>
#include <vector>

namespace launch_as::broker
{

class BrokerLogonToken final
{
  public:
    BrokerLogonToken() = default;
    ~BrokerLogonToken();

    BrokerLogonToken(const BrokerLogonToken&) = delete;
    BrokerLogonToken& operator=(const BrokerLogonToken&) = delete;

    [[nodiscard]] HANDLE get() const noexcept;
    [[nodiscard]] explicit operator bool() const noexcept;
    void Reset(HANDLE token = nullptr) noexcept;

  private:
    HANDLE token_ = nullptr;
};

// Runs action with TCB enabled on a private copy of the process token, then reverts. Call only
// without an existing thread identity; the process token's TCB privilege stays disabled.
[[nodiscard]] DWORD RunWithThreadTcbPrivilege(const std::function<DWORD()>& action);

[[nodiscard]] DWORD GetBrokerAccountSid(std::wstring_view accountName, std::vector<BYTE>& sid);
// sharedLogonSid, when set, becomes the token's logon SID instead of a new one. The launch must
// then use an AppContainer or TokenRestriction::CallerObjects unless the caller opted out.
[[nodiscard]] DWORD LogOnBrokerAccount(std::wstring_view accountName,
    const SecurePassword& password, BrokerLogonToken& token, bool restrictAccess = false,
    PSID sharedLogonSid = nullptr);
enum class TokenRestriction
{
    None,
    // Write-restricted token for --restrict-access.
    FileAccess,
    // Keeps a shared caller logon SID enabled for theming, but omits it from the restricting
    // SIDs. Objects that admit the child only through that SID then deny every access.
    CallerObjects
};

[[nodiscard]] DWORD CreateBrokerLaunchToken(
    HANDLE token, TokenRestriction restriction, bool lowIntegrity, UniqueHandle& launchToken);
// Fails unless the token has restricting SIDs and none of them is logonSid.
[[nodiscard]] DWORD ValidateCallerObjectRestriction(HANDLE token, PSID logonSid);

} // namespace launch_as::broker
