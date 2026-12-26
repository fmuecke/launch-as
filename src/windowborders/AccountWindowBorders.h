// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "Win32Support.h"

#include <Windows.h>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace launch_as
{

// True when token runs as account, contained or not.
[[nodiscard]] bool IsAccountToken(HANDLE token, PSID account);

// Resolves a local user account name to its SID; returns a Win32 error on failure.
[[nodiscard]] DWORD ResolveLocalUserSid(const std::wstring& username, std::vector<BYTE>& sid);

enum class WindowBordersAction
{
    Run,
    Start,
    Stop,
};

struct WindowBordersCommand
{
    WindowBordersAction action = WindowBordersAction::Run;
    std::wstring username;
};

// Parses `run --user <name>`, `start --user <name>` or `stop`; returns nothing otherwise.
[[nodiscard]] std::optional<WindowBordersCommand> ParseWindowBordersArguments(
    std::span<wchar_t*> arguments);

// Until destroyed, colours the borders of visible top-level windows whose process runs as
// account. A visual aid, not a security boundary: a process can reset its own window's
// border, and windows whose process the caller cannot inspect stay unchanged.
class AccountWindowBorders final
{
  public:
    explicit AccountWindowBorders(std::vector<BYTE> accountSid);
    ~AccountWindowBorders();

    AccountWindowBorders(const AccountWindowBorders&) = delete;
    AccountWindowBorders& operator=(const AccountWindowBorders&) = delete;

    [[nodiscard]] bool running() const noexcept { return thread_.joinable(); }

  private:
    void Run();

    std::vector<BYTE> accountSid_;
    UniqueHandle stop_;
    std::thread thread_;
};

} // namespace launch_as
