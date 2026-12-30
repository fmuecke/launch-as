// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "AppContainerOptions.h"
#include "LaunchLog.h"
#include "TerminalEndpoints.h"
#include "Win32Support.h"

#include <Windows.h>
#include <span>
#include <string>
#include <string_view>

namespace launch_as
{

class BrokerControlConnection final
{
  public:
    BrokerControlConnection() = default;
    ~BrokerControlConnection();

    BrokerControlConnection(const BrokerControlConnection&) = delete;
    BrokerControlConnection& operator=(const BrokerControlConnection&) = delete;

    [[nodiscard]] HANDLE get() const noexcept;
    [[nodiscard]] std::wstring_view requestId() const noexcept;
    void SetRequestId(std::wstring value);
    void Reset(HANDLE pipe = nullptr) noexcept;
    [[nodiscard]] LaunchLog& log() noexcept { return log_; }

  private:
    UniqueHandle pipe_;
    std::wstring requestId_;
    LaunchLog log_;
};

[[nodiscard]] DWORD LaunchBrokerInteractive(std::wstring_view profileId,
    std::span<const std::wstring> arguments, std::wstring_view workspace,
    std::wstring_view leasePipe, std::wstring_view nonce, BrokerControlConnection& connection,
    DWORD& processId, bool restrictAccess = false, bool lowIntegrity = false, bool log = false,
    const AppContainerOptions& appContainer = {}, bool shareLogonSid = false,
    std::wstring* appContainerSid = nullptr, bool allowCallerAccess = false,
    std::wstring* workspaceError = nullptr);
// Requires a completion response from the broker after it finishes the shared-SID session.
[[nodiscard]] DWORD WaitForBrokerInteractiveExit(BrokerControlConnection& connection);
[[nodiscard]] DWORD LaunchBrokerConsole(std::wstring_view profileId,
    std::span<const std::wstring> arguments, std::wstring_view workspace,
    const TerminalPipeNames& pipes, bool inheritCursor, BrokerControlConnection& connection,
    DWORD& processId, bool restrictAccess = false, bool lowIntegrity = false, bool log = false,
    const AppContainerOptions& appContainer = {}, bool allowContainerCreation = false,
    std::wstring* workspaceError = nullptr);
[[nodiscard]] DWORD WaitForBrokerConsoleExit(
    BrokerControlConnection& connection, DWORD& exitCode, std::wstring& diagnostics);

} // namespace launch_as
