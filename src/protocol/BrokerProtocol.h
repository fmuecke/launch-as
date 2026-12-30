// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "AppContainerOptions.h"

#include <Windows.h>
#include <array>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace launch_as::broker
{

#ifdef LAUNCH_AS_TEST_CONTROL_PIPE
inline constexpr std::wstring_view ControlPipeName = L"\\\\.\\pipe\\launch-as-broker-test.v1";
#else
inline constexpr std::wstring_view ControlPipeName = L"\\\\.\\pipe\\launch-as-broker.v1";
#endif
inline constexpr std::size_t MaximumMessageBytes = 64 * 1024;
inline constexpr std::size_t MaximumArguments = 64;

[[nodiscard]] bool IsInteractiveLeasePipeName(std::wstring_view value) noexcept;
// Reads or writes one complete message on a message-mode pipe.
[[nodiscard]] DWORD ReadPipeMessage(HANDLE pipe, std::string& message);
[[nodiscard]] DWORD WritePipeMessage(HANDLE pipe, std::string_view message);

struct ConsoleRequest
{
    std::wstring pipeIn;
    std::wstring pipeOut;
    std::wstring pipeResize;
    bool inheritCursor = false;
};

struct InteractiveLaunchRequest
{
    std::wstring leasePipe;
    std::wstring nonce;
};

enum class RequestOperation
{
    ConsoleLaunch,
    InteractiveLaunch,
    Create,
    TakeOver,
    List,
    Forget,
    Delete,
    WorkspaceProvision,
    WorkspaceRevoke
};

[[nodiscard]] std::wstring_view RequestOperationName(RequestOperation operation) noexcept;
[[nodiscard]] bool IsManagementOperation(RequestOperation operation) noexcept;
[[nodiscard]] bool IsValidProfileId(std::wstring_view value) noexcept;
[[nodiscard]] std::string_view RequestOperationSuccessReason(RequestOperation operation) noexcept;
[[nodiscard]] std::string_view RequestOperationFailureReason(RequestOperation operation) noexcept;
void AppendJsonString(std::string& output, std::wstring_view value);

struct BrokerRequest
{
    RequestOperation operation = RequestOperation::ConsoleLaunch;
    std::wstring requestId;
    std::wstring profileId;
    bool force = false;
    bool restrictAccess = false;
    bool lowIntegrity = false;
    bool log = false;
    // Console only: let container processes started by the target use its window station.
    bool allowContainerCreation = false;
    // Interactive only: explicitly allow sharing the authenticated caller's logon SID.
    bool shareLogonSid = false;
    // With shareLogonSid only: skip the restricting SIDs that protect the caller's objects.
    bool allowCallerAccess = false;
    AppContainerOptions appContainer;
    std::vector<std::wstring> arguments;
    std::wstring workingDirectory;
    ConsoleRequest console;
    InteractiveLaunchRequest interactive;

    [[nodiscard]] bool RestrictsCallerObjects() const noexcept
    {
        return shareLogonSid && !appContainer.enabled && !allowCallerAccess;
    }
};

enum class InteractiveLeaseOperation
{
    Acquire,
    Release
};

struct InteractiveLeaseRequest
{
    InteractiveLeaseOperation operation = InteractiveLeaseOperation::Acquire;
    std::wstring nonce;
    std::wstring childLogonSid;
};

enum class ParseResult
{
    Success,
    InvalidRequest
};

[[nodiscard]] ParseResult ParseBrokerRequest(std::string_view message, BrokerRequest& request);
[[nodiscard]] std::string BuildInteractiveLeaseAcquireRequest(
    std::wstring_view nonce, std::wstring_view childLogonSid);
[[nodiscard]] std::string BuildInteractiveLeaseReleaseRequest(std::wstring_view nonce);
[[nodiscard]] bool ParseInteractiveLeaseRequest(
    std::string_view message, std::wstring_view expectedNonce, InteractiveLeaseRequest& request);
[[nodiscard]] std::string BuildInteractiveLeaseResponse(
    InteractiveLeaseOperation operation, std::wstring_view nonce, DWORD win32Error);
[[nodiscard]] bool ParseInteractiveLeaseResponse(std::string_view response,
    InteractiveLeaseOperation expectedOperation, std::wstring_view expectedNonce,
    DWORD& win32Error);
// The broker accepts force only with TakeOver.
[[nodiscard]] std::string BuildManagementRequest(RequestOperation operation,
    std::wstring_view requestId, std::wstring_view profileId, bool force = false,
    std::wstring_view workspace = {});
[[nodiscard]] bool BuildConsoleLaunchRequest(std::wstring_view requestId,
    std::wstring_view profileId, std::span<const std::wstring> arguments,
    std::wstring_view workingDirectory, std::wstring_view pipeIn, std::wstring_view pipeOut,
    std::wstring_view pipeResize, bool inheritCursor, std::string& request,
    bool restrictAccess = false, bool lowIntegrity = false, bool log = false,
    const AppContainerOptions& appContainer = {}, bool allowContainerCreation = false);
[[nodiscard]] bool BuildInteractiveLaunchRequest(std::wstring_view requestId,
    std::wstring_view profileId, std::span<const std::wstring> arguments,
    std::wstring_view workingDirectory, std::wstring_view leasePipe, std::wstring_view nonce,
    std::string& request, bool restrictAccess = false, bool lowIntegrity = false, bool log = false,
    const AppContainerOptions& appContainer = {}, bool shareLogonSid = false,
    bool allowCallerAccess = false);
[[nodiscard]] std::string BuildErrorResponse(std::wstring_view requestId,
    std::string_view reasonCode, DWORD win32Error, std::wstring_view detail = {});
[[nodiscard]] std::string BuildSuccessResponse(
    std::wstring_view requestId, std::string_view reasonCode);
[[nodiscard]] std::string BuildListResponse(
    std::wstring_view requestId, std::span<const std::wstring> accounts);
[[nodiscard]] bool ParseListResponse(
    std::string_view response, std::wstring_view requestId, std::vector<std::wstring>& accounts);
[[nodiscard]] bool ParseErrorResponse(std::string_view response, std::wstring_view requestId,
    DWORD& win32Error, std::wstring* reasonCode = nullptr);
[[nodiscard]] std::string BuildLaunchSuccessResponse(
    std::wstring_view requestId, DWORD processId, std::wstring_view appContainerSid = {});
[[nodiscard]] bool ParseLaunchSuccessResponse(std::string_view response,
    std::wstring_view requestId, DWORD& processId, std::wstring* appContainerSid = nullptr);
[[nodiscard]] bool ParseInteractiveCompletionResponse(
    std::string_view response, std::wstring_view requestId, bool* cleanupPending = nullptr);
[[nodiscard]] std::string BuildLaunchExitResponse(std::wstring_view requestId, DWORD exitCode,
    bool cleanupPending = false, DWORD cleanupError = ERROR_SUCCESS);
[[nodiscard]] bool ParseLaunchExitResponse(std::string_view response, std::wstring_view requestId,
    DWORD& exitCode, bool* cleanupPending = nullptr, DWORD* cleanupError = nullptr);
[[nodiscard]] std::string BuildLaunchHostFailureResponse(
    std::wstring_view requestId, DWORD hostExitCode, std::wstring_view diagnostics);
[[nodiscard]] bool ParseLaunchHostFailureResponse(std::string_view response,
    std::wstring_view requestId, DWORD& hostExitCode, std::wstring& diagnostics);

} // namespace launch_as::broker
