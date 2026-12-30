// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerPipeServer.h"

#include "BrokerProtocol.h"
#include "Win32Support.h"

#include <Windows.h>
#include <array>
#include <optional>
#include <string>
#include <vector>

namespace launch_as::broker
{
namespace
{

constexpr DWORD RequestTimeoutMilliseconds = 5'000;
constexpr DWORD ControlConnectionCloseTimeoutMilliseconds = 250;

[[nodiscard]] bool WaitForOperation(HANDLE pipe, HANDLE stopEvent, OVERLAPPED& overlapped,
    HANDLE operationEvent, DWORD& bytesTransferred)
{
    const std::array waitHandles {stopEvent, operationEvent};
    const DWORD wait = WaitForMultipleObjects(static_cast<DWORD>(waitHandles.size()),
        waitHandles.data(),
        FALSE,
        RequestTimeoutMilliseconds);
    if (wait != WAIT_OBJECT_0 + 1)
    {
        CancelIoEx(pipe, &overlapped);
        static_cast<void>(GetOverlappedResult(pipe, &overlapped, &bytesTransferred, TRUE));
        return false;
    }
    return GetOverlappedResult(pipe, &overlapped, &bytesTransferred, FALSE) != FALSE;
}

void BeginOverlappedOperation(OVERLAPPED& overlapped, HANDLE event)
{
    overlapped = {};
    overlapped.hEvent = event;
    ResetEvent(event);
}

[[nodiscard]] bool ReadRequest(HANDLE pipe, HANDLE stopEvent, std::string& message)
{
    std::vector<char> buffer(MaximumMessageBytes);
    UniqueHandle operationEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!operationEvent)
    {
        return false;
    }

    OVERLAPPED overlapped {};
    BeginOverlappedOperation(overlapped, operationEvent.get());
    DWORD bytesRead = 0;
    if (!ReadFile(pipe, buffer.data(), static_cast<DWORD>(buffer.size()), &bytesRead, &overlapped))
    {
        const DWORD readError = GetLastError();
        if (readError != ERROR_IO_PENDING ||
            !WaitForOperation(pipe, stopEvent, overlapped, operationEvent.get(), bytesRead))
        {
            return false;
        }
    }
    if (bytesRead == 0)
    {
        return false;
    }
    message.assign(buffer.data(), bytesRead);
    return true;
}

[[nodiscard]] bool WriteResponse(HANDLE pipe, HANDLE stopEvent, const std::string& response)
{
    UniqueHandle operationEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!operationEvent)
    {
        return false;
    }

    OVERLAPPED overlapped {};
    BeginOverlappedOperation(overlapped, operationEvent.get());
    DWORD bytesWritten = 0;
    if (!WriteFile(
            pipe, response.data(), static_cast<DWORD>(response.size()), &bytesWritten, &overlapped))
    {
        const DWORD writeError = GetLastError();
        if (writeError != ERROR_IO_PENDING ||
            !WaitForOperation(pipe, stopEvent, overlapped, operationEvent.get(), bytesWritten))
        {
            return false;
        }
    }
    return bytesWritten == response.size();
}

[[nodiscard]] bool WaitForBrokerChildExit(HANDLE pipe, HANDLE stopEvent, HANDLE childProcess)
{
    UniqueHandle operationEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!operationEvent)
    {
        return false;
    }
    OVERLAPPED overlapped {};
    BeginOverlappedOperation(overlapped, operationEvent.get());
    char ignored = '\0';
    DWORD bytesRead = 0;
    if (ReadFile(pipe, &ignored, 1, &bytesRead, &overlapped))
    {
        return false;
    }
    const DWORD readError = GetLastError();
    if (readError != ERROR_IO_PENDING)
    {
        return false;
    }
    const std::array waitHandles {stopEvent, childProcess, operationEvent.get()};
    const DWORD wait = WaitForMultipleObjects(
        static_cast<DWORD>(waitHandles.size()), waitHandles.data(), FALSE, INFINITE);
    CancelIoEx(pipe, &overlapped);
    static_cast<void>(GetOverlappedResult(pipe, &overlapped, &bytesRead, TRUE));
    return wait == WAIT_OBJECT_0 + 1;
}

[[nodiscard]] bool WaitForDetachedProcessTree(HANDLE stopEvent, const BrokerChildProcess& child)
{
    while (WaitForSingleObject(stopEvent, 0) == WAIT_TIMEOUT)
    {
        if (child.WaitForProcessTreeExit(50))
        {
            return true;
        }
    }
    return false;
}

void WaitForControlConnectionClose(HANDLE pipe, HANDLE stopEvent)
{
    UniqueHandle operationEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!operationEvent)
    {
        return;
    }
    OVERLAPPED overlapped {};
    BeginOverlappedOperation(overlapped, operationEvent.get());
    char ignored = '\0';
    DWORD bytesRead = 0;
    if (ReadFile(pipe, &ignored, 1, &bytesRead, &overlapped))
    {
        return;
    }
    const DWORD readError = GetLastError();
    if (readError != ERROR_IO_PENDING)
    {
        return;
    }
    const std::array waitHandles {stopEvent, operationEvent.get()};
    if (WaitForMultipleObjects(static_cast<DWORD>(waitHandles.size()),
            waitHandles.data(),
            FALSE,
            ControlConnectionCloseTimeoutMilliseconds) != WAIT_OBJECT_0 + 1)
    {
        CancelIoEx(pipe, &overlapped);
        static_cast<void>(GetOverlappedResult(pipe, &overlapped, &bytesRead, TRUE));
        return;
    }
    static_cast<void>(GetOverlappedResult(pipe, &overlapped, &bytesRead, FALSE));
}

[[nodiscard]] bool CaptureCallerIdentity(HANDLE pipe, BrokerCallerIdentity& identity)
{
    if (!ImpersonateNamedPipeClient(pipe))
    {
        return false;
    }

    HANDLE rawToken = nullptr;
    const BOOL openedToken = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &rawToken);
    const DWORD tokenError = openedToken ? ERROR_SUCCESS : GetLastError();
    const BOOL reverted = RevertToSelf();
    if (!reverted)
    {
        // Continuing this worker under the caller's token would make its cleanup run under an
        // untrusted identity. A process-wide fail-fast is safer than returning impersonated.
        RaiseFailFastException(nullptr, nullptr, 0);
        return false;
    }
    UniqueHandle token(rawToken);
    if (!openedToken)
    {
        return false;
    }

    std::vector<BYTE> tokenUser;
    if (tokenError != ERROR_SUCCESS ||
        QueryTokenInformation(token.get(), TokenUser, tokenUser) != ERROR_SUCCESS)
    {
        return false;
    }
    const auto* tokenUserInformation = reinterpret_cast<const TOKEN_USER*>(tokenUser.data());
    if (!IsValidSid(tokenUserInformation->User.Sid))
    {
        return false;
    }
    const DWORD callerSidBytes = GetLengthSid(tokenUserInformation->User.Sid);
    identity.userSid.resize(callerSidBytes);
    if (!CopySid(callerSidBytes, identity.userSid.data(), tokenUserInformation->User.Sid))
    {
        return false;
    }
    if (GetTokenLogonSid(token.get(), identity.logonSid) != ERROR_SUCCESS)
    {
        return false;
    }
    DWORD returnedBytes = 0;
    if (!GetTokenInformation(token.get(),
            TokenSessionId,
            &identity.sessionId,
            sizeof(identity.sessionId),
            &returnedBytes) ||
        returnedBytes != sizeof(identity.sessionId))
    {
        return false;
    }
    TOKEN_ELEVATION elevation {};
    if (!GetTokenInformation(
            token.get(), TokenElevation, &elevation, sizeof(elevation), &returnedBytes) ||
        returnedBytes != sizeof(elevation))
    {
        return false;
    }
    identity.isElevated = elevation.TokenIsElevated != 0;

    ULONG clientProcessId = 0;
    if (!GetNamedPipeClientProcessId(pipe, &clientProcessId) || clientProcessId == 0)
    {
        return false;
    }
    UniqueHandle clientProcess(
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, clientProcessId));
    if (!clientProcess)
    {
        return false;
    }
    HANDLE rawClientToken = nullptr;
    if (!OpenProcessToken(clientProcess.get(), TOKEN_QUERY, &rawClientToken))
    {
        return false;
    }
    UniqueHandle clientToken(rawClientToken);

    std::vector<BYTE> clientTokenUser;
    if (QueryTokenInformation(clientToken.get(), TokenUser, clientTokenUser) != ERROR_SUCCESS)
    {
        return false;
    }

    const auto* client = reinterpret_cast<const TOKEN_USER*>(clientTokenUser.data());
    return IsValidSid(identity.userSid.data()) && IsValidSid(client->User.Sid) &&
           EqualSid(identity.userSid.data(), client->User.Sid) != FALSE;
}

} // namespace

DWORD FinishBrokerSession(SessionFinishedHandler sessionFinishedHandler,
    void* sessionFinishedContext, const BrokerRequest& request, BrokerSession& session,
    bool sessionStarted, bool processTreeExited)
{
    if (sessionStarted && sessionFinishedHandler != nullptr)
    {
        return sessionFinishedHandler(sessionFinishedContext, request, session, processTreeExited);
    }
    return ERROR_SUCCESS;
}

namespace
{
struct ConsoleExitResult
{
    explicit ConsoleExitResult(BrokerChildProcess& child)
    {
        if (!GetExitCodeProcess(child.process(), &hostExitCode))
        {
            queryError = GetLastError();
            return;
        }
        hasTargetResult = child.ReadPseudoConsoleHostResult(targetExitCode, diagnostics);
    }

    std::string Response(std::wstring_view requestId, DWORD finishError)
    {
        const bool cleanupPending = finishError == ERROR_IO_PENDING;
        if (hasTargetResult)
        {
            return BuildLaunchExitResponse(requestId, targetExitCode, cleanupPending, finishError);
        }
        if (finishError != ERROR_SUCCESS && !cleanupPending)
        {
            return BuildErrorResponse(requestId, "session_teardown_failed", finishError);
        }
        if (queryError != ERROR_SUCCESS)
        {
            return BuildErrorResponse(requestId, "exit_code_failed", queryError);
        }
        if (cleanupPending)
        {
            diagnostics += L"\nAppContainer filesystem cleanup continues in the broker.";
        }
        return BuildLaunchHostFailureResponse(requestId, hostExitCode, diagnostics);
    }

    DWORD queryError = ERROR_SUCCESS;
    DWORD hostExitCode = 0;
    DWORD targetExitCode = 0;
    bool hasTargetResult = false;
    std::wstring diagnostics;
};
} // namespace

void ServeControlPipeRequest(HANDLE pipe, HANDLE stopEvent,
    ConfigurationRequestHandler configurationRequestHandler, void* configurationContext,
    LaunchRequestHandler launchRequestHandler, void* launchContext,
    SessionFinishedHandler sessionFinishedHandler, void* sessionFinishedContext)
{
    std::string message;
    BrokerRequest request;
    BrokerCallerIdentity caller;
    BrokerSession session;
    BrokerChildProcess& child = session.child;
    std::string response;
    bool sessionStarted = false;
    if (!ReadRequest(pipe, stopEvent, message) || !CaptureCallerIdentity(pipe, caller))
    {
        response = BuildErrorResponse(L"", "caller_identity", ERROR_ACCESS_DENIED);
    }
    else if (ParseBrokerRequest(message, request) != ParseResult::Success)
    {
        response = BuildErrorResponse(L"", "invalid_request", ERROR_INVALID_DATA);
    }
    else if (IsManagementOperation(request.operation))
    {
        if (configurationRequestHandler == nullptr)
        {
            response = BuildErrorResponse(request.requestId, "not_configured", ERROR_NOT_READY);
        }
        else
        {
            std::vector<std::wstring> accounts;
            const DWORD configurationError =
                configurationRequestHandler(configurationContext, request, caller, accounts);
            if (configurationError != ERROR_SUCCESS)
            {
                response = BuildErrorResponse(request.requestId,
                    RequestOperationFailureReason(request.operation),
                    configurationError,
                    accounts.empty() ? std::wstring_view {} : std::wstring_view(accounts.front()));
            }
            else if (request.operation == RequestOperation::List)
            {
                response = BuildListResponse(request.requestId, accounts);
                if (response.size() > MaximumMessageBytes)
                {
                    response = BuildErrorResponse(request.requestId,
                        RequestOperationFailureReason(request.operation),
                        ERROR_MORE_DATA);
                }
            }
            else
            {
                response = BuildSuccessResponse(
                    request.requestId, RequestOperationSuccessReason(request.operation));
            }
        }
    }
    else
    {
        if (launchRequestHandler == nullptr)
        {
            response = BuildErrorResponse(request.requestId, "not_configured", ERROR_NOT_READY);
        }
        else
        {
            const DWORD launchError = launchRequestHandler(launchContext, request, caller, session);
            if (launchError == ERROR_SUCCESS && child)
            {
                sessionStarted = true;
                response = BuildLaunchSuccessResponse(
                    request.requestId, child.processId(), session.appContainerSid);
            }
            else
            {
                response = BuildErrorResponse(request.requestId,
                    !session.workspaceAclError.empty() ? "workspace_acl"
                    : launchError == ERROR_BUSY        ? "session_limit_reached"
                                                       : "launch_failed",
                    launchError == ERROR_SUCCESS ? ERROR_INVALID_DATA : launchError,
                    session.workspaceAclError);
            }
        }
    }
    bool waitForControlClose = false;
    bool interactiveTreeExited = false;
    std::optional<ConsoleExitResult> consoleExit;
    if (WriteResponse(pipe, stopEvent, response) && child)
    {
        if (request.operation == RequestOperation::InteractiveLaunch)
        {
            interactiveTreeExited = WaitForDetachedProcessTree(stopEvent, child);
        }
        else if (WaitForBrokerChildExit(pipe, stopEvent, child.process()))
        {
            consoleExit.emplace(child);
        }
    }
    if (!child.TerminateAndWaitForExit())
    {
        FinishBrokerSession(sessionFinishedHandler,
            sessionFinishedContext,
            request,
            session,
            sessionStarted,
            false);
        // Keep the Job, desktop lease, and session slot owned by this worker until
        // the complete tree is confirmed gone, including after a failed Job query.
        child.TerminateAndWaitForExitConfirmed();
    }
    const DWORD finishError = FinishBrokerSession(
        sessionFinishedHandler, sessionFinishedContext, request, session, sessionStarted, true);
    const bool cleanupPending = finishError == ERROR_IO_PENDING;
    const bool finished = finishError == ERROR_SUCCESS || cleanupPending;
    // Console callers can change workspace access as soon as the session is released.
    if (consoleExit)
    {
        waitForControlClose =
            WriteResponse(pipe, stopEvent, consoleExit->Response(request.requestId, finishError));
    }
    else if (interactiveTreeExited && (request.shareLogonSid || request.appContainer.enabled))
    {
        waitForControlClose = WriteResponse(pipe,
            stopEvent,
            finished
                ? BuildSuccessResponse(
                      request.requestId, cleanupPending ? "completed_cleanup_pending" : "completed")
                : BuildErrorResponse(request.requestId, "session_teardown_failed", finishError));
    }
    if (waitForControlClose)
    {
        WaitForControlConnectionClose(pipe, stopEvent);
    }
}

} // namespace launch_as::broker
