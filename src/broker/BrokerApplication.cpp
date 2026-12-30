// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerApplication.h"

#include "BrokerAudit.h"
#include "BrokerCallerPolicy.h"
#include "BrokerLogonToken.h"
#include "BrokerPassword.h"
#include "BrokerWorkspaceAccess.h"
#include "Win32Support.h"

#include <Windows.h>
#include <array>
#include <cwchar>
#include <sddl.h>
#include <utility>

namespace launch_as::broker
{
namespace
{

constexpr std::size_t MaximumConcurrentSessions = 4;
constexpr std::size_t MaximumConcurrentSessionsPerAccount = 2;

using LocalString = LocalAllocation<PWSTR>;

[[nodiscard]] std::wstring AuditCallerSid(const BrokerCallerIdentity& caller)
{
    if (caller.userSid.empty() || !IsValidSid(const_cast<BYTE*>(caller.userSid.data())))
    {
        return L"unknown";
    }
    LocalString value;
    if (!ConvertSidToStringSidW(const_cast<BYTE*>(caller.userSid.data()), value.address()))
    {
        return L"unknown";
    }
    return value.get();
}

[[nodiscard]] std::wstring AuditProfileId(std::wstring_view fieldName, std::wstring_view profileId)
{
    const std::wstring_view value = IsValidProfileId(profileId) ? profileId : L"<invalid>";
    return std::wstring(fieldName) + L"=" + std::wstring(value);
}

void AuditRequest(BrokerAuditEvent event, WORD type, const BrokerRequest& request,
    const BrokerCallerIdentity& caller, DWORD result, DWORD processId = 0,
    std::wstring_view readScopePath = {})
{
    const std::vector<std::wstring> fields {
        L"requestId=" + request.requestId,
        L"operation=" + std::wstring(RequestOperationName(request.operation)),
        AuditProfileId(L"account", request.profileId),
        L"callerSid=" + AuditCallerSid(caller),
        L"callerSession=" + std::to_wstring(caller.sessionId),
        L"restrictAccess=" + std::wstring(request.restrictAccess ? L"true" : L"false"),
        L"lowIntegrity=" + std::wstring(request.lowIntegrity ? L"true" : L"false"),
        L"shareLogonSid=" + std::wstring(request.shareLogonSid ? L"true" : L"false"),
        L"allowCallerAccess=" + std::wstring(request.allowCallerAccess ? L"true" : L"false"),
        L"log=" + std::wstring(request.log ? L"true" : L"false"),
        L"allowContainerCreation=" +
            std::wstring(request.allowContainerCreation ? L"true" : L"false"),
        L"result=" + std::wstring(result == ERROR_SUCCESS ? L"allowed" : L"rejected"),
        L"processId=" + std::to_wstring(processId),
        L"win32Error=" + std::to_wstring(result),
        L"readScopePath=" + std::wstring(readScopePath),
    };
    static_cast<void>(WriteBrokerAuditEvent(type, event, fields));
}

void LogLaunchAction(std::wstring_view requestId, std::wstring_view account,
    std::wstring_view action, std::wstring_view path = {}, DWORD error = ERROR_SUCCESS)
{
    const std::array<std::wstring, 5> fields {
        L"requestId=" + std::wstring(requestId),
        L"account=" + std::wstring(account),
        L"action=" + std::wstring(action),
        L"path=" + std::wstring(path),
        L"win32Error=" + std::to_wstring(error)
    };
    static_cast<void>(WriteBrokerAuditEvent(
        error == ERROR_SUCCESS ? EVENTLOG_INFORMATION_TYPE : EVENTLOG_WARNING_TYPE,
        BrokerAuditEvent::LaunchDiagnostic,
        fields));
}

} // namespace

BrokerApplication::BrokerApplication(
    std::wstring_view enrollmentDirectory, std::vector<BYTE> authorizedCallerSid)
    : authorizedCallerSid_(std::move(authorizedCallerSid)), registration_(enrollmentDirectory)
{
}

const std::vector<BYTE>& BrokerApplication::authorizedCallerSid() const noexcept
{
    return authorizedCallerSid_;
}

void BrokerApplication::ScopeLog::Join(std::wstring_view requestId)
{
    std::lock_guard lock(mutex);
    lastRequest = requestId;
    requests.emplace(requestId);
}

void BrokerApplication::ScopeLog::Leave(std::wstring_view requestId)
{
    std::lock_guard lock(mutex);
    requests.erase(std::wstring(requestId));
}

void BrokerApplication::ScopeLog::Record(
    std::wstring_view account, std::wstring_view action, std::wstring_view path, DWORD error)
{
    std::lock_guard lock(mutex);
    for (const auto& requestId : requests)
    {
        LogLaunchAction(requestId, account, action, path, error);
    }
    if (requests.empty() && !lastRequest.empty())
    {
        // Keep Event Log tracing after the final logging client leaves an otherwise live scope.
        LogLaunchAction(lastRequest, account, action, path, error);
    }
}

bool BrokerApplication::TryReserveSession(
    const BrokerRequest& request, const std::vector<BYTE>& sid, BrokerReadScope*& readScope)
{
    const auto& accountName = request.profileId;
    std::lock_guard lock(sessionMutex_);
    if (sessionCount_ >= MaximumConcurrentSessions)
    {
        return false;
    }
    const auto existing = sessionsByAccount_.find(sid);
    if (existing != sessionsByAccount_.end() &&
        (existing->second.count >= MaximumConcurrentSessionsPerAccount ||
            (existing->second.readScope != nullptr) != request.restrictAccess ||
            // Same-account processes can control each other. A restricted session could
            // otherwise reach the caller through one that is not.
            (request.allowCallerAccess && existing->second.callerRestricted != 0) ||
            (request.RestrictsCallerObjects() && existing->second.callerExposed != 0)))
    {
        return false;
    }
    auto& sessions = sessionsByAccount_[sid];
    if (request.restrictAccess && !sessions.readScope)
    {
        sessions.readScope = std::make_unique<BrokerReadScope>();
    }
    // A failed restoration retains the scope and blocks reuse until restoration succeeds.
    if (sessions.count == 0 && sessions.readScope && sessions.readScope->Restore() != ERROR_SUCCESS)
    {
        return false;
    }
    if (sessions.readScope)
    {
        if (sessions.count == 0)
        {
            sessions.log = std::make_shared<ScopeLog>();
        }
        if (request.log)
        {
            sessions.log->Join(request.requestId);
        }
        sessions.readScope->SetObserver(
            [log = sessions.log, account = accountName](
                std::wstring_view action, std::wstring_view path, DWORD error)
            { log->Record(account, action, path, error); });
    }
    readScope = sessions.readScope.get();
    ++sessions.count;
    sessions.callerRestricted += request.RestrictsCallerObjects() ? 1 : 0;
    sessions.callerExposed += request.allowCallerAccess ? 1 : 0;
    ++sessionCount_;
    return true;
}

DWORD BrokerApplication::ReleaseSession(const BrokerRequest& request, const BrokerSession& session)
{
    std::lock_guard lock(sessionMutex_);
    const auto existing = sessionsByAccount_.find(session.accountSid);
    if (existing == sessionsByAccount_.end() || existing->second.count == 0)
    {
        return ERROR_SUCCESS;
    }
    --existing->second.count;
    existing->second.callerRestricted -= request.RestrictsCallerObjects() ? 1 : 0;
    existing->second.callerExposed -= request.allowCallerAccess ? 1 : 0;
    --sessionCount_;
    if (existing->second.count == 0)
    {
        if (existing->second.readScope)
        {
            const DWORD error = existing->second.readScope->Restore();
            if (error != ERROR_SUCCESS)
            {
                existing->second.log->Leave(request.requestId);
                return error;
            }
        }
        sessionsByAccount_.erase(existing);
    }
    else if (existing->second.log)
    {
        existing->second.log->Leave(request.requestId);
    }
    return ERROR_SUCCESS;
}

bool BrokerApplication::HasActiveSession(const std::vector<BYTE>& sid)
{
    std::lock_guard lock(sessionMutex_);
    return sessionsByAccount_.contains(sid);
}

DWORD BrokerApplication::ConfigureWorkspace(const BrokerRequest& request, bool elevated,
    std::vector<std::wstring>& lines, std::unique_lock<std::mutex>& launchLock)
{
    const bool provision = request.operation == RequestOperation::WorkspaceProvision;
    if (!elevated)
    {
        return ERROR_ELEVATION_REQUIRED;
    }
    std::vector<BYTE> sid;
    DWORD error = registration_.GetEnrolledAccountSid(request.profileId, sid);
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    if (workspaceChanges_.contains(sid))
    {
        return ERROR_BUSY;
    }
    if (HasActiveSession(sid))
    {
        lines.emplace_back(
            L"Close the managed account's active sessions before changing workspace access.");
        return ERROR_BUSY;
    }
    SecurePassword password;
    if (provision)
    {
        error = GenerateBrokerPassword(password);
        if (error == ERROR_SUCCESS)
        {
            error = registration_.ResetPassword(request.profileId, password);
        }
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    workspaceChanges_.insert(sid);
    const auto finish = [&](const std::vector<BYTE>* account)
    {
        launchLock.lock();
        workspaceChanges_.erase(*account);
    };
    const std::unique_ptr<const std::vector<BYTE>, decltype(finish)> operation(&sid, finish);
    launchLock.unlock();
    return provision ? ProvisionBrokerWorkspace(
                           sid.data(), request.profileId, password, request.workingDirectory, lines)
                     : RevokeBrokerWorkspace(sid.data(), request.workingDirectory, lines);
}

DWORD BrokerApplication::Configure(const BrokerRequest& request, const BrokerCallerIdentity& caller,
    std::vector<std::wstring>& accounts)
{
    const auto complete = [&](DWORD result)
    {
        AuditRequest(result == ERROR_SUCCESS ? BrokerAuditEvent::ConfigurationChanged
                                             : BrokerAuditEvent::ConfigurationRejected,
            result == ERROR_SUCCESS ? EVENTLOG_INFORMATION_TYPE : EVENTLOG_WARNING_TYPE,
            request,
            caller,
            result);
        return result;
    };
    if (!IsAuthorizedCaller(authorizedCallerSid_, caller.userSid))
    {
        return complete(ERROR_ACCESS_DENIED);
    }
    std::unique_lock launchLock(launchMutex_);
    if (request.operation == RequestOperation::WorkspaceProvision ||
        request.operation == RequestOperation::WorkspaceRevoke)
    {
        return complete(ConfigureWorkspace(request, caller.isElevated, accounts, launchLock));
    }
    if (request.operation == RequestOperation::List)
    {
        return complete(registration_.List(accounts));
    }
    if (!caller.isElevated)
    {
        return complete(ERROR_ELEVATION_REQUIRED);
    }
    if (request.operation == RequestOperation::Create)
    {
        return complete(registration_.Create(request.profileId));
    }
    if (request.operation == RequestOperation::TakeOver ||
        request.operation == RequestOperation::Forget ||
        request.operation == RequestOperation::Delete)
    {
        std::vector<BYTE> sid;
        const DWORD sidError = registration_.GetEnrolledAccountSid(request.profileId, sid);
        if (sidError == ERROR_SUCCESS && workspaceChanges_.contains(sid))
        {
            return complete(ERROR_BUSY);
        }
        if (request.operation == RequestOperation::TakeOver)
        {
            return complete(registration_.TakeOver(request.profileId, request.force));
        }
        if (request.operation == RequestOperation::Forget)
        {
            return complete(registration_.Forget(request.profileId));
        }
        return complete(
            HasActiveSession(sid) ? ERROR_BUSY : registration_.Delete(request.profileId));
    }
    return complete(ERROR_INVALID_PARAMETER);
}

DWORD BrokerApplication::Launch(
    const BrokerRequest& request, const BrokerCallerIdentity& caller, BrokerSession& session)
{
    BrokerChildProcess& child = session.child;
    BrokerReadScope* readScope = nullptr;
    std::wstring workspaceFailurePath;
    bool sessionReserved = false;
    std::unique_lock launchLock(launchMutex_, std::defer_lock);
    const auto complete = [&](DWORD result)
    {
        const std::wstring scopePath = result != ERROR_SUCCESS && readScope != nullptr
                                           ? readScope->failurePath()
                                           : workspaceFailurePath;
        if (result != ERROR_SUCCESS && sessionReserved)
        {
            if (readScope != nullptr)
            {
                session.workspaceAclError =
                    readScope->WorkspaceAclDiagnostic(result, request.profileId);
            }
            if (request.appContainer.enabled)
            {
                launchLock.unlock();
            }
            child.TerminateAndWaitForExitConfirmed();
            const DWORD leaseError = child.ReleaseAppContainerFilesystem();
            if (leaseError != ERROR_SUCCESS)
            {
                LogLaunchAction(request.requestId,
                    request.profileId,
                    leaseError == ERROR_IO_PENDING ? L"appcontainer.filesystem.cleanup.pending"
                                                   : L"appcontainer.filesystem.release.failed",
                    {},
                    leaseError);
            }
            const DWORD restoreError = ReleaseSession(request, session);
            if (restoreError != ERROR_SUCCESS)
            {
                result = restoreError;
                session.workspaceAclError.clear();
            }
            sessionReserved = false;
        }
        if (request.log)
        {
            LogLaunchAction(request.requestId,
                request.profileId,
                result == ERROR_SUCCESS ? L"launch.started" : L"launch.failed",
                request.workingDirectory,
                result);
        }
        AuditRequest(result == ERROR_SUCCESS ? BrokerAuditEvent::LaunchAllowed
                                             : BrokerAuditEvent::LaunchRejected,
            result == ERROR_SUCCESS ? EVENTLOG_INFORMATION_TYPE : EVENTLOG_WARNING_TYPE,
            request,
            caller,
            result,
            child.processId(),
            scopePath);
        return result;
    };
    if ((request.operation != RequestOperation::ConsoleLaunch &&
            request.operation != RequestOperation::InteractiveLaunch) ||
        !IsAuthorizedCaller(authorizedCallerSid_, caller.userSid))
    {
        return complete(ERROR_ACCESS_DENIED);
    }
    if (request.arguments.empty())
    {
        return complete(ERROR_INVALID_PARAMETER);
    }
    launchLock.lock();
    const DWORD sidError =
        registration_.GetManagedAccountSid(request.profileId, session.accountSid);
    if (sidError != ERROR_SUCCESS)
    {
        return complete(sidError);
    }
    if (workspaceChanges_.contains(session.accountSid) ||
        !TryReserveSession(request, session.accountSid, readScope))
    {
        return complete(ERROR_BUSY);
    }
    sessionReserved = true;
    if (readScope != nullptr)
    {
        readScope->ClearFailurePath();
    }
    if (request.log)
    {
        LogLaunchAction(
            request.requestId, request.profileId, L"launch.begin", request.workingDirectory);
    }
    SecurePassword password;
    const DWORD passwordError = GenerateBrokerPassword(password);
    if (passwordError != ERROR_SUCCESS)
    {
        return complete(passwordError);
    }
    const DWORD resetError = registration_.ResetPassword(request.profileId, password);
    if (resetError != ERROR_SUCCESS)
    {
        password.Clear();
        return complete(resetError);
    }
    BrokerLogonToken token;
    const bool interactiveContainer =
        request.operation == RequestOperation::InteractiveLaunch && request.appContainer.enabled;
    const bool shareLogonSid = request.operation == RequestOperation::InteractiveLaunch &&
                               (interactiveContainer || request.shareLogonSid);
    const DWORD logonError = LogOnBrokerAccount(request.profileId,
        password,
        token,
        request.restrictAccess,
        shareLogonSid ? const_cast<BYTE*>(caller.logonSid.data()) : nullptr);
    password.Clear();
    if (logonError != ERROR_SUCCESS)
    {
        return complete(logonError);
    }
    std::vector<UniqueHandle> workspacePins;
    std::wstring checkedWorkspace;
    if (request.restrictAccess || request.appContainer.enabled)
    {
        const DWORD error = OpenBrokerWorkspace(token.get(),
            request.profileId,
            request.workingDirectory,
            workspacePins,
            checkedWorkspace);
        if (error != ERROR_SUCCESS)
        {
            return complete(error);
        }
    }
    const auto& launchDirectory =
        checkedWorkspace.empty() ? request.workingDirectory : checkedWorkspace;
    if (request.appContainer.enabled)
    {
        BrokerReadScope validation;
        const DWORD error = validation.ValidateWorkspace(token.get(), workspacePins, true);
        if (error != ERROR_SUCCESS)
        {
            workspaceFailurePath = validation.failurePath();
            session.workspaceAclError = validation.WorkspaceAclDiagnostic(error, request.profileId);
            return complete(error);
        }
    }
    const HANDLE authorizedWorkspace = workspacePins.empty() ? nullptr : workspacePins.back().get();
    if (request.log)
    {
        LogLaunchAction(request.requestId, request.profileId, L"launch.account_logged_on");
    }
    if (request.operation == RequestOperation::InteractiveLaunch)
    {
        InteractiveDesktopLeaseConnection lease;
        const DWORD launchError = LaunchBrokerInteractiveProcess(token.get(),
            request.profileId,
            request.arguments,
            launchDirectory,
            caller.sessionId,
            request.interactive.leasePipe,
            request.interactive.nonce,
            caller.logonSid,
            child,
            lease,
            request.lowIntegrity,
            readScope,
            request.appContainer,
            request.shareLogonSid,
            interactiveContainer ? &session.appContainerSid : nullptr,
            request.allowCallerAccess,
            authorizedWorkspace);
        if (launchError != ERROR_SUCCESS)
        {
            return complete(launchError);
        }
        const DWORD resumeError = child.Resume();
        if (resumeError != ERROR_SUCCESS)
        {
            child.TerminateAndWaitForExitConfirmed();
            return complete(resumeError);
        }
        session.desktopLease = std::move(lease);
        return complete(ERROR_SUCCESS);
    }
    std::vector<std::wstring> conhostArguments {
        L"--internal-pseudoconsole-host",
    };
    if (request.console.inheritCursor)
    {
        conhostArguments.emplace_back(L"--inherit-cursor");
    }
    if (request.appContainer.enabled)
    {
        conhostArguments.emplace_back(L"--appcontainer-experimental");
        for (const auto& capability : request.appContainer.capabilities)
        {
            conhostArguments.insert(
                conhostArguments.end(), {L"--appcontainer-capability", capability});
        }
    }
    if (request.allowContainerCreation)
    {
        conhostArguments.emplace_back(L"--allow-container-creation");
    }
    conhostArguments.insert(conhostArguments.end(),
        {L"--pipe-in",
            request.console.pipeIn,
            L"--pipe-out",
            request.console.pipeOut,
            L"--pipe-resize",
            request.console.pipeResize,
            L"--"});
    conhostArguments.insert(
        conhostArguments.end(), request.arguments.begin(), request.arguments.end());
    std::wstring preparationContext;
    const DWORD launchError = LaunchBrokerConsoleHost(token.get(),
        request.profileId,
        conhostArguments,
        launchDirectory,
        child,
        request.lowIntegrity,
        readScope,
        request.appContainer,
        &preparationContext,
        authorizedWorkspace);
    if (launchError != ERROR_SUCCESS)
    {
        if (request.appContainer.enabled && !preparationContext.empty())
        {
            LogLaunchAction(request.requestId,
                request.profileId,
                L"appcontainer.prepare.failed",
                preparationContext,
                launchError);
        }
        return complete(launchError);
    }
    const DWORD validationError = ValidateChildLogonSid(child.process(), caller.logonSid);
    if (validationError != ERROR_SUCCESS)
    {
        child.TerminateAndWaitForExitConfirmed();
        return complete(validationError);
    }
    const DWORD resumeError = child.Resume();
    if (resumeError != ERROR_SUCCESS)
    {
        child.TerminateAndWaitForExitConfirmed();
    }
    return complete(resumeError);
}

DWORD BrokerApplication::FinishSession(
    const BrokerRequest& request, BrokerSession& session, bool processTreeExited)
{
    if (!processTreeExited)
    {
        const std::array<std::wstring, 4> fields {
            L"operation=launch",
            AuditProfileId(L"profileId", request.profileId),
            L"reason=process_tree_not_confirmed",
            L"win32Error=" + std::to_wstring(ERROR_BUSY),
        };
        static_cast<void>(WriteBrokerAuditEvent(
            EVENTLOG_ERROR_TYPE, BrokerAuditEvent::SessionTeardownFailed, fields));
        return ERROR_BUSY;
    }
    DWORD leaseError = session.child.ReleaseAppContainerFilesystem();
    // Shared-SID launches already have desktop/directory access and take no lease.
    if (request.operation == RequestOperation::InteractiveLaunch && !request.appContainer.enabled &&
        !request.shareLogonSid)
    {
        leaseError = ReleaseInteractiveDesktopLease(session.desktopLease);
    }
    const DWORD restoreError = ReleaseSession(request, session);
    if (restoreError != ERROR_SUCCESS)
    {
        leaseError = restoreError;
    }
    if (request.log)
    {
        LogLaunchAction(request.requestId, request.profileId, L"session.closed", {}, leaseError);
    }
    if (leaseError != ERROR_SUCCESS && leaseError != ERROR_IO_PENDING)
    {
        const std::array<std::wstring, 4> fields {
            L"operation=launch",
            AuditProfileId(L"profileId", request.profileId),
            L"reason=lease_release_failed",
            L"win32Error=" + std::to_wstring(leaseError),
        };
        static_cast<void>(WriteBrokerAuditEvent(
            EVENTLOG_ERROR_TYPE, BrokerAuditEvent::SessionTeardownFailed, fields));
    }
    return leaseError;
}

} // namespace launch_as::broker
