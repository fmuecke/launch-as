// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "BrokerCallerIdentity.h"
#include "BrokerProtocol.h"
#include "BrokerReadScope.h"
#include "BrokerRegistration.h"
#include "BrokerSession.h"

#include <Windows.h>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace launch_as::broker
{

class BrokerApplication final
{
  public:
    BrokerApplication(std::wstring_view enrollmentDirectory, std::vector<BYTE> authorizedCallerSid);

    BrokerApplication(const BrokerApplication&) = delete;
    BrokerApplication& operator=(const BrokerApplication&) = delete;

    [[nodiscard]] const std::vector<BYTE>& authorizedCallerSid() const noexcept;
    [[nodiscard]] DWORD Configure(const BrokerRequest& request, const BrokerCallerIdentity& caller,
        std::vector<std::wstring>& accounts);
    [[nodiscard]] DWORD Launch(
        const BrokerRequest& request, const BrokerCallerIdentity& caller, BrokerSession& session);
    [[nodiscard]] DWORD FinishSession(
        const BrokerRequest& request, BrokerSession& session, bool processTreeExited);

  private:
    // Request routing has the same lifetime as the account scope, independently of any client.
    struct ScopeLog
    {
        void Join(std::wstring_view requestId);
        void Leave(std::wstring_view requestId);
        void Record(std::wstring_view account, std::wstring_view action, std::wstring_view path,
            DWORD error);

        std::mutex mutex;
        std::set<std::wstring> requests;
        std::wstring lastRequest;
    };

    struct AccountSessions
    {
        std::size_t count = 0;
        // Shared-logon-SID sessions, by whether their token can reach caller objects.
        std::size_t callerRestricted = 0;
        std::size_t callerExposed = 0;
        std::unique_ptr<BrokerReadScope> readScope;
        std::shared_ptr<ScopeLog> log;
    };
    [[nodiscard]] bool TryReserveSession(
        const BrokerRequest& request, const std::vector<BYTE>& sid, BrokerReadScope*& readScope);
    [[nodiscard]] DWORD ReleaseSession(const BrokerRequest& request, const BrokerSession& session);
    [[nodiscard]] bool HasActiveSession(const std::vector<BYTE>& sid);
    [[nodiscard]] DWORD ConfigureWorkspace(const BrokerRequest& request, bool elevated,
        std::vector<std::wstring>& lines, std::unique_lock<std::mutex>& launchLock);

    std::vector<BYTE> authorizedCallerSid_;
    RegistrationService registration_;
    std::mutex launchMutex_;
    std::mutex sessionMutex_;
    // Access workspaceChanges_ under launchMutex_. Workspace operations release it while
    // editing the filesystem, but continue to exclude launches and account changes by SID.
    std::set<std::vector<BYTE>> workspaceChanges_;
    std::map<std::vector<BYTE>, AccountSessions> sessionsByAccount_;
    std::size_t sessionCount_ = 0;
};

} // namespace launch_as::broker
