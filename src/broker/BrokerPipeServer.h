// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "BrokerCallerIdentity.h"
#include "BrokerProtocol.h"
#include "BrokerSession.h"

#include <Windows.h>
#include <vector>

namespace launch_as::broker
{

using ConfigurationRequestHandler = DWORD (*)(void* context, const BrokerRequest& request,
    const BrokerCallerIdentity& caller, std::vector<std::wstring>& accounts);
using LaunchRequestHandler = DWORD (*)(void* context, const BrokerRequest& request,
    const BrokerCallerIdentity& caller, BrokerSession& session);
using SessionFinishedHandler = DWORD (*)(
    void* context, const BrokerRequest& request, BrokerSession& session, bool processTreeExited);

DWORD FinishBrokerSession(SessionFinishedHandler sessionFinishedHandler,
    void* sessionFinishedContext, const BrokerRequest& request, BrokerSession& session,
    bool sessionStarted, bool processTreeExited);

void ServeControlPipeRequest(HANDLE pipe, HANDLE stopEvent,
    ConfigurationRequestHandler configurationRequestHandler = nullptr,
    void* configurationContext = nullptr, LaunchRequestHandler launchRequestHandler = nullptr,
    void* launchContext = nullptr, SessionFinishedHandler sessionFinishedHandler = nullptr,
    void* sessionFinishedContext = nullptr);

} // namespace launch_as::broker
