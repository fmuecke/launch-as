// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerProtocol.h"
#include "TestSupport.h"
#include "Utf8.h"

#include <array>
#include <iostream>
#include <string>
#include <utility>

namespace
{

static_assert(!noexcept(launch_as::broker::ParseBrokerRequest(
    std::declval<std::string_view>(), std::declval<launch_as::broker::BrokerRequest&>())));

constexpr char ValidRequest[] = R"json({
  "version": 1,
  "requestId": "123e4567-e89b-12d3-a456-426614174000",
  "operation": "launch",
  "profileId": "LaunchAsUser",
  "mode": "console",
  "arguments": ["--resume", "caf\u00e9", "emoji \uD83D\uDE80"],
  "workingDirectory": "C:\\dev\\LaunchAsUser\\repo",
  "console": {
    "pipeIn": "\\\\.\\pipe\\launch-as-123-in",
    "pipeOut": "\\\\.\\pipe\\launch-as-123-out",
    "pipeResize": "\\\\.\\pipe\\launch-as-123-resize",
    "inheritCursor": true
  }
})json";

constexpr char LegacyConsoleRequest[] =
    R"json({"version":1,"requestId":"123e4567-e89b-12d3-a456-426614174000","operation":"launch","profileId":"LaunchAsUser","mode":"console","arguments":[],"workingDirectory":"C:\\repo","console":{"pipeIn":"\\\\.\\pipe\\launch-as-123-in","pipeOut":"\\\\.\\pipe\\launch-as-123-out","pipeResize":"\\\\.\\pipe\\launch-as-123-resize"}})json";

constexpr char InteractiveRequest[] = R"json({
  "version": 1,
  "requestId": "123e4567-e89b-12d3-a456-426614174000",
  "operation": "launch",
  "profileId": "LaunchAsUser",
  "mode": "interactive",
  "arguments": ["--resume"],
  "workingDirectory": "C:\\dev\\LaunchAsUser\\repo",
  "interactive": {
    "leasePipe": "\\\\.\\pipe\\launch-as-interactive-123e4567e89b12d3a456426614174000",
    "nonce": "6f9619ff-8b86-d011-b42d-00c04fc964ff"
  }
})json";

constexpr char ListRequest[] = R"json({
  "version": 1,
  "requestId": "123e4567-e89b-12d3-a456-426614174000",
  "operation": "list"
})json";

constexpr char ForgetRequest[] = R"json({
  "version": 1,
  "requestId": "123e4567-e89b-12d3-a456-426614174000",
  "operation": "forget",
  "profileId": "LaunchAsUser"
})json";

constexpr char ForcedDeleteRequest[] = R"json({
  "version": 1,
  "requestId": "123e4567-e89b-12d3-a456-426614174000",
  "operation": "delete",
  "profileId": "LaunchAsUser",
  "force": true
})json";

constexpr char RetiredConfirmedRequest[] = R"json({
  "version": 1,
  "requestId": "123e4567-e89b-12d3-a456-426614174000",
  "operation": "create",
  "profileId": "sandbox",
  "confirmed": true
})json";

constexpr wchar_t InteractiveLeaseNonce[] = L"6f9619ff-8b86-d011-b42d-00c04fc964ff";
constexpr wchar_t InteractiveLeaseLogonSid[] = L"S-1-5-5-123-456";

} // namespace

int wmain()
{
    for (const auto* fields :
        {R"(,"appContainer":true)", R"(,"appContainer":true,"capabilities":[])"})
    {
        std::string text(ValidRequest);
        text.insert(text.find_last_of('}'), fields);
        launch_as::broker::BrokerRequest parsed;
        if (!Expect(launch_as::broker::ParseBrokerRequest(text, parsed) ==
                            launch_as::broker::ParseResult::Success &&
                        parsed.appContainer.enabled && parsed.appContainer.capabilities.empty(),
                L"Minimal AppContainer request failed."))
            return 1;
    }
    for (const auto* fields :
        {R"(,"capabilities":["internetClient"])",
            R"(,"appContainer":true,"lowIntegrity":true)",
            R"(,"appContainer":true,"restrictAccess":true)",
            R"(,"appContainer":true,"capabilities":["internetClient","internetClient"])",
            R"(,"appContainer":true,"capabilities":["bad capability"])",
            R"(,"appContainer":true,"appContainer":false)"})
    {
        std::string text(ValidRequest);
        text.insert(text.find_last_of('}'), fields);
        launch_as::broker::BrokerRequest parsed;
        if (!Expect(launch_as::broker::ParseBrokerRequest(text, parsed) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"Invalid AppContainer request was accepted."))
            return 1;
    }
    launch_as::broker::BrokerRequest request;
    for (const auto* retired : {",\"restrictReads\":true", ",\"restrictWrites\":false"})
    {
        std::string invalid(ValidRequest);
        invalid.insert(invalid.rfind('}'), retired);
        if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"A retired restriction field was accepted."))
        {
            return 1;
        }
    }
    std::string loggedRequest(ValidRequest);
    loggedRequest.insert(loggedRequest.rfind('}'), ",\"log\":true");
    if (!Expect(launch_as::broker::ParseBrokerRequest(loggedRequest, request) ==
                        launch_as::broker::ParseResult::Success &&
                    request.log,
            L"Logging was not decoded."))
    {
        return 1;
    }
    for (const auto* field : {",\"log\":true,\"log\":false", ",\"log\":\"true\""})
    {
        std::string invalid(ValidRequest);
        invalid.insert(invalid.rfind('}'), field);
        if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"Invalid logging flag was accepted."))
        {
            return 1;
        }
    }
    for (const auto* management : {ListRequest, ForgetRequest})
    {
        std::string invalid(management);
        invalid.insert(invalid.rfind('}'), ",\"log\":false");
        if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"A management request accepted launch logging."))
        {
            return 1;
        }
    }
    std::string scopedRequest(ValidRequest);
    scopedRequest.insert(scopedRequest.rfind('}'), ",\"restrictAccess\":true");
    if (!Expect(launch_as::broker::ParseBrokerRequest(scopedRequest, request) ==
                        launch_as::broker::ParseResult::Success &&
                    request.restrictAccess,
            L"Access restriction was not decoded."))
    {
        return 1;
    }
    for (const auto* field :
        {",\"restrictAccess\":true,\"restrictAccess\":false",
            ",\"restrictAccess\":\"true\"",
            ",\"restrictAccess\":null"})
    {
        std::string invalid(ValidRequest);
        invalid.insert(invalid.rfind('}'), field);
        if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"Malformed or repeated access restriction was accepted."))
        {
            return 1;
        }
    }
    std::string scopedManagement(ListRequest);
    scopedManagement.insert(scopedManagement.rfind('}'), ",\"restrictAccess\":false");
    if (!Expect(launch_as::broker::ParseBrokerRequest(scopedManagement, request) ==
                    launch_as::broker::ParseResult::InvalidRequest,
            L"Management accepted a launch-only restriction."))
    {
        return 1;
    }
    if (!Expect(launch_as::broker::ParseBrokerRequest(ValidRequest, request) ==
                    launch_as::broker::ParseResult::Success,
            L"Valid console request was rejected.") ||
        !Expect(request.arguments.size() == 3 && request.arguments[1] == L"café" &&
                    request.arguments[2] == L"emoji \U0001F680",
            L"Unicode argument was not decoded.") ||
        !Expect(request.console.inheritCursor, L"Cursor-inheritance capability was not decoded.") ||
        !Expect(request.profileId == L"LaunchAsUser", L"Profile id was not decoded."))
    {
        return 1;
    }
    if (!Expect(!request.restrictAccess && !request.lowIntegrity,
            L"Legacy launches enabled restrictions."))
    {
        return 1;
    }
    const std::array scopeArguments {std::wstring(L"C:\\Windows\\System32\\cmd.exe")};
    std::string encodedScope;
    for (const bool log : {false, true})
    {
        for (const bool restrictAccess : {false, true})
        {
            for (const bool lowIntegrity : {false, true})
            {
                if (!Expect(launch_as::broker::BuildConsoleLaunchRequest(
                                L"123e4567-e89b-12d3-a456-426614174000",
                                L"LaunchAsUser",
                                scopeArguments,
                                L"C:\\repo",
                                L"\\\\.\\pipe\\launch-as-scope-in",
                                L"\\\\.\\pipe\\launch-as-scope-out",
                                L"\\\\.\\pipe\\launch-as-scope-resize",
                                false,
                                encodedScope,
                                restrictAccess,
                                lowIntegrity,
                                log) &&
                                launch_as::broker::ParseBrokerRequest(encodedScope, request) ==
                                    launch_as::broker::ParseResult::Success &&
                                request.restrictAccess == restrictAccess &&
                                request.lowIntegrity == lowIntegrity && request.log == log,
                        L"Console builder did not round-trip the requested launch controls.") ||
                    !Expect(launch_as::broker::BuildInteractiveLaunchRequest(
                                L"123e4567-e89b-12d3-a456-426614174000",
                                L"LaunchAsUser",
                                scopeArguments,
                                L"C:\\repo",
                                L"\\\\.\\pipe\\launch-as-interactive-"
                                L"123e4567e89b12d3a456426614174000",
                                InteractiveLeaseNonce,
                                encodedScope,
                                restrictAccess,
                                lowIntegrity,
                                log) &&
                                launch_as::broker::ParseBrokerRequest(encodedScope, request) ==
                                    launch_as::broker::ParseResult::Success &&
                                request.restrictAccess == restrictAccess &&
                                request.lowIntegrity == lowIntegrity && request.log == log,
                        L"Interactive builder did not round-trip the requested launch "
                        L"controls."))
                {
                    return 1;
                }
            }
        }
    }
    for (const auto* field :
        {",\"lowIntegrity\":true,\"lowIntegrity\":false",
            ",\"lowIntegrity\":\"true\"",
            ",\"lowIntegrity\":null",
            ",\"lowIntegrity\":1"})
    {
        std::string invalid(ValidRequest);
        invalid.insert(invalid.rfind('}'), field);
        if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"Malformed or repeated Low integrity was accepted."))
        {
            return 1;
        }
    }
    for (const auto* management : {ListRequest, ForgetRequest})
    {
        std::string invalid(management);
        invalid.insert(invalid.rfind('}'), ",\"lowIntegrity\":false");
        if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"Management accepted a launch-only integrity flag."))
        {
            return 1;
        }
    }
    std::string explicitFalse(ValidRequest);
    explicitFalse.insert(
        explicitFalse.rfind('}'), ",\"restrictAccess\":false,\"lowIntegrity\":false");
    if (!Expect(launch_as::broker::ParseBrokerRequest(explicitFalse, request) ==
                        launch_as::broker::ParseResult::Success &&
                    !request.restrictAccess && !request.lowIntegrity,
            L"Explicit false launch flags did not remain disabled."))
    {
        return 1;
    }
    for (const bool restrictAccess : {false, true})
    {
        std::string encoded;
        const launch_as::AppContainerOptions container {.enabled = !restrictAccess};
        if (!Expect(!launch_as::broker::BuildConsoleLaunchRequest(
                        L"123e4567-e89b-12d3-a456-426614174000",
                        L"LaunchAsUser",
                        scopeArguments,
                        {},
                        L"\\\\.\\pipe\\launch-as-scope-in",
                        L"\\\\.\\pipe\\launch-as-scope-out",
                        L"\\\\.\\pipe\\launch-as-scope-resize",
                        false,
                        encoded,
                        restrictAccess,
                        false,
                        false,
                        container),
                L"A confined launch accepted a missing workspace."))
        {
            return 1;
        }
    }
    for (const bool allowContainerCreation : {false, true})
    {
        std::string encoded;
        if (!Expect(launch_as::broker::BuildConsoleLaunchRequest(
                        L"123e4567-e89b-12d3-a456-426614174000",
                        L"LaunchAsUser",
                        scopeArguments,
                        L"C:\\repo",
                        L"\\\\.\\pipe\\launch-as-scope-in",
                        L"\\\\.\\pipe\\launch-as-scope-out",
                        L"\\\\.\\pipe\\launch-as-scope-resize",
                        false,
                        encoded,
                        false,
                        false,
                        false,
                        {},
                        allowContainerCreation) &&
                        launch_as::broker::ParseBrokerRequest(encoded, request) ==
                            launch_as::broker::ParseResult::Success &&
                        request.allowContainerCreation == allowContainerCreation &&
                        (encoded.find("allowContainerCreation") != std::string::npos) ==
                            allowContainerCreation,
                L"Console container creation did not round-trip."))
        {
            return 1;
        }
    }
    for (const auto* field :
        {",\"allowContainerCreation\":true,\"allowContainerCreation\":false",
            ",\"allowContainerCreation\":\"true\"",
            ",\"allowContainerCreation\":null"})
    {
        std::string invalid(ValidRequest);
        invalid.insert(invalid.rfind('}'), field);
        if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"Malformed or repeated container creation was accepted."))
        {
            return 1;
        }
    }
    for (const auto* other : {ListRequest, ForgetRequest, InteractiveRequest})
    {
        std::string invalid(other);
        invalid.insert(invalid.rfind('}'), ",\"allowContainerCreation\":true");
        if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"A non-console request accepted broker container creation."))
        {
            return 1;
        }
    }
    if (!Expect(launch_as::broker::ParseBrokerRequest(LegacyConsoleRequest, request) ==
                        launch_as::broker::ParseResult::Success &&
                    !request.console.inheritCursor,
            L"A console request without cursor inheritance did not default to false."))
    {
        return 1;
    }

    std::string controlCharacterProfile(ValidRequest);
    controlCharacterProfile.replace(
        controlCharacterProfile.find("LaunchAsUser"), 12, "LaunchAsUser\\n");
    if (!Expect(launch_as::broker::ParseBrokerRequest(controlCharacterProfile, request) ==
                    launch_as::broker::ParseResult::InvalidRequest,
            L"A profile id containing a control character was accepted."))
    {
        return 1;
    }

    if (!Expect(launch_as::broker::IsValidProfileId(L"LaunchAsUser"),
            L"A valid profile id was rejected by the shared validator.") ||
        !Expect(!launch_as::broker::IsValidProfileId(L"LaunchAsUser=result=allowed"),
            L"The shared profile validator accepted an audit-field separator."))
    {
        return 1;
    }

    if (!Expect(launch_as::broker::ParseBrokerRequest(ListRequest, request) ==
                        launch_as::broker::ParseResult::Success &&
                    request.operation == launch_as::broker::RequestOperation::List,
            L"List request was rejected.") ||
        !Expect(launch_as::broker::ParseBrokerRequest(ForgetRequest, request) ==
                        launch_as::broker::ParseResult::Success &&
                    request.operation == launch_as::broker::RequestOperation::Forget,
            L"Forget request was rejected."))
    {
        return 1;
    }
    std::string sizedConsoleRequest(ValidRequest);
    sizedConsoleRequest.insert(sizedConsoleRequest.find("\"inheritCursor\""), "\"cols\": 120, ");
    if (!Expect(launch_as::broker::ParseBrokerRequest(ForcedDeleteRequest, request) ==
                    launch_as::broker::ParseResult::InvalidRequest,
            L"A forced request other than takeover was accepted.") ||
        !Expect(launch_as::broker::ParseBrokerRequest(RetiredConfirmedRequest, request) ==
                    launch_as::broker::ParseResult::InvalidRequest,
            L"A request with the retired confirmed field was accepted.") ||
        !Expect(launch_as::broker::ParseBrokerRequest(sizedConsoleRequest, request) ==
                    launch_as::broker::ParseResult::InvalidRequest,
            L"A console request with the retired cols field was accepted."))
    {
        return 1;
    }

    launch_as::broker::InteractiveLeaseRequest leaseRequest;
    const std::string acquireLease = launch_as::broker::BuildInteractiveLeaseAcquireRequest(
        InteractiveLeaseNonce, InteractiveLeaseLogonSid);
    if (!Expect(acquireLease == "{\"version\":1,\"operation\":\"acquire\",\"nonce\":"
                                "\"6f9619ff-8b86-d011-b42d-00c04fc964ff\","
                                "\"childLogonSid\":\"S-1-5-5-123-456\"}",
            L"Interactive lease acquire encoding is not stable.") ||
        !Expect(
            launch_as::broker::ParseInteractiveLeaseRequest(
                acquireLease, InteractiveLeaseNonce, leaseRequest) &&
                leaseRequest.operation == launch_as::broker::InteractiveLeaseOperation::Acquire &&
                leaseRequest.nonce == InteractiveLeaseNonce &&
                leaseRequest.childLogonSid == InteractiveLeaseLogonSid,
            L"Interactive lease acquire request was not decoded."))
    {
        return 1;
    }

    std::string unexpectedLeaseField = acquireLease;
    unexpectedLeaseField.insert(unexpectedLeaseField.rfind('}'), ",\"sessionId\":1");
    std::string desktopLease = acquireLease;
    desktopLease.insert(desktopLease.rfind('}'), ",\"desktop\":\"WinSta0\\\\Default\"");
    std::string accountSidLease = acquireLease;
    accountSidLease.replace(accountSidLease.find("S-1-5-5-123-456"),
        std::string("S-1-5-5-123-456").size(),
        "S-1-5-21-1-2-3-1000");
    if (!Expect(!launch_as::broker::ParseInteractiveLeaseRequest(
                    acquireLease, L"00000000-0000-0000-0000-000000000000", leaseRequest),
            L"Interactive lease request accepted a mismatched nonce.") ||
        !Expect(!launch_as::broker::ParseInteractiveLeaseRequest(
                    unexpectedLeaseField, InteractiveLeaseNonce, leaseRequest),
            L"Interactive lease request accepted an unexpected session id.") ||
        !Expect(!launch_as::broker::ParseInteractiveLeaseRequest(
                    desktopLease, InteractiveLeaseNonce, leaseRequest),
            L"Interactive lease request accepted the retired desktop field.") ||
        !Expect(!launch_as::broker::ParseInteractiveLeaseRequest(
                    accountSidLease, InteractiveLeaseNonce, leaseRequest),
            L"Interactive lease request accepted an account SID instead of a logon SID."))
    {
        return 1;
    }

    const std::string acquiredLease = launch_as::broker::BuildInteractiveLeaseResponse(
        launch_as::broker::InteractiveLeaseOperation::Acquire,
        InteractiveLeaseNonce,
        ERROR_SUCCESS);
    DWORD leaseError = ERROR_INVALID_DATA;
    if (!Expect(acquiredLease == "{\"version\":1,\"operation\":\"acquire\",\"nonce\":"
                                 "\"6f9619ff-8b86-d011-b42d-00c04fc964ff\",\"status\":\"ok\","
                                 "\"win32Error\":0}",
            L"Interactive lease acknowledgement encoding is not stable.") ||
        !Expect(launch_as::broker::ParseInteractiveLeaseResponse(acquiredLease,
                    launch_as::broker::InteractiveLeaseOperation::Acquire,
                    InteractiveLeaseNonce,
                    leaseError) &&
                    leaseError == ERROR_SUCCESS,
            L"Interactive lease acknowledgement was not decoded."))
    {
        return 1;
    }

    const std::string releaseLease =
        launch_as::broker::BuildInteractiveLeaseReleaseRequest(InteractiveLeaseNonce);
    if (!Expect(
            launch_as::broker::ParseInteractiveLeaseRequest(
                releaseLease, InteractiveLeaseNonce, leaseRequest) &&
                leaseRequest.operation == launch_as::broker::InteractiveLeaseOperation::Release &&
                leaseRequest.childLogonSid.empty(),
            L"Interactive lease release request was not decoded."))
    {
        return 1;
    }
    std::string releaseWithSid = releaseLease;
    releaseWithSid.insert(releaseWithSid.rfind('}'), ",\"childLogonSid\":\"S-1-5-5-123-456\"");
    if (!Expect(!launch_as::broker::ParseInteractiveLeaseRequest(
                    releaseWithSid, InteractiveLeaseNonce, leaseRequest),
            L"Interactive lease release request accepted a child logon SID."))
    {
        return 1;
    }
    const std::string managementRequest =
        launch_as::broker::BuildManagementRequest(launch_as::broker::RequestOperation::TakeOver,
            L"123e4567-e89b-12d3-a456-426614174000",
            L"account with space",
            true);
    if (!Expect(launch_as::broker::ParseBrokerRequest(managementRequest, request) ==
                        launch_as::broker::ParseResult::Success &&
                    request.operation == launch_as::broker::RequestOperation::TakeOver &&
                    request.profileId == L"account with space" && request.force,
            L"Built management request was not accepted by the protocol parser.") ||
        !Expect(launch_as::broker::RequestOperationSuccessReason(
                    launch_as::broker::RequestOperation::TakeOver) == "taken_over" &&
                    launch_as::broker::RequestOperationFailureReason(
                        launch_as::broker::RequestOperation::TakeOver) == "takeover_failed",
            L"Management operation reasons are not centralized."))
    {
        return 1;
    }

    std::string encodedString;
    launch_as::broker::AppendJsonString(
        encodedString, L"quote \" backslash \\ newline\n café \U0001F680");
    if (!Expect(encodedString ==
                    "\"quote \\\" backslash \\\\ newline\\u000A caf\\u00E9 \\uD83D\\uDE80\"",
            L"JSON string encoding is not stable."))
    {
        return 1;
    }
    if (!Expect(!launch_as::IsValidUtf16(std::wstring(1, L'\xD800')),
            L"UTF-16 validation accepted an unpaired surrogate."))
    {
        return 1;
    }

    std::string removedOperation = managementRequest;
    removedOperation.replace(removedOperation.find("takeover"), 8, "rotate");
    if (!Expect(launch_as::broker::ParseBrokerRequest(removedOperation, request) ==
                    launch_as::broker::ParseResult::InvalidRequest,
            L"The removed password-rotation operation was accepted."))
    {
        return 1;
    }

    if (!Expect(launch_as::broker::ParseBrokerRequest(InteractiveRequest, request) ==
                        launch_as::broker::ParseResult::Success &&
                    request.operation == launch_as::broker::RequestOperation::InteractiveLaunch &&
                    request.interactive.leasePipe == L"\\\\.\\pipe\\launch-as-interactive-"
                                                     L"123e4567e89b12d3a456426614174000" &&
                    request.interactive.nonce == InteractiveLeaseNonce,
            L"A valid private interactive broker request was rejected."))
    {
        return 1;
    }

    const launch_as::AppContainerOptions interactiveContainer {
        .enabled = true, .capabilities = {L"internetClient"}
    };
    for (const bool contained : {false, true})
    {
        std::string sharedRequest;
        if (!Expect(launch_as::broker::BuildInteractiveLaunchRequest(
                        L"123e4567-e89b-12d3-a456-426614174000",
                        L"LaunchAsUser",
                        scopeArguments,
                        L"C:\\repo",
                        L"\\\\.\\pipe\\launch-as-interactive-123e4567e89b12d3a456426614174000",
                        InteractiveLeaseNonce,
                        sharedRequest,
                        false,
                        false,
                        false,
                        contained ? interactiveContainer : launch_as::AppContainerOptions {},
                        true) &&
                        launch_as::broker::ParseBrokerRequest(sharedRequest, request) ==
                            launch_as::broker::ParseResult::Success &&
                        request.shareLogonSid && request.appContainer.enabled == contained &&
                        request.RestrictsCallerObjects() == !contained,
                L"Shared logon SID did not round-trip independently of AppContainer."))
            return 1;
    }
    for (const bool restrictAccess : {false, true})
    {
        const auto build = [&](bool share, bool allowCallerAccess, bool contained)
        {
            std::string built;
            return launch_as::broker::BuildInteractiveLaunchRequest(
                       L"123e4567-e89b-12d3-a456-426614174000",
                       L"LaunchAsUser",
                       scopeArguments,
                       L"C:\\repo",
                       L"\\\\.\\pipe\\launch-as-interactive-123e4567e89b12d3a456426614174000",
                       InteractiveLeaseNonce,
                       built,
                       restrictAccess,
                       false,
                       false,
                       contained ? interactiveContainer : launch_as::AppContainerOptions {},
                       share,
                       allowCallerAccess)
                       ? built
                       : std::string();
        };
        if (!Expect(launch_as::broker::ParseBrokerRequest(build(true, true, false), request) ==
                            launch_as::broker::ParseResult::Success &&
                        request.allowCallerAccess && !request.RestrictsCallerObjects() &&
                        request.restrictAccess == restrictAccess,
                L"Caller access did not round-trip.") ||
            !Expect(build(false, true, false).empty() && build(true, true, true).empty() &&
                        build(true, false, false).empty() == restrictAccess,
                L"An invalid shared logon SID combination was encoded."))
            return 1;
    }
    for (const auto* fields :
        {R"(,"allowCallerAccess":true)",
            R"(,"shareLogonSid":false,"allowCallerAccess":true)",
            R"(,"shareLogonSid":true,"allowCallerAccess":true,"appContainer":true)",
            R"(,"shareLogonSid":true,"restrictAccess":true)",
            R"(,"shareLogonSid":true,"allowCallerAccess":1)",
            R"(,"shareLogonSid":true,"allowCallerAccess":true,"allowCallerAccess":true)"})
    {
        std::string invalid(InteractiveRequest);
        invalid.insert(invalid.rfind('}'), fields);
        if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"An invalid caller access request was accepted."))
            return 1;
    }
    for (const auto* original : {ValidRequest, ListRequest, ForgetRequest})
    {
        for (const auto* value : {"true", "false"})
        {
            for (const auto* field : {"shareLogonSid", "allowCallerAccess"})
            {
                std::string invalid(original);
                invalid.insert(invalid.rfind('}'), std::string(",\"") + field + "\":" + value);
                if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                                launch_as::broker::ParseResult::InvalidRequest,
                        L"A shared logon SID field was accepted outside interactive launch."))
                    return 1;
            }
        }
    }
    for (const auto* fields :
        {R"(,"shareLogonSid":true,"shareLogonSid":false)",
            R"(,"shareLogonSid":"true")",
            R"(,"shareLogonSid":1)"})
    {
        std::string invalid(InteractiveRequest);
        invalid.insert(invalid.rfind('}'), fields);
        if (!Expect(launch_as::broker::ParseBrokerRequest(invalid, request) ==
                        launch_as::broker::ParseResult::InvalidRequest,
                L"Duplicate or malformed shared logon SID field was accepted."))
            return 1;
    }
    if (!Expect(launch_as::broker::ParseBrokerRequest(InteractiveRequest, request) ==
                        launch_as::broker::ParseResult::Success &&
                    !request.shareLogonSid,
            L"Interactive launch must not share the logon SID by default."))
        return 1;
    std::string encodedContainer;
    if (!Expect(launch_as::broker::BuildInteractiveLaunchRequest(
                    L"123e4567-e89b-12d3-a456-426614174000",
                    L"LaunchAsUser",
                    scopeArguments,
                    L"C:\\repo",
                    L"\\\\.\\pipe\\launch-as-interactive-123e4567e89b12d3a456426614174000",
                    InteractiveLeaseNonce,
                    encodedContainer,
                    false,
                    false,
                    false,
                    interactiveContainer) &&
                    launch_as::broker::ParseBrokerRequest(encodedContainer, request) ==
                        launch_as::broker::ParseResult::Success &&
                    request.operation == launch_as::broker::RequestOperation::InteractiveLaunch &&
                    request.appContainer.enabled &&
                    request.appContainer.capabilities == interactiveContainer.capabilities,
            L"Interactive AppContainer request did not round-trip.") ||
        !Expect(!launch_as::broker::BuildInteractiveLaunchRequest(
                    L"123e4567-e89b-12d3-a456-426614174000",
                    L"LaunchAsUser",
                    scopeArguments,
                    L"C:\\repo",
                    L"\\\\.\\pipe\\launch-as-interactive-123e4567e89b12d3a456426614174000",
                    InteractiveLeaseNonce,
                    encodedContainer,
                    false,
                    true,
                    false,
                    interactiveContainer),
            L"Interactive AppContainer combined with Low integrity was built."))
    {
        return 1;
    }
    std::string interactiveAllowCreation(InteractiveRequest);
    interactiveAllowCreation.insert(
        interactiveAllowCreation.find("\"interactive\""), "\"allowContainerCreation\":true,");
    if (!Expect(launch_as::broker::ParseBrokerRequest(interactiveAllowCreation, request) ==
                    launch_as::broker::ParseResult::InvalidRequest,
            L"An interactive request was allowed to ask the broker for container creation."))
    {
        return 1;
    }

    std::string clientSuppliedIdentity(InteractiveRequest);
    clientSuppliedIdentity.insert(clientSuppliedIdentity.find("\"leasePipe\""), "\"sessionId\":1,");
    if (!Expect(launch_as::broker::ParseBrokerRequest(clientSuppliedIdentity, request) ==
                    launch_as::broker::ParseResult::InvalidRequest,
            L"An interactive request was allowed to supply caller identity."))
    {
        return 1;
    }

    std::string unknownMode(ValidRequest);
    unknownMode.replace(unknownMode.find("\"console\""), 9, "\"unknown\"");
    if (!Expect(launch_as::broker::ParseBrokerRequest(unknownMode, request) ==
                    launch_as::broker::ParseResult::InvalidRequest,
            L"Unknown mode was not rejected as an invalid request."))
    {
        return 1;
    }

    std::string duplicate(ValidRequest);
    duplicate.insert(duplicate.rfind('}'), ",\"mode\":\"console\"");
    if (!Expect(launch_as::broker::ParseBrokerRequest(duplicate, request) !=
                    launch_as::broker::ParseResult::Success,
            L"Duplicate request field was accepted."))
    {
        return 1;
    }

    std::string invalidThenValidMode(ValidRequest);
    const std::size_t modeOffset = invalidThenValidMode.find("\"console\"");
    invalidThenValidMode.replace(modeOffset, 9, "\"invalid\"");
    invalidThenValidMode.insert(invalidThenValidMode.rfind('}'), ",\"mode\":\"console\"");
    if (!Expect(launch_as::broker::ParseBrokerRequest(invalidThenValidMode, request) !=
                    launch_as::broker::ParseResult::Success,
            L"Invalid duplicate request field was accepted."))
    {
        return 1;
    }

    const std::string response = launch_as::broker::BuildErrorResponse(
        L"123e4567-e89b-12d3-a456-426614174000", "not_configured", ERROR_NOT_READY);
    if (!Expect(response ==
                    "{\"version\":1,\"requestId\":\"123e4567-e89b-12d3-a456-426614174000\","
                    "\"status\":\"error\",\"reasonCode\":\"not_configured\",\"win32Error\":21}",
            L"Error response is not stable."))
    {
        return 1;
    }
    DWORD parsedError = ERROR_SUCCESS;
    if (!Expect(launch_as::broker::ParseErrorResponse(
                    response, L"123e4567-e89b-12d3-a456-426614174000", parsedError) &&
                    parsedError == ERROR_NOT_READY,
            L"Error response did not preserve its Win32 error."))
    {
        return 1;
    }
    constexpr std::wstring_view workspaceDetail = L"Folder 'C:\\my workspace' grants DELETE.";
    constexpr std::wstring_view requestId = L"123e4567-e89b-12d3-a456-426614174000";
    for (const bool pending : {false, true})
    {
        bool parsedPending = !pending;
        bool interactivePending = !pending;
        DWORD exitCode = 0;
        if (!Expect(launch_as::broker::ParseLaunchExitResponse(
                        launch_as::broker::BuildLaunchExitResponse(requestId, 17, pending),
                        requestId,
                        exitCode,
                        &parsedPending) &&
                        exitCode == 17 && parsedPending == pending,
                L"Console completion did not preserve the exit code and cleanup state.") ||
            !Expect(launch_as::broker::ParseInteractiveCompletionResponse(
                        launch_as::broker::BuildSuccessResponse(
                            requestId, pending ? "completed_cleanup_pending" : "completed"),
                        requestId,
                        &interactivePending) &&
                        interactivePending == pending,
                L"Interactive completion did not preserve the cleanup state."))
        {
            return 1;
        }
    }
    const auto workspaceError = launch_as::broker::BuildErrorResponse(
        requestId, "workspace_acl", ERROR_INVALID_ACL, workspaceDetail);
    std::wstring reason;
    if (!Expect(launch_as::broker::ParseErrorResponse(workspaceError, requestId, parsedError) &&
                    parsedError == ERROR_INVALID_ACL &&
                    launch_as::broker::ParseErrorResponse(
                        workspaceError, requestId, parsedError, &reason) &&
                    reason == std::wstring(L"workspace_acl:") + std::wstring(workspaceDetail),
            L"Workspace ACL diagnostics did not preserve the error and folder."))
    {
        return 1;
    }
    std::string invalidThenValidVersion = response;
    invalidThenValidVersion.replace(
        invalidThenValidVersion.find("\"version\":1"), 11, "\"version\":2,\"version\":1");
    if (!Expect(!launch_as::broker::ParseErrorResponse(
                    invalidThenValidVersion, L"123e4567-e89b-12d3-a456-426614174000", parsedError),
            L"A response with an invalid then valid duplicate field was accepted."))
    {
        return 1;
    }
    if (!Expect(launch_as::broker::BuildSuccessResponse(
                    L"123e4567-e89b-12d3-a456-426614174000", "registered") ==
                    "{\"version\":1,\"requestId\":\"123e4567-e89b-12d3-a456-426614174000\","
                    "\"status\":\"ok\",\"reasonCode\":\"registered\",\"win32Error\":0}",
            L"Success response is not stable."))
    {
        return 1;
    }
    const std::array accounts {std::wstring(L"LaunchAsUser"), std::wstring(L"AnotherAccount")};
    const std::string listResponse =
        launch_as::broker::BuildListResponse(L"123e4567-e89b-12d3-a456-426614174000", accounts);
    std::vector<std::wstring> listedAccounts;
    if (!Expect(listResponse ==
                    "{\"version\":1,\"requestId\":\"123e4567-e89b-12d3-a456-426614174000\","
                    "\"status\":\"ok\",\"accounts\":[\"LaunchAsUser\",\"AnotherAccount\"],"
                    "\"reasonCode\":\"listed\","
                    "\"win32Error\":0}",
            L"List response is not stable.") ||
        !Expect(launch_as::broker::ParseListResponse(
                    listResponse, L"123e4567-e89b-12d3-a456-426614174000", listedAccounts) &&
                    listedAccounts == std::vector<std::wstring>(accounts.begin(), accounts.end()),
            L"List response was not decoded."))
    {
        return 1;
    }
    const std::string launchResponse =
        launch_as::broker::BuildLaunchSuccessResponse(L"123e4567-e89b-12d3-a456-426614174000", 456);
    const std::string unexpectedLaunchResponse =
        "{\"version\":1,\"requestId\":\"123e4567-e89b-12d3-a456-426614174000\","
        "\"status\":\"ok\",\"processId\":456,\"reasonCode\":\"launched\","
        "\"win32Error\":0,\"unexpected\":true}";
    DWORD processId = 0;
    constexpr std::wstring_view packageSid = L"S-1-15-2-123-456-789";
    const std::string containerResponse = launch_as::broker::BuildLaunchSuccessResponse(
        L"123e4567-e89b-12d3-a456-426614174000", 456, packageSid);
    std::wstring parsedPackageSid;
    const std::string exitResponse =
        launch_as::broker::BuildLaunchExitResponse(L"123e4567-e89b-12d3-a456-426614174000", 37);
    DWORD exitCode = 0;
    const std::string hostFailureResponse = launch_as::broker::BuildLaunchHostFailureResponse(
        L"123e4567-e89b-12d3-a456-426614174000", 1, L"The target could not be started.");
    DWORD hostExitCode = 0;
    std::wstring diagnostics;
    return Expect(launchResponse ==
                      "{\"version\":1,\"requestId\":\"123e4567-e89b-12d3-a456-426614174000\","
                      "\"status\":\"ok\",\"processId\":456,\"reasonCode\":\"launched\","
                      "\"win32Error\":0}",
               L"Launch success response is not stable.") &&
                   Expect(launch_as::broker::ParseLaunchSuccessResponse(
                              launchResponse, L"123e4567-e89b-12d3-a456-426614174000", processId) &&
                              processId == 456,
                       L"Launch success response was not decoded.") &&
                   Expect(!launch_as::broker::ParseLaunchSuccessResponse(unexpectedLaunchResponse,
                              L"123e4567-e89b-12d3-a456-426614174000",
                              processId) &&
                              processId == 0,
                       L"Launch success response accepted an unexpected field.") &&
                   Expect(launch_as::broker::ParseLaunchSuccessResponse(containerResponse,
                              L"123e4567-e89b-12d3-a456-426614174000",
                              processId,
                              &parsedPackageSid) &&
                              processId == 456 && parsedPackageSid == packageSid,
                       L"Interactive AppContainer response lost the package SID.") &&
                   Expect(!launch_as::broker::ParseLaunchSuccessResponse(launchResponse,
                              L"123e4567-e89b-12d3-a456-426614174000",
                              processId,
                              &parsedPackageSid) &&
                              processId == 0 && parsedPackageSid.empty(),
                       L"Interactive AppContainer response must include the package SID.") &&
                   Expect(
                       exitResponse ==
                           "{\"version\":1,\"requestId\":\"123e4567-e89b-12d3-a456-426614174000\","
                           "\"status\":\"ok\",\"exitCode\":37,\"reasonCode\":\"exited\","
                           "\"win32Error\":0}",
                       L"Launch exit response is not stable.") &&
                   Expect(launch_as::broker::ParseLaunchExitResponse(
                              exitResponse, L"123e4567-e89b-12d3-a456-426614174000", exitCode) &&
                              exitCode == 37,
                       L"Launch exit response was not decoded.") &&
                   Expect(
                       hostFailureResponse ==
                           "{\"version\":1,\"requestId\":\"123e4567-e89b-12d3-a456-426614174000\","
                           "\"status\":\"error\",\"hostExitCode\":1,"
                           "\"diagnostic\":\"The target could not be started.\","
                           "\"reasonCode\":\"host_failed\",\"win32Error\":31}",
                       L"Launch host-failure response is not stable.") &&
                   Expect(launch_as::broker::ParseLaunchHostFailureResponse(hostFailureResponse,
                              L"123e4567-e89b-12d3-a456-426614174000",
                              hostExitCode,
                              diagnostics) &&
                              hostExitCode == 1 &&
                              diagnostics == L"The target could not be started.",
                       L"Launch host-failure response was not decoded.")
               ? 0
               : 1;
}
