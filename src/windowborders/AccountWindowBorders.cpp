// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "AccountWindowBorders.h"

#include <array>
#include <dwmapi.h>
#include <string_view>
#include <utility>

namespace launch_as
{
namespace
{

constexpr COLORREF AccountBorderColor = RGB(255, 140, 0);
constexpr DWORD PollMilliseconds = 250;

[[nodiscard]] bool IsAccountWindow(HWND window, PSID account)
{
    DWORD processId = 0;
    if (!IsWindowVisible(window) || GetWindowThreadProcessId(window, &processId) == 0)
    {
        return false;
    }
    UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId));
    if (!process)
    {
        return false;
    }
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(process.get(), TOKEN_QUERY, &rawToken))
    {
        return false;
    }
    const UniqueHandle token(rawToken);
    return IsAccountToken(token.get(), account);
}

BOOL CALLBACK ColourAccountWindow(HWND window, LPARAM account)
{
    if (IsAccountWindow(window, reinterpret_cast<PSID>(account)))
    {
        const COLORREF color = AccountBorderColor;
        static_cast<void>(DwmSetWindowAttribute(window, DWMWA_BORDER_COLOR, &color, sizeof(color)));
    }
    return TRUE;
}

} // namespace

bool IsAccountToken(HANDLE token, PSID account)
{
    std::vector<BYTE> user;
    return QueryTokenInformation(token, TokenUser, user) == ERROR_SUCCESS &&
           EqualSid(reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid, account) != FALSE;
}

DWORD ResolveLocalUserSid(const std::wstring& username, std::vector<BYTE>& sid)
{
    sid.clear();
    if (username.empty() || username.find(L'\\') != std::wstring::npos)
    {
        return ERROR_INVALID_PARAMETER;
    }
    std::array<wchar_t, MAX_COMPUTERNAME_LENGTH + 1> computerName {};
    DWORD computerNameCharacters = static_cast<DWORD>(computerName.size());
    if (!GetComputerNameW(computerName.data(), &computerNameCharacters))
    {
        const DWORD computerNameError = GetLastError();
        return computerNameError;
    }
    const std::wstring lookupName =
        std::wstring(computerName.data(), computerNameCharacters) + L"\\" + username;

    DWORD sidBytes = 0;
    DWORD domainCharacters = 0;
    SID_NAME_USE sidType {};
    LookupAccountNameW(
        nullptr, lookupName.c_str(), nullptr, &sidBytes, nullptr, &domainCharacters, &sidType);
    const DWORD sizeError = GetLastError();
    if (sizeError != ERROR_INSUFFICIENT_BUFFER || sidBytes == 0 || domainCharacters == 0)
    {
        return sizeError == ERROR_SUCCESS ? ERROR_NONE_MAPPED : sizeError;
    }
    std::vector<BYTE> resolved(sidBytes);
    std::vector<wchar_t> domain(domainCharacters);
    if (!LookupAccountNameW(nullptr,
            lookupName.c_str(),
            resolved.data(),
            &sidBytes,
            domain.data(),
            &domainCharacters,
            &sidType))
    {
        const DWORD lookupError = GetLastError();
        return lookupError;
    }
    if (sidType != SidTypeUser || !IsValidSid(resolved.data()))
    {
        return ERROR_NONE_MAPPED;
    }
    sid = std::move(resolved);
    return ERROR_SUCCESS;
}

std::optional<WindowBordersCommand> ParseWindowBordersArguments(std::span<wchar_t*> arguments)
{
    if (arguments.size() == 2 && std::wstring_view(arguments[1]) == L"stop")
    {
        return WindowBordersCommand {.action = WindowBordersAction::Stop};
    }
    if (arguments.size() != 4 || std::wstring_view(arguments[2]) != L"--user" ||
        std::wstring_view(arguments[3]).empty())
    {
        return std::nullopt;
    }
    const std::wstring_view action(arguments[1]);
    if (action == L"run")
    {
        return WindowBordersCommand {.action = WindowBordersAction::Run, .username = arguments[3]};
    }
    if (action == L"start")
    {
        return WindowBordersCommand {
            .action = WindowBordersAction::Start, .username = arguments[3]
        };
    }
    return std::nullopt;
}

AccountWindowBorders::AccountWindowBorders(std::vector<BYTE> accountSid)
    : accountSid_(std::move(accountSid)), stop_(CreateEventW(nullptr, TRUE, FALSE, nullptr))
{
    if (stop_ && !accountSid_.empty() && IsValidSid(accountSid_.data()))
    {
        thread_ = std::thread([this] { Run(); });
    }
}

AccountWindowBorders::~AccountWindowBorders()
{
    if (thread_.joinable())
    {
        SetEvent(stop_.get());
        thread_.join();
    }
}

void AccountWindowBorders::Run()
{
    do
    {
        EnumWindows(ColourAccountWindow, reinterpret_cast<LPARAM>(accountSid_.data()));
    } while (WaitForSingleObject(stop_.get(), PollMilliseconds) == WAIT_TIMEOUT);
}

} // namespace launch_as
