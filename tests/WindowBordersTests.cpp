// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "AccountWindowBorders.h"
#include "TestSupport.h"
#include "Win32Support.h"

#include <Windows.h>
#include <initializer_list>
#include <optional>
#include <sddl.h>
#include <vector>

namespace
{

using namespace launch_as;

[[nodiscard]] bool TestTokenMatchesOnlyItsAccount()
{
    HANDLE rawToken = nullptr;
    if (!Expect(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken) != FALSE,
            L"Could not open the current process token."))
    {
        return false;
    }
    const UniqueHandle token(rawToken);
    std::vector<BYTE> user;
    if (!Expect(QueryTokenInformation(token.get(), TokenUser, user) == ERROR_SUCCESS,
            L"Could not query the token user."))
    {
        return false;
    }
    PSID currentUser = reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid;

    PSID rawSystem = nullptr;
    if (!Expect(ConvertStringSidToSidW(L"S-1-5-18", &rawSystem) != FALSE,
            L"Could not build the SYSTEM SID."))
    {
        return false;
    }
    const bool matchesSystem = IsAccountToken(token.get(), rawSystem);
    LocalFree(rawSystem);

    return Expect(IsAccountToken(token.get(), currentUser),
               L"The current token must match its own user.") &&
           Expect(!matchesSystem, L"The current token must not match SYSTEM.");
}

[[nodiscard]] bool TestUnknownAccountIsRejected()
{
    std::vector<BYTE> sid;
    return Expect(ResolveLocalUserSid(L"launch-as-no-such-account-7f3e", sid) != ERROR_SUCCESS &&
                      sid.empty(),
               L"An unknown account must not resolve.") &&
           Expect(ResolveLocalUserSid(L"OTHER\\user", sid) == ERROR_INVALID_PARAMETER,
               L"Qualified names must be rejected.") &&
           Expect(ResolveLocalUserSid(L"", sid) == ERROR_INVALID_PARAMETER,
               L"An empty name must be rejected.");
}

[[nodiscard]] std::optional<WindowBordersCommand> Parse(
    std::initializer_list<const wchar_t*> arguments)
{
    std::vector<wchar_t*> argv {const_cast<wchar_t*>(L"launch-as-borders.exe")};
    for (const wchar_t* argument : arguments)
    {
        argv.push_back(const_cast<wchar_t*>(argument));
    }
    return ParseWindowBordersArguments(argv);
}

[[nodiscard]] bool TestArguments()
{
    const auto run = Parse({L"run", L"--user", L"A"});
    const auto start = Parse({L"start", L"--user", L"A"});
    const auto stop = Parse({L"stop"});
    return Expect(run && run->action == WindowBordersAction::Run && run->username == L"A",
               L"run --user <name> must parse.") &&
           Expect(start && start->action == WindowBordersAction::Start && start->username == L"A",
               L"start --user <name> must parse.") &&
           Expect(stop && stop->action == WindowBordersAction::Stop, L"stop must parse.") &&
           Expect(!Parse({}), L"No action must fail.") &&
           Expect(!Parse({L"--user", L"A"}), L"A missing action must fail.") &&
           Expect(!Parse({L"start", L"--user"}), L"A missing name must fail.") &&
           Expect(!Parse({L"start", L"--user", L""}), L"An empty name must fail.") &&
           Expect(!Parse({L"start", L"--user", L"A", L"B"}), L"Extra arguments must fail.") &&
           Expect(!Parse({L"stop", L"--user", L"A"}), L"stop takes no account.") &&
           Expect(!Parse({L"start", L"--color", L"A"}), L"Unknown options must fail.") &&
           Expect(!Parse({L"restart", L"--user", L"A"}), L"Unknown actions must fail.");
}

[[nodiscard]] UniqueHandle Start(const std::filesystem::path& executable, std::wstring arguments)
{
    arguments = L"\"" + executable.native() + L"\" " + arguments;
    STARTUPINFOW startup {.cb = sizeof(STARTUPINFOW)};
    PROCESS_INFORMATION process {};
    if (!CreateProcessW(executable.c_str(),
            arguments.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            nullptr,
            &startup,
            &process))
    {
        return {};
    }
    CloseHandle(process.hThread);
    return UniqueHandle(process.hProcess);
}

[[nodiscard]] bool TestStopPreservesOtherExecutable(const std::filesystem::path& borders)
{
    const launch_as::test::TemporaryDirectory temporary;
    const auto unrelatedDirectory = temporary.path() / L"unrelated";
    const auto stop = temporary.path() / L"launch-as-borders.exe";
    const auto unrelated = unrelatedDirectory / L"launch-as-borders.exe";
    std::wstring self;
    if (!Expect(temporary.created() && GetCurrentExecutablePath(self) == ERROR_SUCCESS &&
                    CreateDirectoryW(unrelatedDirectory.c_str(), nullptr) &&
                    CopyFileW(borders.c_str(), stop.c_str(), TRUE) &&
                    CopyFileW(self.c_str(), unrelated.c_str(), TRUE),
            L"Could not prepare two executables with the same basename."))
    {
        return false;
    }
    const auto otherProcess = Start(unrelated, L"--wait");
    if (!Expect(static_cast<bool>(otherProcess), L"Could not start the unrelated executable."))
    {
        return false;
    }
    const auto stopProcess = Start(stop, L"stop");
    const bool stopFinished =
        stopProcess && WaitForSingleObject(stopProcess.get(), 5000) == WAIT_OBJECT_0;
    const bool otherSurvived = WaitForSingleObject(otherProcess.get(), 0) == WAIT_TIMEOUT;
    TerminateProcess(otherProcess.get(), 0);
    WaitForSingleObject(otherProcess.get(), 5000);
    if (stopProcess && !stopFinished)
    {
        TerminateProcess(stopProcess.get(), 1);
        WaitForSingleObject(stopProcess.get(), 5000);
    }
    return Expect(stopFinished, L"The stop command did not finish.") &&
           Expect(otherSurvived, L"The stop command terminated an unrelated, same-name image.");
}

} // namespace

int wmain(int argc, wchar_t* argv[])
{
    if (argc == 2 && std::wstring_view(argv[1]) == L"--wait")
    {
        Sleep(10'000);
        return 0;
    }
    const bool passed = TestTokenMatchesOnlyItsAccount() & TestUnknownAccountIsRejected() &
                        TestArguments() & (argc == 2 && TestStopPreservesOtherExecutable(argv[1]));
    return passed ? 0 : 1;
}
