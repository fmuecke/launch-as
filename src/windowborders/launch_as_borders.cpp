// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "AccountWindowBorders.h"
#include "ExitCodes.h"
#include "LicenseHeader.h"
#include "Win32Support.h"
#include "WindowsCommandLine.h"

#include <array>
#include <cstddef>
#include <iostream>
#include <span>
#include <tlhelp32.h>

namespace
{

using namespace launch_as;

constexpr wchar_t ExecutableName[] = L"launch-as-borders.exe";

HANDLE stopEvent = nullptr;

BOOL WINAPI StopOnConsoleControl(DWORD)
{
    SetEvent(stopEvent);
    return TRUE;
}

void PrintUsage()
{
    std::wcerr
        << L"Usage:\n"
           L"  launch-as-borders.exe start --user <local account>   colour in the background\n"
           L"  launch-as-borders.exe stop                           stop instances of this "
           L"executable\n"
           L"  launch-as-borders.exe run --user <local account>     colour until Ctrl+C\n\n"
           L"Colours the window borders of every process that runs as the account,\n"
           L"contained or not. A visual aid, not a security boundary.\n";
}

[[nodiscard]] ExitCode RunInForeground(std::vector<BYTE> accountSid)
{
    const UniqueHandle stop(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stop)
    {
        const DWORD eventError = GetLastError();
        std::wcerr << L"Could not create the stop event: " << FormatWindowsError(eventError)
                   << L"\n";
        return ExitFailure;
    }
    // Without a console (started by `start`) the handler never fires; `stop` terminates us.
    stopEvent = stop.get();
    static_cast<void>(SetConsoleCtrlHandler(StopOnConsoleControl, TRUE));

    const AccountWindowBorders borders(std::move(accountSid));
    if (!borders.running())
    {
        std::wcerr << L"Could not start colouring window borders.\n";
        return ExitFailure;
    }
    WaitForSingleObject(stop.get(), INFINITE);
    return ExitSuccess;
}

[[nodiscard]] ExitCode StartInBackground(const std::wstring& username)
{
    std::wstring executable;
    const DWORD pathError = GetCurrentExecutablePath(executable);
    if (pathError != ERROR_SUCCESS)
    {
        std::wcerr << L"Could not locate launch-as-borders.exe: " << FormatWindowsError(pathError)
                   << L"\n";
        return ExitFailure;
    }
    const std::array<std::wstring, 3> arguments {L"run", L"--user", username};
    std::wstring commandLine = BuildWindowsCommandLine(executable, arguments);

    STARTUPINFOW startup {.cb = sizeof(STARTUPINFOW)};
    PROCESS_INFORMATION process {};
    if (!CreateProcessW(executable.c_str(),
            commandLine.data(),
            nullptr,
            nullptr,
            FALSE,
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            nullptr,
            nullptr,
            &startup,
            &process))
    {
        const DWORD createError = GetLastError();
        std::wcerr << L"Could not start the background instance: "
                   << FormatWindowsError(createError) << L"\n";
        return ExitFailure;
    }
    const UniqueHandle processHandle(process.hProcess);
    const UniqueHandle threadHandle(process.hThread);
    std::wcout << L"Colouring window borders of .\\" << username << L" in the background (PID "
               << process.dwProcessId << L"). Stop with: launch-as-borders.exe stop\n";
    return ExitSuccess;
}

[[nodiscard]] ExitCode StopAllInstances()
{
    std::wstring executable(32'768, L'\0');
    DWORD characters = static_cast<DWORD>(executable.size());
    if (!QueryFullProcessImageNameW(GetCurrentProcess(), 0, executable.data(), &characters))
    {
        const DWORD imageError = GetLastError();
        std::wcerr << L"Could not identify this executable: " << FormatWindowsError(imageError)
                   << L"\n";
        return ExitFailure;
    }
    executable.resize(characters);
    std::wstring image(32'768, L'\0');
    const UniqueHandle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot)
    {
        const DWORD snapshotError = GetLastError();
        std::wcerr << L"Could not list processes: " << FormatWindowsError(snapshotError) << L"\n";
        return ExitFailure;
    }
    PROCESSENTRY32W entry {.dwSize = sizeof(PROCESSENTRY32W)};
    unsigned stopped = 0;
    unsigned failed = 0;
    for (BOOL more = Process32FirstW(snapshot.get(), &entry); more;
        more = Process32NextW(snapshot.get(), &entry))
    {
        if (entry.th32ProcessID == GetCurrentProcessId() ||
            CompareStringOrdinal(entry.szExeFile, -1, ExecutableName, -1, TRUE) != CSTR_EQUAL)
        {
            continue;
        }
        const UniqueHandle process(OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, entry.th32ProcessID));
        if (!process)
        {
            const DWORD openError = GetLastError();
            std::wcerr << L"Could not stop PID " << entry.th32ProcessID << L": "
                       << FormatWindowsError(openError) << L"\n";
            ++failed;
            continue;
        }
        // Verify the image on the handle we will terminate. The snapshot PID may have been reused.
        characters = static_cast<DWORD>(image.size());
        if (!QueryFullProcessImageNameW(process.get(), 0, image.data(), &characters))
        {
            const DWORD imageError = GetLastError();
            std::wcerr << L"Could not identify PID " << entry.th32ProcessID << L": "
                       << FormatWindowsError(imageError) << L"\n";
            ++failed;
            continue;
        }
        if (std::wstring_view(image.data(), characters) != executable)
        {
            continue;
        }
        if (!TerminateProcess(process.get(), ExitSuccess))
        {
            const DWORD terminateError = GetLastError();
            std::wcerr << L"Could not stop PID " << entry.th32ProcessID << L": "
                       << FormatWindowsError(terminateError) << L"\n";
            ++failed;
            continue;
        }
        ++stopped;
    }
    std::wcout << L"Stopped " << stopped << L" instance(s).\n";
    if (failed != 0)
    {
        std::wcerr << L"Could not inspect or stop all candidate processes. "
                      L"Instances of other users may need an elevated stop.\n";
        return ExitFailure;
    }
    return ExitSuccess;
}

} // namespace

int wmain(int argc, wchar_t* argv[])
{
    ConfigureUserFacingOutput();

    const auto command =
        ParseWindowBordersArguments(std::span(argv, static_cast<std::size_t>(argc)));
    if (!command)
    {
        PrintLicenseHeader();
        PrintUsage();
        return static_cast<int>(ExitUsage);
    }
    if (command->action == WindowBordersAction::Stop)
    {
        return static_cast<int>(StopAllInstances());
    }

    std::vector<BYTE> accountSid;
    const DWORD resolveError = ResolveLocalUserSid(command->username, accountSid);
    if (resolveError != ERROR_SUCCESS)
    {
        std::wcerr << L"Could not resolve local account '" << command->username << L"': "
                   << FormatWindowsError(resolveError) << L"\n";
        return static_cast<int>(ExitFailure);
    }
    if (command->action == WindowBordersAction::Start)
    {
        return static_cast<int>(StartInBackground(command->username));
    }
    std::wcout << L"Colouring window borders of .\\" << command->username
               << L". Press Ctrl+C to stop.\n";
    std::wcout.flush();
    return static_cast<int>(RunInForeground(std::move(accountSid)));
}
