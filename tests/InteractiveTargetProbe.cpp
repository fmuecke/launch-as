// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include <Windows.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sddl.h>
#include <string>
#include <string_view>
#include <uxtheme.h>
#include <vector>
#include <winternl.h>

namespace
{

[[nodiscard]] std::string NarrowAscii(std::wstring_view value)
{
    std::string result;
    result.reserve(value.size());
    for (const wchar_t character : value)
    {
        result.push_back(static_cast<char>(character));
    }
    return result;
}

[[nodiscard]] DWORD ReadUserObjectName(HANDLE object, std::wstring& name)
{
    name.clear();
    DWORD required = 0;
    GetUserObjectInformationW(object, UOI_NAME, nullptr, 0, &required);
    const DWORD sizeError = GetLastError();
    if (sizeError != ERROR_INSUFFICIENT_BUFFER || required < sizeof(wchar_t))
    {
        return sizeError;
    }
    std::vector<wchar_t> buffer(required / sizeof(wchar_t));
    if (!GetUserObjectInformationW(object, UOI_NAME, buffer.data(), required, &required))
    {
        const DWORD nameError = GetLastError();
        return nameError;
    }
    name.assign(buffer.data());
    return ERROR_SUCCESS;
}

[[nodiscard]] DWORD ReadTokenLogonSid(std::wstring& sidText)
{
    sidText.clear();
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        const DWORD tokenError = GetLastError();
        return tokenError;
    }
    DWORD required = 0;
    GetTokenInformation(token, TokenLogonSid, nullptr, 0, &required);
    const DWORD sizeError = GetLastError();
    if (sizeError != ERROR_INSUFFICIENT_BUFFER || required == 0)
    {
        CloseHandle(token);
        return sizeError;
    }
    std::vector<BYTE> buffer(required);
    if (!GetTokenInformation(token, TokenLogonSid, buffer.data(), required, &required))
    {
        const DWORD sidError = GetLastError();
        CloseHandle(token);
        return sidError;
    }
    CloseHandle(token);
    const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(buffer.data());
    if (groups->GroupCount != 1 || !IsValidSid(groups->Groups[0].Sid))
    {
        return ERROR_INVALID_SID;
    }
    PWSTR rawSid = nullptr;
    if (!ConvertSidToStringSidW(groups->Groups[0].Sid, &rawSid))
    {
        const DWORD conversionError = GetLastError();
        return conversionError;
    }
    sidText = rawSid;
    LocalFree(rawSid);
    return ERROR_SUCCESS;
}

LRESULT CALLBACK WindowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_DESTROY)
    {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

[[nodiscard]] bool IsAppContainerProcess()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        return false;
    }
    DWORD isAppContainer = 0;
    DWORD returned = 0;
    const BOOL read = GetTokenInformation(
        token, TokenIsAppContainer, &isAppContainer, sizeof(isAppContainer), &returned);
    CloseHandle(token);
    return read && isAppContainer != 0;
}

// An AppContainer resolves Local\ names in its own namespace. Open the caller session's object
// by its NT path so the check exercises the AppContainer access check instead.
[[nodiscard]] DWORD OpenCallerSessionEvent(std::wstring_view localName, DWORD sessionId)
{
    constexpr std::wstring_view prefix = L"Local\\";
    if (localName.substr(0, prefix.size()) != prefix)
    {
        return ERROR_INVALID_NAME;
    }
    using NtOpenEventFunction = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    using RtlNtStatusToDosErrorFunction = ULONG(NTAPI*)(LONG);
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto openEvent =
        reinterpret_cast<NtOpenEventFunction>(GetProcAddress(ntdll, "NtOpenEvent"));
    const auto toDosError = reinterpret_cast<RtlNtStatusToDosErrorFunction>(
        GetProcAddress(ntdll, "RtlNtStatusToDosError"));
    if (openEvent == nullptr || toDosError == nullptr)
    {
        return ERROR_PROC_NOT_FOUND;
    }
    std::wstring path = L"\\Sessions\\" + std::to_wstring(sessionId) + L"\\BaseNamedObjects\\";
    path += localName.substr(prefix.size());
    UNICODE_STRING name {};
    name.Buffer = path.data();
    name.Length = static_cast<USHORT>(path.size() * sizeof(wchar_t));
    name.MaximumLength = name.Length;
    OBJECT_ATTRIBUTES attributes {};
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = &name;
    attributes.Attributes = OBJ_CASE_INSENSITIVE;
    HANDLE event = nullptr;
    const LONG status = openEvent(&event, SYNCHRONIZE, &attributes);
    if (event != nullptr)
    {
        CloseHandle(event);
    }
    return status == 0 ? ERROR_SUCCESS : toDosError(status);
}

[[nodiscard]] DWORD ReadIntegrityRid(DWORD& rid)
{
    rid = 0;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        return GetLastError();
    }
    alignas(TOKEN_MANDATORY_LABEL)
        BYTE buffer[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE] {};
    DWORD returned = 0;
    const BOOL read =
        GetTokenInformation(token, TokenIntegrityLevel, buffer, sizeof(buffer), &returned);
    const DWORD error = read ? ERROR_SUCCESS : GetLastError();
    CloseHandle(token);
    if (read)
    {
        PSID sid = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buffer)->Label.Sid;
        rid = *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1U);
    }
    return error;
}

// Stands in for a caller process. It explicitly grants the caller's logon SID read and terminate
// access at Medium integrity, so only the target's token can cause a denial.
[[nodiscard]] int RunCallerProcess(const wchar_t* readyPath)
{
    std::wstring logonSid;
    const DWORD sidError = ReadTokenLogonSid(logonSid);
    if (sidError != ERROR_SUCCESS)
    {
        return static_cast<int>(sidError);
    }
    const std::wstring sddl =
        L"D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x11;;;" + logonSid + L")S:(ML;;NWNR;;;ME)";
    static_assert((PROCESS_VM_READ | PROCESS_TERMINATE) == 0x11);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
    {
        return static_cast<int>(GetLastError());
    }
    const BOOL set = SetKernelObjectSecurity(
        GetCurrentProcess(), DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, descriptor);
    const DWORD setError = set ? ERROR_SUCCESS : GetLastError();
    LocalFree(descriptor);
    if (setError != ERROR_SUCCESS)
    {
        return static_cast<int>(setError);
    }
    std::ofstream ready {std::filesystem::path(readyPath)};
    ready << "ready\n";
    ready.close();
    if (!ready)
    {
        return ERROR_WRITE_FAULT;
    }
    // The test stops this process; the limit only covers an aborted run.
    Sleep(300'000);
    return ERROR_SUCCESS;
}

} // namespace

int wmain(int argumentCount, wchar_t* arguments[])
{
    if (argumentCount == 3 && std::wstring_view(arguments[1]) == L"--caller-process")
    {
        return RunCallerProcess(arguments[2]);
    }
    // Controlled access runs wait for <report>.finish, with duration as a watchdog.
    // report, title, duration, [caller event, [allow-caller-access|deny-caller-access, caller PID]]
    const bool waitForFinish = argumentCount == 7;
    const std::wstring_view callerAccess(waitForFinish ? arguments[5] : L"");
    if ((argumentCount != 4 && argumentCount != 5 && argumentCount != 7) ||
        (argumentCount == 7 && callerAccess != L"allow-caller-access" &&
            callerAccess != L"deny-caller-access"))
    {
        return ERROR_INVALID_PARAMETER;
    }
    wchar_t* durationEnd = nullptr;
    const unsigned long duration = wcstoul(arguments[3], &durationEnd, 10);
    if (durationEnd == arguments[3] || *durationEnd != L'\0' || duration == 0 || duration > 30'000)
    {
        return ERROR_INVALID_PARAMETER;
    }

    DWORD processSessionId = 0;
    const bool sessionRead =
        ProcessIdToSessionId(GetCurrentProcessId(), &processSessionId) != FALSE;
    const DWORD sessionError = sessionRead ? ERROR_SUCCESS : GetLastError();
    std::wstring windowStationName;
    const DWORD windowStationError =
        ReadUserObjectName(GetProcessWindowStation(), windowStationName);
    std::wstring desktopName;
    const DWORD desktopError =
        ReadUserObjectName(GetThreadDesktop(GetCurrentThreadId()), desktopName);
    std::wstring logonSid;
    const DWORD logonSidError = ReadTokenLogonSid(logonSid);

    // Win32 initializes the session's named-object directory even for an unnamed mutex.
    HANDLE mutex = CreateMutexExW(nullptr, nullptr, 0, SYNCHRONIZE | MUTEX_MODIFY_STATE);
    const DWORD mutexError = mutex != nullptr ? ERROR_SUCCESS : GetLastError();
    const std::wstring mutexName =
        L"Local\\launch-as-interactive-mutex-" + std::to_wstring(GetCurrentProcessId());
    HANDLE namedMutex =
        CreateMutexExW(nullptr, mutexName.c_str(), 0, SYNCHRONIZE | MUTEX_MODIFY_STATE);
    const DWORD namedMutexError = namedMutex != nullptr ? ERROR_SUCCESS : GetLastError();
    const std::wstring eventName =
        L"Global\\launch-as-interactive-event-" + std::to_wstring(GetCurrentProcessId());
    HANDLE event = CreateEventExW(nullptr, eventName.c_str(), 0, SYNCHRONIZE);
    const DWORD eventError = event != nullptr ? ERROR_SUCCESS : GetLastError();
    HANDLE openedEvent = OpenEventW(SYNCHRONIZE, FALSE, eventName.c_str());
    const DWORD openEventError = openedEvent != nullptr ? ERROR_SUCCESS : GetLastError();
    const bool appContainer = IsAppContainerProcess();
    const bool callerEventChecked = argumentCount >= 5;
    const bool allowCallerEvent = callerAccess == L"allow-caller-access";
    const DWORD callerProcessId =
        argumentCount == 7 ? static_cast<DWORD>(wcstoul(arguments[6], nullptr, 10)) : 0;
    const auto openCallerProcess = [&](DWORD access) -> DWORD
    {
        if (callerProcessId == 0)
        {
            return ERROR_ACCESS_DENIED;
        }
        const HANDLE process = OpenProcess(access, FALSE, callerProcessId);
        if (process == nullptr)
        {
            return GetLastError();
        }
        CloseHandle(process);
        return ERROR_SUCCESS;
    };
    const DWORD callerReadError = openCallerProcess(PROCESS_VM_READ);
    const DWORD callerTerminateError = openCallerProcess(PROCESS_TERMINATE);
    const DWORD expectedCallerProcessError = allowCallerEvent ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
    const bool callerProcessAccessMatches = callerReadError == expectedCallerProcessError &&
                                            callerTerminateError == expectedCallerProcessError;
    DWORD integrityRid = 0;
    const DWORD integrityError = ReadIntegrityRid(integrityRid);
    HANDLE callerEvent = callerEventChecked && !appContainer
                             ? OpenEventW(SYNCHRONIZE, FALSE, arguments[4])
                             : nullptr;
    const DWORD callerEventError = !callerEventChecked ? ERROR_ACCESS_DENIED
                                   : appContainer
                                       ? OpenCallerSessionEvent(arguments[4], processSessionId)
                                   : callerEvent != nullptr ? ERROR_SUCCESS
                                                            : GetLastError();
    for (HANDLE handle : {mutex, namedMutex, event, openedEvent, callerEvent})
    {
        if (handle != nullptr)
        {
            CloseHandle(handle);
        }
    }

    const wchar_t className[] = L"LaunchAsInteractiveTargetProbeWindow";
    WNDCLASSW windowClass {};
    windowClass.lpfnWndProc = WindowProcedure;
    windowClass.hInstance = GetModuleHandleW(nullptr);
    windowClass.lpszClassName = className;
    const ATOM classAtom = RegisterClassW(&windowClass);
    const DWORD classError = classAtom != 0 ? ERROR_SUCCESS : GetLastError();
    HWND window = nullptr;
    DWORD windowError = classError;
    if (classAtom != 0)
    {
        window = CreateWindowExW(0,
            className,
            arguments[2],
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            480,
            240,
            nullptr,
            nullptr,
            windowClass.hInstance,
            nullptr);
        windowError = window != nullptr ? ERROR_SUCCESS : GetLastError();
    }
    if (window != nullptr)
    {
        ShowWindow(window, SW_SHOW);
        UpdateWindow(window);
    }
    HTHEME theme = window != nullptr ? OpenThemeData(window, L"BUTTON") : nullptr;
    const bool themed = theme != nullptr;
    if (theme != nullptr)
    {
        CloseThemeData(theme);
    }

    // Containers have no access to the Global\ namespace without a capability.
    const bool globalEventsWork =
        appContainer || (eventError == ERROR_SUCCESS && openEventError == ERROR_SUCCESS);
    const DWORD expectedCallerEventError = allowCallerEvent ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
    const bool success = sessionRead && windowStationError == ERROR_SUCCESS &&
                         desktopError == ERROR_SUCCESS && logonSidError == ERROR_SUCCESS &&
                         mutexError == ERROR_SUCCESS && namedMutexError == ERROR_SUCCESS &&
                         globalEventsWork && callerEventError == expectedCallerEventError &&
                         callerProcessAccessMatches && integrityError == ERROR_SUCCESS &&
                         window != nullptr;
    const std::filesystem::path reportPath(arguments[1]);
    std::ofstream result(reportPath, std::ios::binary | std::ios::trunc);
    if (!result)
    {
        if (window != nullptr)
        {
            DestroyWindow(window);
        }
        return ERROR_OPEN_FAILED;
    }
    result << "processSessionId=" << processSessionId << '\n';
    result << "sessionError=" << sessionError << '\n';
    result << "processWindowStation=" << NarrowAscii(windowStationName) << '\n';
    result << "windowStationError=" << windowStationError << '\n';
    result << "threadDesktop=" << NarrowAscii(desktopName) << '\n';
    result << "desktopError=" << desktopError << '\n';
    result << "tokenLogonSid=" << NarrowAscii(logonSid) << '\n';
    result << "logonSidError=" << logonSidError << '\n';
    result << "mutexError=" << mutexError << '\n';
    result << "namedMutexError=" << namedMutexError << '\n';
    result << "globalEventError=" << eventError << '\n';
    result << "openGlobalEventError=" << openEventError << '\n';
    result << "callerEventError=" << callerEventError << '\n';
    result << "callerEventChecked=" << (callerEventChecked ? "true" : "false") << '\n';
    result << "callerProcessReadError=" << callerReadError << '\n';
    result << "callerProcessTerminateError=" << callerTerminateError << '\n';
    result << "tokenIntegrityRid=" << integrityRid << '\n';
    result << "windowCreated=" << (window != nullptr ? "true" : "false") << '\n';
    result << "windowError=" << windowError << '\n';
    result << "tokenAppContainer=" << (appContainer ? "true" : "false") << '\n';
    result << "windowThemed=" << (themed ? "true" : "false") << '\n';
    result << "probeSucceeded=" << (success ? "true" : "false") << '\n';
    result.close();
    if (!result.good() || !success)
    {
        if (window != nullptr)
        {
            DestroyWindow(window);
        }
        return ERROR_ACCESS_DENIED;
    }

    const std::filesystem::path finishPath = reportPath.native() + L".finish";
    const ULONGLONG deadline = GetTickCount64() + duration;
    const UINT_PTR timer = SetTimer(window, 1, waitForFinish ? 50 : duration, nullptr);
    if (timer == 0)
    {
        const DWORD timerError = GetLastError();
        DestroyWindow(window);
        return static_cast<int>(timerError);
    }
    MSG message {};
    BOOL received = FALSE;
    while ((received = GetMessageW(&message, nullptr, 0, 0)) > 0)
    {
        if (message.message == WM_TIMER && message.hwnd == window && message.wParam == timer)
        {
            if (!waitForFinish)
            {
                DestroyWindow(window);
                return ERROR_SUCCESS;
            }
            if (GetFileAttributesW(finishPath.c_str()) != INVALID_FILE_ATTRIBUTES)
            {
                result.open(reportPath, std::ios::binary | std::ios::app);
                result << "finishAcknowledged=true\n";
                result.close();
                DestroyWindow(window);
                return result ? ERROR_SUCCESS : ERROR_WRITE_FAULT;
            }
            if (GetTickCount64() >= deadline)
            {
                DestroyWindow(window);
                return WAIT_TIMEOUT;
            }
            continue;
        }
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return received == -1 ? static_cast<int>(GetLastError()) : ERROR_SUCCESS;
}
