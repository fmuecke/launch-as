// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "LauncherOptions.h"

#include <cstddef>
#include <iostream>
#include <optional>
#include <string_view>

namespace launch_as
{
void PrintUsage()
{
    std::wcerr << LR"usage(Usage:
  launch-as.exe [run] --user <launch-as-user>
                      [--mode console|interactive]
                      [--workspace <directory>]
                      [--restrict-access] [--low-integrity] [--log]
                      [--allow-container-creation]
                      [--share-logon-sid [--allow-caller-access]]
                      -- <absolute-executable> [arguments...]

  Starts a console session by default, or a GUI process on the caller's shared desktop in
  interactive mode, through launch-as-broker. Create or take over the account first with the
  elevated launch-as-admin command. The client never accepts or stores passwords.

  The workspace becomes the child's initial current directory. Specify it for
  restricted launches. Ordinary launches default to the caller's current directory.

  --restrict-access uses a write-restricted token and temporarily denies other local folders.
  Read access remains available to Windows, Program Files, the profile, and the workspace.
  Account ACLs are checked on each launch and restored when its last session closes.
  Individual file DACLs stay unchanged; file-ID opens and loose ancestor files are unrestricted.

  --low-integrity lowers token integrity and persistently labels the target user's profile
  and workspace Low, where account permissions allow.

  --log appends launch steps and folder deny/exclusion decisions to
  %LOCALAPPDATA%\launch-as\launch-as.log for the caller.

  --allow-container-creation lets the child start AppContainer-based sandboxes (for example
  wxc-exec process containers). Console mode grants containers access to the session's hidden
  console window station. Interactive mode also leases the caller session's
  AppContainerNamedObjects directory, so the child can create objects there.

  --share-logon-sid requires --mode interactive. It shares the caller's logon SID for
  native theming and orange window borders. A restricted token keeps the child away from
  caller processes and named objects that admit only that SID. Programs with their own
  sandbox, such as Chromium-based ones, may not start under it.

  --allow-caller-access requires --share-logon-sid and removes that restricted token. SECURITY: the child can then read the memory of caller processes, terminate
  them and use caller named objects wherever their ACLs admit the caller's logon SID.
  --restrict-access and --low-integrity do not restore that separation. Confine untrusted
  workloads separately, for example in a validated MXC setup. Combining
  --share-logon-sid with --restrict-access or --allow-container-creation requires this option.


)usage";
    std::wcerr << std::endl;
}

std::optional<Options> ParseOptions(std::span<wchar_t*> arguments)
{
    if (arguments.size() < 2)
    {
        return std::nullopt;
    }

    const bool explicitRun = std::wstring_view(arguments[1]) == L"run";
    const std::size_t firstOptionIndex = explicitRun ? 2 : 1;

    Options options;
    bool processArgumentsStarted = false;
    bool modeSeen = false;
    for (std::size_t index = firstOptionIndex; index < arguments.size(); ++index)
    {
        const std::wstring_view name(arguments[index]);
        if (name == L"--")
        {
            processArgumentsStarted = true;
            for (++index; index < arguments.size(); ++index)
            {
                options.processArguments.emplace_back(arguments[index]);
            }
            break;
        }
        if (name == L"--log")
        {
            if (options.log)
            {
                return std::nullopt;
            }
            options.log = true;
            continue;
        }
        if (name == L"--restrict-access")
        {
            if (options.restrictAccess)
            {
                return std::nullopt;
            }
            options.restrictAccess = true;
            continue;
        }
        if (name == L"--low-integrity")
        {
            if (options.lowIntegrity)
            {
                return std::nullopt;
            }
            options.lowIntegrity = true;
            continue;
        }
        if (name == L"--allow-container-creation")
        {
            if (options.allowContainerCreation)
            {
                return std::nullopt;
            }
            options.allowContainerCreation = true;
            continue;
        }
        if (name == L"--share-logon-sid")
        {
            if (options.shareLogonSid)
            {
                return std::nullopt;
            }
            options.shareLogonSid = true;
            continue;
        }
        if (name == L"--allow-caller-access")
        {
            if (options.allowCallerAccess)
            {
                return std::nullopt;
            }
            options.allowCallerAccess = true;
            continue;
        }
        if (index + 1 >= arguments.size())
        {
            return std::nullopt;
        }
        const std::wstring_view value(arguments[++index]);

        if (name == L"--user")
        {
            options.username = value;
        }
        else if (name == L"--workspace")
        {
            options.workspace = value;
        }
        else if (name == L"--mode" && !modeSeen)
        {
            modeSeen = true;
            if (value == L"console")
            {
                options.sessionMode = SessionMode::Console;
            }
            else if (value == L"interactive")
            {
                options.sessionMode = SessionMode::Interactive;
            }
            else
            {
                return std::nullopt;
            }
        }
        else
        {
            return std::nullopt;
        }
    }

    // The restricted token that protects the caller cannot also carry --restrict-access, and
    // starting containers under it is unsupported.
    const bool restrictsCallerObjects = options.shareLogonSid && !options.allowCallerAccess;
    if ((options.allowCallerAccess && !options.shareLogonSid) ||
        (restrictsCallerObjects && (options.restrictAccess || options.allowContainerCreation)) ||
        (options.shareLogonSid && options.sessionMode != SessionMode::Interactive) ||
        options.username.empty() || options.username.find_first_of(L"\\/@") != std::wstring::npos)
    {
        return std::nullopt;
    }
    if (!processArgumentsStarted || options.processArguments.empty())
    {
        return std::nullopt;
    }
    options.executablePath = options.processArguments.front();
    options.processArguments.erase(options.processArguments.begin());
    return options;
}

} // namespace launch_as
