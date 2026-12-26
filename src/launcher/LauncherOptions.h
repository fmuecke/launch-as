// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include "AppContainerOptions.h"
#include "ExitCodes.h"

#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace launch_as
{

enum class SessionMode
{
    Console,
    Interactive
};

struct Options
{
    std::wstring username;
    std::filesystem::path workspace;
    std::filesystem::path executablePath;
    std::vector<std::wstring> processArguments;
    SessionMode sessionMode = SessionMode::Console;
    bool restrictAccess = false;
    bool lowIntegrity = false;
    bool log = false;
    bool allowContainerCreation = false;
    bool shareLogonSid = false;
    bool allowCallerAccess = false;
    AppContainerOptions appContainer;
};

void PrintUsage();

[[nodiscard]] std::optional<Options> ParseOptions(std::span<wchar_t*> arguments);

} // namespace launch_as
