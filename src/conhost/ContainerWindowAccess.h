// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#pragma once

#include <Windows.h>
#include <string>

namespace launch_as
{

// Lets container processes started by the target initialize user32 on this process's window
// station, which otherwise grants only the managed account. Run as that account, which owns the
// window station; failureContext names the failing step.
[[nodiscard]] DWORD GrantContainerWindowAccess(std::wstring& failureContext);

} // namespace launch_as
