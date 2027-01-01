// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "PseudoConsoleHostInvocation.h"
#include "TestSupport.h"

#include <array>

int wmain()
{
    using namespace launch_as;
    std::array arguments {
        L"host.exe",
        L"--internal-pseudoconsole-host",
        L"--pipe-in",
        L"in",
        L"--pipe-out",
        L"out",
        L"--pipe-resize",
        L"resize",
        L"--",
        L"C:\\agent.exe",
        L"--allow-container-creation"
    };
    std::array<wchar_t*, arguments.size()> mutableArguments {};
    for (std::size_t index = 0; index < arguments.size(); ++index)
    {
        mutableArguments[index] = const_cast<wchar_t*>(arguments[index]);
    }
    PseudoConsoleHostInvocation invocation;
    if (!Expect(ParsePseudoConsoleHostInvocation(mutableArguments, invocation) &&
                    invocation.processArguments ==
                        std::vector<std::wstring> {L"--allow-container-creation"},
            L"Internal invocation or child argument boundary was lost."))
    {
        return 1;
    }
    if (!Expect(!invocation.allowContainerCreation,
            L"Container creation was enabled without its host argument."))
    {
        return 1;
    }

    std::array containerArguments {
        L"host.exe",
        L"--internal-pseudoconsole-host",
        L"--allow-container-creation",
        L"--pipe-in",
        L"in",
        L"--pipe-out",
        L"out",
        L"--pipe-resize",
        L"resize",
        L"--",
        L"C:\\agent.exe",
        L"--allow-container-creation"
    };
    std::array<wchar_t*, containerArguments.size()> mutableContainerArguments {};
    for (std::size_t index = 0; index < containerArguments.size(); ++index)
    {
        mutableContainerArguments[index] = const_cast<wchar_t*>(containerArguments[index]);
    }
    PseudoConsoleHostInvocation containerInvocation;
    if (!Expect(ParsePseudoConsoleHostInvocation(mutableContainerArguments, containerInvocation) &&
                    containerInvocation.allowContainerCreation &&
                    containerInvocation.processArguments ==
                        std::vector<std::wstring> {L"--allow-container-creation"},
            L"Host container creation or the child argument boundary was lost."))
    {
        return 1;
    }
    std::array repeatedArguments {
        L"host.exe",
        L"--internal-pseudoconsole-host",
        L"--allow-container-creation",
        L"--allow-container-creation",
        L"--pipe-in",
        L"in",
        L"--pipe-out",
        L"out",
        L"--pipe-resize",
        L"resize",
        L"--",
        L"C:\\agent.exe"
    };
    std::array<wchar_t*, repeatedArguments.size()> mutableRepeatedArguments {};
    for (std::size_t index = 0; index < repeatedArguments.size(); ++index)
    {
        mutableRepeatedArguments[index] = const_cast<wchar_t*>(repeatedArguments[index]);
    }
    PseudoConsoleHostInvocation repeatedInvocation;
    return Expect(!ParsePseudoConsoleHostInvocation(mutableRepeatedArguments, repeatedInvocation),
               L"Repeated host container creation was accepted.")
               ? 0
               : 1;
}
