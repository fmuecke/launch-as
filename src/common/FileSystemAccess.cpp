// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "FileSystemAccess.h"

#include <filesystem>
#include <utility>
#include <winternl.h>
namespace launch_as
{
namespace
{
DWORD SetObjectSecurity(
    HANDLE object, SECURITY_INFORMATION information, PSECURITY_DESCRIPTOR descriptor)
{
    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr)
    {
        return GetLastError();
    }
    using SetSecurityObject = NTSTATUS(NTAPI*)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
    const auto setSecurity =
        reinterpret_cast<SetSecurityObject>(GetProcAddress(ntdll, "NtSetSecurityObject"));
    if (setSecurity == nullptr)
    {
        return GetLastError();
    }
    const auto statusToError = reinterpret_cast<decltype(&RtlNtStatusToDosError)>(
        GetProcAddress(ntdll, "RtlNtStatusToDosError"));
    if (statusToError == nullptr)
    {
        return GetLastError();
    }
    const NTSTATUS status = setSecurity(object, information, descriptor);
    return status < 0 ? statusToError(status) : ERROR_SUCCESS;
}
DWORD OpenPinnedRelative(HANDLE parent, std::wstring_view name, DWORD access, UniqueHandle& object,
    bool overlapped = false)
{
    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr)
    {
        return GetLastError();
    }
    const auto createFile =
        reinterpret_cast<decltype(&NtCreateFile)>(GetProcAddress(ntdll, "NtCreateFile"));
    if (createFile == nullptr)
    {
        return GetLastError();
    }
    const auto statusToError = reinterpret_cast<decltype(&RtlNtStatusToDosError)>(
        GetProcAddress(ntdll, "RtlNtStatusToDosError"));
    if (statusToError == nullptr)
    {
        return GetLastError();
    }
    UNICODE_STRING component {};
    component.Length = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    component.MaximumLength = component.Length;
    component.Buffer = const_cast<PWSTR>(name.data());
    OBJECT_ATTRIBUTES attributes {};
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = parent;
    attributes.ObjectName = &component;
    // Preserve the enumerated spelling, including in case-sensitive directories.
    IO_STATUS_BLOCK statusBlock {};
    HANDLE rawObject = nullptr;
    const NTSTATUS status = createFile(&rawObject,
        access | SYNCHRONIZE,
        &attributes,
        &statusBlock,
        nullptr,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT | FILE_OPEN_FOR_BACKUP_INTENT |
            (overlapped ? 0 : FILE_SYNCHRONOUS_IO_NONALERT),
        nullptr,
        0);
    if (status < 0)
    {
        return statusToError(status);
    }
    object.reset(rawObject);
    return ERROR_SUCCESS;
}
} // namespace

DWORD OpenPlainDirectoryPath(
    std::wstring_view directory, DWORD access, std::vector<UniqueHandle>& components)
{
    const auto path = std::filesystem::path(directory).lexically_normal();
    const auto root = path.root_path();
    if (!path.is_absolute() || path.native().starts_with(L"\\\\") ||
        path.native().find(L':', 2) != std::wstring::npos ||
        GetDriveTypeW(root.c_str()) == DRIVE_REMOTE)
    {
        return ERROR_BAD_PATHNAME;
    }

    UniqueHandle parent(CreateFileW(root.c_str(),
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!parent)
    {
        return GetLastError();
    }
    const auto checkDirectory = [](HANDLE object) -> DWORD
    {
        FILE_ATTRIBUTE_TAG_INFO attributes {};
        if (!GetFileInformationByHandleEx(
                object, FileAttributeTagInfo, &attributes, sizeof(attributes)))
        {
            return GetLastError();
        }
        if ((attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            return ERROR_BAD_PATHNAME;
        }
        return (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ? ERROR_SUCCESS
                                                                           : ERROR_DIRECTORY;
    };
    DWORD error = checkDirectory(parent.get());
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    components.push_back(std::move(parent));
    for (const auto& component : path.relative_path())
    {
        if (component.empty()) // Trailing separator.
        {
            continue;
        }
        UniqueHandle child;
        error = OpenRelativeFile(components.back().get(), component.native(), access, child);
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        error = checkDirectory(child.get());
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        components.push_back(std::move(child));
    }
    return ERROR_SUCCESS;
}

DWORD OpenRelativeFile(HANDLE parent, std::wstring_view name, DWORD access, UniqueHandle& object)
{
    // Exactly one component: no intermediate path can traverse a newly introduced junction.
    if (name.empty() || name == L"." || name == L".." ||
        name.find_first_of(L"\\/:") != std::wstring_view::npos || name.size() > 32'767)
    {
        return ERROR_BAD_PATHNAME;
    }
    return OpenPinnedRelative(parent, name, access, object);
}

DWORD ReopenPinnedFile(HANDLE object, DWORD access, UniqueHandle& reopened, bool overlapped)
{
    // An empty native name reopens RootDirectory itself without resolving its ancestors.
    return OpenPinnedRelative(object, L"", access, reopened, overlapped);
}

DWORD SetObjectDacl(HANDLE object, PACL dacl, SECURITY_DESCRIPTOR_CONTROL control)
{
    // The set-only REQ bit tells the kernel to retain the AUTO_INHERITED state. We preserve
    // existing inherited ACEs and add only non-inheritable denies, so no tree walk is needed.
    if ((control & SE_DACL_AUTO_INHERITED) != 0)
    {
        control |= SE_DACL_AUTO_INHERIT_REQ;
    }
    SECURITY_DESCRIPTOR descriptor {};
    if (!InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&descriptor, TRUE, dacl, FALSE) ||
        !SetSecurityDescriptorControl(&descriptor,
            SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED | SE_DACL_AUTO_INHERIT_REQ,
            control & (SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED | SE_DACL_AUTO_INHERIT_REQ)))
    {
        return GetLastError();
    }
    const SECURITY_INFORMATION information =
        DACL_SECURITY_INFORMATION |
        ((control & SE_DACL_PROTECTED) != 0 ? PROTECTED_DACL_SECURITY_INFORMATION
                                            : UNPROTECTED_DACL_SECURITY_INFORMATION);
    return SetObjectSecurity(object, information, &descriptor);
}

DWORD SetObjectLabel(HANDLE object, PACL label)
{
    SECURITY_DESCRIPTOR descriptor {};
    if (!InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorSacl(&descriptor, TRUE, label, FALSE))
    {
        return GetLastError();
    }
    return SetObjectSecurity(object, LABEL_SECURITY_INFORMATION, &descriptor);
}

} // namespace launch_as
