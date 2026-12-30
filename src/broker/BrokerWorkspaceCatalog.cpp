// SPDX-FileCopyrightText: 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-only
// Project: https://github.com/fmuecke/launch-as

#include "BrokerWorkspaceCatalog.h"

#include "BrokerDataDirectory.h"

#include <array>
#include <cstring>
#include <filesystem>
#include <sddl.h>

namespace launch_as::broker
{
namespace
{
constexpr DWORD RecordVersion = 1;
constexpr DWORD MaximumPathCharacters = 32'768;
constexpr std::wstring_view RecordExtension = L".workspace-grant";

struct RecordHeader
{
    DWORD version = RecordVersion;
    DWORD pathCharacters = 0;
    DWORD volumeCharacters = 0;
    DWORD ruleMask = 0;
    DWORD existingChildren = 0;
    DWORD revoking = 0;
    FILE_ID_INFO identity {};
    FILE_ID_DESCRIPTOR openId {};
};

DWORD AccountPrefix(PSID sid, std::wstring& prefix)
{
    LocalAllocation<LPWSTR> text;
    if (!ConvertSidToStringSidW(sid, text.address()))
    {
        return GetLastError();
    }
    prefix = L"workspace-" + std::wstring(text.get()) + L"-";
    return ERROR_SUCCESS;
}

DWORD ReadRecord(const std::filesystem::path& path, WorkspaceGrantRecord& record)
{
    UniqueHandle file(CreateFileW(path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!file)
    {
        return GetLastError();
    }
    FILE_ATTRIBUTE_TAG_INFO attributes {};
    if (!GetFileInformationByHandleEx(
            file.get(), FileAttributeTagInfo, &attributes, sizeof(attributes)))
    {
        return GetLastError();
    }
    if ((attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
        0)
    {
        return ERROR_INVALID_DATA;
    }
    RecordHeader header;
    const auto read = [&](void* data, DWORD size) -> DWORD
    {
        DWORD received = 0;
        if (!ReadFile(file.get(), data, size, &received, nullptr))
        {
            return GetLastError();
        }
        return received == size ? ERROR_SUCCESS : ERROR_INVALID_DATA;
    };
    DWORD error = read(&header, sizeof(header));
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    if (header.version != RecordVersion || header.pathCharacters == 0 ||
        header.pathCharacters >= MaximumPathCharacters || header.volumeCharacters != 49 ||
        (header.ruleMask & ~WorkspaceGrantMask) != 0 || header.revoking > 1 ||
        header.existingChildren > MaximumWorkspaceTreeObjects ||
        header.openId.dwSize != sizeof(FILE_ID_DESCRIPTOR) ||
        (header.openId.Type != FileIdType && header.openId.Type != ExtendedFileIdType))
    {
        return ERROR_INVALID_DATA;
    }
    record.path.resize(header.pathCharacters);
    record.volume.resize(header.volumeCharacters);
    error = read(record.path.data(), header.pathCharacters * sizeof(wchar_t));
    if (error == ERROR_SUCCESS)
    {
        error = read(record.volume.data(), header.volumeCharacters * sizeof(wchar_t));
    }
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    if (!record.volume.starts_with(L"\\\\?\\Volume{") || !record.volume.ends_with(L"}\\") ||
        record.volume.find(L'\0') != std::wstring::npos ||
        record.path.find(L'\0') != std::wstring::npos)
    {
        return ERROR_INVALID_DATA;
    }
    std::vector<WorkspaceFileId> existing(header.existingChildren);
    if (!existing.empty())
    {
        error =
            read(existing.data(), static_cast<DWORD>(existing.size() * sizeof(WorkspaceFileId)));
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
    }
    record.ownership.existingChildren.insert(existing.begin(), existing.end());
    record.ownership.rules = header.ruleMask;
    record.identity = header.identity;
    record.openId = header.openId;
    record.revoking = header.revoking != 0;
    record.recordPath = path.native();
    return ERROR_SUCCESS;
}

} // namespace

bool SameWorkspaceIdentity(const FILE_ID_INFO& left, const FILE_ID_INFO& right)
{
    return left.VolumeSerialNumber == right.VolumeSerialNumber &&
           std::memcmp(&left.FileId, &right.FileId, sizeof(left.FileId)) == 0;
}

DWORD IdentifyWorkspace(HANDLE root, WorkspaceGrantRecord& record)
{
    if (!GetFileInformationByHandleEx(root, FileIdInfo, &record.identity, sizeof(record.identity)))
    {
        return GetLastError();
    }
    std::array<wchar_t, 16> filesystem {};
    if (!GetVolumeInformationByHandleW(root,
            nullptr,
            0,
            nullptr,
            nullptr,
            nullptr,
            filesystem.data(),
            static_cast<DWORD>(filesystem.size())))
    {
        return GetLastError();
    }
    record.openId.dwSize = sizeof(record.openId);
    if (std::wstring_view(filesystem.data()) == L"NTFS")
    {
        BY_HANDLE_FILE_INFORMATION information {};
        if (!GetFileInformationByHandle(root, &information))
        {
            return GetLastError();
        }
        record.openId.Type = FileIdType;
        record.openId.FileId.LowPart = information.nFileIndexLow;
        record.openId.FileId.HighPart = static_cast<LONG>(information.nFileIndexHigh);
    }
    else
    {
        record.openId.Type = ExtendedFileIdType;
        record.openId.ExtendedFileId = record.identity.FileId;
    }
    return ERROR_SUCCESS;
}

DWORD LoadWorkspaceGrants(PSID sid, std::vector<WorkspaceGrantRecord>& records)
{
    std::wstring directory, prefix;
    DWORD error = GetBrokerDataDirectoryPath(directory);
    if (error == ERROR_SUCCESS)
    {
        error = AccountPrefix(sid, prefix);
    }
    if (error != ERROR_SUCCESS)
    {
        return error;
    }
    std::error_code iterationError;
    const std::filesystem::directory_iterator end;
    for (std::filesystem::directory_iterator it(directory, iterationError); it != end;
        it.increment(iterationError))
    {
        const auto name = it->path().filename().native();
        if (name.starts_with(prefix) && name.ends_with(RecordExtension))
        {
            error = ReadRecord(it->path(), records.emplace_back());
            if (error != ERROR_SUCCESS)
            {
                return error;
            }
        }
    }
    return iterationError ? static_cast<DWORD>(iterationError.value()) : ERROR_SUCCESS;
}

DWORD StoreWorkspaceGrant(PSID sid, WorkspaceGrantRecord& record)
{
    if (record.recordPath.empty())
    {
        std::wstring directory, prefix, id;
        DWORD error = GetBrokerDataDirectoryPath(directory);
        if (error == ERROR_SUCCESS)
        {
            error = AccountPrefix(sid, prefix);
        }
        if (error != ERROR_SUCCESS)
        {
            return error;
        }
        if (!CreateGuidString(id))
        {
            return ERROR_GEN_FAILURE;
        }
        record.recordPath = directory + L"\\" + prefix + id + std::wstring(RecordExtension);
    }
    const RecordHeader header {
        .pathCharacters = static_cast<DWORD>(record.path.size()),
        .volumeCharacters = static_cast<DWORD>(record.volume.size()),
        .ruleMask = record.ownership.rules,
        .existingChildren = static_cast<DWORD>(record.ownership.existingChildren.size()),
        .revoking = record.revoking ? 1UL : 0UL,
        .identity = record.identity,
        .openId = record.openId
    };
    const std::wstring temporary = record.recordPath + L".tmp";
    UniqueHandle file(CreateFileW(temporary.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!file)
    {
        return GetLastError();
    }
    const std::vector<WorkspaceFileId> existing(
        record.ownership.existingChildren.begin(), record.ownership.existingChildren.end());
    DWORD error = ERROR_SUCCESS;
    const auto write = [&](const void* data, DWORD size)
    {
        if (error != ERROR_SUCCESS || size == 0)
        {
            return;
        }
        DWORD sent = 0;
        if (!WriteFile(file.get(), data, size, &sent, nullptr))
        {
            error = GetLastError();
        }
        else if (sent != size)
        {
            error = ERROR_WRITE_FAULT;
        }
    };
    write(&header, sizeof(header));
    write(record.path.data(), header.pathCharacters * sizeof(wchar_t));
    write(record.volume.data(), header.volumeCharacters * sizeof(wchar_t));
    write(existing.data(), header.existingChildren * sizeof(WorkspaceFileId));
    if (error == ERROR_SUCCESS && !FlushFileBuffers(file.get()))
    {
        error = GetLastError();
    }
    file.reset();
    if (error == ERROR_SUCCESS && !MoveFileExW(temporary.c_str(),
                                      record.recordPath.c_str(),
                                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    {
        error = GetLastError();
    }
    if (error != ERROR_SUCCESS)
    {
        DeleteFileW(temporary.c_str());
    }
    return error;
}

DWORD DeleteWorkspaceGrant(const WorkspaceGrantRecord& record)
{
    return DeleteFileW(record.recordPath.c_str()) ? ERROR_SUCCESS : GetLastError();
}

DWORD OpenRecordedWorkspace(const WorkspaceGrantRecord& record, UniqueHandle& root)
{
    UniqueHandle volume(CreateFileW(record.volume.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!volume)
    {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ? ERROR_NOT_READY
                                                                              : error;
    }
    auto id = record.openId;
    root.reset(OpenFileById(volume.get(),
        &id,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT));
    if (!root)
    {
        const DWORD error = GetLastError();
        // NTFS reports an invalid file ID for a deleted object.
        return error == ERROR_INVALID_PARAMETER && id.Type == FileIdType ? ERROR_FILE_NOT_FOUND
                                                                         : error;
    }
    FILE_ID_INFO identity {};
    if (!GetFileInformationByHandleEx(root.get(), FileIdInfo, &identity, sizeof(identity)))
    {
        return GetLastError();
    }
    return SameWorkspaceIdentity(record.identity, identity) ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

} // namespace launch_as::broker
