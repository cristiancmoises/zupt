// SPDX-License-Identifier: AGPL-3.0-or-later
// Native hosted-Windows integration test for read-only raw-disk backup.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <winioctl.h>
#include <virtdisk.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stddef.h>

#pragma comment(lib, "virtdisk.lib")
#pragma comment(lib, "ole32.lib")

#define IMAGE_BYTES (16ULL * 1024ULL * 1024ULL)
#define VHD_FOOTER_BYTES 512U
#define IO_CHUNK_BYTES (64U * 1024U)

typedef struct {
    DWORD volume_serial;
    DWORD index_high;
    DWORD index_low;
    DWORD links;
} FileIdentity;

static int fail(const wchar_t *step, DWORD error) {
    fwprintf(stderr, L"virtual-disk fixture failed at %ls (win32=%lu)\n", step,
             (unsigned long)error);
    return 1;
}

static int get_env(const wchar_t *name, wchar_t *buffer, DWORD capacity) {
    DWORD length = GetEnvironmentVariableW(name, buffer, capacity);
    return length != 0 && length < capacity;
}

static int hosted_runner_guard(wchar_t *runner_temp, size_t capacity) {
    wchar_t value[64];
    wchar_t full_temp[MAX_PATH];
    wchar_t volume_root[MAX_PATH];
    DWORD length;
    if (!get_env(L"GITHUB_ACTIONS", value, (DWORD)_countof(value)) ||
        _wcsicmp(value, L"true") != 0) {
        return 0;
    }
    if (!get_env(L"RUNNER_ENVIRONMENT", value, (DWORD)_countof(value)) ||
        _wcsicmp(value, L"github-hosted") != 0) {
        return 0;
    }
    if (!get_env(L"RUNNER_TEMP", runner_temp, (DWORD)capacity)) {
        return 0;
    }
    length = GetFullPathNameW(runner_temp, (DWORD)_countof(full_temp), full_temp, NULL);
    if (length == 0 || length >= _countof(full_temp)) {
        return 0;
    }
    if (!GetVolumePathNameW(full_temp, volume_root, (DWORD)_countof(volume_root))) {
        return 0;
    }
    if (GetDriveTypeW(volume_root) != DRIVE_FIXED) {
        return 0;
    }
    if (wcslen(full_temp) + 1 > capacity) {
        return 0;
    }
    wcscpy_s(runner_temp, capacity, full_temp);
    return 1;
}

/* GetLastError reports API failures. Give data mismatches their own error and
   report only the inspected field, never an identifier or payload bytes. */
static int vhd_value_matches(const wchar_t *field, uint64_t actual, uint64_t expected) {
    if (actual == expected) {
        return 1;
    }
    fwprintf(stderr, L"unexpected %ls: got %llu, expected %llu\n", field,
             (unsigned long long)actual, (unsigned long long)expected);
    SetLastError(ERROR_INVALID_DATA);
    return 0;
}

static int regular_file_identity(HANDLE file, FileIdentity *identity, ULONGLONG *size) {
    BY_HANDLE_FILE_INFORMATION info;
    FILE_ATTRIBUTE_TAG_INFO tag;
    if (!vhd_value_matches(L"file type", GetFileType(file), FILE_TYPE_DISK) ||
        !GetFileInformationByHandle(file, &info) ||
        !GetFileInformationByHandleEx(file, FileAttributeTagInfo, &tag, sizeof(tag))) {
        return 0;
    }
    const DWORD unsafe_attributes = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT;
    if (!vhd_value_matches(L"directory/reparse attribute bits",
                           (info.dwFileAttributes | tag.FileAttributes) & unsafe_attributes, 0) ||
        !vhd_value_matches(L"file link count", info.nNumberOfLinks, 1)) {
        return 0;
    }
    identity->volume_serial = info.dwVolumeSerialNumber;
    identity->index_high = info.nFileIndexHigh;
    identity->index_low = info.nFileIndexLow;
    identity->links = info.nNumberOfLinks;
    *size = ((ULONGLONG)info.nFileSizeHigh << 32) | info.nFileSizeLow;
    return 1;
}

static int same_file(FileIdentity left, FileIdentity right) {
    return left.volume_serial == right.volume_serial &&
           left.index_high == right.index_high &&
           left.index_low == right.index_low && left.links == right.links;
}

static int path_is_new(const wchar_t *path) {
    DWORD attributes = GetFileAttributesW(path);
    return attributes == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
}

static uint32_t read_be32(const BYTE *bytes) {
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

static uint64_t read_be64(const BYTE *bytes) {
    return ((uint64_t)read_be32(bytes) << 32) | read_be32(bytes + 4);
}

static uint8_t pattern_byte(uint64_t offset) {
    if (offset < 512 || offset >= IMAGE_BYTES - 512) {
        return 0;
    }
    uint64_t value = offset + 0x9e3779b97f4a7c15ULL;
    value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
    value ^= value >> 31;
    return (uint8_t)(value >> 56);
}

static void fill_pattern(BYTE *buffer, size_t length, uint64_t offset) {
    size_t index;
    for (index = 0; index < length; ++index) {
        buffer[index] = pattern_byte(offset + index);
    }
}

static int seek_to(HANDLE file, uint64_t offset) {
    LARGE_INTEGER position;
    position.QuadPart = (LONGLONG)offset;
    return SetFilePointerEx(file, position, NULL, FILE_BEGIN) != 0;
}

static int read_exact(HANDLE file, BYTE *buffer, DWORD length) {
    DWORD received = 0;
    return ReadFile(file, buffer, length, &received, NULL) &&
           vhd_value_matches(L"bytes read from fixture file", received, length);
}

static int write_exact(HANDLE file, const BYTE *buffer, DWORD length) {
    DWORD written = 0;
    return WriteFile(file, buffer, length, &written, NULL) && written == length;
}

static int verify_footer(HANDLE file, const GUID *expected_id) {
    BYTE footer[VHD_FOOTER_BYTES];
    uint32_t sum = 0;
    size_t index;
    _Static_assert(sizeof(GUID) == 16, "VHD identifier must be 16 bytes");
    if (!seek_to(file, IMAGE_BYTES) || !read_exact(file, footer, sizeof(footer))) {
        return 0;
    }
    for (index = 0; index < sizeof(footer); ++index) {
        if (index < 64 || index >= 68) {
            sum += footer[index];
        }
    }
    /* The Microsoft fixed-VHD provider stores this field in Windows GUID
       layout, while the adjacent numeric footer fields are big-endian. */
    return vhd_value_matches(L"VHD footer cookie match", memcmp(footer, "conectix", 8) == 0, 1) &&
           vhd_value_matches(L"VHD format version", read_be32(footer + 12), 0x00010000UL) &&
           vhd_value_matches(L"fixed VHD data offset", read_be64(footer + 16), UINT64_MAX) &&
           vhd_value_matches(L"VHD original size", read_be64(footer + 40), IMAGE_BYTES) &&
           vhd_value_matches(L"VHD current size", read_be64(footer + 48), IMAGE_BYTES) &&
           vhd_value_matches(L"VHD disk type", read_be32(footer + 60), 2) &&
           vhd_value_matches(L"VHD identifier match",
                             memcmp(footer + 68, expected_id, sizeof(*expected_id)) == 0, 1) &&
           vhd_value_matches(L"VHD footer checksum", read_be32(footer + 64), ~sum);
}

static DWORD virtual_disk_identifier(HANDLE disk, GUID *identifier) {
    GET_VIRTUAL_DISK_INFO info;
    ULONG size = sizeof(info);
    ULONG used = 0;
    memset(&info, 0, sizeof(info));
    info.Version = GET_VIRTUAL_DISK_INFO_IDENTIFIER;
    {
        DWORD status = GetVirtualDiskInformation(disk, &size, &info, &used);
        if (status != ERROR_SUCCESS) {
            return status;
        }
    }
    if (used < offsetof(GET_VIRTUAL_DISK_INFO, Identifier) + sizeof(info.Identifier)) {
        return ERROR_INVALID_DATA;
    }
    *identifier = info.Identifier;
    return ERROR_SUCCESS;
}

static DWORD virtual_disk_size(HANDLE disk, ULONGLONG *size, ULONG *sector_size) {
    GET_VIRTUAL_DISK_INFO info;
    ULONG bytes = sizeof(info);
    ULONG used = 0;
    memset(&info, 0, sizeof(info));
    info.Version = GET_VIRTUAL_DISK_INFO_SIZE;
    {
        DWORD status = GetVirtualDiskInformation(disk, &bytes, &info, &used);
        if (status != ERROR_SUCCESS) {
            return status;
        }
    }
    if (used < offsetof(GET_VIRTUAL_DISK_INFO, Size) + sizeof(info.Size)) {
        return ERROR_INVALID_DATA;
    }
    *size = info.Size.VirtualSize;
    *sector_size = info.Size.SectorSize;
    return ERROR_SUCCESS;
}

static DWORD physical_path(HANDLE disk, wchar_t *path, ULONG path_bytes) {
    ULONG bytes = path_bytes;
    size_t capacity;
    if (path_bytes < sizeof(wchar_t) || path_bytes % sizeof(wchar_t) != 0) {
        return ERROR_INVALID_PARAMETER;
    }
    capacity = path_bytes / sizeof(wchar_t);
    wmemset(path, 0, capacity);
    DWORD status = GetVirtualDiskPhysicalPath(disk, &bytes, path);
    if (status == ERROR_SUCCESS) {
        if (bytes < sizeof(wchar_t) || bytes > path_bytes ||
            bytes % sizeof(wchar_t) != 0 || path[0] == L'\0' ||
            wmemchr(path, L'\0', capacity) == NULL) {
            return ERROR_INVALID_DATA;
        }
    }
    return status;
}

static int canonical_physical_drive_path(const wchar_t *path, DWORD *device_number) {
    static const wchar_t prefix[] = L"\\\\.\\PhysicalDrive";
    const wchar_t *digits;
    unsigned long value = 0;
    if (wcsncmp(path, prefix, _countof(prefix) - 1) != 0) {
        return 0;
    }
    digits = path + _countof(prefix) - 1;
    if (*digits == L'\0' || (*digits == L'0' && digits[1] != L'\0')) {
        return 0;
    }
    while (*digits) {
        if (*digits < L'0' || *digits > L'9') {
            return 0;
        }
        if (value > (MAXDWORD - (unsigned long)(*digits - L'0')) / 10) {
            return 0;
        }
        value = value * 10 + (unsigned long)(*digits - L'0');
        ++digits;
    }
    *device_number = (DWORD)value;
    return 1;
}

static DWORD verify_virtual_device(const wchar_t *path, HANDLE *held_handle,
                                  DWORD path_number, STORAGE_DEVICE_NUMBER *number) {
    HANDLE device;
    GET_LENGTH_INFORMATION length;
    STORAGE_PROPERTY_QUERY query;
    STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR alignment;
    DWORD returned = 0;
    BOOL ok;
    device = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (device == INVALID_HANDLE_VALUE) {
        return GetLastError();
    }
    ok = DeviceIoControl(device, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, number,
                         sizeof(*number), &returned, NULL);
    if (!ok ||
        returned < sizeof(*number) || number->DeviceType != FILE_DEVICE_DISK ||
        number->DeviceNumber != path_number) {
        DWORD error = ok ? ERROR_INVALID_DATA : GetLastError();
        CloseHandle(device);
        return error;
    }
    memset(&length, 0, sizeof(length));
    returned = 0;
    ok = DeviceIoControl(device, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &length,
                         sizeof(length), &returned, NULL);
    if (!ok ||
        returned < sizeof(length) || length.Length.QuadPart != (LONGLONG)IMAGE_BYTES) {
        DWORD error = ok ? ERROR_INVALID_DATA : GetLastError();
        CloseHandle(device);
        return error;
    }
    memset(&query, 0, sizeof(query));
    query.PropertyId = StorageAccessAlignmentProperty;
    query.QueryType = PropertyStandardQuery;
    memset(&alignment, 0, sizeof(alignment));
    returned = 0;
    ok = DeviceIoControl(device, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                         &alignment, sizeof(alignment), &returned, NULL);
    if (!ok ||
        returned < sizeof(alignment) || alignment.BytesPerLogicalSector != 512 ||
        alignment.BytesPerPhysicalSector < 512 ||
        (alignment.BytesPerPhysicalSector & (alignment.BytesPerPhysicalSector - 1)) != 0) {
        DWORD error = ok ? ERROR_INVALID_DATA : GetLastError();
        CloseHandle(device);
        return error;
    }
    returned = 0;
    if (DeviceIoControl(device, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0, &returned, NULL)) {
        CloseHandle(device);
        return ERROR_ACCESS_DENIED; /* The attached test disk must be read-only. */
    }
    if (GetLastError() != ERROR_WRITE_PROTECT) {
        DWORD error = GetLastError();
        CloseHandle(device);
        return error ? error : ERROR_INVALID_DATA;
    }
    *held_handle = device;
    return ERROR_SUCCESS;
}

static int write_vhd_payload(HANDLE file) {
    BYTE buffer[IO_CHUNK_BYTES];
    uint64_t offset;
    for (offset = 0; offset < IMAGE_BYTES; offset += sizeof(buffer)) {
        fill_pattern(buffer, sizeof(buffer), offset);
        if (!seek_to(file, offset) || !write_exact(file, buffer, sizeof(buffer))) {
            return 0;
        }
    }
    return FlushFileBuffers(file) != 0;
}

static int compare_restored(const wchar_t *path) {
    BYTE actual[IO_CHUNK_BYTES];
    BYTE expected[IO_CHUNK_BYTES];
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    FileIdentity identity;
    ULONGLONG size;
    uint64_t offset;
    if (file == INVALID_HANDLE_VALUE) {
        return 0;
    }
    if (!regular_file_identity(file, &identity, &size) || size != IMAGE_BYTES) {
        CloseHandle(file);
        return 0;
    }
    for (offset = 0; offset < IMAGE_BYTES; offset += sizeof(actual)) {
        fill_pattern(expected, sizeof(expected), offset);
        if (!seek_to(file, offset) || !read_exact(file, actual, sizeof(actual)) ||
            memcmp(actual, expected, sizeof(actual)) != 0) {
            CloseHandle(file);
            return 0;
        }
    }
    CloseHandle(file);
    return 1;
}

static DWORD run_cli(const wchar_t *exe, const wchar_t *work, const wchar_t *command) {
    STARTUPINFOW startup;
    PROCESS_INFORMATION process;
    wchar_t mutable_command[512];
    DWORD exit_code;
    memset(&startup, 0, sizeof(startup));
    memset(&process, 0, sizeof(process));
    startup.cb = sizeof(startup);
    if (wcslen(command) + 1 > _countof(mutable_command)) {
        return ERROR_BUFFER_OVERFLOW;
    }
    wcscpy_s(mutable_command, _countof(mutable_command), command);
    if (!CreateProcessW(exe, mutable_command, NULL, NULL, FALSE, 0, NULL, work,
                        &startup, &process)) {
        return GetLastError();
    }
    if (WaitForSingleObject(process.hProcess, 90000) != WAIT_OBJECT_0) {
        TerminateProcess(process.hProcess, ERROR_TIMEOUT);
        WaitForSingleObject(process.hProcess, 5000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return ERROR_TIMEOUT;
    }
    if (!GetExitCodeProcess(process.hProcess, &exit_code)) {
        exit_code = GetLastError();
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return exit_code;
}

int wmain(int argc, wchar_t **argv) {
    wchar_t runner_temp[MAX_PATH];
    wchar_t work[MAX_PATH];
    wchar_t vhd_path[MAX_PATH];
    wchar_t restored_path[MAX_PATH];
    wchar_t exe[MAX_PATH];
    wchar_t id_text[40];
    wchar_t raw_path[32768];
    wchar_t returned_path[32768];
    wchar_t volume_root[MAX_PATH];
    wchar_t cli_command[512];
    GUID identifier;
    VIRTUAL_STORAGE_TYPE storage_type;
    CREATE_VIRTUAL_DISK_PARAMETERS create_parameters;
    OPEN_VIRTUAL_DISK_PARAMETERS open_parameters;
    ATTACH_VIRTUAL_DISK_PARAMETERS attach_parameters;
    HANDLE created = INVALID_HANDLE_VALUE;
    HANDLE disk = INVALID_HANDLE_VALUE;
    HANDLE vhd_file = INVALID_HANDLE_VALUE;
    HANDLE raw_device = INVALID_HANDLE_VALUE;
    FileIdentity initial_file_id;
    FileIdentity current_file_id;
    ULONGLONG file_size = 0;
    ULONGLONG virtual_size = 0;
    ULONG sector_size = 0;
    STORAGE_DEVICE_NUMBER device_number;
    ULONG path_bytes = sizeof(raw_path);
    DWORD status = ERROR_SUCCESS;
    DWORD path_number = 0;
    BOOL ok = FALSE;
    int attached = 0;
    int result = 1;

    if (argc != 2 || !hosted_runner_guard(runner_temp, _countof(runner_temp))) {
        return fail(L"hosted Windows runner guard", ERROR_ACCESS_DENIED);
    }
    {
        DWORD exe_length = GetFullPathNameW(argv[1], (DWORD)_countof(exe), exe, NULL);
        if (exe_length == 0 || exe_length >= _countof(exe)) {
            return fail(L"resolve executable path", GetLastError());
        }
    }
    {
        HRESULT hr = CoCreateGuid(&identifier);
        if (hr != S_OK) {
            return fail(L"create fixture identity", (DWORD)hr);
        }
        if (!StringFromGUID2(&identifier, id_text, (int)_countof(id_text))) {
            return fail(L"format fixture identity", ERROR_INVALID_DATA);
        }
    }
    if (!GetVolumePathNameW(exe, volume_root, (DWORD)_countof(volume_root)) ||
        GetDriveTypeW(volume_root) != DRIVE_FIXED) {
        return fail(L"validate CLI executable path", ERROR_INVALID_NAME);
    }
    if (_snwprintf_s(work, _countof(work), _TRUNCATE, L"%ls\\zupt-vhd-%ls", runner_temp,
                     id_text + 1) < 0 || !CreateDirectoryW(work, NULL)) {
        return fail(L"create unique fixture directory", GetLastError());
    }
    if (_snwprintf_s(vhd_path, _countof(vhd_path), _TRUNCATE, L"%ls\\source.vhd", work) < 0) {
        return fail(L"build VHD path", ERROR_BUFFER_OVERFLOW);
    }
    if (_snwprintf_s(restored_path, _countof(restored_path), _TRUNCATE,
                     L"%ls\\restored.img", work) < 0) {
        return fail(L"build restored image path", ERROR_BUFFER_OVERFLOW);
    }
    {
        wchar_t archive_path[MAX_PATH];
        if (_snwprintf_s(archive_path, _countof(archive_path), _TRUNCATE,
                         L"%ls\\backup.zupt", work) < 0 ||
            !path_is_new(vhd_path) || !path_is_new(archive_path) ||
            !path_is_new(restored_path)) {
            return fail(L"require new fixture-owned paths", ERROR_ALREADY_EXISTS);
        }
    }

    memset(&storage_type, 0, sizeof(storage_type));
    storage_type.DeviceId = VIRTUAL_STORAGE_TYPE_DEVICE_VHD;
    storage_type.VendorId = VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT;
    memset(&create_parameters, 0, sizeof(create_parameters));
    create_parameters.Version = CREATE_VIRTUAL_DISK_VERSION_1;
    create_parameters.Version1.UniqueId = identifier;
    create_parameters.Version1.MaximumSize = IMAGE_BYTES;
    create_parameters.Version1.BlockSizeInBytes = 0;
    create_parameters.Version1.SectorSizeInBytes = 512;
    create_parameters.Version1.ParentPath = NULL;
    create_parameters.Version1.SourcePath = NULL;
    {
        HANDLE candidate = INVALID_HANDLE_VALUE;
        /* Version 1 creation needs CREATE access; NONE is for version 2. */
        status = CreateVirtualDisk(&storage_type, vhd_path, VIRTUAL_DISK_ACCESS_CREATE, NULL,
                                   CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION, 0,
                                   &create_parameters, NULL, &candidate);
        if (status == ERROR_SUCCESS) {
            created = candidate;
        }
    }
    if (status != ERROR_SUCCESS) {
        fail(L"create fixed VHD v1", status);
        goto done;
    }
    if (!CloseHandle(created)) {
        fail(L"close created VHD handle", GetLastError());
        goto done;
    }
    created = INVALID_HANDLE_VALUE;

    vhd_file = CreateFileW(vhd_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                           NULL);
    if (vhd_file == INVALID_HANDLE_VALUE ||
        !regular_file_identity(vhd_file, &initial_file_id, &file_size) ||
        !vhd_value_matches(L"fixed VHD file size", file_size, IMAGE_BYTES + VHD_FOOTER_BYTES) ||
        !verify_footer(vhd_file, &identifier)) {
        fail(L"verify newly created VHD file identity and footer", GetLastError());
        goto done;
    }
    if (!write_vhd_payload(vhd_file) ||
        !regular_file_identity(vhd_file, &current_file_id, &file_size) ||
        !vhd_value_matches(L"seeded VHD file identity match",
                           same_file(initial_file_id, current_file_id), 1) ||
        !vhd_value_matches(L"fixed VHD file size", file_size, IMAGE_BYTES + VHD_FOOTER_BYTES) ||
        !verify_footer(vhd_file, &identifier)) {
        fail(L"seed fixed VHD payload without changing footer", GetLastError());
        goto done;
    }
    if (!CloseHandle(vhd_file)) {
        fail(L"close VHD payload handle", GetLastError());
        goto done;
    }
    vhd_file = INVALID_HANDLE_VALUE;

    memset(&open_parameters, 0, sizeof(open_parameters));
    open_parameters.Version = OPEN_VIRTUAL_DISK_VERSION_1;
    open_parameters.Version1.RWDepth = 0;
    {
        HANDLE candidate = INVALID_HANDLE_VALUE;
        status = OpenVirtualDisk(&storage_type, vhd_path,
                                 VIRTUAL_DISK_ACCESS_ATTACH_RO | VIRTUAL_DISK_ACCESS_GET_INFO |
                                     VIRTUAL_DISK_ACCESS_DETACH,
                                 OPEN_VIRTUAL_DISK_FLAG_NONE, &open_parameters, &candidate);
        if (status == ERROR_SUCCESS) {
            disk = candidate;
        }
    }
    if (status != ERROR_SUCCESS) {
        fail(L"reopen exact VHD path", status);
        goto done;
    }
    {
        GUID reopened_id;
        FileIdentity reopened_file_id;
        ULONGLONG reopened_size = 0;
        vhd_file = CreateFileW(vhd_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (vhd_file == INVALID_HANDLE_VALUE ||
            !regular_file_identity(vhd_file, &reopened_file_id, &reopened_size) ||
            !vhd_value_matches(L"reopened VHD file identity match",
                               same_file(initial_file_id, reopened_file_id), 1) ||
            !vhd_value_matches(L"reopened VHD file size", reopened_size,
                               IMAGE_BYTES + VHD_FOOTER_BYTES) ||
            !verify_footer(vhd_file, &identifier)) {
            fail(L"recheck VHD file identity before attach", GetLastError());
            goto done;
        }
        if (!CloseHandle(vhd_file)) {
            fail(L"close reopened VHD verification handle", GetLastError());
            goto done;
        }
        vhd_file = INVALID_HANDLE_VALUE;
        status = virtual_disk_identifier(disk, &reopened_id);
        if (status != ERROR_SUCCESS || memcmp(&identifier, &reopened_id, sizeof(identifier)) != 0) {
            fail(L"verify VHD API identifier before attach", status ? status : ERROR_INVALID_DATA);
            goto done;
        }
        status = virtual_disk_size(disk, &virtual_size, &sector_size);
        if (status != ERROR_SUCCESS || virtual_size != IMAGE_BYTES || sector_size != 512) {
            fail(L"verify VHD API capacity before attach", status ? status : ERROR_INVALID_DATA);
            goto done;
        }
    }

    memset(&attach_parameters, 0, sizeof(attach_parameters));
    attach_parameters.Version = ATTACH_VIRTUAL_DISK_VERSION_1;
    status = AttachVirtualDisk(disk, NULL,
                               ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY |
                                   ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
                               0, &attach_parameters, NULL);
    if (status != ERROR_SUCCESS) {
        fail(L"attach exact VHD read-only without drive letter", status);
        goto done;
    }
    attached = 1;
    status = physical_path(disk, raw_path, path_bytes);
    if (status != ERROR_SUCCESS || !canonical_physical_drive_path(raw_path, &path_number)) {
        fail(L"obtain canonical physical path from held VHD", status ? status : ERROR_INVALID_NAME);
        goto done;
    }
    {
        GUID attached_id;
        status = virtual_disk_identifier(disk, &attached_id);
        if (status != ERROR_SUCCESS || memcmp(&identifier, &attached_id, sizeof(identifier)) != 0) {
            fail(L"verify attached VHD identifier", status ? status : ERROR_INVALID_DATA);
            goto done;
        }
        status = virtual_disk_size(disk, &virtual_size, &sector_size);
        if (status != ERROR_SUCCESS || virtual_size != IMAGE_BYTES || sector_size != 512) {
            fail(L"verify attached VHD capacity", status ? status : ERROR_INVALID_DATA);
            goto done;
        }
    }
    status = verify_virtual_device(raw_path, &raw_device, path_number, &device_number);
    if (status != ERROR_SUCCESS) {
        fail(L"verify returned virtual device identity, length, and read-only state", status);
        goto done;
    }
    status = physical_path(disk, returned_path, sizeof(returned_path));
    if (status != ERROR_SUCCESS || wcscmp(raw_path, returned_path) != 0) {
        fail(L"recheck returned device path before product I/O", status ? status : ERROR_INVALID_DATA);
        goto done;
    }

    if (_snwprintf_s(cli_command, _countof(cli_command), _TRUNCATE,
                     L"zupt.exe disk backup backup.zupt %ls", raw_path) < 0) {
        fail(L"build controlled backup command", ERROR_BUFFER_OVERFLOW);
        goto done;
    }
    status = run_cli(exe, work, cli_command);
    if (status != 0) {
        fail(L"Rust raw-device backup", status);
        goto done;
    }
    status = physical_path(disk, returned_path, sizeof(returned_path));
    if (status != ERROR_SUCCESS || wcscmp(raw_path, returned_path) != 0) {
        fail(L"verify VHD path after raw backup", status ? status : ERROR_INVALID_DATA);
        goto done;
    }
    {
        GUID final_id;
        STORAGE_DEVICE_NUMBER final_number;
        GET_LENGTH_INFORMATION final_length;
        DWORD returned = 0;
        memset(&final_number, 0, sizeof(final_number));
        memset(&final_length, 0, sizeof(final_length));
        status = virtual_disk_identifier(disk, &final_id);
        if (status != ERROR_SUCCESS) {
            fail(L"recheck VHD identifier after backup", status);
            goto done;
        }
        if (memcmp(&identifier, &final_id, sizeof(identifier)) != 0) {
            fail(L"verify same raw device after backup", ERROR_INVALID_DATA);
            goto done;
        }
        ok = DeviceIoControl(raw_device, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0,
                             &final_number, sizeof(final_number), &returned, NULL);
        if (!ok) {
            fail(L"recheck raw device number after backup", GetLastError());
            goto done;
        }
        if (returned < sizeof(final_number) ||
            memcmp(&device_number, &final_number, sizeof(device_number)) != 0) {
            fail(L"verify same raw device after backup", ERROR_INVALID_DATA);
            goto done;
        }
        returned = 0;
        ok = DeviceIoControl(raw_device, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &final_length,
                             sizeof(final_length), &returned, NULL);
        if (!ok ||
            returned < sizeof(final_length) || final_length.Length.QuadPart != (LONGLONG)IMAGE_BYTES) {
            fail(L"verify raw device capacity after backup",
                 ok ? ERROR_INVALID_DATA : GetLastError());
            goto done;
        }
    }

    status = run_cli(exe, work, L"zupt.exe disk restore backup.zupt restored.img");
    if (status != 0) {
        fail(L"restore disk image to regular file", status);
        goto done;
    }
    if (!compare_restored(restored_path)) {
        fail(L"compare restored bytes with known VHD payload", GetLastError());
        goto done;
    }
    fwprintf(stdout, L"PASS: raw backup read-only VHD fixture\n");
    result = 0;

done:
    if (raw_device != INVALID_HANDLE_VALUE) {
        CloseHandle(raw_device);
    }
    if (vhd_file != INVALID_HANDLE_VALUE) {
        CloseHandle(vhd_file);
    }
    if (disk != INVALID_HANDLE_VALUE) {
        if (attached) {
            status = DetachVirtualDisk(disk, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
            if (status != ERROR_SUCCESS) {
                fail(L"detach exact VHD; fixture files retained", status);
                result = 1;
            } else {
                attached = 0;
            }
        }
        CloseHandle(disk);
    }
    if (created != INVALID_HANDLE_VALUE) {
        CloseHandle(created);
    }
    return result;
}
