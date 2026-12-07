// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read-only access to explicitly named local Windows disk devices.

use std::{
    alloc::{alloc_zeroed, dealloc, Layout},
    ffi::c_void,
    fs::File,
    io::{self, Read},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, RawHandle},
    },
    path::{Path, PathBuf},
    ptr::NonNull,
};

type Handle = *mut c_void;

const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const INVALID_HANDLE_VALUE: isize = -1;

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

const FILE_DEVICE_DISK: u32 = 7;
const FILE_DEVICE_CD_ROM: u32 = 2;
const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405c;
const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002d_1080;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002d_1400;
const FSCTL_ALLOW_EXTENDED_DASD_IO: u32 = 0x0009_0083;
const STORAGE_ACCESS_ALIGNMENT_PROPERTY: u32 = 6;
const PROPERTY_STANDARD_QUERY: u32 = 0;

const MAX_SECTOR_SIZE: u32 = 1024 * 1024;
const ALIGNED_READ_SIZE: usize = 1024 * 1024;

#[repr(C)]
#[derive(Default)]
struct LengthInformation {
    length: i64,
}

#[repr(C)]
#[derive(Default)]
struct StorageDeviceNumber {
    device_type: u32,
    device_number: u32,
    partition_number: u32,
}

#[repr(C)]
struct StoragePropertyQuery {
    _property_id: u32,
    _query_type: u32,
    // The native structure has a four-byte tail for this member. Initializing
    // the complete input structure avoids passing uninitialized padding to the
    // kernel while preserving the documented ABI size.
    _additional_parameters: [u8; 4],
}

#[repr(C)]
#[derive(Default)]
struct StorageAccessAlignmentDescriptor {
    version: u32,
    size: u32,
    _bytes_per_cache_line: u32,
    _bytes_offset_for_cache_alignment: u32,
    bytes_per_logical_sector: u32,
    bytes_per_physical_sector: u32,
    _bytes_offset_for_sector_alignment: u32,
}

#[link(name = "kernel32")]
#[expect(
    unsafe_code,
    reason = "the Windows raw-device boundary uses system FFI"
)]
unsafe extern "system" {
    #[link_name = "CreateFileW"]
    fn create_file_w(
        name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: Handle,
    ) -> Handle;
    #[link_name = "GetDriveTypeW"]
    fn get_drive_type_w(root_path: *const u16) -> u32;
    #[link_name = "GetVolumeNameForVolumeMountPointW"]
    fn get_volume_name_for_volume_mount_point_w(
        mount_point: *const u16,
        volume_name: *mut u16,
        buffer_length: u32,
    ) -> i32;
    #[link_name = "DeviceIoControl"]
    fn device_io_control(
        device: Handle,
        control_code: u32,
        input: *mut c_void,
        input_length: u32,
        output: *mut c_void,
        output_length: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    #[link_name = "SetFilePointerEx"]
    fn set_file_pointer_ex(
        file: Handle,
        distance: i64,
        new_position: *mut i64,
        move_method: u32,
    ) -> i32;
    #[link_name = "ReadFile"]
    fn read_file(
        file: Handle,
        buffer: *mut c_void,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
}

/// Stable for the lifetime of a device connection and until removal or reboot.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RawDeviceIdentity {
    device_type: u32,
    device_number: u32,
    partition_number: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SectorGeometry {
    logical: u32,
    physical: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DevicePath {
    Physical(u32),
    Volume(u16),
    VolumeGuid([u16; 36]),
}

struct AlignedBuffer {
    pointer: NonNull<u8>,
    layout: Layout,
}

impl AlignedBuffer {
    fn new(length: usize, alignment: usize) -> io::Result<Self> {
        let layout = Layout::from_size_align(length, alignment)
            .map_err(|_| invalid_data("invalid aligned device buffer layout"))?;
        // SAFETY: `layout` is nonzero and valid. The allocation is owned and
        // released with the same layout in Drop.
        #[expect(
            unsafe_code,
            reason = "allocate initialized sector-aligned read storage"
        )]
        let pointer = unsafe { alloc_zeroed(layout) };
        let pointer = NonNull::new(pointer).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "device buffer allocation failed",
            )
        })?;
        Ok(Self { pointer, layout })
    }

    fn as_mut_slice(&mut self, length: usize) -> &mut [u8] {
        assert!(length <= self.layout.size());
        // SAFETY: the allocation covers `length` writable bytes and this
        // exclusive borrow prevents aliases while the slice is live.
        #[expect(
            unsafe_code,
            reason = "lend the owned aligned buffer for one synchronous read"
        )]
        unsafe {
            std::slice::from_raw_parts_mut(self.pointer.as_ptr(), length)
        }
    }

    fn as_slice(&self, length: usize) -> &[u8] {
        assert!(length <= self.layout.size());
        // SAFETY: the allocation covers `length` initialized bytes after a
        // successful read, and this shared borrow prevents mutation.
        #[expect(
            unsafe_code,
            reason = "read bytes already initialized by the device API"
        )]
        unsafe {
            std::slice::from_raw_parts(self.pointer.as_ptr(), length)
        }
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        // Wipe the bounded device-data scratch before releasing its allocation.
        // Volatile stores prevent the compiler from eliding the clearing pass.
        for index in 0..self.layout.size() {
            // SAFETY: `pointer` owns `layout.size()` writable bytes.
            #[expect(unsafe_code, reason = "clear sensitive bytes from aligned scratch")]
            unsafe {
                self.pointer.as_ptr().add(index).write_volatile(0);
            }
        }
        // SAFETY: `pointer` was allocated with this exact layout in `new`.
        #[expect(unsafe_code, reason = "release the owned aligned device buffer")]
        unsafe {
            dealloc(self.pointer.as_ptr(), self.layout);
        }
    }
}

struct AlignedReader {
    buffer: AlignedBuffer,
    geometry: SectorGeometry,
    capacity: u64,
    fetched: u64,
    delivered: u64,
    buffered: usize,
    position: usize,
    failed: bool,
}

impl AlignedReader {
    fn new(capacity: u64, geometry: SectorGeometry) -> io::Result<Self> {
        validate_geometry(capacity, geometry.logical, geometry.physical)?;
        let buffer = AlignedBuffer::new(
            ALIGNED_READ_SIZE,
            geometry.logical.max(geometry.physical) as usize,
        )?;
        Ok(Self {
            buffer,
            geometry,
            capacity,
            fetched: 0,
            delivered: 0,
            buffered: 0,
            position: 0,
            failed: false,
        })
    }

    fn read_with(
        &mut self,
        output: &mut [u8],
        mut fetch: impl FnMut(&mut [u8]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        if output.is_empty() || self.delivered == self.capacity {
            return Ok(0);
        }
        if self.failed {
            return Err(invalid_data("cannot resume after a failed device read"));
        }
        if self.position == self.buffered {
            let remaining = self.capacity - self.fetched;
            let length = usize::try_from(remaining.min(self.buffer.layout.size() as u64))
                .map_err(|_| invalid_data("device read length does not fit memory"))?;
            if length == 0 {
                return Ok(0);
            }
            // A failed read may have advanced the underlying handle. Allow a
            // subsequent fetch only after the transfer count has been verified.
            self.failed = true;
            let count = fetch(self.buffer.as_mut_slice(length))?;
            if count > length || !count.is_multiple_of(self.geometry.logical as usize) {
                return Err(invalid_data("device returned a misaligned read length"));
            }
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "device ended before its reported capacity",
                ));
            }
            self.fetched = self
                .fetched
                .checked_add(count as u64)
                .filter(|&value| value <= self.capacity)
                .ok_or_else(|| invalid_data("device read exceeded its reported capacity"))?;
            self.buffered = count;
            self.position = 0;
            self.failed = false;
        }
        let count = output.len().min(self.buffered - self.position);
        output[..count].copy_from_slice(
            &self.buffer.as_slice(self.buffered)[self.position..self.position + count],
        );
        self.position += count;
        self.delivered += count as u64;
        Ok(count)
    }
}

/// An explicitly selected local disk or volume, opened read-only and streamed
/// through sector-aligned buffers. No device writes are exposed by this type.
/// This does not lock the device or provide a consistent volume snapshot;
/// concurrent writes can change source bytes during a backup.
pub struct RawDevice {
    file: File,
    identity: RawDeviceIdentity,
    capacity: u64,
    geometry: SectorGeometry,
    reader: AlignedReader,
}

impl RawDevice {
    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    pub fn identity(&self) -> RawDeviceIdentity {
        self.identity
    }

    /// Recheck the held device handle after streaming; this never reopens a path.
    pub fn verify_unchanged(&self) -> io::Result<()> {
        let identity = query_identity(&self.file)?;
        let capacity = query_capacity(&self.file)?;
        let geometry = query_geometry(&self.file, capacity)?;
        if identity != self.identity || capacity != self.capacity || geometry != self.geometry {
            return Err(invalid_data(
                "disk device identity or capacity changed while reading",
            ));
        }
        Ok(())
    }
}

impl Read for RawDevice {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let file = &self.file;
        self.reader
            .read_with(output, |buffer| read_handle(file, buffer))
    }
}

/// True for the Windows device namespace; callers must parse it with
/// `open_raw_device` instead of falling back to a normal path open.
pub fn is_raw_device_namespace(path: &Path) -> bool {
    let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    wide.starts_with(&[b'\\' as u16, b'\\' as u16, b'.' as u16, b'\\' as u16])
        || starts_ascii_case_insensitive(&wide, r"\\?\Volume{")
        || starts_ascii_case_insensitive(&wide, r"\\?\GLOBALROOT\")
}

/// Open only a local volume (`\\.\X:` or `\\?\Volume{GUID}`) or physical
/// disk (`\\.\PhysicalDriveN`) for read-only streaming.
pub fn open_raw_device(path: &Path) -> io::Result<RawDevice> {
    let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    let requested = parse_device_path(&wide)?;
    let volume = matches!(requested, DevicePath::Volume(_) | DevicePath::VolumeGuid(_));
    let kind = match requested {
        DevicePath::Volume(letter) => {
            validate_local_drive(letter)?;
            resolve_volume_guid(letter)?
        }
        other => other,
    };
    let device_path = canonical_device_path(kind);
    if volume {
        let mut root = std::ffi::OsString::from_wide(&device_path[..device_path.len() - 1]);
        root.push(r"\");
        local_guid_root(&root)?;
    }
    let raw_handle = create_device_handle(&device_path)?;
    // SAFETY: CreateFileW returned a valid, newly owned synchronous handle.
    #[expect(
        unsafe_code,
        reason = "take ownership of the successfully opened device handle"
    )]
    let file = unsafe { File::from_raw_handle(raw_handle as RawHandle) };

    let (identity, capacity, geometry) = configure_open_device(
        volume,
        || allow_extended_dasd_io(&file),
        || set_position_zero(&file),
        || query_identity(&file),
        || query_capacity(&file),
        |capacity| query_geometry(&file, capacity),
    )?;
    let reader = AlignedReader::new(capacity, geometry)?;
    Ok(RawDevice {
        file,
        identity,
        capacity,
        geometry,
        reader,
    })
}

fn configure_open_device(
    volume: bool,
    allow_extended_dasd_io: impl FnOnce() -> io::Result<()>,
    set_position_zero: impl FnOnce() -> io::Result<()>,
    query_identity: impl FnOnce() -> io::Result<RawDeviceIdentity>,
    query_capacity: impl FnOnce() -> io::Result<u64>,
    query_geometry: impl FnOnce(u64) -> io::Result<SectorGeometry>,
) -> io::Result<(RawDeviceIdentity, u64, SectorGeometry)> {
    if volume {
        allow_extended_dasd_io()?;
    }
    set_position_zero()?;
    let identity = query_identity()?;
    let capacity = query_capacity()?;
    let geometry = query_geometry(capacity)?;
    Ok((identity, capacity, geometry))
}

fn parse_device_path(path: &[u16]) -> io::Result<DevicePath> {
    let prefix = [b'\\' as u16, b'\\' as u16, b'.' as u16, b'\\' as u16];
    if path.contains(&0) {
        return Err(invalid_input("unsupported disk device path"));
    }
    if starts_ascii_case_insensitive(path, r"\\?\Volume{") {
        return parse_volume_guid(path);
    }
    if !path.starts_with(&prefix) {
        return Err(invalid_input("unsupported disk device path"));
    }
    let suffix = &path[prefix.len()..];
    let physical = "PhysicalDrive".encode_utf16().collect::<Vec<_>>();
    if suffix.len() > physical.len()
        && suffix[..physical.len()]
            .iter()
            .zip(&physical)
            .all(|(left, right)| ascii_lower(*left) == ascii_lower(*right))
    {
        let digits = &suffix[physical.len()..];
        if digits
            .iter()
            .all(|unit| (b'0' as u16..=b'9' as u16).contains(unit))
        {
            let number = digits.iter().try_fold(0u32, |value, unit| {
                value
                    .checked_mul(10)?
                    .checked_add(u32::from(*unit - b'0' as u16))
            });
            if let Some(number) =
                number.filter(|number| number.to_string().encode_utf16().eq(digits.iter().copied()))
            {
                return Ok(DevicePath::Physical(number));
            }
        }
        return Err(invalid_input("invalid physical disk name"));
    }
    if suffix.len() == 2
        && suffix[1] == b':' as u16
        && ((b'A' as u16..=b'Z' as u16).contains(&suffix[0])
            || (b'a' as u16..=b'z' as u16).contains(&suffix[0]))
    {
        let letter = ascii_upper(suffix[0]);
        return Ok(DevicePath::Volume(letter));
    }
    Err(invalid_input("unsupported disk device path"))
}

fn parse_volume_guid(path: &[u16]) -> io::Result<DevicePath> {
    let prefix = r"\\?\Volume{".encode_utf16().collect::<Vec<_>>();
    let suffix = path
        .get(prefix.len()..)
        .ok_or_else(|| invalid_input("invalid volume GUID path"))?;
    let suffix = suffix.strip_suffix(&[b'\\' as u16]).unwrap_or(suffix);
    if suffix.len() != 37 || suffix[36] != b'}' as u16 {
        return Err(invalid_input("invalid volume GUID path"));
    }
    let mut guid = [0u16; 36];
    guid.copy_from_slice(&suffix[..36]);
    for (index, unit) in guid.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *unit != b'-' as u16 {
                return Err(invalid_input("invalid volume GUID path"));
            }
        } else if !matches!(*unit, 0x30..=0x39 | 0x41..=0x46 | 0x61..=0x66) {
            return Err(invalid_input("invalid volume GUID path"));
        }
    }
    Ok(DevicePath::VolumeGuid(guid))
}

fn starts_ascii_case_insensitive(value: &[u16], prefix: &str) -> bool {
    let prefix = prefix.encode_utf16().collect::<Vec<_>>();
    value.len() >= prefix.len()
        && value[..prefix.len()]
            .iter()
            .zip(prefix.iter())
            .all(|(left, right)| ascii_lower(*left) == ascii_lower(*right))
}

fn ascii_lower(unit: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&unit) {
        unit + (b'a' - b'A') as u16
    } else {
        unit
    }
}

fn ascii_upper(unit: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&unit) {
        unit - (b'a' - b'A') as u16
    } else {
        unit
    }
}

fn canonical_device_path(kind: DevicePath) -> Vec<u16> {
    let mut path = vec![b'\\' as u16, b'\\' as u16, b'.' as u16, b'\\' as u16];
    match kind {
        DevicePath::Physical(number) => {
            path.extend("PhysicalDrive".encode_utf16());
            path.extend(number.to_string().encode_utf16());
        }
        DevicePath::Volume(letter) => path.extend([letter, b':'.into()]),
        DevicePath::VolumeGuid(guid) => {
            path.clear();
            path.extend(r"\\?\Volume{".encode_utf16());
            path.extend(guid);
            path.push(b'}' as u16);
        }
    }
    path.push(0);
    path
}

fn resolve_volume_guid(letter: u16) -> io::Result<DevicePath> {
    let mount = [letter, b':'.into(), b'\\'.into(), 0];
    let mut volume_name = [0u16; 64];
    // SAFETY: both arguments are live writable/terminated UTF-16 buffers and
    // the API writes at most the supplied element count.
    #[expect(
        unsafe_code,
        reason = "pin a checked local drive letter to its volume GUID"
    )]
    let ok = unsafe {
        get_volume_name_for_volume_mount_point_w(
            mount.as_ptr(),
            volume_name.as_mut_ptr(),
            volume_name.len() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let length = volume_name
        .iter()
        .position(|&unit| unit == 0)
        .ok_or_else(|| invalid_data("volume name was not terminated"))?;
    match parse_device_path(&volume_name[..length])? {
        guid @ DevicePath::VolumeGuid(_) => Ok(guid),
        _ => Err(invalid_data("drive did not resolve to a volume GUID")),
    }
}

pub(super) fn local_volume_root(letter: u8) -> io::Result<PathBuf> {
    let letter = drive_letter(letter)?;
    validate_local_drive(letter)?;
    let mut path = canonical_device_path(resolve_volume_guid(letter)?);
    path.pop();
    path.push(b'\\' as u16);
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&path)))
}

/// Validate and normalize a local volume GUID root without opening the volume.
/// This is intended for ordinary directory traversal, not raw-device access.
pub(super) fn local_guid_root(root: &std::ffi::OsStr) -> io::Result<PathBuf> {
    let spelling = root.encode_wide().collect::<Vec<_>>();
    let mut normalized = normalized_volume_root(&spelling)?;
    // Keep a terminator for GetDriveTypeW, then omit it from the returned path.
    normalized.push(0);
    // SAFETY: `normalized` is a live nul-terminated UTF-16 volume-root path.
    #[expect(
        unsafe_code,
        reason = "classify the canonical volume root before directory traversal"
    )]
    let kind = unsafe { get_drive_type_w(normalized.as_ptr()) };
    if !is_local_drive_type(kind) {
        return Err(invalid_input("volume root must be on a local drive"));
    }
    normalized.pop();
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&normalized)))
}

fn normalized_volume_root(path: &[u16]) -> io::Result<Vec<u16>> {
    if path.contains(&0) || !path.ends_with(&[b'\\' as u16]) {
        return Err(invalid_input("expected a canonical local volume GUID root"));
    }
    let device = parse_device_path(path)?;
    let DevicePath::VolumeGuid(mut guid) = device else {
        return Err(invalid_input("expected a canonical local volume GUID root"));
    };
    for unit in &mut guid {
        *unit = ascii_upper(*unit);
    }
    let mut normalized = canonical_device_path(DevicePath::VolumeGuid(guid));
    normalized.pop();
    normalized.push(b'\\' as u16);
    Ok(normalized)
}

fn drive_letter(letter: u8) -> io::Result<u16> {
    if !letter.is_ascii_alphabetic() {
        return Err(invalid_input("invalid local drive letter"));
    }
    Ok(u16::from(letter.to_ascii_uppercase()))
}

fn validate_local_drive(letter: u16) -> io::Result<()> {
    let root = [letter, b':'.into(), b'\\'.into(), 0];
    // SAFETY: `root` is a live nul-terminated drive-root string.
    #[expect(
        unsafe_code,
        reason = "classify a drive root before opening its raw volume"
    )]
    let kind = unsafe { get_drive_type_w(root.as_ptr()) };
    if is_local_drive_type(kind) {
        Ok(())
    } else {
        Err(invalid_input("raw volume must be on a local drive"))
    }
}

fn is_local_drive_type(kind: u32) -> bool {
    matches!(
        kind,
        DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_CDROM | DRIVE_RAMDISK
    )
}

fn create_device_handle(path: &[u16]) -> io::Result<Handle> {
    // SAFETY: `path` is nul-terminated; no pointer is retained by CreateFileW.
    #[expect(
        unsafe_code,
        reason = "open the allowlisted device with read access only"
    )]
    let handle = unsafe {
        create_file_w(
            path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle as isize == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(handle)
    }
}

fn control(
    file: &File,
    code: u32,
    input: *const c_void,
    input_length: usize,
    output: *mut c_void,
    output_length: usize,
) -> io::Result<u32> {
    let input_length = u32::try_from(input_length)
        .map_err(|_| invalid_data("device control input is too large"))?;
    let output_length = u32::try_from(output_length)
        .map_err(|_| invalid_data("device control output is too large"))?;
    let mut returned = 0u32;
    // SAFETY: the optional buffers remain live for this synchronous call and
    // lengths are their exact allocated sizes.
    #[expect(unsafe_code, reason = "query read-only device metadata")]
    let ok = unsafe {
        device_io_control(
            file.as_raw_handle() as Handle,
            code,
            input.cast_mut(),
            input_length,
            output,
            output_length,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(returned)
    }
}

fn allow_extended_dasd_io(file: &File) -> io::Result<()> {
    control(
        file,
        FSCTL_ALLOW_EXTENDED_DASD_IO,
        std::ptr::null_mut(),
        0,
        std::ptr::null_mut(),
        0,
    )?;
    Ok(())
}

fn set_position_zero(file: &File) -> io::Result<()> {
    let mut position = 0i64;
    // SAFETY: handle is synchronous, position points to a writable i64, and
    // FILE_BEGIN with zero establishes the initial sequential read position.
    #[expect(
        unsafe_code,
        reason = "initialize the synchronous device read position"
    )]
    let ok = unsafe { set_file_pointer_ex(file.as_raw_handle() as Handle, 0, &mut position, 0) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else if position == 0 {
        Ok(())
    } else {
        Err(invalid_data("device did not seek to its beginning"))
    }
}

fn query_identity(file: &File) -> io::Result<RawDeviceIdentity> {
    let mut information = StorageDeviceNumber::default();
    let returned = control(
        file,
        IOCTL_STORAGE_GET_DEVICE_NUMBER,
        std::ptr::null_mut(),
        0,
        (&mut information as *mut StorageDeviceNumber).cast(),
        std::mem::size_of::<StorageDeviceNumber>(),
    )?;
    identity_from_result(&information, returned as usize)
}

fn query_capacity(file: &File) -> io::Result<u64> {
    let mut information = LengthInformation::default();
    let returned = control(
        file,
        IOCTL_DISK_GET_LENGTH_INFO,
        std::ptr::null_mut(),
        0,
        (&mut information as *mut LengthInformation).cast(),
        std::mem::size_of::<LengthInformation>(),
    )?;
    capacity_from_result(&information, returned as usize)
}

fn identity_from_result(
    information: &StorageDeviceNumber,
    returned: usize,
) -> io::Result<RawDeviceIdentity> {
    if returned < std::mem::size_of::<StorageDeviceNumber>()
        || !matches!(
            information.device_type,
            FILE_DEVICE_DISK | FILE_DEVICE_CD_ROM
        )
        || information.device_number == u32::MAX
    {
        return Err(invalid_data(
            "unsupported or incomplete storage device identity",
        ));
    }
    Ok(RawDeviceIdentity {
        device_type: information.device_type,
        device_number: information.device_number,
        partition_number: information.partition_number,
    })
}

fn capacity_from_result(information: &LengthInformation, returned: usize) -> io::Result<u64> {
    if returned < std::mem::size_of::<LengthInformation>() || information.length <= 0 {
        return Err(invalid_data("disk device returned an invalid capacity"));
    }
    Ok(information.length as u64)
}

fn query_geometry(file: &File, capacity: u64) -> io::Result<SectorGeometry> {
    let mut query = StoragePropertyQuery {
        _property_id: STORAGE_ACCESS_ALIGNMENT_PROPERTY,
        _query_type: PROPERTY_STANDARD_QUERY,
        _additional_parameters: [0; 4],
    };
    let mut descriptor = StorageAccessAlignmentDescriptor::default();
    let returned = control(
        file,
        IOCTL_STORAGE_QUERY_PROPERTY,
        (&mut query as *mut StoragePropertyQuery).cast(),
        std::mem::size_of::<StoragePropertyQuery>(),
        (&mut descriptor as *mut StorageAccessAlignmentDescriptor).cast(),
        std::mem::size_of::<StorageAccessAlignmentDescriptor>(),
    )?;
    if returned < std::mem::size_of::<StorageAccessAlignmentDescriptor>() as u32
        || descriptor.version < std::mem::size_of::<StorageAccessAlignmentDescriptor>() as u32
        || descriptor.size < std::mem::size_of::<StorageAccessAlignmentDescriptor>() as u32
    {
        return Err(invalid_data("storage alignment descriptor is truncated"));
    }
    validate_geometry(
        capacity,
        descriptor.bytes_per_logical_sector,
        descriptor.bytes_per_physical_sector,
    )
}

fn validate_geometry(capacity: u64, logical: u32, physical: u32) -> io::Result<SectorGeometry> {
    let supported_sector =
        |size: u32| size > 0 && size <= MAX_SECTOR_SIZE && size.is_power_of_two();
    if !supported_sector(logical)
        || !supported_sector(physical)
        || capacity == 0
        || !capacity.is_multiple_of(u64::from(logical))
    {
        return Err(invalid_data("invalid disk capacity or sector geometry"));
    }
    Ok(SectorGeometry { logical, physical })
}

fn read_handle(file: &File, buffer: &mut [u8]) -> io::Result<usize> {
    let length = u32::try_from(buffer.len())
        .map_err(|_| invalid_data("aligned device read is too large"))?;
    let mut returned = 0u32;
    // SAFETY: the allocation is sector aligned, writable for `length`, and
    // the synchronous handle keeps the buffer live until this call returns.
    #[expect(
        unsafe_code,
        reason = "read raw device bytes into an aligned live buffer"
    )]
    let ok = unsafe {
        read_file(
            file.as_raw_handle() as Handle,
            buffer.as_mut_ptr().cast(),
            length,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(returned as usize)
    }
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::{
        capacity_from_result, configure_open_device, drive_letter, identity_from_result,
        is_local_drive_type, normalized_volume_root, parse_device_path, validate_geometry,
        AlignedReader, DevicePath, LengthInformation, RawDeviceIdentity, SectorGeometry,
        StorageDeviceNumber, ALIGNED_READ_SIZE, DRIVE_FIXED,
    };
    use std::{cell::RefCell, io};

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().collect()
    }

    #[test]
    fn raw_disk_bindings_match_the_documented_windows_sdk_values() {
        use super::{StorageAccessAlignmentDescriptor as Alignment, StoragePropertyQuery as Query};
        use std::mem::{align_of, offset_of, size_of};
        // Values published by winioctl.h in the Windows SDK. CTL_CODE packs
        // (device type << 16) | (access << 14) | (function << 2) | method.
        let checks: [(&str, usize, usize); 30] = [
            (
                "IOCTL_DISK_GET_LENGTH_INFO",
                super::IOCTL_DISK_GET_LENGTH_INFO as usize,
                0x0007_405C,
            ),
            (
                "IOCTL_STORAGE_GET_DEVICE_NUMBER",
                super::IOCTL_STORAGE_GET_DEVICE_NUMBER as usize,
                0x002D_1080,
            ),
            (
                "IOCTL_STORAGE_QUERY_PROPERTY",
                super::IOCTL_STORAGE_QUERY_PROPERTY as usize,
                0x002D_1400,
            ),
            (
                "FSCTL_ALLOW_EXTENDED_DASD_IO",
                super::FSCTL_ALLOW_EXTENDED_DASD_IO as usize,
                0x0009_0083,
            ),
            (
                "StorageAccessAlignmentProperty",
                super::STORAGE_ACCESS_ALIGNMENT_PROPERTY as usize,
                6,
            ),
            (
                "PropertyStandardQuery",
                super::PROPERTY_STANDARD_QUERY as usize,
                0,
            ),
            ("FILE_DEVICE_DISK", super::FILE_DEVICE_DISK as usize, 7),
            ("FILE_DEVICE_CD_ROM", super::FILE_DEVICE_CD_ROM as usize, 2),
            (
                "GET_LENGTH_INFORMATION size",
                size_of::<LengthInformation>(),
                8,
            ),
            (
                "GET_LENGTH_INFORMATION align",
                align_of::<LengthInformation>(),
                8,
            ),
            ("Length", offset_of!(LengthInformation, length), 0),
            (
                "STORAGE_DEVICE_NUMBER size",
                size_of::<StorageDeviceNumber>(),
                12,
            ),
            (
                "STORAGE_DEVICE_NUMBER align",
                align_of::<StorageDeviceNumber>(),
                4,
            ),
            (
                "DeviceType",
                offset_of!(StorageDeviceNumber, device_type),
                0,
            ),
            (
                "DeviceNumber",
                offset_of!(StorageDeviceNumber, device_number),
                4,
            ),
            (
                "PartitionNumber",
                offset_of!(StorageDeviceNumber, partition_number),
                8,
            ),
            ("STORAGE_PROPERTY_QUERY size", size_of::<Query>(), 12),
            ("STORAGE_PROPERTY_QUERY align", align_of::<Query>(), 4),
            ("PropertyId", offset_of!(Query, _property_id), 0),
            ("QueryType", offset_of!(Query, _query_type), 4),
            (
                "AdditionalParameters",
                offset_of!(Query, _additional_parameters),
                8,
            ),
            (
                "STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR size",
                size_of::<Alignment>(),
                28,
            ),
            (
                "STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR align",
                align_of::<Alignment>(),
                4,
            ),
            ("Version", offset_of!(Alignment, version), 0),
            ("Size", offset_of!(Alignment, size), 4),
            (
                "BytesPerCacheLine",
                offset_of!(Alignment, _bytes_per_cache_line),
                8,
            ),
            (
                "BytesOffsetForCacheAlignment",
                offset_of!(Alignment, _bytes_offset_for_cache_alignment),
                12,
            ),
            (
                "BytesPerLogicalSector",
                offset_of!(Alignment, bytes_per_logical_sector),
                16,
            ),
            (
                "BytesPerPhysicalSector",
                offset_of!(Alignment, bytes_per_physical_sector),
                20,
            ),
            (
                "BytesOffsetForSectorAlignment",
                offset_of!(Alignment, _bytes_offset_for_sector_alignment),
                24,
            ),
        ];
        for (name, actual, expected) in checks {
            assert_eq!(actual, expected, "{name}");
        }
    }

    #[test]
    fn raw_path_parser_accepts_only_physical_disks_and_drive_letter_volumes() {
        assert_eq!(
            parse_device_path(&wide(r"\\.\PhysicalDrive0")).unwrap(),
            DevicePath::Physical(0)
        );
        assert_eq!(
            parse_device_path(&wide(r"\\.\physicaldrive17")).unwrap(),
            DevicePath::Physical(17)
        );
        assert_eq!(
            parse_device_path(&wide(r"\\.\c:")).unwrap(),
            DevicePath::Volume(b'C' as u16)
        );
        assert!(matches!(
            parse_device_path(&wide(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\")).unwrap(),
            DevicePath::VolumeGuid(_)
        ));
        assert!(super::is_raw_device_namespace(std::path::Path::new(
            r"\\?\GLOBALROOT\Device\Harddisk0\DR0"
        )));
        assert!(super::is_raw_device_namespace(std::path::Path::new(
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\"
        )));
        for invalid in [
            r"C:\image.raw",
            r"C:image.raw",
            r"\\server\share\disk.img",
            r"\\.\PhysicalDrive",
            r"\\.\PhysicalDrive-1",
            r"\\.\PhysicalDrive01",
            r"\\.\PhysicalDrive1\child",
            r"\\.\CdRom0",
            r"\\.\pipe\name",
            r"\\?\GLOBALROOT\Device\Harddisk0\DR0",
            r"\\?\Volume{not-a-guid}\",
        ] {
            assert!(parse_device_path(&wide(invalid)).is_err(), "{invalid}");
        }
    }

    #[test]
    fn raw_path_parser_rejects_embedded_nul_and_overflowed_device_number() {
        let mut embedded_nul = wide(r"\\.\PhysicalDrive0");
        embedded_nul.push(0);
        embedded_nul.push(b'x' as u16);
        assert!(parse_device_path(&embedded_nul).is_err());
        assert!(parse_device_path(&wide(r"\\.\PhysicalDrive999999999999999999999")).is_err());
    }

    #[test]
    fn local_guid_root_parser_normalizes_only_absolute_volume_roots() {
        assert_eq!(
            String::from_utf16(
                &normalized_volume_root(&wide(
                    r"\\?\volume{01234567-89ab-cdef-0123-456789abcdef}\"
                ))
                .unwrap()
            )
            .unwrap(),
            r"\\?\Volume{01234567-89AB-CDEF-0123-456789ABCDEF}\"
        );
        for invalid in [
            r"C:\",
            r"C:relative",
            r"\\server\share\",
            r"\\?\UNC\server\share\",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}",
            r"\\?\Volume{not-a-guid}\",
        ] {
            assert!(normalized_volume_root(&wide(invalid)).is_err(), "{invalid}");
        }
        let mut embedded_nul = wide(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\");
        embedded_nul.push(0);
        assert!(normalized_volume_root(&embedded_nul).is_err());
    }

    #[test]
    fn local_drive_letter_validation_is_ascii_only() {
        assert_eq!(drive_letter(b'c').unwrap(), b'C' as u16);
        assert_eq!(drive_letter(b'Z').unwrap(), b'Z' as u16);
        assert!(drive_letter(b'1').is_err());
        assert!(drive_letter(0xe9).is_err());
    }

    #[test]
    fn volume_setup_allows_extended_dasd_before_seek_and_metadata() -> io::Result<()> {
        let calls = RefCell::new(Vec::new());
        let expected_identity = RawDeviceIdentity {
            device_type: super::FILE_DEVICE_DISK,
            device_number: 7,
            partition_number: 0,
        };
        let expected_geometry = SectorGeometry {
            logical: 512,
            physical: 4096,
        };
        let (identity, capacity, geometry) = configure_open_device(
            true,
            || {
                calls.borrow_mut().push("extended-dasd");
                Ok(())
            },
            || {
                calls.borrow_mut().push("seek-zero");
                Ok(())
            },
            || {
                calls.borrow_mut().push("identity");
                Ok(expected_identity)
            },
            || {
                calls.borrow_mut().push("capacity");
                Ok(8192)
            },
            |reported_capacity| {
                calls.borrow_mut().push("geometry");
                assert_eq!(reported_capacity, 8192);
                Ok(expected_geometry)
            },
        )?;

        assert_eq!(identity, expected_identity);
        assert_eq!(capacity, 8192);
        assert_eq!(geometry, expected_geometry);
        assert_eq!(
            calls.into_inner(),
            [
                "extended-dasd",
                "seek-zero",
                "identity",
                "capacity",
                "geometry"
            ]
        );
        Ok(())
    }

    #[test]
    fn volume_setup_stops_before_seek_or_queries_when_extended_dasd_fails() {
        let calls = RefCell::new(Vec::new());
        let result = configure_open_device(
            true,
            || {
                calls.borrow_mut().push("extended-dasd");
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected FSCTL failure",
                ))
            },
            || {
                calls.borrow_mut().push("seek-zero");
                Ok(())
            },
            || {
                calls.borrow_mut().push("identity");
                Ok(RawDeviceIdentity {
                    device_type: super::FILE_DEVICE_DISK,
                    device_number: 7,
                    partition_number: 0,
                })
            },
            || {
                calls.borrow_mut().push("capacity");
                Ok(8192)
            },
            |_| {
                calls.borrow_mut().push("geometry");
                Ok(SectorGeometry {
                    logical: 512,
                    physical: 4096,
                })
            },
        );

        assert_eq!(
            result
                .err()
                .expect("injected FSCTL error must propagate")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(calls.into_inner(), ["extended-dasd"]);
    }

    #[test]
    fn physical_device_setup_skips_volume_only_extended_dasd() -> io::Result<()> {
        let calls = RefCell::new(Vec::new());
        let (identity, capacity, geometry) = configure_open_device(
            false,
            || panic!("physical devices must not issue the volume FSCTL"),
            || {
                calls.borrow_mut().push("seek-zero");
                Ok(())
            },
            || {
                calls.borrow_mut().push("identity");
                Ok(RawDeviceIdentity {
                    device_type: super::FILE_DEVICE_DISK,
                    device_number: 7,
                    partition_number: u32::MAX,
                })
            },
            || {
                calls.borrow_mut().push("capacity");
                Ok(8192)
            },
            |reported_capacity| {
                calls.borrow_mut().push("geometry");
                assert_eq!(reported_capacity, 8192);
                Ok(SectorGeometry {
                    logical: 512,
                    physical: 4096,
                })
            },
        )?;

        assert_eq!(identity.device_number, 7);
        assert_eq!(capacity, 8192);
        assert_eq!(geometry.logical, 512);
        assert_eq!(
            calls.into_inner(),
            ["seek-zero", "identity", "capacity", "geometry"]
        );
        Ok(())
    }

    #[test]
    fn capacity_and_sector_geometry_fail_closed_on_invalid_device_metadata() {
        assert_eq!(
            capacity_from_result(
                &LengthInformation { length: 8192 },
                std::mem::size_of::<LengthInformation>()
            )
            .unwrap(),
            8192
        );
        assert!(capacity_from_result(&LengthInformation { length: 8192 }, 0).is_err());
        assert!(capacity_from_result(&LengthInformation { length: 0 }, 8).is_err());
        assert!(capacity_from_result(&LengthInformation { length: -1 }, 8).is_err());
        assert_eq!(
            validate_geometry(8192, 512, 4096).unwrap(),
            SectorGeometry {
                logical: 512,
                physical: 4096
            }
        );
        for (capacity, logical, physical) in [
            (0, 512, 512),
            (8193, 512, 4096),
            (8192, 0, 4096),
            (8192, 512, 3),
            (8192, 512, 2 * 1024 * 1024),
        ] {
            assert!(validate_geometry(capacity, logical, physical).is_err());
        }
        assert!(is_local_drive_type(DRIVE_FIXED));
        assert!(!is_local_drive_type(4));
        let valid_identity = StorageDeviceNumber {
            device_type: super::FILE_DEVICE_DISK,
            device_number: 3,
            partition_number: 1,
        };
        assert!(
            identity_from_result(&valid_identity, std::mem::size_of::<StorageDeviceNumber>())
                .is_ok()
        );
        assert!(identity_from_result(&valid_identity, 0).is_err());
        assert!(identity_from_result(
            &StorageDeviceNumber {
                device_type: 999,
                device_number: 3,
                partition_number: 1,
            },
            std::mem::size_of::<StorageDeviceNumber>()
        )
        .is_err());
        assert!(identity_from_result(
            &StorageDeviceNumber {
                device_type: super::FILE_DEVICE_DISK,
                device_number: u32::MAX,
                partition_number: 1,
            },
            std::mem::size_of::<StorageDeviceNumber>()
        )
        .is_err());
    }

    #[test]
    fn failed_device_fetch_prevents_a_retry_from_a_changed_position() -> io::Result<()> {
        for failure in [Err(io::ErrorKind::Interrupted), Ok(1), Ok(0), Ok(1025)] {
            let mut reader = AlignedReader::new(
                1024,
                SectorGeometry {
                    logical: 512,
                    physical: 512,
                },
            )?;
            let mut position = 0;
            let mut output = [0xa5; 32];
            let first = reader.read_with(&mut output, |buffer| {
                position += 512;
                buffer[..512].fill(0xff);
                failure.map_err(io::Error::from)
            });
            assert!(first.is_err());
            let retry = reader
                .read_with(&mut output, |_| {
                    position += 512;
                    Ok(512)
                })
                .unwrap_err();
            assert_ne!(retry.kind(), io::ErrorKind::Interrupted);
            assert_eq!(position, 512);
            assert_eq!(output, [0xa5; 32]);
        }
        Ok(())
    }

    #[test]
    fn aligned_reader_bounds_prefetch_and_preserves_bytes_across_small_reads() -> io::Result<()> {
        let source = (0..8192).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let mut source_position = 0usize;
        let mut reader = AlignedReader::new(
            source.len() as u64,
            SectorGeometry {
                logical: 512,
                physical: 4096,
            },
        )?;
        let mut result = Vec::new();
        let mut output = [0; 333];
        loop {
            let count = reader.read_with(&mut output, |aligned| {
                assert!((aligned.as_ptr() as usize).is_multiple_of(4096));
                assert!(aligned.len().is_multiple_of(512));
                assert!(aligned.len() <= ALIGNED_READ_SIZE);
                assert!(source_position + aligned.len() <= source.len());
                let end = source_position + aligned.len();
                aligned.copy_from_slice(&source[source_position..end]);
                source_position = end;
                Ok(aligned.len())
            })?;
            if count == 0 {
                break;
            }
            result.extend_from_slice(&output[..count]);
        }
        assert_eq!(result, source);
        assert_eq!(source_position, source.len());
        Ok(())
    }
}
