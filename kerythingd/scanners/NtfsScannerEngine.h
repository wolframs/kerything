// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#ifndef KERYTHINGD_NTFSSCANNERENGINE_H
#define KERYTHINGD_NTFSSCANNERENGINE_H

#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <string_view>

#include "Protocol.h"
#include "../ScannerHelper.h"

namespace NtfsScannerEngine {

    struct ScanOptions {
        bool deviceIsRotational = false;
    };

    /**
     * NTFS structures must be byte-aligned because they represent raw data on disk.
     * Without #pragma pack(1), the compiler might add "padding" bytes between
     * struct members to align them with CPU registers (usually 4 or 8 bytes),
     * which would misalign our structs with the actual disk data.
     */
    #pragma pack(push, 1)

    /**
     * The Boot Sector is the very first sector (512 bytes) of the partition.
     * It contains geometry information needed to find the Master File Table (MFT).
     */
    struct NTFS_BootSector {
        uint8_t jump[3];
        char oemID[8];
        uint16_t bytesPerSector;
        uint8_t sectorsPerCluster;
        uint16_t reservedSectors;
        uint8_t fats; // NTFS: always 0
        uint16_t rootEntries; // NTFS: always 0
        uint16_t smallSectors; // NTFS: always 0
        uint8_t mediaDescriptor;
        uint16_t sectorsPerFat; // NTFS: always 0
        uint16_t sectorsPerTrack;
        uint16_t heads;
        uint32_t hiddenSectors;
        uint32_t largeSectors; // NTFS: always 0
        uint8_t physicalDriveNumber;
        uint8_t currentHead; // NTFS: used for chkdsk
        uint8_t extendedBootSignature;
        uint8_t reserved1;
        uint64_t totalSectors;
        uint64_t mftStartLcn; // Offset 0x30
        uint64_t mftMirrorStartLcn;
        int8_t clustersPerFileRecord; // Offset 0x40
        uint8_t reserved2[3];
        int8_t clustersPerIndexBlock;
        uint8_t reserved3[3];
        uint64_t volumeSerialNumber;
        uint32_t checksum;
        uint8_t bootstrapCode[426];
        uint16_t bootSignature; // 0xAA55 (Magic number for bootable partitions)
    };

    /**
     * Every file or directory on an NTFS volume has at least one MFT Record.
     * These records are typically 1024 bytes (fixed size).
     */
    struct MFT_RecordHeader {
        char signature[4]; // "FILE" or "BAAD" if corrupt
        uint16_t updateSequenceOffset;
        uint16_t updateSequenceSize;
        uint64_t logSequenceNumber;
        uint16_t sequenceNumber;
        uint16_t hardLinkCount;
        uint16_t firstAttributeOffset; // Points to the first attribute (e.g., $STANDARD_INFORMATION)
        uint16_t flags; // bit 0 (0x01): In Use, bit 1 (0x02): Directory
        uint32_t usedSize;
        uint32_t allocatedSize;
        uint64_t baseFileRecord;
        uint16_t nextAttributeID;
    };

    /**
     * NTFS uses an "Attribute" system. Everything (filename, data, security)
     * is an attribute following this generic header.
     */
    struct AttributeHeader {
        uint32_t type; // e.g., 0x30 for File Name
        uint32_t length;
        uint8_t nonResident;
        uint8_t nameLength;
        uint16_t nameOffset;
        uint16_t flags;
        uint16_t attributeID;
    };

    /**
     * $FILE_NAME Attribute (Type 0x30). Contains the name, parent directory
     * index, and cached size/dates. Note: Windows often creates multiple
     * $FILE_NAME attributes for one file (one for Win32 and one for DOS 8.3).
     */
    struct FileNameAttribute {
        uint64_t parentDirectory; // MFT index of the parent folder (bottom 48 bits)
        uint64_t creationTime;
        uint64_t modificationTime;
        uint64_t mftModificationTime;
        uint64_t accessTime;
        uint64_t allocatedSize;
        uint64_t dataSize; // Actual file size (cached here for speed)
        uint32_t flags;
        uint32_t reparseValue;
        uint8_t nameLength; // Length in characters
        uint8_t namespaceType;
        char16_t name[1]; // UTF-16 name starts here
    };

    /**
     * Header for attributes stored directly inside the MFT record.
     */
    struct ResidentHeader {
        uint32_t dataLength;
        uint16_t dataOffset;
        uint8_t indexedFlag;
        uint8_t padding;
    };

    /**
     * The NonResidentHeader structure is used for handling non-resident attributes
     * in NTFS. Non-resident attributes are stored outside the MFT record and
     * are described by their location on the volume through "Data Runs."
     *
     * Members:
     * - startVcn: The starting Virtual Cluster Number (VCN) for the non-resident attribute.
     * - endVcn: The ending Virtual Cluster Number (VCN), inclusive.
     * - mappingPairsOffset: The offset to the Mapping Pairs array, which describes
     *   the clusters where the data is stored on disk.
     * - compressionUnitSize: Denotes the size of the compression unit if the attribute
     *   is compressed. A value of zero indicates the attribute is not compressed.
     * - reserved: Reserved field for alignment or future use.
     * - allocatedSize: The total size allocated for the non-resident attribute, in bytes.
     * - dataSize: The logical size of the attribute data, in bytes. This represents the
     *   actual size of the file or data stored in the attribute.
     * - initializedSize: The size of the attribute data that has been initialized,
     *   in bytes. This is generally less than or equal to dataSize.
     */
    struct NonResidentHeader {
        uint64_t startVcn;
        uint64_t endVcn;
        uint16_t mappingPairsOffset;
        uint16_t compressionUnitSize;
        uint32_t reserved;
        uint64_t allocatedSize;
        uint64_t dataSize;       // Offset 48
        uint64_t initializedSize;
    };

    /**
     * Non-resident attributes (like big files or the MFT itself) are stored
     * in "Data Runs" (fragments) across the disk. This struct tracks them.
     */
    struct MftRun {
        uint64_t virtualClusterNumber; // Virtual Cluster Number
        uint64_t logicalClusterNumber; // Logical Cluster Number (Physical)
        uint64_t length; // Number of clusters
    };

    #pragma pack(pop)

    // Constants for Reparse Points
    static constexpr uint32_t FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
    static constexpr uint32_t FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
    static constexpr uint32_t IO_REPARSE_TAG_SYMLINK = 0xA000000C;
    static constexpr uint32_t IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003; // Junctions

    /*
     * BEGIN structs used for building FileRecords
     */
    struct TempFileLink {
        std::string name;
        uint64_t parent;
        uint8_t namespaceType;
        uint64_t modTime;
        uint64_t dataSize; // Size cached in the filename attribute
    };

    struct FileLink {
        std::string name;
        uint64_t parentIndex;
    };

    struct FileInfo {
        std::vector<FileLink> links;
        uint64_t size;
        bool isDir;
        bool isSymlink;
        uint64_t modificationTime;
        uint64_t mftIndex; // Used to track the record's location
    };

    struct ExtensionFileInfo {
        std::vector<TempFileLink> tempLinks;
        bool isDir;
        bool isSymlink;
        uint64_t mftIndex; // Used to track the record's location
        bool dataAttrFound;
        uint64_t sizeFromData = 0;
    };

    struct NtfsDatabase {
        std::vector<FileRecord> records;
        std::vector<char> stringPool;
        uint32_t totalStringPoolLength = 0;

        // Map to store extension record file information, as we have to wait to process
        // these after we've finished reading the full disk so we have all details.
        // Extension records usually make up only a very small percentage of the disk.
        std::unordered_map<uint64_t, std::vector<ExtensionFileInfo>> extensionRecordFileInfos;

        // Average filename length estimate
        static constexpr uint32_t kFileNameLengthHeuristic = 20;

        // Target a 4MB buffer for IPC efficiency, on my machine: /proc/sys/net/core/wmem_max = 4194304
        // Need to subtract the header size from the buffer size, as the header needs to fit
        // within the 4MB buffer too. As well as the chunk type byte.
        static constexpr uint32_t kTargetIpcBufferSizeMB = 4;
        static constexpr uint32_t kMaxIpcBufferSizeBytes = (kTargetIpcBufferSizeMB * 1024 * 1024) - Protocol::HeaderSize - sizeof(Protocol::ScanIndexResultChunkType);

        // Calculate how many full records fit in that byte limit
        static constexpr uint32_t kRecordsPerIpcChunk = kMaxIpcBufferSizeBytes / sizeof(FileRecord);

        bool add(
            std::string_view name,
            uint64_t mftIndex,
            uint64_t parentMftIndex,
            uint64_t size,
            uint64_t mod,
            bool isDir,
            bool isSymlink,
            std::mutex& emitMutex,
            uint32_t& globalStringPoolLength,
            const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
            const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk);

        bool flush(
            std::mutex& emitMutex,
            uint32_t& globalStringPoolLength,
            const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
            const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk);
    };
    /*
     * END structs used for building FileRecords
     */

    bool reportError(const ScannerHelper::ErrorCallback& onError, const QString& message);

    bool scanDevice(const QString& devicePath,
                    const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
                    const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk,
                    const ScannerHelper::ErrorCallback& onError,
                    const ScannerHelper::CancelCallback& shouldCancel,
                    const ScannerHelper::ProgressCallback& onProgress,
                    const ScanOptions& options = {});

    bool parseMftRuns(char* buffer, uint32_t attrOffset, uint32_t recordSize, std::vector<MftRun>& mftRuns);

    void applyFixups(char* buffer, uint32_t recordSize);

    bool processMftRecord(
        MFT_RecordHeader* header,
        char* buffer,
        uint32_t mftRecordSize,
        uint64_t mftIndex,
        NtfsDatabase& db,
        std::string& scratchUtf8,
        std::mutex& emitMutex,
        uint32_t& globalStringPoolLength,
        const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
        const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk);

    bool finalizeAndAddFile(
        FileInfo& info,
        const std::vector<TempFileLink>& allNames,
        bool dataAttrFound,
        uint64_t sizeFromData,
        NtfsDatabase& db,
        std::mutex& emitMutex,
        uint32_t& globalStringPoolLength,
        const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
        const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk);

    bool processExtensionRecords(
        NtfsDatabase& db,
        std::mutex& emitMutex,
        uint32_t& globalStringPoolLength,
        const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
        const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk);

    /**
     * Converts a UTF-16 string to a UTF-8 encoded string.
     *
     * This function takes a pointer to a UTF-16 encoded string and its length,
     * converts it to a UTF-8 encoded string, and returns the result. If the
     * input is null or its length is zero, it returns an empty string.
     *
     * @param utf16_ptr Pointer to the UTF-16 encoded string. Must not be null.
     * @param length The number of UTF-16 code units in the string.
     *
     * @return A UTF-8 encoded string. If the UTF-16 data is invalid,
     *         returns "Invalid UTF-16 Data".
     */
    std::string utf16ToUtf8(const char16_t* utf16_ptr, size_t length);

    /**
     * Converts an NTFS FILETIME value to Unix time in seconds.
     * NTFS FILETIME represents the number of 100-nanosecond intervals since
     * January 1, 1601 (UTC). Unix time represents the number of seconds since
     * January 1, 1970 (UTC).
     *
     * @param filetime100ns The NTFS FILETIME value in 100-nanosecond intervals.
     * @return The corresponding Unix time in seconds. If the NTFS FILETIME is
     *         before the Unix epoch, the method returns 0.
     */
    uint64_t ntfsFiletimeToUnixSeconds(uint64_t filetime100ns);

} // namespace NtfsScannerEngine

#endif //KERYTHINGD_NTFSSCANNERENGINE_H