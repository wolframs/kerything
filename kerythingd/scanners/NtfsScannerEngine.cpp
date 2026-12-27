// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#include "NtfsScannerEngine.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <mutex>
#include <thread>
#include <unistd.h>

#include <QFile>

#include "../lib/utfcpp/utf8.h"
#include "Protocol.h"

static_assert(sizeof(off_t) >= 8, "64-bit off_t is required for large NTFS partitions");

namespace NtfsScannerEngine {

    namespace {
        constexpr uint32_t kMaxParallelWorkers = 8;
        constexpr uint64_t kMinRecordsForParallelScan = 65536;
        constexpr uint64_t kBatchSizeBytes = 4ULL * 1024 * 1024;
        constexpr uint64_t kCancelCheckMask = 1023ULL;

        struct UniqueFd {
            int fd = -1;

            explicit UniqueFd(int value = -1) : fd(value) {}
            ~UniqueFd()
            {
                if (fd >= 0) {
                    ::close(fd);
                }
            }

            UniqueFd(const UniqueFd&) = delete;
            UniqueFd& operator=(const UniqueFd&) = delete;

            [[nodiscard]] bool valid() const noexcept { return fd >= 0; }
        };

        struct RawFileNameRef {
            const char* utf16Bytes = nullptr;
            uint8_t nameLength = 0;
            uint8_t namespaceType = 0;
            uint64_t parentDirectory = 0;
            uint64_t modificationTime = 0;
            uint64_t dataSize = 0;
        };

        struct MftBatchTask {
            uint64_t diskOffset = 0;
            uint64_t startRecordIndex = 0;
            uint64_t recordCount = 0;
        };

        bool preadExact(int fd, char* data, std::size_t size, uint64_t offset)
        {
            const uint64_t maxOff = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
            if (offset > maxOff || size > maxOff - offset) {
                return false;
            }

            std::size_t totalRead = 0;
            while (totalRead < size) {
                const ssize_t n = ::pread(
                    fd,
                    data + totalRead,
                    size - totalRead,
                    static_cast<off_t>(offset + totalRead)
                );

                if (n < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    return false;
                }

                if (n == 0) {
                    return false;
                }

                totalRead += static_cast<std::size_t>(n);
            }

            return true;
        }

        void decodeUtf16LeToUtf8(const char* utf16Bytes, uint8_t charCount, std::string& out)
        {
            out.clear();
            if (!utf16Bytes || charCount == 0) {
                return;
            }

            out.reserve(charCount);

            for (std::size_t i = 0; i < charCount; ++i) {
                uint16_t ch = 0;
                std::memcpy(&ch, utf16Bytes + (i * sizeof(uint16_t)), sizeof(uint16_t));
                if (ch < 0x80) {
                    out.push_back(static_cast<char>(ch));
                    continue;
                }

                // Non-ASCII character encountered: convert the remaining tail
                // through an aligned stack buffer so surrogate pairs decode cleanly.
                char16_t aligned[256];
                const std::size_t remaining = charCount - i;
                std::memcpy(aligned, utf16Bytes + (i * sizeof(uint16_t)), remaining * sizeof(char16_t));
                try {
                    utf8::utf16to8(aligned, aligned + remaining, std::back_inserter(out));
                } catch (const utf8::invalid_utf16&) {
                    out = "Invalid UTF-16 Data";
                }
                return;
            }
        }
    } // namespace

    bool reportError(const ScannerHelper::ErrorCallback& onError, const QString& message) {
        std::cerr << message.toStdString() << "\n";

        if (onError) {
            onError(message);
        }

        return false;
    }

    bool rangeFits(uint64_t offset, uint64_t length, uint64_t size) {
        return offset <= size && length <= size - offset;
    }

    bool residentHeaderFits(uint32_t attrOffset, const AttributeHeader* attr, uint32_t recordSize) {
        if (!attr || attr->nonResident != 0) {
            return false;
        }

        return rangeFits(
            static_cast<uint64_t>(attrOffset) + sizeof(AttributeHeader),
            sizeof(ResidentHeader),
            recordSize
        );
    }

    bool residentDataFits(
        uint32_t attrOffset,
        const AttributeHeader* attr,
        const ResidentHeader* resident,
        uint32_t recordSize
    ) {
        if (!attr || !resident || attr->nonResident != 0) {
            return false;
        }

        if (!rangeFits(attrOffset, attr->length, recordSize)) {
            return false;
        }

        if (resident->dataOffset > attr->length) {
            return false;
        }

        return resident->dataLength <= attr->length - resident->dataOffset;
    }

    bool nonResidentHeaderFits(uint32_t attrOffset, const AttributeHeader* attr, uint32_t recordSize) {
        if (!attr || attr->nonResident == 0) {
            return false;
        }

        return rangeFits(
            static_cast<uint64_t>(attrOffset) + sizeof(AttributeHeader),
            sizeof(NonResidentHeader),
            recordSize
        );
    }

    bool parseMftRuns(char* buffer, uint32_t attrOffset, uint32_t recordSize, std::vector<MftRun>& mftRuns) {
        if (!buffer || !rangeFits(attrOffset, sizeof(AttributeHeader), recordSize)) {
            return false;
        }

        auto* attr = reinterpret_cast<AttributeHeader*>(buffer + attrOffset);

        if (attr->length == 0 ||
            !rangeFits(attrOffset, attr->length, recordSize) ||
            !nonResidentHeaderFits(attrOffset, attr, recordSize)) {
            return false;
        }

        auto* nonResident = reinterpret_cast<NonResidentHeader*>(
            buffer + attrOffset + sizeof(AttributeHeader));

        if (nonResident->mappingPairsOffset >= attr->length) {
            return false;
        }

        const uint64_t runlistOffset =
            static_cast<uint64_t>(attrOffset) + nonResident->mappingPairsOffset;

        const uint64_t runlistEnd =
            static_cast<uint64_t>(attrOffset) + attr->length;

        if (runlistOffset >= runlistEnd || runlistEnd > recordSize) {
            return false;
        }

        uint8_t* runPos = reinterpret_cast<uint8_t*>(buffer + runlistOffset);
        uint8_t* runEnd = reinterpret_cast<uint8_t*>(buffer + runlistEnd);

        uint64_t currentVcn = 0;
        int64_t currentLcn = 0;

        while (runPos < runEnd && *runPos != 0) {
            uint8_t header = *runPos++;
            uint8_t lenSize = header & 0x0F;
            uint8_t offSize = (header >> 4) & 0x0F;

            if (lenSize == 0 ||
                lenSize > 8 ||
                offSize > 8 ||
                runPos + lenSize + offSize > runEnd) {
                return false;
            }

            uint64_t runLen = 0;
            for (int i = 0; i < lenSize; ++i) {
                runLen |= static_cast<uint64_t>(*runPos++) << (i * 8);
            }

            int64_t runOff = 0;
            for (int i = 0; i < offSize; ++i) {
                runOff |= static_cast<int64_t>(*runPos++) << (i * 8);
            }

            if (offSize > 0 && (runOff & (1ULL << (offSize * 8 - 1)))) {
                for (int i = offSize; i < 8; ++i) {
                    runOff |= (0xFFULL << (i * 8));
                }
            }

            currentLcn += runOff;

            if (currentLcn < 0 || runLen == 0) {
                return false;
            }

            mftRuns.push_back({ currentVcn, static_cast<uint64_t>(currentLcn), runLen });
            currentVcn += runLen;
        }

        return runPos < runEnd;
    }

    void applyFixups(char* buffer, uint32_t recordSize) {
        auto* header = reinterpret_cast<MFT_RecordHeader*>(buffer);

        if (recordSize < sizeof(MFT_RecordHeader)) {
            return;
        }

        if (header->updateSequenceSize == 0) {
            return;
        }

        const uint32_t updateSequenceBytes =
            static_cast<uint32_t>(header->updateSequenceSize) * sizeof(uint16_t);

        if (header->updateSequenceOffset > recordSize ||
            updateSequenceBytes > recordSize - header->updateSequenceOffset) {
            return;
        }

        uint16_t* updateSequenceArray = reinterpret_cast<uint16_t*>(buffer + header->updateSequenceOffset);
        uint16_t sequenceNumber = updateSequenceArray[0];

        int sectorCount = header->updateSequenceSize - 1;
        if (sectorCount <= 0) {
            return;
        }

        if (recordSize % static_cast<uint32_t>(sectorCount) != 0) {
            return;
        }

        uint32_t bytesPerSector = recordSize / sectorCount;

        for (int i = 0; i < sectorCount; ++i) {
            uint32_t offset = ((i + 1) * bytesPerSector) - 2;
            if (offset + 2 > recordSize) {
                break;
            }

            uint16_t* sectorEnd = reinterpret_cast<uint16_t*>(buffer + offset);
            if (*sectorEnd != sequenceNumber) {
                continue;
            }

            *sectorEnd = updateSequenceArray[i + 1];
        }
    }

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
        const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk)
    {
        if (!header || !buffer) {
            return true;
        }

        if (mftRecordSize < sizeof(MFT_RecordHeader) ||
            header->firstAttributeOffset < sizeof(MFT_RecordHeader) ||
            header->firstAttributeOffset >= mftRecordSize ||
            header->usedSize < header->firstAttributeOffset ||
            header->usedSize > mftRecordSize) {
            return true;
        }

        uint64_t baseIndex = mftIndex;
        bool isBaseRecord = true;

        if (header->baseFileRecord != 0) {
            baseIndex = header->baseFileRecord & 0xFFFFFFFFFFFFULL;
            isBaseRecord = false;
        }

        bool isDir = (header->flags & 0x02) != 0;
        bool isSymlink = false;
        uint32_t attrOffset = header->firstAttributeOffset;
        uint32_t recordSize = header->usedSize;

        RawFileNameRef inlineNames[8];
        std::size_t inlineCount = 0;
        std::vector<RawFileNameRef> overflowNames;

        uint64_t sizeFromData = 0;
        bool dataAttrFound = false;
        bool attributeListFound = false;

        while (attrOffset + sizeof(AttributeHeader) <= recordSize) {
            auto* attr = reinterpret_cast<AttributeHeader*>(buffer + attrOffset);

            if (attr->length == 0 || (attrOffset + attr->length) > recordSize) {
                break;
            }

            if (attr->type == 0xFFFFFFFF) {
                break;
            }

            if (attr->type == 0x20) { // $ATTRIBUTE_LIST
                attributeListFound = true;
            } else if (attr->type == 0x30) { // $FILE_NAME
                if (attr->nonResident == 0) {
                    if (!residentHeaderFits(attrOffset, attr, recordSize)) {
                        attrOffset += attr->length;
                        continue;
                    }

                    auto* res = reinterpret_cast<ResidentHeader*>(buffer + attrOffset + sizeof(AttributeHeader));

                    if (!residentDataFits(attrOffset, attr, res, recordSize)) {
                        attrOffset += attr->length;
                        continue;
                    }

                    const uint32_t nameDataOffset = attrOffset + res->dataOffset;

                    if (nameDataOffset + sizeof(FileNameAttribute) <= recordSize) {
                        auto* fn = reinterpret_cast<FileNameAttribute*>(buffer + nameDataOffset);

                        if (nameDataOffset + offsetof(FileNameAttribute, name) + (fn->nameLength * 2) <= recordSize) {
                            if (fn->flags & FILE_ATTRIBUTE_DIRECTORY) {
                                isDir = true;
                            }

                            const RawFileNameRef ref{
                                .utf16Bytes = buffer + nameDataOffset + offsetof(FileNameAttribute, name),
                                .nameLength = fn->nameLength,
                                .namespaceType = fn->namespaceType,
                                .parentDirectory = fn->parentDirectory & 0xFFFFFFFFFFFFULL,
                                .modificationTime = fn->modificationTime,
                                .dataSize = fn->dataSize
                            };

                            if (inlineCount < std::size(inlineNames)) {
                                inlineNames[inlineCount++] = ref;
                            } else {
                                overflowNames.push_back(ref);
                            }

                            if (fn->flags & FILE_ATTRIBUTE_REPARSE_POINT) {
                                if (fn->reparseValue == IO_REPARSE_TAG_SYMLINK ||
                                    fn->reparseValue == IO_REPARSE_TAG_MOUNT_POINT) {
                                    isSymlink = true;
                                }
                            }
                        }
                    }
                }
#ifdef KERYTHING_ENABLE_LOGGING
                else {
                    std::cerr << "Skipping non-resident $FILE_NAME attribute"
                              << " mftIndex=" << mftIndex
                              << " attrOffset=" << attrOffset
                              << " attrLength=" << attr->length
                              << "\n";
                }
#endif
            } else if (attr->type == 0x80 && attr->nameLength == 0) { // $DATA (unnamed)
                dataAttrFound = true;

                if (attr->nonResident == 0) {
                    if (!residentHeaderFits(attrOffset, attr, recordSize)) {
                        attrOffset += attr->length;
                        continue;
                    }

                    auto* res = reinterpret_cast<ResidentHeader*>(buffer + attrOffset + sizeof(AttributeHeader));

                    if (!residentDataFits(attrOffset, attr, res, recordSize)) {
                        attrOffset += attr->length;
                        continue;
                    }

                    sizeFromData = res->dataLength;
                } else {
                    if (!nonResidentHeaderFits(attrOffset, attr, recordSize)) {
                        attrOffset += attr->length;
                        continue;
                    }

                    sizeFromData = reinterpret_cast<NonResidentHeader*>(buffer + attrOffset + sizeof(AttributeHeader))->dataSize;
                }
            }

            attrOffset += attr->length;
        }

        const std::size_t totalNameCount = inlineCount + overflowNames.size();
        const auto getNameRef = [&](std::size_t idx) -> const RawFileNameRef& {
            return idx < inlineCount ? inlineNames[idx] : overflowNames[idx - inlineCount];
        };

        // Fast path: standalone base record with no $ATTRIBUTE_LIST.
        // Filter DOS 8.3 aliases before UTF-16 decoding and emit with zero heap allocations.
        if (isBaseRecord && !attributeListFound) {
            if (totalNameCount == 0) {
                return true;
            }

            uint64_t modificationTime = 0;
            uint64_t sizeFromFileName = 0;

            uint8_t keepInlineMask = 0;
            std::vector<uint8_t> keepOverflow;
            if (!overflowNames.empty()) {
                keepOverflow.resize(overflowNames.size(), 0);
            }

            for (std::size_t i = 0; i < totalNameCount; ++i) {
                const RawFileNameRef& entry = getNameRef(i);

                bool isDuplicateDosName = false;
                if (entry.namespaceType == 2) {
                    for (std::size_t j = 0; j < totalNameCount; ++j) {
                        const RawFileNameRef& other = getNameRef(j);
                        if (other.namespaceType != 2 && other.parentDirectory == entry.parentDirectory) {
                            isDuplicateDosName = true;
                            break;
                        }
                    }
                }

                if (!isDuplicateDosName) {
                    if (i < inlineCount) {
                        keepInlineMask |= static_cast<uint8_t>(1u << i);
                    } else {
                        keepOverflow[i - inlineCount] = 1;
                    }

                    if (modificationTime == 0 || entry.namespaceType == 1 || entry.namespaceType == 3) {
                        modificationTime = ntfsFiletimeToUnixSeconds(entry.modificationTime);
                        sizeFromFileName = entry.dataSize;
                    }
                }
            }

            const uint64_t finalSize = dataAttrFound ? sizeFromData : sizeFromFileName;

            for (std::size_t i = 0; i < totalNameCount; ++i) {
                const bool kept = (i < inlineCount)
                    ? ((keepInlineMask & static_cast<uint8_t>(1u << i)) != 0)
                    : (keepOverflow[i - inlineCount] != 0);
                if (!kept) {
                    continue;
                }

                const RawFileNameRef& entry = getNameRef(i);
                decodeUtf16LeToUtf8(entry.utf16Bytes, entry.nameLength, scratchUtf8);
                if (scratchUtf8.empty()) {
                    continue;
                }

                if (scratchUtf8[0] == '$' && baseIndex <= 38) {
                    continue;
                }

                const std::string_view emitName = (scratchUtf8 == ".")
                    ? std::string_view{}
                    : std::string_view(scratchUtf8);

                if (!db.add(
                        emitName,
                        baseIndex,
                        entry.parentDirectory,
                        finalSize,
                        modificationTime,
                        isDir,
                        isSymlink,
                        emitMutex,
                        globalStringPoolLength,
                        onFileRecordChunk,
                        onStringPoolChunk)) {
                    return false;
                }
            }

            return true;
        }

        // Deferred path: base record with $ATTRIBUTE_LIST or extension record.
        // Do NOT intra-record filter DOS 8.3 aliases here because Win32 and DOS
        // $FILE_NAME attributes can span separate base/extension records.
        if (!dataAttrFound && totalNameCount == 0 && !isBaseRecord) {
            return true;
        }

        std::vector<TempFileLink> allNames;
        allNames.reserve(totalNameCount);
        for (std::size_t i = 0; i < totalNameCount; ++i) {
            const RawFileNameRef& entry = getNameRef(i);
            decodeUtf16LeToUtf8(entry.utf16Bytes, entry.nameLength, scratchUtf8);
            allNames.push_back(TempFileLink{
                .name = scratchUtf8,
                .parent = entry.parentDirectory,
                .namespaceType = entry.namespaceType,
                .modTime = entry.modificationTime,
                .dataSize = entry.dataSize
            });
        }

        db.extensionRecordFileInfos[baseIndex].emplace_back(
            std::move(allNames),
            isDir,
            isSymlink,
            mftIndex,
            dataAttrFound,
            sizeFromData
        );

        return true;
    }

    bool finalizeAndAddFile(
        FileInfo& info,
        const std::vector<TempFileLink>& allNames,
        bool dataAttrFound,
        uint64_t sizeFromData,
        NtfsDatabase& db,
        std::mutex& emitMutex,
        uint32_t& globalStringPoolLength,
        const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
        const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk)
    {
        uint64_t sizeFromFileName = 0;
        for (const auto& entry : allNames) {
            bool isDuplicateDosName = false;
            if (entry.namespaceType == 2) {
                for (const auto& other : allNames) {
                    if (other.namespaceType != 2 && other.parent == entry.parent) {
                        isDuplicateDosName = true;
                        break;
                    }
                }
            }

            if (!isDuplicateDosName) {
                info.links.push_back({entry.name, entry.parent});

                if (info.modificationTime == 0 || entry.namespaceType == 1 || entry.namespaceType == 3) {
                    info.modificationTime = ntfsFiletimeToUnixSeconds(entry.modTime);
                    sizeFromFileName = entry.dataSize;
                }
            }
        }

        info.size = dataAttrFound ? sizeFromData : sizeFromFileName;

        for (const auto& link : info.links) {
            if (link.name.empty()) {
                continue;
            }

            if (link.name[0] == '$' && info.mftIndex <= 38) {
                continue;
            }

            const std::string_view emitName = (link.name == ".")
                ? std::string_view{}
                : std::string_view(link.name);

            if (!db.add(
                    emitName,
                    info.mftIndex,
                    link.parentIndex,
                    info.size,
                    info.modificationTime,
                    info.isDir,
                    info.isSymlink,
                    emitMutex,
                    globalStringPoolLength,
                    onFileRecordChunk,
                    onStringPoolChunk)) {
                return false;
            }
        }

        return true;
    }

    bool processExtensionRecords(
        NtfsDatabase& db,
        std::mutex& emitMutex,
        uint32_t& globalStringPoolLength,
        const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
        const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk)
    {
        for (const auto& [baseMftIndex, extensionRecords] : db.extensionRecordFileInfos) {
            FileInfo info{};
            info.mftIndex = baseMftIndex;

            std::vector<TempFileLink> allNames;
            bool dataAttrFound = false;
            uint64_t sizeFromData = 0;

            for (const ExtensionFileInfo& fileInfo : extensionRecords) {
                info.isDir |= fileInfo.isDir;
                info.isSymlink |= fileInfo.isSymlink;

                if (fileInfo.dataAttrFound) {
                    dataAttrFound = true;
                    sizeFromData = std::max(sizeFromData, fileInfo.sizeFromData);
                }

                allNames.insert(
                    allNames.end(),
                    fileInfo.tempLinks.begin(),
                    fileInfo.tempLinks.end()
                );
            }

            if (allNames.empty()) {
                continue;
            }

            if (!finalizeAndAddFile(
                    info,
                    allNames,
                    dataAttrFound,
                    sizeFromData,
                    db,
                    emitMutex,
                    globalStringPoolLength,
                    onFileRecordChunk,
                    onStringPoolChunk)) {
                return false;
            }
        }

        db.extensionRecordFileInfos.clear();
        return true;
    }

    std::string utf16ToUtf8(const char16_t* utf16_ptr, size_t length) {
        if (!utf16_ptr || length == 0) {
            return "";
        }

        std::string out;
        out.reserve(length * 2);

        try {
            utf8::utf16to8(utf16_ptr, utf16_ptr + length, std::back_inserter(out));
        } catch (const utf8::invalid_utf16&) {
            return "Invalid UTF-16 Data";
        }

        return out;
    }

    uint64_t ntfsFiletimeToUnixSeconds(uint64_t filetime100ns) {
        static constexpr uint64_t kUnixEpochInFiletime100ns = 116444736000000000ULL;
        static constexpr uint64_t kTicksPerSecond = 10000000ULL;

        if (filetime100ns < kUnixEpochInFiletime100ns) {
            return 0;
        }

        return (filetime100ns - kUnixEpochInFiletime100ns) / kTicksPerSecond;
    }

    bool scanDevice(const QString& devicePath,
                    const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
                    const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk,
                    const ScannerHelper::ErrorCallback& onError,
                    const ScannerHelper::CancelCallback& shouldCancel,
                    const ScannerHelper::ProgressCallback& onProgress,
                    const ScanOptions& options)
    {
        const QByteArray encodedPath = QFile::encodeName(devicePath);
        UniqueFd disk(::open(encodedPath.constData(), O_RDONLY | O_CLOEXEC));
        if (!disk.valid()) {
            return reportError(
                onError,
                QStringLiteral("Failed to open NTFS device %1: %2")
                    .arg(devicePath, QString::fromLocal8Bit(std::strerror(errno)))
            );
        }

        (void)::posix_fadvise(disk.fd, 0, 0, POSIX_FADV_SEQUENTIAL);

        NTFS_BootSector boot{};
        if (!preadExact(disk.fd, reinterpret_cast<char*>(&boot), sizeof(boot), 0)) {
            return reportError(
                onError,
                QStringLiteral("Failed to read NTFS boot sector from %1").arg(devicePath)
            );
        }

        if (std::string_view(boot.oemID, 8) != "NTFS    ") {
            return reportError(
                onError,
                QStringLiteral("%1 does not appear to be a valid NTFS partition").arg(devicePath)
            );
        }

        const uint64_t bytesPerCluster =
            static_cast<uint64_t>(boot.bytesPerSector) * boot.sectorsPerCluster;
        const uint64_t mftOffset = boot.mftStartLcn * bytesPerCluster;

        if (boot.bytesPerSector == 0 ||
            boot.sectorsPerCluster == 0 ||
            bytesPerCluster == 0) {
            return reportError(
                onError,
                QStringLiteral("Invalid NTFS cluster geometry for %1").arg(devicePath)
            );
        }

        const int32_t clustersPerFileRecord = boot.clustersPerFileRecord;
        uint64_t mftRecordSize64 = 0;
        if (clustersPerFileRecord > 0) {
            mftRecordSize64 = static_cast<uint64_t>(clustersPerFileRecord) * bytesPerCluster;
        } else if (clustersPerFileRecord < 0) {
            const int32_t shift = -clustersPerFileRecord;
            if (shift >= 31) {
                return reportError(
                    onError,
                    QStringLiteral("Invalid NTFS clustersPerFileRecord %1 for %2")
                        .arg(clustersPerFileRecord)
                        .arg(devicePath)
                );
            }
            mftRecordSize64 = 1ULL << shift;
        } else {
            return reportError(
                onError,
                QStringLiteral("Invalid NTFS clustersPerFileRecord 0 for %1").arg(devicePath)
            );
        }

        if (mftRecordSize64 < sizeof(MFT_RecordHeader) ||
            mftRecordSize64 > 1024 * 1024 ||
            kBatchSizeBytes / mftRecordSize64 == 0) {
            return reportError(
                onError,
                QStringLiteral("Invalid NTFS MFT record size %1 for %2")
                    .arg(mftRecordSize64)
                    .arg(devicePath)
            );
        }

        const uint32_t mftRecordSize = static_cast<uint32_t>(mftRecordSize64);

#ifdef KERYTHING_ENABLE_LOGGING
        std::cerr << "--- NTFS Volume Info ---\n"
                  << "Bytes per Sector:    " << boot.bytesPerSector << "\n"
                  << "Sectors per Cluster: " << static_cast<int>(boot.sectorsPerCluster) << "\n"
                  << "MFT Start LCN:       " << boot.mftStartLcn << "\n"
                  << "MFT Offset (hex):    0x" << std::hex << mftOffset << std::dec << "\n"
                  << "Record Size:         " << mftRecordSize << " bytes\n"
                  << "------------------------\n";
#endif

        if (mftOffset == 0 || mftRecordSize == 0) {
            return reportError(
                onError,
                QStringLiteral("Invalid NTFS MFT offset or record size for %1").arg(devicePath)
            );
        }

        std::vector<char> mft0Buffer(mftRecordSize);
        if (!preadExact(disk.fd, mft0Buffer.data(), mftRecordSize, mftOffset)) {
            return reportError(
                onError,
                QStringLiteral("Failed to read NTFS MFT record 0 from %1").arg(devicePath)
            );
        }

        auto* mftHeader = reinterpret_cast<MFT_RecordHeader*>(mft0Buffer.data());
        if (std::string_view(mftHeader->signature, 4) != "FILE") {
            return reportError(
                onError,
                QStringLiteral("Invalid NTFS MFT record 0 signature for %1").arg(devicePath)
            );
        }

        applyFixups(mft0Buffer.data(), mftRecordSize);

        if (mftHeader->firstAttributeOffset >= mftRecordSize ||
            mftHeader->usedSize < mftHeader->firstAttributeOffset ||
            mftHeader->usedSize > mftRecordSize) {
            return reportError(
                onError,
                QStringLiteral("Invalid NTFS MFT record 0 attribute layout for %1").arg(devicePath)
            );
        }

        std::vector<MftRun> mftRuns;
        uint32_t mftAttrOffset = mftHeader->firstAttributeOffset;
        uint64_t totalMftSize = 0;

        while (mftAttrOffset + sizeof(AttributeHeader) <= mftHeader->usedSize) {
            auto* attr = reinterpret_cast<AttributeHeader*>(mft0Buffer.data() + mftAttrOffset);

            if (attr->type == 0xFFFFFFFF) {
                break;
            }

            if (attr->length == 0 ||
                mftAttrOffset + attr->length > mftHeader->usedSize) {
                return reportError(
                    onError,
                    QStringLiteral("Invalid NTFS MFT record 0 attribute length for %1").arg(devicePath)
                );
            }

            if (attr->type == 0x80) { // $DATA Attribute
                if (attr->nonResident == 0 ||
                    mftAttrOffset + sizeof(AttributeHeader) + sizeof(NonResidentHeader) > mftHeader->usedSize) {
                    return reportError(
                        onError,
                        QStringLiteral("Invalid NTFS $MFT data attribute for %1").arg(devicePath)
                    );
                }

                if (!parseMftRuns(mft0Buffer.data(), mftAttrOffset, mftRecordSize, mftRuns)) {
                    return reportError(
                        onError,
                        QStringLiteral("Invalid NTFS $MFT data runs for %1").arg(devicePath)
                    );
                }

                auto* nonResident = reinterpret_cast<NonResidentHeader*>(
                    mft0Buffer.data() + mftAttrOffset + sizeof(AttributeHeader));

                totalMftSize = nonResident->dataSize;
                break;
            }

            mftAttrOffset += attr->length;
        }

        if (mftRuns.empty() || totalMftSize == 0) {
            return reportError(
                onError,
                QStringLiteral("Could not locate NTFS MFT data runs for %1").arg(devicePath)
            );
        }

        const uint64_t totalRecords = totalMftSize / mftRecordSize;

#ifdef KERYTHING_ENABLE_LOGGING
        std::cerr << "MFT consists of " << mftRuns.size() << " fragments.\n"
                  << "Total MFT Records: " << totalRecords << "\n";
#endif

        const uint64_t mftScanBatchSizeInRecords = kBatchSizeBytes / mftRecordSize;

        std::vector<MftBatchTask> tasks;
        for (const auto& run : mftRuns) {
            const uint64_t runOffset = run.logicalClusterNumber * bytesPerCluster;
            const uint64_t runStartIndex = (run.virtualClusterNumber * bytesPerCluster) / mftRecordSize;
            if (runStartIndex >= totalRecords) {
                continue;
            }

            uint64_t recordsInRun = (run.length * bytesPerCluster) / mftRecordSize;
            recordsInRun = std::min(recordsInRun, totalRecords - runStartIndex);

            for (uint64_t r = 0; r < recordsInRun; r += mftScanBatchSizeInRecords) {
                const uint64_t toRead = std::min(mftScanBatchSizeInRecords, recordsInRun - r);
                tasks.push_back(MftBatchTask{
                    .diskOffset = runOffset + (r * mftRecordSize),
                    .startRecordIndex = runStartIndex + r,
                    .recordCount = toRead
                });
            }
        }

        if (onProgress) {
            onProgress(Protocol::ScanProgress{
                .phase = QStringLiteral("Reading MFT"),
                .unit = QStringLiteral("records"),
                .processed = 0,
                .total = totalRecords
            });
        }

        const uint32_t workerCount = (!options.deviceIsRotational &&
                                      totalRecords >= kMinRecordsForParallelScan &&
                                      tasks.size() > 1)
            ? static_cast<uint32_t>(std::min<std::size_t>(
                  tasks.size(),
                  std::clamp<std::size_t>(std::thread::hardware_concurrency(), 1u, kMaxParallelWorkers)))
            : 1u;

        std::mutex emitMutex;
        std::mutex progressMutex;
        std::mutex errorMutex;
        uint32_t globalStringPoolLength = 0;
        uint64_t lastReportedProcessed = 0;

        std::atomic_size_t nextTask{0};
        std::atomic_uint64_t scannedRecords{0};
        std::atomic_bool sharedAbort{false};
        QString firstError;

        std::vector<std::unordered_map<uint64_t, std::vector<ExtensionFileInfo>>> workerExtensions(workerCount);

        auto runWorker = [&](uint32_t workerIdx) {
            std::vector<char> batchBuffer(static_cast<std::size_t>(mftScanBatchSizeInRecords) * mftRecordSize);
            std::string scratchUtf8;
            scratchUtf8.reserve(256);

            NtfsDatabase workerDb{};
            workerDb.records.reserve(NtfsDatabase::kRecordsPerIpcChunk);
            workerDb.stringPool.reserve(NtfsDatabase::kMaxIpcBufferSizeBytes);

            while (!sharedAbort.load(std::memory_order_relaxed)) {
                const std::size_t taskIdx = nextTask.fetch_add(1, std::memory_order_relaxed);
                if (taskIdx >= tasks.size()) {
                    break;
                }

                if (shouldCancel && shouldCancel()) {
                    sharedAbort.store(true, std::memory_order_relaxed);
                    break;
                }

                const MftBatchTask& task = tasks[taskIdx];
                const std::size_t bytesToRead =
                    static_cast<std::size_t>(task.recordCount) * mftRecordSize;

                if (!preadExact(disk.fd, batchBuffer.data(), bytesToRead, task.diskOffset)) {
                    {
                        std::lock_guard lock(errorMutex);
                        if (firstError.isEmpty()) {
                            firstError = QStringLiteral("Failed to read NTFS MFT records from %1").arg(devicePath);
                        }
                    }
                    sharedAbort.store(true, std::memory_order_relaxed);
                    break;
                }

                for (uint64_t i = 0; i < task.recordCount; ++i) {
                    if ((i & kCancelCheckMask) == 0) {
                        if (sharedAbort.load(std::memory_order_relaxed) ||
                            (shouldCancel && shouldCancel())) {
                            sharedAbort.store(true, std::memory_order_relaxed);
                            break;
                        }
                    }

                    char* mftRecordPtr = batchBuffer.data() + (i * mftRecordSize);
                    auto* mftRecordHeader = reinterpret_cast<MFT_RecordHeader*>(mftRecordPtr);

                    if (std::string_view(mftRecordHeader->signature, 4) != "FILE" ||
                        !(mftRecordHeader->flags & 0x01)) {
                        continue;
                    }

                    applyFixups(mftRecordPtr, mftRecordSize);

                    if (!processMftRecord(
                            mftRecordHeader,
                            mftRecordPtr,
                            mftRecordSize,
                            task.startRecordIndex + i,
                            workerDb,
                            scratchUtf8,
                            emitMutex,
                            globalStringPoolLength,
                            onFileRecordChunk,
                            onStringPoolChunk)) {
                        if (!shouldCancel || !shouldCancel()) {
                            std::lock_guard lock(errorMutex);
                            if (firstError.isEmpty()) {
                                firstError = QStringLiteral("NTFS scan was aborted while streaming file records");
                            }
                        }
                        sharedAbort.store(true, std::memory_order_relaxed);
                        break;
                    }
                }

                if (sharedAbort.load(std::memory_order_relaxed)) {
                    break;
                }

                const uint64_t now =
                    scannedRecords.fetch_add(task.recordCount, std::memory_order_relaxed) + task.recordCount;
                if (onProgress) {
                    std::lock_guard lock(progressMutex);
                    if (now > lastReportedProcessed) {
                        lastReportedProcessed = now;
                        onProgress(Protocol::ScanProgress{
                            .phase = QStringLiteral("Reading MFT"),
                            .unit = QStringLiteral("records"),
                            .processed = std::min(now, totalRecords),
                            .total = totalRecords
                        });
                    }
                }
            }

            if (!sharedAbort.load(std::memory_order_relaxed)) {
                if (!workerDb.flush(emitMutex, globalStringPoolLength, onFileRecordChunk, onStringPoolChunk)) {
                    if (!shouldCancel || !shouldCancel()) {
                        std::lock_guard lock(errorMutex);
                        if (firstError.isEmpty()) {
                            firstError = QStringLiteral("NTFS scan was aborted while flushing file records");
                        }
                    }
                    sharedAbort.store(true, std::memory_order_relaxed);
                } else {
                    workerExtensions[workerIdx] = std::move(workerDb.extensionRecordFileInfos);
                }
            }
        };

        if (workerCount <= 1) {
            runWorker(0);
        } else {
            std::vector<std::thread> workers;
            workers.reserve(workerCount);
            for (uint32_t i = 0; i < workerCount; ++i) {
                workers.emplace_back(runWorker, i);
            }
            for (std::thread& worker : workers) {
                if (worker.joinable()) {
                    worker.join();
                }
            }
        }

        if (sharedAbort.load(std::memory_order_relaxed)) {
            if (!firstError.isEmpty() && (!shouldCancel || !shouldCancel())) {
                reportError(onError, firstError);
            }
            return false;
        }

        NtfsDatabase finalDb{};
        finalDb.records.reserve(NtfsDatabase::kRecordsPerIpcChunk);
        finalDb.stringPool.reserve(NtfsDatabase::kMaxIpcBufferSizeBytes);

        for (auto& extMap : workerExtensions) {
            for (auto& [baseIdx, entries] : extMap) {
                auto& dst = finalDb.extensionRecordFileInfos[baseIdx];
                dst.insert(
                    dst.end(),
                    std::make_move_iterator(entries.begin()),
                    std::make_move_iterator(entries.end())
                );
            }
            extMap.clear();
        }

        if (!finalDb.extensionRecordFileInfos.empty()) {
            if (!processExtensionRecords(
                    finalDb,
                    emitMutex,
                    globalStringPoolLength,
                    onFileRecordChunk,
                    onStringPoolChunk)) {
                if (!shouldCancel || !shouldCancel()) {
                    reportError(onError, QStringLiteral("NTFS scan was aborted while streaming extension records"));
                }
                return false;
            }
        }

        if (!finalDb.flush(emitMutex, globalStringPoolLength, onFileRecordChunk, onStringPoolChunk)) {
            if (!shouldCancel || !shouldCancel()) {
                reportError(onError, QStringLiteral("NTFS scan was aborted while flushing final records"));
            }
            return false;
        }

        if (onProgress) {
            onProgress(Protocol::ScanProgress{
                .phase = QStringLiteral("Reading MFT"),
                .unit = QStringLiteral("records"),
                .processed = totalRecords,
                .total = totalRecords
            });
        }

        return true;
    }

    bool NtfsDatabase::add(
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
        const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk)
    {
        if (name.size() > std::numeric_limits<uint16_t>::max()) {
            return true;
        }

        if (records.size() >= kRecordsPerIpcChunk ||
            stringPool.size() + name.length() > kMaxIpcBufferSizeBytes) {
            if (!flush(emitMutex, globalStringPoolLength, onFileRecordChunk, onStringPoolChunk)) {
                return false;
            }
        }

        FileRecord rec{};
        rec.fsIndex = mftIndex;
        rec.parentFsIndex = parentMftIndex;
        rec.parentRecordIdx = 0; // Initialize to 0, will be updated later in GUI code
        rec.size = size;
        rec.modificationTime = mod;
        rec.nameOffset = static_cast<uint32_t>(stringPool.size());
        rec.nameLen = static_cast<uint16_t>(name.length());
        rec.flags = 0;

        if (isDir) {
            rec.flags |= FileRecord_IsDir;
        }

        if (isSymlink) {
            rec.flags |= FileRecord_IsSymlink;
        }

        records.push_back(rec);
        stringPool.insert(stringPool.end(), name.begin(), name.end());

        return true;
    }

    bool NtfsDatabase::flush(
        std::mutex& emitMutex,
        uint32_t& globalStringPoolLength,
        const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
        const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk)
    {
        if (records.empty() && stringPool.empty()) {
            return true;
        }

        std::vector<FileRecord> fileRecordChunk = std::move(records);
        std::vector<char> stringPoolChunk = std::move(stringPool);

        records.clear();
        records.reserve(kRecordsPerIpcChunk);

        stringPool.clear();
        stringPool.reserve(kMaxIpcBufferSizeBytes);

        std::lock_guard lock(emitMutex);

        if (static_cast<uint64_t>(globalStringPoolLength) + stringPoolChunk.size() >
            std::numeric_limits<uint32_t>::max()) {
            std::cerr << "[NtfsScannerEngine] string pool exceeded 4 GiB protocol limit\n";
            return false;
        }

        const uint32_t globalBase = globalStringPoolLength;
        for (FileRecord& rec : fileRecordChunk) {
            rec.nameOffset += globalBase;
        }
        globalStringPoolLength += static_cast<uint32_t>(stringPoolChunk.size());

        if (!fileRecordChunk.empty()) {
            if (!onFileRecordChunk(fileRecordChunk)) {
#ifdef KERYTHING_ENABLE_LOGGING
                std::cerr << "NTFS scan aborted by file record receiver\n";
#endif
                return false;
            }
        }

        if (!stringPoolChunk.empty()) {
            if (!onStringPoolChunk(stringPoolChunk)) {
#ifdef KERYTHING_ENABLE_LOGGING
                std::cerr << "NTFS scan aborted by string pool receiver\n";
#endif
                return false;
            }
        }

        return true;
    }
}
