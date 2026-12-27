// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#include "BtrfsScannerEngine.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <linux/btrfs.h>
#include <linux/btrfs_tree.h>

namespace {
    /*
     * Small RAII wrapper for file descriptors.
     *
     * The Btrfs tree-search ioctl is issued against any fd inside the mounted
     * filesystem. We open one mounted Btrfs root directory and reuse that fd for
     * all root/tree searches.
     */
    struct UniqueFd {
        int fd = -1;

        UniqueFd() = default;

        explicit UniqueFd(int value)
            : fd(value)
        {
        }

        UniqueFd(const UniqueFd&) = delete;
        UniqueFd& operator=(const UniqueFd&) = delete;

        UniqueFd(UniqueFd&& other) noexcept
            : fd(other.fd)
        {
            other.fd = -1;
        }

        UniqueFd& operator=(UniqueFd&& other) noexcept
        {
            if (this == &other) {
                return *this;
            }

            reset();
            fd = other.fd;
            other.fd = -1;
            return *this;
        }

        ~UniqueFd()
        {
            reset();
        }

        void reset(int value = -1)
        {
            if (fd >= 0) {
                ::close(fd);
            }

            fd = value;
        }

        [[nodiscard]] bool valid() const noexcept
        {
            return fd >= 0;
        }
    };

    /*
     * Minimal /proc/self/mountinfo representation.
     *
     * For Btrfs, mountinfo is important because a single block device can expose
     * many mounted subvolumes. The mountinfo "root" field is the mounted filesystem
     * root, e.g. "/@", "/@home", "/@cache", while the mount point is the VFS path,
     * e.g. "/", "/home", "/var/cache".
     */
    struct MountInfoEntry {
        std::string root;
        std::string mountPoint;
        std::string fsType;
        std::string mountSource;
        std::string superOptions;
    };

    /*
     * One mounted Btrfs root/subvolume selected for scanning.
     *
     * rootId is the Btrfs subvolume/root id, commonly shown as "subvolid=..."
     * in mount options. Btrfs object ids/inode numbers are only unique within a
     * root, so Kerything must treat (rootId, inode) as the true filesystem identity.
     */
    struct MountedRoot {
        QString mountPoint;
        QString mountRoot;
        QString mountSource;

        quint64 rootId = 0;
        QString subvolPath;
    };

    /*
     * Metadata read from BTRFS_INODE_ITEM_KEY items.
     *
     * Directory indexes tell us that a name exists under a parent directory, but
     * the inode item carries file metadata such as size, mode, and timestamps.
     * The scanner first builds this root-local inode map, then joins directory
     * entries against it while emitting FileRecord objects.
     */
    struct InodeInfo {
        quint64 inode = 0;
        quint64 size = 0;
        qint64 modificationTime = 0;
        quint8 flags = 0;
        bool present = false;
    };

    /*
     * Buffered output state for the daemon -> GUI scan pipeline.
     *
     * Btrfs records are produced from several mounted roots. Instead of sending
     * one IPC message per file, records, namespace sidecars, and string-pool bytes
     * are accumulated into chunks sized to stay below the protocol message limit.
     */
    struct BtrfsStreamState {
        std::vector<FileRecord> records;
        std::vector<FileRecordNamespace> namespaces;
        std::vector<char> stringPool;

        static constexpr uint32_t kTargetIpcBufferSizeMB = 4;
        static constexpr uint32_t kMaxIpcBufferSizeBytes =
            (kTargetIpcBufferSizeMB * 1024 * 1024) -
            Protocol::HeaderSize -
            sizeof(Protocol::ScanIndexResultChunkType);

        static constexpr uint32_t kRecordsPerIpcChunk =
            kMaxIpcBufferSizeBytes /
            (sizeof(FileRecord) + sizeof(FileRecordNamespace));

        bool flush(
            std::mutex& emitMutex,
            uint32_t& globalStringPoolLength,
            const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
            const ScannerHelper::FileRecordNamespaceChunkCallback& onFileRecordNamespaceChunk,
            const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk)
        {
            if (records.empty() && stringPool.empty()) {
                return true;
            }

            std::vector<FileRecord> fileRecordChunk = std::move(records);
            std::vector<FileRecordNamespace> namespaceChunk = std::move(namespaces);
            std::vector<char> stringPoolChunk = std::move(stringPool);

            records.clear();
            namespaces.clear();
            stringPool.clear();

            records.reserve(kRecordsPerIpcChunk);
            namespaces.reserve(kRecordsPerIpcChunk);
            stringPool.reserve(kMaxIpcBufferSizeBytes);

            std::lock_guard lock(emitMutex);

            if (static_cast<uint64_t>(globalStringPoolLength) + stringPoolChunk.size() >
                std::numeric_limits<uint32_t>::max()) {
                std::cerr << "[BtrfsScannerEngine] string pool exceeded 4 GiB protocol limit\n";
                return false;
            }

            const uint32_t globalBase = globalStringPoolLength;
            for (FileRecord& record : fileRecordChunk) {
                record.nameOffset += globalBase;
            }
            globalStringPoolLength += static_cast<uint32_t>(stringPoolChunk.size());

            /*
             * FileRecord and FileRecordNamespace chunks must remain aligned:
             * record N in the file-record chunk belongs to namespace sidecar N in
             * the namespace chunk. The GUI validates this after scan completion.
             */
            if (!fileRecordChunk.empty()) {
                if (!onFileRecordChunk(fileRecordChunk)) {
#ifdef KERYTHING_ENABLE_LOGGING
                    std::cerr << "[BtrfsScannerEngine] scan aborted by file record receiver\n";
#endif
                    return false;
                }

                if (!onFileRecordNamespaceChunk(namespaceChunk)) {
#ifdef KERYTHING_ENABLE_LOGGING
                    std::cerr << "[BtrfsScannerEngine] scan aborted by namespace receiver\n";
#endif
                    return false;
                }
            }

            if (!stringPoolChunk.empty()) {
                if (!onStringPoolChunk(stringPoolChunk)) {
#ifdef KERYTHING_ENABLE_LOGGING
                    std::cerr << "[BtrfsScannerEngine] scan aborted by string pool receiver\n";
#endif
                    return false;
                }
            }

            return true;
        }

        bool addRecord(
            quint64 rootId,
            quint64 inode,
            quint64 parentRootId,
            quint64 parentInode,
            std::string_view name,
            quint64 size,
            qint64 modificationTime,
            quint8 flags,
            std::mutex& emitMutex,
            uint32_t& globalStringPoolLength,
            const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
            const ScannerHelper::FileRecordNamespaceChunkCallback& onFileRecordNamespaceChunk,
            const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk)
        {
            if (name.size() > std::numeric_limits<quint16>::max()) {
                return true;
            }

            if (records.size() >= kRecordsPerIpcChunk ||
                stringPool.size() + name.size() >= kMaxIpcBufferSizeBytes) {
                if (!flush(
                        emitMutex,
                        globalStringPoolLength,
                        onFileRecordChunk,
                        onFileRecordNamespaceChunk,
                        onStringPoolChunk)) {
                    return false;
                }
            }

            FileRecord record{};
            record.fsIndex = inode;
            record.parentFsIndex = parentInode;
            record.parentRecordIdx = 0xFFFFFFFF;
            record.size = size;
            record.modificationTime = modificationTime;
            record.nameOffset = static_cast<uint32_t>(stringPool.size());
            record.nameLen = static_cast<quint16>(name.size());
            record.flags = flags;

            FileRecordNamespace namespaceEntry{};
            namespaceEntry.fsNamespace = rootId;
            namespaceEntry.parentFsNamespace = parentRootId;

            records.push_back(record);
            namespaces.push_back(namespaceEntry);
            stringPool.insert(stringPool.end(), name.begin(), name.end());

            return true;
        }
    };

    /*
     * Compact production representation of one Btrfs root/subvolume.
     *
     * Avoids per-entry QString allocations, std::unordered_map node overhead,
     * DirEntryKey hash-set deduplication, and debug-only pointer indexes.
     */
    struct CompactDirEntry {
        quint64 parentInode = 0;
        quint64 childInode = 0;
        uint32_t nameOffset = 0;
        uint16_t nameLen = 0;
        quint8 btrfsType = 0;
    };

    struct CompactRootData {
        std::vector<InodeInfo> inodes;
        std::vector<CompactDirEntry> entries;
        std::vector<char> nameArena;
    };

    /*
     * One directory entry found in a Btrfs root.
     *
     * rootId/parentInode identify the directory containing this name.
     * childRootId/childInode identify the object named by the entry.
     *
     * For ordinary files and directories, childRootId == rootId.
     * For a subvolume boundary, childRootId is the target subvolume root id and
     * childInode is BTRFS_FIRST_FREE_OBJECTID, the root directory object id inside
     * that target subvolume.
     */
    struct DirEntry {
        quint64 rootId = 0;
        quint64 parentInode = 0;
        quint64 childRootId = 0;
        quint64 childInode = 0;

        QString name;
        quint8 btrfsType = 0;
    };

    /*
     * Deduplication key for directory entries.
     *
     * The same directory item may be encountered through index/ref variations or
     * repeated scan continuation. Keep only one logical name -> object mapping per
     * parent/root to avoid duplicate FileRecords.
     */
    struct DirEntryKey {
        quint64 rootId = 0;
        quint64 parentInode = 0;
        quint64 childRootId = 0;
        quint64 childInode = 0;
        QString name;

        bool operator==(const DirEntryKey& other) const noexcept
        {
            return rootId == other.rootId &&
                   parentInode == other.parentInode &&
                   childRootId == other.childRootId &&
                   childInode == other.childInode &&
                   name == other.name;
        }
    };

    struct DirEntryKeyHash {
        std::size_t operator()(const DirEntryKey& key) const noexcept
        {
            std::size_t seed = std::hash<quint64>{}(key.rootId);

            auto combine = [&seed](std::size_t value) {
                seed ^= value + 0x9e3779b97f4a7c15ULL + (seed << 6) + (seed >> 2);
            };

            combine(std::hash<quint64>{}(key.parentInode));
            combine(std::hash<quint64>{}(key.childRootId));
            combine(std::hash<quint64>{}(key.childInode));
            combine(qHash(key.name));

            return seed;
        }
    };

    /*
     * All temporary data collected for one mounted Btrfs root.
     *
     * The scanner processes each mounted root independently because directory
     * entries and inode items live in root-specific trees. The final index then
     * combines them using namespace-aware FileRecord sidecars.
     */
    struct RootScanState {
        MountedRoot mountedRoot;

        std::unordered_map<quint64, InodeInfo> inodes;
        std::vector<DirEntry> entries;
        std::unordered_set<DirEntryKey, DirEntryKeyHash> seenEntries;

        /*
         * Debug/path-reconstruction indexes. These are not used as the final
         * Kerything parent pointers; final parent pointers are resolved later in
         * IndexController using (namespace, inode) keys.
         */
        std::unordered_map<quint64, std::vector<const DirEntry*>> entriesByChildInode;
        std::unordered_map<quint64, std::vector<const DirEntry*>> entriesByParentInode;
    };

    std::string decodeMountInfoField(const std::string& input)
    {
        /*
         * /proc/self/mountinfo escapes special characters using octal sequences,
         * e.g. a space appears as "\040". Decode those so comparisons against
         * QString mount points work for paths containing whitespace or other
         * escaped characters.
         */
        std::string out;

        for (std::size_t i = 0; i < input.size(); ++i) {
            if (
                input[i] == '\\' &&
                i + 3 < input.size() &&
                input[i + 1] >= '0' && input[i + 1] <= '7' &&
                input[i + 2] >= '0' && input[i + 2] <= '7' &&
                input[i + 3] >= '0' && input[i + 3] <= '7'
            ) {
                const int value =
                    (input[i + 1] - '0') * 64 +
                    (input[i + 2] - '0') * 8 +
                    (input[i + 3] - '0');

                out.push_back(static_cast<char>(value));
                i += 3;
            } else {
                out.push_back(input[i]);
            }
        }

        return out;
    }

    std::vector<MountInfoEntry> readMountInfo()
    {
        /*
         * mountinfo format is:
         *
         *   id parent major:minor root mountPoint mountOptions optional... -
         *   fsType mountSource superOptions
         *
         * Only a small subset is needed here:
         *   - root:        mounted filesystem root, e.g. "/@cache"
         *   - mountPoint:  visible VFS path, e.g. "/var/cache"
         *   - fsType:      must be "btrfs"
         *   - mountSource: block device or source
         *   - superOptions: contains "subvolid=..." and usually "subvol=..."
         */
        std::ifstream file("/proc/self/mountinfo");
        std::vector<MountInfoEntry> entries;

        if (!file) {
            return entries;
        }

        std::string line;
        while (std::getline(file, line)) {
            const std::size_t separator = line.find(" - ");
            if (separator == std::string::npos) {
                continue;
            }

            const std::string left = line.substr(0, separator);
            const std::string right = line.substr(separator + 3);

            std::string id;
            std::string parent;
            std::string majorMinor;
            std::string root;
            std::string mountPoint;
            std::string mountOptions;

            {
                std::istringstream in(left);
                if (!(in >> id >> parent >> majorMinor >> root >> mountPoint >> mountOptions)) {
                    continue;
                }
            }

            std::string fsType;
            std::string mountSource;
            std::string superOptions;

            {
                std::istringstream in(right);
                if (!(in >> fsType >> mountSource >> superOptions)) {
                    continue;
                }
            }

            entries.push_back({
                decodeMountInfoField(root),
                decodeMountInfoField(mountPoint),
                decodeMountInfoField(fsType),
                decodeMountInfoField(mountSource),
                decodeMountInfoField(superOptions)
            });
        }

        return entries;
    }

    std::optional<std::string> optionValue(std::string_view options, std::string_view key)
    {
        /*
         * Parse comma-separated mount option strings such as:
         *
         *   ro,ssd,space_cache=v2,subvolid=260,subvol=/@cache
         *
         * This intentionally handles only simple key=value options because that is
         * all we need for subvolid/subvol extraction.
         */
        std::size_t start = 0;

        while (start <= options.size()) {
            const std::size_t end = options.find(',', start);
            const std::string_view token = end == std::string_view::npos
                ? options.substr(start)
                : options.substr(start, end - start);

            const std::size_t equals = token.find('=');
            if (equals != std::string_view::npos) {
                const std::string_view tokenKey = token.substr(0, equals);
                const std::string_view tokenValue = token.substr(equals + 1);

                if (tokenKey == key) {
                    return std::string(tokenValue);
                }
            }

            if (end == std::string_view::npos) {
                break;
            }

            start = end + 1;
        }

        return std::nullopt;
    }

    std::optional<quint64> parseUnsigned(std::string_view text)
    {
        if (text.empty()) {
            return std::nullopt;
        }

        quint64 value = 0;

        for (const char c : text) {
            if (c < '0' || c > '9') {
                return std::nullopt;
            }

            const quint64 digit = static_cast<quint64>(c - '0');
            value = value * 10 + digit;
        }

        return value;
    }

    std::optional<quint64> parseSubvolIdFromSuperOptions(const std::string& superOptions)
    {
        const std::optional<std::string> value = optionValue(superOptions, "subvolid");
        if (!value) {
            return std::nullopt;
        }

        return parseUnsigned(*value);
    }

    QString parseSubvolPathFromSuperOptions(const std::string& superOptions)
    {
        const std::optional<std::string> value = optionValue(superOptions, "subvol");
        if (!value) {
            return {};
        }

        return QString::fromStdString(*value);
    }

    bool sameCanonicalPath(const QString& lhs, const QString& rhs)
    {
        /*
         * Device discovery and mountinfo may spell the same mount point differently
         * through symlinks or relative path components. Prefer canonical comparison
         * when both paths exist, but fall back to direct string comparison if either
         * path cannot be resolved.
         */
        namespace fs = std::filesystem;

        std::error_code lhsError;
        std::error_code rhsError;

        const fs::path lhsPath = fs::canonical(lhs.toStdString(), lhsError);
        const fs::path rhsPath = fs::canonical(rhs.toStdString(), rhsError);

        if (lhsError || rhsError) {
            return lhs == rhs;
        }

        return lhsPath == rhsPath;
    }

    std::vector<MountedRoot> mountedBtrfsRootsForMountPoints(const QStringList& mountPoints)
    {
        /*
         * Convert the application's selected mount points into Btrfs roots.
         *
         * A single Btrfs filesystem can be mounted many times, once per subvolume.
         * For example:
         *
         *   /          -> subvolid=256 subvol=/@
         *   /home      -> subvolid=257 subvol=/@home
         *   /var/cache -> subvolid=260 subvol=/@cache
         *
         * Kerything indexes each selected mounted root separately and later exposes
         * records only through compatible mount points.
         */
        std::vector<MountedRoot> roots;
        const std::vector<MountInfoEntry> mountInfo = readMountInfo();

        for (const MountInfoEntry& entry : mountInfo) {
            if (entry.fsType != "btrfs") {
                continue;
            }

            const QString mountPoint = QString::fromStdString(entry.mountPoint);

            bool selected = mountPoints.isEmpty();
            for (const QString& requestedMountPoint : mountPoints) {
                if (sameCanonicalPath(mountPoint, requestedMountPoint)) {
                    selected = true;
                    break;
                }
            }

            if (!selected) {
                continue;
            }

            const std::optional<quint64> rootId =
                parseSubvolIdFromSuperOptions(entry.superOptions);

            if (!rootId || *rootId == 0) {
                continue;
            }

            MountedRoot root;
            root.mountPoint = mountPoint;
            root.mountRoot = QString::fromStdString(entry.root);
            root.mountSource = QString::fromStdString(entry.mountSource);
            root.rootId = *rootId;
            root.subvolPath = parseSubvolPathFromSuperOptions(entry.superOptions);

            roots.push_back(std::move(root));
        }

        std::sort(
            roots.begin(),
            roots.end(),
            [](const MountedRoot& lhs, const MountedRoot& rhs) {
                if (lhs.rootId != rhs.rootId) {
                    return lhs.rootId < rhs.rootId;
                }

                return lhs.mountPoint < rhs.mountPoint;
            }
        );

        /*
         * Avoid scanning the exact same mounted root/mount-point pair twice if it
         * appears duplicated in the input. Multiple different mount points for the
         * same root id are intentionally not collapsed here because those may affect
         * result visibility elsewhere.
         */
        roots.erase(
            std::unique(
                roots.begin(),
                roots.end(),
                [](const MountedRoot& lhs, const MountedRoot& rhs) {
                    return lhs.rootId == rhs.rootId &&
                           lhs.mountPoint == rhs.mountPoint;
                }
            ),
            roots.end()
        );

        return roots;
    }

    QString errnoText(const char* what)
    {
        return QStringLiteral("%1: %2")
            .arg(QString::fromUtf8(what), QString::fromUtf8(std::strerror(errno)));
    }

    template <typename T>
    T readUnaligned(const void* ptr)
    {
        /*
         * Btrfs ioctl search results are byte-packed in a buffer. Do not cast the
         * data pointer directly to a struct pointer: it may be unaligned and that
         * would be undefined behaviour on some architectures. memcpy into a local
         * object is safe and lets the compiler optimize appropriately.
         */
        T value{};
        std::memcpy(&value, ptr, sizeof(T));
        return value;
    }

    qint64 btrfsTimeToUnixSeconds(const btrfs_timespec& time)
    {
        /*
         * Kerything stores modification time as Unix seconds. Btrfs also provides
         * nanoseconds, but the current FileRecord model does not store sub-second
         * precision.
         */
        return static_cast<qint64>(time.sec);
    }

    quint8 flagsFromMode(quint32 mode)
    {
        /*
         * Convert POSIX mode bits from the Btrfs inode item into Kerything's compact
         * FileRecord flag set. Other file types are currently left as plain files.
         */
        quint8 flags = 0;

        if (S_ISDIR(mode)) {
            flags |= 0x01;
        }

        if (S_ISLNK(mode)) {
            flags |= 0x02;
        }

        return flags;
    }

    bool isDirectoryFromBtrfsDirType(quint8 type)
    {
        return type == BTRFS_FT_DIR;
    }

    bool isSymlinkFromBtrfsDirType(quint8 type)
    {
        return type == BTRFS_FT_SYMLINK;
    }

    bool isSubvolumeBoundaryEntry(const DirEntry& entry) noexcept
    {
        return entry.childRootId != entry.rootId;
    }

    bool treeSearch(
        int fd,
        quint64 treeId,
        quint64 minObjectId,
        quint64 maxObjectId,
        quint32 minType,
        quint32 maxType,
        const std::function<bool(const btrfs_ioctl_search_header&, const char*)>& onItem,
        const ScannerHelper::CancelCallback& shouldCancel,
        QString* errorOut)
    {
        /*
         * Thin wrapper around BTRFS_IOC_TREE_SEARCH_V2.
         *
         * treeId is the Btrfs root/subvolume id to search. The remaining bounds form
         * a key range. Btrfs keys are ordered lexicographically by:
         *
         *   (objectid, type, offset)
         *
         * The scanner uses this helper for two passes:
         *   1. BTRFS_INODE_ITEM_KEY: metadata by inode/objectid
         *   2. BTRFS_DIR_INDEX_KEY:  directory names by parent directory objectid
         *
         * Important: the ioctl continuation behaviour can still yield keys outside
         * the logical type range requested by the caller. Therefore each returned
         * header is filtered below before its payload is interpreted. Without that
         * guard, non-inode payloads such as extent data can be misread as inode
         * structs, producing nonsense sizes/timestamps.
         */
        static constexpr std::size_t BufferSize = 4 * 1024 * 1024;
        static constexpr quint32 kCancelCheckMask = 1023u;

        std::vector<char> buffer(sizeof(btrfs_ioctl_search_args_v2) + BufferSize);
        auto* args = reinterpret_cast<btrfs_ioctl_search_args_v2*>(buffer.data());

        std::memset(args, 0, sizeof(*args));
        args->buf_size = BufferSize;

        btrfs_ioctl_search_key& key = args->key;
        key.tree_id = treeId;
        key.min_objectid = minObjectId;
        key.max_objectid = maxObjectId;
        key.min_type = minType;
        key.max_type = maxType;
        key.min_offset = 0;
        key.max_offset = std::numeric_limits<quint64>::max();
        key.min_transid = 0;
        key.max_transid = std::numeric_limits<quint64>::max();
        key.nr_items = std::numeric_limits<quint32>::max();

        while (true) {
            if (shouldCancel && shouldCancel()) {
                return false;
            }

            args->buf_size = BufferSize;
            key.nr_items = std::numeric_limits<quint32>::max();

            const int rc = ::ioctl(fd, BTRFS_IOC_TREE_SEARCH_V2, args);
            if (rc != 0) {
                if (errno == EINTR) {
                    continue;
                }

                if (errorOut) {
                    *errorOut = errnoText("BTRFS_IOC_TREE_SEARCH_V2 failed");
                }

                return false;
            }

            if (key.nr_items == 0) {
                return true;
            }

            const char* const bufStart = reinterpret_cast<const char*>(args->buf);
            const char* const bufEnd = bufStart + BufferSize;
            const char* itemPtr = bufStart;
            btrfs_ioctl_search_header lastHeader{};
            bool sawHeader = false;

            for (quint32 i = 0; i < key.nr_items; ++i) {
                if ((i & kCancelCheckMask) == 0 && shouldCancel && shouldCancel()) {
                    return false;
                }

                if (static_cast<std::size_t>(bufEnd - itemPtr) < sizeof(btrfs_ioctl_search_header)) {
                    break;
                }

                const auto header = readUnaligned<btrfs_ioctl_search_header>(itemPtr);
                itemPtr += sizeof(btrfs_ioctl_search_header);

                if (header.len > static_cast<std::size_t>(bufEnd - itemPtr)) {
                    break;
                }

                lastHeader = header;
                sawHeader = true;

                if (header.objectid < minObjectId ||
                    header.objectid > maxObjectId ||
                    header.type < minType ||
                    header.type > maxType) {
                    itemPtr += header.len;
                    continue;
                }

                if (!onItem(header, itemPtr)) {
                    return false;
                }

                itemPtr += header.len;
            }

            if (!sawHeader) {
                return true;
            }

            if (lastHeader.objectid > maxObjectId) {
                return true;
            }

            /*
             * Advance lexicographically past lastHeader without uint64_t wraparound.
             *
             * When lastHeader.type > maxType (e.g., BTRFS_EXTENT_DATA_KEY = 108
             * while scanning [INODE_ITEM=1, DIR_INDEX=96]), no further items for
             * lastHeader.objectid can match [minType, maxType], so jump straight
             * to (lastHeader.objectid + 1, minType, 0).
             */
            if (lastHeader.type > maxType) {
                if (lastHeader.objectid == std::numeric_limits<quint64>::max() ||
                    lastHeader.objectid >= maxObjectId) {
                    return true;
                }
                key.min_objectid = lastHeader.objectid + 1;
                key.min_type = minType;
                key.min_offset = 0;
            } else if (lastHeader.type < minType) {
                key.min_objectid = lastHeader.objectid;
                key.min_type = minType;
                key.min_offset = 0;
            } else if (lastHeader.offset == std::numeric_limits<quint64>::max()) {
                if (lastHeader.type >= maxType) {
                    if (lastHeader.objectid == std::numeric_limits<quint64>::max() ||
                        lastHeader.objectid >= maxObjectId) {
                        return true;
                    }
                    key.min_objectid = lastHeader.objectid + 1;
                    key.min_type = minType;
                    key.min_offset = 0;
                } else {
                    key.min_objectid = lastHeader.objectid;
                    key.min_type = lastHeader.type + 1;
                    key.min_offset = 0;
                }
            } else {
                key.min_objectid = lastHeader.objectid;
                key.min_type = lastHeader.type;
                key.min_offset = lastHeader.offset + 1;
            }
        }
    }

    bool scanRootCompact(
        int fd,
        quint64 rootId,
        CompactRootData& out,
        const ScannerHelper::CancelCallback& shouldCancel,
        QString* errorOut)
    {
        bool inodesSorted = true;

        const bool ok = treeSearch(
            fd,
            rootId,
            0,
            std::numeric_limits<quint64>::max(),
            BTRFS_INODE_ITEM_KEY,
            BTRFS_DIR_INDEX_KEY,
            [rootId, &out, &inodesSorted](const btrfs_ioctl_search_header& header, const char* data) {
                if (header.type == BTRFS_INODE_ITEM_KEY) {
                    if (header.offset != 0 || header.len != sizeof(btrfs_inode_item)) {
                        return true;
                    }

                    const auto item = readUnaligned<btrfs_inode_item>(data);

                    InodeInfo info;
                    info.inode = header.objectid;
                    info.size = item.size;
                    info.modificationTime = btrfsTimeToUnixSeconds(item.mtime);
                    info.flags = flagsFromMode(item.mode);
                    info.present = true;

                    if (!out.inodes.empty()) {
                        const quint64 prev = out.inodes.back().inode;
                        if (info.inode == prev) {
                            out.inodes.back() = info;
                            return true;
                        }
                        if (info.inode < prev) {
                            inodesSorted = false;
                        }
                    }

                    out.inodes.push_back(info);
                    return true;
                }

                if (header.type != BTRFS_DIR_INDEX_KEY) {
                    return true;
                }

                std::size_t offset = 0;
                while (offset < header.len) {
                    if (header.len - offset < sizeof(btrfs_dir_item)) {
                        break;
                    }

                    const auto item = readUnaligned<btrfs_dir_item>(data + offset);

                    const std::size_t nameOffset = offset + sizeof(btrfs_dir_item);
                    const std::size_t nameLength = item.name_len;
                    const std::size_t dataOffset = nameOffset + nameLength;
                    const std::size_t dataLength = item.data_len;
                    const std::size_t nextOffset = dataOffset + dataLength;

                    if (nameOffset > header.len ||
                        dataOffset > header.len ||
                        nextOffset > header.len ||
                        nextOffset <= offset) {
                        break;
                    }

                    offset = nextOffset;

                    if (nameLength == 0) {
                        continue;
                    }

                    const char* namePtr = data + nameOffset;
                    if ((nameLength == 1 && namePtr[0] == '.') ||
                        (nameLength == 2 && namePtr[0] == '.' && namePtr[1] == '.')) {
                        continue;
                    }

                    // Production scans never emit subvolume boundary entries;
                    // mounted child subvolumes are scanned as their own roots.
                    if (item.location.type == BTRFS_ROOT_ITEM_KEY) {
#ifdef KERYTHING_ENABLE_LOGGING
                        std::cerr << "[BtrfsScannerEngine] skipping subvolume boundary record"
                                  << " parentRootId=" << rootId
                                  << " childRootId=" << item.location.objectid
                                  << " parentInode=" << header.objectid
                                  << " name=" << std::string_view(namePtr, nameLength)
                                  << "\n";
#else
                        Q_UNUSED(rootId);
#endif
                        continue;
                    }

                    if (out.nameArena.size() + nameLength > std::numeric_limits<uint32_t>::max()) {
                        continue;
                    }

                    const uint32_t arenaOffset = static_cast<uint32_t>(out.nameArena.size());
                    out.nameArena.insert(out.nameArena.end(), namePtr, namePtr + nameLength);

                    out.entries.push_back(CompactDirEntry{
                        .parentInode = header.objectid,
                        .childInode = item.location.objectid,
                        .nameOffset = arenaOffset,
                        .nameLen = static_cast<uint16_t>(nameLength),
                        .btrfsType = item.type
                    });
                }

                return true;
            },
            shouldCancel,
            errorOut
        );

        if (!ok) {
            return false;
        }

        if (!inodesSorted) {
            std::stable_sort(
                out.inodes.begin(),
                out.inodes.end(),
                [](const InodeInfo& lhs, const InodeInfo& rhs) {
                    return lhs.inode < rhs.inode;
                }
            );
            // Keep the last entry for duplicate inode IDs if any existed.
            std::size_t write = 0;
            for (std::size_t i = 0; i < out.inodes.size(); ++i) {
                if (i + 1 < out.inodes.size() && out.inodes[i].inode == out.inodes[i + 1].inode) {
                    continue;
                }
                out.inodes[write++] = out.inodes[i];
            }
            out.inodes.resize(write);
        }

        return true;
    }

    const InodeInfo* findCompactInode(const std::vector<InodeInfo>& inodes, quint64 inode) noexcept
    {
        const auto it = std::lower_bound(
            inodes.begin(),
            inodes.end(),
            inode,
            [](const InodeInfo& info, quint64 value) {
                return info.inode < value;
            }
        );

        if (it == inodes.end() || it->inode != inode) {
            return nullptr;
        }

        return &*it;
    }

    bool scanInodeItems(
        int fd,
        RootScanState& root,
        const ScannerHelper::CancelCallback& shouldCancel,
        QString* errorOut)
    {
        /*
         * Read all inode metadata items for this mounted Btrfs root.
         *
         * BTRFS_INODE_ITEM_KEY payloads are fixed-size btrfs_inode_item structs.
         * Their objectid is the inode/object id. Later, directory entries reference
         * these same object ids so metadata can be joined onto names.
         */
        return treeSearch(
            fd,
            root.mountedRoot.rootId,
            0,
            static_cast<quint64>(-1),
            BTRFS_INODE_ITEM_KEY,
            BTRFS_INODE_ITEM_KEY,
            [&root](const btrfs_ioctl_search_header& header, const char* data) {
                /*
                 * Be strict before parsing.
                 *
                 * This guard prevents the historical failure mode where non-inode
                 * items returned by BTRFS_IOC_TREE_SEARCH_V2 were interpreted as
                 * btrfs_inode_item payloads, producing huge bogus file sizes and
                 * invalid timestamps.
                 */
                if (header.type != BTRFS_INODE_ITEM_KEY ||
                    header.offset != 0 ||
                    header.len != sizeof(btrfs_inode_item)) {
#ifdef KERYTHING_ENABLE_LOGGING
                    std::cerr << "[BtrfsScannerEngine] skipping non-canonical inode item"
                              << " rootId=" << root.mountedRoot.rootId
                              << " objectid=" << header.objectid
                              << " type=" << header.type
                              << " expectedType=" << BTRFS_INODE_ITEM_KEY
                              << " offset=" << header.offset
                              << " len=" << header.len
                              << " sizeofInodeItem=" << sizeof(btrfs_inode_item)
                              << "\n";
#endif
                    return true;
                }

                const auto item = readUnaligned<btrfs_inode_item>(data);

                InodeInfo info;
                info.inode = header.objectid;
                info.size = item.size;
                info.modificationTime = btrfsTimeToUnixSeconds(item.mtime);
                info.flags = flagsFromMode(item.mode);
                info.present = true;

                /*
                 * Store by object id inside this root. The root id namespace is
                 * implicit because each RootScanState represents exactly one Btrfs
                 * root/subvolume.
                 */
                root.inodes[info.inode] = info;
                return true;
            },
            shouldCancel,
            errorOut
        );
    }

    bool scanDirectoryIndexItems(
        int fd,
        RootScanState& root,
        const std::unordered_set<quint64>& mountedRootIds,
        const BtrfsScannerEngine::DebugScanOptions& options,
        const ScannerHelper::CancelCallback& shouldCancel,
        QString* errorOut)
    {
        /*
         * Read directory index items for this root.
         *
         * BTRFS_DIR_INDEX_KEY items are keyed by the parent directory object id.
         * The payload contains one or more packed btrfs_dir_item records. Each
         * record is followed by its UTF-8 name bytes and optional data bytes.
         * These entries provide the name and parent relationship; inode metadata
         * is joined separately using the child object's object id.
         */
        return treeSearch(
            fd,
            root.mountedRoot.rootId,
            0,
            static_cast<quint64>(-1),
            BTRFS_DIR_INDEX_KEY,
            BTRFS_DIR_INDEX_KEY,
            [&root, &mountedRootIds, &options](const btrfs_ioctl_search_header& header, const char* data) {
                /*
                 * treeSearch already filters by type, but keep this local check so
                 * future refactors cannot accidentally parse the wrong payload type.
                 */
                if (header.type != BTRFS_DIR_INDEX_KEY) {
                    return true;
                }

                std::size_t offset = 0;

                while (offset < header.len) {
                    if (header.len - offset < sizeof(btrfs_dir_item)) {
#ifdef KERYTHING_ENABLE_LOGGING
                        std::cerr << "[BtrfsScannerEngine] skipping truncated packed dir item"
                                  << " rootId=" << root.mountedRoot.rootId
                                  << " parentObjectId=" << header.objectid
                                  << " offset=" << offset
                                  << " remaining=" << (header.len - offset)
                                  << " len=" << header.len
                                  << "\n";
#endif
                        break;
                    }

                    const auto item = readUnaligned<btrfs_dir_item>(data + offset);

                    const std::size_t nameOffset = offset + sizeof(btrfs_dir_item);
                    const std::size_t nameLength = item.name_len;
                    const std::size_t dataOffset = nameOffset + nameLength;
                    const std::size_t dataLength = item.data_len;
                    const std::size_t nextOffset = dataOffset + dataLength;

                    /*
                     * Each packed record is:
                     *
                     *   btrfs_dir_item
                     *   name bytes
                     *   optional data bytes
                     *
                     * Validate the whole record before using any variable-length
                     * fields. Include data_len in the stride even though normal
                     * directory entries usually have no data payload.
                     */
                    if (nameOffset > header.len ||
                        dataOffset > header.len ||
                        nextOffset > header.len ||
                        nextOffset <= offset) {
#ifdef KERYTHING_ENABLE_LOGGING
                        std::cerr << "[BtrfsScannerEngine] skipping malformed packed dir item"
                                  << " rootId=" << root.mountedRoot.rootId
                                  << " parentObjectId=" << header.objectid
                                  << " offset=" << offset
                                  << " nameLen=" << item.name_len
                                  << " dataLen=" << item.data_len
                                  << " len=" << header.len
                                  << "\n";
#endif
                        break;
                    }

                    offset = nextOffset;

                    if (item.name_len == 0) {
                        continue;
                    }

                    const quint64 childObjectId = item.location.objectid;
                    const quint8 type = item.type;

                    QString name = QString::fromUtf8(
                        data + nameOffset,
                        static_cast<int>(item.name_len)
                    );

                    if (name == QStringLiteral(".") || name == QStringLiteral("..")) {
                        continue;
                    }

                    quint64 childRootId = root.mountedRoot.rootId;
                    quint64 childInode = childObjectId;

                    /*
                     * Subvolume boundary handling.
                     *
                     * Btrfs represents a subvolume as a directory-like entry in the
                     * parent root, but the entry's location points to a ROOT_ITEM rather
                     * than an inode item. The objectid is the child subvolume's root id.
                     *
                     * For Kerything, this means the visible directory name belongs in the
                     * parent root, while its contents live in a different root namespace.
                     */
                    const bool isSubvolumeBoundary =
                        item.location.type == BTRFS_ROOT_ITEM_KEY;

                    if (isSubvolumeBoundary) {
                        childRootId = childObjectId;
                        childInode = BTRFS_FIRST_FREE_OBJECTID;

                        /*
                         * Mounted-only policy.
                         *
                         * Do not silently descend into child subvolumes that are present
                         * in Btrfs metadata but not mounted/selected. If a child subvolume
                         * is mounted, it will be scanned as its own RootScanState and
                         * records will carry that child root id as their namespace.
                         */
                        if (options.skipUnmountedSubvolumeBoundaries &&
                            !mountedRootIds.contains(childRootId)) {
                            continue;
                        }
                    }

                    DirEntry entry;
                    entry.rootId = root.mountedRoot.rootId;
                    entry.parentInode = header.objectid;
                    entry.childRootId = childRootId;
                    entry.childInode = childInode;
                    entry.name = std::move(name);
                    entry.btrfsType = type;

                    DirEntryKey key;
                    key.rootId = entry.rootId;
                    key.parentInode = entry.parentInode;
                    key.childRootId = entry.childRootId;
                    key.childInode = entry.childInode;
                    key.name = entry.name;

                    /*
                     * Avoid duplicate logical entries. Btrfs can expose both directory
                     * index/ref information, and future scanner changes may widen which
                     * item types are visited. Deduplicating here keeps output stable.
                     */
                    if (!root.seenEntries.insert(std::move(key)).second) {
                        continue;
                    }

                    root.entries.push_back(std::move(entry));
                }

                return true;
            },
            shouldCancel,
            errorOut
        );
    }

    void buildEntryIndexes(RootScanState& root)
    {
        /*
         * Build lightweight indexes used for debug path reconstruction.
         *
         * entriesByChildInode intentionally indexes only entries whose child object
         * is in the same root. Subvolume boundary entries point into another Btrfs
         * root namespace and cannot be reconstructed by walking this root's parent
         * chain alone.
         */
        root.entriesByChildInode.clear();
        root.entriesByParentInode.clear();

        root.entriesByChildInode.reserve(root.entries.size());
        root.entriesByParentInode.reserve(root.entries.size());

        for (const DirEntry& entry : root.entries) {
            if (entry.childRootId == root.mountedRoot.rootId) {
                root.entriesByChildInode[entry.childInode].push_back(&entry);
            }

            root.entriesByParentInode[entry.parentInode].push_back(&entry);
        }
    }

    QString joinPath(const QString& parent, const QString& name)
    {
        if (parent.isEmpty() || parent == QStringLiteral("/")) {
            return QStringLiteral("/") + name;
        }

        return parent + QStringLiteral("/") + name;
    }

    QString reconstructPath(
        const RootScanState& root,
        quint64 inode,
        int depth = 0)
    {
        /*
         * Debug-only path reconstruction from directory entries.
         *
         * The production index does not use this for final parent pointers. It is
         * only used by debug printing to make raw Btrfs object ids human-readable.
         */
        static constexpr int MaxDepth = 4096;

        if (inode == BTRFS_FIRST_FREE_OBJECTID) {
            return root.mountedRoot.mountPoint;
        }

        /*
         * Defensive recursion limit. A valid directory tree should not approach
         * this depth, but corrupted metadata or a scanner bug should not recurse
         * forever while printing diagnostics.
         */
        if (depth > MaxDepth) {
            return QStringLiteral("<path-depth-limit>");
        }

        const auto it = root.entriesByChildInode.find(inode);
        if (it == root.entriesByChildInode.end() || it->second.empty()) {
            return QStringLiteral("<unlinked-or-root>/%1").arg(inode);
        }

        const DirEntry* entry = it->second.front();
        if (!entry) {
            return QStringLiteral("<invalid-entry>");
        }

        const QString parentPath = reconstructPath(root, entry->parentInode, depth + 1);
        return joinPath(parentPath, entry->name);
    }

    QString reconstructEntryPath(
        const RootScanState& root,
        const DirEntry& entry)
    {
        /*
         * Debug helper for a single directory entry.
         *
         * Subvolume boundary entries cannot be rendered as normal child paths here
         * because their child object lives in another root namespace. Make that
         * explicit in debug output rather than pretending the boundary is a regular
         * directory record.
         */
        if (entry.childRootId != root.mountedRoot.rootId) {
            return QStringLiteral("<mounted-subvolume-boundary rootId=%1 name=%2>")
                .arg(entry.childRootId)
                .arg(entry.name);
        }

        const QString parentPath = entry.parentInode == BTRFS_FIRST_FREE_OBJECTID
            ? root.mountedRoot.mountPoint
            : reconstructPath(root, entry.parentInode);

        return joinPath(parentPath, entry.name);
    }

    void printMountTable(const std::vector<RootScanState>& roots)
    {
        std::cout << "BTRFS mounted root table\n";

        for (const RootScanState& root : roots) {
            std::cout << "  rootId=" << root.mountedRoot.rootId
                      << " mountPoint=" << root.mountedRoot.mountPoint.toStdString()
                      << " mountRoot=" << root.mountedRoot.mountRoot.toStdString()
                      << " subvol=" << root.mountedRoot.subvolPath.toStdString()
                      << " source=" << root.mountedRoot.mountSource.toStdString()
                      << "\n";
        }
    }

    void printRecords(const RootScanState& root)
    {
        /*
         * Diagnostic dump of the root-local directory entries after inode metadata
         * has been joined where possible. This is useful when comparing scanner
         * output with `find`, `stat`, Dolphin, or `btrfs inspect-internal`.
         */
        for (const DirEntry& entry : root.entries) {
            const auto inodeIt = root.inodes.find(entry.childInode);

            quint64 size = 0;
            qint64 mtime = 0;
            quint8 flags = 0;

            if (inodeIt != root.inodes.end()) {
                size = inodeIt->second.size;
                mtime = inodeIt->second.modificationTime;
                flags = inodeIt->second.flags;
            } else {
                if (isDirectoryFromBtrfsDirType(entry.btrfsType)) {
                    flags |= 0x01;
                }

                if (isSymlinkFromBtrfsDirType(entry.btrfsType)) {
                    flags |= 0x02;
                }
            }

            const QString path = reconstructEntryPath(root, entry);
            const bool isSubvolumeBoundary = entry.childRootId != entry.rootId;

            /*
             * Boundary entries are printed for diagnosis only. In the real scan,
             * mounted child subvolumes are represented by their own root record and
             * their own entries, with FileRecordNamespace preserving root identity.
             */
            std::cout << (isSubvolumeBoundary ? "BTRFS_BOUNDARY" : "BTRFS_RECORD")
                      << " rootId=" << entry.rootId
                      << " inode=" << entry.childInode
                      << " parentRootId=" << entry.rootId
                      << " parentInode=" << entry.parentInode
                      << " childRootId=" << entry.childRootId
                      << " boundary=" << (isSubvolumeBoundary ? 1 : 0)
                      << " type=" << static_cast<unsigned>(entry.btrfsType)
                      << " flags=" << static_cast<unsigned>(flags)
                      << " size=" << size
                      << " mtime=" << mtime
                      << " name=\"" << entry.name.toStdString() << "\""
                      << " path=\"" << path.toStdString() << "\""
                      << "\n";
        }
    }

    void printSummary(const std::vector<RootScanState>& roots)
    {
        std::size_t totalInodes = 0;
        std::size_t totalEntries = 0;

        for (const RootScanState& root : roots) {
            totalInodes += root.inodes.size();
            totalEntries += root.entries.size();

            std::cout << "BTRFS_ROOT_SUMMARY"
                      << " rootId=" << root.mountedRoot.rootId
                      << " mountPoint=" << root.mountedRoot.mountPoint.toStdString()
                      << " inodes=" << root.inodes.size()
                      << " entries=" << root.entries.size()
                      << "\n";
        }

        std::cout << "BTRFS_SUMMARY"
                  << " roots=" << roots.size()
                  << " inodes=" << totalInodes
                  << " entries=" << totalEntries
                  << "\n";
    }

    const RootScanState* findRootStateById(
        const std::vector<RootScanState>& roots,
        quint64 rootId)
    {
        const auto it = std::find_if(
            roots.begin(),
            roots.end(),
            [rootId](const RootScanState& root) {
                return root.mountedRoot.rootId == rootId;
            }
        );

        if (it == roots.end()) {
            return nullptr;
        }

        return &*it;
    }

    QString normalizedMountPoint(QString mountPoint)
    {
        mountPoint = mountPoint.trimmed();

        while (mountPoint.size() > 1 && mountPoint.endsWith(QLatin1Char('/'))) {
            mountPoint.chop(1);
        }

        return mountPoint.isEmpty()
            ? QStringLiteral("/")
            : mountPoint;
    }

    int pathComponentCount(const QString& path)
    {
        const QString normalized = normalizedMountPoint(path);

        if (normalized == QStringLiteral("/")) {
            return 0;
        }

        return normalized.split(QLatin1Char('/'), Qt::SkipEmptyParts).size();
    }

    QString normalizedSubvolumePath(QString path)
    {
        path = path.trimmed();

        while (path.size() > 1 && path.endsWith(QLatin1Char('/'))) {
            path.chop(1);
        }

        return path.isEmpty()
            ? QStringLiteral("/")
            : path;
    }

    int subvolumePathComponentCount(const QString& path)
    {
        const QString normalized = normalizedSubvolumePath(path);

        if (normalized == QStringLiteral("/")) {
            return 0;
        }

        return normalized.split(QLatin1Char('/'), Qt::SkipEmptyParts).size();
    }

    bool mountedRootIsBetterSyntheticAnchor(
        const MountedRoot& candidate,
        const MountedRoot& currentBest)
    {
        const QString candidateMountPoint =
            normalizedMountPoint(candidate.mountPoint);

        const QString currentBestMountPoint =
            normalizedMountPoint(currentBest.mountPoint);

        const int candidateMountDepth = pathComponentCount(candidateMountPoint);
        const int currentBestMountDepth = pathComponentCount(currentBestMountPoint);

        if (candidateMountDepth != currentBestMountDepth) {
            return candidateMountDepth < currentBestMountDepth;
        }

        const QString candidateSubvolumePath =
            normalizedSubvolumePath(candidate.subvolPath);

        const QString currentBestSubvolumePath =
            normalizedSubvolumePath(currentBest.subvolPath);

        const int candidateSubvolumeDepth =
            subvolumePathComponentCount(candidateSubvolumePath);

        const int currentBestSubvolumeDepth =
            subvolumePathComponentCount(currentBestSubvolumePath);

        if (candidateSubvolumeDepth != currentBestSubvolumeDepth) {
            return candidateSubvolumeDepth < currentBestSubvolumeDepth;
        }

        if (candidateSubvolumePath.size() != currentBestSubvolumePath.size()) {
            return candidateSubvolumePath.size() < currentBestSubvolumePath.size();
        }

        if (candidateMountPoint != currentBestMountPoint) {
            return candidateMountPoint < currentBestMountPoint;
        }

        return candidate.rootId < currentBest.rootId;
    }

    quint64 selectSyntheticAnchorRootId(const std::vector<MountedRoot>& roots)
    {
        if (roots.empty()) {
            return 0;
        }

        const MountedRoot* bestRoot = &roots.front();
        for (const MountedRoot& root : roots) {
            if (mountedRootIsBetterSyntheticAnchor(root, *bestRoot)) {
                bestRoot = &root;
            }
        }

        return bestRoot->rootId;
    }
}

bool BtrfsScannerEngine::scanMountedFilesystem(
    const QString& devicePath,
    const QStringList& mountPoints,
    const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
    const ScannerHelper::FileRecordNamespaceChunkCallback& onFileRecordNamespaceChunk,
    const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk,
    const ScannerHelper::ErrorCallback& onError,
    const ScannerHelper::CancelCallback& shouldCancel,
    const ScannerHelper::ProgressCallback& onProgress,
    const ScanOptions& options)
{
    if (shouldCancel && shouldCancel()) {
        return false;
    }

    std::vector<MountedRoot> mountedRoots =
        mountedBtrfsRootsForMountPoints(mountPoints);

    if (mountedRoots.empty()) {
        if (onError) {
            onError(QStringLiteral("No mounted Btrfs subvolumes found for %1").arg(devicePath));
        }

        return false;
    }

    // Select the synthetic root anchor across all mounted views before
    // deduplicating by rootId so bind-mounted subvolumes are only scanned once.
    const quint64 anchorRootId = selectSyntheticAnchorRootId(mountedRoots);

    mountedRoots.erase(
        std::unique(
            mountedRoots.begin(),
            mountedRoots.end(),
            [](const MountedRoot& lhs, const MountedRoot& rhs) {
                return lhs.rootId == rhs.rootId;
            }
        ),
        mountedRoots.end()
    );

    UniqueFd fd(::open(
        mountedRoots.front().mountPoint.toLocal8Bit().constData(),
        O_RDONLY | O_DIRECTORY | O_CLOEXEC
    ));

    if (!fd.valid()) {
        if (onError) {
            onError(errnoText("Failed to open Btrfs mount point"));
        }

        return false;
    }

    if (onProgress) {
        onProgress(Protocol::ScanProgress{
            .phase = QStringLiteral("Scanning Btrfs"),
            .unit = QStringLiteral("records"),
            .processed = 0,
            .total = 0
        });
    }

    std::mutex emitMutex;
    std::mutex progressMutex;
    std::mutex errorMutex;
    uint32_t globalStringPoolLength = 0;
    quint64 lastReportedRecords = 0;
    std::atomic_uint64_t totalRecordsStreamed{0};
    std::atomic_size_t nextRootIndex{0};
    std::atomic_bool sharedAbort{false};
    QString firstError;

    const auto workerShouldCancel = [&]() -> bool {
        return sharedAbort.load(std::memory_order_relaxed) ||
               (shouldCancel && shouldCancel());
    };

    const std::size_t maxWorkers = options.deviceIsRotational
        ? 1u
        : std::clamp<std::size_t>(std::thread::hardware_concurrency(), 1u, 4u);
    const std::size_t workerCount = std::min<std::size_t>(mountedRoots.size(), maxWorkers);

    auto runWorker = [&]() {
        BtrfsStreamState stream;
        stream.records.reserve(BtrfsStreamState::kRecordsPerIpcChunk);
        stream.namespaces.reserve(BtrfsStreamState::kRecordsPerIpcChunk);
        stream.stringPool.reserve(BtrfsStreamState::kMaxIpcBufferSizeBytes);

        while (!sharedAbort.load(std::memory_order_relaxed)) {
            const std::size_t idx = nextRootIndex.fetch_add(1, std::memory_order_relaxed);
            if (idx >= mountedRoots.size()) {
                break;
            }

            if (shouldCancel && shouldCancel()) {
                sharedAbort.store(true, std::memory_order_relaxed);
                break;
            }

            const MountedRoot& mountedRoot = mountedRoots[idx];
            const quint64 rootId = mountedRoot.rootId;

            CompactRootData rootData;
            QString errorText;
            if (!scanRootCompact(fd.fd, rootId, rootData, workerShouldCancel, &errorText)) {
                if (!workerShouldCancel()) {
                    std::lock_guard lock(errorMutex);
                    if (firstError.isEmpty()) {
                        firstError = QStringLiteral("Btrfs scan failed for rootId=%1: %2")
                            .arg(rootId)
                            .arg(errorText);
                    }
                }
                sharedAbort.store(true, std::memory_order_relaxed);
                break;
            }

            quint64 localStreamed = 0;

            if (rootId == anchorRootId) {
                quint64 rootSize = 0;
                qint64 rootModificationTime = 0;
                quint8 rootFlags = FileRecord_IsDir;

                if (const InodeInfo* rootInode = findCompactInode(rootData.inodes, BTRFS_FIRST_FREE_OBJECTID)) {
                    rootSize = rootInode->size;
                    rootModificationTime = rootInode->modificationTime;
                    rootFlags = rootInode->flags | FileRecord_IsDir;
                }

                if (!stream.addRecord(
                        rootId,
                        BTRFS_FIRST_FREE_OBJECTID,
                        rootId,
                        BTRFS_FIRST_FREE_OBJECTID,
                        std::string_view{},
                        rootSize,
                        rootModificationTime,
                        rootFlags,
                        emitMutex,
                        globalStringPoolLength,
                        onFileRecordChunk,
                        onFileRecordNamespaceChunk,
                        onStringPoolChunk)) {
                    sharedAbort.store(true, std::memory_order_relaxed);
                    break;
                }

                ++localStreamed;
            }

            static constexpr quint32 kStreamCancelMask = 1023u;
            for (std::size_t i = 0; i < rootData.entries.size(); ++i) {
                if ((i & kStreamCancelMask) == 0 && workerShouldCancel()) {
                    sharedAbort.store(true, std::memory_order_relaxed);
                    break;
                }

                const CompactDirEntry& entry = rootData.entries[i];
                const InodeInfo* inodeInfo = findCompactInode(rootData.inodes, entry.childInode);

                quint64 size = 0;
                qint64 modificationTime = 0;
                quint8 flags = 0;

                if (inodeInfo) {
                    size = inodeInfo->size;
                    modificationTime = inodeInfo->modificationTime;
                    flags = inodeInfo->flags;
                } else {
                    if (isDirectoryFromBtrfsDirType(entry.btrfsType)) {
                        flags |= FileRecord_IsDir;
                    }
                    if (isSymlinkFromBtrfsDirType(entry.btrfsType)) {
                        flags |= FileRecord_IsSymlink;
                    }
                }

                const std::string_view nameView(
                    rootData.nameArena.data() + entry.nameOffset,
                    entry.nameLen
                );

                if (!stream.addRecord(
                        rootId,
                        entry.childInode,
                        rootId,
                        entry.parentInode,
                        nameView,
                        size,
                        modificationTime,
                        flags,
                        emitMutex,
                        globalStringPoolLength,
                        onFileRecordChunk,
                        onFileRecordNamespaceChunk,
                        onStringPoolChunk)) {
                    sharedAbort.store(true, std::memory_order_relaxed);
                    break;
                }

                ++localStreamed;

                if ((localStreamed & 4095ULL) == 0) {
                    const quint64 now =
                        totalRecordsStreamed.fetch_add(4096ULL, std::memory_order_relaxed) + 4096ULL;
                    localStreamed -= 4096ULL;

                    if (onProgress) {
                        std::lock_guard lock(progressMutex);
                        if (now > lastReportedRecords) {
                            lastReportedRecords = now;
                            onProgress(Protocol::ScanProgress{
                                .phase = QStringLiteral("Scanning Btrfs"),
                                .unit = QStringLiteral("records"),
                                .processed = now,
                                .total = 0
                            });
                        }
                    }
                }
            }

            if (localStreamed > 0) {
                totalRecordsStreamed.fetch_add(localStreamed, std::memory_order_relaxed);
            }
        }

        if (!sharedAbort.load(std::memory_order_relaxed)) {
            if (!stream.flush(
                    emitMutex,
                    globalStringPoolLength,
                    onFileRecordChunk,
                    onFileRecordNamespaceChunk,
                    onStringPoolChunk)) {
                sharedAbort.store(true, std::memory_order_relaxed);
            }
        }
    };

    if (workerCount <= 1) {
        runWorker();
    } else {
        std::vector<std::thread> workers;
        workers.reserve(workerCount);
        for (std::size_t i = 0; i < workerCount; ++i) {
            workers.emplace_back(runWorker);
        }
        for (std::thread& worker : workers) {
            if (worker.joinable()) {
                worker.join();
            }
        }
    }

    if (sharedAbort.load(std::memory_order_relaxed)) {
        if (!firstError.isEmpty() && (!shouldCancel || !shouldCancel())) {
            if (onError) {
                onError(firstError);
            }
        }
        return false;
    }

    const quint64 recordsStreamed = totalRecordsStreamed.load(std::memory_order_relaxed);
    if (onProgress) {
        onProgress(Protocol::ScanProgress{
            .phase = QStringLiteral("Scanning Btrfs"),
            .unit = QStringLiteral("records"),
            .processed = recordsStreamed,
            .total = recordsStreamed
        });
    }

#ifdef KERYTHING_ENABLE_LOGGING
    std::cerr << "[BtrfsScannerEngine] workers="
              << workerCount
              << " emitted records="
              << recordsStreamed
              << " stringPoolBytes="
              << globalStringPoolLength
              << " roots="
              << mountedRoots.size()
              << "\n";
#endif

    return true;
}

bool BtrfsScannerEngine::debugScanMountedFilesystem(
    const QString& devicePath,
    const QStringList& mountPoints,
    const DebugScanOptions& options,
    const ScannerHelper::ErrorCallback& onError,
    const ScannerHelper::CancelCallback& shouldCancel)
{
    /*
     * Diagnostic variant of scanMountedFilesystem().
     *
     * This runs the same metadata discovery passes but does not stream FileRecord
     * chunks to the GUI. Instead it prints raw-ish scanner state so Btrfs behaviour
     * can be compared with external tools such as:
     *
     *   findmnt
     *   btrfs subvolume list
     *   find -xdev -inum ...
     *   stat
     *
     * Keep this path close to the production scan path so diagnostics reproduce
     * real scanner behaviour.
     */
    if (shouldCancel && shouldCancel()) {
        return false;
    }

    const std::vector<MountedRoot> mountedRoots =
        mountedBtrfsRootsForMountPoints(mountPoints);

    if (mountedRoots.empty()) {
        if (onError) {
            onError(QStringLiteral("No mounted Btrfs subvolumes found for %1").arg(devicePath));
        }

        return false;
    }

    UniqueFd fd(::open(mountedRoots.front().mountPoint.toLocal8Bit().constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!fd.valid()) {
        if (onError) {
            onError(errnoText("Failed to open Btrfs mount point"));
        }

        return false;
    }

    std::unordered_set<quint64> mountedRootIds;
    mountedRootIds.reserve(mountedRoots.size());

    /*
     * Used by scanDirectoryIndexItems() to decide whether a subvolume boundary
     * entry points to a root that is included in this debug scan.
     */
    for (const MountedRoot& root : mountedRoots) {
        mountedRootIds.insert(root.rootId);
    }

    std::vector<RootScanState> rootStates;
    rootStates.reserve(mountedRoots.size());

    for (const MountedRoot& mountedRoot : mountedRoots) {
        if (shouldCancel && shouldCancel()) {
            return false;
        }

        RootScanState state;
        state.mountedRoot = mountedRoot;

        QString errorText;
        if (!scanInodeItems(fd.fd, state, shouldCancel, &errorText)) {
            if (shouldCancel && shouldCancel()) {
                return false;
            }

            if (onError) {
                onError(QStringLiteral("Btrfs inode scan failed for rootId=%1: %2")
                    .arg(state.mountedRoot.rootId)
                    .arg(errorText));
            }

            return false;
        }

        if (!scanDirectoryIndexItems(fd.fd, state, mountedRootIds, options, shouldCancel, &errorText)) {
            if (shouldCancel && shouldCancel()) {
                return false;
            }

            if (onError) {
                onError(QStringLiteral("Btrfs directory scan failed for rootId=%1: %2")
                    .arg(state.mountedRoot.rootId)
                    .arg(errorText));
            }

            return false;
        }

        buildEntryIndexes(state);
        rootStates.push_back(std::move(state));
    }

    if (options.printMountTable) {
        printMountTable(rootStates);
    }

    /*
     * Print sections are independent so tests can request just the mount table,
     * just records, or only summary counts.
     */
    if (options.printRecords) {
        for (const RootScanState& root : rootStates) {
            printRecords(root);
        }
    }

    if (options.printSummary) {
        printSummary(rootStates);
    }

    return true;
}