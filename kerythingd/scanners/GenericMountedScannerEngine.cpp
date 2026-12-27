// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#include "GenericMountedScannerEngine.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <limits>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

#include <linux/limits.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <QFile>

#include "FileRecord.h"
#include "Protocol.h"

#ifdef KERYTHING_ENABLE_LOGGING
#include "ScopedTimer.h"
#endif

namespace GenericMountedScannerEngine {

namespace {

constexpr uint32_t kInvalidRecordIndex = 0xFFFFFFFF;
constexpr uint64_t kProgressEvery = 4096;
constexpr uint32_t kEntryCancelCheckEvery = 1024;
constexpr std::size_t kGetdentsBufferSize = 256 * 1024;
constexpr uint32_t kMaxParallelWorkers = 8;

struct LinuxDirent64 {
    ino64_t d_ino;
    off64_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

struct DirBatchEntry {
    uint64_t inode = 0;
    uint32_t nameOffset = 0;
    uint16_t nameLen = 0;
};

struct StreamState {
    std::vector<FileRecord> records;
    std::vector<char> stringPool;

    static constexpr uint32_t kTargetIpcBufferSizeMB = 4;
    static constexpr uint32_t kMaxIpcBufferSizeBytes =
        (kTargetIpcBufferSizeMB * 1024 * 1024) -
        Protocol::HeaderSize -
        sizeof(Protocol::ScanIndexResultChunkType);

    static constexpr uint32_t kRecordsPerIpcChunk =
        kMaxIpcBufferSizeBytes / sizeof(FileRecord);

    bool flush(
        std::mutex& emitMutex,
        uint32_t& globalStringPoolLength,
        const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
        const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk
    ) {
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
            std::cerr << "[GenericMountedScannerEngine] string pool exceeded 4 GiB protocol limit\n";
            return false;
        }

        const uint32_t globalBase = globalStringPoolLength;
        for (FileRecord& record : fileRecordChunk) {
            record.nameOffset += globalBase;
        }
        globalStringPoolLength += static_cast<uint32_t>(stringPoolChunk.size());

        if (!fileRecordChunk.empty()) {
            if (!onFileRecordChunk(fileRecordChunk)) {
#ifdef KERYTHING_ENABLE_LOGGING
                std::cerr << "[GenericMountedScannerEngine] scan aborted by file record receiver\n";
#endif
                return false;
            }
        }

        if (!stringPoolChunk.empty()) {
            if (!onStringPoolChunk(stringPoolChunk)) {
#ifdef KERYTHING_ENABLE_LOGGING
                std::cerr << "[GenericMountedScannerEngine] scan aborted by string pool receiver\n";
#endif
                return false;
            }
        }

        return true;
    }

    bool addRecord(
        uint64_t inode,
        uint64_t parentInode,
        std::string_view name,
        uint64_t size,
        uint64_t modificationTime,
        uint8_t flags,
        std::mutex& emitMutex,
        uint32_t& globalStringPoolLength,
        const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
        const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk
    ) {
        if (name.size() > std::numeric_limits<uint16_t>::max()) {
            return true;
        }

        if (records.size() >= kRecordsPerIpcChunk ||
            stringPool.size() + name.size() >= kMaxIpcBufferSizeBytes) {
            if (!flush(emitMutex, globalStringPoolLength, onFileRecordChunk, onStringPoolChunk)) {
                return false;
            }
        }

        FileRecord record{};
        record.fsIndex = inode;
        record.parentFsIndex = parentInode;
        record.parentRecordIdx = kInvalidRecordIndex;
        record.size = size;
        record.modificationTime = modificationTime;
        record.nameOffset = static_cast<uint32_t>(stringPool.size());
        record.nameLen = static_cast<uint16_t>(name.size());
        record.flags = flags;

        records.push_back(record);
        stringPool.insert(stringPool.end(), name.begin(), name.end());

        return true;
    }
};

struct PendingDirectory {
    std::string path;
    uint64_t inode = 0;
};

struct SharedDirQueue {
    std::mutex mutex;
    std::condition_variable cv;
    std::vector<PendingDirectory> stack;
    std::size_t activeWorkers = 0;
    std::size_t maxPendingDirectories = 0;
    bool abort = false;

    bool pop(PendingDirectory& out)
    {
        std::unique_lock lock(mutex);
        while (true) {
            if (abort) {
                return false;
            }

            if (!stack.empty()) {
                out = std::move(stack.back());
                stack.pop_back();
                ++activeWorkers;
                return true;
            }

            if (activeWorkers == 0) {
                return false;
            }

            cv.wait(lock);
        }
    }

    void pushBatch(std::vector<PendingDirectory>& localDirs)
    {
        if (localDirs.empty()) {
            return;
        }

        {
            std::lock_guard lock(mutex);
            if (abort) {
                localDirs.clear();
                return;
            }

            for (PendingDirectory& dir : localDirs) {
                stack.push_back(std::move(dir));
            }
            maxPendingDirectories = std::max(maxPendingDirectories, stack.size());
        }

        localDirs.clear();
        cv.notify_all();
    }

    void finishOne()
    {
        bool done = false;
        {
            std::lock_guard lock(mutex);
            if (activeWorkers > 0) {
                --activeWorkers;
            }
            done = (activeWorkers == 0 && stack.empty());
        }

        if (done) {
            cv.notify_all();
        }
    }

    void requestAbort()
    {
        {
            std::lock_guard lock(mutex);
            abort = true;
        }
        cv.notify_all();
    }
};

void reportError(const ScannerHelper::ErrorCallback& onError, const QString& message)
{
    if (onError) {
        onError(message);
    }

    std::cerr << "[GenericMountedScannerEngine] "
              << message.toStdString()
              << "\n";
}

std::string decodeMountInfoField(const std::string& input)
{
    std::string out;
    out.reserve(input.size());

    for (std::size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '\\' &&
            i + 3 < input.size() &&
            input[i + 1] >= '0' && input[i + 1] <= '7' &&
            input[i + 2] >= '0' && input[i + 2] <= '7' &&
            input[i + 3] >= '0' && input[i + 3] <= '7') {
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

std::string normalizePath(std::string path)
{
    while (path.size() > 1 && path.ends_with('/')) {
        path.pop_back();
    }

    return path.empty() ? std::string("/") : std::move(path);
}

bool isPathBelowOrEqual(std::string_view path, std::string_view root)
{
    if (path == root) {
        return true;
    }

    if (root == "/") {
        return path.starts_with("/");
    }

    return path.size() > root.size() &&
           path.starts_with(root) &&
           path[root.size()] == '/';
}

std::unordered_set<std::string> nestedMountPointsForRoot(const std::string& rootMountPoint)
{
    std::unordered_set<std::string> nestedMountPoints;

    std::ifstream in("/proc/self/mountinfo");
    if (!in) {
        return nestedMountPoints;
    }

    const std::string normalizedRoot = normalizePath(rootMountPoint);

    std::string line;
    while (std::getline(in, line)) {
        const auto sep = line.find(" - ");
        if (sep == std::string::npos) {
            continue;
        }

        const std::string left = line.substr(0, sep);

        std::istringstream iss(left);
        std::string id;
        std::string parent;
        std::string majorMinor;
        std::string mountRoot;
        std::string mountPoint;
        std::string options;

        if (!(iss >> id >> parent >> majorMinor >> mountRoot >> mountPoint >> options)) {
            continue;
        }

        const std::string decodedMountPoint = normalizePath(decodeMountInfoField(mountPoint));

        if (decodedMountPoint == normalizedRoot) {
            continue;
        }

        if (isPathBelowOrEqual(decodedMountPoint, normalizedRoot)) {
            nestedMountPoints.insert(decodedMountPoint);
        }
    }

    return nestedMountPoints;
}

uint8_t flagsFromMode(uint16_t mode)
{
    uint8_t flags = 0;

    if (S_ISDIR(mode)) {
        flags |= FileRecord_IsDir;
    }

    if (S_ISLNK(mode)) {
        flags |= FileRecord_IsSymlink;
    }

    return flags;
}

bool shouldSkipName(const char* name)
{
    return name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'));
}

std::string childPath(const std::string& parent, std::string_view name)
{
    if (parent == "/") {
        std::string out;
        out.reserve(1 + name.size());
        out.push_back('/');
        out.append(name);
        return out;
    }

    std::string out;
    out.reserve(parent.size() + 1 + name.size());
    out.append(parent);
    out.push_back('/');
    out.append(name);
    return out;
}

struct ScanStats {
    std::atomic_uint64_t openedDirectories{0};
    std::atomic_uint64_t failedDirectoryOpens{0};
    std::atomic_uint64_t getdentsCalls{0};
    std::atomic_uint64_t getdentsFailures{0};
    std::atomic_uint64_t statFailures{0};
    std::atomic_uint64_t skippedCrossDeviceDirectories{0};
    std::atomic_uint64_t skippedNestedMountPoints{0};
};

} // namespace

bool scanMountedDevice(
    const QString& primaryMountPoint,
    const ScannerHelper::FileRecordChunkCallback& onFileRecordChunk,
    const ScannerHelper::StringPoolChunkCallback& onStringPoolChunk,
    const ScannerHelper::ErrorCallback& onError,
    const ScannerHelper::CancelCallback& shouldCancel,
    const ScannerHelper::ProgressCallback& onProgress,
    const ScanOptions& options
) {
#ifdef KERYTHING_ENABLE_LOGGING
    ScopedTimer totalTimer(("[GenericMountedScannerEngine] total mounted scan for " + primaryMountPoint).toStdString());
#endif

    if (primaryMountPoint.trimmed().isEmpty()) {
        reportError(onError, QStringLiteral("generic mounted scanner requires a mount point"));
        return false;
    }

    const QByteArray encodedMountPoint = QFile::encodeName(primaryMountPoint);
    const std::string rootPath = normalizePath(encodedMountPoint.constData());

    struct statx rootStx {};
    if (::statx(AT_FDCWD,
                rootPath.c_str(),
                AT_SYMLINK_NOFOLLOW | AT_STATX_DONT_SYNC,
                STATX_TYPE | STATX_INO | STATX_MTIME,
                &rootStx) != 0) {
        reportError(
            onError,
            QStringLiteral("statx failed for mount point %1: %2")
                .arg(primaryMountPoint, QString::fromLocal8Bit(std::strerror(errno)))
        );
        return false;
    }

    if (!S_ISDIR(rootStx.stx_mode)) {
        reportError(onError, QStringLiteral("mount point is not a directory: %1").arg(primaryMountPoint));
        return false;
    }

    const uint32_t rootDevMajor = rootStx.stx_dev_major;
    const uint32_t rootDevMinor = rootStx.stx_dev_minor;
    const uint64_t rootInode = static_cast<uint64_t>(rootStx.stx_ino);
    const auto nestedMountPoints = nestedMountPointsForRoot(rootPath);
    const bool hasNestedMountPoints = !nestedMountPoints.empty();

    std::mutex emitMutex;
    uint32_t globalStringPoolLength = 0;

    {
        StreamState rootStream;
        rootStream.records.reserve(1);
        if (!rootStream.addRecord(
                rootInode,
                rootInode,
                std::string_view{},
                0,
                static_cast<uint64_t>(rootStx.stx_mtime.tv_sec),
                FileRecord_IsDir,
                emitMutex,
                globalStringPoolLength,
                onFileRecordChunk,
                onStringPoolChunk) ||
            !rootStream.flush(
                emitMutex,
                globalStringPoolLength,
                onFileRecordChunk,
                onStringPoolChunk)) {
            return false;
        }
    }

    SharedDirQueue queue;
    queue.stack.push_back(PendingDirectory{
        .path = rootPath,
        .inode = rootInode
    });
    queue.maxPendingDirectories = 1;

    std::atomic_uint64_t processed{0};
    std::atomic_bool aborted{false};
    std::mutex progressMutex;
    uint64_t lastReportedProcessed = 0;
    ScanStats stats;

    const uint32_t workerCount = options.deviceIsRotational
        ? 1u
        : std::clamp<uint32_t>(std::thread::hardware_concurrency(), 1u, kMaxParallelWorkers);

    auto runWorker = [&]() {
        StreamState stream;
        stream.records.reserve(StreamState::kRecordsPerIpcChunk);
        stream.stringPool.reserve(StreamState::kMaxIpcBufferSizeBytes);

        std::vector<char> buffer(kGetdentsBufferSize);
        std::vector<DirBatchEntry> batch;
        batch.reserve(1024);
        std::vector<PendingDirectory> localSubdirs;
        localSubdirs.reserve(64);

        uint64_t localOpenedDirs = 0;
        uint64_t localFailedOpens = 0;
        uint64_t localGetdentsCalls = 0;
        uint64_t localGetdentsFailures = 0;
        uint64_t localStatFailures = 0;
        uint64_t localSkippedCrossDev = 0;
        uint64_t localSkippedNested = 0;
        uint32_t entriesSinceCancelCheck = 0;

        PendingDirectory current;
        while (queue.pop(current)) {
            struct ActiveGuard {
                SharedDirQueue& q;
                ~ActiveGuard() { q.finishOne(); }
            } activeGuard{queue};

            if (aborted.load(std::memory_order_relaxed)) {
                break;
            }

            if (shouldCancel && shouldCancel()) {
                aborted.store(true, std::memory_order_relaxed);
                queue.requestAbort();
                break;
            }

            const int dirFd = ::open(
                current.path.c_str(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
            );

            if (dirFd < 0) {
                ++localFailedOpens;
                continue;
            }

            ++localOpenedDirs;
            uint64_t dirProcessedDelta = 0;

            while (!aborted.load(std::memory_order_relaxed)) {
                const long nreadLong =
                    ::syscall(SYS_getdents64, dirFd, buffer.data(), buffer.size());

                ++localGetdentsCalls;

                if (nreadLong < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    ++localGetdentsFailures;
                    break;
                }

                if (nreadLong == 0) {
                    break;
                }

                const int nread = static_cast<int>(nreadLong);
                batch.clear();

                for (int pos = 0; pos < nread; ) {
                    const auto* entry = reinterpret_cast<const LinuxDirent64*>(buffer.data() + pos);
                    const int reclen = entry->d_reclen;
                    if (reclen <= 0 || pos + reclen > nread) {
                        break;
                    }

                    const char* name = entry->d_name;
                    if (name[0] != '\0' && !shouldSkipName(name)) {
                        const std::size_t maxNameBytes =
                            static_cast<std::size_t>(reclen - offsetof(LinuxDirent64, d_name));
                        const std::size_t nameLen = ::strnlen(name, maxNameBytes);
                        if (nameLen > 0 && nameLen <= std::numeric_limits<uint16_t>::max()) {
                            batch.push_back(DirBatchEntry{
                                .inode = static_cast<uint64_t>(entry->d_ino),
                                .nameOffset = static_cast<uint32_t>(pos + offsetof(LinuxDirent64, d_name)),
                                .nameLen = static_cast<uint16_t>(nameLen)
                            });
                        }
                    }

                    pos += reclen;
                }

                // Sort directory entries by inode number before statx() so inode
                // table lookups hit disk/page-cache sequentially instead of randomly.
                if (batch.size() > 1) {
                    std::sort(batch.begin(), batch.end(),
                              [](const DirBatchEntry& a, const DirBatchEntry& b) {
                                  return a.inode < b.inode;
                              });
                }

                for (const DirBatchEntry& item : batch) {
                    ++entriesSinceCancelCheck;
                    if ((entriesSinceCancelCheck & (kEntryCancelCheckEvery - 1)) == 0) {
                        if (aborted.load(std::memory_order_relaxed) ||
                            (shouldCancel && shouldCancel())) {
                            aborted.store(true, std::memory_order_relaxed);
                            queue.requestAbort();
                            break;
                        }
                    }

                    const char* name = buffer.data() + item.nameOffset;

                    struct statx stx {};
                    if (::statx(dirFd,
                                name,
                                AT_SYMLINK_NOFOLLOW | AT_STATX_DONT_SYNC,
                                STATX_TYPE | STATX_INO | STATX_SIZE | STATX_MTIME,
                                &stx) != 0) {
                        ++localStatFailures;
                        continue;
                    }

                    const bool isDirectory = S_ISDIR(stx.stx_mode);
                    const std::string_view nameView(name, item.nameLen);

                    std::string absoluteChildPath;
                    if (isDirectory) {
                        if (stx.stx_dev_major != rootDevMajor ||
                            stx.stx_dev_minor != rootDevMinor) {
                            ++localSkippedCrossDev;
                            continue;
                        }

                        absoluteChildPath = childPath(current.path, nameView);

                        if (hasNestedMountPoints && nestedMountPoints.contains(absoluteChildPath)) {
                            ++localSkippedNested;
                            continue;
                        }
                    }

                    const uint8_t flags = flagsFromMode(stx.stx_mode);

                    if (!stream.addRecord(
                            static_cast<uint64_t>(stx.stx_ino),
                            current.inode,
                            nameView,
                            S_ISREG(stx.stx_mode) ? static_cast<uint64_t>(stx.stx_size) : 0,
                            static_cast<uint64_t>(stx.stx_mtime.tv_sec),
                            flags,
                            emitMutex,
                            globalStringPoolLength,
                            onFileRecordChunk,
                            onStringPoolChunk)) {
                        aborted.store(true, std::memory_order_relaxed);
                        queue.requestAbort();
                        break;
                    }

                    ++dirProcessedDelta;

                    if (isDirectory) {
                        localSubdirs.push_back(PendingDirectory{
                            .path = std::move(absoluteChildPath),
                            .inode = static_cast<uint64_t>(stx.stx_ino)
                        });
                    }
                }
            }

            ::close(dirFd);

            if (!localSubdirs.empty() && !aborted.load(std::memory_order_relaxed)) {
                queue.pushBatch(localSubdirs);
            } else {
                localSubdirs.clear();
            }

            if (dirProcessedDelta > 0) {
                const uint64_t prev = processed.fetch_add(dirProcessedDelta, std::memory_order_relaxed);
                const uint64_t now = prev + dirProcessedDelta;
                if (onProgress && (prev / kProgressEvery) != (now / kProgressEvery)) {
                    std::lock_guard lock(progressMutex);
                    if (now > lastReportedProcessed) {
                        lastReportedProcessed = now;
                        onProgress(Protocol::ScanProgress{
                            .phase = QStringLiteral("Scanning files"),
                            .unit = QStringLiteral("objects"),
                            .processed = now,
                            .total = 0
                        });
                    }
                }
            }
        }

        if (!aborted.load(std::memory_order_relaxed)) {
            if (!stream.flush(
                    emitMutex,
                    globalStringPoolLength,
                    onFileRecordChunk,
                    onStringPoolChunk)) {
                aborted.store(true, std::memory_order_relaxed);
                queue.requestAbort();
            }
        }

        stats.openedDirectories.fetch_add(localOpenedDirs, std::memory_order_relaxed);
        stats.failedDirectoryOpens.fetch_add(localFailedOpens, std::memory_order_relaxed);
        stats.getdentsCalls.fetch_add(localGetdentsCalls, std::memory_order_relaxed);
        stats.getdentsFailures.fetch_add(localGetdentsFailures, std::memory_order_relaxed);
        stats.statFailures.fetch_add(localStatFailures, std::memory_order_relaxed);
        stats.skippedCrossDeviceDirectories.fetch_add(localSkippedCrossDev, std::memory_order_relaxed);
        stats.skippedNestedMountPoints.fetch_add(localSkippedNested, std::memory_order_relaxed);
    };

    if (workerCount <= 1) {
        runWorker();
    } else {
        std::vector<std::thread> workers;
        workers.reserve(workerCount);
        for (uint32_t i = 0; i < workerCount; ++i) {
            workers.emplace_back(runWorker);
        }
        for (std::thread& worker : workers) {
            if (worker.joinable()) {
                worker.join();
            }
        }
    }

    if (aborted.load(std::memory_order_relaxed)) {
        return false;
    }

    const uint64_t totalProcessed = processed.load(std::memory_order_relaxed);
    if (onProgress) {
        onProgress(Protocol::ScanProgress{
            .phase = QStringLiteral("Scanning files"),
            .unit = QStringLiteral("objects"),
            .processed = totalProcessed,
            .total = totalProcessed
        });
    }

#ifdef KERYTHING_ENABLE_LOGGING
    std::cerr << "[GenericMountedScannerEngine] workers="
              << workerCount
              << " emitted stringPoolBytes="
              << globalStringPoolLength
              << " recordsProcessed="
              << totalProcessed
              << " openedDirectories="
              << stats.openedDirectories.load()
              << " failedDirectoryOpens="
              << stats.failedDirectoryOpens.load()
              << " getdentsCalls="
              << stats.getdentsCalls.load()
              << " getdentsFailures="
              << stats.getdentsFailures.load()
              << " statFailures="
              << stats.statFailures.load()
              << " skippedCrossDeviceDirectories="
              << stats.skippedCrossDeviceDirectories.load()
              << " skippedNestedMountPoints="
              << stats.skippedNestedMountPoints.load()
              << " maxPendingDirectories="
              << queue.maxPendingDirectories
              << "\n";
#endif

    return true;
}

} // namespace GenericMountedScannerEngine
