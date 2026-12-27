#include "FanotifyHandleResolver.h"

#include <cerrno>
#include <cstring>
#include <memory>

#include <QByteArray>
#include <QFile>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace {
    ResolvedFanotifyHandle resolvedFromStat(const struct stat& st)
    {
        ResolvedFanotifyHandle resolved;
        resolved.ok = true;
        resolved.inode = static_cast<quint64>(st.st_ino);
        resolved.size = static_cast<quint64>(st.st_size);
        resolved.modificationTime = static_cast<qint64>(st.st_mtim.tv_sec);
        resolved.mode = static_cast<quint32>(st.st_mode);
        resolved.isDirectory = S_ISDIR(st.st_mode);
        resolved.isSymlink = S_ISLNK(st.st_mode);
        return resolved;
    }

    QString errnoText(const char* operation)
    {
        return QStringLiteral("%1: %2")
            .arg(QString::fromLatin1(operation),
                 QString::fromLocal8Bit(std::strerror(errno)));
    }
}

FanotifyHandleResolver::FanotifyHandleResolver(QString mountPoint)
    : mountPoint_(std::move(mountPoint))
{
}

FanotifyHandleResolver::~FanotifyHandleResolver()
{
    clearBatchCache();

    if (mountFd_ >= 0) {
        ::close(mountFd_);
        mountFd_ = -1;
    }
}

void FanotifyHandleResolver::clearBatchCache() const
{
    for (auto it = parentCache_.begin(); it != parentCache_.end(); ++it) {
        if (it->fd >= 0) {
            ::close(it->fd);
            it->fd = -1;
        }
    }
    parentCache_.clear();
}

int FanotifyHandleResolver::openMountFd(QString* errorText) const
{
    if (mountFd_ >= 0) {
        return mountFd_;
    }

    const QByteArray mountPointNative = QFile::encodeName(mountPoint_);

    mountFd_ = ::open(
        mountPointNative.constData(),
        O_PATH | O_DIRECTORY | O_CLOEXEC
    );

    if (mountFd_ < 0 && errorText) {
        *errorText = QStringLiteral("failed to open mount point %1: %2")
            .arg(mountPoint_, QString::fromLocal8Bit(std::strerror(errno)));
    }

    return mountFd_;
}

int FanotifyHandleResolver::openHandle(
    const QByteArray& handleBytes,
    qint32 handleType,
    QString* errorText) const
{
    if (handleBytes.isEmpty()) {
        if (errorText) {
            *errorText = QStringLiteral("empty fanotify file handle");
        }

        return -1;
    }

    QString mountError;
    const int mountFd = openMountFd(&mountError);
    if (mountFd < 0) {
        if (errorText) {
            *errorText = mountError;
        }

        return -1;
    }

    // Stack-allocate for standard handles (<= MAX_HANDLE_SZ = 128 bytes) to
    // avoid heap allocation on every fanotify syscall.
    alignas(struct file_handle) unsigned char stackStorage[sizeof(struct file_handle) + MAX_HANDLE_SZ];
    std::unique_ptr<unsigned char[]> heapStorage;
    unsigned char* rawStorage = stackStorage;

    const std::size_t handleSize = static_cast<std::size_t>(handleBytes.size());
    if (handleSize > MAX_HANDLE_SZ) {
        heapStorage = std::make_unique<unsigned char[]>(sizeof(struct file_handle) + handleSize);
        rawStorage = heapStorage.get();
    }

    auto* handle = reinterpret_cast<struct file_handle*>(rawStorage);
    handle->handle_bytes = static_cast<unsigned int>(handleSize);
    handle->handle_type = static_cast<int>(handleType);

    std::memcpy(handle->f_handle, handleBytes.constData(), handleSize);

    // Use O_PATH | O_NOFOLLOW | O_CLOEXEC so opening a FIFO never deadlocks
    // waiting for a writer, and symlinks are inspected directly instead of
    // following their target.
    int fd = ::open_by_handle_at(
        mountFd,
        handle,
        O_PATH | O_NOFOLLOW | O_CLOEXEC
    );

    if (fd < 0) {
        int openErrno = errno;
        if ((openErrno == EMFILE || openErrno == ENFILE) && !parentCache_.isEmpty()) {
            clearBatchCache();
            fd = ::open_by_handle_at(mountFd, handle, O_PATH | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) {
                openErrno = errno;
            }
        }

        if (fd < 0 && errorText) {
            *errorText = QStringLiteral("open_by_handle_at failed for %1: %2")
                .arg(mountPoint_, QString::fromLocal8Bit(std::strerror(openErrno)));

            if (openErrno == EOPNOTSUPP || openErrno == ESTALE || openErrno == EPERM) {
                *errorText += QStringLiteral(
                    ". This filesystem may not provide stable file handles required for live updates."
                );
            }
        }
    }

    return fd;
}

const FanotifyHandleResolver::CachedParent* FanotifyHandleResolver::getOrOpenParent(
    const QByteArray& parentHandleBytes,
    qint32 parentHandleType,
    QString* errorText) const
{
    const ParentCacheKey key{parentHandleType, parentHandleBytes};
    const auto it = parentCache_.constFind(key);
    if (it != parentCache_.constEnd()) {
        return &it.value();
    }

    QString openErr;
    const int parentFd = openHandle(parentHandleBytes, parentHandleType, &openErr);
    if (parentFd < 0) {
        if (errorText) {
            *errorText = openErr;
        }
        return nullptr;
    }

    struct stat parentSt {};
    if (::fstat(parentFd, &parentSt) != 0) {
        if (errorText) {
            *errorText = errnoText("fstat failed");
        }
        ::close(parentFd);
        return nullptr;
    }

    static constexpr qsizetype MaxCachedParentsPerBatch = 64;
    if (parentCache_.size() >= MaxCachedParentsPerBatch) {
        clearBatchCache();
    }

    CachedParent entry;
    entry.fd = parentFd;
    entry.resolved = resolvedFromStat(parentSt);
    const auto inserted = parentCache_.insert(key, std::move(entry));
    return &inserted.value();
}

ResolvedFanotifyHandle FanotifyHandleResolver::resolveObjectHandle(
    const QByteArray& handleBytes,
    qint32 handleType) const
{
    QString errorText;
    const int fd = openHandle(handleBytes, handleType, &errorText);

    if (fd < 0) {
        ResolvedFanotifyHandle resolved;
        resolved.errorText = errorText;
        return resolved;
    }

    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        ResolvedFanotifyHandle resolved;
        resolved.errorText = errnoText("fstat failed");
        ::close(fd);
        return resolved;
    }

    ::close(fd);
    return resolvedFromStat(st);
}

ResolvedFanotifyHandle FanotifyHandleResolver::resolveParentHandle(
    const QByteArray& parentHandleBytes,
    qint32 parentHandleType) const
{
    QString errorText;
    const CachedParent* cached = getOrOpenParent(parentHandleBytes, parentHandleType, &errorText);
    if (!cached) {
        ResolvedFanotifyHandle resolved;
        resolved.errorText = errorText;
        return resolved;
    }

    return cached->resolved;
}

ResolvedFanotifyParentAndChild FanotifyHandleResolver::resolveParentAndChildByParentHandleAndName(
    const QByteArray& parentHandleBytes,
    qint32 parentHandleType,
    const QString& name) const
{
    ResolvedFanotifyParentAndChild result;

    if (name.isEmpty()) {
        result.child.errorText = QStringLiteral("empty child name");
        return result;
    }

    QString parentError;
    const CachedParent* cached = getOrOpenParent(parentHandleBytes, parentHandleType, &parentError);
    if (!cached) {
        result.parent.errorText = parentError;
        result.child.errorText = parentError;
        return result;
    }

    result.parent = cached->resolved;

    const QByteArray nameNative = QFile::encodeName(name);
    struct stat childSt {};
    if (::fstatat(
            cached->fd,
            nameNative.constData(),
            &childSt,
            AT_SYMLINK_NOFOLLOW
        ) != 0) {
        result.child.errorText = errnoText("fstatat failed");
        return result;
    }

    result.child = resolvedFromStat(childSt);
    return result;
}

ResolvedFanotifyHandle FanotifyHandleResolver::resolveChildByParentHandleAndName(
    const QByteArray& parentHandleBytes,
    qint32 parentHandleType,
    const QString& name) const
{
    return resolveParentAndChildByParentHandleAndName(
        parentHandleBytes,
        parentHandleType,
        name
    ).child;
}