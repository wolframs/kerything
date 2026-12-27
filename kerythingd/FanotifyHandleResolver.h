// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#ifndef KERYTHINGD_FANOTIFYHANDLERESOLVER_H
#define KERYTHINGD_FANOTIFYHANDLERESOLVER_H

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QtGlobal>

struct ResolvedFanotifyHandle {
    bool ok = false;

    quint64 inode = 0;
    quint64 size = 0;
    qint64 modificationTime = 0;
    quint32 mode = 0;
    bool isDirectory = false;
    bool isSymlink = false;

    QString errorText;
};

struct ResolvedFanotifyParentAndChild {
    ResolvedFanotifyHandle parent;
    ResolvedFanotifyHandle child;
};

class FanotifyHandleResolver {
public:
    explicit FanotifyHandleResolver(QString mountPoint);
    ~FanotifyHandleResolver();

    FanotifyHandleResolver(const FanotifyHandleResolver&) = delete;
    FanotifyHandleResolver& operator=(const FanotifyHandleResolver&) = delete;

    [[nodiscard]] ResolvedFanotifyHandle resolveObjectHandle(
        const QByteArray& handleBytes,
        qint32 handleType
    ) const;

    [[nodiscard]] ResolvedFanotifyHandle resolveParentHandle(
        const QByteArray& parentHandleBytes,
        qint32 parentHandleType
    ) const;

    [[nodiscard]] ResolvedFanotifyHandle resolveChildByParentHandleAndName(
        const QByteArray& parentHandleBytes,
        qint32 parentHandleType,
        const QString& name
    ) const;

    [[nodiscard]] ResolvedFanotifyParentAndChild resolveParentAndChildByParentHandleAndName(
        const QByteArray& parentHandleBytes,
        qint32 parentHandleType,
        const QString& name
    ) const;

    // Closes cached parent O_PATH fds at the end of a batch while keeping
    // mountFd_ open across batches for the lifetime of this resolver.
    void clearBatchCache() const;

private:
    struct ParentCacheKey {
        qint32 handleType = 0;
        QByteArray handleBytes;

        bool operator==(const ParentCacheKey&) const = default;
    };

    friend std::size_t qHash(const ParentCacheKey& key, std::size_t seed = 0) noexcept
    {
        return qHashMulti(seed, key.handleType, key.handleBytes);
    }

    struct CachedParent {
        int fd = -1;
        ResolvedFanotifyHandle resolved;
    };

    [[nodiscard]] int openMountFd(QString* errorText = nullptr) const;
    [[nodiscard]] int openHandle(
        const QByteArray& handleBytes,
        qint32 handleType,
        QString* errorText = nullptr
    ) const;
    [[nodiscard]] const CachedParent* getOrOpenParent(
        const QByteArray& parentHandleBytes,
        qint32 parentHandleType,
        QString* errorText = nullptr
    ) const;

    QString mountPoint_;
    mutable int mountFd_ = -1;
    mutable QHash<ParentCacheKey, CachedParent> parentCache_;
};

#endif // KERYTHINGD_FANOTIFYHANDLERESOLVER_H