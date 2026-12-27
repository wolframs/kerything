// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#ifndef KERYTHINGD_LIVEUPDATEMANAGER_H
#define KERYTHINGD_LIVEUPDATEMANAGER_H

#include <QHash>
#include <QObject>
#include <QSet>
#include <QString>
#include <QThread>

#include <memory>
#include <optional>
#include <unordered_map>
#include <vector>

#include "BlockDevice.h"
#include "FanotifyHandleResolver.h"
#include "FanotifyWatcher.h"
#include "LiveUpdateEvent.h"

struct LiveUpdateStatusSnapshot {
    QString deviceId;
    LiveUpdateStatus status = LiveUpdateStatus::NotWatching;
    QString reason;
};

struct ResolvedFanotifyBatch {
    quint64 watcherId = 0;
    QString deviceId;
    QString mountPoint;
    std::vector<LiveUpdateOperation> operations;
    bool needsRescan = false;
    QString needsRescanReason;
#ifdef KERYTHING_ENABLE_LOGGING
    std::vector<LiveUpdateEvent> rawEvents;
#endif
};

class FanotifyResolveWorker final : public QObject {
    Q_OBJECT

public:
    explicit FanotifyResolveWorker(QObject* parent = nullptr);
    ~FanotifyResolveWorker() override;

public Q_SLOTS:
    void registerWatcher(quint64 watcherId, const QString& mountPoint);
    void unregisterWatcher(quint64 watcherId, const QString& mountPoint = {});
    void resolveBatch(
        quint64 watcherId,
        QString deviceId,
        QString mountPoint,
        QString fsType,
        bool isBtrfs,
        quint64 watchedFsNamespace,
        std::vector<LiveUpdateEvent> events
    );

Q_SIGNALS:
    void batchResolved(std::shared_ptr<ResolvedFanotifyBatch> batch);
    void watcherUnregistered(const QString& mountPoint);

private:
    std::unordered_map<quint64, std::unique_ptr<FanotifyHandleResolver>> resolversByWatcherId_;
};

class LiveUpdateManager final : public QObject {
    Q_OBJECT

public:
    explicit LiveUpdateManager(QObject* parent = nullptr);
    ~LiveUpdateManager() override;

    void setKnownDevices(const std::vector<BlockDevice>& devices);
    void stopAll();
    std::vector<LiveUpdateStatusSnapshot> currentStatusSnapshots() const;

Q_SIGNALS:
    void liveUpdateStatusChanged(QString deviceId, LiveUpdateStatus status, QString reason);
    void deviceNeedsRescan(QString deviceId, QString reason);
    void eventsReady(QString deviceId, QString mountPoint, std::vector<LiveUpdateEvent> events);
    void operationsReady(QString deviceId, QString mountPoint, std::vector<LiveUpdateOperation> operations);

private Q_SLOTS:
    void onBatchResolved(std::shared_ptr<ResolvedFanotifyBatch> batch);

private:
    struct WatchTarget {
        QString key;
        QString deviceId;
        QString mountPoint;
        QString fsType;
        quint64 fsNamespace = 0;
    };

    struct ActiveWatcher {
        quint64 id = 0;
        FanotifyWatcher* watcher = nullptr;
    };

    static QString watchKeyForDevice(const BlockDevice& device);
    static QString watchKeyForTarget(const WatchTarget& target);
    static bool isLiveUpdateEligible(const BlockDevice& device);
    static QString maskToString(quint64 mask);

    std::vector<WatchTarget> watchTargetsForDevice(const BlockDevice& device);
    [[nodiscard]] std::optional<QString> ensureBtrfsTopLevelMountForDevice(const BlockDevice& device);
    static QString internalBtrfsTopLevelMountPointForDevice(const BlockDevice& device);
    static QString sanitizedMountDirectoryName(QString value);
    static bool isMountPoint(const QString& path);
    static bool setDirectoryOwnerOnlyPermissions(const QString& path);
    bool ensureInternalBtrfsMountRoot();
    void cleanupStaleInternalBtrfsMounts();
    void unmountInternalBtrfsMountIfUnused(const QString& mountPoint);

    void startWatcherForDevice(const BlockDevice& device);
    void startWatcherForTarget(const WatchTarget& target);
    void removeWatcher(const QString& key);
    void logEventBatch(
        const QString& deviceId,
        const QString& mountPoint,
        const QString& fsType,
        const std::vector<LiveUpdateEvent>& events
    );

    QThread resolverThread_;
    FanotifyResolveWorker* resolverWorker_ = nullptr;
    quint64 nextWatcherId_ = 1;
    QHash<QString, ActiveWatcher> watchersByKey_;
    QHash<quint64, QString> keyByWatcherId_;
    QSet<QString> internalBtrfsMountPoints_;
    bool internalBtrfsMountRootPrepared_ = false;
};

#endif // KERYTHINGD_LIVEUPDATEMANAGER_H