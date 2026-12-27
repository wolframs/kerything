// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#ifndef KERYTHINGD_SERVER_H
#define KERYTHINGD_SERVER_H

#include <QLocalServer>
#include <QObject>
#include <QPointer>
#include <QSet>
#include <QSocketNotifier>
#include <QThread>
#include <QTimer>
#include <memory>
#include <vector>

#include "BlockDevice.h"
#include "ClientConnection.h"
#include "DeviceChangeMonitor.h"
#include "LiveUpdateManager.h"

class Server : public QObject {
    Q_OBJECT

public:
    explicit Server(QObject* parent = nullptr);
    ~Server() override;

private:
    static std::optional<gid_t> resolveSocketGroupId();
    static bool prepareSocketDirectory(gid_t socketGroupId);
    static bool applySocketPermissions(gid_t socketGroupId);
    static bool blockDeviceListsEqual(
        const std::vector<BlockDevice>& lhs,
        const std::vector<BlockDevice>& rhs
    );
    bool listen();
    bool listenFromSystemd();
    bool listenStandalone();
    void startIdleShutdownTimerIfIdle();
    void stopIdleShutdownTimer();
    void addClientConnection(QLocalSocket* socket);
    [[nodiscard]] std::optional<BlockDevice> findKnownDeviceById(const QString& deviceId);
    [[nodiscard]] std::vector<BlockDevice> listKnownDevicesFresh();

private Q_SLOTS:
    void onNewConnection();
    void onSystemdSocketActivated();
    void onClientDisconnected(ClientConnection* connection);
    void onScanRequested(
        ClientConnection* connection,
        std::shared_ptr<ScanJob> job,
        std::shared_ptr<ScanBackpressure> backpressure
    );
    void onScanCancelRequested(ClientConnection* connection, quint32 requestId);
    void scheduleKnownDevicesRefresh();
    void refreshKnownDevices();
    void maybeShutdownAfterIdle();

private:
    struct PendingScan {
        QPointer<ClientConnection> client;
        std::shared_ptr<ScanJob> job;
        std::shared_ptr<ScanBackpressure> backpressure;
    };

    struct ActiveScan {
        quint64 id = 0;
        QPointer<ClientConnection> client;
        std::shared_ptr<ScanJob> job;
        std::shared_ptr<ScanBackpressure> backpressure;
        QThread* thread = nullptr;
        ScannerWorker* worker = nullptr;
    };

    static constexpr std::size_t kMaxConcurrentScans = 4;

    void dispatchPendingScans();
    void startScan(PendingScan pending);
    void onActiveScanFinished(quint64 scanId);
    [[nodiscard]] bool canStartScanNow(const ScanJob& job) const;

    void broadcastKnownDevices(const std::vector<BlockDevice>& devices);
    void broadcastLiveUpdateBatch(
        const QString& deviceId,
        const QString& mountPoint,
        const std::vector<LiveUpdateEvent>& events
    );
    void broadcastLiveUpdateStatusChanged(
        const QString& deviceId,
        LiveUpdateStatus status,
        const QString& reason
    );
    void broadcastLiveUpdateOperationBatch(
        const QString& deviceId,
        const QString& mountPoint,
        const std::vector<LiveUpdateOperation>& operations
    );
    void updateLiveUpdateWatchers();
    [[nodiscard]] QSet<QString> requestedLiveUpdateDeviceIds() const;
    [[nodiscard]] std::vector<BlockDevice> liveUpdateRequestedKnownDevices() const;

    QLocalServer server_;
    QSocketNotifier* systemdSocketNotifier_ = nullptr;
    int systemdListenFd_ = -1;
    std::vector<ClientConnection*> clients_;

    DeviceChangeMonitor* deviceChangeMonitor_ = nullptr;
    LiveUpdateManager* liveUpdateManager_ = nullptr;
    QTimer knownDevicesRefreshTimer_;
    QTimer idleShutdownTimer_;
    std::vector<BlockDevice> lastKnownDevices_;

    std::vector<PendingScan> pendingScans_;
    std::vector<ActiveScan> activeScans_;
    quint64 nextScanId_ = 1;
    bool shuttingDown_ = false;
};

#endif //KERYTHINGD_SERVER_H
