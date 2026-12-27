// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#ifndef KERYTHINGD_CLIENTCONNECTION_H
#define KERYTHINGD_CLIENTCONNECTION_H

#include "ScanJob.h"
#include "SocketFramer.h"
#include "Protocol.h"
#include "ScannerWorker.h"
#include "FileRecord.h"
#include "BlockDeviceHelper.h"
#include "LiveUpdateEvent.h"

#include <QObject>
#include <QPointer>
#include <QLocalSocket>
#include <QHash>
#include <QSet>
#include <QThread>
#include <functional>
#include <memory>
#include <optional>

class ClientConnection final : public QObject {
    Q_OBJECT

public:
    using KnownDeviceLookupFn = std::function<std::optional<BlockDevice>(const QString&)>;

    explicit ClientConnection(
        QLocalSocket* socket,
        KnownDeviceLookupFn deviceLookup = {},
        QObject* parent = nullptr
    );
    ~ClientConnection() override;

    bool sendRawFrame(const QByteArray& frame);
    void sendReady();
    void sendScanStarted(
        quint32 requestId,
        const QString& deviceId,
        const QString& devNode,
        const QString& fsType,
        const QString& label,
        const QStringList& mountPoints,
        const QString& primaryMountPoint
    );
    void sendScanProgress(quint32 requestId, const Protocol::ScanProgress& progress);
    void sendScanCompleted(quint32 requestId, const QString& deviceId, const QString& devNode, const QString& fsType);
    void sendScanCancelled(quint32 requestId, const QString& deviceId);
    void sendKnownDevices(quint32 requestId, const std::vector<BlockDevice>& devices);
    void sendLiveUpdateBatch(
        const QString& deviceId,
        const QString& mountPoint,
        const std::vector<LiveUpdateEvent>& events
    );
    void sendLiveUpdateStatusChanged(
        const QString& deviceId,
        LiveUpdateStatus status,
        const QString& reason
    );
    void sendLiveUpdateOperationBatch(
        const QString& deviceId,
        const QString& mountPoint,
        const std::vector<LiveUpdateOperation>& operations
    );
    void sendError(quint32 requestId, const QString& errorText);

    [[nodiscard]] const QSet<QString>& liveUpdateDeviceIds() const noexcept;
    [[nodiscard]] bool isSubscribedToLiveUpdates(const QString& deviceId) const;

Q_SIGNALS:
    void disconnected(ClientConnection* connection);
    void liveUpdateDevicesChanged();

private Q_SLOTS:
    void onReadyRead();
    void onBytesWritten(qint64 bytes);
    void onSocketError(QLocalSocket::LocalSocketError error);
    void onDisconnected();
    void onScanChunkFrameReady(quint32 requestId, const QByteArray& frame);

private:
    void handleFrame(const Protocol::MessageHeader& header, const QByteArray& payload);
    void handleScanDevice(quint32 requestId, const QByteArray& payload);
    void handleCancelRequest(quint32 requestId);
    void handleListKnownDevices(quint32 requestId);
    void handleSetLiveUpdateDevices(const QByteArray& payload);

    bool sendFrame(Protocol::MessageType type, quint32 requestId, const QByteArray& payload);
    void handleWriteFailure(const QString& reason);
    void cancelAllJobs(bool closeBackpressure);

    QPointer<QLocalSocket> socket_;
    KnownDeviceLookupFn deviceLookup_;
    SocketFramer framer_;

    std::shared_ptr<ScanBackpressure> backpressure_;
    QThread scanThread_;
    ScannerWorker* scannerWorker_ = nullptr;

    QHash<quint32, std::shared_ptr<ScanJob>> activeJobs_;
    QSet<QString> liveUpdateDeviceIds_;
    bool shuttingDown_ = false;
};

#endif //KERYTHINGD_CLIENTCONNECTION_H
