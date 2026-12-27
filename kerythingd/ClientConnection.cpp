// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#include "ClientConnection.h"

#include "ScannerWorker.h"
#include "FileRecord.h"
#include "BlockDeviceHelper.h"
#include "BlockDevice.h"

#include <algorithm>
#include <iostream>
#include <QDataStream>
#include <QMetaObject>

ClientConnection::ClientConnection(
    QLocalSocket* socket,
    KnownDeviceLookupFn deviceLookup,
    KnownDevicesListFn deviceList,
    QObject* parent
)
    : QObject(parent),
      socket_(socket),
      deviceLookup_(std::move(deviceLookup)),
      deviceList_(std::move(deviceList)),
      backpressure_(std::make_shared<ScanBackpressure>())
{
    Q_ASSERT(socket_);
    // Reparent the accepted socket so it is destroyed with this connection
    // rather than leaking on QLocalServer / Server across client disconnects.
    socket_->setParent(this);

    qRegisterMetaType<Protocol::ScanProgress>("Protocol::ScanProgress");

    connect(socket_, &QLocalSocket::readyRead,
            this, &ClientConnection::onReadyRead);

    connect(socket_, &QLocalSocket::bytesWritten,
            this, &ClientConnection::onBytesWritten);

    connect(socket_, &QLocalSocket::errorOccurred,
            this, &ClientConnection::onSocketError);

    connect(socket_, &QLocalSocket::disconnected,
            this, &ClientConnection::onDisconnected);
}

ClientConnection::~ClientConnection()
{
    shuttingDown_ = true;
    cancelAllJobs(true);

    if (socket_) {
        socket_->disconnect(this);
        socket_->abort();
    }
}

void ClientConnection::onScanStarted(
    quint32 requestId,
    const QString& deviceId,
    const QString& devNode,
    const QString& fsType,
    const QString& label,
    const QStringList& mountPoints,
    const QString& primaryMountPoint)
{
    const auto it = activeJobs_.find(requestId);
    if (shuttingDown_ ||
        it == activeJobs_.end() ||
        !it.value() ||
        it.value()->cancelled.load(std::memory_order_acquire)) {
        return;
    }

    sendScanStarted(
        requestId,
        deviceId,
        devNode,
        fsType,
        label,
        mountPoints,
        primaryMountPoint
    );
}

void ClientConnection::onScanProgress(quint32 requestId, const Protocol::ScanProgress& progress)
{
    const auto it = activeJobs_.find(requestId);
    if (shuttingDown_ ||
        it == activeJobs_.end() ||
        !it.value() ||
        it.value()->cancelled.load(std::memory_order_acquire)) {
        return;
    }

    sendScanProgress(requestId, progress);
}

void ClientConnection::onScanCompleted(
    quint32 requestId,
    const QString& deviceId,
    const QString& devNode,
    const QString& fsType)
{
    const std::shared_ptr<ScanJob> job = activeJobs_.take(requestId);
    if (shuttingDown_) {
        return;
    }

    // If CancelRequest arrived while final chunks and scanCompleted were already
    // queued, onScanChunkFrameReady dropped those chunks; never emit a truncated
    // ScanCompleted for a cancelled job.
    if (job && job->cancelled.load(std::memory_order_acquire)) {
        sendScanCancelled(requestId, deviceId);
        return;
    }

    sendScanCompleted(requestId, deviceId, devNode, fsType);
}

void ClientConnection::onScanCancelled(quint32 requestId, const QString& deviceId)
{
    activeJobs_.remove(requestId);
    if (shuttingDown_) {
        return;
    }

    sendScanCancelled(requestId, deviceId);
}

void ClientConnection::onScanError(quint32 requestId, const QString& errorText)
{
    const std::shared_ptr<ScanJob> job = activeJobs_.take(requestId);
    if (shuttingDown_) {
        return;
    }

    if (job && job->cancelled.load(std::memory_order_acquire)) {
        sendScanCancelled(requestId, job->deviceId);
        return;
    }

    sendError(requestId, errorText);
}

void ClientConnection::onReadyRead()
{
    if (shuttingDown_ || !socket_) {
        return;
    }

    framer_.append(socket_->readAll());

    Protocol::MessageFrame frame;
    Protocol::FrameParseStatus status = Protocol::FrameParseStatus::Incomplete;
    while (framer_.tryTake(frame, &status)) {
        handleFrame(frame.header, frame.payload);
        if (shuttingDown_) {
            return;
        }
    }

    if (status != Protocol::FrameParseStatus::Incomplete &&
        status != Protocol::FrameParseStatus::Ok) {
        std::cerr << "Client protocol framing error status="
                  << static_cast<unsigned>(status)
                  << "; closing connection\n";
        onDisconnected();
    }
}

void ClientConnection::onBytesWritten(qint64 bytes)
{
    Q_UNUSED(bytes);

    if (shuttingDown_ || !socket_ || !backpressure_) {
        return;
    }

    const qint64 pending = socket_->bytesToWrite();
    bool shouldNotify = false;
    {
        std::lock_guard lock(backpressure_->mutex);
        backpressure_->socketBufferedBytes = pending;
        shouldNotify =
            backpressure_->closed.load(std::memory_order_relaxed) ||
            (backpressure_->queuedSignalBytes + backpressure_->socketBufferedBytes) <=
                ScanBackpressure::LowWaterBytes;
    }

    if (shouldNotify) {
        backpressure_->cv.notify_all();
    }
}

void ClientConnection::onSocketError(QLocalSocket::LocalSocketError error)
{
    if (shuttingDown_) {
        return;
    }

    if (error != QLocalSocket::PeerClosedError && socket_) {
        std::cerr << "Client socket error: "
                  << socket_->errorString().toStdString()
                  << "\n";
    }

    onDisconnected();
}

void ClientConnection::onDisconnected()
{
    if (shuttingDown_) {
        return;
    }

    shuttingDown_ = true;
    cancelAllJobs(true);

    if (socket_) {
        socket_->disconnect(this);
        socket_->abort();
    }

    Q_EMIT disconnected(this);
    deleteLater();
}

void ClientConnection::onScanChunkFrameReady(quint32 requestId, const QByteArray& frame)
{
    const auto it = activeJobs_.find(requestId);
    const bool jobActive =
        (it != activeJobs_.end() &&
         it.value() &&
         !it.value()->cancelled.load(std::memory_order_acquire));

    if (!shuttingDown_ && socket_ && jobActive) {
        sendRawFrame(frame);
    }

    if (backpressure_) {
        bool shouldNotify = false;
        const qint64 pending = (!shuttingDown_ && socket_) ? socket_->bytesToWrite() : 0;
        {
            std::lock_guard lock(backpressure_->mutex);
            backpressure_->queuedSignalBytes =
                std::max<qint64>(0, backpressure_->queuedSignalBytes - frame.size());
            backpressure_->socketBufferedBytes = pending;
            shouldNotify =
                backpressure_->closed.load(std::memory_order_relaxed) ||
                (backpressure_->queuedSignalBytes + backpressure_->socketBufferedBytes) <=
                    ScanBackpressure::LowWaterBytes;
        }
        if (shouldNotify) {
            backpressure_->cv.notify_all();
        }
    }
}

void ClientConnection::handleFrame(const Protocol::MessageHeader& header, const QByteArray& payload)
{
    const auto type = static_cast<Protocol::MessageType>(header.type);

#ifdef KERYTHING_ENABLE_LOGGING
    std::cout << "Received message: type: " << header.type << ", requestId: " << header.requestId << ", payloadSize: " << header.payloadSize << "\n";
#endif

    switch (type) {
        case Protocol::MessageType::ScanDevice:
            handleScanDevice(header.requestId, payload);
            break;

        case Protocol::MessageType::CancelRequest:
            handleCancelRequest(header.requestId);
            break;

        case Protocol::MessageType::ListKnownDevices:
            handleListKnownDevices(header.requestId);
            break;

        case Protocol::MessageType::SetLiveUpdateDevices:
            handleSetLiveUpdateDevices(payload);
            break;

        default:
            sendError(header.requestId, QStringLiteral("unknown request type"));
            break;
    }
}

void ClientConnection::handleScanDevice(quint32 requestId, const QByteArray& payload)
{
    if (requestId == 0 || activeJobs_.contains(requestId)) {
        sendError(requestId, QStringLiteral("invalid or duplicate scan requestId"));
        return;
    }

    QDataStream in(payload);
    in.setByteOrder(QDataStream::BigEndian);
    in.setVersion(QDataStream::Qt_6_0);

    QString deviceId;
    in >> deviceId;

    if (in.status() != QDataStream::Ok) {
        sendError(requestId, QStringLiteral("malformed ScanDevice payload"));
        return;
    }

    const std::optional<BlockDevice> device = deviceLookup_
        ? deviceLookup_(deviceId)
        : BlockDeviceHelper::findKnownDeviceById(deviceId);
    if (!device) {
        sendError(
            requestId,
            QStringLiteral("unknown or unsupported deviceId: %1").arg(deviceId)
        );
        return;
    }

    auto job = std::make_shared<ScanJob>();
    job->requestId = requestId;
    job->deviceId = device->deviceId;
    job->devNode = device->devNode;
    job->fsType = device->fsType;
    job->label = device->label;
    job->mountPoints = device->mountPoints;
    job->primaryMountPoint = device->primaryMountPoint;

    activeJobs_.insert(requestId, job);

    Q_EMIT scanRequested(this, std::move(job), backpressure_);
}

void ClientConnection::handleCancelRequest(quint32 requestId)
{
    const auto it = activeJobs_.find(requestId);
    if (it == activeJobs_.end()) {
        sendError(requestId, QStringLiteral("no active job to cancel"));
        return;
    }

    if (backpressure_) {
        std::lock_guard lock(backpressure_->mutex);
        it.value()->cancelled.store(true, std::memory_order_release);
    } else {
        it.value()->cancelled.store(true, std::memory_order_release);
    }

    if (backpressure_) {
        backpressure_->cv.notify_all();
    }

    Q_EMIT scanCancelRequested(this, requestId);
}

void ClientConnection::handleListKnownDevices(quint32 requestId)
{
    const auto devices = deviceList_
        ? deviceList_()
        : BlockDeviceHelper::listKnownDevices();
    sendKnownDevices(requestId, devices);
}

void ClientConnection::handleSetLiveUpdateDevices(const QByteArray& payload)
{
    const std::optional<QStringList> parsed =
        Protocol::parseSetLiveUpdateDevicesPayload(payload);

    if (!parsed) {
        sendError(0, QStringLiteral("malformed SetLiveUpdateDevices payload"));
        return;
    }

    liveUpdateDeviceIds_.clear();
    for (const QString& deviceId : *parsed) {
        if (!deviceId.isEmpty()) {
            liveUpdateDeviceIds_.insert(deviceId);
        }
    }

#ifdef KERYTHING_ENABLE_LOGGING
    std::cout << "Client live update device subscription changed count="
              << liveUpdateDeviceIds_.size()
              << "\n";

    for (const QString& deviceId : liveUpdateDeviceIds_) {
        std::cout << "  liveUpdateDeviceId="
                  << deviceId.toStdString()
                  << "\n";
    }
#endif

    Q_EMIT liveUpdateDevicesChanged();
}

const QSet<QString>& ClientConnection::liveUpdateDeviceIds() const noexcept
{
    return liveUpdateDeviceIds_;
}

bool ClientConnection::isSubscribedToLiveUpdates(const QString& deviceId) const
{
    return !deviceId.isEmpty() && liveUpdateDeviceIds_.contains(deviceId);
}

void ClientConnection::sendReady()
{
    QByteArray payload;
    QDataStream out(&payload, QIODevice::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);
    out << Protocol::Version << true;

    sendFrame(Protocol::MessageType::Ready, 0, payload);
}

void ClientConnection::sendScanStarted(
        quint32 requestId,
        const QString& deviceId,
        const QString& devNode,
        const QString& fsType,
        const QString& label,
        const QStringList& mountPoints,
        const QString& primaryMountPoint)
{
    QByteArray payload;
    QDataStream out(&payload, QIODevice::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);

    out << deviceId
        << devNode
        << fsType
        << label
        << mountPoints
        << primaryMountPoint;

    sendFrame(Protocol::MessageType::ScanStarted, requestId, payload);
}

void ClientConnection::sendScanProgress(quint32 requestId,
                                        const Protocol::ScanProgress& progress)
{
    sendFrame(
        Protocol::MessageType::ScanProgress,
        requestId,
        Protocol::makeScanProgressPayload(progress)
    );
}

void ClientConnection::sendScanCompleted(
    quint32 requestId,
    const QString& deviceId,
    const QString& devNode,
    const QString& fsType)
{
    QByteArray payload;
    QDataStream out(&payload, QIODevice::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);

    out << deviceId
        << devNode
        << fsType;

    sendFrame(Protocol::MessageType::ScanCompleted, requestId, payload);
}

void ClientConnection::sendScanCancelled(quint32 requestId, const QString& deviceId)
{
    QByteArray payload;
    QDataStream out(&payload, QIODevice::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);

    out << deviceId;

    sendFrame(Protocol::MessageType::ScanCancelled, requestId, payload);
}

void ClientConnection::sendKnownDevices(
    quint32 requestId,
    const std::vector<BlockDevice>& devices)
{
    sendFrame(
        Protocol::MessageType::KnownDevices,
        requestId,
        Protocol::makeKnownDevicesPayload(devices)
    );
}

void ClientConnection::sendLiveUpdateBatch(
    const QString& deviceId,
    const QString& mountPoint,
    const std::vector<LiveUpdateEvent>& events)
{
    sendFrame(
        Protocol::MessageType::LiveUpdateBatch,
        0,
        Protocol::makeLiveUpdateBatchPayload(deviceId, mountPoint, events)
    );
}

void ClientConnection::sendLiveUpdateStatusChanged(
    const QString& deviceId,
    LiveUpdateStatus status,
    const QString& reason)
{
    sendFrame(
        Protocol::MessageType::LiveUpdateStatusChanged,
        0,
        Protocol::makeLiveUpdateStatusChangedPayload(deviceId, status, reason)
    );
}

void ClientConnection::sendLiveUpdateOperationBatch(
    const QString& deviceId,
    const QString& mountPoint,
    const std::vector<LiveUpdateOperation>& operations)
{
    sendFrame(
        Protocol::MessageType::LiveUpdateOperationBatch,
        0,
        Protocol::makeLiveUpdateOperationBatchPayload(deviceId, mountPoint, operations)
    );
}

void ClientConnection::sendError(quint32 requestId, const QString& errorText)
{
    QByteArray payload;
    QDataStream out(&payload, QIODevice::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);

    out << errorText;

    sendFrame(Protocol::MessageType::Error, requestId, payload);
}

bool ClientConnection::sendRawFrame(const QByteArray& frame)
{
    if (shuttingDown_ || !socket_ || frame.isEmpty()) {
        return false;
    }

    if (socket_->state() != QLocalSocket::ConnectedState || !socket_->isWritable()) {
        handleWriteFailure(QStringLiteral("socket is not connected/writable"));
        return false;
    }

    const qint64 written = socket_->write(frame);
    if (written != frame.size()) {
        handleWriteFailure(socket_->errorString());
        return false;
    }

    if (backpressure_) {
        const qint64 pending = socket_->bytesToWrite();
        std::lock_guard lock(backpressure_->mutex);
        backpressure_->socketBufferedBytes = pending;
    }

    return true;
}

bool ClientConnection::sendFrame(const Protocol::MessageType type, const quint32 requestId, const QByteArray& payload)
{
    return sendRawFrame(Protocol::packMessage(type, requestId, payload));
}

void ClientConnection::handleWriteFailure(const QString& reason)
{
    if (shuttingDown_) {
        return;
    }

    std::cerr << "Client socket write failure ("
              << reason.toStdString()
              << "); disconnecting client\n";

    shuttingDown_ = true;
    cancelAllJobs(true);

    if (socket_) {
        socket_->disconnect(this);
        socket_->abort();
    }

    // Defer signal/deletion so write failures inside Server::broadcast* loops
    // never invalidate client list iteration.
    QMetaObject::invokeMethod(this, [this]() {
        Q_EMIT disconnected(this);
        deleteLater();
    }, Qt::QueuedConnection);
}

void ClientConnection::cancelAllJobs(bool closeBackpressure)
{
    if (backpressure_) {
        std::lock_guard lock(backpressure_->mutex);
        if (closeBackpressure) {
            backpressure_->closed.store(true, std::memory_order_release);
        }
        for (auto& job : activeJobs_) {
            if (job) {
                job->cancelled.store(true, std::memory_order_release);
            }
        }
    } else {
        for (auto& job : activeJobs_) {
            if (job) {
                job->cancelled.store(true, std::memory_order_release);
            }
        }
    }

    activeJobs_.clear();

    if (backpressure_) {
        backpressure_->cv.notify_all();
    }
}