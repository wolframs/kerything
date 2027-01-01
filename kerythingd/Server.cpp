// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#include "Server.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <grp.h>
#include <iostream>
#include <optional>

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMetaObject>

#include "BlockDeviceHelper.h"
#include "ScannerHelper.h"

#include <systemd/sd-daemon.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>

namespace {
    constexpr int IdleShutdownTimeoutMs = 30 * 1000;

    bool mountInfoListsEqual(
        const std::vector<BlockDeviceMountInfo>& lhs,
        const std::vector<BlockDeviceMountInfo>& rhs)
    {
        if (lhs.size() != rhs.size()) {
            return false;
        }

        for (std::size_t i = 0; i < lhs.size(); ++i) {
            if (lhs[i].mountPoint != rhs[i].mountPoint ||
                lhs[i].fsType != rhs[i].fsType ||
                lhs[i].root != rhs[i].root ||
                lhs[i].subvolPath != rhs[i].subvolPath ||
                lhs[i].btrfsRootId != rhs[i].btrfsRootId) {
                return false;
            }
        }

        return true;
    }
}

Server::Server(QObject* parent)
    : QObject(parent)
{
    connect(&server_, &QLocalServer::newConnection,
            this, &Server::onNewConnection);

    knownDevicesRefreshTimer_.setSingleShot(true);
    knownDevicesRefreshTimer_.setInterval(1000);
    connect(&knownDevicesRefreshTimer_, &QTimer::timeout,
            this, &Server::refreshKnownDevices);

    idleShutdownTimer_.setSingleShot(true);
    idleShutdownTimer_.setInterval(IdleShutdownTimeoutMs);
    connect(&idleShutdownTimer_, &QTimer::timeout,
            this, &Server::maybeShutdownAfterIdle);

    if (!listen()) {
        QCoreApplication::exit(1);
        return;
    }

    std::cout << "Server listening on: "
              << Protocol::ServerName.toStdString() << "\n";

    lastKnownDevices_ = BlockDeviceHelper::listKnownDevices();

    liveUpdateManager_ = new LiveUpdateManager(this);

    connect(liveUpdateManager_, &LiveUpdateManager::liveUpdateStatusChanged,
            this, [this](
                const QString& deviceId,
                LiveUpdateStatus status,
                const QString& reason
            ) {
#ifdef KERYTHING_ENABLE_LOGGING
                std::cout << "Live update status changed deviceId="
                          << deviceId.toStdString()
                          << " status="
                          << liveUpdateStatusToString(status).toStdString()
                          << " reason="
                          << reason.toStdString()
                          << "\n";
#endif

                broadcastLiveUpdateStatusChanged(deviceId, status, reason);
            });

    connect(liveUpdateManager_, &LiveUpdateManager::deviceNeedsRescan,
            this, [](const QString& deviceId, const QString& reason) {
                std::cerr << "Live update stream became unreliable deviceId="
                          << deviceId.toStdString()
                          << " reason="
                          << reason.toStdString()
                          << "\n";
            });

    connect(liveUpdateManager_, &LiveUpdateManager::eventsReady,
            this, [this](
                const QString& deviceId,
                const QString& mountPoint,
                const std::vector<LiveUpdateEvent>& events
            ) {
#ifdef KERYTHING_ENABLE_LOGGING
                broadcastLiveUpdateBatch(deviceId, mountPoint, events);
#else
                Q_UNUSED(deviceId);
                Q_UNUSED(mountPoint);
                Q_UNUSED(events);
#endif
            });

    connect(liveUpdateManager_, &LiveUpdateManager::operationsReady,
            this, [this](
                const QString& deviceId,
                const QString& mountPoint,
                const std::vector<LiveUpdateOperation>& operations
            ) {
                broadcastLiveUpdateOperationBatch(deviceId, mountPoint, operations);
            });

    updateLiveUpdateWatchers();

    deviceChangeMonitor_ = new DeviceChangeMonitor(this);
    connect(deviceChangeMonitor_, &DeviceChangeMonitor::devicesMayHaveChanged,
            this, &Server::scheduleKnownDevicesRefresh);

    startIdleShutdownTimerIfIdle();
}

Server::~Server()
{
    shuttingDown_ = true;
    pendingScans_.clear();

    for (ActiveScan& active : activeScans_) {
        if (active.backpressure) {
            {
                std::lock_guard lock(active.backpressure->mutex);
                active.backpressure->closed.store(true, std::memory_order_release);
                if (active.job) {
                    active.job->cancelled.store(true, std::memory_order_release);
                }
            }
            active.backpressure->cv.notify_all();
        } else if (active.job) {
            active.job->cancelled.store(true, std::memory_order_release);
        }

        if (active.thread) {
            active.thread->disconnect(this);
            active.thread->quit();
            active.thread->wait();
            delete active.thread;
            active.thread = nullptr;
        }
    }

    activeScans_.clear();
}

std::optional<gid_t> Server::resolveSocketGroupId()
{
    errno = 0;
    struct group* grp = getgrnam("kerything");
    if (!grp) {
        std::cerr << "Failed to resolve group 'kerything': "
                  << std::strerror(errno) << "\n";
        return std::nullopt;
    }

    return grp->gr_gid;
}

bool Server::prepareSocketDirectory(gid_t socketGroupId)
{
    const QString socketDirPath = QFileInfo(Protocol::ServerName).absolutePath();

    // Create /run/kerythingd if it does not exist.
    QDir dir;
    if (!dir.mkpath(socketDirPath)) {
        std::cerr << "Failed to create socket directory: "
                  << socketDirPath.toStdString() << "\n";
        return false;
    }

    const QByteArray dirPathNative = QFile::encodeName(socketDirPath);

    // Lock down the directory so only root and the kerything group can traverse it.
    if (::chown(dirPathNative.constData(), 0, socketGroupId) != 0) {
        std::cerr << "Failed to chown socket directory: "
                  << std::strerror(errno) << "\n";
        return false;
    }

    if (::chmod(dirPathNative.constData(), 0750) != 0) {
        std::cerr << "Failed to chmod socket directory: "
                  << std::strerror(errno) << "\n";
        return false;
    }

    return true;
}

bool Server::applySocketPermissions(gid_t socketGroupId)
{
    const QByteArray socketPathNative = QFile::encodeName(Protocol::ServerName);

    // Make sure the socket is group-accessible.
    if (::chown(socketPathNative.constData(), 0, socketGroupId) != 0) {
        std::cerr << "Failed to chown socket: "
                  << std::strerror(errno) << "\n";
        return false;
    }

    if (::chmod(socketPathNative.constData(), 0660) != 0) {
        std::cerr << "Failed to chmod socket: "
                  << std::strerror(errno) << "\n";
        return false;
    }

    return true;
}

bool Server::listen()
{
    if (listenFromSystemd()) {
        return true;
    }

    return listenStandalone();
}

bool Server::listenFromSystemd()
{
    const int fdCount = sd_listen_fds(0);

    if (fdCount < 0) {
        std::cerr << "sd_listen_fds failed: "
                  << std::strerror(-fdCount) << "\n";
        return false;
    }

    if (fdCount == 0) {
        return false;
    }

    if (fdCount != 1) {
        std::cerr << "Expected exactly one systemd socket, got "
                  << fdCount
                  << "\n";
        return false;
    }

    const int fd = SD_LISTEN_FDS_START;

    if (sd_is_socket_unix(fd, SOCK_STREAM, 1, nullptr, 0) <= 0) {
        std::cerr << "Inherited systemd fd is not a listening Unix stream socket\n";
        return false;
    }

    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        std::cerr << "Failed to get inherited systemd socket flags: "
                  << std::strerror(errno)
                  << "\n";
        return false;
    }

    if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        std::cerr << "Failed to set inherited systemd socket nonblocking: "
                  << std::strerror(errno)
                  << "\n";
        return false;
    }

    systemdListenFd_ = fd;
    systemdSocketNotifier_ = new QSocketNotifier(systemdListenFd_, QSocketNotifier::Read, this);

    connect(systemdSocketNotifier_, &QSocketNotifier::activated,
            this, &Server::onSystemdSocketActivated);

    std::cout << "Using systemd socket activation\n";
    return true;
}

bool Server::listenStandalone()
{
    const std::optional<gid_t> socketGroupId = resolveSocketGroupId();
    if (!socketGroupId) {
        return false;
    }

    if (!prepareSocketDirectory(*socketGroupId)) {
        return false;
    }

    QLocalServer::removeServer(Protocol::ServerName);

    if (!server_.listen(Protocol::ServerName)) {
        std::cerr << "Failed to listen: "
                  << server_.errorString().toStdString() << "\n";
        return false;
    }

    if (!applySocketPermissions(*socketGroupId)) {
        return false;
    }

    std::cout << "Using standalone socket creation fallback\n";
    return true;
}

bool Server::blockDeviceListsEqual(
    const std::vector<BlockDevice>& lhs,
    const std::vector<BlockDevice>& rhs)
{
    if (lhs.size() != rhs.size()) {
        return false;
    }

    auto sorted = [](std::vector<BlockDevice> devices) {
        std::sort(devices.begin(), devices.end(), [](const BlockDevice& a, const BlockDevice& b) {
            return a.deviceId < b.deviceId;
        });

        return devices;
    };

    const std::vector<BlockDevice> aDevices = sorted(lhs);
    const std::vector<BlockDevice> bDevices = sorted(rhs);

    for (std::size_t i = 0; i < aDevices.size(); ++i) {
        const BlockDevice& a = aDevices[i];
        const BlockDevice& b = bDevices[i];

        if (a.deviceId != b.deviceId ||
            a.devNode != b.devNode ||
            a.fsType != b.fsType ||
            a.mountedFsType != b.mountedFsType ||
            a.uuid != b.uuid ||
            a.partuuid != b.partuuid ||
            a.label != b.label ||
            a.diskModel != b.diskModel ||
            a.mounted != b.mounted ||
            a.mountPoints != b.mountPoints ||
            a.primaryMountPoint != b.primaryMountPoint ||
            !mountInfoListsEqual(a.mounts, b.mounts)) {
            return false;
        }
    }

    return true;
}

std::vector<BlockDevice> Server::listKnownDevicesFresh()
{
    if (knownDevicesRefreshTimer_.isActive()) {
        knownDevicesRefreshTimer_.stop();
    }
    refreshKnownDevices();
    return lastKnownDevices_;
}

std::optional<BlockDevice> Server::findKnownDeviceById(const QString& deviceId)
{
    if (deviceId.isEmpty()) {
        return std::nullopt;
    }

    // Refresh via udev/libmount (~3 ms) so mount state is always current
    // before syncfs() or mounted filesystem scans begin.
    if (knownDevicesRefreshTimer_.isActive()) {
        knownDevicesRefreshTimer_.stop();
    }
    refreshKnownDevices();

    for (const BlockDevice& device : lastKnownDevices_) {
        if (device.deviceId == deviceId) {
            return device;
        }
    }

    return std::nullopt;
}

void Server::addClientConnection(QLocalSocket* socket)
{
    std::cout << "Client connected\n";

    auto* connection = new ClientConnection(
        socket,
        [this](const QString& deviceId) {
            return findKnownDeviceById(deviceId);
        },
        [this]() {
            return listKnownDevicesFresh();
        },
        this
    );
    connect(connection, &ClientConnection::disconnected,
            this, &Server::onClientDisconnected);

    connect(connection, &ClientConnection::liveUpdateDevicesChanged,
            this, &Server::updateLiveUpdateWatchers);

    connect(connection, &ClientConnection::scanRequested,
            this, &Server::onScanRequested);

    connect(connection, &ClientConnection::scanCancelRequested,
            this, &Server::onScanCancelRequested);

    clients_.push_back(connection);

    connection->sendReady();
    connection->sendKnownDevices(0, lastKnownDevices_);

    if (liveUpdateManager_) {
        for (const LiveUpdateStatusSnapshot& snapshot : liveUpdateManager_->currentStatusSnapshots()) {
            connection->sendLiveUpdateStatusChanged(
                snapshot.deviceId,
                snapshot.status,
                snapshot.reason
            );
        }
    }
}

void Server::onNewConnection()
{
    stopIdleShutdownTimer();

    while (QLocalSocket* socket = server_.nextPendingConnection()) {
        addClientConnection(socket);
    }
}

void Server::onSystemdSocketActivated()
{
    stopIdleShutdownTimer();

    if (systemdSocketNotifier_) {
        systemdSocketNotifier_->setEnabled(false);
    }

    while (true) {
        const int clientFd = ::accept4(
            systemdListenFd_,
            nullptr,
            nullptr,
            SOCK_NONBLOCK | SOCK_CLOEXEC
        );

        if (clientFd < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                std::cerr << "accept4 failed on systemd socket: "
                          << std::strerror(errno)
                          << "\n";
            }

            break;
        }

        auto* socket = new QLocalSocket(this);

        if (!socket->setSocketDescriptor(
                static_cast<qintptr>(clientFd),
                QLocalSocket::ConnectedState,
                QIODevice::ReadWrite
            )) {
            std::cerr << "Failed to wrap accepted client socket: "
                      << socket->errorString().toStdString()
                      << "\n";

            socket->deleteLater();
            ::close(clientFd);
            continue;
            }

        addClientConnection(socket);
    }

    if (systemdSocketNotifier_) {
        systemdSocketNotifier_->setEnabled(true);
    }
}

void Server::onClientDisconnected(ClientConnection* connection)
{
    clients_.erase(
        std::remove(clients_.begin(), clients_.end(), connection),
        clients_.end());

    pendingScans_.erase(
        std::remove_if(
            pendingScans_.begin(),
            pendingScans_.end(),
            [connection](const PendingScan& pending) {
                return pending.client == connection || !pending.client;
            }
        ),
        pendingScans_.end());

    std::cout << "Client disconnected\n";

    updateLiveUpdateWatchers();
    dispatchPendingScans();
    startIdleShutdownTimerIfIdle();
}

bool Server::canStartScanNow(const ScanJob& job) const
{
    for (const ActiveScan& active : activeScans_) {
        if (!active.job) {
            continue;
        }

        // Never run two concurrent scans on the exact same partition/deviceId.
        if (!job.deviceId.isEmpty() && active.job->deviceId == job.deviceId) {
            return false;
        }

        // Serialize partitions that share the same rotational spinning disk
        // so concurrent seeks do not thrash the drive head.
        if (job.deviceIsRotational &&
            active.job->deviceIsRotational &&
            !job.physicalDiskKey.isEmpty() &&
            active.job->physicalDiskKey == job.physicalDiskKey) {
            return false;
        }
    }

    return true;
}

void Server::onScanRequested(
    ClientConnection* connection,
    std::shared_ptr<ScanJob> job,
    std::shared_ptr<ScanBackpressure> backpressure)
{
    if (shuttingDown_ || !connection || !job) {
        return;
    }

    stopIdleShutdownTimer();

    if (const auto diskInfo = ScannerHelper::physicalDiskInfoForDevNode(job->devNode)) {
        job->physicalDiskKey = diskInfo->diskKey;
        job->deviceIsRotational = diskInfo->isRotational;
    } else {
        job->physicalDiskKey = job->devNode;
        job->deviceIsRotational = false;
    }

    pendingScans_.push_back(PendingScan{
        .client = connection,
        .job = std::move(job),
        .backpressure = std::move(backpressure)
    });

    dispatchPendingScans();
}

void Server::onScanCancelRequested(ClientConnection* connection, quint32 requestId)
{
    if (!connection) {
        return;
    }

    for (auto it = pendingScans_.begin(); it != pendingScans_.end(); ++it) {
        if (it->client == connection && it->job && it->job->requestId == requestId) {
            const QString deviceId = it->job->deviceId;
            pendingScans_.erase(it);
            connection->onScanCancelled(requestId, deviceId);
            startIdleShutdownTimerIfIdle();
            return;
        }
    }
}

void Server::dispatchPendingScans()
{
    if (shuttingDown_) {
        return;
    }

    std::size_t idx = 0;
    while (idx < pendingScans_.size()) {
        PendingScan& pending = pendingScans_[idx];

        if (!pending.client || !pending.job) {
            pendingScans_.erase(pendingScans_.begin() + static_cast<std::ptrdiff_t>(idx));
            continue;
        }

        if (pending.job->cancelled.load(std::memory_order_acquire) ||
            (pending.backpressure && pending.backpressure->closed.load(std::memory_order_acquire))) {
            QPointer<ClientConnection> client = pending.client;
            const quint32 requestId = pending.job->requestId;
            const QString deviceId = pending.job->deviceId;
            pendingScans_.erase(pendingScans_.begin() + static_cast<std::ptrdiff_t>(idx));
            if (client) {
                client->onScanCancelled(requestId, deviceId);
            }
            continue;
        }

        if (activeScans_.size() >= kMaxConcurrentScans) {
            break;
        }

        if (!canStartScanNow(*pending.job)) {
            ++idx;
            continue;
        }

        PendingScan ready = std::move(pending);
        pendingScans_.erase(pendingScans_.begin() + static_cast<std::ptrdiff_t>(idx));
        startScan(std::move(ready));
    }
}

void Server::startScan(PendingScan pending)
{
    if (!pending.client || !pending.job) {
        return;
    }

    const quint64 scanId = nextScanId_++;

    auto* thread = new QThread();
    thread->setObjectName(QStringLiteral("ScannerWorker-%1").arg(scanId));

    auto* worker = new ScannerWorker(pending.backpressure);
    worker->moveToThread(thread);

    connect(thread, &QThread::finished,
            worker, &QObject::deleteLater);

    ClientConnection* client = pending.client.data();

    connect(worker, &ScannerWorker::scanStarted,
            client, &ClientConnection::onScanStarted,
            Qt::QueuedConnection);
    connect(worker, &ScannerWorker::scanProgress,
            client, &ClientConnection::onScanProgress,
            Qt::QueuedConnection);
    connect(worker, &ScannerWorker::scanChunkFrameReady,
            client, &ClientConnection::onScanChunkFrameReady,
            Qt::QueuedConnection);
    connect(worker, &ScannerWorker::scanCompleted,
            client, &ClientConnection::onScanCompleted,
            Qt::QueuedConnection);
    connect(worker, &ScannerWorker::scanCancelled,
            client, &ClientConnection::onScanCancelled,
            Qt::QueuedConnection);
    connect(worker, &ScannerWorker::scanError,
            client, &ClientConnection::onScanError,
            Qt::QueuedConnection);

    connect(thread, &QThread::finished,
            this, [this, scanId]() {
                onActiveScanFinished(scanId);
            },
            Qt::QueuedConnection);

    std::shared_ptr<ScanJob> job = pending.job;

    activeScans_.push_back(ActiveScan{
        .id = scanId,
        .client = pending.client,
        .job = job,
        .backpressure = std::move(pending.backpressure),
        .thread = thread,
        .worker = worker
    });

    thread->start();

    // Dispatch via QueuedConnection after thread->start() so thread->quit()
    // always runs inside QThread::exec() and cannot be lost before exec() enters.
    QMetaObject::invokeMethod(worker, [worker, thread, job]() {
        worker->startScan(job);
        thread->quit();
    }, Qt::QueuedConnection);
}

void Server::onActiveScanFinished(quint64 scanId)
{
    if (shuttingDown_) {
        return;
    }

    for (auto it = activeScans_.begin(); it != activeScans_.end(); ++it) {
        if (it->id == scanId) {
            QThread* thread = it->thread;
            activeScans_.erase(it);
            if (thread) {
                thread->wait();
                thread->deleteLater();
            }
            break;
        }
    }

    dispatchPendingScans();
    startIdleShutdownTimerIfIdle();
}

void Server::startIdleShutdownTimerIfIdle()
{
    if (!clients_.empty() || !activeScans_.empty() || !pendingScans_.empty() ||
        idleShutdownTimer_.isActive()) {
        return;
    }

#ifdef KERYTHING_ENABLE_LOGGING
    std::cout << "No clients connected; daemon will shut down after idle timeout\n";
#endif

    idleShutdownTimer_.start();
}

void Server::stopIdleShutdownTimer()
{
    if (idleShutdownTimer_.isActive()) {
        idleShutdownTimer_.stop();
    }
}

void Server::maybeShutdownAfterIdle()
{
    if (!clients_.empty() || !activeScans_.empty() || !pendingScans_.empty()) {
        return;
    }

#ifdef KERYTHING_ENABLE_LOGGING
    std::cout << "Idle timeout reached; shutting down daemon\n";
#endif

    QCoreApplication::quit();
}

void Server::scheduleKnownDevicesRefresh()
{
    knownDevicesRefreshTimer_.start();
}

void Server::refreshKnownDevices()
{
    const std::vector<BlockDevice> devices = BlockDeviceHelper::listKnownDevices();

    if (blockDeviceListsEqual(lastKnownDevices_, devices)) {
        return;
    }

    lastKnownDevices_ = devices;

    updateLiveUpdateWatchers();

#ifdef KERYTHING_ENABLE_LOGGING
    std::cout << "Known devices changed; broadcasting count="
              << devices.size()
              << "\n";
#endif

    broadcastKnownDevices(devices);
}

void Server::broadcastKnownDevices(const std::vector<BlockDevice>& devices)
{
    if (clients_.empty()) {
        return;
    }

    const QByteArray frame = Protocol::packMessage(
        Protocol::MessageType::KnownDevices,
        0,
        Protocol::makeKnownDevicesPayload(devices)
    );
    if (frame.isEmpty()) {
        return;
    }

    const auto clientsSnapshot = clients_;
    for (ClientConnection* client : clientsSnapshot) {
        if (client) {
            client->sendRawFrame(frame);
        }
    }
}

void Server::broadcastLiveUpdateBatch(
    const QString& deviceId,
    const QString& mountPoint,
    const std::vector<LiveUpdateEvent>& events)
{
    if (events.empty() || clients_.empty()) {
        return;
    }

    QByteArray frame;
    const auto clientsSnapshot = clients_;
    for (ClientConnection* client : clientsSnapshot) {
        if (!client || !client->isSubscribedToLiveUpdates(deviceId)) {
            continue;
        }
        if (frame.isEmpty()) {
            frame = Protocol::packMessage(
                Protocol::MessageType::LiveUpdateBatch,
                0,
                Protocol::makeLiveUpdateBatchPayload(deviceId, mountPoint, events)
            );
            if (frame.isEmpty()) {
                return;
            }
        }
        client->sendRawFrame(frame);
    }
}

void Server::broadcastLiveUpdateStatusChanged(
    const QString& deviceId,
    LiveUpdateStatus status,
    const QString& reason)
{
    if (deviceId.isEmpty() || clients_.empty()) {
        return;
    }

    const QByteArray frame = Protocol::packMessage(
        Protocol::MessageType::LiveUpdateStatusChanged,
        0,
        Protocol::makeLiveUpdateStatusChangedPayload(deviceId, status, reason)
    );
    if (frame.isEmpty()) {
        return;
    }

    const auto clientsSnapshot = clients_;
    for (ClientConnection* client : clientsSnapshot) {
        if (client) {
            client->sendRawFrame(frame);
        }
    }
}

void Server::broadcastLiveUpdateOperationBatch(
    const QString& deviceId,
    const QString& mountPoint,
    const std::vector<LiveUpdateOperation>& operations)
{
    if (operations.empty() || clients_.empty()) {
        return;
    }

    QByteArray frame;
    const auto clientsSnapshot = clients_;
    for (ClientConnection* client : clientsSnapshot) {
        if (!client || !client->isSubscribedToLiveUpdates(deviceId)) {
            continue;
        }
        if (frame.isEmpty()) {
            frame = Protocol::packMessage(
                Protocol::MessageType::LiveUpdateOperationBatch,
                0,
                Protocol::makeLiveUpdateOperationBatchPayload(deviceId, mountPoint, operations)
            );
            if (frame.isEmpty()) {
                return;
            }
        }
        client->sendRawFrame(frame);
    }
}

QSet<QString> Server::requestedLiveUpdateDeviceIds() const
{
    QSet<QString> requested;

    for (const ClientConnection* client : clients_) {
        if (!client) {
            continue;
        }

        for (const QString& deviceId : client->liveUpdateDeviceIds()) {
            if (!deviceId.isEmpty()) {
                requested.insert(deviceId);
            }
        }
    }

    return requested;
}

std::vector<BlockDevice> Server::liveUpdateRequestedKnownDevices() const
{
    const QSet<QString> requested = requestedLiveUpdateDeviceIds();

    std::vector<BlockDevice> devices;
    devices.reserve(lastKnownDevices_.size());

    for (const BlockDevice& device : lastKnownDevices_) {
        if (requested.contains(device.deviceId)) {
            devices.push_back(device);
        }
    }

    return devices;
}

void Server::updateLiveUpdateWatchers()
{
    if (!liveUpdateManager_) {
        return;
    }

    liveUpdateManager_->setKnownDevices(liveUpdateRequestedKnownDevices());
}
