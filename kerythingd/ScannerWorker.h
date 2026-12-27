// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#ifndef KERYTHINGD_SCANNERWORKER_H
#define KERYTHINGD_SCANNERWORKER_H

#include "ScannerHelper.h"
#include "ScanJob.h"
#include "FileRecord.h"

#include <QByteArray>
#include <QObject>
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>

struct ScanBackpressure {
    static constexpr qint64 HighWaterBytes = 16LL * 1024 * 1024;
    static constexpr qint64 LowWaterBytes = 8LL * 1024 * 1024;

    std::mutex mutex;
    std::condition_variable cv;
    qint64 queuedSignalBytes = 0;
    qint64 socketBufferedBytes = 0;
    std::atomic_bool closed{false};
};

class ScannerWorker final : public QObject {
    Q_OBJECT

public:
    explicit ScannerWorker(
        std::shared_ptr<ScanBackpressure> backpressure,
        QObject* parent = nullptr
    );

public Q_SLOTS:
    void startScan(std::shared_ptr<ScanJob> job);

Q_SIGNALS:
    void scanStarted(
        quint32 requestId,
        const QString& deviceId,
        const QString& devNode,
        const QString& fsType,
        const QString& label,
        const QStringList& mountPoints,
        const QString& primaryMountPoint
    );
    void scanProgress(quint32 requestId, const Protocol::ScanProgress& progress);
    void scanChunkFrameReady(quint32 requestId, const QByteArray& frame);
    void scanCompleted(quint32 requestId, const QString& deviceId, const QString& devNode, const QString& fsType);
    void scanCancelled(quint32 requestId, const QString& deviceId);
    void scanError(quint32 requestId, const QString& errorText);

private:
    bool emitChunkFrame(const std::shared_ptr<ScanJob>& jobRef, QByteArray frame);
    void emitErrorOnce(quint32 requestId, const QString& errorText);

    std::shared_ptr<ScanBackpressure> backpressure_;
    std::shared_ptr<ScanJob> currentJob_;
    std::atomic_bool errorEmitted_{false};
};

#endif // KERYTHINGD_SCANNERWORKER_H