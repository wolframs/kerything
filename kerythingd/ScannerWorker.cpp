// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#include "ScannerWorker.h"

#include "FileRecord.h"
#include "ThrottledProgressReporter.h"

#if defined(__GLIBC__)
#include <malloc.h>
#endif

ScannerWorker::ScannerWorker(
    std::shared_ptr<ScanBackpressure> backpressure,
    QObject* parent
)
    : QObject(parent),
      backpressure_(backpressure ? std::move(backpressure) : std::make_shared<ScanBackpressure>())
{
}

bool ScannerWorker::emitChunkFrame(
    const std::shared_ptr<ScanJob>& jobRef,
    QByteArray frame,
    QString& scanErrorText,
    bool& hadError
) {
    if (!jobRef) {
        return false;
    }

    if (frame.isEmpty()) {
        if (!hadError) {
            scanErrorText = QStringLiteral("scan chunk exceeded maximum protocol frame size");
            hadError = true;
        }
        return false;
    }

    {
        std::unique_lock lock(backpressure_->mutex);
        backpressure_->cv.wait(lock, [&]() {
            if (backpressure_->closed.load(std::memory_order_acquire) ||
                jobRef->cancelled.load(std::memory_order_acquire)) {
                return true;
            }
            const qint64 inFlight = backpressure_->queuedSignalBytes + backpressure_->socketBufferedBytes;
            return inFlight == 0 || inFlight < ScanBackpressure::HighWaterBytes;
        });

        if (backpressure_->closed.load(std::memory_order_acquire) ||
            jobRef->cancelled.load(std::memory_order_acquire)) {
            return false;
        }

        backpressure_->queuedSignalBytes += frame.size();
    }

    Q_EMIT scanChunkFrameReady(jobRef->requestId, frame);

    return !jobRef->cancelled.load(std::memory_order_acquire) &&
           !backpressure_->closed.load(std::memory_order_acquire);
}

void ScannerWorker::startScan(std::shared_ptr<ScanJob> job)
{
    if (!job) {
        return;
    }

    if (job->cancelled.load(std::memory_order_acquire) ||
        backpressure_->closed.load(std::memory_order_acquire)) {
        Q_EMIT scanCancelled(job->requestId, job->deviceId);
        return;
    }

    currentJob_ = std::move(job);

    const quint32 requestId = currentJob_->requestId;
    const std::shared_ptr<ScanJob> jobRef = currentJob_;

    Q_EMIT scanStarted(
        jobRef->requestId,
        jobRef->deviceId,
        jobRef->devNode,
        jobRef->fsType,
        jobRef->label,
        jobRef->mountPoints,
        jobRef->primaryMountPoint
    );

    // Wrap the Qt signal emission in a small throttler so fast scans do not
    // flood the UI with progress updates.
    //
    // The helper keeps the timing policy separate from the actual Qt signal.
    // That makes the scan code easier to read and keeps the throttling logic
    // reusable if we ever want to report progress somewhere else.
    auto progressReporter = ThrottledProgressReporter{
        [this, requestId](Protocol::ScanProgress progress) {
            Q_EMIT scanProgress(requestId, std::move(progress));
        },
        std::chrono::milliseconds(100) // Maximum update rate: 10 times per second.
    };

    QString scanErrorText;
    bool hadError = false;
    const bool ok = ScannerHelper::scanDevice(
        jobRef->devNode,
        jobRef->fsType,
        jobRef->primaryMountPoint,
        jobRef->mountPoints,
        [this, requestId, jobRef, &scanErrorText, &hadError](const std::vector<FileRecord>& fileRecordChunk) -> bool {
            if (jobRef->cancelled.load(std::memory_order_acquire) ||
                backpressure_->closed.load(std::memory_order_acquire)) {
                return false;
            }

            return emitChunkFrame(
                jobRef,
                Protocol::packScanFileRecordChunkFrame(requestId, fileRecordChunk),
                scanErrorText,
                hadError
            );
        },
        [this, requestId, jobRef, &scanErrorText, &hadError](const std::vector<FileRecordNamespace>& namespaceChunk) -> bool {
            if (jobRef->cancelled.load(std::memory_order_acquire) ||
                backpressure_->closed.load(std::memory_order_acquire)) {
                return false;
            }

            return emitChunkFrame(
                jobRef,
                Protocol::packScanFileRecordNamespaceChunkFrame(requestId, namespaceChunk),
                scanErrorText,
                hadError
            );
        },
        [this, requestId, jobRef, &scanErrorText, &hadError](const std::vector<char>& stringPoolChunk) -> bool {
            if (jobRef->cancelled.load(std::memory_order_acquire) ||
                backpressure_->closed.load(std::memory_order_acquire)) {
                return false;
            }

            return emitChunkFrame(
                jobRef,
                Protocol::packScanStringPoolChunkFrame(requestId, stringPoolChunk),
                scanErrorText,
                hadError
            );
        },
        [&scanErrorText, &hadError](const QString& errorText) {
            if (!hadError) {
                scanErrorText = errorText;
                hadError = true;
            }
        },
        [this, jobRef]() -> bool {
            return jobRef->cancelled.load(std::memory_order_acquire) ||
                   backpressure_->closed.load(std::memory_order_acquire);
        },
        [&progressReporter](const Protocol::ScanProgress& progress) {
            // Forward raw progress into the throttler.
            // It will decide whether to emit now or skip this update.
            progressReporter(progress);
        }
    );

    // Error callbacks are diagnostics, not terminal events: decide the outcome
    // only after the scanner returns, so cancellation cannot add a second one.
    if (jobRef->cancelled.load(std::memory_order_acquire) ||
        backpressure_->closed.load(std::memory_order_acquire)) {
        Q_EMIT scanCancelled(requestId, jobRef->deviceId);
    } else if (ok && !hadError) {
        Q_EMIT scanCompleted(requestId, jobRef->deviceId, jobRef->devNode, jobRef->fsType);
    } else {
        Q_EMIT scanError(requestId, scanErrorText.isEmpty()
            ? QStringLiteral("scan failed without an error description") : scanErrorText);
    }

    currentJob_.reset();

#if defined(__GLIBC__)
    ::malloc_trim(0);
#endif
}