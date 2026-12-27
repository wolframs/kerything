// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#ifndef KERYTHINGD_SCANJOB_H
#define KERYTHINGD_SCANJOB_H

#include <atomic>
#include <QString>
#include <QStringList>

struct ScanJob {
    quint32 requestId = 0;
    QString deviceId;
    QString devNode;
    QString fsType;
    QString label;
    QStringList mountPoints;
    QString primaryMountPoint;
    QString physicalDiskKey;
    bool deviceIsRotational = false;
    std::atomic_bool cancelled{false};
};

#endif // KERYTHINGD_SCANJOB_H