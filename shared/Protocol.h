// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#ifndef KERYTHING_PROTOCOL_H
#define KERYTHING_PROTOCOL_H

#include <QtCore/QByteArray>
#include <QtCore/QByteArrayView>
#include <QtCore/QDataStream>
#include <QtCore/QtEndian>
#include <QtCore/QString>
#include <QtCore/QStringList>

#include <cstring>
#include <limits>
#include <optional>
#include <tuple>
#include <vector>

#include "BlockDevice.h"
#include "FileRecord.h"
#include "LiveUpdateEvent.h"

namespace Protocol {

static constexpr quint32 Magic = 0x4B455259; // 'KERY'
static constexpr quint16 Version = 3;
static constexpr int HeaderSize = 16;
static constexpr quint32 MaxPayloadSize = 64u * 1024u * 1024u;
static const QString ServerName = "/run/kerythingd/kerythingd.sock";

static_assert(HeaderSize == 16);

enum class FrameParseStatus : quint8 {
    Ok,
    Incomplete,
    InvalidMagic,
    UnsupportedVersion,
    PayloadTooLarge
};

enum class MessageType : quint16 {
    Ready = 1,
    ScanDevice = 2,
    CancelRequest = 3,
    ScanStarted = 4,
    ScanProgress = 5,
    ScanIndexResultFileRecordChunk = 6,
    ScanIndexResultStringPoolChunk = 7,
    ScanCompleted = 8,
    ScanCancelled = 9,
    ListKnownDevices = 10,
    KnownDevices = 11,
    LiveUpdateBatch = 12,
    LiveUpdateStatusChanged = 13,
    LiveUpdateOperationBatch = 14,
    SetLiveUpdateDevices = 15,
    ScanIndexResultFileRecordNamespaceChunk = 16,
    Error = 99
};

struct MessageHeader {
    quint32 magic = Magic;
    quint16 version = Version;
    quint16 type = 0;
    quint32 requestId = 0;
    quint32 payloadSize = 0;
};

struct MessageFrame {
    MessageHeader header;
    QByteArray payload;
};

enum ScanIndexResultChunkType : quint8 {
    FileRecord = 1,
    StringPool = 2
};

static constexpr qsizetype ScanFileRecordWireSize =
    sizeof(quint64) + // fsIndex
    sizeof(quint64) + // parentFsIndex
    sizeof(quint32) + // parentRecordIdx
    sizeof(quint64) + // size
    sizeof(quint64) + // modificationTime
    sizeof(quint32) + // nameOffset
    sizeof(quint16) + // nameLen
    sizeof(quint8);   // flags

static constexpr qsizetype ScanFileRecordNamespaceWireSize =
    sizeof(quint64) + // fsNamespace
    sizeof(quint64);  // parentFsNamespace

static_assert(ScanFileRecordWireSize == 43);
static_assert(ScanFileRecordNamespaceWireSize == 16);

struct ScanProgress {
    QString phase;
    QString unit;
    quint64 processed = 0;
    quint64 total = 0;

    [[nodiscard]] bool hasKnownTotal() const noexcept
    {
        return total > 0;
    }
};

inline void writeHeader(
    uchar* dst,
    MessageType type,
    quint32 requestId,
    quint32 payloadSize
) noexcept {
    qToBigEndian<quint32>(Magic, dst + 0);
    qToBigEndian<quint16>(Version, dst + 4);
    qToBigEndian<quint16>(static_cast<quint16>(type), dst + 6);
    qToBigEndian<quint32>(requestId, dst + 8);
    qToBigEndian<quint32>(payloadSize, dst + 12);
}

inline void readHeader(const uchar* src, MessageHeader& header) noexcept
{
    header.magic = qFromBigEndian<quint32>(src + 0);
    header.version = qFromBigEndian<quint16>(src + 4);
    header.type = qFromBigEndian<quint16>(src + 6);
    header.requestId = qFromBigEndian<quint32>(src + 8);
    header.payloadSize = qFromBigEndian<quint32>(src + 12);
}

inline QByteArray packMessage(MessageType type, quint32 requestId, QByteArrayView payload)
{
    if (payload.size() < 0 || static_cast<quint64>(payload.size()) > MaxPayloadSize) {
        return {};
    }

    QByteArray out(HeaderSize + payload.size(), Qt::Uninitialized);
    writeHeader(
        reinterpret_cast<uchar*>(out.data()),
        type,
        requestId,
        static_cast<quint32>(payload.size())
    );

    if (!payload.isEmpty()) {
        std::memcpy(
            out.data() + HeaderSize,
            payload.data(),
            static_cast<std::size_t>(payload.size())
        );
    }

    return out;
}

inline QByteArray packScanFileRecordChunkFrame(
    quint32 requestId,
    const std::vector<::FileRecord>& records
) {
    if (records.size() > static_cast<std::size_t>(std::numeric_limits<quint32>::max())) {
        return {};
    }

    const quint64 payloadSize64 =
        static_cast<quint64>(sizeof(quint32)) +
        static_cast<quint64>(records.size()) * static_cast<quint64>(ScanFileRecordWireSize);

    if (payloadSize64 > MaxPayloadSize) {
        return {};
    }

    const qsizetype payloadSize = static_cast<qsizetype>(payloadSize64);
    QByteArray frame(HeaderSize + payloadSize, Qt::Uninitialized);
    uchar* dst = reinterpret_cast<uchar*>(frame.data());

    writeHeader(dst, MessageType::ScanIndexResultFileRecordChunk, requestId, static_cast<quint32>(payloadSize));
    dst += HeaderSize;

    qToBigEndian<quint32>(static_cast<quint32>(records.size()), dst);
    dst += sizeof(quint32);

    for (const ::FileRecord& rec : records) {
        qToBigEndian<quint64>(rec.fsIndex, dst + 0);
        qToBigEndian<quint64>(rec.parentFsIndex, dst + 8);
        qToBigEndian<quint32>(rec.parentRecordIdx, dst + 16);
        qToBigEndian<quint64>(rec.size, dst + 20);
        qToBigEndian<quint64>(rec.modificationTime, dst + 28);
        qToBigEndian<quint32>(rec.nameOffset, dst + 36);
        qToBigEndian<quint16>(rec.nameLen, dst + 40);
        dst[42] = rec.flags;
        dst += ScanFileRecordWireSize;
    }

    return frame;
}

inline QByteArray packScanFileRecordNamespaceChunkFrame(
    quint32 requestId,
    const std::vector<FileRecordNamespace>& namespaces
) {
    if (namespaces.size() > static_cast<std::size_t>(std::numeric_limits<quint32>::max())) {
        return {};
    }

    const quint64 payloadSize64 =
        static_cast<quint64>(sizeof(quint32)) +
        static_cast<quint64>(namespaces.size()) * static_cast<quint64>(ScanFileRecordNamespaceWireSize);

    if (payloadSize64 > MaxPayloadSize) {
        return {};
    }

    const qsizetype payloadSize = static_cast<qsizetype>(payloadSize64);
    QByteArray frame(HeaderSize + payloadSize, Qt::Uninitialized);
    uchar* dst = reinterpret_cast<uchar*>(frame.data());

    writeHeader(
        dst,
        MessageType::ScanIndexResultFileRecordNamespaceChunk,
        requestId,
        static_cast<quint32>(payloadSize)
    );
    dst += HeaderSize;

    qToBigEndian<quint32>(static_cast<quint32>(namespaces.size()), dst);
    dst += sizeof(quint32);

    for (const FileRecordNamespace& entry : namespaces) {
        qToBigEndian<quint64>(entry.fsNamespace, dst + 0);
        qToBigEndian<quint64>(entry.parentFsNamespace, dst + 8);
        dst += ScanFileRecordNamespaceWireSize;
    }

    return frame;
}

inline QByteArray packScanStringPoolChunkFrame(
    quint32 requestId,
    const std::vector<char>& stringPoolChunk
) {
    if (stringPoolChunk.size() > MaxPayloadSize) {
        return {};
    }

    const qsizetype payloadSize = static_cast<qsizetype>(stringPoolChunk.size());
    QByteArray frame(HeaderSize + payloadSize, Qt::Uninitialized);
    writeHeader(
        reinterpret_cast<uchar*>(frame.data()),
        MessageType::ScanIndexResultStringPoolChunk,
        requestId,
        static_cast<quint32>(payloadSize)
    );

    if (payloadSize > 0) {
        std::memcpy(
            frame.data() + HeaderSize,
            stringPoolChunk.data(),
            stringPoolChunk.size()
        );
    }

    return frame;
}

inline bool unpackScanFileRecordChunkPayload(
    QByteArrayView payload,
    std::vector<::FileRecord>& out,
    QString* errorReason = nullptr
) {
    static constexpr qsizetype CountFieldSize = sizeof(quint32);

    if (payload.size() < CountFieldSize) {
        if (errorReason) {
            *errorReason = QStringLiteral("malformed FileRecord chunk header");
        }
        return false;
    }

    const uchar* src = reinterpret_cast<const uchar*>(payload.data());
    const quint32 count = qFromBigEndian<quint32>(src);
    src += CountFieldSize;

    const quint64 expectedPayloadSize =
        static_cast<quint64>(CountFieldSize) +
        static_cast<quint64>(count) * static_cast<quint64>(ScanFileRecordWireSize);

    if (expectedPayloadSize != static_cast<quint64>(payload.size())) {
        if (errorReason) {
            *errorReason = QStringLiteral("invalid FileRecord chunk size");
        }
        return false;
    }

    out.resize(count);
    for (quint32 i = 0; i < count; ++i) {
        ::FileRecord& rec = out[i];
        rec.fsIndex = qFromBigEndian<quint64>(src + 0);
        rec.parentFsIndex = qFromBigEndian<quint64>(src + 8);
        rec.parentRecordIdx = qFromBigEndian<quint32>(src + 16);
        rec.size = qFromBigEndian<quint64>(src + 20);
        rec.modificationTime = qFromBigEndian<quint64>(src + 28);
        rec.nameOffset = qFromBigEndian<quint32>(src + 36);
        rec.nameLen = qFromBigEndian<quint16>(src + 40);
        rec.flags = src[42];
        src += ScanFileRecordWireSize;
    }

    return true;
}

inline bool unpackScanFileRecordNamespaceChunkPayload(
    QByteArrayView payload,
    std::vector<FileRecordNamespace>& out,
    QString* errorReason = nullptr
) {
    static constexpr qsizetype CountFieldSize = sizeof(quint32);

    if (payload.size() < CountFieldSize) {
        if (errorReason) {
            *errorReason = QStringLiteral("malformed FileRecordNamespace chunk header");
        }
        return false;
    }

    const uchar* src = reinterpret_cast<const uchar*>(payload.data());
    const quint32 count = qFromBigEndian<quint32>(src);
    src += CountFieldSize;

    const quint64 expectedPayloadSize =
        static_cast<quint64>(CountFieldSize) +
        static_cast<quint64>(count) * static_cast<quint64>(ScanFileRecordNamespaceWireSize);

    if (expectedPayloadSize != static_cast<quint64>(payload.size())) {
        if (errorReason) {
            *errorReason = QStringLiteral("invalid FileRecordNamespace chunk size");
        }
        return false;
    }

    out.resize(count);
    for (quint32 i = 0; i < count; ++i) {
        FileRecordNamespace& entry = out[i];
        entry.fsNamespace = qFromBigEndian<quint64>(src + 0);
        entry.parentFsNamespace = qFromBigEndian<quint64>(src + 8);
        src += ScanFileRecordNamespaceWireSize;
    }

    return true;
}

inline FrameParseStatus tryParseFrameAt(
    const QByteArray& buffer,
    qsizetype& readOffset,
    MessageFrame& frame
) {
    if (readOffset < 0 || readOffset > buffer.size()) {
        return FrameParseStatus::InvalidMagic;
    }

    const qsizetype available = buffer.size() - readOffset;
    if (available < HeaderSize) {
        return FrameParseStatus::Incomplete;
    }

    MessageHeader header{};
    const uchar* base = reinterpret_cast<const uchar*>(buffer.constData() + readOffset);
    readHeader(base, header);

    if (header.magic != Magic) {
        return FrameParseStatus::InvalidMagic;
    }

    if (header.version != Version) {
        return FrameParseStatus::UnsupportedVersion;
    }

    if (header.payloadSize > MaxPayloadSize) {
        return FrameParseStatus::PayloadTooLarge;
    }

    const quint64 totalSize64 =
        static_cast<quint64>(HeaderSize) + static_cast<quint64>(header.payloadSize);
    if (totalSize64 > static_cast<quint64>(std::numeric_limits<qsizetype>::max())) {
        return FrameParseStatus::PayloadTooLarge;
    }

    if (static_cast<quint64>(available) < totalSize64) {
        return FrameParseStatus::Incomplete;
    }

    frame.header = header;
    const qsizetype payloadSize = static_cast<qsizetype>(header.payloadSize);
    frame.payload.resize(payloadSize);
    if (payloadSize > 0) {
        std::memcpy(
            frame.payload.data(),
            buffer.constData() + readOffset + HeaderSize,
            static_cast<std::size_t>(payloadSize)
        );
    }

    readOffset += static_cast<qsizetype>(totalSize64);
    return FrameParseStatus::Ok;
}

inline bool tryParseFrame(QByteArray& buffer, MessageFrame& frame)
{
    qsizetype offset = 0;
    if (tryParseFrameAt(buffer, offset, frame) != FrameParseStatus::Ok) {
        return false;
    }

    buffer.remove(0, offset);
    return true;
}

inline QByteArray makeKnownDevicesPayload(const std::vector<BlockDevice>& devices)
{
    QByteArray payload;
    QDataStream out(&payload, QIODeviceBase::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);

    out << static_cast<quint32>(devices.size());

    for (const BlockDevice& device : devices) {
        out << device.deviceId
            << device.devNode
            << device.fsType
            << device.mountedFsType
            << device.uuid
            << device.partuuid
            << device.label
            << device.diskModel
            << device.mounted
            << device.mountPoints
            << device.primaryMountPoint
            << static_cast<quint32>(device.mounts.size());

        for (const BlockDeviceMountInfo& mount : device.mounts) {
            out << mount.mountPoint
                << mount.fsType
                << mount.root
                << mount.subvolPath
                << mount.btrfsRootId;
        }
    }

    return payload;
}

inline std::optional<std::vector<BlockDevice>> parseKnownDevicesPayload(const QByteArray& payload)
{
    QDataStream in(payload);
    in.setByteOrder(QDataStream::BigEndian);
    in.setVersion(QDataStream::Qt_6_0);

    quint32 count = 0;
    in >> count;

    if (in.status() != QDataStream::Ok) {
        return std::nullopt;
    }

    std::vector<BlockDevice> devices;
    devices.reserve(count);

    for (quint32 i = 0; i < count; ++i) {
        BlockDevice device;
        quint32 mountInfoCount = 0;

        in >> device.deviceId
           >> device.devNode
           >> device.fsType
           >> device.mountedFsType
           >> device.uuid
           >> device.partuuid
           >> device.label
           >> device.diskModel
           >> device.mounted
           >> device.mountPoints
           >> device.primaryMountPoint
           >> mountInfoCount;

        if (in.status() != QDataStream::Ok) {
            return std::nullopt;
        }

        device.mounts.reserve(mountInfoCount);

        for (quint32 mountInfoIndex = 0; mountInfoIndex < mountInfoCount; ++mountInfoIndex) {
            BlockDeviceMountInfo mount;

            in >> mount.mountPoint
               >> mount.fsType
               >> mount.root
               >> mount.subvolPath
               >> mount.btrfsRootId;

            if (in.status() != QDataStream::Ok) {
                return std::nullopt;
            }

            device.mounts.push_back(std::move(mount));
        }

        devices.emplace_back(std::move(device));
    }

    return devices;
}

inline QByteArray makeScanDevicePayload(const QString& deviceId)
{
    QByteArray payload;
    QDataStream out(&payload, QIODeviceBase::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);
    out << deviceId;
    return payload;
}

inline QByteArray makeSetLiveUpdateDevicesPayload(const QStringList& deviceIds)
{
    QByteArray payload;
    QDataStream out(&payload, QIODeviceBase::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);

    out << deviceIds;
    return payload;
}

inline std::optional<QStringList> parseSetLiveUpdateDevicesPayload(const QByteArray& payload)
{
    QDataStream in(payload);
    in.setByteOrder(QDataStream::BigEndian);
    in.setVersion(QDataStream::Qt_6_0);

    QStringList deviceIds;
    in >> deviceIds;

    if (in.status() != QDataStream::Ok) {
        return std::nullopt;
    }

    deviceIds.removeDuplicates();
    deviceIds.removeAll(QString{});

    return deviceIds;
}

inline QByteArray makeLiveUpdateBatchPayload(
    const QString& deviceId,
    const QString& mountPoint,
    const std::vector<LiveUpdateEvent>& events)
{
    QByteArray payload;
    QDataStream out(&payload, QIODeviceBase::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);

    out << deviceId
        << mountPoint
        << static_cast<quint32>(events.size());

    for (const LiveUpdateEvent& event : events) {
        out << event.mask
            << static_cast<quint32>(event.infos.size());

        for (const LiveUpdateEventInfo& info : event.infos) {
            out << info.infoType
                << info.fsid
                << info.handle
                << info.handleType
                << info.name;
        }
    }

    return payload;
}

inline std::optional<std::tuple<QString, QString, std::vector<LiveUpdateEvent>>>
parseLiveUpdateBatchPayload(const QByteArray& payload)
{
    QDataStream in(payload);
    in.setByteOrder(QDataStream::BigEndian);
    in.setVersion(QDataStream::Qt_6_0);

    QString deviceId;
    QString mountPoint;
    quint32 eventCount = 0;

    in >> deviceId
       >> mountPoint
       >> eventCount;

    if (in.status() != QDataStream::Ok) {
        return std::nullopt;
    }

    std::vector<LiveUpdateEvent> events;
    events.reserve(eventCount);

    for (quint32 i = 0; i < eventCount; ++i) {
        LiveUpdateEvent event;
        quint32 infoCount = 0;

        in >> event.mask
           >> infoCount;

        if (in.status() != QDataStream::Ok) {
            return std::nullopt;
        }

        event.infos.reserve(infoCount);

        for (quint32 j = 0; j < infoCount; ++j) {
            LiveUpdateEventInfo info;

            in >> info.infoType
               >> info.fsid
               >> info.handle
               >> info.handleType
               >> info.name;

            if (in.status() != QDataStream::Ok) {
                return std::nullopt;
            }

            event.infos.push_back(std::move(info));
        }

        events.push_back(std::move(event));
    }

    return std::make_tuple(std::move(deviceId), std::move(mountPoint), std::move(events));
}

inline QByteArray makeLiveUpdateStatusChangedPayload(
    const QString& deviceId,
    LiveUpdateStatus status,
    const QString& reason)
{
    QByteArray payload;
    QDataStream out(&payload, QIODeviceBase::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);

    out << deviceId
        << static_cast<quint8>(status)
        << reason;

    return payload;
}

inline std::optional<std::tuple<QString, LiveUpdateStatus, QString>>
parseLiveUpdateStatusChangedPayload(const QByteArray& payload)
{
    QDataStream in(payload);
    in.setByteOrder(QDataStream::BigEndian);
    in.setVersion(QDataStream::Qt_6_0);

    QString deviceId;
    quint8 rawStatus = 0;
    QString reason;

    in >> deviceId
       >> rawStatus
       >> reason;

    if (in.status() != QDataStream::Ok) {
        return std::nullopt;
    }

    if (rawStatus > static_cast<quint8>(LiveUpdateStatus::StaleNeedsRescan)) {
        return std::nullopt;
    }

    return std::make_tuple(
        std::move(deviceId),
        static_cast<LiveUpdateStatus>(rawStatus),
        std::move(reason)
    );
}

inline QByteArray makeLiveUpdateOperationBatchPayload(
    const QString& deviceId,
    const QString& mountPoint,
    const std::vector<LiveUpdateOperation>& operations)
{
    QByteArray payload;
    QDataStream out(&payload, QIODeviceBase::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);

    out << deviceId
        << mountPoint
        << static_cast<quint32>(operations.size());

    for (const LiveUpdateOperation& operation : operations) {
        out << static_cast<quint8>(operation.kind)
            << operation.fsNamespace
            << operation.parentFsNamespace
            << operation.inode
            << operation.parentInode
            << operation.name
            << operation.size
            << operation.modificationTime
            << operation.isDirectory
            << operation.isSymlink
            << operation.reason;
    }

    return payload;
}

inline std::optional<std::tuple<QString, QString, std::vector<LiveUpdateOperation>>>
parseLiveUpdateOperationBatchPayload(const QByteArray& payload)
{
    QDataStream in(payload);
    in.setByteOrder(QDataStream::BigEndian);
    in.setVersion(QDataStream::Qt_6_0);

    QString deviceId;
    QString mountPoint;
    quint32 operationCount = 0;

    in >> deviceId
       >> mountPoint
       >> operationCount;

    if (in.status() != QDataStream::Ok) {
        return std::nullopt;
    }

    std::vector<LiveUpdateOperation> operations;
    operations.reserve(operationCount);

    for (quint32 i = 0; i < operationCount; ++i) {
        LiveUpdateOperation operation;
        quint8 rawKind = 0;

        in >> rawKind
           >> operation.fsNamespace
           >> operation.parentFsNamespace
           >> operation.inode
           >> operation.parentInode
           >> operation.name
           >> operation.size
           >> operation.modificationTime
           >> operation.isDirectory
           >> operation.isSymlink
           >> operation.reason;

        if (in.status() != QDataStream::Ok) {
            return std::nullopt;
        }

        if (rawKind > static_cast<quint8>(LiveUpdateOperationKind::NeedsRescan)) {
            return std::nullopt;
        }

        operation.kind = static_cast<LiveUpdateOperationKind>(rawKind);
        operations.push_back(std::move(operation));
    }

    return std::make_tuple(
        std::move(deviceId),
        std::move(mountPoint),
        std::move(operations)
    );
}

inline QByteArray makeScanProgressPayload(const ScanProgress& progress)
{
    QByteArray payload;
    QDataStream out(&payload, QIODeviceBase::WriteOnly);
    out.setByteOrder(QDataStream::BigEndian);
    out.setVersion(QDataStream::Qt_6_0);

    out << progress.phase
        << progress.unit
        << progress.processed
        << progress.total;

    return payload;
}

inline std::optional<ScanProgress> parseScanProgressPayload(const QByteArray& payload)
{
    QDataStream in(payload);
    in.setByteOrder(QDataStream::BigEndian);
    in.setVersion(QDataStream::Qt_6_0);

    ScanProgress progress;
    in >> progress.phase
       >> progress.unit
       >> progress.processed
       >> progress.total;

    if (in.status() != QDataStream::Ok) {
        return std::nullopt;
    }

    return progress;
}

} // namespace Protocol

#endif //KERYTHING_PROTOCOL_H
