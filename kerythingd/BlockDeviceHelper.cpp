#include "BlockDeviceHelper.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <QHash>
#include <QStringList>
#include <sstream>
#include <unordered_map>
#include <vector>

#include <blkid/blkid.h>
#include <libudev.h>
#include <sys/stat.h>

namespace {
struct DeviceFsMetadata {
    QString fsType;
    QString uuid;
    QString label;
};

int hexDigitValue(char ch) noexcept
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
    return -1;
}

// Decodes systemd-udev's \xHH encoded strings (ID_FS_LABEL_ENC).
QString decodeUdevEncodedString(const char* input)
{
    if (!input) {
        return {};
    }

    QByteArray decoded;
    for (const char* p = input; *p != '\0'; ++p) {
        if (p[0] == '\\' && p[1] == 'x' && p[2] != '\0' && p[3] != '\0') {
            const int hi = hexDigitValue(p[2]);
            const int lo = hexDigitValue(p[3]);
            if (hi >= 0 && lo >= 0) {
                decoded.append(static_cast<char>((hi << 4) | lo));
                p += 3;
                continue;
            }
        }
        decoded.append(*p);
    }

    return QString::fromUtf8(decoded);
}

std::optional<DeviceFsMetadata> metadataFromUdev(udev* udevCtx, const std::string& devNode)
{
    if (!udevCtx) {
        return std::nullopt;
    }

    struct stat st {};
    if (::stat(devNode.c_str(), &st) != 0 || !S_ISBLK(st.st_mode)) {
        return std::nullopt;
    }

    std::unique_ptr<udev_device, decltype(&udev_device_unref)> dev(
        udev_device_new_from_devnum(udevCtx, 'b', st.st_rdev),
        &udev_device_unref
    );
    if (!dev) {
        return std::nullopt;
    }

    const char* fsTypeRaw = udev_device_get_property_value(dev.get(), "ID_FS_TYPE");
    if (!fsTypeRaw) {
        return std::nullopt;
    }

    const QString fsType = QString::fromUtf8(fsTypeRaw).trimmed().toLower();
    if (fsType.isEmpty()) {
        return std::nullopt;
    }

    DeviceFsMetadata meta;
    meta.fsType = fsType;

    if (const char* uuidRaw = udev_device_get_property_value(dev.get(), "ID_FS_UUID")) {
        meta.uuid = QString::fromUtf8(uuidRaw).trimmed().toLower();
    }

    if (const char* labelEnc = udev_device_get_property_value(dev.get(), "ID_FS_LABEL_ENC")) {
        meta.label = decodeUdevEncodedString(labelEnc);
    } else if (const char* labelRaw = udev_device_get_property_value(dev.get(), "ID_FS_LABEL")) {
        meta.label = QString::fromUtf8(labelRaw);
    }

    return meta;
}

// Single-probe blkid fallback reading TYPE, UUID, and LABEL in one disk read.
std::optional<DeviceFsMetadata> probeDeviceWithBlkid(const std::string& devNode)
{
    blkid_probe pr = blkid_new_probe_from_filename(devNode.c_str());
    if (!pr) {
        return std::nullopt;
    }

    blkid_probe_enable_superblocks(pr, 1);
    blkid_probe_set_superblocks_flags(
        pr,
        BLKID_SUBLKS_TYPE | BLKID_SUBLKS_UUID | BLKID_SUBLKS_LABEL
    );

    const int rc = blkid_do_safeprobe(pr);
    std::optional<DeviceFsMetadata> out;

    auto lookup = [&](const char* key) -> QString {
        const char* data = nullptr;
        size_t len = 0;
        if (blkid_probe_lookup_value(pr, key, &data, &len) == 0 && data && len > 1) {
            return QString::fromUtf8(data, static_cast<int>(len) - 1);
        }
        return {};
    };

    if (rc == 0) {
        const QString fsType = lookup("TYPE").trimmed().toLower();
        if (!fsType.isEmpty()) {
            DeviceFsMetadata meta;
            meta.fsType = fsType;
            meta.uuid = lookup("UUID").trimmed().toLower();
            meta.label = lookup("LABEL");
            out = std::move(meta);
        }
    }

    blkid_free_probe(pr);
    return out;
}
} // namespace

static std::optional<std::string> mountOptionValue(
    std::string_view options,
    std::string_view key)
{
    std::size_t start = 0;

    while (start <= options.size()) {
        const std::size_t end = options.find(',', start);
        const std::string_view token = end == std::string_view::npos
            ? options.substr(start)
            : options.substr(start, end - start);

        const std::size_t equals = token.find('=');
        if (equals != std::string_view::npos &&
            token.substr(0, equals) == key) {
            return std::string(token.substr(equals + 1));
        }

        if (end == std::string_view::npos) {
            break;
        }

        start = end + 1;
    }

    return std::nullopt;
}

static quint64 parseUnsignedMountOption(
    const std::string& options,
    std::string_view key)
{
    const std::optional<std::string> value = mountOptionValue(options, key);
    if (!value || value->empty()) {
        return 0;
    }

    quint64 parsed = 0;

    for (const char c : *value) {
        if (c < '0' || c > '9') {
            return 0;
        }

        parsed = parsed * 10 + static_cast<quint64>(c - '0');
    }

    return parsed;
}

static QString parseStringMountOption(
    const std::string& options,
    std::string_view key)
{
    const std::optional<std::string> value = mountOptionValue(options, key);
    if (!value) {
        return {};
    }

    return QString::fromStdString(*value);
}

/**
 * Selects the primary mount point from a list of available mount points.
 *
 * The method applies the following selection criteria:
 * 1) Prefers mount points under "/mnt", "/media" or "/run/media". Among these, the shortest path is chosen.
 * 2) If no mount points match the first criteria, the shortest path from the provided list is selected.
 *
 * @param mountPoints A list of mount points as strings.
 * @return A QString representing the selected primary mount point.
 *         Returns an empty QString if the input list is empty.
 */
static QString pickPrimaryMountPoint(const QStringList& mountPoints) {
    if (mountPoints.isEmpty()) return {};

    // 1) Prefer /mnt or /media
    QString best;
    for (const QString& mp : mountPoints) {
        if (mp.startsWith(QStringLiteral("/mnt/")) || mp == QStringLiteral("/mnt")) {
            if (best.isEmpty() || mp.size() < best.size()) best = mp;
        }
        if (mp.startsWith(QStringLiteral("/media/")) || mp == QStringLiteral("/media")) {
            if (best.isEmpty() || mp.size() < best.size()) best = mp;
        }
        if (mp.startsWith(QStringLiteral("/run/media/")) || mp == QStringLiteral("/run/media")) {
            if (best.isEmpty() || mp.size() < best.size()) best = mp;
        }
    }
    if (!best.isEmpty()) return best;

    // 2) Else shortest path
    best = mountPoints.first();
    for (const QString& mp : mountPoints) {
        if (mp.size() < best.size()) best = mp;
    }
    return best;
}

/**
 * Decodes an escaped field from the mount information, replacing
 * any octal escape sequences with their corresponding character values.
 *
 * @param input The input string containing the mount information field to decode.
 *              Octal escape sequences are expected to be in the format \XYZ,
 *              where X, Y, and Z are octal digits (0-7).
 * @return A decoded string in which all valid octal escape sequences are replaced
 *         with their corresponding character representations, and all other
 *         characters are copied as-is.
 */
static std::string decodeMountInfoField(const std::string& input)
{
    std::string out;

    for (std::size_t i = 0; i < input.size(); ++i) {
        if (
            input[i] == '\\' &&
            i + 3 < input.size() &&
            input[i + 1] >= '0' && input[i + 1] <= '7' &&
            input[i + 2] >= '0' && input[i + 2] <= '7' &&
            input[i + 3] >= '0' && input[i + 3] <= '7'
        ) {
            const int value =
                (input[i + 1] - '0') * 64 +
                (input[i + 2] - '0') * 8 +
                (input[i + 3] - '0');

            out.push_back(static_cast<char>(value));
            i += 3;
        } else {
            out.push_back(input[i]);
        }
    }

    return out;
}

struct MountInfoEntry {
    std::string root;
    std::string mountPoint;
    std::string fsType;
    std::string mountSource;
    std::string superOptions;
};

/**
 * Reads and parses the contents of /proc/self/mountinfo to retrieve a list of mounted file systems.
 *
 * This method extracts the mount root, mount point, filesystem type, and mount source from each line of the file.
 * Only entries that conform to the expected format are included in the output.
 *
 * @return A vector of MountInfoEntry structures, where each structure contains the mount root,
 *         mount point, filesystem type, and associated mount source. Returns an empty vector if the file cannot
 *         be read or if no valid entries are found.
 */
static std::vector<MountInfoEntry> readMountInfo() {
    std::ifstream f("/proc/self/mountinfo");
    std::vector<MountInfoEntry> out;
    if (!f) return out;

    std::string line;
    while (std::getline(f, line)) {
        // mountinfo format:
        //  id parent major:minor root mount_point opts ... - fstype mount_source superopts
        //
        // We need root, mount_point, fstype and mount_source.
        const auto sep = line.find(" - ");
        if (sep == std::string::npos) continue;

        const std::string left = line.substr(0, sep);
        const std::string right = line.substr(sep + 3);

        // left: fields separated by spaces; root is field 4, mount_point is field 5.
        std::string id, parent, majmin, root, mountPoint;
        {
            std::istringstream iss(left);
            std::string opts;
            if (!(iss >> id >> parent >> majmin >> root >> mountPoint >> opts)) continue;
        }

        // right: fstype mount_source superopts...
        std::string fstype, mountSource, superOptions;
        {
            std::istringstream iss(right);
            if (!(iss >> fstype >> mountSource >> superOptions)) continue;
        }

        out.push_back({
            decodeMountInfoField(root),
            decodeMountInfoField(mountPoint),
            decodeMountInfoField(fstype),
            decodeMountInfoField(mountSource),
            decodeMountInfoField(superOptions)
        });
    }

    return out;
}

QString trimmedQStringFromFile(const std::filesystem::path& path)
{
    std::ifstream in(path);
    if (!in) {
        return {};
    }

    std::string value;
    std::getline(in, value);

    return QString::fromStdString(value).trimmed();
}

QString diskNameForDevNode(const std::string& devNode)
{
    namespace fs = std::filesystem;

    const fs::path blockName = fs::path(devNode).filename();
    if (blockName.empty()) {
        return {};
    }

    std::error_code ec;
    fs::path sysBlockPath = fs::canonical(fs::path("/sys/class/block") / blockName, ec);
    if (ec) {
        return {};
    }

    /*
     * For partitions, /sys/class/block/<partition>/partition exists and the
     * parent directory is the whole disk.
     *
     * Examples:
     *   /sys/class/block/sda1     -> parent disk sda
     *   /sys/class/block/nvme0n1p1 -> parent disk nvme0n1
     *
     * For whole disks, use the node itself.
     */
    if (fs::exists(sysBlockPath / "partition")) {
        sysBlockPath = sysBlockPath.parent_path();
    }

    return QString::fromStdString(sysBlockPath.filename().string());
}

QString diskModelForDevNode(const std::string& devNode)
{
    const QString diskName = diskNameForDevNode(devNode);
    if (diskName.isEmpty()) {
        return {};
    }

    return trimmedQStringFromFile(
        std::filesystem::path("/sys/class/block") /
        diskName.toStdString() /
        "device/model"
    );
}

std::vector<BlockDevice> BlockDeviceHelper::listKnownDevices()
{
    namespace fs = std::filesystem;

    // Read mountinfo once and pre-canonicalize /dev/* mount sources in O(mounts)
    // instead of calling fs::canonical() O(devices * mounts) times.
    const auto mountInfo = readMountInfo();
    std::unordered_map<std::string, std::string> canonicalSourceCache;
    std::unordered_map<std::string, std::vector<const MountInfoEntry*>> mountsByDevNode;
    canonicalSourceCache.reserve(mountInfo.size());
    mountsByDevNode.reserve(mountInfo.size());

    for (const auto& mi : mountInfo) {
        if (mi.mountSource.rfind("/dev/", 0) != 0) {
            continue;
        }
        if (mi.mountPoint == "/run/kerythingd" ||
            mi.mountPoint.rfind("/run/kerythingd/", 0) == 0) {
            continue;
        }

        auto cacheIt = canonicalSourceCache.find(mi.mountSource);
        if (cacheIt == canonicalSourceCache.end()) {
            std::error_code ec;
            const fs::path srcResolved = fs::canonical(mi.mountSource, ec);
            cacheIt = canonicalSourceCache.emplace(
                mi.mountSource,
                ec ? std::string{} : srcResolved.string()
            ).first;
        }

        if (!cacheIt->second.empty()) {
            mountsByDevNode[cacheIt->second].push_back(&mi);
        }
    }

    std::unique_ptr<udev, decltype(&udev_unref)> udevCtx(udev_new(), &udev_unref);

    struct Candidate {
        QString deviceId;     // what we expose on D-Bus
        std::string devNode;  // canonical /dev path
        QString partuuid;
        QString uuid;
    };

    // Collect candidates keyed by canonical devNode so we de-dup between by-partuuid/by-uuid.
    std::unordered_map<std::string, Candidate> byDevNode;

    auto addSymlinkDir = [&](const fs::path& dir,
                             const QString& idPrefix,
                             bool isPartuuid) {
        if (!fs::exists(dir) || !fs::is_directory(dir)) {
            return;
        }

        for (const auto& entry : fs::directory_iterator(dir)) {
            if (!entry.is_symlink()) {
                continue;
            }

            const std::string name = entry.path().filename().string();

            std::error_code ec;
            const fs::path resolved = fs::canonical(entry.path(), ec);
            if (ec) {
                continue;
            }

            const std::string devNode = resolved.string();

            Candidate c;
            c.deviceId = idPrefix + QString::fromStdString(name);
            c.devNode = devNode;

            if (isPartuuid) {
                c.partuuid = QString::fromStdString(name);
            }
            else {
                c.uuid = QString::fromStdString(name);
            }

            auto it = byDevNode.find(devNode);
            if (it == byDevNode.end()) {
                byDevNode.emplace(devNode, c);
            } else {
                // Prefer partuuid IDs when we have both.
                const bool existingIsPartuuid = it->second.deviceId.startsWith(QStringLiteral("partuuid:"));
                const bool newIsPartuuid = c.deviceId.startsWith(QStringLiteral("partuuid:"));

                if (!existingIsPartuuid && newIsPartuuid) {
                    it->second = c;
                } else {
                    // Merge extra metadata if missing.
                    if (it->second.partuuid.isEmpty() && !c.partuuid.isEmpty()) {
                        it->second.partuuid = c.partuuid;
                    }

                    if (it->second.uuid.isEmpty() && !c.uuid.isEmpty()) {
                        it->second.uuid = c.uuid;
                    }
                }
            }
        }
    };

    // 1) Prefer partuuid (physical partitions).
    addSymlinkDir(fs::path("/dev/disk/by-partuuid"), QStringLiteral("partuuid:"), true);

    // 2) Also accept filesystem UUIDs (covers loop devices with mkfs.*).
    addSymlinkDir(fs::path("/dev/disk/by-uuid"), QStringLiteral("uuid:"), false);

    std::vector<BlockDevice> devicesOut;

    for (const auto& kv : byDevNode) {
        const Candidate& cand = kv.second;
        const std::string& devNode = cand.devNode;

        std::optional<DeviceFsMetadata> meta = metadataFromUdev(udevCtx.get(), devNode);
        if (!meta) {
            meta = probeDeviceWithBlkid(devNode);
        }
        if (!meta || meta->fsType.isEmpty()) {
            continue;
        }

        const QString& fsType = meta->fsType;

        QStringList mountPoints;
        QHash<QString, QString> mountFsTypeByMountPoint;
        std::vector<BlockDeviceMountInfo> mountInfos;

        const auto mountsIt = mountsByDevNode.find(devNode);
        if (mountsIt != mountsByDevNode.end()) {
            for (const MountInfoEntry* miPtr : mountsIt->second) {
                const MountInfoEntry& mi = *miPtr;
                /*
                 * Ignore bind mounts of subdirectories (see comment below for Btrfs subvolumes).
                 */
                const QString mountedFsType = QString::fromStdString(mi.fsType).toLower();
                const QString mountRoot = QString::fromStdString(mi.root);
                const QString subvolPath = parseStringMountOption(mi.superOptions, "subvol");

                const bool isBtrfsMount =
                    fsType == QStringLiteral("btrfs") &&
                    mountedFsType == QStringLiteral("btrfs");

                const bool isBtrfsSubvolumeRootMount =
                    isBtrfsMount &&
                    (
                        mountRoot == QStringLiteral("/") ||
                        (!subvolPath.isEmpty() && mountRoot == subvolPath)
                    );

                if (mi.root != "/" && !isBtrfsSubvolumeRootMount) {
                    continue;
                }

                const QString mountPoint = QString::fromStdString(mi.mountPoint);

                mountPoints << mountPoint;
                mountFsTypeByMountPoint.insert(
                    mountPoint,
                    mountedFsType
                );

                BlockDeviceMountInfo mountInfoEntry;
                mountInfoEntry.mountPoint = mountPoint;
                mountInfoEntry.fsType = mountedFsType;
                mountInfoEntry.root = mountRoot;
                mountInfoEntry.subvolPath = subvolPath;

                if (isBtrfsMount) {
                    mountInfoEntry.btrfsRootId =
                        parseUnsignedMountOption(mi.superOptions, "subvolid");
                }

                mountInfos.push_back(std::move(mountInfoEntry));
            }
        }

        mountPoints.removeDuplicates();
        std::sort(mountPoints.begin(), mountPoints.end());

        std::sort(
            mountInfos.begin(),
            mountInfos.end(),
            [](const BlockDeviceMountInfo& lhs, const BlockDeviceMountInfo& rhs) {
                return lhs.mountPoint < rhs.mountPoint;
            }
        );

        mountInfos.erase(
            std::unique(
                mountInfos.begin(),
                mountInfos.end(),
                [](const BlockDeviceMountInfo& lhs, const BlockDeviceMountInfo& rhs) {
                    return lhs.mountPoint == rhs.mountPoint &&
                           lhs.btrfsRootId == rhs.btrfsRootId;
                }
            ),
            mountInfos.end()
        );

        const QString primaryMountPoint = pickPrimaryMountPoint(mountPoints);

        BlockDevice dev;
        dev.deviceId = cand.deviceId;
        dev.devNode = QString::fromStdString(devNode);
        dev.fsType = fsType;
        dev.mountedFsType = mountFsTypeByMountPoint.value(primaryMountPoint);
        dev.uuid = !meta->uuid.isEmpty() ? meta->uuid : cand.uuid.toLower();
        dev.partuuid = cand.partuuid.toLower();
        dev.label = meta->label;
        dev.diskModel = diskModelForDevNode(devNode);
        dev.mounted = !mountPoints.isEmpty();
        dev.mountPoints = mountPoints;
        dev.primaryMountPoint = primaryMountPoint;
        dev.mounts = std::move(mountInfos);

        devicesOut.push_back(std::move(dev));
    }

    return devicesOut;
}

std::optional<BlockDevice> BlockDeviceHelper::findKnownDeviceById(const QString& deviceId)
{
    if (deviceId.isEmpty()) {
        return std::nullopt;
    }

    const auto devices = listKnownDevices();

    for (const BlockDevice& device : devices) {
        if (device.deviceId == deviceId) {
            return device;
        }
    }

    return std::nullopt;
}
