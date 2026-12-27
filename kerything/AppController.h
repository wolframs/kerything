// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#ifndef KERYTHING_APPCONTROLLER_H
#define KERYTHING_APPCONTROLLER_H

#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <QObject>
#include <QPointer>
#include <QList>
#include <QHash>
#include <QSet>
#include <QStringList>
#include <QThreadPool>
#include <QTimer>
#include <QFutureWatcher>

#include "DaemonClient.h"
#include "DevicePreferenceChange.h"
#include "IndexController.h"
#include "IndexPersistenceManager.h"
#include "IndexSummary.h"
#include "Preferences.h"
#include "PreferencesDialogPage.h"

class QApplication;
class MainWindow;
class PreferencesDialog;
class SingleInstanceServer;
class QAction;
class QMenu;
class QSystemTrayIcon;
class QDialog;
class QLabel;
class QPushButton;

class AppController final : public QObject {
    Q_OBJECT

public:
    explicit AppController(QApplication& app, QObject* parent = nullptr);
    ~AppController() override;

    bool start();
    void openNewWindow(MainWindow* sourceWindow = nullptr);
    void openWindowForLaunchRequest();
    void presentExistingWindow();
    void showPreferencesDialog(PreferencesDialogPage initialPage = PreferencesDialogPage::Devices);
    void refreshIndexes();
    void refreshStaleIndexes();
    void refreshIndex(const QString& deviceId);
    void forgetIndex(const QString& deviceId);
    void deleteSavedIndex(const QString& deviceId);
    void requestRefreshAllWindows();
    void requestSearchHighlightRepaintAllWindows();
    void requestWindowStatusMessage(const QString& message, int timeoutMs);
    [[nodiscard]] bool isDaemonConnected() const noexcept;
    [[nodiscard]] bool isDaemonReady() const noexcept;
    [[nodiscard]] std::vector<SearchFilterPreference> searchFilters() const;
    void addSearchFilter(const SearchFilterPreference& filter);
    [[nodiscard]] bool autoRefreshResultsForLiveUpdates() const;
    void setAutoRefreshResultsForLiveUpdates(bool enabled);
    [[nodiscard]] bool closeToTrayAvailable() const;
    void maybeShowCloseToTrayNoticeForClosingWindow(MainWindow* closingWindow);
    void quitApplication();
    void finishQuitApplication();
    void showSavingBeforeQuitDialog();
    void updateSavingBeforeQuitDialog();
    void quitNowWithoutWaitingForIndexSaves();
    [[nodiscard]] int defaultSortColumn() const;
    [[nodiscard]] Qt::SortOrder defaultSortOrder() const;
    [[nodiscard]] bool sortDateDescendingFirst() const;
    [[nodiscard]] bool sortSizeDescendingFirst() const;
    [[nodiscard]] bool showInFileManagerOnPathDoubleClick() const;
    [[nodiscard]] bool showHighlightedSearchTerms() const;
    [[nodiscard]] bool showFiltersDropdown() const;
    [[nodiscard]] bool showSearchTextInWindowTitles() const;
    [[nodiscard]] bool showPreviewPane() const;
    [[nodiscard]] SearchInteractionPreferences searchInteraction() const;
    [[nodiscard]] bool carryFilterToNewWindows() const;
    [[nodiscard]] bool carrySearchOptionsToNewWindows() const;
    [[nodiscard]] bool carrySearchTextToNewWindows() const;
    [[nodiscard]] bool carryResultSortingToNewWindows() const;
    [[nodiscard]] bool carryWindowSizeAndColumnWidthsToNewWindows() const;
    [[nodiscard]] std::vector<IndexSummary> indexSummaries() const;
    [[nodiscard]] bool hasStaleIndexes() const;
    [[nodiscard]] std::vector<IndexSummary> refreshableIndexSummaries() const;
    void setShowFiltersDropdown(bool enabled);
    void setShowPreviewPane(bool enabled);
    IndexController* indexController() const noexcept;

Q_SIGNALS:
    void searchFiltersChanged();
    void indexesChanged();
    void autoRefreshResultsForLiveUpdatesChanged(bool enabled);
    void showFiltersDropdownChanged(bool enabled);
    void windowTitlePreferenceChanged();
    void showPreviewPaneChanged(bool enabled);
    void searchInteractionChanged();

private Q_SLOTS:
    void onPrimaryRequestedOpenWindow();
    void onPrimaryRequestedCommand(const QString& command);

private:
    void cleanupWindows();
    void trimSortScratchAllWindows();
    void updateOpenPreferencesDialog();
    void schedulePreferencesDialogRefresh();
    [[nodiscard]] bool isBatchOnlyOwnPersistenceFiles(
        const QString& deviceId,
        const std::vector<LiveUpdateOperation>& operations
    );
    void invalidatePersistenceDirCache();
    void setupTrayIcon();
    void updateTrayIcon();
    void showCloseToTrayMessageOnce();
    void hideAllWindowsToTray();
    bool restoreTrayHiddenWindows(bool activateRestoredWindow = true);
    void raisePreferencesDialogSoon();
    void updateTrayActions();
    void cleanupTrayHiddenWindows();
    void maybeQuitAfterLastWindowClosed();
    [[nodiscard]] int trayHiddenWindowCount() const;
    [[nodiscard]] bool hasTrayHiddenWindows() const;
    [[nodiscard]] bool hasOtherVisibleWindows(const MainWindow* closingWindow) const;
    bool requestKnownDevices(quint32* requestIdOut = nullptr);
    void handleKnownDevicesUpdated(quint32 requestId, const std::vector<BlockDevice>& blockDevices);
    [[nodiscard]] std::vector<BlockDevice> devicesNeedingScanAfterKnownDeviceUpdate(
        const std::vector<BlockDevice>& oldDevices,
        const std::vector<BlockDevice>& newDevices
    ) const;
    qsizetype scanEnabledKnownDevices(
        const std::vector<BlockDevice>& blockDevices,
        bool respectRefreshOnStartupPreference
    );
    void applyDevicePreferenceChanges(const QList<DevicePreferenceChange>& changes);
    void cancelActiveScansForDevice(const QString& deviceId, bool removeDeviceIndex);
    void updateIndexedDeviceRuntimeState(const BlockDevice& blockDevice);
    void updateIndexedDeviceRuntimeStates(const std::vector<BlockDevice>& blockDevices);
    [[nodiscard]] std::optional<BlockDevice> knownDeviceById(const QString& deviceId) const;
    [[nodiscard]] bool isKnownDeviceMounted(const QString& deviceId) const;
    [[nodiscard]] bool deviceSupportsLiveUpdates(const QString& deviceId) const;
    void maybeShowFirstRunDevicePicker(const std::vector<BlockDevice>& blockDevices);
    [[nodiscard]] bool validateScanDeviceId(quint32 requestId, const QString& actualDeviceId, const char* eventName) const;
    QString takeTrackedScanDeviceId(quint32 requestId, const QString& fallbackDeviceId = {});
    [[nodiscard]] int liveRefreshIntervalMs() const;
    [[nodiscard]] bool hasLiveRefreshEligibleWindow() const;
    void scheduleLiveUpdateRefresh();
    void scheduleLiveMetadataRefresh();
    void requestLiveMetadataRefreshAllWindows();
    void addLiveUpdateIndexedDevice(const QString& deviceId);
    void removeLiveUpdateIndexedDevice(const QString& deviceId);
    void addReadyLoadedIndexesToLiveUpdates();
    void markIndexLiveUpdatesNotContinuous(const QString& deviceId, IndexStaleReason reason);
    void markLiveUpdateFailure(const QString& deviceId);
    [[nodiscard]] bool liveUpdatesEnabledForDevice(const QString& deviceId) const;
    bool requestScanForDeviceId(const QString& deviceId);
    void syncLiveUpdateDevices();
    void loadSavedIndexes();
    void enqueueAsyncIndexLoad(const QString& deviceId);
    void enqueueAsyncScanFinalization(
        const QString& deviceId,
        bool deviceIdMatches,
        std::unique_ptr<IndexController::DeviceIndex> scannedDevice
    );
    void startNextPendingIndexBuild();
    void onAsyncIndexBuildFinished();
    void maybeSaveIndexForDevice(const QString& deviceId);
    void enqueueAsyncIndexSave(const QString& deviceId);
    void startNextPendingIndexSave();
    void onAsyncIndexSaveFinished();
    [[nodiscard]] bool hasPendingIndexSaves() const noexcept;
    void markIndexDirtyForDevice(const QString& deviceId);
    void scheduleDirtyIndexSave();
    void saveDirtyIndexesNow();

    enum class IndexBuildKind {
        LoadSaved,
        FinalizeScan,
    };

    struct PendingIndexBuild {
        quint64 buildId = 0;
        IndexBuildKind kind = IndexBuildKind::LoadSaved;
        QString deviceId;
        bool deviceIdMatches = true;
        std::unique_ptr<IndexController::DeviceIndex> scannedDevice;
    };

    struct IndexSaveResult {
        QString deviceId;
        bool success = false;
        bool skipped = false;
        QString errorText;
        qsizetype recordCount = 0;
        qsizetype stringPoolBytes = 0;
    };

    struct IndexBuildResult {
        quint64 buildId = 0;
        IndexBuildKind kind = IndexBuildKind::LoadSaved;
        QString deviceId;
        bool deviceIdMatches = true;
        bool success = false;
        QString errorText;
        std::shared_ptr<std::unique_ptr<IndexController::DeviceIndex>> builtIndex;
    };

    struct SnapshotShutdownState {
        std::mutex mutex;
        bool shuttingDown = false;
    };

    QApplication& app_;
    SingleInstanceServer* instanceServer_ = nullptr;
    DaemonClient* daemonClient_ = nullptr;
    IndexController* indexController_ = nullptr;
    IndexPersistenceManager* indexPersistenceManager_ = nullptr;
    Preferences preferences_;

    std::shared_ptr<SnapshotShutdownState> snapshotShutdownState_ =
        std::make_shared<SnapshotShutdownState>();
    std::shared_ptr<std::atomic_bool> backgroundShutdownRequested_ =
        std::make_shared<std::atomic_bool>(false);
    QThreadPool indexBuildPool_;
    QThreadPool indexSavePool_;

    QSet<QString> savingIndexDeviceIds_;
    QStringList pendingIndexSaveDeviceIds_;
    bool indexSaveInFlight_ = false;
    QSet<QString> loadingIndexDeviceIds_;
    QSet<QString> finalizingScanDeviceIds_;
    QSet<quint64> cancelledScanFinalizationBuildIds_;
    QHash<QString, std::vector<LiveUpdateOperation>> bufferedLiveOpsDuringFinalization_;
    QSet<QString> overflowedLiveOpsDuringFinalization_;
    std::deque<PendingIndexBuild> pendingIndexBuilds_;
    bool indexBuildInFlight_ = false;
    quint64 nextIndexBuildId_ = 1;
    quint64 activeIndexBuildId_ = 0;
    IndexBuildKind activeIndexBuildKind_ = IndexBuildKind::LoadSaved;
    QString activeIndexBuildDeviceId_;
    QSet<QString> dirtyIndexDeviceIds_;
    QHash<QFutureWatcher<IndexSaveResult>*, QString> indexSaveDeviceIdsByWatcher_;
    QHash<QFutureWatcher<IndexBuildResult>*, QString> indexBuildDeviceIdsByWatcher_;

    QPointer<QDialog> savingBeforeQuitDialog_;
    QLabel* savingBeforeQuitLabel_ = nullptr;
    QPushButton* savingBeforeQuitNowButton_ = nullptr;
    bool quitAfterPendingIndexSaves_ = false;

    // requestId -> stable deviceId
    QHash<quint32, QString> scanRequestDeviceIds_;

    // stable deviceIds currently queued/scanning
    QSet<QString> activeScanDeviceIds_;

    QSet<quint32> manualRefreshKnownDeviceRequestIds_;
    QSet<QString> liveUpdateIndexedDeviceIds_;

    std::vector<BlockDevice> knownDevices_;
    bool hasReceivedKnownDevices_ = false;

    QPointer<PreferencesDialog> preferencesDialog_;
    QList<QPointer<MainWindow>> windows_;
    QTimer liveUpdateRefreshTimer_;
    QTimer liveMetadataRefreshTimer_;
    QTimer dirtyIndexSaveQuietTimer_;
    QTimer dirtyIndexSaveMaxTimer_;
    QTimer preferencesDialogRefreshTimer_;
    bool liveUpdateRefreshPausedDirty_ = false;

    quint64 persistenceDirDev_ = 0;
    quint64 persistenceDirInode_ = 0;
    quint64 persistenceDirFsNamespace_ = 0;
    QString persistenceDirDeviceId_;
    bool persistenceDirDeviceIdResolved_ = false;

    QSystemTrayIcon* trayIcon_ = nullptr;
    QMenu* trayMenu_ = nullptr;
    QAction* trayShowAction_ = nullptr;
    QAction* trayHideAction_ = nullptr;
    QAction* trayPreferencesAction_ = nullptr;
    QAction* trayQuitAction_ = nullptr;
    QList<QPointer<MainWindow>> trayHiddenWindows_;
    bool quittingExplicitly_ = false;
    bool closeToTrayMessageShown_ = false;
};

#endif // KERYTHING_APPCONTROLLER_H