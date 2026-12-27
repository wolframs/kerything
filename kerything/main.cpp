// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026  Reikooters <https://github.com/Reikooters>

#include <algorithm>
#include <thread>
#include <tbb/global_control.h>

#include <QApplication>
#include <QIcon>

#include "AppController.h"
#include "Version.h"

int main(int argc, char* argv[]) {
    // Cap oneTBB's global worker arena to avoid spinning up dozens of threads
    // (and per-thread allocator arenas) for memory-bandwidth-bound sorts/builds.
    const std::size_t maxTbbThreads = std::clamp<std::size_t>(
        std::max(1u, std::thread::hardware_concurrency()),
        1,
        8
    );
    const tbb::global_control tbbParallelismLimit(
        tbb::global_control::max_allowed_parallelism,
        maxTbbThreads
    );

    // Qt application object: required for widgets, event processing, and app-wide state.
    QApplication app(argc, argv);

    // Basic metadata used by Qt features such as settings and platform integration.
    QApplication::setApplicationName(QStringLiteral("kerything"));
    QApplication::setOrganizationName(QStringLiteral("Reikooters"));
    QApplication::setApplicationVersion(KerythingVersion::Version);

    // This must match the .desktop filename exactly
    QApplication::setDesktopFileName(QStringLiteral("net.reikooters.kerything"));

    // Set window icon
    QApplication::setWindowIcon(QIcon::fromTheme(QStringLiteral("kerything")));

    // Central coordinator for startup, windows, and single-instance handling.
    AppController controller(app);

    // If this process is not the primary instance and successfully notified the
    // already-running instance, it should exit immediately.
    if (!controller.start()) {
        return 0;
    }

    // Start Qt's event loop. This keeps the application alive until it quits.
    return app.exec();
}