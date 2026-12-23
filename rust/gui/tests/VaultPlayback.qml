// SPDX-License-Identifier: AGPL-3.0-or-later
// Native playback and documentation captures. Only synthetic media goes here.
import QtQuick
import QtQuick.Controls
import "."

Main {
    id: demo
    width: compactCapture ? 720 : 1230
    height: compactCapture ? 500 : 860
    property var formats: demoFormats.split(",")
    readonly property var videoFormats: ["mp4", "mov", "m4v", "webm", "mkv", "avi", "ogv", "mpeg", "mpg",
                                         "wav", "mp3", "ogg", "oga", "flac", "m4a", "aac", "opus"]
    readonly property var documentFormats: ["txt", "md", "csv", "docx", "xlsx", "pptx", "doc", "xls",
                                            "ppt", "odt", "ods", "odp", "rtf"]
    property int stage: -2
    property int firstFrame: -1
    property bool saving: false
    property bool unlockedOnce: false
    property bool measured: false
    property int videoStep: 0

    function control(parentItem, name) {
        if (parentItem.objectName === name)
            return parentItem;
        // Qt 6.4 cannot iterate a QML list property with for...of.
        const items = parentItem.children;
        for (let i = 0; i < items.length; ++i) {
            const found = control(items[i], name);
            if (found)
                return found;
        }
        return null;
    }

    function isVideo(stage) {
        return videoFormats.indexOf(formats[stage]) >= 0;
    }

    function isDocument(stage) {
        return documentFormats.indexOf(formats[stage]) >= 0;
    }

    function isAnimated(stage) {
        return formats[stage] === "gif" || formats[stage] === "webp";
    }

    function checkPlayback() {
        const root = mediaVault.contentItem;
        const button = control(root, "vaultPlayPause");
        const timeline = control(root, "vaultTimeline");
        const mute = control(root, "vaultMute");
        if (!button || !timeline || !mute)
            return false;
        if (videoStep === 0 && mediaVault.playing && timeline.enabled) {
            button.clicked();
            mute.clicked();
            videoStep = 1;
        } else if (videoStep === 1 && button.text === "Play" && mute.text === "Unmute") {
            timeline.seekTo(timeline.to / 2);
            videoStep = 2;
        } else if (videoStep === 2 && timeline.value >= timeline.to / 2 - 100) {
            mute.clicked();
            button.clicked();
            videoStep = 3;
        }
        return videoStep === 3 && mediaVault.playing && timeline.value > timeline.to / 2 + 150
                && mute.text === "Mute";
    }

    function advance() {
        ++stage;
        videoStep = 0;
        measured = false;
        firstFrame = -1;
        if (stage === formats.length) {
            bench.begin();
            mediaVault.close();
            if (!backend.vaultReady && backend.vaultCount === 0 && !mediaVault.pending
                    && !mediaVault.playing && !mediaVault.imageReady && mediaVault.selected === -1
                    && mediaVault.thumbnailCount() === 0 && backend.mediaFrame() === -1
                    && backend.vaultName(0) === "" && !backend.requestMedia(0, false)
                    && !backend.requestMedia(0, true))
                bench.stamp("lock");
            Qt.quit();
            return;
        }
        if (stage > 0) {
            for (let n = 0; n < backend.vaultCount; ++n) {
                if (backend.vaultName(n).endsWith("." + formats[stage])) {
                    bench.begin();
                    mediaVault.choose(n);
                    return;
                }
            }
            console.error("Missing fixture for " + formats[stage]);
            Qt.quit();
        }
    }

    property bool capturePending: false
    property string captureGeometry: ""
    property int stableFrames: 0
    property bool delayedFrame: false

    // Qt 6.12 refuses to grab items that were created without a QML engine,
    // such as the window root and the popup frame. Fall back to the QML child.
    function grab(item, child, callback) {
        const candidates = [item, child];
        for (let i = 0; i < child.children.length; ++i)
            candidates.push(child.children[i]);
        for (let i = 0; i < candidates.length; ++i) {
            if (candidates[i].grabToImage(callback))
                return;
        }
        console.error("Capture refused at stage " + stage);
        Qt.quit();
    }

    function requestCapture() {
        captureGeometry = "";
        stableFrames = 0;
        delayedFrame = false;
        capturePending = true;
        demo.update();
    }

    function captureCurrent() {
            const lock = demo.control(demo.mediaVault.contentItem, "lockVault");
            const lockPosition = lock.mapToItem(demo.mediaVault.contentItem.parent, 0, 0);
            if (lockPosition.x < 0 || lockPosition.x + lock.width > demo.mediaVault.contentItem.parent.width + 1
                    || lockPosition.y < 0 || lockPosition.y + lock.height > demo.mediaVault.contentItem.parent.height) {
                console.error("Lock button outside viewport at stage " + demo.stage + ": x=" + lockPosition.x
                              + " width=" + lock.width + " viewport=" + demo.mediaVault.contentItem.parent.width);
                Qt.quit();
                return;
            }
            demo.grab(demo.mediaVault.contentItem.parent, demo.mediaVault.contentItem, function(result) {
                const label = demo.formats[demo.stage];
                if (!result.saveToFile(captureDir + "/" + label + ".png")) {
                    console.error("Capture failed for " + label);
                    Qt.quit();
                    return;
                }
                console.log("Captured " + label + " at frame " + demo.mediaVault.frame);
                demo.advance();
                demo.saving = false;
            });
    }

    Connections {
        target: demo
        function onFrameSwapped() {
            if (!demo.capturePending)
                return;
            const lock = demo.control(demo.mediaVault.contentItem, "lockVault");
            const surface = demo.mediaVault.contentItem.parent;
            const point = lock.mapToItem(surface, 0, 0);
            const geometry = [point.x, point.y, lock.width, lock.height,
                              surface.width, surface.height].join(",");
            demo.stableFrames = geometry === demo.captureGeometry ? demo.stableFrames + 1 : 0;
            demo.captureGeometry = geometry;
            if (stressCapture && !demo.delayedFrame) {
                demo.delayedFrame = true;
                Qt.callLater(function() { bench.stall(); demo.update(); });
                return;
            }
            if (demo.stableFrames < 2) {
                demo.update();
                return;
            }
            demo.capturePending = false;
            Qt.callLater(demo.captureCurrent);
        }
    }

    Timer {
        interval: 16
        repeat: true
        running: demo.backendReady
        onTriggered: bench.pulse()
    }

    Timer {
        interval: 40
        repeat: true
        running: true
        onTriggered: {
            if (!demo.backendReady || demo.saving)
                return;
            if (demo.stage === -2) {
                if (demo.backend.executable !== demoCli || demo.backend.versionNumber !== demoVersion) {
                    console.error("Expected the selected CLI and matching GUI version");
                    Qt.quit();
                    return;
                }
                bench.stamp("ready");
                demo.saving = true;
                demo.grab(demo.contentItem.parent, demo.contentItem, function(result) {
                    if (!result.saveToFile(captureDir + "/desktop.png")) {
                        console.error("Desktop capture failed");
                        Qt.quit();
                        return;
                    }
                    demo.saving = false;
                    bench.begin();
                    demo.mediaVault.open();
                    demo.backend.openVault(demoPath, -1, "", "rejected credential");
                    demo.stage = -1;
                });
                return;
            }
            if (demo.stage === -1) {
                if (demo.mediaVault.unlocked || demo.backend.vaultCount !== 0) {
                    console.error("Catalog visible with incorrect password");
                    Qt.quit();
                    return;
                }
                if (!demo.backend.vaultError)
                    return;
                bench.stamp("denied");
                demo.backend.openVault(demoPath, -1, "", "synthetic media");
                demo.advance();
                return;
            }
            if (demo.backend.vaultError || demo.mediaVault.detailError) {
                console.error("Preview failed at stage " + demo.stage);
                Qt.quit();
                return;
            }
            if (demo.mediaVault.unlocked && !demo.unlockedOnce) {
                demo.unlockedOnce = true;
                bench.stamp("unlock");
            }
            if (!demo.mediaVault.unlocked || !demo.mediaVault.thumbnailsDone)
                return;
            if (demo.stage === 0 && demo.mediaVault.thumbnailCount() !== demoThumbnails) {
                console.error("Expected " + demoThumbnails + " image thumbnails");
                Qt.quit();
                return;
            }
            if (demo.stage > 0 && demo.isDocument(demo.stage)) {
                const text = demo.control(demo.mediaVault.contentItem, "vaultText");
                if (!text || text.text.length === 0 || demo.mediaVault.waitingForDetail
                        || demo.mediaVault.pending)
                    return;
            } else if (demo.stage > 0 && !demo.isVideo(demo.stage) && !demo.mediaVault.imageReady) {
                return;
            }
            if (demo.isAnimated(demo.stage)) {
                if (demo.firstFrame < 0) {
                    demo.firstFrame = demo.mediaVault.frame;
                    return;
                }
                if (demo.mediaVault.frame < 0 || demo.mediaVault.frame === demo.firstFrame)
                    return;
            }
            if (!demo.measured && (!demo.isVideo(demo.stage) || demo.mediaVault.playing)) {
                bench.stamp(demo.formats[demo.stage]);
                demo.measured = true;
            }
            if (demo.isVideo(demo.stage) && !demo.checkPlayback())
                return;
            demo.saving = true;
            demo.requestCapture();
        }
    }
}
