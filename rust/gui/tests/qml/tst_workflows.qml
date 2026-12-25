// SPDX-License-Identifier: AGPL-3.0-or-later
import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtTest
import "../../ui" as ZuptUi

TestCase {
    id: tests
    name: "ZuptQmlWorkflows"
    when: appWindow.visible

    QtObject {
        id: fakeBackend
        property bool ready: true
        property bool busy: false
        property bool canFull: true
        property bool canSdk: true
        property bool canBox: true
        property bool vvLevel: true
        property bool selfTest: false
        property string status: "Ready"
        property string version: "5.2.10"
        property string versionNumber: "5.2.10"
        property string executable: "/fixture/zupt"
        property string defaultKdf: "PBKDF2-SHA256"
        property int initialTab: 0
        property var initialSources: []
        property string initialArchive: ""
        property var calls: []
        property int vaultCount: 0
        property bool vaultReady: false
        property string vaultError: ""
        signal vaultMedia(int index, bool thumbnail, bool success)

        function openVault(archive, mode, key, password) {
            record("openVault", [archive, mode, key, password.length]);
            vaultCount = 13;
            vaultReady = true;
        }

        function lockVault() {
            vaultReady = false;
            vaultCount = 0;
            record("lockVault", []);
        }

        property string previewName: ""
        function vaultName(index) { return previewName || "<b>fixture</b>-" + index + ".jpg"; }
        property string previewKind: "jpeg"
        property real previewSize: 18000000
        function vaultKind(index) { return previewKind; }
        function vaultSize(index) { return previewSize; }
        function mediaText() { return "<b>ação</b>\nDocument fixture"; }
        function mediaPages() { return 2; }
        function mediaPage(page) {
            record("mediaPage", [page]);
            return page >= 0 && page < 2;
        }
        function clearMedia(all) {}
        function requestMedia(index, thumb) {
            record("requestMedia", [index, thumb]);
            return true;
        }
        property int frameReadyCount: 0
        property int frameReadyTabs: 0

        signal jobStarted(int slot)
        signal jobLog(int slot, string line)
        signal jobProgress(int slot, int percent)
        signal jobFinished(int slot, int code, string message)
        signal keysPrepared(int slot, string privatePath, string publicPath)
        signal archivePrepared(string archive)

        function record(name, args) {
            var next = calls.slice();
            next.push({
                name: name,
                args: args
            });
            calls = next;
        }

        function startKeys(exportOnly, mode, privatePath, publicPath) {
            var slot = exportOnly ? 1 : 0;
            record("startKeys", [exportOnly, mode, privatePath, publicPath]);
            busy = true;
            jobStarted(slot);
        }

        function startCompress(sources, archive, codec, level, dedup, solid, mode, key, password) {
            record("startCompress", [sources, archive, codec, level, dedup, solid, mode, key, password]);
            busy = true;
            jobStarted(2);
        }

        function startRead(extract, archive, output, mode, key, password) {
            var slot = extract ? 3 : 4;
            record("startRead", [extract, archive, output, mode, key, password]);
            busy = true;
            jobStarted(slot);
        }

        function startInfo(archive) {
            record("startInfo", [archive]);
            busy = true;
            jobStarted(5);
        }

        function startDisk(restore, archive, image, dedup, confirmed, password) {
            var slot = restore ? 7 : 6;
            record("startDisk", [restore, archive, image, dedup, confirmed, password]);
            busy = true;
            jobStarted(slot);
        }

        function localPath(url) {
            return decodeURIComponent(url.toString().substring(7));
        }

        function cancelAll() {
            record("cancelAll", []);
            busy = false;
        }

        function poll() {
        }

        function windowReady(tabCount) {
            frameReadyCount += 1;
            frameReadyTabs = tabCount;
            record("windowReady", [tabCount]);
        }
    }

    ZuptUi.Main {
        id: appWindow
        backend: fakeBackend
    }

    function control(name) {
        var result = findChild(appWindow, name);
        verify(result !== null, "Missing QML object: " + name);
        return result;
    }

    function called(name) {
        for (var i = 0; i < fakeBackend.calls.length; ++i) {
            if (fakeBackend.calls[i].name === name)
                return fakeBackend.calls[i];
        }
        return null;
    }

    function localUrl(path) {
        return Qt.resolvedUrl("file://" + path);
    }

    function initTestCase() {
        verify(appWindow.visible, "main window was not exposed");
        tryCompare(fakeBackend, "frameReadyCount", 1, 5000);
        compare(fakeBackend.frameReadyTabs, 6);
    }

    function init() {
        fakeBackend.calls = [];
        fakeBackend.previewKind = "jpeg";
        fakeBackend.previewSize = 18000000;
        fakeBackend.busy = false;
        appWindow.lastError = "";
        control("mainTabBar").currentIndex = 0;
        control("compressMode").currentIndex = 0;
        control("extractMode").currentIndex = 0;
        for (var slot = 0; slot < 8; ++slot)
            appWindow.clearJob(slot);

        var sources = findChild(appWindow, "sourceListView");
        if (sources)
            sources.model.clear();
    }

    function test_classic_header_and_navigation_fit_the_compact_window() {
        const wordmark = control("brandWordmark");
        tryCompare(wordmark, "status", Image.Ready);
        compare(wordmark.Accessible.name, "ZUPT — Compress & Protect");
        compare(wordmark.sourceClipRect.width, 0);
        compare(wordmark.sourceClipRect.height, 0);
        compare(control("versionLabel").text, "v" + fakeBackend.versionNumber);
        const oldWidth = appWindow.width;
        const oldHeight = appWindow.height;
        try {
            appWindow.width = 720;
            appWindow.height = 500;
            wait(50);
            verify(wordmark.width > 0 && wordmark.height > 0);
            verify(wordmark.paintedWidth > 0 && wordmark.paintedHeight > 0);
            verify(wordmark.x + wordmark.width <= control("versionLabel").x);
            const tabs = control("mainTabBar");
            compare(tabs.count, 6);
            for (let i = 0; i < tabs.count; ++i) {
                const tab = tabs.itemAt(i);
                verify(tab.visible && tab.width >= tab.contentItem.implicitWidth);
            }
            verify(control("statusBar").visible);
        } finally {
            appWindow.width = oldWidth;
            appWindow.height = oldHeight;
        }
    }

    function test_tabs_are_constructed_accessible_and_synchronized() {
        var tabBar = control("mainTabBar");
        var firstTab = control("tabKeys");
        var pages = control("mainPages");
        compare(tabBar.count, 6);
        compare(pages.children.length, tabBar.count);

        compare(firstTab.Accessible.name, "Keys");
        compare(control("tabCompress").Accessible.name, "Compress");
        tabBar.currentIndex = 1;
        compare(tabBar.currentIndex, 1);
        compare(pages.currentIndex, 1);
    }

    function test_native_picker_modes_and_drop_are_non_executing() {
        var fileDialog = control("compressSourceFilesDialog");
        var folderDialog = control("compressSourceFolderDialog");
        compare(fileDialog.fileMode, FileDialog.OpenFiles);
        verify(folderDialog !== null);

        verify(appWindow.acceptDroppedUrls([localUrl("/tmp/one.txt"), localUrl("/tmp/two.txt")]));
        var sources = control("sourceListView");
        compare(sources.count, 2);
        compare(control("mainTabBar").currentIndex, 1);
        compare(fakeBackend.calls.length, 0);

        sources.model.clear();
        verify(appWindow.acceptDroppedUrls([localUrl("/tmp/first.txt"), localUrl("/tmp/later.zupt")]));
        compare(sources.count, 2);
        compare(sources.model.get(0).path, "/tmp/first.txt");
        compare(sources.model.get(1).path, "/tmp/later.zupt");
        compare(control("mainTabBar").currentIndex, 1);

        verify(appWindow.acceptDroppedUrls([localUrl("/tmp/input.zupt"), localUrl("/tmp/ignored.txt")]));
        compare(control("extractArchivePath").text, "/tmp/input.zupt");
        compare(control("mainTabBar").currentIndex, 2);
        compare(fakeBackend.calls.length, 0);
    }

    function test_compress_forwards_exact_fields_and_keeps_password_hidden() {
        appWindow.acceptDroppedUrls([localUrl("/tmp/first.txt"), localUrl("/tmp/second.txt")]);
        control("compressedArchive").text = "/tmp/output.zupt";
        control("compressionCodec").currentIndex = 2;
        control("compressionLevel").value = 4;
        control("dedupEnabled").checked = true;
        control("solidEnabled").checked = true;
        control("compressMode").currentIndex = control("compressMode").indexOfValue(3);
        control("compressPublicKey").text = "/tmp/public.key";
        var password = control("compressPassword");
        password.text = "fixture password";
        compare(password.echoMode, TextInput.Password);

        const button = control("compressButton");
        const scroll = control("compressScroll");
        wait(0);
        const before = button.mapToItem(scroll, 0, 0);
        verify(before.y >= scroll.height, "fixture should require scrolling to Compress");
        const flickable = scroll.contentItem;
        const position = button.mapToItem(flickable.contentItem, 0, 0);
        flickable.contentY = Math.max(0, Math.min(position.y,
                    flickable.contentHeight - flickable.height));
        tryVerify(function() {
            const point = button.mapToItem(scroll, 0, 0);
            return point.y >= 0 && point.y + button.height <= scroll.height;
        });
        mouseClick(button);
        var call = called("startCompress");
        verify(call !== null);
        compare(call.args[0], ["/tmp/first.txt", "/tmp/second.txt"]);
        compare(call.args[1], "/tmp/output.zupt");
        compare(call.args[2], 2);
        compare(call.args[3], 4);
        compare(call.args[4], true);
        compare(call.args[5], true);
        compare(call.args[6], 3);
        compare(call.args[7], "/tmp/public.key");
        compare(call.args[8], "fixture password");

        fakeBackend.keysPrepared(0, "/tmp/default-private.key", "/tmp/default-public.key");
        compare(control("generatedPrivatePath").text, "/tmp/default-private.key");
        compare(control("generatedPublicPath").text, "/tmp/default-public.key");
        fakeBackend.archivePrepared("/tmp/prepared.zupt");
        compare(control("compressedArchive").text, "/tmp/prepared.zupt");

        fakeBackend.jobLog(2, "<b>literal output</b>");
        var log = control("compressLog");
        compare(log.textFormat, TextEdit.PlainText);
        compare(log.text, "<b>literal output</b>");
        verify(!log.text.includes("fixture password"));
        log.select(0, 3);
        fakeBackend.jobLog(2, "next line");
        compare(log.selectedText, "<b>");
        verify(log.text.endsWith("next line"));
    }

    function test_compress_defaults_to_concrete_hybrid_while_extract_auto_detects() {
        compare(control("compressMode").currentValue, 0);
        compare(control("extractMode").currentValue, -1);
        compare(control("compressMode").currentIndex, control("compressMode").indexOfValue(0));
        compare(control("extractMode").currentIndex, control("extractMode").indexOfValue(-1));
    }

    function test_keygen_extract_verify_and_info_dispatch() {
        control("generatedPrivatePath").text = "/tmp/private.key";
        control("generatedPublicPath").text = "/tmp/public.key";
        control("keyMode").currentIndex = 1;
        control("generateKeypairButton").clicked();
        var generated = called("startKeys");
        verify(generated !== null);
        compare(generated.args, [false, 1, "/tmp/private.key", "/tmp/public.key"]);

        fakeBackend.busy = false;
        fakeBackend.jobFinished(0, 0, "done");
        control("exportPrivatePath").text = "/tmp/input-private.key";
        control("exportPublicPath").text = "/tmp/exported-public.key";
        control("exportPublicKeyButton").clicked();
        var exported = fakeBackend.calls[fakeBackend.calls.length - 1];
        compare(exported.name, "startKeys");
        compare(exported.args, [true, 1, "/tmp/input-private.key", "/tmp/exported-public.key"]);

        fakeBackend.calls = [];
        fakeBackend.busy = false;
        control("mainTabBar").currentIndex = 2;
        control("extractArchivePath").text = "/tmp/archive.zupt";
        control("extractOutputPath").text = "/tmp/output";
        control("extractMode").currentIndex = 0;
        control("extractPrivateKey").text = "/tmp/private.key";
        control("extractPassword").text = "extract secret";
        control("extractButton").clicked();
        compare(called("startRead").args, [true, "/tmp/archive.zupt", "/tmp/output", -1, "/tmp/private.key", "extract secret"]);

        fakeBackend.calls = [];
        fakeBackend.busy = false;
        control("mainTabBar").currentIndex = 3;
        control("verifyArchivePath").text = "/tmp/check.zupt";
        control("verifyPrivateKey").text = "/tmp/verify.key";
        control("verifyPassword").text = "verify secret";
        control("verifyButton").clicked();
        compare(called("startRead").args, [false, "/tmp/check.zupt", "", -1, "/tmp/verify.key", "verify secret"]);

        fakeBackend.calls = [];
        fakeBackend.busy = false;
        control("infoArchivePath").text = "/tmp/info.zupt";
        control("showInfoButton").clicked();
        compare(called("startInfo").args, ["/tmp/info.zupt"]);
    }

    function test_vault_lock_button_fits_minimum_window() {
        const oldWidth = appWindow.width;
        const oldHeight = appWindow.height;
        const vault = control("vaultDialog");
        try {
            appWindow.width = 720;
            appWindow.height = 500;
            control("mainTabBar").currentIndex = 2;
            control("extractArchivePath").text = "/tmp/synthetic.zupt";
            control("extractPassword").text = "fixture";
            control("openVaultButton").clicked();
            tryCompare(vault, "opened", true);
            const lock = findChild(vault.contentItem, "lockVault");
            for (const name of ["Coral.gif", "Eclipse.webp",
                    "A very long synthetic filename that must elide without covering the lock button.webp"]) {
                fakeBackend.previewName = name;
                vault.choose(0);
                wait(50);
                const topLeft = lock.mapToItem(vault.contentItem, 0, 0);
                verify(topLeft.x >= 0);
                verify(topLeft.x + lock.width <= vault.contentItem.width + 1,
                       "Lock button extends past the viewport for " + name);
                verify(topLeft.y >= 0 && topLeft.y + lock.height <= vault.contentItem.height);
                verify(lock.width >= lock.implicitWidth);
            }
            mouseClick(lock);
            tryCompare(vault, "visible", false);
            verify(called("lockVault") !== null);
        } finally {
            vault.close();
            fakeBackend.previewName = "";
            appWindow.width = oldWidth;
            appWindow.height = oldHeight;
        }
    }

    function test_vault_minimize_discards_pending_preview_and_allows_a_new_session() {
        control("mainTabBar").currentIndex = 2;
        control("extractArchivePath").text = "/tmp/first.zupt";
        control("extractPrivateKey").text = "/tmp/first.key";
        control("extractPassword").clear();
        control("openVaultButton").clicked();
        const vault = control("vaultDialog");
        const grid = findChild(vault.contentItem, "vaultGrid");
        try {
            tryCompare(grid, "count", 12);
            compare(called("openVault").args, ["/tmp/first.zupt", -1, "/tmp/first.key", 0]);
            vault.choose(1);
            tryCompare(vault, "pending", true);
            vault.choose(2);
            fakeBackend.vaultMedia(1, false, false);
            compare(vault.detailError, "");
            tryCompare(vault, "pending", true);
            appWindow.showMinimized();
            tryCompare(appWindow, "visibility", Window.Minimized);
            tryCompare(vault, "visible", false);
            wait(0); // Deliver the platform's queued minimize event before restoring.
            verify(called("lockVault") !== null);
            compare(grid.count, 0);
            compare(vault.pending, false);
            fakeBackend.vaultMedia(2, false, true);
            compare(findChild(vault.contentItem, "vaultImage").source.toString(), "");
            appWindow.showNormal();
            tryCompare(appWindow, "visibility", Window.Windowed);
            wait(0);
            control("extractArchivePath").text = "/tmp/second.zupt";
            control("extractPrivateKey").text = "/tmp/second.key";
            control("openVaultButton").clicked();
            tryCompare(vault, "opened", true);
            tryCompare(vault, "unlocked", true);
            tryCompare(grid, "count", 12);
            compare(vault.selected, -1);
            compare(vault.detailError, "");
        } finally {
            vault.close();
            appWindow.showNormal();
            control("extractPrivateKey").text = "";
        }
    }

    function test_vault_uses_credentials_without_extracting_and_locks_on_close() {
        control("mainTabBar").currentIndex = 2;
        control("extractArchivePath").text = "/tmp/archive.zupt";
        control("extractPrivateKey").text = "";
        control("extractPassword").text = "fixture";
        control("openVaultButton").clicked();
        const vault = control("vaultDialog");
        tryCompare(vault, "opened", true);
        compare(called("openVault").args, ["/tmp/archive.zupt", -1, "", 7]);
        compare(control("extractPassword").text, "");
        compare(called("startRead"), null);
        const grid = findChild(vault.contentItem, "vaultGrid");
        tryCompare(grid, "count", 12);
        findChild(vault.contentItem, "vaultNext").clicked();
        tryCompare(grid, "count", 1);
        vault.choose(12);
        tryVerify(function() { return called("requestMedia") !== null; });
        compare(called("requestMedia").args, [12, false]);
        fakeBackend.vaultMedia(12, false, false);
        verify(vault.detailError.length > 0);
        findChild(vault.contentItem, "lockVault").clicked();
        tryCompare(vault, "visible", false);
        verify(called("lockVault") !== null);
        compare(grid.count, 0);
        compare(vault.selected, -1);
    }

    function test_vault_text_is_plain_and_cleared_on_close() {
        fakeBackend.previewKind = "text";
        fakeBackend.previewSize = 64;
        const vault = control("vaultDialog");
        fakeBackend.openVault("/tmp/synthetic.zupt", -1, "", "fixture");
        vault.open();
        tryCompare(vault, "opened", true);
        wait(50);
        try {
            vault.choose(0);
            vault.loadNext();
            tryCompare(vault, "pending", true);
            fakeBackend.vaultMedia(0, false, true);
            const text = findChild(vault.contentItem, "vaultText");
            compare(text.text, fakeBackend.mediaText());
            compare(text.textFormat, TextEdit.PlainText);
            verify(text.readOnly);
            vault.choose(1);
            compare(text.text, "");
            fakeBackend.previewSize = 4194305;
            vault.choose(2);
            verify(vault.detailError.indexOf("4 MiB") >= 0);
        } finally {
            vault.close();
        }
        compare(findChild(vault.contentItem, "vaultText").text, "");
    }

    function test_vault_pdf_navigation_checks_bounds_and_clears_on_close() {
        fakeBackend.previewKind = "pdf";
        fakeBackend.previewSize = 1000;
        const vault = control("vaultDialog");
        fakeBackend.openVault("/tmp/synthetic.zupt", -1, "", "fixture");
        vault.open();
        tryCompare(vault, "opened", true);
        wait(50);
        try {
            vault.choose(0);
            vault.loadNext();
            tryCompare(vault, "pending", true);
            fakeBackend.vaultMedia(0, false, true);
            compare(vault.documentPages, 2);
            compare(vault.documentPage, 0);
            const previous = findChild(vault.contentItem, "vaultPdfPrevious");
            const next = findChild(vault.contentItem, "vaultPdfNext");
            verify(!previous.enabled);
            next.clicked();
            compare(vault.documentPage, 1);
            verify(!next.enabled);
            vault.showDocumentPage(2);
            compare(vault.documentPage, 1);
            previous.clicked();
            compare(vault.documentPage, 0);
        } finally {
            vault.close();
        }
        compare(vault.documentPages, 0);
        compare(findChild(vault.contentItem, "vaultImage").source.toString(), "");
    }

    function test_vault_locks_on_escape() {
        control("mainTabBar").currentIndex = 2;
        control("extractArchivePath").text = "/tmp/archive.zupt";
        control("extractPrivateKey").text = "";
        control("extractPassword").text = "fixture";
        control("openVaultButton").clicked();
        const vault = control("vaultDialog");
        const grid = findChild(vault.contentItem, "vaultGrid");
        try {
            tryCompare(vault, "opened", true);
            tryCompare(grid, "count", 12);
            compare(called("lockVault"), null);
            // keyClick() targets the focus window, not necessarily appWindow.
            appWindow.requestActivate();
            tryCompare(appWindow, "active", true);
            tryVerify(function() { return vault.activeFocus; });
            keyClick(Qt.Key_Escape);
            tryCompare(vault, "visible", false);
            verify(called("lockVault") !== null);
            compare(grid.count, 0);
            compare(vault.selected, -1);
        } finally {
            vault.close();
        }
    }

    function test_slot_progress_and_buttons_follow_their_own_job() {
        appWindow.acceptDroppedUrls([localUrl("/tmp/source.bin")]);
        control("compressedArchive").text = "/tmp/out.zupt";
        control("compressButton").clicked();
        verify(!control("compressButton").enabled);
        verify(control("extractButton").enabled);

        fakeBackend.jobProgress(2, 42);
        compare(control("compressProgress").value, 42);
        fakeBackend.busy = false;
        fakeBackend.jobFinished(2, 0, "Complete");
        tryCompare(control("compressButton"), "enabled", true);
        verify(!control("compressProgress").visible);
    }

    function test_restore_defaults_to_cancel_until_explicit_confirmation() {
        control("mainTabBar").currentIndex = 4;
        compare(control("restoreTargetPath").label,
                Qt.platform.os === "windows" ? "Restore image file" : "Restore image file or device");
        compare(control("restoreTargetPath").placeholder,
                Qt.platform.os === "windows" ? "output.img" : "output.img or a device path");
        control("restoreArchivePath").text = "/tmp/restore.zupt";
        control("restoreTargetPath").text = "/tmp/target.img";
        control("restorePassword").text = "restore secret";

        control("startRestoreButton").clicked();
        var dialog = control("restoreConfirmDialog");
        verify(dialog.visible);
        verify(control("confirmRestoreButton").enabled === false);
        verify(control("cancelRestoreButton").focus);
        mouseClick(control("cancelRestoreButton"));
        compare(fakeBackend.calls.length, 0);

        control("startRestoreButton").clicked();
        mouseClick(control("restoreAcknowledgement"));
        verify(control("confirmRestoreButton").enabled);
        mouseClick(control("confirmRestoreButton"));
        var call = called("startDisk");
        verify(call !== null);
        compare(call.args, [true, "/tmp/restore.zupt", "/tmp/target.img", false, true, "restore secret"]);
    }

    function test_close_defaults_to_keep_working() {
        fakeBackend.busy = true;
        appWindow.close();
        var dialog = control("closeConfirmDialog");
        verify(dialog.visible);
        verify(control("keepWorkingButton").focus);
        mouseClick(control("keepWorkingButton"));
        verify(appWindow.visible);
        verify(!fakeBackend.calls.some(function (call) {
            return call.name === "cancelAll";
        }));
    }
}
