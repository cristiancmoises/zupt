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

        mouseClick(control("compressButton"));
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
