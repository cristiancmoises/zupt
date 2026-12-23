// SPDX-License-Identifier: AGPL-3.0-or-later
import QtQuick
import QtQuick.Controls
import "."

Main {
    id: driver
    property int stage: 0
    property string expectedText: "<b>ação</b>\nSynthetic document\n"

    function control(root, name) {
        if (root.objectName === name)
            return root;
        const items = root.children;
        for (let i = 0; i < items.length; ++i) {
            const result = control(items[i], name);
            if (result) return result;
        }
        return null;
    }
    function item(name) { return control(mediaVault.contentItem, name); }
    function fail(message) {
        console.error("FAIL document stage " + stage + ": " + message);
        probe.finish(false);
        clock.stop();
        Qt.quit();
    }
    function choose(name) {
        for (let i = 0; i < backend.vaultCount; ++i) {
            if (backend.vaultName(i) === name) {
                mediaVault.choose(i);
                return;
            }
        }
        throw new Error("missing synthetic member");
    }
    function indexOf(name) {
        for (let i = 0; i < backend.vaultCount; ++i) {
            if (backend.vaultName(i) === name)
                return i;
        }
        throw new Error("missing synthetic member " + name);
    }
    function hasMember(name) {
        for (let i = 0; i < backend.vaultCount; ++i) {
            if (backend.vaultName(i) === name)
                return true;
        }
        return false;
    }
    function settled() { return !mediaVault.pending && !mediaVault.waitingForDetail; }
    function open(key) {
        backend.openVault(documentDirectory + "/sample.zupt", -1,
                          documentDirectory + "/" + key, "");
    }
    function tick() {
        if (stage > 2 && backend.vaultError) {
            fail("reader error");
            return;
        }
        switch (stage) {
        case 0:
            if (!backend.ready) return;
            mediaVault.open();
            open("wrong.key");
            ++stage;
            break;
        case 1:
            if (!backend.vaultError) return;
            if (backend.vaultCount !== 0 || backend.vaultReady) throw new Error("wrong key disclosed catalog");
            console.log("PASS wrong recipient rejected");
            open("private.key");
            ++stage;
            break;
        case 2:
            if (!backend.vaultReady || !mediaVault.unlocked) return;
            if (backend.vaultCount !== 9) throw new Error("catalog size");
            ++stage;
            break;
        case 3:
            choose("notes.txt");
            ++stage;
            break;
        case 4:
            if (!settled()) return;
            if (mediaVault.detailError || item("vaultText").text !== expectedText
                    || item("vaultText").textFormat !== TextEdit.PlainText) throw new Error("literal UTF-8 text");
            console.log("PASS authenticated literal UTF-8 text");
            choose("sample.pdf");
            if (item("vaultText").text !== "") throw new Error("text retained after navigation");
            ++stage;
            break;
        case 5:
            if (!settled()) return;
            if (mediaVault.detailError) throw new Error(mediaVault.detailError);
            if (!mediaVault.imageReady) return;
            if (mediaVault.documentPages !== 2 || mediaVault.documentPage !== 0) throw new Error("PDF first page");
            item("vaultPdfNext").clicked();
            ++stage;
            break;
        case 6:
            if (!mediaVault.imageReady) return;
            if (mediaVault.documentPage !== 1 || item("vaultPdfNext").enabled) throw new Error("PDF last page");
            mediaVault.showDocumentPage(2);
            if (mediaVault.documentPage !== 1) throw new Error("PDF bounds");
            item("vaultPdfPrevious").clicked();
            if (mediaVault.documentPage !== 0) throw new Error("PDF previous page");
            console.log("PASS authenticated PDF rendering and navigation");
            choose("sample.wav");
            ++stage;
            break;
        case 7:
            if (mediaVault.detailError) throw new Error(mediaVault.detailError);
            if (!mediaVault.playing) return;
            if (!item("vaultTimeline").enabled) throw new Error("audio seeking unavailable");
            item("vaultPlayPause").clicked();
            item("vaultMute").clicked();
            ++stage;
            break;
        case 8:
            if (item("vaultPlayPause").text !== "Play" || item("vaultMute").text !== "Unmute") return;
            item("vaultTimeline").seekTo(3000);
            item("vaultPlayPause").clicked();
            ++stage;
            break;
        case 9:
            if (!mediaVault.playing || item("vaultTimeline").value < 3500) return;
            console.log("PASS authenticated audio playback, pause, mute and seek");
            choose("report.docx");
            ++stage;
            break;
        case 10:
            if (!settled()) return;
            if (mediaVault.detailError || item("vaultText").text !== "Quarterly <report>\nLinha ação\n")
                throw new Error("Word document text: " + mediaVault.detailError);
            choose("budget.xlsx");
            ++stage;
            break;
        case 11:
            if (!settled()) return;
            if (mediaVault.detailError || item("vaultText").text !== "=== Budget ===\nItem\tCost\nPen\t1.5\n")
                throw new Error("spreadsheet text: " + mediaVault.detailError);
            console.log("PASS authenticated Word and spreadsheet documents");
            choose("broken.docx");
            ++stage;
            break;
        case 12:
            if (!settled()) return;
            if (!mediaVault.detailError || item("vaultText").text !== "") throw new Error("damaged document accepted");
            choose("invalid.txt");
            ++stage;
            break;
        case 13:
            if (!settled()) return;
            if (!mediaVault.detailError || item("vaultText").text !== "") throw new Error("invalid text accepted");
            choose("broken.pdf");
            ++stage;
            break;
        case 14:
            if (!settled()) return;
            if (!mediaVault.detailError || mediaVault.documentPages !== 0) throw new Error("invalid PDF accepted");
            choose("oversized.txt");
            if (mediaVault.detailError.indexOf("4 MiB") < 0 || mediaVault.waitingForDetail) throw new Error("text limit");
            console.log("PASS invalid documents and oversized text rejected");
            ++stage;
            break;
        case 15: {
            // Queue edits, then write them to a NEW archive.
            if (!settled()) return;
            const notes = indexOf("notes.txt");
            if (backend.editRename(notes, "renamed/notes.txt") !== "") throw new Error("rename refused");
            if (backend.editRename(notes, "invalid.txt") === "") throw new Error("collision accepted");
            if (backend.editRename(notes, "../escape.txt") === "") throw new Error("escaping name accepted");
            if (backend.editDelete(indexOf("broken.pdf")) !== "") throw new Error("delete refused");
            if (backend.editAdd(outputDirectory + "/extra.txt", "extra/extra.txt") !== "") throw new Error("add refused");
            if (backend.manageCount !== 3 || backend.editResult() !== 9) throw new Error("pending changes");
            if (backend.editText(0) !== "Rename notes.txt to renamed/notes.txt") throw new Error("pending text");
            const refused = backend.manageStart(documentDirectory + "/sample.zupt", "", true, "");
            if (refused.indexOf("different file") < 0) throw new Error("original could be replaced: " + refused);
            const started = backend.manageStart(outputDirectory + "/edited.zupt", "", true, "");
            if (started !== "") throw new Error("save refused: " + started);
            ++stage;
            break;
        }
        case 16:
            if (backend.manageBusy) return;
            if (!backend.manageSuccess) throw new Error("save failed: " + backend.manageMessage);
            if (backend.manageCount !== 0) throw new Error("queue kept after saving");
            console.log("PASS edits saved as a new tested and compared archive");
            if (backend.exportMember(indexOf("notes.txt"), outputDirectory + "/copied") !== "")
                throw new Error("export refused");
            ++stage;
            break;
        case 17:
            if (backend.manageMessage.indexOf("Copied to") !== 0) return;
            if (!backend.manageSuccess) throw new Error("copy failed: " + backend.manageMessage);
            if (backend.exportMember(indexOf("notes.txt"), outputDirectory + "/copied") === "")
                throw new Error("existing file overwritten");
            console.log("PASS member copied out without overwriting");
            mediaVault.close();
            ++stage;
            break;
        case 18:
            mediaVault.open();
            backend.openVault(outputDirectory + "/edited.zupt", -1, documentDirectory + "/private.key", "");
            ++stage;
            break;
        case 19:
            if (!backend.vaultReady || !mediaVault.unlocked) return;
            if (backend.vaultCount !== 9 || !hasMember("renamed/notes.txt") || !hasMember("extra/extra.txt")
                    || hasMember("notes.txt") || hasMember("broken.pdf") || !hasMember("sample.pdf"))
                throw new Error("edited catalog");
            choose("renamed/notes.txt");
            ++stage;
            break;
        case 20:
            if (!settled()) return;
            if (mediaVault.detailError || item("vaultText").text !== expectedText) throw new Error("renamed text");
            console.log("PASS edited archive opens with the renamed and added files");
            mediaVault.close();
            ++stage;
            break;
        case 21:
            if (backend.vaultReady || backend.vaultCount !== 0 || backend.mediaText() !== ""
                    || backend.mediaPages() !== 0 || mediaVault.imageReady || mediaVault.playing
                    || item("vaultText").text !== "") throw new Error("lock retained preview");
            console.log("PASS close clears catalog and previews");
            probe.finish(true);
            clock.stop();
            Qt.quit();
        }
    }
    Timer {
        id: clock
        interval: 25
        repeat: true
        running: true
        onTriggered: {
            try { driver.tick(); }
            catch (error) { driver.fail(String(error)); }
        }
    }
}
