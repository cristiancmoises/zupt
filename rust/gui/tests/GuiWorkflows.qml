// SPDX-License-Identifier: AGPL-3.0-or-later
// Drives the real window, backend and CLI through every desktop workflow.
// The work directory and HOME are disposable; only synthetic data goes here.
import QtQuick
import QtQuick.Controls
import "."

Main {
    id: driver
    width: 1100
    height: 860

    property int step: -1
    property bool waiting: false
    property int waitSlot: -1
    property string pendingPublic: ""
    property var publicKeys: ({})
    property var lastLines: ({})
    property int failures: 0
    property var plan: []

    function control(parentItem, name) {
        if (!parentItem)
            return null;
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

    function find(name) {
        const found = control(driver.contentItem, name) || control(driver.overlay, name)
                || control(driver.contentItem.parent, name);
        if (!found)
            throw new Error("missing control " + name);
        return found;
    }

    function setText(name, value) {
        find(name).text = value;
    }

    function choose(name, value) {
        const box = find(name);
        for (let i = 0; i < box.count; ++i) {
            if (box.model[i].value === value) {
                box.currentIndex = i;
                return;
            }
        }
        throw new Error(name + " has no value " + value);
    }

    function modes() {
        const result = [0];
        if (backend.canFull)
            result.push(1);
        if (backend.canSdk)
            result.push(2);
        if (backend.canBox)
            result.push(3);
        return result;
    }

    function job(name, slot, action) {
        plan.push({ name: name, slot: slot, action: action });
    }

    function clearCredentials() {
        setText("compressPassword", "");
        setText("compressPublicKey", "");
        setText("extractPassword", "");
        setText("extractPrivateKey", "");
        setText("verifyPassword", "");
        setText("verifyPrivateKey", "");
        choose("compressMode", 0);
        choose("extractMode", -1);
    }

    function compress(archive, key, password) {
        clearCredentials();
        clearSources();
        addSourcePaths([workDir + "/input"]);
        setText("compressedArchive", archive);
        setText("compressPublicKey", key);
        setText("compressPassword", password);
        find("compressButton").clicked();
    }

    function read(button, prefix, archive, key, password, output) {
        clearCredentials();
        setText(prefix + "ArchivePath", archive);
        if (output !== undefined)
            setText("extractOutputPath", output);
        setText(prefix + "PrivateKey", key);
        setText(prefix + "Password", password);
        find(button).clicked();
    }

    function buildPlan() {
        const w = workDir;
        const all = modes();
        console.log("modes " + all.join(","));
        for (let i = 0; i < all.length; ++i) {
            const m = all[i];
            const key = w + "/key" + m + ".key";
            job("keygen mode " + m, 0, function() {
                choose("keyMode", m);
                setText("generatedPrivatePath", key);
                setText("generatedPublicPath", w + "/key" + m + "_public.key");
                find("generateKeypairButton").clicked();
            });
            job("export public key mode " + m, 1, function() {
                choose("keyMode", m);
                setText("exportPrivatePath", key);
                setText("exportPublicPath", w + "/export" + m + "_public.key");
                find("exportPublicKeyButton").clicked();
            });
            // Leave the recipient mode at its default: the key type decides.
            job("compress to key mode " + m, 2, function() {
                compress(w + "/key" + m + ".zupt", publicKeys[m], "");
            });
            job("extract with key mode " + m, 3, function() {
                read("extractButton", "extract", w + "/key" + m + ".zupt", key, "", w + "/out-key" + m);
            });
            job("verify with key mode " + m, 4, function() {
                read("verifyButton", "verify", w + "/key" + m + ".zupt", key, "");
            });
        }
        job("keygen with a home-relative path", 0, function() {
            choose("keyMode", 0);
            setText("generatedPrivatePath", "~/home.key");
            setText("generatedPublicPath", "~/home_public.key");
            find("generateKeypairButton").clicked();
        });
        job("compress with a password", 2, function() {
            compress(w + "/password.zupt", "", "synthetic passphrase");
        });
        job("extract with a password", 3, function() {
            read("extractButton", "extract", w + "/password.zupt", "", "synthetic passphrase", w + "/out-password");
        });
        job("verify with a password", 4, function() {
            read("verifyButton", "verify", w + "/password.zupt", "", "synthetic passphrase");
        });
        job("compress without encryption", 2, function() {
            compress(w + "/plain.zupt", "", "");
        });
        job("extract without encryption", 3, function() {
            read("extractButton", "extract", w + "/plain.zupt", "", "", w + "/out-plain");
        });
        job("verify without encryption", 4, function() {
            read("verifyButton", "verify", w + "/plain.zupt", "", "");
        });
        job("archive information", 5, function() {
            setText("infoArchivePath", w + "/key0.zupt");
            find("showInfoButton").clicked();
        });
        job("disk image backup", 6, function() {
            setText("backupSourcePath", w + "/disk.img");
            setText("backupArchivePath", w + "/disk.zupt");
            setText("backupPassword", "synthetic passphrase");
            find("startBackupButton").clicked();
        });
        job("disk image restore", 7, function() {
            setText("restoreArchivePath", w + "/disk.zupt");
            setText("restoreTargetPath", w + "/restored.img");
            setText("restorePassword", "synthetic passphrase");
            find("startRestoreButton").clicked();
            // Dialogs are window data, not visual children.
            Qt.callLater(function() {
                try {
                    let dialog = null;
                    const lists = [driver.contentData, driver.data];
                    for (let l = 0; l < lists.length; ++l) {
                        for (let i = 0; lists[l] && i < lists[l].length; ++i) {
                            if (lists[l][i] && lists[l][i].objectName === "restoreConfirmDialog")
                                dialog = lists[l][i];
                        }
                    }
                    if (!dialog || !dialog.visible)
                        throw new Error("restore confirmation did not open (" + (dialog ? "hidden" : "absent") + ")");
                    const acknowledgement = control(dialog.contentItem, "restoreAcknowledgement");
                    acknowledgement.toggle();
                    acknowledgement.toggled();
                    const confirm = control(dialog.footer, "confirmRestoreButton");
                    if (!confirm.enabled)
                        throw new Error("confirmation stayed disabled after acknowledgement");
                    confirm.clicked();
                } catch (error) {
                    report(false, String(error));
                }
            });
        });
        job("open and lock the vault", -1, function() {
            clearCredentials();
            setText("extractArchivePath", w + "/key0.zupt");
            setText("extractPrivateKey", w + "/key0.key");
            find("openVaultButton").clicked();
        });
    }

    function clearSources() {
        // The list is private to the page; empty it through its own button.
        const list = find("sourceListView");
        while (list.model.count > 0)
            list.model.remove(0);
    }

    function report(ok, detail) {
        const name = plan[step].name;
        if (ok) {
            console.log("PASS " + name);
        } else {
            ++failures;
            console.log("FAIL " + name + ": " + detail);
            const lines = lastLines[String(waitSlot)] || [];
            for (let i = 0; i < lines.length; ++i)
                console.log("  | " + lines[i]);
        }
        waiting = false;
    }

    function next() {
        ++step;
        if (step >= plan.length) {
            console.log("workflows " + (plan.length - failures) + "/" + plan.length + " passed");
            Qt.exit(failures === 0 ? 0 : 1);
            return;
        }
        waitSlot = plan[step].slot;
        lastLines = ({});
        waiting = true;
        try {
            plan[step].action();
        } catch (error) {
            report(false, String(error));
        }
    }

    Connections {
        target: driver.backend
        function onKeysPrepared(slot, privatePath, publicPath) {
            const m = driver.find("keyMode").currentValue;
            const copy = driver.publicKeys;
            copy[m] = publicPath;
            driver.publicKeys = copy;
        }
        function onJobLog(slot, line) {
            const copy = driver.lastLines;
            const key = String(slot);
            copy[key] = (copy[key] || []).concat([line]).slice(-8);
            driver.lastLines = copy;
        }
        function onJobFinished(slot, code, message) {
            if (!driver.waiting || slot !== driver.waitSlot)
                return;
            driver.report(Number(code) === 0, "exit " + code + " " + message);
        }
    }

    Timer {
        interval: 50
        repeat: true
        running: true
        onTriggered: {
            if (!driver.backendReady)
                return;
            if (driver.step === -1) {
                driver.buildPlan();
                driver.next();
                return;
            }
            if (driver.waiting && driver.waitSlot === -1) {
                if (driver.backend.vaultError.length > 0) {
                    driver.report(false, driver.backend.vaultError);
                } else if (driver.backend.vaultReady && driver.backend.vaultCount === 3) {
                    driver.mediaVault.close();
                    driver.report(!driver.backend.vaultReady, "vault stayed unlocked");
                }
                return;
            }
            if (!driver.waiting)
                driver.next();
        }
    }
}
