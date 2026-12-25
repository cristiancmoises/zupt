// SPDX-License-Identifier: AGPL-3.0-or-later
import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Popup {
    id: vault
    objectName: "vaultDialog"
    required property var backend
    readonly property int pageSize: 12
    readonly property int total: backend ? backend.vaultCount : 0
    readonly property bool unlocked: visible && !!backend && backend.vaultReady
    readonly property string failure: backend ? backend.vaultError : ""
    property int start: 0
    property int selected: -1
    property int nextThumb: 0
    property int revision: 0
    property bool pending: false
    property bool waitingForDetail: false
    property string detailError: ""
    property string currentKind: ""
    property int frame: -1
    property int documentPage: 0
    property int documentPages: 0
    readonly property bool thumbnailsDone: nextThumb >= tiles.count && !pending && tiles.count > 0
    readonly property bool imageReady: view.visible && view.status === Image.Ready
    readonly property bool playing: video.item !== null && video.item.playing
    modal: true
    focus: true
    closePolicy: Popup.CloseOnEscape
    anchors.centerIn: parent
    width: parent.width - 36
    height: parent.height - 36
    padding: 20

    background: Rectangle {
        color: "#080e12"
        border.color: "#24515a"
        radius: 10
    }

    function resetView(all) {
        backend.clearMedia(all);
        video.active = false;
        view.source = "";
        documentText.text = "";
        documentPage = 0;
        documentPages = 0;
        frame = -1;
        detailError = "";
        selected = -1;
        waitingForDetail = false;
        currentKind = "";
        if (all)
            tiles.clear();
    }

    function showPage(offset) {
        resetView(true);
        start = offset;
        nextThumb = 0;
        if (!unlocked)
            return;
        for (let n = start; n < Math.min(start + pageSize, total); ++n) {
            tiles.append({ member: n, path: backend.vaultName(n), kind: backend.vaultKind(n),
                             bytes: backend.vaultSize(n), preview: "" });
        }
        grid.currentIndex = 0;
        grid.forceActiveFocus();
    }

    function choose(index) {
        resetView(false);
        selected = index;
        currentKind = backend.vaultKind(index);
        if (currentKind === "file")
            detailError = "No viewer for this file type.";
        else if (backend.vaultSize(index) === 0)
            detailError = "This file is empty.";
        else if (backend.vaultSize(index) > 536870912)
            detailError = "This file exceeds the 512 MiB preview limit.";
        else if (currentKind === "text" && backend.vaultSize(index) > 4194304)
            detailError = "This text exceeds the 4 MiB preview limit.";
        else if (currentKind === "office" && backend.vaultSize(index) > 67108864)
            detailError = "This document exceeds the 64 MiB preview limit.";
        else
            waitingForDetail = true;
        back.forceActiveFocus();
    }

    function loadNext() {
        if (pending || !unlocked)
            return;
        if (selected >= 0) {
            if (waitingForDetail) {
                pending = backend.requestMedia(selected, false);
                if (!pending)
                    detailError = "Preview unavailable.";
                waitingForDetail = false;
            }
            return;
        }
        while (nextThumb < tiles.count) {
            const item = tiles.get(nextThumb++);
            if (["jpeg", "png", "gif", "webp", "bmp"].indexOf(item.kind) >= 0 && item.bytes > 0 && item.bytes <= 16777216
                    && backend.requestMedia(item.member, true)) {
                pending = true;
                return;
            }
        }
    }

    function thumbnailCount() {
        let result = 0;
        for (let i = 0; i < tiles.count; ++i) {
            if (tiles.get(i).preview !== "")
                ++result;
        }
        return result;
    }

    function imageUrl(slot) {
        revision += 1;
        return "image://vault/" + slot + "/" + revision;
    }

    function showDocumentPage(page) {
        if (page >= 0 && page < documentPages && backend.mediaPage(page)) {
            documentPage = page;
            view.source = imageUrl("view");
        }
    }

    // Short label for a member: documents show their extension (DOCX, XLS…).
    function badge(kind, path) {
        if (kind === "video")
            return "▶   Video";
        if (kind === "audio")
            return "♪   Audio";
        if (kind === "office" || kind === "text" || kind === "pdf") {
            const dot = path.lastIndexOf(".");
            if (dot >= 0 && dot < path.length - 1)
                return path.slice(dot + 1).toUpperCase();
        }
        return kind.toUpperCase();
    }

    function backToGallery() {
        let index = selected;
        let page = Math.floor(index / pageSize) * pageSize;
        if (page !== start)
            showPage(page);
        else
            resetView(false);
        grid.currentIndex = index - start;
        grid.forceActiveFocus();
    }

    onUnlockedChanged: {
        if (unlocked)
            Qt.callLater(function() { if (vault.unlocked) vault.showPage(0); });
        else {
            tiles.clear();
            view.source = "";
            documentText.text = "";
            documentPages = 0;
            video.active = false;
        }
    }
    onAboutToHide: {
        backend.lockVault();
        selected = -1;
        pending = false;
        waitingForDetail = false;
        tiles.clear();
        documentText.text = "";
        view.source = "";
        video.active = false;
        documentPages = 0;
    }

    Connections {
        target: vault.backend
        function onVaultMedia(index, thumbnail, success) {
            vault.pending = false;
            if (!vault.unlocked)
                return;
            if (thumbnail) {
                const i = index - vault.start;
                if (success && i >= 0 && i < tiles.count)
                    tiles.setProperty(i, "preview", vault.imageUrl(index));
            } else if (index === vault.selected && !vault.waitingForDetail) {
                if (!success)
                    vault.detailError = vault.currentKind === "pdf"
                        ? "Cannot display this PDF. Check the document and Qt PDF support in this build."
                        : vault.currentKind === "office"
                        ? "Cannot display this document. It may be password-protected, damaged or in an unsupported Office format."
                        : "Cannot display this file. Check its content, size and installed Qt codecs.";
                else if (vault.currentKind === "video" || vault.currentKind === "audio")
                    Qt.callLater(function() {
                        if (vault.unlocked && index === vault.selected && !vault.waitingForDetail)
                            video.active = true;
                    });
                else if (vault.currentKind === "text" || vault.currentKind === "office")
                    documentText.text = vault.backend.mediaText();
                else {
                    if (vault.currentKind === "pdf")
                        vault.documentPages = vault.backend.mediaPages();
                    view.source = vault.imageUrl("view");
                }
            }
        }
    }

    Timer {
        interval: 35
        repeat: true
        running: vault.unlocked
        onTriggered: {
            vault.loadNext();
            if (video.item || (view.visible && (vault.currentKind === "gif" || vault.currentKind === "webp"))) {
                let current = vault.backend.mediaFrame();
                if (current >= 0 && current !== vault.frame) {
                    vault.frame = current;
                    if (video.item)
                        video.item.softwareSource = vault.imageUrl("view");
                    else
                        view.source = vault.imageUrl("view");
                }
            }
        }
    }

    ListModel { id: tiles }

    contentItem: ColumnLayout {
        spacing: 14
        RowLayout {
            Layout.fillWidth: true
            spacing: 12
            ZuptButton {
                id: back
                objectName: "vaultGallery"
                visible: vault.unlocked && vault.selected >= 0
                text: "‹  Gallery"
                onClicked: vault.backToGallery()
            }
            Label {
                Layout.minimumWidth: 0
                Layout.preferredWidth: 0
                text: vault.selected < 0 || !vault.unlocked ? "ZUPT  ·  Encrypted vault" : vault.backend.vaultName(vault.selected)
                font.pixelSize: 21
                font.weight: Font.DemiBold
                Layout.fillWidth: true
                elide: Text.ElideMiddle
                textFormat: Text.PlainText
            }
            Label {
                visible: vault.unlocked
                text: vault.selected >= 0 ? (vault.selected + 1) + " / " + vault.total
                                          : vault.total + (vault.total === 1 ? " file" : " files")
                color: "#a0bac6"
            }
            ZuptButton {
                id: lockButton
                objectName: "lockVault"
                // Size once for the wider label. Qt 6.4 layouts can keep the
                // previous width when the text, and so implicitWidth, changes.
                readonly property real labelWidth: Math.ceil(Math.max(lockLabel.advanceWidth,
                                                                      closeLabel.advanceWidth))
                                                   + leftPadding + rightPadding + 1
                TextMetrics { id: lockLabel; font: lockButton.font; text: "Lock vault" }
                TextMetrics { id: closeLabel; font: lockButton.font; text: "Close" }
                Layout.minimumWidth: labelWidth
                Layout.preferredWidth: labelWidth
                Layout.maximumWidth: labelWidth
                text: vault.unlocked ? "Lock vault" : "Close"
                highlighted: vault.unlocked
                onClicked: vault.close()
            }
        }

        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true

            GridView {
                id: grid
                objectName: "vaultGrid"
                anchors.fill: parent
                visible: vault.unlocked && vault.selected < 0
                clip: true
                model: tiles
                cellWidth: width / (width >= 920 ? 4 : 3)
                cellHeight: Math.max(166, height / 3)
                ScrollBar.vertical: ScrollBar {}
                delegate: AbstractButton {
                    id: tile
                    required property int index
                    required property int member
                    required property string path
                    required property string preview
                    required property string kind
                    required property real bytes
                    width: grid.cellWidth - 10
                    height: grid.cellHeight - 10
                    Accessible.name: path
                    hoverEnabled: true
                    onClicked: vault.choose(member)
                    Keys.onReturnPressed: tile.clicked()
                    background: Rectangle {
                        color: "#0e1820"
                        border.color: tile.hovered || tile.visualFocus ? "#00dde0" : "#293e4d"
                        radius: 6
                    }
                    contentItem: ColumnLayout {
                        spacing: 4
                        Item {
                            Layout.fillHeight: true
                            Layout.fillWidth: true
                            Image {
                                anchors.fill: parent
                                anchors.margins: 6
                                fillMode: Image.PreserveAspectFit
                                cache: false
                                source: tile.preview
                            }
                            Rectangle {
                                visible: tile.preview !== "" && (tile.kind === "gif" || tile.kind === "webp")
                                anchors.top: parent.top
                                anchors.left: parent.left
                                anchors.margins: 10
                                color: "#db0a1018"
                                radius: 4
                                width: badge.implicitWidth + 14
                                height: badge.implicitHeight + 6
                                Label {
                                    id: badge
                                    anchors.centerIn: parent
                                    text: tile.kind.toUpperCase()
                                    color: "#c6faf3"
                                    font.pixelSize: 11
                                    font.weight: Font.DemiBold
                                }
                            }
                            Label {
                                anchors.centerIn: parent
                                visible: tile.preview === ""
                                text: vault.badge(tile.kind, tile.path)
                                color: "#00dde0"
                                font.pixelSize: 17
                            }
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.margins: 9
                            Label {
                                text: tile.path
                                textFormat: Text.PlainText
                                elide: Text.ElideMiddle
                                Layout.fillWidth: true
                            }
                            Label {
                                text: tile.bytes >= 1048576 ? (tile.bytes / 1048576).toFixed(1) + " MiB"
                                                             : Math.ceil(tile.bytes / 1024) + " KiB"
                                color: "#98b2bf"
                                font.pixelSize: 12
                            }
                        }
                    }
                }
            }

            Image {
                id: view
                objectName: "vaultImage"
                anchors.fill: parent
                cache: false
                fillMode: Image.PreserveAspectFit
                visible: vault.unlocked && vault.selected >= 0 && source.toString() !== ""
                Accessible.name: "Image preview"
            }

            Loader {
                id: video
                anchors.fill: parent
                active: false
                source: "VaultVideo.qml"
                onLoaded: {
                    if (!item.start(vault.backend))
                        vault.detailError = "Media playback is unavailable.";
                }
                onStatusChanged: {
                    if (status === Loader.Error)
                        vault.detailError = "Install the Qt Multimedia playback module.";
                }
            }

            ScrollView {
                anchors.fill: parent
                visible: vault.unlocked && vault.selected >= 0 && (vault.currentKind === "text" || vault.currentKind === "office") && !vault.detailError
                TextArea {
                    id: documentText
                    objectName: "vaultText"
                    readOnly: true
                    selectByMouse: true
                    textFormat: TextEdit.PlainText
                    wrapMode: TextEdit.Wrap
                    font.family: "monospace"
                    Accessible.name: "Document preview"
                }
            }

            ColumnLayout {
                width: parent.width * 0.75
                anchors.centerIn: parent
                BusyIndicator {
                    Layout.alignment: Qt.AlignHCenter
                    visible: running
                    running: vault.visible && (vault.unlocked ? vault.selected >= 0 && (vault.waitingForDetail || vault.pending)
                                                             : !vault.failure)
                }
                Label {
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignHCenter
                    textFormat: Text.PlainText
                    wrapMode: Text.WordWrap
                    text: vault.failure || (!vault.unlocked ? "Authenticating archive…" :
                          vault.total === 0 ? "The vault is empty." : vault.detailError)
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            visible: vault.unlocked && vault.total > 0
            ZuptButton {
                objectName: "vaultPdfPrevious"
                text: "Previous page"
                visible: vault.currentKind === "pdf" && vault.documentPages > 0
                enabled: vault.documentPage > 0
                onClicked: vault.showDocumentPage(vault.documentPage - 1)
            }
            Label {
                visible: vault.currentKind === "pdf" && vault.documentPages > 0
                text: "Page " + (vault.documentPage + 1) + " of " + vault.documentPages
            }
            ZuptButton {
                objectName: "vaultPdfNext"
                text: "Next page"
                visible: vault.currentKind === "pdf" && vault.documentPages > 0
                enabled: vault.documentPage + 1 < vault.documentPages
                onClicked: vault.showDocumentPage(vault.documentPage + 1)
            }
            ZuptButton {
                objectName: "vaultPrevious"
                text: "‹  Previous"
                enabled: vault.selected >= 0 ? vault.selected > 0 : vault.start > 0
                onClicked: vault.selected >= 0 ? vault.choose(vault.selected - 1) : vault.showPage(vault.start - vault.pageSize)
            }
            Label {
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                color: "#a0bac6"
                text: vault.selected >= 0 ? vault.badge(vault.currentKind, vault.backend.vaultName(vault.selected)).replace(/^[▶♪]\s+/, "").toUpperCase()
                                          : "Page " + (Math.floor(vault.start / vault.pageSize) + 1) + " of " + Math.ceil(vault.total / vault.pageSize)
            }
            ZuptButton {
                objectName: "vaultNext"
                text: "Next  ›"
                enabled: vault.selected >= 0 ? vault.selected + 1 < vault.total : vault.start + vault.pageSize < vault.total
                onClicked: vault.selected >= 0 ? vault.choose(vault.selected + 1) : vault.showPage(vault.start + vault.pageSize)
            }
        }
    }
}
