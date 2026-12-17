// SPDX-License-Identifier: AGPL-3.0-or-later
import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Basic as Basic
import QtQuick.Dialogs
import QtQuick.Layouts

ApplicationWindow {
    id: root

    width: 880
    height: 640
    minimumWidth: 720
    minimumHeight: 500
    visible: true
    title: "ZUPT" + (backendReady ? " " + backend.versionNumber : "")
    color: "#0a0a0a"

    // Rust installs this context property before loading the QML. A test or a
    // designer can provide a compatible mock object when loading the window.
    property var backend: zuptBackend
    readonly property alias mediaVault: vault
    property bool readyNotified: false
    property bool permitClose: false
    property bool closeAfterCancel: false
    property var activeJobs: ({})
    property var jobProgress: ({})
    property string lastError: ""

    readonly property bool backendReady: backend !== null && backend !== undefined && backend.ready

    palette.window: "#0a0a0a"
    palette.windowText: "#c0dce8"
    palette.text: "#c0dce8"
    palette.button: "#0a2028"
    palette.buttonText: "#00dde0"
    palette.base: "#0e1820"
    palette.alternateBase: "#17232d"
    palette.highlight: "#004858"
    palette.highlightedText: "#c0ffff"
    palette.mid: "#3a505d"
    palette.placeholderText: "#91a5af"

    function modeOptions(includeAuto) {
        var options = [];
        if (includeAuto)
            options.push({
                label: "Auto-detect",
                value: -1
            });
        options.push({
            label: "Hybrid (ML-KEM + X25519)",
            value: 0
        });
        if (backend && backend.canFull)
            options.push({
                label: "Full PQ (ML-KEM only)",
                value: 1
            });
        if (backend && backend.canSdk)
            options.push({
                label: "SDK",
                value: 2
            });
        if (backend && backend.canBox)
            options.push({
                label: "PQBox",
                value: 3
            });
        return options;
    }

    function addSourcePaths(paths) {
        for (var i = 0; i < paths.length; ++i) {
            if (paths[i] !== "")
                sourceModel.append({
                    path: paths[i]
                });
        }
    }

    function localPath(url) {
        if (backend && backend.localPath)
            return backend.localPath(url);
        return url.toLocalFile();
    }

    function logForSlot(slot) {
        switch (Number(slot)) {
        case 0:
            return keygenLog;
        case 1:
            return keyExportLog;
        case 2:
            return compressLog;
        case 3:
            return extractLog;
        case 4:
            return verifyLog;
        case 5:
            return infoLog;
        case 6:
            return backupLog;
        case 7:
            return restoreLog;
        default:
            return null;
        }
    }

    function replaceMap(oldMap, key, value) {
        var next = {};
        for (var name in oldMap)
            next[name] = oldMap[name];
        next[String(key)] = value;
        return next;
    }

    function appendJobLog(slot, line) {
        var output = logForSlot(slot);
        if (!output)
            return;
        var wasAtEnd = output.cursorPosition === output.length;
        var oldStart = output.selectionStart;
        var oldEnd = output.selectionEnd;
        output.insert(output.length, (output.length > 0 ? "\n" : "") + line);
        if (wasAtEnd) {
            output.cursorPosition = output.length;
        } else {
            output.select(oldStart, oldEnd);
        }
    }

    function jobIsActive(slot) {
        return activeJobs[String(slot)] === true;
    }

    function canStartSlot(slot) {
        return backendReady && !jobIsActive(slot);
    }

    function progressFor(slot) {
        var value = jobProgress[String(slot)];
        return value === undefined ? 0 : Math.max(0, Math.min(100, Number(value)));
    }

    function clearJob(slot) {
        var output = logForSlot(slot);
        if (output)
            output.clear();
        activeJobs = replaceMap(activeJobs, slot, false);
        jobProgress = replaceMap(jobProgress, slot, 0);
    }

    function startWindow() {
        if (readyNotified || !backend)
            return;
        if (tabs.count !== pages.children.length)
            return;
        readyNotified = true;
        backend.windowReady(tabs.count);
    }

    function acceptDroppedUrls(urls) {
        var paths = [];
        for (var i = 0; i < urls.length; ++i) {
            var path = localPath(urls[i]);
            if (path.length > 0)
                paths.push(path);
        }
        if (paths.length === 0)
            return false;
        if (paths[0].toLowerCase().endsWith(".zupt")) {
            extractArchive.text = paths[0];
            tabs.currentIndex = 2;
            return true;
        }
        addSourcePaths(paths);
        tabs.currentIndex = 1;
        return true;
    }

    function closeWhenIdle() {
        if (closeAfterCancel && backend && !backend.busy) {
            closeAfterCancel = false;
            permitClose = true;
            close();
        }
    }

    background: Rectangle {
        color: "#0a0a0a"
    }

    readonly property url assets: Qt.resolvedUrl("Main.qml").toString().startsWith("qrc:")
                                           ? "qrc:/zupt/icons/" : Qt.resolvedUrl("../../../gui/assets/")

    component Section: Basic.GroupBox {
        id: section
        padding: 0
        topPadding: heading.implicitHeight + 11
        label: Label {
            id: heading
            text: section.title.toUpperCase()
            color: "#86aab8"
            font.pixelSize: 11
            font.weight: Font.Bold
            font.letterSpacing: 1.4
            textFormat: Text.PlainText
            topPadding: 9
        }
        background: Item {
            Rectangle {
                width: parent.width
                height: 1
                color: "#1a2a30"
            }
        }
    }

    component NavigationTab: Basic.TabButton {
        id: tab
        implicitHeight: 41
        hoverEnabled: true
        contentItem: Text {
            text: tab.text
            font.pixelSize: 13
            font.weight: Font.DemiBold
            color: tab.checked ? "#00dde0" : tab.hovered ? "#cee8f1" : "#89a6b2"
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
        }
        background: Rectangle {
            color: tab.checked ? "#0c151b" : tab.hovered ? "#0a1018" : "#050a0e"
            border.color: tab.visualFocus ? "#00dde0" : "transparent"
            Rectangle {
                anchors.bottom: parent.bottom
                width: parent.width
                height: tab.checked ? 2 : 1
                color: tab.checked ? "#00dde0" : "#1a2a30"
            }
        }
    }

    component Choice: Basic.ComboBox {
        id: choice
        leftPadding: 11
        font.pixelSize: 13
        background: Rectangle {
            implicitWidth: 120
            implicitHeight: 36
            radius: 4
            color: "#0e1820"
            border.color: choice.activeFocus ? "#00dde0" : "#253d47"
        }
    }

    component OutputLog: TextArea {
        required property string accessibleLabel
        Layout.fillWidth: true
        Layout.preferredHeight: 112
        color: "#83aabb"
        font.family: "monospace"
        font.pixelSize: 12
        readOnly: true
        selectByMouse: true
        textFormat: TextEdit.PlainText
        wrapMode: TextEdit.Wrap
        Accessible.name: accessibleLabel
        background: Rectangle {
            color: "#060c10"
            border.color: "#263943"
            radius: 5
        }
    }

    ListModel {
        id: sourceModel
    }

    FileDialog {
        id: sourceFilesDialog
        objectName: "compressSourceFilesDialog"
        title: "Choose files to compress"
        fileMode: FileDialog.OpenFiles
        nameFilters: ["All files (*)"]
        onAccepted: {
            var selected = [];
            for (var i = 0; i < selectedFiles.length; ++i)
                selected.push(root.localPath(selectedFiles[i]));
            root.addSourcePaths(selected);
        }
    }

    FolderDialog {
        id: sourceFolderDialog
        objectName: "compressSourceFolderDialog"
        title: "Choose a folder to compress"
        onAccepted: root.addSourcePaths([root.localPath(selectedFolder)])
    }

    footer: Rectangle {
        objectName: "statusBar"
        implicitHeight: 30
        color: "#050a0e"
        Rectangle { width: parent.width; height: 1; color: "#1a2a30" }
        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 20
            anchors.rightMargin: 20
            spacing: 9
            Rectangle {
                implicitWidth: 7
                implicitHeight: 7
                radius: 4
                color: root.backendReady ? "#48d69a" : "#f0bb59"
            }
            Label {
                Layout.fillWidth: true
                text: !root.backendReady ? "CLI unavailable" : backend.busy ? "Working…" : "CLI ready"
                color: "#98b5c1"
                font.pixelSize: 12
                Accessible.name: text
            }
            Label {
                text: "ZUPT  " + (backend ? backend.versionNumber : "")
                color: "#82a0af"
                font.family: "monospace"
                font.pixelSize: 11
                textFormat: Text.PlainText
            }
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        Rectangle {
            Layout.fillWidth: true
            implicitHeight: 98
            color: "#050a0e"
            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 20
                anchors.rightMargin: 20
                spacing: 12
                Image {
                    objectName: "brandWordmark"
                    Layout.preferredWidth: 210
                    Layout.preferredHeight: 88
                    source: root.assets + "zupt-wordmark.png"
                    sourceSize: Qt.size(630, 264)
                    fillMode: Image.PreserveAspectFit
                    mipmap: true
                    Accessible.role: Accessible.Graphic
                    Accessible.name: "ZUPT — Compress & Protect"
                }
                Label {
                    Layout.fillWidth: true
                    Layout.leftMargin: 6
                    text: "Post-Quantum Backup"
                    font.pixelSize: 12
                    font.weight: Font.DemiBold
                    font.letterSpacing: 1
                    color: "#86a5b4"
                }
                Label {
                    objectName: "versionLabel"
                    text: backend ? "v" + backend.versionNumber : ""
                    textFormat: Text.PlainText
                    color: "#a2bdc8"
                    font.family: "monospace"
                    font.pixelSize: 12
                    topPadding: 4
                    bottomPadding: 4
                    leftPadding: 10
                    rightPadding: 10
                    Accessible.name: "Version " + text
                    background: Rectangle {
                        color: "#0a0a0a"
                        border.color: "#253d47"
                        radius: 4
                    }
                }
            }
            Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: "#1a2a30" }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: statusMessage.implicitHeight + 18
            radius: 5
            visible: (backend && !backend.ready) || backendStatus.length > 0 || lastError.length > 0
            color: lastError.length > 0 || (backend && !backend.ready) ? "#321f23" : "#14262b"
            border.color: lastError.length > 0 || (backend && !backend.ready) ? "#8c444b" : "#285158"

            property string backendStatus: backend && backend.status ? backend.status : ""

            Label {
                id: statusMessage
                anchors.fill: parent
                anchors.margins: 9
                text: root.lastError.length > 0 ? root.lastError : parent.backendStatus.length > 0 ? parent.backendStatus : "Backend is unavailable. Operations are disabled."
                color: "#f0d8dc"
                wrapMode: Text.WordWrap
                Accessible.name: "Application status"
                Accessible.description: text
            }
        }

        Basic.TabBar {
            id: tabs
            objectName: "mainTabBar"
            Layout.fillWidth: true
            spacing: 0
            background: Rectangle { color: "#050a0e" }
            Accessible.name: "Main sections"
            NavigationTab {
                objectName: "tabKeys"
                text: "Keys"
                Accessible.name: "Keys"
            }
            NavigationTab {
                objectName: "tabCompress"
                text: "Compress"
                Accessible.name: "Compress"
            }
            NavigationTab {
                objectName: "tabExtract"
                text: "Extract"
                Accessible.name: "Extract"
            }
            NavigationTab {
                objectName: "tabVerify"
                text: "Verify"
                Accessible.name: "Verify"
            }
            NavigationTab {
                objectName: "tabDisk"
                text: "Disk"
                Accessible.name: "Disk"
            }
            NavigationTab {
                objectName: "tabAbout"
                text: "About"
                Accessible.name: "About"
            }
        }

        StackLayout {
            id: pages
            objectName: "mainPages"
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.leftMargin: 24
            Layout.rightMargin: 24
            Layout.topMargin: 16
            Layout.bottomMargin: 12
            currentIndex: tabs.currentIndex

            ScrollView {
                id: keysScroll
                clip: true
                ScrollBar.vertical.policy: ScrollBar.AsNeeded
                ColumnLayout {
                    width: keysScroll.availableWidth - 10
                    spacing: 11

                    Label {
                        text: "Generate or export post-quantum keys (ML-KEM)."
                        color: "#a6bbc4"
                        wrapMode: Text.WordWrap
                        Accessible.name: text
                    }

                    Section {
                        title: "Key type"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            Choice {
                                id: keyMode
                                objectName: "keyMode"
                                Layout.fillWidth: true
                                model: root.modeOptions(false)
                                textRole: "label"
                                valueRole: "value"
                                Accessible.name: "Key type"
                                ToolTip.visible: hovered
                                ToolTip.text: "Hybrid is recommended. Full PQ omits X25519."
                            }
                        }
                    }

                    Section {
                        title: "Generate new keypair"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            Label {
                                text: "Writes a private key and its matching public key."
                                color: "#a6bbc4"
                                wrapMode: Text.WordWrap
                            }
                            PathPicker {
                                id: generatedPrivate
                                objectName: "generatedPrivatePath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Private key output"
                                placeholder: "e.g. ~/zupt_private.key"
                                mode: "save"
                                nameFilters: ["Key files (*.key)", "All files (*)"]
                            }
                            PathPicker {
                                id: generatedPublic
                                objectName: "generatedPublicPath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Public key output"
                                placeholder: "e.g. ~/zupt_public.key"
                                mode: "save"
                                nameFilters: ["Key files (*.key)", "All files (*)"]
                            }
                            ZuptButton {
                                id: generateKeypairButton
                                objectName: "generateKeypairButton"
                                text: "Generate Keypair"
                                Layout.fillWidth: true
                                enabled: root.canStartSlot(0)
                                Accessible.name: text
                                onClicked: {
                                    root.clearJob(0);
                                    if (root.backend)
                                        root.backend.startKeys(false, Number(keyMode.currentValue), generatedPrivate.text, generatedPublic.text);
                                }
                            }
                            ProgressBar {
                                objectName: "keygenProgress"
                                Layout.fillWidth: true
                                from: 0
                                to: 100
                                value: root.progressFor(0)
                                visible: root.jobIsActive(0)
                                Accessible.name: "Key generation progress"
                            }
                            OutputLog {
                                id: keygenLog
                                objectName: "keygenLog"
                                accessibleLabel: "Key generation output"
                            }
                        }
                    }

                    Section {
                        title: "Export public key from private key"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            Label {
                                text: "Extract the public key from an existing private key file using the selected key type."
                                color: "#a6bbc4"
                                wrapMode: Text.WordWrap
                            }
                            PathPicker {
                                id: exportPrivate
                                objectName: "exportPrivatePath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Existing private key"
                                placeholder: "Select private key"
                                mode: "open"
                                nameFilters: ["Key files (*.key)", "All files (*)"]
                            }
                            PathPicker {
                                id: exportPublic
                                objectName: "exportPublicPath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Public key output"
                                placeholder: "e.g. ~/zupt_public.key"
                                mode: "save"
                                nameFilters: ["Key files (*.key)", "All files (*)"]
                            }
                            ZuptButton {
                                id: exportPublicKeyButton
                                objectName: "exportPublicKeyButton"
                                text: "Export Public Key"
                                Layout.fillWidth: true
                                accent: "#49e795"
                                surface: "#061a10"
                                enabled: root.canStartSlot(1)
                                Accessible.name: text
                                onClicked: {
                                    root.clearJob(1);
                                    if (root.backend)
                                        root.backend.startKeys(true, Number(keyMode.currentValue), exportPrivate.text, exportPublic.text);
                                }
                            }
                            ProgressBar {
                                objectName: "keyExportProgress"
                                Layout.fillWidth: true
                                from: 0
                                to: 100
                                value: root.progressFor(1)
                                visible: root.jobIsActive(1)
                                Accessible.name: "Public key export progress"
                            }
                            OutputLog {
                                id: keyExportLog
                                objectName: "keyExportLog"
                                accessibleLabel: "Public key export output"
                            }
                        }
                    }
                }
            }

            ScrollView {
                id: compressScroll
                objectName: "compressScroll"
                clip: true
                ScrollBar.vertical.policy: ScrollBar.AsNeeded
                ColumnLayout {
                    width: compressScroll.availableWidth - 10
                    spacing: 11
                    Label {
                        text: "Compress files into an encrypted .zupt archive."
                        color: "#a6bbc4"
                        Accessible.name: text
                    }

                    Section {
                        title: "Source files / directory"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            RowLayout {
                                ZuptButton {
                                    text: "Add files…"
                                    enabled: root.backendReady
                                    Accessible.name: "Add source files"
                                    onClicked: sourceFilesDialog.open()
                                }
                                ZuptButton {
                                    text: "Add directory…"
                                    enabled: root.backendReady
                                    Accessible.name: "Add source directory"
                                    onClicked: sourceFolderDialog.open()
                                }
                                Item {
                                    Layout.fillWidth: true
                                }
                                ZuptButton {
                                    text: "Clear list"
                                    enabled: sourceModel.count > 0 && !root.jobIsActive(2)
                                    onClicked: sourceModel.clear()
                                }
                            }
                            Label {
                                Layout.fillWidth: true
                                visible: sourceModel.count === 0
                                text: "Choose files or a directory, or drop them anywhere in this window."
                                color: "#91a5af"
                                wrapMode: Text.WordWrap
                            }
                            ListView {
                                id: sourceList
                                objectName: "sourceListView"
                                Layout.fillWidth: true
                                Layout.preferredHeight: Math.max(54, Math.min(180, sourceModel.count * 38))
                                clip: true
                                model: sourceModel
                                visible: sourceModel.count > 0
                                Accessible.name: "Selected source paths"
                                delegate: RowLayout {
                                    width: sourceList.width
                                    Label {
                                        Layout.fillWidth: true
                                        text: model.path
                                        elide: Text.ElideMiddle
                                        color: "#d7e4e8"
                                        Accessible.name: "Source path " + model.path
                                    }
                                    ToolButton {
                                        text: "Remove"
                                        Accessible.name: "Remove source " + model.path
                                        onClicked: sourceModel.remove(index)
                                    }
                                }
                            }
                        }
                    }

                    Section {
                        title: "Output archive"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            PathPicker {
                                id: compressedArchive
                                objectName: "compressedArchive"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Output archive"
                                placeholder: "e.g. backup.zupt"
                                mode: "save"
                                nameFilters: ["ZUPT archive (*.zupt)", "All files (*)"]
                                defaultSuffix: "zupt"
                            }
                        }
                    }

                    Section {
                        title: "Compression options"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            RowLayout {
                                Layout.fillWidth: true
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    Label {
                                        text: "Codec"
                                        Accessible.name: "Codec"
                                    }
                                    Choice {
                                        id: compressionCodec
                                        objectName: "compressionCodec"
                                        Layout.fillWidth: true
                                        model: [
                                            {
                                                label: "AUTO",
                                                value: 0
                                            },
                                            {
                                                label: "VaptVupt",
                                                value: 1
                                            },
                                            {
                                                label: "LZHP",
                                                value: 2
                                            },
                                            {
                                                label: "Store",
                                                value: 3
                                            }
                                        ]
                                        textRole: "label"
                                        valueRole: "value"
                                        Accessible.name: "Compression codec"
                                    }
                                }
                                ColumnLayout {
                                    Layout.preferredWidth: 150
                                    Label {
                                        text: "Level"
                                        Accessible.name: "Compression level"
                                    }
                                    SpinBox {
                                        id: compressionLevel
                                        objectName: "compressionLevel"
                                        Layout.fillWidth: true
                                        from: 1
                                        to: 9
                                        value: 7
                                        enabled: root.backend && (root.backend.vvLevel || (Number(compressionCodec.currentValue) !== 0 && Number(compressionCodec.currentValue) !== 1))
                                        Accessible.name: "Compression level"
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    Label {
                                        text: "Options"
                                    }
                                    RowLayout {
                                        CheckBox {
                                            id: dedupEnabled
                                            objectName: "dedupEnabled"
                                            text: "Dedup"
                                            Accessible.name: "Block deduplication"
                                        }
                                        CheckBox {
                                            id: solidEnabled
                                            objectName: "solidEnabled"
                                            text: "Solid"
                                            Accessible.name: "Solid compression"
                                        }
                                    }
                                }
                            }
                        }
                    }

                    Section {
                        title: "Encryption"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            ZuptField {
                                id: compressPassword
                                objectName: "compressPassword"
                                Layout.fillWidth: true
                                placeholderText: "Password (optional — AES-256)"
                                echoMode: TextInput.Password
                                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                                Accessible.name: "Password"
                            }
                            PathPicker {
                                id: compressPublicKey
                                objectName: "compressPublicKey"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "PQ public key (optional)"
                                placeholder: "Optional .key or .pub file"
                                mode: "open"
                                nameFilters: ["Key files (*.key *.pub)", "All files (*)"]
                            }
                            Choice {
                                id: compressMode
                                objectName: "compressMode"
                                Layout.fillWidth: true
                                model: root.modeOptions(false)
                                textRole: "label"
                                valueRole: "value"
                                Accessible.name: "PQ mode"
                                ToolTip.visible: hovered
                                ToolTip.text: "Select the recipient public key type."
                            }
                        }
                    }

                    ZuptButton {
                        id: compressButton
                        objectName: "compressButton"
                        text: "Compress"
                        Layout.fillWidth: true
                        enabled: root.canStartSlot(2)
                        Accessible.name: text
                        onClicked: {
                            root.clearJob(2);
                            var paths = [];
                            for (var i = 0; i < sourceModel.count; ++i)
                                paths.push(sourceModel.get(i).path);
                            if (root.backend)
                                root.backend.startCompress(paths, compressedArchive.text, Number(compressionCodec.currentValue), compressionLevel.value, dedupEnabled.checked, solidEnabled.checked, Number(compressMode.currentValue), compressPublicKey.text, compressPassword.text);
                        }
                    }
                    ProgressBar {
                        objectName: "compressProgress"
                        Layout.fillWidth: true
                        from: 0
                        to: 100
                        value: root.progressFor(2)
                        visible: root.jobIsActive(2)
                        Accessible.name: "Compression progress"
                    }
                    OutputLog {
                        id: compressLog
                        objectName: "compressLog"
                        accessibleLabel: "Compression output"
                    }
                }
            }

            ScrollView {
                id: extractScroll
                clip: true
                ScrollBar.vertical.policy: ScrollBar.AsNeeded
                ColumnLayout {
                    width: extractScroll.availableWidth - 10
                    spacing: 11
                    Label {
                        text: "Open the vault to view media here. Extract saves files to the output directory."
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        color: "#a6bbc4"
                        Accessible.name: text
                    }
                    Section {
                        title: "Archive and destination"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            PathPicker {
                                id: extractArchive
                                objectName: "extractArchivePath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Archive"
                                placeholder: "Drop or choose a .zupt archive"
                                mode: "open"
                                nameFilters: ["ZUPT archive (*.zupt)", "All files (*)"]
                            }
                            PathPicker {
                                id: extractOutput
                                objectName: "extractOutputPath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Output directory"
                                placeholder: "Same as archive • only used for extraction"
                                mode: "folder"
                            }
                        }
                    }
                    Section {
                        title: "Password or private key"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            ZuptField {
                                id: extractPassword
                                objectName: "extractPassword"
                                Layout.fillWidth: true
                                placeholderText: "Password (if required)"
                                echoMode: TextInput.Password
                                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                                Accessible.name: "Password"
                            }
                            PathPicker {
                                id: extractPrivateKey
                                objectName: "extractPrivateKey"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "PQ private key"
                                placeholder: "Optional .key file"
                                mode: "open"
                                nameFilters: ["Key files (*.key)", "All files (*)"]
                            }
                            Choice {
                                id: extractMode
                                objectName: "extractMode"
                                Layout.fillWidth: true
                                model: root.modeOptions(true)
                                textRole: "label"
                                valueRole: "value"
                                Accessible.name: "PQ mode"
                                ToolTip.visible: hovered
                                ToolTip.text: "Auto-detect reads the archive header."
                            }
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 12
                        ZuptButton {
                            objectName: "openVaultButton"
                            text: "Open vault"
                            Layout.fillWidth: true
                            enabled: root.canStartSlot(3) && extractArchive.text.length > 0
                            Accessible.name: text
                            onClicked: {
                                vault.open();
                                root.backend.openVault(extractArchive.text, Number(extractMode.currentValue),
                                                       extractPrivateKey.text, extractPassword.text);
                                extractPassword.clear();
                            }
                        }
                        ZuptButton {
                            id: extractButton
                            objectName: "extractButton"
                            text: "Extract"
                            Layout.fillWidth: true
                            accent: "#49e795"
                            surface: "#061a10"
                            enabled: root.canStartSlot(3)
                            Accessible.name: text
                            onClicked: {
                                root.clearJob(3);
                                if (root.backend)
                                    root.backend.startRead(true, extractArchive.text, extractOutput.text, Number(extractMode.currentValue), extractPrivateKey.text, extractPassword.text);
                            }
                        }
                    }
                    ProgressBar {
                        objectName: "extractProgress"
                        Layout.fillWidth: true
                        from: 0
                        to: 100
                        value: root.progressFor(3)
                        visible: root.jobIsActive(3)
                        Accessible.name: "Extraction progress"
                    }
                    OutputLog {
                        id: extractLog
                        objectName: "extractLog"
                        accessibleLabel: "Extraction output"
                    }
                }
            }

            ScrollView {
                id: verifyScroll
                clip: true
                ScrollBar.vertical.policy: ScrollBar.AsNeeded
                ColumnLayout {
                    width: verifyScroll.availableWidth - 10
                    spacing: 11
                    Label {
                        text: "Verify checksums or inspect archive metadata."
                        color: "#a6bbc4"
                        Accessible.name: text
                    }
                    Section {
                        title: "Verify integrity"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            PathPicker {
                                id: verifyArchive
                                objectName: "verifyArchivePath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Archive to verify"
                                placeholder: "Choose a .zupt archive"
                                mode: "open"
                                nameFilters: ["ZUPT archive (*.zupt)", "All files (*)"]
                            }
                            ZuptField {
                                id: verifyPassword
                                objectName: "verifyPassword"
                                Layout.fillWidth: true
                                placeholderText: "Password (if encrypted)"
                                echoMode: TextInput.Password
                                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                                Accessible.name: "Password (if encrypted)"
                            }
                            PathPicker {
                                id: verifyPrivateKey
                                objectName: "verifyPrivateKey"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "PQ private key (if required)"
                                placeholder: "Auto-detected; needed for PQ archives"
                                mode: "open"
                                nameFilters: ["Key files (*.key)", "All files (*)"]
                            }
                            ZuptButton {
                                id: verifyButton
                                objectName: "verifyButton"
                                text: "Verify"
                                Layout.fillWidth: true
                                accent: "#efb847"
                                surface: "#211908"
                                enabled: root.canStartSlot(4)
                                Accessible.name: text
                                onClicked: {
                                    root.clearJob(4);
                                    if (root.backend)
                                        root.backend.startRead(false, verifyArchive.text, "", -1, verifyPrivateKey.text, verifyPassword.text);
                                }
                            }
                            ProgressBar {
                                objectName: "verifyProgress"
                                Layout.fillWidth: true
                                from: 0
                                to: 100
                                value: root.progressFor(4)
                                visible: root.jobIsActive(4)
                                Accessible.name: "Verification progress"
                            }
                            OutputLog {
                                id: verifyLog
                                objectName: "verifyLog"
                                accessibleLabel: "Verification output"
                            }
                        }
                    }
                    Section {
                        title: "Archive info (no password needed)"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            PathPicker {
                                id: infoArchive
                                objectName: "infoArchivePath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Archive to inspect"
                                placeholder: "Choose a .zupt archive"
                                mode: "open"
                                nameFilters: ["ZUPT archive (*.zupt)", "All files (*)"]
                            }
                            ZuptButton {
                                id: showInfoButton
                                objectName: "showInfoButton"
                                text: "Show Info"
                                Layout.fillWidth: true
                                enabled: root.canStartSlot(5)
                                Accessible.name: text
                                onClicked: {
                                    root.clearJob(5);
                                    if (root.backend)
                                        root.backend.startInfo(infoArchive.text);
                                }
                            }
                            ProgressBar {
                                objectName: "infoProgress"
                                Layout.fillWidth: true
                                from: 0
                                to: 100
                                value: root.progressFor(5)
                                visible: root.jobIsActive(5)
                                Accessible.name: "Archive information progress"
                            }
                            OutputLog {
                                id: infoLog
                                objectName: "infoLog"
                                accessibleLabel: "Archive information output"
                            }
                        }
                    }
                }
            }

            ScrollView {
                id: diskScroll
                clip: true
                ScrollBar.vertical.policy: ScrollBar.AsNeeded
                ColumnLayout {
                    width: diskScroll.availableWidth - 10
                    spacing: 11
                    Label {
                        text: Qt.platform.os === "windows"
                              ? "Back up a disk or partition, or restore an image file."
                              : "Full-disk or partition backup and restore."
                        color: "#a6bbc4"
                        Accessible.name: text
                    }
                    Section {
                        title: "Backup — source device or image"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            PathPicker {
                                id: backupSource
                                objectName: "backupSourcePath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Backup source"
                                placeholder: "disk.img or a device path"
                                mode: "open"
                            }
                            PathPicker {
                                id: backupArchive
                                objectName: "backupArchivePath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Backup output archive"
                                placeholder: "backup.zupt"
                                mode: "save"
                                nameFilters: ["ZUPT archive (*.zupt)", "All files (*)"]
                                defaultSuffix: "zupt"
                            }
                            CheckBox {
                                id: diskDedup
                                objectName: "diskDedup"
                                text: "Block deduplication"
                                Accessible.name: text
                            }
                            ZuptField {
                                id: backupPassword
                                objectName: "backupPassword"
                                Layout.fillWidth: true
                                placeholderText: "Password (optional — AES-256)"
                                echoMode: TextInput.Password
                                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                                Accessible.name: "Backup password"
                            }
                            ZuptButton {
                                id: startBackupButton
                                objectName: "startBackupButton"
                                text: "Start Backup"
                                Layout.fillWidth: true
                                accent: "#49e795"
                                surface: "#061a10"
                                enabled: root.canStartSlot(6)
                                Accessible.name: text
                                onClicked: {
                                    root.clearJob(6);
                                    if (root.backend)
                                        root.backend.startDisk(false, backupArchive.text, backupSource.text, diskDedup.checked, false, backupPassword.text);
                                }
                            }
                            ProgressBar {
                                objectName: "backupProgress"
                                Layout.fillWidth: true
                                from: 0
                                to: 100
                                value: root.progressFor(6)
                                visible: root.jobIsActive(6)
                                Accessible.name: "Disk backup progress"
                            }
                            OutputLog {
                                id: backupLog
                                objectName: "backupLog"
                                accessibleLabel: "Disk backup output"
                            }
                        }
                    }
                    Section {
                        title: Qt.platform.os === "windows" ? "Restore — archive to image file" : "Restore — archive to image or device"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            PathPicker {
                                id: restoreArchive
                                objectName: "restoreArchivePath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: "Restore archive"
                                placeholder: "backup.zupt"
                                mode: "open"
                                nameFilters: ["ZUPT archive (*.zupt)", "All files (*)"]
                            }
                            PathPicker {
                                id: restoreTarget
                                objectName: "restoreTargetPath"
                                Layout.fillWidth: true
                                backend: root.backend
                                label: Qt.platform.os === "windows" ? "Restore image file" : "Restore image file or device"
                                placeholder: Qt.platform.os === "windows" ? "output.img" : "output.img or a device path"
                                mode: "save"
                            }
                            ZuptField {
                                id: restorePassword
                                objectName: "restorePassword"
                                Layout.fillWidth: true
                                placeholderText: "Password (if archive is encrypted)"
                                echoMode: TextInput.Password
                                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                                Accessible.name: "Restore password"
                            }
                            ZuptButton {
                                id: startRestoreButton
                                objectName: "startRestoreButton"
                                text: "Start Restore"
                                Layout.fillWidth: true
                                accent: "#efb847"
                                surface: "#211908"
                                enabled: root.canStartSlot(7)
                                Accessible.name: text
                                onClicked: {
                                    restoreConfirm.checked = false;
                                    restoreConfirm.open();
                                }
                            }
                            ProgressBar {
                                objectName: "restoreProgress"
                                Layout.fillWidth: true
                                from: 0
                                to: 100
                                value: root.progressFor(7)
                                visible: root.jobIsActive(7)
                                Accessible.name: "Disk restore progress"
                            }
                            OutputLog {
                                id: restoreLog
                                objectName: "restoreLog"
                                accessibleLabel: "Disk restore output"
                            }
                        }
                    }
                }
            }

            ScrollView {
                id: aboutScroll
                clip: true
                ScrollBar.vertical.policy: ScrollBar.AsNeeded
                ColumnLayout {
                    width: aboutScroll.availableWidth - 10
                    spacing: 16
                    Label {
                        text: "ZUPT"
                        color: "#49f0e7"
                        font.pixelSize: 12
                        font.weight: Font.Bold
                        Accessible.name: "ZUPT"
                    }
                    Label {
                        text: backend ? "Version " + backend.versionNumber : "Version unavailable"
                        color: "#edf5f7"
                        font.pixelSize: 30
                        font.weight: Font.Bold
                        Accessible.name: text
                    }
                    TextArea {
                        objectName: "cliVersionBanner"
                        Layout.fillWidth: true
                        Layout.preferredHeight: 58
                        text: backend && backend.version ? backend.version : "CLI version banner unavailable"
                        readOnly: true
                        selectByMouse: true
                        textFormat: TextEdit.PlainText
                        wrapMode: TextEdit.Wrap
                        Accessible.name: "CLI version banner"
                    }
                    Label {
                        Layout.fillWidth: true
                        text: "Post-quantum backup compression with ML-KEM hybrid encryption, authenticated archives, and disk-image support."
                        color: "#a6bbc4"
                        wrapMode: Text.WordWrap
                    }
                    Section {
                        title: "Cryptographic and archive features"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            Label {
                                text: "ML-KEM — post-quantum key encapsulation"
                            }
                            Label {
                                text: "X25519 — hybrid classical key agreement"
                            }
                            Label {
                                text: "AES-256-CTR with HMAC-SHA256 authentication"
                            }
                            Label {
                                text: backend ? backend.defaultKdf + " — default password KDF" : "Password KDF unavailable"
                            }
                            Label {
                                text: "VaptVupt, LZHP, and stored archive codecs"
                                wrapMode: Text.WordWrap
                            }
                            Label {
                                text: "Block deduplication and full-disk backup/restore"
                                wrapMode: Text.WordWrap
                            }
                        }
                    }
                    Section {
                        title: "Available capabilities"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            Label {
                                text: "Full PQ: " + (backend && backend.canFull ? "available" : "unavailable")
                            }
                            Label {
                                text: "SDK mode: " + (backend && backend.canSdk ? "available" : "unavailable")
                            }
                            Label {
                                text: "PQBox: " + (backend && backend.canBox ? "available" : "unavailable")
                            }
                            Label {
                                text: "VaptVupt level control: " + (backend && backend.vvLevel ? "available" : "fixed")
                            }
                        }
                    }
                    Section {
                        title: "Credits and license"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            Label {
                                text: "ZUPT application — Cristian Cezar Moisés"
                                Accessible.name: text
                            }
                            Label {
                                Layout.fillWidth: true
                                text: "Application license: AGPL-3.0-or-later; commercial terms may be available."
                                wrapMode: Text.WordWrap
                            }
                            Label {
                                Layout.fillWidth: true
                                text: "VaptVupt LZ + ANS codec — Cristian Cezar Moisés"
                                wrapMode: Text.WordWrap
                            }
                            Label {
                                Layout.fillWidth: true
                                text: "Codec license: GPL-3.0-or-later; commercial terms may be available."
                                wrapMode: Text.WordWrap
                            }
                            Label {
                                Layout.fillWidth: true
                                text: "LZHP and stored codecs are also supported."
                                wrapMode: Text.WordWrap
                            }
                        }
                    }
                    Section {
                        title: "Project and contact"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            Label {
                                Layout.fillWidth: true
                                text: "https://github.com/cristiancmoises/zupt"
                                wrapMode: Text.WrapAnywhere
                                Accessible.name: "Project website"
                            }
                            Label {
                                text: "sac@securityops.co (commercial-terms inquiries)"
                                wrapMode: Text.WrapAnywhere
                                Accessible.name: "Commercial terms contact"
                            }
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        text: backend && backend.executable.length > 0 ? "CLI: " + backend.executable : "CLI executable: unavailable"
                        color: "#91a5af"
                        wrapMode: Text.WordWrap
                        Accessible.name: text
                    }
                }
            }
        }
    }

    Dialog {
        id: restoreConfirm
        objectName: "restoreConfirmDialog"
        property bool checked: false
        modal: true
        title: "Confirm restore"
        width: Math.min(520, root.width - 40)
        anchors.centerIn: Overlay.overlay
        closePolicy: Popup.CloseOnEscape

        contentItem: ColumnLayout {
            Accessible.name: "Confirm disk restore"
            spacing: 12
            Label {
                Layout.fillWidth: true
                text: "Restoring writes the archive contents to the selected target and can destroy existing data. Confirm only after checking both paths."
                wrapMode: Text.WordWrap
                Accessible.name: text
            }
            Label {
                Layout.fillWidth: true
                text: "Archive: " + restoreArchive.text + "\nTarget: " + restoreTarget.text
                color: "#b4c5cb"
                wrapMode: Text.WrapAnywhere
                textFormat: Text.PlainText
                Accessible.name: text
            }
            CheckBox {
                objectName: "restoreAcknowledgement"
                text: "I understand the selected target may be overwritten"
                checked: restoreConfirm.checked
                onToggled: restoreConfirm.checked = checked
                Accessible.name: text
            }
        }

        footer: RowLayout {
            Item {
                Layout.fillWidth: true
            }
            ZuptButton {
                id: cancelRestore
                objectName: "cancelRestoreButton"
                text: "Cancel"
                focus: true
                Accessible.name: text
                onClicked: restoreConfirm.close()
            }
            ZuptButton {
                id: confirmRestoreButton
                objectName: "confirmRestoreButton"
                text: "Confirm Restore"
                enabled: restoreConfirm.checked
                Accessible.name: text
                onClicked: {
                    restoreConfirm.close();
                    root.clearJob(7);
                    if (root.backend)
                        root.backend.startDisk(true, restoreArchive.text, restoreTarget.text, false, true, restorePassword.text);
                }
            }
        }

        onOpened: {
            checked = false;
            cancelRestore.forceActiveFocus();
        }
    }

    Dialog {
        id: closeConfirm
        objectName: "closeConfirmDialog"
        modal: true
        title: "Work is still running"
        width: Math.min(440, root.width - 40)
        anchors.centerIn: Overlay.overlay
        closePolicy: Popup.CloseOnEscape

        contentItem: Label {
            text: "Keep working, or cancel active jobs and close ZUPT?"
            wrapMode: Text.WordWrap
            Accessible.name: text
        }

        footer: RowLayout {
            Item {
                Layout.fillWidth: true
            }
            ZuptButton {
                id: keepWorking
                objectName: "keepWorkingButton"
                text: "Keep working"
                focus: true
                Accessible.name: text
                onClicked: closeConfirm.close()
            }
            ZuptButton {
                text: "Cancel jobs and close"
                Accessible.name: text
                onClicked: {
                    closeConfirm.close();
                    root.closeAfterCancel = true;
                    if (root.backend)
                        root.backend.cancelAll();
                    root.closeWhenIdle();
                }
            }
        }

        onOpened: keepWorking.forceActiveFocus()
    }

    Connections {
        target: root.backend
        ignoreUnknownSignals: true

        function onJobStarted(slot) {
            root.activeJobs = root.replaceMap(root.activeJobs, slot, true);
            root.jobProgress = root.replaceMap(root.jobProgress, slot, 0);
        }

        function onKeysPrepared(slot, privatePath, publicPath) {
            if (Number(slot) === 0) {
                generatedPrivate.text = privatePath;
                generatedPublic.text = publicPath;
            }
        }

        function onArchivePrepared(archive) {
            compressedArchive.text = archive;
        }

        function onJobLog(slot, line) {
            root.appendJobLog(slot, line);
        }

        function onJobProgress(slot, percent) {
            root.jobProgress = root.replaceMap(root.jobProgress, slot, Number(percent));
        }

        function onJobFinished(slot, code, message) {
            root.activeJobs = root.replaceMap(root.activeJobs, slot, false);
            root.jobProgress = root.replaceMap(root.jobProgress, slot, Number(code) === 0 ? 100 : 0);
            if (Number(code) !== 0)
                root.lastError = message.length > 0 ? message : "The operation failed.";
            else
                root.lastError = "";
            root.closeWhenIdle();
        }
    }

    Timer {
        interval: 40
        repeat: true
        running: true
        onTriggered: {
            if (root.backend)
                root.backend.poll();
            root.closeWhenIdle();
        }
    }

    onFrameSwapped: root.startWindow()

    Vault {
        id: vault
        backend: root.backend
    }

    onVisibilityChanged: {
        if (root.visibility === Window.Minimized && vault.visible)
            vault.close();
    }

    onClosing: function (closeEvent) {
        if (vault.visible)
            vault.close();
        if (!permitClose && backend && backend.busy) {
            closeEvent.accepted = false;
            closeConfirm.open();
        }
    }

    DropArea {
        anchors.fill: parent
        z: 10
        enabled: !vault.visible
        keys: ["text/uri-list"]
        onDropped: function (drop) {
            if (!drop.hasUrls)
                return;
            if (root.acceptDroppedUrls(drop.urls))
                drop.acceptProposedAction();
        }
    }

    Component.onCompleted: {
        if (backend) {
            var initial = backend.initialSources;
            for (var i = 0; i < initial.length; ++i)
                sourceModel.append({
                    path: initial[i]
                });
            if (backend.initialArchive.length > 0) {
                extractArchive.text = backend.initialArchive;
                tabs.currentIndex = 2;
            } else if (backend.initialSources.length > 0) {
                tabs.currentIndex = 1;
            } else if (backend.initialTab >= 0 && backend.initialTab < 6) {
                tabs.currentIndex = backend.initialTab;
            }
        }
    }
}
