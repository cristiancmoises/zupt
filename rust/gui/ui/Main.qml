// SPDX-License-Identifier: AGPL-3.0-or-later
import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts

ApplicationWindow {
    id: root

    width: 1120
    height: 820
    minimumWidth: 860
    minimumHeight: 620
    visible: true
    title: "ZUPT — Post-Quantum Backup"
    color: "#0a1018"

    // Rust installs this context property before loading the QML. A test or a
    // designer can provide a compatible mock object when loading the window.
    property var backend: zuptBackend
    property bool readyNotified: false
    property bool permitClose: false
    property bool closeAfterCancel: false
    property var activeJobs: ({})
    property var jobProgress: ({})
    property string lastError: ""

    readonly property bool backendReady: backend !== null && backend !== undefined && backend.ready

    palette.window: "#0a1018"
    palette.windowText: "#edf5f7"
    palette.text: "#edf5f7"
    palette.button: "#1a2933"
    palette.buttonText: "#edf5f7"
    palette.base: "#101a23"
    palette.alternateBase: "#17232d"
    palette.highlight: "#00aeb1"
    palette.highlightedText: "#071014"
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
        color: "#0a1018"
    }

    component OutputLog: TextArea {
        required property string accessibleLabel
        Layout.fillWidth: true
        Layout.preferredHeight: 138
        readOnly: true
        selectByMouse: true
        textFormat: TextEdit.PlainText
        wrapMode: TextEdit.Wrap
        Accessible.name: accessibleLabel
        background: Rectangle {
            color: "#0d151c"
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

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 20
        spacing: 14

        RowLayout {
            Layout.fillWidth: true
            spacing: 14

            Rectangle {
                Layout.preferredWidth: 48
                Layout.preferredHeight: 48
                radius: 8
                color: "#10282e"
                border.color: "#00aeb1"
                Label {
                    anchors.centerIn: parent
                    text: "Z"
                    color: "#49f0e7"
                    font.pixelSize: 25
                    font.weight: Font.Bold
                    Accessible.ignored: true
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 1
                Label {
                    text: "ZUPT"
                    color: "#49f0e7"
                    font.pixelSize: 22
                    font.weight: Font.Bold
                    Accessible.name: "ZUPT"
                }
                Label {
                    text: "Post-quantum backup compression"
                    color: "#a6bbc4"
                    font.pixelSize: 13
                }
            }

            Label {
                text: backend ? "v" + backend.versionNumber : ""
                color: "#dbe9ed"
                font.family: "monospace"
                font.pixelSize: 14
                Accessible.name: "Version " + text
            }

            Rectangle {
                Layout.preferredWidth: 118
                Layout.preferredHeight: 32
                radius: 16
                color: backend && backend.ready ? "#123326" : "#3a2023"
                border.color: backend && backend.ready ? "#2b805c" : "#a44b50"
                Label {
                    anchors.centerIn: parent
                    text: backend && backend.ready ? "READY" : "NOT READY"
                    color: backend && backend.ready ? "#a6f2ce" : "#ffd0d0"
                    font.pixelSize: 11
                    font.weight: Font.Bold
                    Accessible.name: text
                }
            }
        }

        Label {
            Layout.fillWidth: true
            text: "Create encrypted archives, inspect and verify them, or manage disk images."
            color: "#a6bbc4"
            wrapMode: Text.WordWrap
            Accessible.name: text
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

        TabBar {
            id: tabs
            objectName: "mainTabBar"
            Layout.fillWidth: true
            Accessible.name: "Main sections"
            TabButton {
                objectName: "tabKeys"
                text: "Keys"
                Accessible.name: "Keys"
            }
            TabButton {
                objectName: "tabCompress"
                text: "Compress"
                Accessible.name: "Compress"
            }
            TabButton {
                objectName: "tabExtract"
                text: "Extract"
                Accessible.name: "Extract"
            }
            TabButton {
                objectName: "tabVerify"
                text: "Verify"
                Accessible.name: "Verify"
            }
            TabButton {
                objectName: "tabDisk"
                text: "Disk"
                Accessible.name: "Disk"
            }
            TabButton {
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
            currentIndex: tabs.currentIndex

            ScrollView {
                id: keysScroll
                clip: true
                ScrollBar.vertical.policy: ScrollBar.AsNeeded
                ColumnLayout {
                    width: keysScroll.availableWidth
                    spacing: 14

                    Label {
                        text: "Generate or export post-quantum keys (ML-KEM-768)."
                        color: "#a6bbc4"
                        wrapMode: Text.WordWrap
                        Accessible.name: text
                    }

                    GroupBox {
                        title: "Key type"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            ComboBox {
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

                    GroupBox {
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
                            Button {
                                id: generateKeypairButton
                                objectName: "generateKeypairButton"
                                text: "Generate Keypair"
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

                    GroupBox {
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
                            Button {
                                id: exportPublicKeyButton
                                objectName: "exportPublicKeyButton"
                                text: "Export Public Key"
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
                clip: true
                ScrollBar.vertical.policy: ScrollBar.AsNeeded
                ColumnLayout {
                    width: compressScroll.availableWidth
                    spacing: 14
                    Label {
                        text: "Compress files into an encrypted .zupt archive."
                        color: "#a6bbc4"
                        Accessible.name: text
                    }

                    GroupBox {
                        title: "Source files / directory"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            RowLayout {
                                Button {
                                    text: "Add files…"
                                    enabled: root.backendReady
                                    Accessible.name: "Add source files"
                                    onClicked: sourceFilesDialog.open()
                                }
                                Button {
                                    text: "Add directory…"
                                    enabled: root.backendReady
                                    Accessible.name: "Add source directory"
                                    onClicked: sourceFolderDialog.open()
                                }
                                Item {
                                    Layout.fillWidth: true
                                }
                                Button {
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

                    GroupBox {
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

                    GroupBox {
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
                                    ComboBox {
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

                    GroupBox {
                        title: "Encryption"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            TextField {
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
                            ComboBox {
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

                    Button {
                        id: compressButton
                        objectName: "compressButton"
                        text: "Compress"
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
                    width: extractScroll.availableWidth
                    spacing: 14
                    Label {
                        text: "Extract and decrypt a .zupt archive."
                        color: "#a6bbc4"
                        Accessible.name: text
                    }
                    GroupBox {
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
                                placeholder: "Same as archive"
                                mode: "folder"
                            }
                        }
                    }
                    GroupBox {
                        title: "Credentials"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            TextField {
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
                            ComboBox {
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
                    Button {
                        id: extractButton
                        objectName: "extractButton"
                        text: "Extract"
                        enabled: root.canStartSlot(3)
                        Accessible.name: text
                        onClicked: {
                            root.clearJob(3);
                            if (root.backend)
                                root.backend.startRead(true, extractArchive.text, extractOutput.text, Number(extractMode.currentValue), extractPrivateKey.text, extractPassword.text);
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
                    width: verifyScroll.availableWidth
                    spacing: 14
                    Label {
                        text: "Verify checksums or inspect archive metadata."
                        color: "#a6bbc4"
                        Accessible.name: text
                    }
                    GroupBox {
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
                            TextField {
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
                            Button {
                                id: verifyButton
                                objectName: "verifyButton"
                                text: "Verify"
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
                    GroupBox {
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
                            Button {
                                id: showInfoButton
                                objectName: "showInfoButton"
                                text: "Show Info"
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
                    width: diskScroll.availableWidth
                    spacing: 14
                    Label {
                        text: Qt.platform.os === "windows"
                              ? "Back up a disk or partition, or restore an image file."
                              : "Full-disk or partition backup and restore."
                        color: "#a6bbc4"
                        Accessible.name: text
                    }
                    GroupBox {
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
                            TextField {
                                id: backupPassword
                                objectName: "backupPassword"
                                Layout.fillWidth: true
                                placeholderText: "Password (optional — AES-256)"
                                echoMode: TextInput.Password
                                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                                Accessible.name: "Backup password"
                            }
                            Button {
                                id: startBackupButton
                                objectName: "startBackupButton"
                                text: "Start Backup"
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
                    GroupBox {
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
                            TextField {
                                id: restorePassword
                                objectName: "restorePassword"
                                Layout.fillWidth: true
                                placeholderText: "Password (if archive is encrypted)"
                                echoMode: TextInput.Password
                                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                                Accessible.name: "Restore password"
                            }
                            Button {
                                id: startRestoreButton
                                objectName: "startRestoreButton"
                                text: "Start Restore"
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
                    width: aboutScroll.availableWidth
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
                        text: "Post-quantum backup compression with ML-KEM-768 hybrid encryption, authenticated archives, and disk-image support."
                        color: "#a6bbc4"
                        wrapMode: Text.WordWrap
                    }
                    GroupBox {
                        title: "Cryptographic and archive features"
                        Layout.fillWidth: true
                        ColumnLayout {
                            anchors.fill: parent
                            Label {
                                text: "ML-KEM-768 — post-quantum key encapsulation"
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
                    GroupBox {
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
                    GroupBox {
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
                    GroupBox {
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
            Button {
                id: cancelRestore
                objectName: "cancelRestoreButton"
                text: "Cancel"
                focus: true
                Accessible.name: text
                onClicked: restoreConfirm.close()
            }
            Button {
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
            Button {
                id: keepWorking
                objectName: "keepWorkingButton"
                text: "Keep working"
                focus: true
                Accessible.name: text
                onClicked: closeConfirm.close()
            }
            Button {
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

    onClosing: function (closeEvent) {
        if (!permitClose && backend && backend.busy) {
            closeEvent.accepted = false;
            closeConfirm.open();
        }
    }

    DropArea {
        anchors.fill: parent
        z: 10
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
