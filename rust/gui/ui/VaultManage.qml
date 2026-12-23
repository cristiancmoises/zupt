// SPDX-License-Identifier: AGPL-3.0-or-later
import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Rename, duplicate, delete, add and copy files of an unlocked archive.
// Changes are queued and saved as a NEW archive; the original is never touched.
Popup {
    id: manage
    objectName: "vaultManage"
    required property var backend
    // Index of the file open in the vault gallery, or -1.
    required property int selected
    // File targeted by actions in this dialog; starts from `selected` and can
    // be changed directly from the list below without opening a preview.
    property int chosen: -1
    readonly property int total: backend ? backend.vaultCount : 0
    readonly property bool busy: !!backend && backend.manageBusy
    readonly property bool needsPassword: !!backend && backend.vaultNeedsPassword
    readonly property string staging: visible && output.text.length > 0 ? backend.manageStaging(output.text) : ""
    readonly property bool stagingOnDisk: staging.indexOf("disk:") === 0
    readonly property bool stagingBlocked: staging !== "" && !stagingOnDisk
    readonly property string chosenName: chosen >= 0 && backend ? backend.vaultName(chosen) : ""
    property int matchedTotal: 0
    property string notice: ""
    property bool diskConfirmed: false

    function formatBytes(bytes) {
        if (bytes === 0)
            return "0 B";
        return bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + " MiB"
                                : Math.ceil(bytes / 1024) + " KiB";
    }
    function refreshFiles() {
        fileModel.clear();
        matchedTotal = 0;
        if (!backend || total <= 0)
            return;
        const needle = filter.text.trim().toLowerCase();
        for (let i = 0; i < total; ++i) {
            const name = backend.vaultName(i);
            if (needle.length > 0 && name.toLowerCase().indexOf(needle) < 0)
                continue;
            matchedTotal += 1;
            if (fileModel.count < 200)
                fileModel.append({ member: i, path: name, bytes: backend.vaultSize(i) });
        }
    }
    function run(result) {
        notice = result;
    }
    function reset() {
        notice = "";
        diskConfirmed = false;
        password.text = "";
        filter.text = "";
        fileModel.clear();
        matchedTotal = 0;
    }

    ListModel { id: fileModel }

    parent: Overlay.overlay
    anchors.centerIn: Overlay.overlay
    modal: true
    focus: true
    closePolicy: busy ? Popup.NoAutoClose : Popup.CloseOnEscape
    padding: 20
    width: Math.min(Overlay.overlay ? Overlay.overlay.width - 36 : 700, 720)
    height: Math.min(Overlay.overlay ? Overlay.overlay.height - 36 : 640, 640)
    onSelectedChanged: chosen = selected
    onChosenNameChanged: rename.text = chosenName
    onTotalChanged: if (visible) refreshFiles()
    onBusyChanged: if (!busy && backend && backend.manageSuccess) password.text = ""
    onOpened: {
        chosen = selected;
        filter.text = "";
        rename.text = chosenName;
        notice = "";
        diskConfirmed = false;
        refreshFiles();
    }
    onClosed: reset()

    background: Rectangle {
        color: "#0b1a21"
        border.color: "#24515a"
        radius: 10
    }

    component Section: Label {
        Layout.fillWidth: true
        Layout.topMargin: 8
        font.pixelSize: 15
        font.weight: Font.DemiBold
        color: "#c6faf3"
    }

    contentItem: ColumnLayout {
        spacing: 10
        RowLayout {
            Layout.fillWidth: true
            Label {
                text: "Manage files"
                font.pixelSize: 21
                font.weight: Font.DemiBold
                Layout.fillWidth: true
            }
            ZuptButton {
                objectName: "manageClose"
                text: "Close"
                enabled: !manage.busy
                onClicked: manage.close()
            }
        }
        Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            color: "#a0bac6"
            text: "Changes are queued, then written to a new archive after it has been tested and compared with the edited files. The original archive is never modified or replaced."
        }

        ScrollView {
            id: scroll
            Layout.fillWidth: true
            Layout.fillHeight: true
            contentWidth: availableWidth
            clip: true
            ColumnLayout {
                width: scroll.availableWidth
                spacing: 10

                Section { text: "Files in the archive" }
                ZuptField {
                    id: filter
                    objectName: "manageFilter"
                    Layout.fillWidth: true
                    visible: manage.total > 0
                    enabled: !manage.busy
                    placeholderText: "Filter files inside the archive"
                    Accessible.name: "Filter files inside the archive"
                    onTextChanged: if (manage.visible) manage.refreshFiles()
                }
                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: Math.min(180, Math.max(40, fileModel.count * 34))
                    visible: manage.total > 0
                    color: "#081319"
                    border.color: "#1e3d46"
                    radius: 6
                    ListView {
                        id: fileList
                        objectName: "manageFileList"
                        anchors.fill: parent
                        anchors.margins: 2
                        clip: true
                        model: fileModel
                        ScrollBar.vertical: ScrollBar {}
                        delegate: AbstractButton {
                            id: row
                            required property int member
                            required property string path
                            required property real bytes
                            objectName: "manageFileRow" + member
                            width: fileList.width
                            height: 34
                            enabled: !manage.busy
                            hoverEnabled: true
                            Accessible.name: path
                            onClicked: manage.chosen = row.member
                            Keys.onReturnPressed: manage.chosen = row.member
                            Keys.onSpacePressed: manage.chosen = row.member
                            background: Rectangle {
                                color: row.member === manage.chosen ? "#12343d" : row.hovered ? "#0e222b" : "transparent"
                                border.color: row.member === manage.chosen || row.visualFocus ? "#00dde0" : "transparent"
                                radius: 4
                            }
                            contentItem: RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 8
                                anchors.rightMargin: 8
                                spacing: 8
                                Label {
                                    Layout.fillWidth: true
                                    text: row.path
                                    textFormat: Text.PlainText
                                    elide: Text.ElideMiddle
                                    color: row.member === manage.chosen ? "#e4fffb" : "#c0dce8"
                                }
                                Label {
                                    text: manage.formatBytes(row.bytes)
                                    color: "#98b2bf"
                                    font.pixelSize: 12
                                }
                            }
                        }
                    }
                    Label {
                        anchors.centerIn: parent
                        visible: fileModel.count === 0
                        color: "#98b2bf"
                        text: "No matching files."
                    }
                }
                Label {
                    objectName: "manageFilterNote"
                    Layout.fillWidth: true
                    visible: manage.matchedTotal > fileModel.count
                    color: "#98b2bf"
                    font.pixelSize: 12
                    text: "Showing first " + fileModel.count + " of " + manage.matchedTotal + " matches — type to narrow."
                }

                Section { text: "Selected file" }
                Label {
                    objectName: "manageSelected"
                    Layout.fillWidth: true
                    wrapMode: Text.WrapAnywhere
                    textFormat: Text.PlainText
                    color: manage.chosen >= 0 ? "#c0dce8" : "#98b2bf"
                    text: manage.chosen >= 0 ? manage.chosenName
                                             : "Select a file above to rename, duplicate, delete or copy it."
                }
                ZuptField {
                    id: rename
                    objectName: "manageName"
                    Layout.fillWidth: true
                    enabled: manage.chosen >= 0 && !manage.busy
                    placeholderText: "New name or path inside the archive"
                    Accessible.name: "New name or path inside the archive"
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    ZuptButton {
                        objectName: "manageRename"
                        text: "Rename"
                        enabled: rename.enabled && rename.text.length > 0
                        onClicked: manage.run(manage.backend.editRename(manage.chosen, rename.text))
                    }
                    ZuptButton {
                        objectName: "manageDuplicate"
                        text: "Duplicate"
                        enabled: rename.enabled && rename.text.length > 0
                        onClicked: manage.run(manage.backend.editDuplicate(manage.chosen, rename.text))
                    }
                    ZuptButton {
                        objectName: "manageDelete"
                        text: "Delete"
                        accent: "#ff8a8a"
                        enabled: manage.chosen >= 0 && !manage.busy
                        onClicked: manage.run(manage.backend.editDelete(manage.chosen))
                    }
                }
                PathPicker {
                    id: exportFolder
                    objectName: "manageExportFolder"
                    backend: manage.backend
                    Layout.fillWidth: true
                    mode: "folder"
                    label: "Copy the selected file to a folder"
                    placeholder: "Existing folder"
                }
                ZuptButton {
                    objectName: "manageExport"
                    text: "Copy file out"
                    enabled: manage.chosen >= 0 && !manage.busy && exportFolder.text.length > 0
                    onClicked: manage.run(manage.backend.exportMember(manage.chosen, exportFolder.text))
                }

                Section { text: "Add to the archive" }
                PathPicker {
                    id: addFile
                    objectName: "manageAddFile"
                    backend: manage.backend
                    Layout.fillWidth: true
                    label: "File to add"
                    placeholder: "Path of a file"
                }
                PathPicker {
                    id: addFolder
                    objectName: "manageAddFolder"
                    backend: manage.backend
                    Layout.fillWidth: true
                    mode: "folder"
                    label: "Folder to add (all its files)"
                    placeholder: "Path of a folder"
                }
                ZuptField {
                    id: addName
                    objectName: "manageAddName"
                    Layout.fillWidth: true
                    placeholderText: "Name inside the archive (optional)"
                    Accessible.name: "Name inside the archive for the added item"
                }
                RowLayout {
                    spacing: 8
                    ZuptButton {
                        objectName: "manageAddFileButton"
                        text: "Add file"
                        enabled: !manage.busy && addFile.text.length > 0
                        onClicked: {
                            const err = manage.backend.editAdd(addFile.text, addName.text);
                            manage.run(err);
                            if (err === "") {
                                addFile.text = "";
                                addName.text = "";
                            }
                        }
                    }
                    ZuptButton {
                        objectName: "manageAddFolderButton"
                        text: "Add folder"
                        enabled: !manage.busy && addFolder.text.length > 0
                        onClicked: {
                            const err = manage.backend.editAdd(addFolder.text, addName.text);
                            manage.run(err);
                            if (err === "") {
                                addFolder.text = "";
                                addName.text = "";
                            }
                        }
                    }
                }

                Section {
                    objectName: "managePendingTitle"
                    text: "Pending changes (" + manage.backend.manageCount + ")"
                }
                Label {
                    visible: manage.backend.manageCount === 0
                    color: "#98b2bf"
                    text: "Nothing queued yet."
                }
                Repeater {
                    model: manage.backend.manageCount
                    delegate: Label {
                        required property int index
                        objectName: "managePending" + index
                        Layout.fillWidth: true
                        wrapMode: Text.WrapAnywhere
                        textFormat: Text.PlainText
                        text: (index + 1) + ".  " + manage.backend.editText(index)
                    }
                }
                Label {
                    visible: manage.backend.manageCount > 0
                    color: "#a0bac6"
                    text: "The new archive will hold " + manage.backend.editResult() + " files."
                }
                RowLayout {
                    spacing: 8
                    ZuptButton {
                        objectName: "manageUndo"
                        text: "Undo last"
                        enabled: manage.backend.manageCount > 0 && !manage.busy
                        onClicked: {
                            manage.notice = "";
                            manage.backend.editUndo();
                        }
                    }
                    ZuptButton {
                        objectName: "manageClear"
                        text: "Clear all"
                        enabled: manage.backend.manageCount > 0 && !manage.busy
                        onClicked: {
                            manage.notice = "";
                            manage.backend.editClear();
                        }
                    }
                }

                Section { text: "Save as a new archive" }
                PathPicker {
                    id: output
                    objectName: "manageOutput"
                    backend: manage.backend
                    Layout.fillWidth: true
                    mode: "save"
                    label: "New archive"
                    placeholder: "Path of the new .zupt file"
                    defaultSuffix: "zupt"
                    nameFilters: ["ZUPT archives (*.zupt)", "All files (*)"]
                }
                ZuptField {
                    id: password
                    objectName: "managePassword"
                    Layout.fillWidth: true
                    visible: manage.needsPassword
                    echoMode: TextInput.Password
                    placeholderText: "Archive password (needed again to write the new archive)"
                    Accessible.name: "Archive password"
                }
                Label {
                    objectName: "manageStagingNote"
                    Layout.fillWidth: true
                    visible: manage.stagingBlocked
                    wrapMode: Text.WordWrap
                    color: "#ff8a8a"
                    text: manage.staging
                }
                CheckBox {
                    objectName: "manageDisk"
                    Layout.fillWidth: true
                    visible: manage.stagingOnDisk
                    text: "Allow a temporary decrypted copy on disk, next to the new archive (" + manage.staging.slice(5) + "). It is deleted afterwards, but deleted data may remain recoverable."
                    checked: manage.diskConfirmed
                    onToggled: manage.diskConfirmed = checked
                }
                RowLayout {
                    spacing: 8
                    ZuptButton {
                        objectName: "manageSave"
                        text: "Save new archive"
                        enabled: !manage.busy && manage.backend.manageCount > 0 && output.text.length > 0
                                 && !manage.stagingBlocked && (!manage.stagingOnDisk || manage.diskConfirmed)
                                 && (!manage.needsPassword || password.text.length > 0)
                        onClicked: manage.run(manage.backend.manageStart(output.text, password.text, manage.diskConfirmed))
                    }
                    ZuptButton {
                        objectName: "manageCancel"
                        text: "Cancel"
                        visible: manage.busy
                        onClicked: manage.backend.manageCancel()
                    }
                }
                ProgressBar {
                    objectName: "manageProgress"
                    Layout.fillWidth: true
                    visible: manage.busy
                    from: 0
                    to: 100
                    value: manage.backend.manageProgress
                }
                Label {
                    Layout.fillWidth: true
                    visible: manage.busy
                    color: "#a0bac6"
                    text: manage.backend.manageStep
                }
                Label {
                    objectName: "manageResult"
                    Layout.fillWidth: true
                    visible: text.length > 0
                    wrapMode: Text.WrapAnywhere
                    textFormat: Text.PlainText
                    color: manage.notice.length > 0 || !manage.backend.manageSuccess ? "#ff8a8a" : "#7ee0a8"
                    text: manage.notice.length > 0 ? manage.notice : manage.backend.manageMessage
                }
            }
        }
    }
}
