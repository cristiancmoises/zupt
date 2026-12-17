// SPDX-License-Identifier: AGPL-3.0-or-later
import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts

ColumnLayout {
    id: control

    required property var backend
    property string label: "Path"
    property string placeholder: "Enter a path"
    property string mode: "open" // open, save, or folder
    property var nameFilters: ["All files (*)"]
    property string defaultSuffix: ""
    property alias text: pathInput.text

    function fromUrl(url) {
        if (backend && backend.localPath)
            return backend.localPath(url);
        return url.toLocalFile();
    }

    spacing: 5
    Label {
        text: control.label
        font.pixelSize: 12
        font.weight: Font.DemiBold
        color: "#a5c1cc"
    }
    RowLayout {
        Layout.fillWidth: true
        spacing: 8
        ZuptField {
            id: pathInput
            objectName: control.objectName.length > 0 ? control.objectName + "Input" : "pathPickerInput"
            Layout.fillWidth: true
            placeholderText: control.placeholder
            selectByMouse: true
            Accessible.name: control.label
            Accessible.description: control.mode === "folder" ? "Enter or choose a directory path" : "Enter or choose a file path"
        }

        ZuptButton {
            objectName: control.objectName.length > 0 ? control.objectName + "BrowseButton" : "pathPickerBrowseButton"
            text: control.mode === "folder" ? "Choose folder…" : "Browse…"
            Accessible.name: text + " for " + control.label
            onClicked: {
                if (control.mode === "folder")
                    folderDialog.open();
                else
                    fileDialog.open();
            }
        }
    }

    FileDialog {
        id: fileDialog
        objectName: control.objectName.length > 0 ? control.objectName + "Dialog" : "pathPickerFileDialog"
        fileMode: control.mode === "save" ? FileDialog.SaveFile : FileDialog.OpenFile
        nameFilters: control.nameFilters
        defaultSuffix: control.defaultSuffix
        onAccepted: control.text = control.fromUrl(selectedFile)
    }

    FolderDialog {
        id: folderDialog
        objectName: control.objectName.length > 0 ? control.objectName + "Dialog" : "pathPickerFolderDialog"
        onAccepted: control.text = control.fromUrl(selectedFolder)
    }
}
