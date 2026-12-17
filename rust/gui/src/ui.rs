// SPDX-License-Identifier: AGPL-3.0-or-later
qmetaobject::qrc!(pub register, "ui" as "/zupt" {
    "Main.qml",
    "PathPicker.qml",
    "ZuptButton.qml",
    "ZuptField.qml",
    "Vault.qml",
    "VaultVideo.qml",
}, "../../gui/assets" as "/zupt/icons" {
    "zupt-icon.png",
    "zupt.png",
    "zupt-wordmark.png",
});
