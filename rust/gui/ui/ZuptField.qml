// SPDX-License-Identifier: AGPL-3.0-or-later
import QtQuick
import QtQuick.Controls.Basic as Basic

Basic.TextField {
    id: field
    color: "#c0dce8"
    placeholderTextColor: "#809caa"
    font.pixelSize: 13
    leftPadding: 11
    rightPadding: 11
    background: Rectangle {
        implicitWidth: 120
        implicitHeight: 36
        radius: 4
        color: "#0e1820"
        border.color: field.activeFocus ? "#00dde0" : "#253d47"
    }
}
