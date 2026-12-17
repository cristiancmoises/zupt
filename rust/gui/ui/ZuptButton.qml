// SPDX-License-Identifier: AGPL-3.0-or-later
import QtQuick
import QtQuick.Controls.Basic as Basic

Basic.Button {
    id: button
    property color accent: "#00dde0"
    property color surface: "#0a2028"
    hoverEnabled: true
    leftPadding: 16
    rightPadding: 16
    verticalPadding: 8
    font.pixelSize: 13
    font.weight: Font.DemiBold
    contentItem: Text {
        text: button.text
        textFormat: Text.PlainText
        font: button.font
        color: button.enabled ? button.accent : "#78919a"
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
    }
    background: Rectangle {
        implicitHeight: 36
        radius: 4
        color: !button.enabled ? "#0e161a" : button.down ? Qt.darker(button.surface, 1.4)
             : button.hovered ? Qt.lighter(button.surface, 1.35) : button.surface
        border.color: !button.enabled ? "#213239" : button.visualFocus || button.hovered
                      ? button.accent : Qt.tint(button.surface, Qt.rgba(button.accent.r, button.accent.g, button.accent.b, 0.25))
        border.width: button.visualFocus ? 2 : 1
    }
}
