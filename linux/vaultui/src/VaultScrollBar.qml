import QtQuick
import QtQuick.Controls

// Thin 4px scrollbar matching FolioScrollBar: no track, no fade animation.
ScrollBar {
    id: bar
    padding: 2
    contentItem: Rectangle {
        implicitWidth: 4
        implicitHeight: 4
        radius: Math.min(2, theme.radius)
        color: Qt.alpha(theme.foreground, bar.pressed ? 0.5 : 0.28)
        visible: bar.size < 1 && (bar.policy === ScrollBar.AlwaysOn || bar.active || bar.hovered)
    }
    background: null
    transitions: []
}
