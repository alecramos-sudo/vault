import QtQuick

// Keyboard keycap matching Folio's HelpOverlay: quiet bordered square/rounded
// chip with accent text in the shortcuts overlay and muted text for inline hints.
Item {
    id: cap

    property string text: ""
    property bool quiet: false

    implicitWidth: Math.max(Math.round((quiet ? 20 : 24) * theme.textScale),
                            Math.ceil(label.implicitWidth) + Math.round((quiet ? 10 : 14) * theme.textScale))
    implicitHeight: Math.round((quiet ? 20 : 22) * theme.textScale)

    Rectangle {
        anchors.fill: parent
        radius: Math.min(4, theme.radius)
        color: Qt.alpha(theme.foreground, cap.quiet ? 0.04 : 0.06)
        border.width: 1
        border.color: Qt.alpha(theme.foreground, cap.quiet ? 0.14 : 0.18)
    }

    VaultText {
        id: label
        anchors.centerIn: parent
        text: cap.text
        size: cap.quiet ? 10.5 : 11.5
        color: cap.quiet ? theme.secondaryForeground : theme.accent
    }
}
