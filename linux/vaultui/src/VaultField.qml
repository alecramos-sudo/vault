import QtQuick
import QtQuick.Controls

// Flat text input matching Folio's PlainField: dark inset surface, 1px hairline
// border turning accent on focus, static internal placeholder (no floating
// Material notch), and optional trailing keyboard hint.
TextField {
    id: field

    property string keyHint: ""
    readonly property int hintReserve: hintCap.visible ? Math.ceil(hintCap.implicitWidth) + 20 : 12

    font.family: theme.fontFamily
    font.pixelSize: Math.round(13 * theme.textScale)
    color: theme.brightForeground
    selectionColor: theme.accent
    selectedTextColor: theme.accentForeground
    // Suppress Material's floating placeholder animation; the static hint
    // label inside the box takes its place.
    placeholderTextColor: "transparent"
    leftPadding: LayoutMirroring.enabled ? hintReserve : 12
    rightPadding: LayoutMirroring.enabled ? 12 : hintReserve
    topPadding: 8
    bottomPadding: 8

    background: Rectangle {
        implicitHeight: Math.round(36 * theme.textScale)
        color: theme.darkBackground
        border.width: 1
        border.color: field.activeFocus ? theme.accent : Qt.alpha(theme.foreground, 0.18)
        radius: Math.min(4, theme.radius)
    }

    VaultText {
        x: field.leftPadding
        width: Math.max(0, field.width - field.leftPadding - field.rightPadding)
        anchors.verticalCenter: parent.verticalCenter
        visible: field.length === 0 && field.preeditText.length === 0
        text: field.placeholderText
        color: theme.secondaryForeground
        horizontalAlignment: Text.AlignLeft
        font: field.font
        elide: Text.ElideRight
    }

    VaultKeyCap {
        id: hintCap
        visible: field.keyHint.length > 0 && field.length === 0 && field.preeditText.length === 0 && field.width > 140
        text: field.keyHint
        quiet: true
        anchors.verticalCenter: parent.verticalCenter
        x: LayoutMirroring.enabled ? 8 : field.width - width - 8
    }
}
