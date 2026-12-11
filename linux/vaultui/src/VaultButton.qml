import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Flat Omarchy button following Folio's PlainButton and Plain's DialogButton:
// no shadow, no Material ripple, crisp accent/red/quiet surfaces, and optional
// inline keyboard hint.
AbstractButton {
    id: button

    property bool primary: false
    property bool destructive: false
    property bool dangerGhost: false
    property bool quiet: false
    property bool compact: false
    property string keyHint: ""

    readonly property bool filled: primary || destructive
    readonly property color fillColor: destructive ? theme.red : theme.accent

    leftPadding: compact ? 8 : 14
    rightPadding: compact ? 8 : 14
    implicitWidth: Math.max(compact ? 0 : 84, Math.ceil(row.implicitWidth) + leftPadding + rightPadding)
    implicitHeight: compact
        ? Math.max(Math.round(28 * theme.textScale), Math.ceil(row.implicitHeight) + 6)
        : Math.max(Math.round(36 * theme.textScale), Math.ceil(row.implicitHeight) + 12)
    hoverEnabled: true
    focusPolicy: Qt.TabFocus
    Accessible.name: text

    Keys.onShortcutOverride: (event) => event.accepted = !(event.modifiers & (Qt.ControlModifier | Qt.AltModifier))
                                                         && [Qt.Key_Space, Qt.Key_Return, Qt.Key_Enter].includes(event.key)
    Keys.onReturnPressed: if (enabled) clicked()
    Keys.onEnterPressed: if (enabled) clicked()

    background: Rectangle {
        radius: Math.min(4, theme.radius)
        color: button.filled
             ? (!button.enabled ? Qt.alpha(theme.foreground, 0.08)
                : button.down ? Qt.darker(button.fillColor, 1.12)
                : button.hovered ? Qt.lighter(button.fillColor, 1.08)
                : button.fillColor)
             : button.dangerGhost
             ? (button.hovered && button.enabled ? Qt.alpha(theme.red, 0.14) : "transparent")
             : button.quiet
             ? (button.hovered && button.enabled ? Qt.alpha(theme.foreground, 0.08) : "transparent")
             : (button.hovered && button.enabled ? Qt.alpha(theme.foreground, 0.11)
                : Qt.alpha(theme.foreground, 0.05))
        border.width: (button.filled && button.enabled) || button.quiet || button.dangerGhost ? 0 : 1
        border.color: Qt.alpha(theme.foreground, button.enabled ? 0.16 : 0.10)

        Rectangle {
            visible: button.activeFocus
            anchors.fill: parent
            anchors.margins: -3
            radius: parent.radius > 0 ? parent.radius + 3 : 0
            color: "transparent"
            border.width: 2
            border.color: button.destructive || button.dangerGhost ? theme.red : theme.accent
        }
    }

    contentItem: RowLayout {
        id: row
        spacing: button.compact ? 6 : 8
        opacity: button.enabled || button.filled ? 1.0 : 0.45

        VaultText {
            Layout.fillWidth: true
            text: button.text
            size: button.compact ? 12 : 13
            color: !button.enabled && button.filled ? theme.secondaryForeground
                 : button.destructive ? theme.redForeground
                 : button.primary ? theme.accentForeground
                 : button.dangerGhost ? theme.red
                 : button.quiet && !button.hovered ? theme.secondaryForeground
                 : theme.foreground
            font.weight: button.filled ? Font.DemiBold : Font.Normal
            horizontalAlignment: button.keyHint.length > 0 && !button.compact ? Text.AlignLeft : Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            elide: Text.ElideRight
        }

        VaultText {
            visible: button.keyHint.length > 0 && button.filled
            text: button.keyHint
            size: 12
            color: !button.enabled ? theme.secondaryForeground
                 : button.destructive ? theme.redForeground
                 : theme.accentForeground
            opacity: button.enabled ? 0.85 : 0.7
            verticalAlignment: Text.AlignVCenter
        }

        VaultKeyCap {
            visible: button.keyHint.length > 0 && !button.filled
            text: button.keyHint
            quiet: true
        }
    }
}
