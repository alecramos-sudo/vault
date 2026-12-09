import QtQuick
import QtQuick.Controls

// Flat selector matching VaultField's surface and border, with a clean
// hairline dropdown menu instead of Material's elevated popup.
ComboBox {
    id: combo

    readonly property int chevronReserve: Math.max(28, Math.round(13 * theme.textScale) + 15)

    font.family: theme.fontFamily
    font.pixelSize: Math.round(13 * theme.textScale)
    implicitHeight: Math.round(36 * theme.textScale)
    leftPadding: LayoutMirroring.enabled ? chevronReserve : 12
    rightPadding: LayoutMirroring.enabled ? 12 : chevronReserve

    background: Rectangle {
        implicitHeight: Math.round(36 * theme.textScale)
        color: theme.darkBackground
        border.width: 1
        border.color: combo.activeFocus || combo.pressed ? theme.accent : Qt.alpha(theme.foreground, 0.18)
        radius: Math.min(4, theme.radius)
    }

    contentItem: VaultText {
        leftPadding: 0
        rightPadding: 0
        text: combo.displayText
        color: combo.enabled ? theme.brightForeground : theme.secondaryForeground
        horizontalAlignment: Text.AlignLeft
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
    }

    indicator: VaultGlyph {
        x: LayoutMirroring.enabled ? 10 : combo.width - width - 10
        anchors.verticalCenter: parent.verticalCenter
        name: "chevron-down"
        size: 13
        color: theme.secondaryForeground
    }

    delegate: ItemDelegate {
        id: row
        objectName: "comboRow_" + row.index
        required property int index
        required property var modelData
        width: ListView.view ? ListView.view.width : combo.width
        height: Math.round(32 * theme.textScale)
        highlighted: combo.highlightedIndex === index
        hoverEnabled: true

        contentItem: VaultText {
            text: row.modelData
            color: combo.currentIndex === row.index ? theme.accent
                 : row.highlighted ? theme.brightForeground
                 : theme.foreground
            font.weight: combo.currentIndex === row.index ? Font.DemiBold : Font.Normal
            horizontalAlignment: Text.AlignLeft
            verticalAlignment: Text.AlignVCenter
            elide: Text.ElideRight
        }

        background: Rectangle {
            radius: Math.min(4, theme.radius)
            color: combo.currentIndex === row.index ? Qt.alpha(theme.accent, 0.16)
                 : row.highlighted ? Qt.alpha(theme.foreground, 0.12)
                 : row.hovered ? Qt.alpha(theme.foreground, 0.06)
                 : "transparent"
            border.width: row.highlighted ? 1 : 0
            border.color: row.highlighted ? Qt.alpha(theme.accent, 0.85) : "transparent"
        }
    }

    popup: Popup {
        y: combo.height + 4
        width: combo.width
        implicitHeight: contentItem.implicitHeight + 8
        padding: 4

        background: Rectangle {
            color: theme.background
            border.width: 1
            border.color: Qt.alpha(theme.foreground, 0.2)
            radius: theme.radius
        }

        contentItem: ListView {
            clip: true
            implicitHeight: contentHeight
            model: combo.popup.visible ? combo.delegateModel : null
            currentIndex: combo.highlightedIndex
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: VaultScrollBar { }
        }
    }
}
