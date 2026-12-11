import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 960
    height: 680
    minimumWidth: 680
    minimumHeight: 480
    visible: true
    title: qsTr("Vault")
    color: theme.background
    font.family: theme.fontFamily
    font.pixelSize: Math.round(13 * theme.textScale)

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft
    readonly property bool dialogOpen: addDialog.opened || editDialog.opened || deleteDialog.opened || help.opened
    readonly property int firstSensitiveDetailFieldIndex: {
        for (let i = 0; i < backend.detailFields.length; ++i) {
            if (backend.detailFields[i].sensitive)
                return i
        }
        return -1
    }
    readonly property bool hasRevealableSecret: backend.detailPasswords.length > 0 || win.firstSensitiveDetailFieldIndex >= 0
    readonly property var itemTypes: ["login", "note", "card", "identity"]
    readonly property int topBarHeight: Math.round(52 * theme.textScale)
    readonly property int footerHeight: Math.round(32 * theme.textScale)
    readonly property int sidebarWidth: Math.round(300 * theme.textScale)
    readonly property color hairlineColor: Qt.alpha(theme.foreground, 0.12)
    readonly property color subtleHairlineColor: Qt.alpha(theme.foreground, 0.09)
    property int nextWriteRequestId: 0

    function allocateWriteRequestId() {
        win.nextWriteRequestId += 1
        return win.nextWriteRequestId
    }

    onActiveChanged: backend.setWindowActive(active)

    function localizedType(typeName) {
        if (typeName === "login") return qsTr("Login")
        if (typeName === "note") return qsTr("Note")
        if (typeName === "card") return qsTr("Card")
        if (typeName === "identity") return qsTr("Identity")
        return typeName
    }

    function formatTotpCode(code) {
        if (code.length === 6)
            return code.slice(0, 3) + " " + code.slice(3)
        if (code.length === 8)
            return code.slice(0, 4) + " " + code.slice(4)
        return code
    }

    function currentFilteredIndex() {
        for (let i = 0; i < backend.filteredItems.length; ++i) {
            const row = backend.filteredItems[i]
            if (backend.selectedItemId.length > 0 && row.itemId === backend.selectedItemId)
                return i
            if (backend.selectedItemId.length === 0 && row.title === backend.selectedTitle)
                return i
        }
        return -1
    }

    function moveSelection(delta) {
        const count = backend.filteredItems.length
        if (count === 0)
            return
        let idx = currentFilteredIndex()
        if (idx < 0)
            idx = delta > 0 ? 0 : count - 1
        else
            idx = Math.max(0, Math.min(count - 1, idx + delta))
        backend.selectIndex(idx)
        itemList.positionViewAtIndex(idx, ListView.Contain)
    }

    function submitUnlock() {
        if (passphraseField.text.length === 0 || backend.busy || !backend.hasVaults)
            return
        const candidate = passphraseField.text
        passphraseField.text = ""
        backend.unlock(candidate)
    }

    Connections {
        target: backend
        function onUnlockedChanged() {
            passphraseField.text = ""
            if (backend.unlocked) {
                Qt.callLater(function() { searchField.forceActiveFocus() })
            } else {
                addDialog.close()
                editDialog.close()
                deleteDialog.close()
                help.close()
                Qt.callLater(function() { passphraseField.forceActiveFocus() })
            }
        }
        function onSelectedTitleChanged() {
            const idx = win.currentFilteredIndex()
            if (idx >= 0)
                itemList.positionViewAtIndex(idx, ListView.Contain)
        }
        function onAddSucceeded(title, requestId) {
            if (addDialog.opened && addDialog.activeRequestId > 0 && requestId === addDialog.activeRequestId) {
                addDialog.activeRequestId = 0
                addDialog.submitting = false
                addDialog.accept()
            }
        }
        function onAddFailed(error, requestId) {
            if (addDialog.opened && addDialog.activeRequestId > 0 && requestId === addDialog.activeRequestId) {
                addDialog.activeRequestId = 0
                addDialog.submitting = false
                addDialog.errorText = error
            }
        }
        function onEditSucceeded(title, requestId) {
            if (editDialog.opened && editDialog.activeRequestId > 0 && requestId === editDialog.activeRequestId) {
                editDialog.activeRequestId = 0
                editDialog.submitting = false
                editDialog.accept()
            }
        }
        function onEditFailed(error, requestId) {
            if (editDialog.opened && editDialog.activeRequestId > 0 && requestId === editDialog.activeRequestId) {
                editDialog.activeRequestId = 0
                editDialog.submitting = false
                editDialog.errorText = error
            }
        }
    }

    Shortcut { sequence: "F1"; onActivated: help.opened ? help.close() : help.open() }
    Shortcut { sequence: "Ctrl+?"; onActivated: help.opened ? help.close() : help.open() }
    Shortcut { sequence: "Ctrl+Q"; onActivated: Qt.quit() }
    Shortcut {
        sequence: "Ctrl+L"
        context: Qt.ApplicationShortcut
        enabled: backend.unlocked
        onActivated: {
            help.close()
            backend.lock()
        }
    }
    Shortcut { sequence: "Ctrl+N"; enabled: backend.unlocked && !win.dialogOpen; onActivated: addDialog.open() }
    Shortcut { sequence: "Ctrl+E"; enabled: backend.detailReady && !win.dialogOpen; onActivated: editDialog.open() }
    Shortcut { sequence: "Ctrl+F"; enabled: backend.unlocked && !win.dialogOpen; onActivated: { searchField.forceActiveFocus(); searchField.selectAll() } }
    Shortcut { sequence: "Ctrl+R"; enabled: backend.detailReady && win.hasRevealableSecret && !win.dialogOpen; onActivated: backend.togglePasswordRevealed() }
    Shortcut { sequence: "Ctrl+U"; enabled: backend.detailReady && backend.detailUsername.length > 0 && !win.dialogOpen; onActivated: backend.copyUsername() }
    Shortcut { sequence: "Ctrl+P"; enabled: backend.detailReady && backend.detailPasswords.length > 0 && !win.dialogOpen; onActivated: backend.copyPassword(0) }
    Shortcut { sequence: "Ctrl+T"; enabled: backend.detailReady && backend.totpValid && !win.dialogOpen; onActivated: backend.copyTotp() }
    Shortcut { sequence: "Ctrl+Backspace"; enabled: backend.detailReady && !win.dialogOpen; onActivated: deleteDialog.open() }
    Shortcut { sequence: "Up"; enabled: backend.unlocked && !win.dialogOpen; onActivated: win.moveSelection(-1) }
    Shortcut { sequence: "Down"; enabled: backend.unlocked && !win.dialogOpen; onActivated: win.moveSelection(1) }
    Shortcut { sequence: "Escape"; enabled: backend.unlocked && !win.dialogOpen && backend.searchQuery.length > 0; onActivated: backend.setSearchQuery("") }

    component SectionHeading: VaultText {
        size: 11
        color: theme.secondaryForeground
        font.letterSpacing: 1.3
        font.capitalization: Font.AllUppercase
        horizontalAlignment: Text.AlignLeft
    }

    component Hairline: Rectangle {
        Layout.fillWidth: true
        implicitHeight: 1
        color: win.subtleHairlineColor
    }

    Item {
        anchors.fill: parent
        LayoutMirroring.enabled: win.rightToLeft
        LayoutMirroring.childrenInherit: true

        StackLayout {
            anchors.fill: parent
            currentIndex: backend.unlocked ? 1 : 0

            // Page 0: Locked screen
            Item {
                ColumnLayout {
                    anchors.fill: parent
                    spacing: 0

                    Item {
                        Layout.fillWidth: true
                        Layout.fillHeight: true

                        ColumnLayout {
                            anchors.centerIn: parent
                            width: Math.min(parent.width - 64, Math.round(340 * theme.textScale))
                            spacing: 12

                            VaultGlyph {
                                Layout.alignment: Qt.AlignHCenter
                                Layout.bottomMargin: 4
                                name: "lock"
                                size: 32
                                stroke: 1.5
                                color: backend.errorMessage.length > 0 ? theme.red : theme.accent
                            }

                            VaultText {
                                objectName: "unlockHeading"
                                Layout.fillWidth: true
                                Layout.bottomMargin: 6
                                horizontalAlignment: Text.AlignHCenter
                                text: qsTr("Unlock your vault")
                                size: 16
                                font.weight: Font.DemiBold
                                color: theme.brightForeground
                                wrapMode: Text.Wrap
                            }

                            VaultCombo {
                                id: vaultCombo
                                objectName: "vaultCombo"
                                Layout.fillWidth: true
                                visible: backend.vaults.length > 0
                                enabled: !backend.busy
                                model: backend.vaults
                                currentIndex: Math.max(0, backend.vaults.indexOf(backend.selectedVault))
                                onActivated: backend.setSelectedVault(currentText)
                            }

                            VaultField {
                                id: passphraseField
                                objectName: "passphraseField"
                                Layout.fillWidth: true
                                placeholderText: qsTr("Passphrase")
                                echoMode: TextInput.Password
                                enabled: !backend.busy && backend.hasVaults
                                focus: !backend.unlocked
                                onAccepted: win.submitUnlock()
                            }

                            VaultText {
                                objectName: "unlockError"
                                Layout.fillWidth: true
                                visible: backend.errorMessage.length > 0
                                text: backend.errorMessage
                                size: 12
                                color: theme.red
                                wrapMode: Text.Wrap
                                horizontalAlignment: Text.AlignHCenter
                            }

                            VaultText {
                                objectName: "unlockStatus"
                                Layout.fillWidth: true
                                visible: backend.statusMessage.length > 0 && backend.errorMessage.length === 0
                                text: backend.statusMessage
                                size: 12
                                color: theme.secondaryForeground
                                wrapMode: Text.Wrap
                                horizontalAlignment: Text.AlignHCenter
                            }

                            VaultButton {
                                id: unlockButton
                                objectName: "unlockButton"
                                Layout.fillWidth: true
                                Layout.topMargin: 2
                                text: backend.busy ? qsTr("Unlocking…") : qsTr("Unlock")
                                primary: true
                                keyHint: "⏎"
                                enabled: passphraseField.text.length > 0 && !backend.busy && backend.hasVaults
                                onClicked: win.submitUnlock()
                            }

                            VaultText {
                                objectName: "noVaultsHint"
                                Layout.fillWidth: true
                                visible: !backend.hasVaults && backend.errorMessage.length === 0
                                text: qsTr("No local vaults found. Create or enroll a vault with the vault CLI.")
                                size: 12
                                color: theme.secondaryForeground
                                wrapMode: Text.Wrap
                                horizontalAlignment: Text.AlignHCenter
                            }
                        }
                    }

                    // Quiet footer matching Plain/Omawrite
                    Item {
                        Layout.fillWidth: true
                        Layout.preferredHeight: win.footerHeight

                        Rectangle {
                            anchors.top: parent.top
                            anchors.left: parent.left
                            anchors.right: parent.right
                            height: 1
                            color: win.subtleHairlineColor
                        }

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 14
                            anchors.rightMargin: 14
                            spacing: 10

                            Item { Layout.fillWidth: true }

                            Row {
                                spacing: 6
                                HoverHandler { id: unlockHelpHover; cursorShape: Qt.PointingHandCursor }
                                TapHandler { onTapped: help.opened ? help.close() : help.open() }

                                VaultKeyCap {
                                    anchors.verticalCenter: parent.verticalCenter
                                    text: "F1"
                                    quiet: true
                                }
                                VaultText {
                                    anchors.verticalCenter: parent.verticalCenter
                                    text: qsTr("Shortcuts")
                                    size: 11.5
                                    color: unlockHelpHover.hovered ? theme.foreground : theme.secondaryForeground
                                }
                            }
                        }
                    }
                }
            }

            // Page 1: Unlocked workspace
            Item {
                ColumnLayout {
                    anchors.fill: parent
                    spacing: 0

                    // Unified top bar spanning both panes (Folio pattern)
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: win.topBarHeight
                        color: theme.background

                        RowLayout {
                            anchors.fill: parent
                            spacing: 0

                            // Left header aligned with list pane
                            Item {
                                Layout.preferredWidth: win.sidebarWidth
                                Layout.fillHeight: true

                                RowLayout {
                                    anchors.fill: parent
                                    anchors.leftMargin: 16
                                    anchors.rightMargin: 12
                                    spacing: 8

                                    VaultGlyph {
                                        name: "lock"
                                        size: 15
                                        color: theme.accent
                                    }

                                    VaultText {
                                        Layout.fillWidth: true
                                        text: backend.selectedVault.length > 0 ? backend.selectedVault : qsTr("Vault")
                                        size: 14
                                        font.weight: Font.DemiBold
                                        color: theme.brightForeground
                                        horizontalAlignment: Text.AlignLeft
                                        elide: Text.ElideRight
                                    }

                                    VaultButton {
                                        id: addButton
                                        objectName: "addButton"
                                        text: qsTr("New")
                                        keyHint: "Ctrl+N"
                                        quiet: true
                                        compact: true
                                        onClicked: addDialog.open()
                                    }
                                }
                            }

                            // Divider aligned with pane split
                            Rectangle {
                                Layout.preferredWidth: 1
                                Layout.fillHeight: true
                                color: win.hairlineColor
                            }

                            // Right header aligned with detail pane
                            Item {
                                Layout.fillWidth: true
                                Layout.fillHeight: true

                                RowLayout {
                                    anchors.fill: parent
                                    anchors.leftMargin: 28
                                    anchors.rightMargin: 16
                                    spacing: 6

                                    VaultText {
                                        objectName: "detailTitle"
                                        Layout.fillWidth: true
                                        visible: backend.hasDetail
                                        text: backend.detailTitle
                                        size: 15
                                        font.weight: Font.DemiBold
                                        color: theme.brightForeground
                                        horizontalAlignment: Text.AlignLeft
                                        elide: Text.ElideRight
                                    }

                                    Item {
                                        Layout.fillWidth: true
                                        visible: !backend.hasDetail
                                    }

                                    VaultButton {
                                        objectName: "editButton"
                                        visible: backend.hasDetail
                                        text: qsTr("Edit")
                                        keyHint: "Ctrl+E"
                                        quiet: true
                                        compact: true
                                        enabled: backend.detailReady
                                        onClicked: editDialog.open()
                                    }

                                    VaultButton {
                                        id: deleteButton
                                        objectName: "deleteButton"
                                        visible: backend.hasDetail
                                        text: qsTr("Remove")
                                        dangerGhost: true
                                        compact: true
                                        enabled: backend.detailReady
                                        onClicked: deleteDialog.open()
                                    }

                                    Rectangle {
                                        visible: backend.hasDetail
                                        Layout.preferredWidth: 1
                                        Layout.preferredHeight: 16
                                        Layout.leftMargin: 4
                                        Layout.rightMargin: 4
                                        color: win.hairlineColor
                                    }

                                    VaultButton {
                                        objectName: "lockButton"
                                        text: qsTr("Lock")
                                        keyHint: "Ctrl+L"
                                        quiet: true
                                        compact: true
                                        onClicked: backend.lock()
                                    }
                                }
                            }
                        }

                        Rectangle {
                            anchors.bottom: parent.bottom
                            anchors.left: parent.left
                            anchors.right: parent.right
                            height: 1
                            color: win.hairlineColor
                        }
                    }

                    // Main two-pane area
                    RowLayout {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        spacing: 0

                        // Left pane: search + item list on unified background
                        Item {
                            Layout.preferredWidth: win.sidebarWidth
                            Layout.fillHeight: true

                            ColumnLayout {
                                anchors.fill: parent
                                anchors.topMargin: 12
                                anchors.bottomMargin: 8
                                anchors.leftMargin: 12
                                anchors.rightMargin: 12
                                spacing: 10

                                VaultField {
                                    id: searchField
                                    objectName: "searchField"
                                    Layout.fillWidth: true
                                    placeholderText: qsTr("Search items")
                                    keyHint: "Ctrl+F"
                                    text: backend.searchQuery
                                    onTextEdited: backend.setSearchQuery(text)
                                    Keys.onUpPressed: win.moveSelection(-1)
                                    Keys.onDownPressed: win.moveSelection(1)
                                }

                                SectionHeading {
                                    objectName: "itemCount"
                                    Layout.fillWidth: true
                                    Layout.leftMargin: 4
                                    Layout.topMargin: 2
                                    text: qsTr("%Ln items", "", backend.filteredItems.length)
                                }

                                Item {
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true

                                    ListView {
                                        id: itemList
                                        objectName: "itemList"
                                        anchors.fill: parent
                                        clip: true
                                        model: backend.filteredItems
                                        spacing: 2
                                        boundsBehavior: Flickable.StopAtBounds
                                        ScrollBar.vertical: VaultScrollBar { }

                                        delegate: Item {
                                            id: rowItem
                                            required property int index
                                            required property var modelData
                                            readonly property bool selected: backend.selectedItemId.length > 0
                                                                           ? modelData.itemId === backend.selectedItemId
                                                                           : modelData.title === backend.selectedTitle

                                            width: ListView.view.width
                                            height: Math.round(36 * theme.textScale)

                                            Rectangle {
                                                anchors.fill: parent
                                                radius: Math.min(4, theme.radius)
                                                color: rowItem.selected ? Qt.alpha(theme.accent, 0.18)
                                                     : rowMouse.containsMouse ? Qt.alpha(theme.foreground, 0.05)
                                                     : "transparent"
                                            }

                                            RowLayout {
                                                anchors.fill: parent
                                                anchors.leftMargin: 10
                                                anchors.rightMargin: 10
                                                spacing: 10

                                                VaultGlyph {
                                                    name: rowItem.modelData.itemType
                                                    size: 15
                                                    color: rowItem.selected ? theme.accent : theme.secondaryForeground
                                                }

                                                VaultText {
                                                    Layout.fillWidth: true
                                                    text: rowItem.modelData.title
                                                    size: 13
                                                    color: rowItem.selected ? theme.accent : theme.foreground
                                                    font.weight: rowItem.selected ? Font.DemiBold : Font.Normal
                                                    horizontalAlignment: Text.AlignLeft
                                                    elide: Text.ElideRight
                                                }

                                                VaultText {
                                                    text: win.localizedType(rowItem.modelData.itemType)
                                                    size: 11
                                                    color: theme.secondaryForeground
                                                }
                                            }

                                            MouseArea {
                                                id: rowMouse
                                                anchors.fill: parent
                                                hoverEnabled: true
                                                onClicked: backend.selectItemById(rowItem.modelData.itemId)
                                            }
                                        }
                                    }

                                    VaultText {
                                        objectName: "emptyListLabel"
                                        anchors.centerIn: parent
                                        width: parent.width - 24
                                        visible: backend.filteredItems.length === 0
                                        horizontalAlignment: Text.AlignHCenter
                                        wrapMode: Text.Wrap
                                        size: 12
                                        color: theme.secondaryForeground
                                        text: backend.searchQuery.length > 0
                                              ? qsTr("No matching items")
                                              : qsTr("No items yet. Press Ctrl+N to add one.")
                                    }
                                }
                            }
                        }

                        // Pane hairline divider
                        Rectangle {
                            Layout.preferredWidth: 1
                            Layout.fillHeight: true
                            color: win.hairlineColor
                        }

                        // Right pane: item detail (flat sections + hairlines, no Material cards)
                        Item {
                            Layout.fillWidth: true
                            Layout.fillHeight: true

                            VaultText {
                                objectName: "selectItemPrompt"
                                anchors.centerIn: parent
                                visible: !backend.hasDetail && !backend.detailLoading
                                text: qsTr("Select an item")
                                color: theme.secondaryForeground
                                size: 13
                            }

                            BusyIndicator {
                                anchors.centerIn: parent
                                running: backend.detailLoading && !backend.hasDetail
                                visible: running
                            }

                            Flickable {
                                anchors.fill: parent
                                visible: backend.hasDetail
                                clip: true
                                contentWidth: width
                                contentHeight: detailColumn.implicitHeight + 48
                                boundsBehavior: Flickable.StopAtBounds
                                ScrollBar.vertical: VaultScrollBar { }

                                ColumnLayout {
                                    id: detailColumn
                                    width: Math.max(0, parent.width - 56)
                                    anchors.top: parent.top
                                    anchors.topMargin: 20
                                    anchors.horizontalCenter: parent.horizontalCenter
                                    spacing: 0

                                    // Quiet type subtitle
                                    RowLayout {
                                        Layout.fillWidth: true
                                        Layout.bottomMargin: 16
                                        spacing: 8

                                        VaultGlyph {
                                            name: backend.detailItemType
                                            size: 14
                                            color: theme.secondaryForeground
                                        }

                                        VaultText {
                                            Layout.fillWidth: true
                                            text: win.localizedType(backend.detailItemType)
                                            size: 12
                                            color: theme.secondaryForeground
                                            horizontalAlignment: Text.AlignLeft
                                        }
                                    }

                                    Hairline { visible: backend.detailUsername.length > 0 || backend.detailPasswords.length > 0 || backend.hasTotp || backend.detailFields.length > 0 }

                                    // Username row
                                    Item {
                                        Layout.fillWidth: true
                                        visible: backend.detailUsername.length > 0
                                        implicitHeight: usernameRow.implicitHeight + 28

                                        RowLayout {
                                            id: usernameRow
                                            anchors.left: parent.left
                                            anchors.right: parent.right
                                            anchors.verticalCenter: parent.verticalCenter
                                            spacing: 12

                                            ColumnLayout {
                                                Layout.fillWidth: true
                                                spacing: 4

                                                SectionHeading {
                                                    Layout.fillWidth: true
                                                    text: qsTr("Username")
                                                }

                                                VaultText {
                                                    objectName: "detailUsernameValue"
                                                    Layout.fillWidth: true
                                                    text: backend.detailUsername
                                                    size: 13.5
                                                    color: theme.brightForeground
                                                    horizontalAlignment: Text.AlignLeft
                                                    elide: Text.ElideRight
                                                }
                                            }

                                            VaultButton {
                                                objectName: "copyUsernameButton"
                                                text: qsTr("Copy")
                                                keyHint: "Ctrl+U"
                                                quiet: true
                                                compact: true
                                                enabled: backend.detailReady
                                                onClicked: backend.copyUsername()
                                            }
                                        }
                                    }

                                    Hairline { visible: backend.detailUsername.length > 0 && (backend.detailPasswords.length > 0 || backend.hasTotp || backend.detailFields.length > 0) }

                                    // Password row
                                    Item {
                                        Layout.fillWidth: true
                                        visible: backend.detailPasswords.length > 0
                                        implicitHeight: passwordColumn.implicitHeight + 28

                                        ColumnLayout {
                                            id: passwordColumn
                                            anchors.left: parent.left
                                            anchors.right: parent.right
                                            anchors.verticalCenter: parent.verticalCenter
                                            spacing: 6

                                            SectionHeading {
                                                Layout.fillWidth: true
                                                text: backend.detailPasswords.length > 1
                                                      ? qsTr("Password (conflicting)")
                                                      : qsTr("Password")
                                                color: backend.detailPasswords.length > 1
                                                       ? theme.red
                                                       : theme.secondaryForeground
                                            }

                                            Repeater {
                                                model: backend.detailPasswords
                                                delegate: RowLayout {
                                                    required property int index
                                                    required property string modelData
                                                    Layout.fillWidth: true
                                                    spacing: 6

                                                    VaultText {
                                                        objectName: index === 0 ? "detailPasswordValue" : ("detailPasswordValue_" + index)
                                                        Layout.fillWidth: true
                                                        // Fixed-width mask avoids leaking password length.
                                                        text: backend.passwordRevealed ? modelData : "••••••••••"
                                                        size: 13.5
                                                        color: theme.brightForeground
                                                        horizontalAlignment: Text.AlignLeft
                                                        wrapMode: Text.WrapAnywhere
                                                    }

                                                    VaultButton {
                                                        objectName: index === 0 ? "revealButton" : ("revealButton_" + index)
                                                        visible: index === 0
                                                        enabled: backend.detailReady
                                                        text: backend.passwordRevealed ? qsTr("Hide") : qsTr("Reveal")
                                                        keyHint: "Ctrl+R"
                                                        quiet: true
                                                        compact: true
                                                        onClicked: backend.togglePasswordRevealed()
                                                    }

                                                    VaultButton {
                                                        objectName: index === 0 ? "copyPasswordButton" : ("copyPasswordButton_" + index)
                                                        enabled: backend.detailReady
                                                        text: qsTr("Copy")
                                                        keyHint: index === 0 ? "Ctrl+P" : ""
                                                        quiet: true
                                                        compact: true
                                                        onClicked: backend.copyPassword(index)
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    Hairline { visible: backend.detailPasswords.length > 0 && (backend.hasTotp || backend.detailFields.length > 0) }

                                    // TOTP row
                                    Item {
                                        Layout.fillWidth: true
                                        visible: backend.hasTotp
                                        implicitHeight: totpRow.implicitHeight + 28

                                        RowLayout {
                                            id: totpRow
                                            anchors.left: parent.left
                                            anchors.right: parent.right
                                            anchors.verticalCenter: parent.verticalCenter
                                            spacing: 12

                                            ColumnLayout {
                                                Layout.fillWidth: true
                                                spacing: 6

                                                SectionHeading {
                                                    Layout.fillWidth: true
                                                    text: qsTr("One-time code")
                                                }

                                                RowLayout {
                                                    Layout.fillWidth: true
                                                    spacing: 12

                                                    VaultText {
                                                        objectName: "detailTotpValue"
                                                        text: backend.totpValid ? win.formatTotpCode(backend.totpCode) : "—"
                                                        size: 20
                                                        font.weight: Font.DemiBold
                                                        font.letterSpacing: 1.4
                                                        color: backend.totpValid ? theme.accent : theme.secondaryForeground
                                                    }

                                                    VaultText {
                                                        objectName: "detailTotpRemaining"
                                                        text: {
                                                            const _lang = translator.language
                                                            if (backend.totpValid)
                                                                return qsTr("%1 s").arg(backend.totpRemaining.toLocaleString(Qt.locale(), 'f', 0))
                                                            if (backend.totpFailed)
                                                                return qsTr("Refresh failed")
                                                            return qsTr("Refreshing…")
                                                        }
                                                        size: 12
                                                        color: (backend.totpFailed || (backend.totpValid && backend.totpRemaining <= 5))
                                                               ? theme.red
                                                               : theme.secondaryForeground
                                                    }

                                                    Item { Layout.fillWidth: true }
                                                }

                                                Rectangle {
                                                    visible: backend.totpValid
                                                    Layout.preferredWidth: Math.round(132 * theme.textScale)
                                                    Layout.preferredHeight: 2
                                                    color: Qt.alpha(theme.foreground, 0.12)
                                                    radius: Math.min(1, theme.radius)

                                                    Rectangle {
                                                        anchors.top: parent.top
                                                        anchors.bottom: parent.bottom
                                                        anchors.left: parent.left
                                                        width: parent.width * Math.max(0, Math.min(1, backend.totpRemaining / Math.max(1, backend.totpPeriod)))
                                                        color: backend.totpRemaining <= 5 ? theme.red : theme.accent
                                                        radius: parent.radius
                                                    }
                                                }
                                            }

                                            VaultButton {
                                                objectName: "retryTotpButton"
                                                visible: backend.totpFailed
                                                enabled: backend.detailReady
                                                text: qsTr("Retry")
                                                quiet: true
                                                compact: true
                                                onClicked: backend.retryTotp()
                                            }

                                            VaultButton {
                                                objectName: "copyTotpButton"
                                                text: qsTr("Copy")
                                                keyHint: "Ctrl+T"
                                                quiet: true
                                                compact: true
                                                enabled: backend.detailReady && backend.totpValid
                                                onClicked: backend.copyTotp()
                                            }
                                        }
                                    }

                                    Hairline { visible: backend.hasTotp && backend.detailFields.length > 0 }

                                    // Additional fields
                                    Item {
                                        Layout.fillWidth: true
                                        visible: backend.detailFields.length > 0
                                        implicitHeight: fieldsColumn.implicitHeight + 28

                                        ColumnLayout {
                                            id: fieldsColumn
                                            anchors.left: parent.left
                                            anchors.right: parent.right
                                            anchors.verticalCenter: parent.verticalCenter
                                            spacing: 12

                                            SectionHeading {
                                                Layout.fillWidth: true
                                                text: qsTr("Fields")
                                            }

                                            Repeater {
                                                model: backend.detailFields
                                                delegate: RowLayout {
                                                    required property int index
                                                    required property var modelData
                                                    Layout.fillWidth: true
                                                    spacing: 12

                                                    ColumnLayout {
                                                        Layout.fillWidth: true
                                                        spacing: 2

                                                        VaultText {
                                                            objectName: "detailFieldKey_" + modelData.key
                                                            Layout.fillWidth: true
                                                            text: modelData.key
                                                            size: 11.5
                                                            horizontalAlignment: Text.AlignLeft
                                                            color: theme.secondaryForeground
                                                        }

                                                        VaultText {
                                                            objectName: "detailFieldValue_" + modelData.key
                                                            Layout.fillWidth: true
                                                            text: modelData.sensitive && !backend.passwordRevealed
                                                                  ? "••••••••••"
                                                                  : modelData.value
                                                            size: 13
                                                            color: theme.foreground
                                                            horizontalAlignment: Text.AlignLeft
                                                            wrapMode: Text.Wrap
                                                        }
                                                    }

                                                    VaultButton {
                                                        objectName: "revealFieldButton_" + modelData.key
                                                        visible: modelData.sensitive
                                                        enabled: backend.detailReady
                                                        text: backend.passwordRevealed ? qsTr("Hide") : qsTr("Reveal")
                                                        keyHint: backend.detailPasswords.length === 0
                                                                 && index === win.firstSensitiveDetailFieldIndex
                                                                 ? "Ctrl+R" : ""
                                                        quiet: true
                                                        compact: true
                                                        onClicked: backend.togglePasswordRevealed()
                                                    }

                                                    VaultButton {
                                                        text: qsTr("Copy")
                                                        quiet: true
                                                        compact: true
                                                        enabled: backend.detailReady
                                                        onClicked: backend.copyField(modelData.key)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Bottom status bar (Plain/Omawrite quiet footer)
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: win.footerHeight
                        color: theme.background

                        Rectangle {
                            anchors.top: parent.top
                            anchors.left: parent.left
                            anchors.right: parent.right
                            height: 1
                            color: win.subtleHairlineColor
                        }

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 14
                            anchors.rightMargin: 14
                            spacing: 12

                            VaultText {
                                objectName: "statusBarMessage"
                                Layout.fillWidth: true
                                elide: Text.ElideRight
                                size: 11.5
                                horizontalAlignment: Text.AlignLeft
                                text: backend.errorMessage.length > 0 ? backend.errorMessage : backend.statusMessage
                                color: backend.errorMessage.length > 0 ? theme.red : theme.secondaryForeground
                            }

                            Row {
                                spacing: 6
                                HoverHandler { id: footerHelpHover; cursorShape: Qt.PointingHandCursor }
                                TapHandler { onTapped: help.opened ? help.close() : help.open() }

                                VaultKeyCap {
                                    anchors.verticalCenter: parent.verticalCenter
                                    text: "F1"
                                    quiet: true
                                }
                                VaultText {
                                    anchors.verticalCenter: parent.verticalCenter
                                    size: 11.5
                                    color: footerHelpHover.hovered ? theme.foreground : theme.secondaryForeground
                                    text: qsTr("Shortcuts")
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Add item dialog (FolioDialog styling)
    Dialog {
        id: addDialog
        objectName: "addDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        title: qsTr("New item")
        topPadding: 0
        leftPadding: 24
        rightPadding: 24
        bottomPadding: 22
        Material.roundedScale: theme.radius
        Overlay.modal: Rectangle { color: Qt.rgba(0, 0, 0, 0.55) }
        background: Rectangle {
            color: theme.background
            border.width: 1
            border.color: theme.accent
            radius: theme.radius
        }
        header: VaultText {
            LayoutMirroring.enabled: win.rightToLeft
            text: addDialog.title
            size: 16
            font.weight: Font.DemiBold
            color: theme.brightForeground
            horizontalAlignment: Text.AlignLeft
            elide: Text.ElideRight
            leftPadding: 24
            rightPadding: 24
            topPadding: 22
            bottomPadding: 14
        }

        property string errorText: ""
        property bool submitting: false
        property int activeRequestId: 0

        function resetFields() {
            addTitleField.text = ""
            addTypeCombo.currentIndex = 0
            addUsernameField.text = ""
            addPasswordField.text = ""
            addTotpField.text = ""
            addUrlField.text = ""
            addNotesField.text = ""
            addDialog.errorText = ""
            addDialog.submitting = false
            addDialog.activeRequestId = 0
        }

        onOpened: {
            resetFields()
            addTitleField.forceActiveFocus()
        }
        onAboutToHide: resetFields()
        onClosed: resetFields()

        ColumnLayout {
            spacing: 10
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Flickable {
                id: addFieldsScroll
                Layout.fillWidth: true
                Layout.preferredWidth: Math.min(win.width - 112, Math.round(400 * theme.textScale))
                Layout.preferredHeight: Math.min(addFieldsColumn.implicitHeight + 4, Math.max(120, win.height - 220))
                Layout.maximumHeight: Math.max(120, win.height - 220)
                clip: true
                contentWidth: width
                contentHeight: addFieldsColumn.implicitHeight + 4
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: VaultScrollBar { }

                ColumnLayout {
                    id: addFieldsColumn
                    y: 2
                    width: addFieldsScroll.contentHeight > addFieldsScroll.height ? addFieldsScroll.width - 8 : addFieldsScroll.width
                    spacing: 10

                    VaultField {
                        id: addTitleField
                        objectName: "addTitleField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("Title")
                        enabled: !addDialog.submitting
                    }

                    VaultCombo {
                        id: addTypeCombo
                        objectName: "addTypeCombo"
                        Layout.fillWidth: true
                        enabled: !addDialog.submitting
                        model: win.itemTypes.map(function(t) { return win.localizedType(t) })
                    }

                    VaultField {
                        id: addUsernameField
                        objectName: "addUsernameField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("Username")
                        enabled: !addDialog.submitting
                    }

                    VaultField {
                        id: addPasswordField
                        objectName: "addPasswordField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("Password")
                        echoMode: TextInput.Password
                        enabled: !addDialog.submitting
                    }

                    VaultField {
                        id: addTotpField
                        objectName: "addTotpField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("TOTP secret (optional)")
                        enabled: !addDialog.submitting
                    }

                    VaultField {
                        id: addUrlField
                        objectName: "addUrlField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("URL (optional)")
                        enabled: !addDialog.submitting
                    }

                    VaultField {
                        id: addNotesField
                        objectName: "addNotesField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("Notes (optional)")
                        enabled: !addDialog.submitting
                    }
                }
            }

            VaultText {
                id: addErrorLabel
                objectName: "addErrorLabel"
                Layout.fillWidth: true
                visible: addDialog.errorText.length > 0
                text: addDialog.errorText
                size: 12
                color: theme.red
                wrapMode: Text.Wrap
            }

            RowLayout {
                Layout.fillWidth: true
                Layout.topMargin: 8
                spacing: 10

                Item { Layout.fillWidth: true }

                VaultButton {
                    text: qsTr("Cancel")
                    onClicked: addDialog.reject()
                }

                VaultButton {
                    id: addSubmitButton
                    objectName: "addSubmitButton"
                    text: qsTr("Add")
                    primary: true
                    enabled: addTitleField.text.trim().length > 0 && !addDialog.submitting && !backend.busy
                    onClicked: {
                        addDialog.errorText = ""
                        const reqId = win.allocateWriteRequestId()
                        addDialog.activeRequestId = reqId
                        addDialog.submitting = true
                        const chosenType = win.itemTypes[addTypeCombo.currentIndex] || "login"
                        backend.addItem(addTitleField.text, chosenType, addUsernameField.text,
                                        addPasswordField.text, addTotpField.text, addUrlField.text,
                                        addNotesField.text, reqId)
                    }
                }
            }
        }
    }

    // Edit item dialog (FolioDialog styling)
    ListModel { id: editRowsModel }

    Dialog {
        id: editDialog
        objectName: "editDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        title: qsTr("Edit %1").arg(editDialog.targetTitle)
        topPadding: 0
        leftPadding: 24
        rightPadding: 24
        bottomPadding: 20
        Material.roundedScale: theme.radius
        Overlay.modal: Rectangle { color: Qt.rgba(0, 0, 0, 0.55) }
        background: Rectangle {
            color: theme.background
            border.width: 1
            border.color: theme.accent
            radius: theme.radius
        }
        header: VaultText {
            objectName: "editDialogTitle"
            LayoutMirroring.enabled: win.rightToLeft
            text: editDialog.title
            size: 16
            font.weight: Font.DemiBold
            color: theme.brightForeground
            horizontalAlignment: Text.AlignLeft
            elide: Text.ElideRight
            leftPadding: 24
            rightPadding: 24
            topPadding: 20
            bottomPadding: 12
        }

        property string targetItemId: ""
        property string targetTitle: ""
        property string originalItemType: ""
        property string errorText: ""
        property bool submitting: false
        property int activeRequestId: 0

        function isReservedFieldKey(key) {
            return key === "title" || key === "password" || key === "__deleted__"
                   || key === "__type__"
        }

        onOpened: {
            if (!backend.detailReady) {
                close()
                return
            }
            editDialog.targetItemId = backend.detailItemId
            editDialog.targetTitle = backend.detailTitle
            editDialog.originalItemType = backend.detailItemType
            editDialog.errorText = ""
            editDialog.submitting = false
            editDialog.activeRequestId = 0
            editRowsModel.clear()
            const fields = backend.editableFields()
            for (let i = 0; i < fields.length; ++i) {
                const f = fields[i]
                editRowsModel.append({ fieldKey: f.key, fieldValue: f.value, originalValue: f.value, isNew: false })
            }
            const typeIdx = win.itemTypes.indexOf(editDialog.originalItemType)
            editTypeCombo.currentIndex = typeIdx >= 0 ? typeIdx : 0
            editNewPasswordField.text = ""
            editNewKeyField.text = ""
            editNewValueField.text = ""
            editTypeCombo.forceActiveFocus()
        }

        function clearDraft() {
            editDialog.targetItemId = ""
            editDialog.targetTitle = ""
            editDialog.originalItemType = ""
            editDialog.errorText = ""
            editDialog.submitting = false
            editDialog.activeRequestId = 0
            editNewPasswordField.text = ""
            editNewKeyField.text = ""
            editNewValueField.text = ""
            editRowsModel.clear()
        }

        onAboutToHide: clearDraft()
        onClosed: clearDraft()

        ColumnLayout {
            spacing: 8
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            VaultCombo {
                id: editTypeCombo
                Layout.fillWidth: true
                Layout.preferredWidth: Math.min(win.width - 112, Math.round(440 * theme.textScale))
                enabled: !editDialog.submitting
                model: win.itemTypes.map(function(t) { return win.localizedType(t) })
            }

            Flickable {
                id: editFieldsScroll
                objectName: "editFieldsScroll"
                Layout.fillWidth: true
                Layout.preferredHeight: Math.min(editFieldsColumn.implicitHeight + 4, Math.max(72, win.height - 340))
                Layout.maximumHeight: Math.max(72, win.height - 340)
                clip: true
                contentWidth: width
                contentHeight: editFieldsColumn.implicitHeight + 4
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: VaultScrollBar { }

                ColumnLayout {
                    id: editFieldsColumn
                    y: 2
                    width: editFieldsScroll.contentHeight > editFieldsScroll.height ? editFieldsScroll.width - 8 : editFieldsScroll.width
                    spacing: 8

                    Repeater {
                        id: editRowsRepeater
                        model: editRowsModel
                        delegate: RowLayout {
                            required property int index
                            required property string fieldKey
                            required property string fieldValue
                            property alias valueField: editRowValueField
                            Layout.fillWidth: true
                            spacing: 10

                            VaultText {
                                Layout.preferredWidth: Math.round(104 * theme.textScale)
                                text: fieldKey
                                size: 12
                                horizontalAlignment: Text.AlignLeft
                                elide: Text.ElideRight
                                color: theme.secondaryForeground
                            }

                            VaultField {
                                id: editRowValueField
                                objectName: "editFieldInput_" + fieldKey
                                Layout.fillWidth: true
                                text: fieldValue
                                enabled: !editDialog.submitting
                                placeholderText: qsTr("Value")
                                onTextEdited: editRowsModel.setProperty(index, "fieldValue", text)
                            }
                        }
                    }
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                VaultField {
                    id: editNewKeyField
                    objectName: "editNewKeyField"
                    Layout.preferredWidth: Math.round(112 * theme.textScale)
                    enabled: !editDialog.submitting
                    placeholderText: qsTr("New field")
                }

                VaultField {
                    id: editNewValueField
                    objectName: "editNewValueField"
                    Layout.fillWidth: true
                    enabled: !editDialog.submitting
                    placeholderText: qsTr("Value")
                }

                VaultButton {
                    objectName: "editAddFieldButton"
                    text: qsTr("Add")
                    enabled: editNewKeyField.text.trim().length > 0 && !editDialog.submitting
                    onClicked: {
                        const k = editNewKeyField.text.trim()
                        if (k.length === 0)
                            return
                        if (k.indexOf("=") >= 0) {
                            editDialog.errorText = qsTr("Field names cannot be empty or contain '='.")
                            return
                        }
                        if (editDialog.isReservedFieldKey(k)) {
                            editDialog.errorText = qsTr("Reserved internal field names cannot be edited.")
                            return
                        }
                        for (let i = 0; i < editRowsModel.count; ++i) {
                            if (editRowsModel.get(i).fieldKey === k) {
                                editDialog.errorText = qsTr("Field \"%1\" already exists. Edit the existing row instead.").arg(k)
                                const existing = editRowsRepeater.itemAt(i)
                                if (existing && existing.valueField) {
                                    const rowTop = existing.y
                                    const rowBottom = existing.y + existing.height
                                    if (rowTop < editFieldsScroll.contentY)
                                        editFieldsScroll.contentY = Math.max(0, rowTop)
                                    else if (rowBottom > editFieldsScroll.contentY + editFieldsScroll.height)
                                        editFieldsScroll.contentY = Math.max(0, rowBottom - editFieldsScroll.height)
                                    existing.valueField.forceActiveFocus()
                                }
                                return
                            }
                        }
                        editDialog.errorText = ""
                        editRowsModel.append({
                            fieldKey: k,
                            fieldValue: editNewValueField.text,
                            originalValue: "",
                            isNew: true
                        })
                        editNewKeyField.text = ""
                        editNewValueField.text = ""
                    }
                }
            }

            VaultField {
                id: editNewPasswordField
                objectName: "editNewPasswordField"
                Layout.fillWidth: true
                enabled: !editDialog.submitting
                placeholderText: qsTr("New password (leave blank to keep)")
                echoMode: TextInput.Password
            }

            VaultText {
                id: editErrorLabel
                objectName: "editErrorLabel"
                Layout.fillWidth: true
                visible: editDialog.errorText.length > 0
                text: editDialog.errorText
                size: 12
                color: theme.red
                wrapMode: Text.Wrap
            }

            RowLayout {
                Layout.fillWidth: true
                Layout.topMargin: 6
                spacing: 10

                Item { Layout.fillWidth: true }

                VaultButton {
                    text: qsTr("Cancel")
                    onClicked: editDialog.reject()
                }

                VaultButton {
                    id: editSaveButton
                    objectName: "editSaveButton"
                    text: qsTr("Save")
                    primary: true
                    enabled: editDialog.targetTitle.length > 0 && !editDialog.submitting && !backend.busy
                    onClicked: {
                        editDialog.errorText = ""
                        const out = []
                        for (let i = 0; i < editRowsModel.count; ++i) {
                            const row = editRowsModel.get(i)
                            if (row.isNew || row.fieldValue !== row.originalValue) {
                                out.push({
                                    key: row.fieldKey,
                                    value: row.fieldValue,
                                    originalValue: row.originalValue,
                                    isNew: row.isNew
                                })
                            }
                        }
                        const chosenType = win.itemTypes[editTypeCombo.currentIndex] || editDialog.originalItemType
                        const typeUpdate = chosenType !== editDialog.originalItemType ? chosenType : ""
                        const reqId = win.allocateWriteRequestId()
                        editDialog.activeRequestId = reqId
                        editDialog.submitting = true
                        backend.editItem(editDialog.targetTitle, typeUpdate, out, editNewPasswordField.text, reqId)
                    }
                }
            }
        }
    }

    // Delete confirmation dialog (Folio ConfirmDialog: red border, Escape cancels)
    Dialog {
        id: deleteDialog
        objectName: "deleteDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        title: qsTr("Remove item")
        topPadding: 0
        leftPadding: 24
        rightPadding: 24
        bottomPadding: 22
        Material.roundedScale: theme.radius
        Overlay.modal: Rectangle { color: Qt.rgba(0, 0, 0, 0.55) }
        background: Rectangle {
            color: theme.background
            border.width: 1
            border.color: theme.red
            radius: theme.radius
        }
        header: VaultText {
            LayoutMirroring.enabled: win.rightToLeft
            text: deleteDialog.title
            size: 16
            font.weight: Font.DemiBold
            color: theme.brightForeground
            horizontalAlignment: Text.AlignLeft
            elide: Text.ElideRight
            leftPadding: 24
            rightPadding: 24
            topPadding: 22
            bottomPadding: 12
        }

        property string targetItemId: ""
        property string targetTitle: ""

        onOpened: {
            if (!backend.detailReady) {
                close()
                return
            }
            deleteDialog.targetItemId = backend.detailItemId
            deleteDialog.targetTitle = backend.detailTitle
        }

        onClosed: {
            deleteDialog.targetItemId = ""
            deleteDialog.targetTitle = ""
        }

        ColumnLayout {
            spacing: 16
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            VaultText {
                objectName: "deletePromptLabel"
                Layout.fillWidth: true
                Layout.preferredWidth: Math.min(win.width - 112, Math.round(360 * theme.textScale))
                horizontalAlignment: Text.AlignLeft
                wrapMode: Text.Wrap
                text: qsTr("Remove \"%1\" from this vault?").arg(deleteDialog.targetTitle)
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 10

                Item { Layout.fillWidth: true }

                VaultButton {
                    text: qsTr("Cancel")
                    onClicked: deleteDialog.reject()
                }

                VaultButton {
                    id: confirmDeleteButton
                    objectName: "confirmDeleteButton"
                    text: qsTr("Remove")
                    destructive: true
                    enabled: deleteDialog.targetTitle.length > 0 && !backend.busy
                    onClicked: {
                        backend.removeItem(deleteDialog.targetTitle)
                        deleteDialog.accept()
                    }
                }
            }
        }
    }

    // Shortcuts overlay (Folio HelpOverlay pattern: grouped, keycaps on right)
    Popup {
        id: help
        objectName: "help"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        padding: 24
        width: Math.min(win.width - 48, Math.round(540 * theme.textScale))
        Overlay.modal: Rectangle { color: Qt.rgba(0, 0, 0, 0.55) }
        background: Rectangle {
            color: theme.background
            border.width: 1
            border.color: Qt.alpha(theme.foreground, 0.18)
            radius: theme.radius
        }

        readonly property var groups: [
            {
                title: qsTr("Vault"),
                rows: [
                    { action: qsTr("Lock vault"), ways: [["Ctrl", "L"]] },
                    { action: qsTr("Focus search"), ways: [["Ctrl", "F"]] },
                    { action: qsTr("Show or hide shortcuts"), ways: [["F1"], ["Ctrl", "?"]] },
                    { action: qsTr("Quit"), ways: [["Ctrl", "Q"]] }
                ]
            },
            {
                title: qsTr("Items"),
                rows: [
                    { action: qsTr("New item"), ways: [["Ctrl", "N"]] },
                    { action: qsTr("Edit selected item"), ways: [["Ctrl", "E"]] },
                    { action: qsTr("Remove selected item"), ways: [["Ctrl", "Backspace"]] },
                    { action: qsTr("Select previous or next item"), ways: [["↑"], ["↓"]] }
                ]
            },
            {
                title: qsTr("Secrets"),
                rows: [
                    { action: qsTr("Reveal or hide password"), ways: [["Ctrl", "R"]] },
                    { action: qsTr("Copy username"), ways: [["Ctrl", "U"]] },
                    { action: qsTr("Copy password"), ways: [["Ctrl", "P"]] },
                    { action: qsTr("Copy one-time code"), ways: [["Ctrl", "T"]] }
                ]
            }
        ]

        ColumnLayout {
            anchors.fill: parent
            spacing: 16
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            RowLayout {
                Layout.fillWidth: true
                spacing: 12

                VaultText {
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignLeft
                    text: qsTr("Keyboard shortcuts")
                    size: 16
                    font.weight: Font.DemiBold
                    color: theme.brightForeground
                    elide: Text.ElideRight
                }

                VaultText {
                    text: qsTr("Escape closes")
                    size: 12
                    color: theme.secondaryForeground
                }
            }

            Flickable {
                Layout.fillWidth: true
                Layout.preferredHeight: Math.min(helpGroupsColumn.implicitHeight, Math.max(160, win.height - 140))
                clip: true
                contentWidth: width
                contentHeight: helpGroupsColumn.implicitHeight
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: VaultScrollBar { }

                ColumnLayout {
                    id: helpGroupsColumn
                    width: parent.width
                    spacing: 16

                    Repeater {
                        model: help.groups
                        delegate: ColumnLayout {
                            id: helpGroup
                            required property var modelData
                            Layout.fillWidth: true
                            spacing: 4

                            SectionHeading {
                                Layout.fillWidth: true
                                Layout.bottomMargin: 2
                                text: helpGroup.modelData.title
                            }

                            Repeater {
                                model: helpGroup.modelData.rows
                                delegate: RowLayout {
                                    id: helpRow
                                    required property var modelData
                                    Layout.fillWidth: true
                                    Layout.preferredHeight: Math.round(26 * theme.textScale)
                                    spacing: 16

                                    VaultText {
                                        Layout.fillWidth: true
                                        horizontalAlignment: Text.AlignLeft
                                        text: helpRow.modelData.action
                                        size: 13
                                        color: theme.foreground
                                        elide: Text.ElideRight
                                    }

                                    Row {
                                        spacing: 6
                                        LayoutMirroring.enabled: false
                                        LayoutMirroring.childrenInherit: true
                                        Repeater {
                                            model: helpRow.modelData.ways
                                            delegate: Row {
                                                id: wayRow
                                                required property var modelData
                                                required property int index
                                                spacing: 4

                                                VaultText {
                                                    visible: wayRow.index > 0
                                                    anchors.verticalCenter: parent.verticalCenter
                                                    text: "/"
                                                    size: 12
                                                    color: theme.secondaryForeground
                                                }

                                                Repeater {
                                                    model: wayRow.modelData
                                                    delegate: VaultKeyCap {
                                                        required property string modelData
                                                        text: modelData
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
