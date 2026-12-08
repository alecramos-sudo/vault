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

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft
    readonly property bool dialogOpen: addDialog.opened || editDialog.opened || deleteDialog.opened || help.opened
    readonly property var itemTypes: ["login", "note", "card", "identity"]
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
    Shortcut { sequence: "Ctrl+R"; enabled: backend.detailReady && backend.detailPasswords.length > 0 && !win.dialogOpen; onActivated: backend.togglePasswordRevealed() }
    Shortcut { sequence: "Ctrl+U"; enabled: backend.detailReady && backend.detailUsername.length > 0 && !win.dialogOpen; onActivated: backend.copyUsername() }
    Shortcut { sequence: "Ctrl+P"; enabled: backend.detailReady && backend.detailPasswords.length > 0 && !win.dialogOpen; onActivated: backend.copyPassword(0) }
    Shortcut { sequence: "Ctrl+T"; enabled: backend.detailReady && backend.totpValid && !win.dialogOpen; onActivated: backend.copyTotp() }
    Shortcut { sequence: "Ctrl+Backspace"; enabled: backend.detailReady && !win.dialogOpen; onActivated: deleteDialog.open() }
    Shortcut { sequence: "Up"; enabled: backend.unlocked && !win.dialogOpen; onActivated: win.moveSelection(-1) }
    Shortcut { sequence: "Down"; enabled: backend.unlocked && !win.dialogOpen; onActivated: win.moveSelection(1) }
    Shortcut { sequence: "Escape"; enabled: backend.unlocked && !win.dialogOpen && backend.searchQuery.length > 0; onActivated: backend.setSearchQuery("") }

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
                    anchors.centerIn: parent
                    width: Math.min(parent.width - 64, 380)
                    spacing: 16

                    Image {
                        Layout.alignment: Qt.AlignHCenter
                        source: "qrc:/vaultui.svg"
                        sourceSize.width: 56
                        sourceSize.height: 56
                        Layout.preferredWidth: 56
                        Layout.preferredHeight: 56
                    }

                    Label {
                        objectName: "unlockHeading"
                        Layout.fillWidth: true
                        horizontalAlignment: Text.AlignHCenter
                        text: qsTr("Unlock your vault")
                        font.pixelSize: 24
                        font.bold: true
                        wrapMode: Text.Wrap
                    }

                    ComboBox {
                        id: vaultCombo
                        objectName: "vaultCombo"
                        Layout.fillWidth: true
                        visible: backend.vaults.length > 0
                        enabled: !backend.busy
                        model: backend.vaults
                        currentIndex: Math.max(0, backend.vaults.indexOf(backend.selectedVault))
                        Material.roundedScale: theme.radius
                        onActivated: backend.setSelectedVault(currentText)
                    }

                    TextField {
                        id: passphraseField
                        objectName: "passphraseField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("Passphrase")
                        echoMode: TextInput.Password
                        enabled: !backend.busy && backend.hasVaults
                        focus: !backend.unlocked
                        Material.roundedScale: theme.radius
                        onAccepted: win.submitUnlock()
                    }

                    Label {
                        objectName: "unlockError"
                        Layout.fillWidth: true
                        visible: backend.errorMessage.length > 0
                        text: backend.errorMessage
                        textFormat: Text.PlainText
                        color: theme.colors.red
                        wrapMode: Text.Wrap
                        horizontalAlignment: Text.AlignHCenter
                    }

                    Label {
                        objectName: "unlockStatus"
                        Layout.fillWidth: true
                        visible: backend.statusMessage.length > 0 && backend.errorMessage.length === 0
                        text: backend.statusMessage
                        textFormat: Text.PlainText
                        color: theme.colors.muted || theme.foreground
                        wrapMode: Text.Wrap
                        horizontalAlignment: Text.AlignHCenter
                    }

                    Button {
                        id: unlockButton
                        objectName: "unlockButton"
                        Layout.fillWidth: true
                        text: backend.busy ? qsTr("Unlocking…") : qsTr("Unlock")
                        highlighted: true
                        enabled: passphraseField.text.length > 0 && !backend.busy && backend.hasVaults
                        Material.roundedScale: theme.radius
                        onClicked: win.submitUnlock()
                        contentItem: Label {
                            text: unlockButton.text
                            font: unlockButton.font
                            color: unlockButton.enabled ? theme.accentForeground : (theme.colors.muted || theme.foreground)
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                        }
                    }

                    Label {
                        objectName: "noVaultsHint"
                        Layout.fillWidth: true
                        visible: !backend.hasVaults && backend.errorMessage.length === 0
                        text: qsTr("No local vaults found. Create or enroll a vault with the vault CLI.")
                        color: theme.colors.muted || theme.foreground
                        wrapMode: Text.Wrap
                        horizontalAlignment: Text.AlignHCenter
                    }

                    Label {
                        Layout.fillWidth: true
                        Layout.topMargin: 8
                        horizontalAlignment: Text.AlignHCenter
                        text: qsTr("Press F1 for shortcuts")
                        font.pixelSize: 12
                        color: theme.colors.muted || theme.foreground
                    }
                }
            }

            // Page 1: Unlocked workspace
            Item {
                ColumnLayout {
                    anchors.fill: parent
                    spacing: 0

                    RowLayout {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        spacing: 0

                        // Left pane: header, search, item list
                        Rectangle {
                            Layout.preferredWidth: 300
                            Layout.fillHeight: true
                            color: theme.colors.lighter_background || theme.background

                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 12
                                spacing: 8

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 6

                                    Label {
                                        Layout.fillWidth: true
                                        text: backend.selectedVault.length > 0 ? backend.selectedVault : qsTr("Vault")
                                        textFormat: Text.PlainText
                                        font.pixelSize: 16
                                        font.bold: true
                                        elide: Text.ElideRight
                                    }

                                    Button {
                                        id: addButton
                                        objectName: "addButton"
                                        text: qsTr("New")
                                        highlighted: true
                                        Material.roundedScale: theme.radius
                                        focusPolicy: Qt.NoFocus
                                        onClicked: addDialog.open()
                                        contentItem: Label {
                                            text: addButton.text
                                            font: addButton.font
                                            color: theme.accentForeground
                                            horizontalAlignment: Text.AlignHCenter
                                            verticalAlignment: Text.AlignVCenter
                                        }
                                    }

                                    Button {
                                        objectName: "lockButton"
                                        text: qsTr("Lock")
                                        flat: true
                                        Material.roundedScale: theme.radius
                                        focusPolicy: Qt.NoFocus
                                        onClicked: backend.lock()
                                    }
                                }

                                TextField {
                                    id: searchField
                                    objectName: "searchField"
                                    Layout.fillWidth: true
                                    placeholderText: qsTr("Search items")
                                    text: backend.searchQuery
                                    Material.roundedScale: theme.radius
                                    onTextEdited: backend.setSearchQuery(text)
                                    Keys.onUpPressed: win.moveSelection(-1)
                                    Keys.onDownPressed: win.moveSelection(1)
                                }

                                Label {
                                    objectName: "itemCount"
                                    Layout.fillWidth: true
                                    text: qsTr("%Ln items", "", backend.filteredItems.length)
                                    font.pixelSize: 12
                                    color: theme.colors.muted || theme.foreground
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

                                        delegate: Rectangle {
                                            required property int index
                                            required property var modelData
                                            readonly property bool selected: backend.selectedItemId.length > 0
                                                                           ? modelData.itemId === backend.selectedItemId
                                                                           : modelData.title === backend.selectedTitle

                                            width: ListView.view.width
                                            height: 48
                                            radius: Math.min(4, theme.radius)
                                            color: selected ? theme.colors.selection : "transparent"

                                            RowLayout {
                                                anchors.fill: parent
                                                anchors.leftMargin: 12
                                                anchors.rightMargin: 12
                                                spacing: 8

                                                Label {
                                                    Layout.fillWidth: true
                                                    text: modelData.title
                                                    textFormat: Text.PlainText
                                                    font.bold: selected
                                                    horizontalAlignment: Text.AlignLeft
                                                    elide: Text.ElideRight
                                                }

                                                Label {
                                                    text: win.localizedType(modelData.itemType)
                                                    textFormat: Text.PlainText
                                                    font.pixelSize: 11
                                                    color: theme.colors.muted || theme.foreground
                                                }
                                            }

                                            MouseArea {
                                                anchors.fill: parent
                                                onClicked: backend.selectItemById(modelData.itemId)
                                            }
                                        }
                                    }

                                    Label {
                                        objectName: "emptyListLabel"
                                        anchors.centerIn: parent
                                        width: parent.width - 24
                                        visible: backend.filteredItems.length === 0
                                        horizontalAlignment: Text.AlignHCenter
                                        wrapMode: Text.Wrap
                                        color: theme.colors.muted || theme.foreground
                                        text: backend.searchQuery.length > 0
                                              ? qsTr("No matching items")
                                              : qsTr("No items yet. Press Ctrl+N to add one.")
                                    }
                                }
                            }
                        }

                        // Pane divider
                        Rectangle {
                            Layout.preferredWidth: 1
                            Layout.fillHeight: true
                            color: theme.colors.selection
                        }

                        // Right pane: item detail
                        Item {
                            Layout.fillWidth: true
                            Layout.fillHeight: true

                            Label {
                                objectName: "selectItemPrompt"
                                anchors.centerIn: parent
                                visible: !backend.hasDetail && !backend.detailLoading
                                text: qsTr("Select an item")
                                color: theme.colors.muted || theme.foreground
                                font.pixelSize: 16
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

                                ColumnLayout {
                                    id: detailColumn
                                    width: parent.width - 56
                                    anchors.top: parent.top
                                    anchors.topMargin: 24
                                    anchors.horizontalCenter: parent.horizontalCenter
                                    spacing: 16

                                    // Item header
                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: 12

                                        ColumnLayout {
                                            Layout.fillWidth: true
                                            spacing: 4

                                            Label {
                                                objectName: "detailTitle"
                                                Layout.fillWidth: true
                                                text: backend.detailTitle
                                                textFormat: Text.PlainText
                                                font.pixelSize: 24
                                                font.bold: true
                                                horizontalAlignment: Text.AlignLeft
                                                elide: Text.ElideRight
                                            }

                                            Label {
                                                Layout.fillWidth: true
                                                text: win.localizedType(backend.detailItemType)
                                                textFormat: Text.PlainText
                                                font.pixelSize: 12
                                                horizontalAlignment: Text.AlignLeft
                                                color: theme.colors.muted || theme.foreground
                                            }
                                        }

                                        Button {
                                            objectName: "editButton"
                                            text: qsTr("Edit")
                                            enabled: backend.detailReady
                                            Material.roundedScale: theme.radius
                                            focusPolicy: Qt.NoFocus
                                            onClicked: editDialog.open()
                                        }

                                        Button {
                                            id: deleteButton
                                            objectName: "deleteButton"
                                            text: qsTr("Remove")
                                            flat: true
                                            enabled: backend.detailReady
                                            Material.roundedScale: theme.radius
                                            focusPolicy: Qt.NoFocus
                                            onClicked: deleteDialog.open()
                                            contentItem: Label {
                                                text: deleteButton.text
                                                font: deleteButton.font
                                                color: deleteButton.enabled ? theme.colors.red : (theme.colors.muted || theme.foreground)
                                                horizontalAlignment: Text.AlignHCenter
                                                verticalAlignment: Text.AlignVCenter
                                            }
                                        }
                                    }

                                    // Username card
                                    Rectangle {
                                        Layout.fillWidth: true
                                        visible: backend.detailUsername.length > 0
                                        implicitHeight: usernameRow.implicitHeight + 24
                                        radius: theme.radius
                                        color: theme.colors.lighter_background || theme.background
                                        border.color: theme.colors.selection

                                        RowLayout {
                                            id: usernameRow
                                            anchors.fill: parent
                                            anchors.margins: 12
                                            spacing: 12

                                            ColumnLayout {
                                                Layout.fillWidth: true
                                                spacing: 2

                                                Label {
                                                    Layout.fillWidth: true
                                                    text: qsTr("Username")
                                                    font.pixelSize: 12
                                                    horizontalAlignment: Text.AlignLeft
                                                    color: theme.colors.muted || theme.foreground
                                                }

                                                Label {
                                                    objectName: "detailUsernameValue"
                                                    Layout.fillWidth: true
                                                    text: backend.detailUsername
                                                    textFormat: Text.PlainText
                                                    horizontalAlignment: Text.AlignLeft
                                                    elide: Text.ElideRight
                                                }
                                            }

                                            Button {
                                                objectName: "copyUsernameButton"
                                                text: qsTr("Copy")
                                                enabled: backend.detailReady
                                                Material.roundedScale: theme.radius
                                                focusPolicy: Qt.NoFocus
                                                onClicked: backend.copyUsername()
                                            }
                                        }
                                    }

                                    // Password card
                                    Rectangle {
                                        Layout.fillWidth: true
                                        visible: backend.detailPasswords.length > 0
                                        implicitHeight: passwordColumn.implicitHeight + 24
                                        radius: theme.radius
                                        color: theme.colors.lighter_background || theme.background
                                        border.color: theme.colors.selection

                                        ColumnLayout {
                                            id: passwordColumn
                                            anchors.fill: parent
                                            anchors.margins: 12
                                            spacing: 6

                                            Label {
                                                Layout.fillWidth: true
                                                text: backend.detailPasswords.length > 1
                                                      ? qsTr("Password (conflicting)")
                                                      : qsTr("Password")
                                                font.pixelSize: 12
                                                horizontalAlignment: Text.AlignLeft
                                                color: backend.detailPasswords.length > 1
                                                       ? theme.colors.red
                                                       : (theme.colors.muted || theme.foreground)
                                            }

                                            Repeater {
                                                model: backend.detailPasswords
                                                delegate: RowLayout {
                                                    required property int index
                                                    required property string modelData
                                                    Layout.fillWidth: true
                                                    spacing: 8

                                                    Label {
                                                        objectName: index === 0 ? "detailPasswordValue" : ("detailPasswordValue_" + index)
                                                        Layout.fillWidth: true
                                                        // Fixed-width mask avoids leaking password length.
                                                        text: backend.passwordRevealed ? modelData : "••••••••••"
                                                        textFormat: Text.PlainText
                                                        font.family: "monospace"
                                                        horizontalAlignment: Text.AlignLeft
                                                        wrapMode: Text.WrapAnywhere
                                                    }

                                                    Button {
                                                        objectName: index === 0 ? "revealButton" : ("revealButton_" + index)
                                                        visible: index === 0
                                                        enabled: backend.detailReady
                                                        text: backend.passwordRevealed ? qsTr("Hide") : qsTr("Reveal")
                                                        flat: true
                                                        Material.roundedScale: theme.radius
                                                        focusPolicy: Qt.NoFocus
                                                        onClicked: backend.togglePasswordRevealed()
                                                    }

                                                    Button {
                                                        objectName: index === 0 ? "copyPasswordButton" : ("copyPasswordButton_" + index)
                                                        enabled: backend.detailReady
                                                        text: qsTr("Copy")
                                                        Material.roundedScale: theme.radius
                                                        focusPolicy: Qt.NoFocus
                                                        onClicked: backend.copyPassword(index)
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    // TOTP card
                                    Rectangle {
                                        Layout.fillWidth: true
                                        visible: backend.hasTotp
                                        implicitHeight: totpRow.implicitHeight + 24
                                        radius: theme.radius
                                        color: theme.colors.lighter_background || theme.background
                                        border.color: theme.colors.selection

                                        RowLayout {
                                            id: totpRow
                                            anchors.fill: parent
                                            anchors.margins: 12
                                            spacing: 12

                                            ColumnLayout {
                                                Layout.fillWidth: true
                                                spacing: 2

                                                Label {
                                                    Layout.fillWidth: true
                                                    text: qsTr("One-time code")
                                                    font.pixelSize: 12
                                                    horizontalAlignment: Text.AlignLeft
                                                    color: theme.colors.muted || theme.foreground
                                                }

                                                RowLayout {
                                                    Layout.fillWidth: true
                                                    spacing: 12

                                                    Label {
                                                        objectName: "detailTotpValue"
                                                        text: backend.totpValid ? win.formatTotpCode(backend.totpCode) : "—"
                                                        textFormat: Text.PlainText
                                                        font.family: "monospace"
                                                        font.pixelSize: 20
                                                        font.bold: true
                                                        color: backend.totpValid ? theme.accent : (theme.colors.muted || theme.foreground)
                                                    }

                                                    Label {
                                                        objectName: "detailTotpRemaining"
                                                        text: {
                                                            const _lang = translator.language
                                                            if (backend.totpValid)
                                                                return qsTr("%1 s").arg(backend.totpRemaining.toLocaleString(Qt.locale(), 'f', 0))
                                                            if (backend.totpFailed)
                                                                return qsTr("Refresh failed")
                                                            return qsTr("Refreshing…")
                                                        }
                                                        textFormat: Text.PlainText
                                                        font.pixelSize: 12
                                                        color: (backend.totpFailed || (backend.totpValid && backend.totpRemaining <= 5))
                                                               ? theme.colors.red
                                                               : (theme.colors.muted || theme.foreground)
                                                    }

                                                    Item { Layout.fillWidth: true }
                                                }
                                            }

                                            Button {
                                                objectName: "retryTotpButton"
                                                visible: backend.totpFailed
                                                enabled: backend.detailReady
                                                text: qsTr("Retry")
                                                flat: true
                                                Material.roundedScale: theme.radius
                                                focusPolicy: Qt.NoFocus
                                                onClicked: backend.retryTotp()
                                            }

                                            Button {
                                                objectName: "copyTotpButton"
                                                text: qsTr("Copy")
                                                enabled: backend.detailReady && backend.totpValid
                                                Material.roundedScale: theme.radius
                                                focusPolicy: Qt.NoFocus
                                                onClicked: backend.copyTotp()
                                            }
                                        }
                                    }

                                    // Additional fields
                                    Rectangle {
                                        Layout.fillWidth: true
                                        visible: backend.detailFields.length > 0
                                        implicitHeight: fieldsColumn.implicitHeight + 24
                                        radius: theme.radius
                                        color: theme.colors.lighter_background || theme.background
                                        border.color: theme.colors.selection

                                        ColumnLayout {
                                            id: fieldsColumn
                                            anchors.fill: parent
                                            anchors.margins: 12
                                            spacing: 10

                                            Label {
                                                Layout.fillWidth: true
                                                text: qsTr("Fields")
                                                font.pixelSize: 12
                                                horizontalAlignment: Text.AlignLeft
                                                color: theme.colors.muted || theme.foreground
                                            }

                                            Repeater {
                                                model: backend.detailFields
                                                delegate: RowLayout {
                                                    required property var modelData
                                                    Layout.fillWidth: true
                                                    spacing: 12

                                                    ColumnLayout {
                                                        Layout.fillWidth: true
                                                        spacing: 2

                                                        Label {
                                                            objectName: "detailFieldKey_" + modelData.key
                                                            Layout.fillWidth: true
                                                            text: modelData.key
                                                            textFormat: Text.PlainText
                                                            font.pixelSize: 12
                                                            horizontalAlignment: Text.AlignLeft
                                                            color: theme.colors.muted || theme.foreground
                                                        }

                                                        Label {
                                                            objectName: "detailFieldValue_" + modelData.key
                                                            Layout.fillWidth: true
                                                            text: modelData.sensitive && !backend.passwordRevealed
                                                                  ? "••••••••••"
                                                                  : modelData.value
                                                            textFormat: Text.PlainText
                                                            horizontalAlignment: Text.AlignLeft
                                                            wrapMode: Text.Wrap
                                                        }
                                                    }

                                                    Button {
                                                        text: qsTr("Copy")
                                                        flat: true
                                                        enabled: backend.detailReady
                                                        Material.roundedScale: theme.radius
                                                        focusPolicy: Qt.NoFocus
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

                    // Bottom status bar
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 34
                        color: theme.colors.lighter_background || theme.background

                        Rectangle {
                            anchors.top: parent.top
                            anchors.left: parent.left
                            anchors.right: parent.right
                            height: 1
                            color: theme.colors.selection
                        }

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 12
                            anchors.rightMargin: 12
                            spacing: 12

                            Label {
                                objectName: "statusBarMessage"
                                Layout.fillWidth: true
                                elide: Text.ElideRight
                                font.pixelSize: 12
                                text: backend.errorMessage.length > 0 ? backend.errorMessage : backend.statusMessage
                                textFormat: Text.PlainText
                                color: backend.errorMessage.length > 0
                                       ? theme.colors.red
                                       : (theme.colors.muted || theme.foreground)
                            }

                            Label {
                                font.pixelSize: 12
                                color: theme.colors.muted || theme.foreground
                                text: qsTr("F1 Shortcuts")
                            }
                        }
                    }
                }
            }
        }
    }

    // Add item dialog
    Dialog {
        id: addDialog
        objectName: "addDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        title: qsTr("New item")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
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
                Layout.fillWidth: true
                Layout.preferredWidth: 380
                Layout.preferredHeight: Math.min(addFieldsColumn.implicitHeight + 12, Math.max(120, win.height - 220))
                Layout.maximumHeight: Math.max(120, win.height - 220)
                clip: true
                contentWidth: width
                contentHeight: addFieldsColumn.implicitHeight + 12
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                ColumnLayout {
                    id: addFieldsColumn
                    y: 8
                    width: parent.width - 8
                    spacing: 10

                    TextField {
                        id: addTitleField
                        objectName: "addTitleField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("Title")
                        enabled: !addDialog.submitting
                        Material.roundedScale: theme.radius
                    }

                    ComboBox {
                        id: addTypeCombo
                        objectName: "addTypeCombo"
                        Layout.fillWidth: true
                        enabled: !addDialog.submitting
                        model: win.itemTypes.map(function(t) { return win.localizedType(t) })
                        Material.roundedScale: theme.radius
                    }

                    TextField {
                        id: addUsernameField
                        objectName: "addUsernameField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("Username")
                        enabled: !addDialog.submitting
                        Material.roundedScale: theme.radius
                    }

                    TextField {
                        id: addPasswordField
                        objectName: "addPasswordField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("Password")
                        echoMode: TextInput.Password
                        enabled: !addDialog.submitting
                        Material.roundedScale: theme.radius
                    }

                    TextField {
                        id: addTotpField
                        objectName: "addTotpField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("TOTP secret (optional)")
                        enabled: !addDialog.submitting
                        Material.roundedScale: theme.radius
                    }

                    TextField {
                        id: addUrlField
                        objectName: "addUrlField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("URL (optional)")
                        enabled: !addDialog.submitting
                        Material.roundedScale: theme.radius
                    }

                    TextField {
                        id: addNotesField
                        objectName: "addNotesField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("Notes (optional)")
                        enabled: !addDialog.submitting
                        Material.roundedScale: theme.radius
                    }
                }
            }

            Label {
                id: addErrorLabel
                objectName: "addErrorLabel"
                Layout.fillWidth: true
                visible: addDialog.errorText.length > 0
                text: addDialog.errorText
                textFormat: Text.PlainText
                color: theme.colors.red
                wrapMode: Text.Wrap
            }

            RowLayout {
                Layout.fillWidth: true
                Layout.topMargin: 8
                spacing: 8

                Item { Layout.fillWidth: true }

                Button {
                    text: qsTr("Cancel")
                    flat: true
                    Material.roundedScale: theme.radius
                    onClicked: addDialog.reject()
                }

                Button {
                    id: addSubmitButton
                    objectName: "addSubmitButton"
                    text: qsTr("Add")
                    highlighted: true
                    enabled: addTitleField.text.trim().length > 0 && !addDialog.submitting && !backend.busy
                    Material.roundedScale: theme.radius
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
                    contentItem: Label {
                        text: addSubmitButton.text
                        font: addSubmitButton.font
                        color: addSubmitButton.enabled ? theme.accentForeground : (theme.colors.muted || theme.foreground)
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }
        }
    }

    // Edit item dialog
    ListModel { id: editRowsModel }

    Dialog {
        id: editDialog
        objectName: "editDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        title: qsTr("Edit %1").arg(editDialog.targetTitle)
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }
        header: Label {
            objectName: "editDialogTitle"
            text: editDialog.title
            textFormat: Text.PlainText
            font.pixelSize: 18
            font.bold: true
            elide: Text.ElideRight
            leftPadding: 24
            rightPadding: 24
            topPadding: 20
            bottomPadding: 8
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
            spacing: 10
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            ComboBox {
                id: editTypeCombo
                Layout.fillWidth: true
                Layout.preferredWidth: 420
                enabled: !editDialog.submitting
                model: win.itemTypes.map(function(t) { return win.localizedType(t) })
                Material.roundedScale: theme.radius
            }

            Flickable {
                id: editFieldsScroll
                objectName: "editFieldsScroll"
                Layout.fillWidth: true
                Layout.preferredHeight: Math.min(editFieldsColumn.implicitHeight + 12, Math.max(72, win.height - 370))
                Layout.maximumHeight: Math.max(72, win.height - 370)
                clip: true
                contentWidth: width
                contentHeight: editFieldsColumn.implicitHeight + 12
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                ColumnLayout {
                    id: editFieldsColumn
                    y: 8
                    width: editFieldsScroll.width - 8
                    spacing: 10

                    Repeater {
                        model: editRowsModel
                        delegate: RowLayout {
                            required property int index
                            required property string fieldKey
                            required property string fieldValue
                            Layout.fillWidth: true
                            spacing: 8

                            Label {
                                Layout.preferredWidth: 110
                                text: fieldKey
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                color: theme.colors.muted || theme.foreground
                            }

                            TextField {
                                objectName: "editFieldInput_" + fieldKey
                                Layout.fillWidth: true
                                text: fieldValue
                                enabled: !editDialog.submitting
                                placeholderText: qsTr("Value")
                                Material.roundedScale: theme.radius
                                onTextEdited: editRowsModel.setProperty(index, "fieldValue", text)
                            }
                        }
                    }
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                TextField {
                    id: editNewKeyField
                    objectName: "editNewKeyField"
                    Layout.preferredWidth: 110
                    enabled: !editDialog.submitting
                    placeholderText: qsTr("New field")
                    Material.roundedScale: theme.radius
                }

                TextField {
                    id: editNewValueField
                    objectName: "editNewValueField"
                    Layout.fillWidth: true
                    enabled: !editDialog.submitting
                    placeholderText: qsTr("Value")
                    Material.roundedScale: theme.radius
                }

                Button {
                    objectName: "editAddFieldButton"
                    text: qsTr("Add")
                    enabled: editNewKeyField.text.trim().length > 0 && !editDialog.submitting
                    Material.roundedScale: theme.radius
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

            TextField {
                id: editNewPasswordField
                objectName: "editNewPasswordField"
                Layout.fillWidth: true
                enabled: !editDialog.submitting
                placeholderText: qsTr("New password (leave blank to keep)")
                echoMode: TextInput.Password
                Material.roundedScale: theme.radius
            }

            Label {
                id: editErrorLabel
                objectName: "editErrorLabel"
                Layout.fillWidth: true
                visible: editDialog.errorText.length > 0
                text: editDialog.errorText
                textFormat: Text.PlainText
                color: theme.colors.red
                wrapMode: Text.Wrap
            }

            RowLayout {
                Layout.fillWidth: true
                Layout.topMargin: 8
                spacing: 8

                Item { Layout.fillWidth: true }

                Button {
                    text: qsTr("Cancel")
                    flat: true
                    Material.roundedScale: theme.radius
                    onClicked: editDialog.reject()
                }

                Button {
                    id: editSaveButton
                    objectName: "editSaveButton"
                    text: qsTr("Save")
                    highlighted: true
                    enabled: editDialog.targetTitle.length > 0 && !editDialog.submitting && !backend.busy
                    Material.roundedScale: theme.radius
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
                    contentItem: Label {
                        text: editSaveButton.text
                        font: editSaveButton.font
                        color: editSaveButton.enabled ? theme.accentForeground : (theme.colors.muted || theme.foreground)
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }
        }
    }

    // Delete confirmation dialog (Escape cancels and loses nothing)
    Dialog {
        id: deleteDialog
        objectName: "deleteDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        title: qsTr("Remove item")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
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

            Label {
                objectName: "deletePromptLabel"
                Layout.fillWidth: true
                Layout.preferredWidth: 340
                wrapMode: Text.Wrap
                text: qsTr("Remove \"%1\" from this vault?").arg(deleteDialog.targetTitle)
                textFormat: Text.PlainText
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                Item { Layout.fillWidth: true }

                Button {
                    text: qsTr("Cancel")
                    flat: true
                    Material.roundedScale: theme.radius
                    onClicked: deleteDialog.reject()
                }

                Button {
                    id: confirmDeleteButton
                    objectName: "confirmDeleteButton"
                    text: qsTr("Remove")
                    highlighted: true
                    enabled: deleteDialog.targetTitle.length > 0 && !backend.busy
                    Material.roundedScale: theme.radius
                    onClicked: {
                        backend.removeItem(deleteDialog.targetTitle)
                        deleteDialog.accept()
                    }
                    contentItem: Label {
                        text: confirmDeleteButton.text
                        font: confirmDeleteButton.font
                        color: confirmDeleteButton.enabled ? theme.accentForeground : (theme.colors.muted || theme.foreground)
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }
        }
    }

    // Shortcuts overlay
    Popup {
        id: help
        objectName: "help"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        padding: 24
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }

        ColumnLayout {
            spacing: 8
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                text: qsTr("Keyboard shortcuts")
                font.pixelSize: 16
                font.bold: true
                Layout.bottomMargin: 4
            }

            Repeater {
                model: [
                    { keys: "Ctrl+L", action: qsTr("Lock vault") },
                    { keys: "Ctrl+N", action: qsTr("New item") },
                    { keys: "Ctrl+E", action: qsTr("Edit selected item") },
                    { keys: "Ctrl+F", action: qsTr("Focus search") },
                    { keys: "Ctrl+R", action: qsTr("Reveal or hide password") },
                    { keys: "Ctrl+U", action: qsTr("Copy username") },
                    { keys: "Ctrl+P", action: qsTr("Copy password") },
                    { keys: "Ctrl+T", action: qsTr("Copy one-time code") },
                    { keys: "Ctrl+Backspace", action: qsTr("Remove selected item") },
                    { keys: "Up / Down", action: qsTr("Select previous or next item") },
                    { keys: "F1 / Ctrl+?", action: qsTr("Show or hide shortcuts") },
                    { keys: "Ctrl+Q", action: qsTr("Quit") }
                ]
                delegate: RowLayout {
                    required property var modelData
                    spacing: 24

                    Label {
                        Layout.preferredWidth: 120
                        text: modelData.keys
                        color: theme.accent
                        font.bold: true
                    }

                    Label {
                        text: modelData.action
                    }
                }
            }
        }
    }
}
