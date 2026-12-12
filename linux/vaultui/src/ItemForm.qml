import QtQuick
import QtQuick.Layouts

// The fields an item is added or edited with. The New and Edit dialogs share
// it, so both show the same fields with the same labels in the same order.
// Enter in any field asks the dialog to submit; the password and the TOTP
// secret stay masked until revealed.
GridLayout {
    id: form

    // objectName prefix: "add" names the title field addTitleField.
    property string namePrefix: ""
    property bool editable: true
    property string passwordPlaceholder: ""
    property var typeNames: []
    property alias titleText: titleField.text
    property alias typeIndex: typeCombo.currentIndex
    property alias username: usernameField.text
    property alias password: passwordField.text
    property alias totp: totpField.text
    property alias url: urlField.text
    property alias notes: notesField.text
    property bool passwordShown: false
    property bool totpShown: false

    signal submitRequested()

    function reset() {
        titleField.text = ""
        typeCombo.currentIndex = 0
        usernameField.text = ""
        passwordField.text = ""
        totpField.text = ""
        urlField.text = ""
        notesField.text = ""
        passwordPlaceholder = ""
        passwordShown = false
        totpShown = false
    }

    function focusTitle() {
        titleField.forceActiveFocus()
    }

    // The input that holds a standard field, or null for a custom one.
    function inputFor(key) {
        if (key === "username") return usernameField
        if (key === "totp") return totpField
        if (key === "url") return urlField
        if (key === "notes") return notesField
        return null
    }

    columns: 2
    columnSpacing: 12
    rowSpacing: 10

    component FieldLabel: VaultText {
        Layout.preferredWidth: Math.round(96 * theme.textScale)
        size: 12
        color: theme.secondaryForeground
        horizontalAlignment: Text.AlignLeft
        elide: Text.ElideRight
    }

    component FormField: VaultField {
        Layout.fillWidth: true
        enabled: form.editable
        onAccepted: form.submitRequested()
    }

    FieldLabel { text: qsTr("Title") }
    FormField {
        id: titleField
        objectName: form.namePrefix + "TitleField"
        Accessible.name: qsTr("Title")
    }

    FieldLabel { text: qsTr("Type") }
    VaultCombo {
        id: typeCombo
        objectName: form.namePrefix + "TypeCombo"
        Layout.fillWidth: true
        enabled: form.editable
        Accessible.name: qsTr("Type")
        model: form.typeNames
    }

    FieldLabel { text: qsTr("Username") }
    FormField {
        id: usernameField
        objectName: form.namePrefix + "UsernameField"
        Accessible.name: qsTr("Username")
    }

    FieldLabel { text: qsTr("Password") }
    RowLayout {
        Layout.fillWidth: true
        spacing: 6

        FormField {
            id: passwordField
            objectName: form.namePrefix + "PasswordField"
            Accessible.name: qsTr("Password")
            placeholderText: form.passwordPlaceholder
            echoMode: form.passwordShown ? TextInput.Normal : TextInput.Password
        }

        VaultButton {
            objectName: form.namePrefix + "PasswordRevealButton"
            text: form.passwordShown ? qsTr("Hide") : qsTr("Reveal")
            quiet: true
            compact: true
            enabled: form.editable
            onClicked: form.passwordShown = !form.passwordShown
        }

        VaultButton {
            objectName: form.namePrefix + "GeneratePasswordButton"
            text: qsTr("Generate")
            quiet: true
            compact: true
            enabled: form.editable
            onClicked: passwordField.text = backend.generatePassword()
        }
    }

    FieldLabel { text: qsTr("TOTP secret") }
    RowLayout {
        Layout.fillWidth: true
        spacing: 6

        FormField {
            id: totpField
            objectName: form.namePrefix + "TotpField"
            Accessible.name: qsTr("TOTP secret")
            echoMode: form.totpShown ? TextInput.Normal : TextInput.Password
        }

        VaultButton {
            objectName: form.namePrefix + "TotpRevealButton"
            text: form.totpShown ? qsTr("Hide") : qsTr("Reveal")
            quiet: true
            compact: true
            enabled: form.editable
            onClicked: form.totpShown = !form.totpShown
        }
    }

    FieldLabel { text: qsTr("URL") }
    FormField {
        id: urlField
        objectName: form.namePrefix + "UrlField"
        Accessible.name: qsTr("URL")
    }

    FieldLabel { text: qsTr("Notes") }
    FormField {
        id: notesField
        objectName: form.namePrefix + "NotesField"
        Accessible.name: qsTr("Notes")
    }
}
