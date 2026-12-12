#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QProcess>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QtTest>

#include "backend.h"
#include "fakevaultclient.h"
#include "passwordgenerator.h"
#include "processvaultclient.h"
#include "secretclipboard.h"
#include "securebuffer.h"
#include "theme.h"
#include "translator.h"

namespace {

// QML enum values the tests read back: TextInput.Normal and .Password, Text.NoWrap.
constexpr int kEchoNormal = 0;
constexpr int kEchoPassword = 2;
constexpr int kTextNoWrap = 0;

bool writeFile(const QString &path, const QByteArray &contents) {
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size();
}

int countLines(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll().count('\n') : 0;
}

// The window's item with this objectName. What a Repeater, ListView or Loader
// makes isn't a QObject child of the window, so findChild never finds it; walk
// the items instead. Popups aren't items: find those with findChild.
QQuickItem *item(QQuickItem *from, const QString &name) {
    for (auto *child : from->childItems()) {
        if (child->objectName() == name)
            return child;
        if (auto *found = item(child, name))
            return found;
    }
    return nullptr;
}

// A hyprctl that answers with response.json beside it and counts its calls.
QString fakeHyprctl(const QString &directory) {
    const QString command = directory + "/hyprctl";
    writeFile(command, "#!/bin/bash\necho >> '" + directory.toUtf8() + "/calls'\ncat '" + directory.toUtf8()
                           + "/response.json'\n");
    QFile::setPermissions(command, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    return command;
}

QJsonObject readCatalog(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
}

// The placeholders in a text, sorted: %1 to %99, and the count (%n, %Ln).
QStringList placeholders(const QString &text) {
    static const QRegularExpression placeholder("%L?(?:[1-9][0-9]?|n)");
    QStringList found;
    for (auto it = placeholder.globalMatch(text); it.hasNext();)
        found << it.next().captured();
    found.sort();
    return found;
}

// Every text the sources hand to qsTr() or tr(), and whether a call passes it
// a count. It walks the code a token at a time, so a string never hides a
// comment or the other way round, C++'s adjacent literals join, and QML's
// single quotes count. A text that isn't a literal can't be in a catalog.
QMap<QString, bool> translatables(const QString &folder, QStringList *problems) {
    QMap<QString, bool> found;
    for (const QFileInfo &info : QDir(folder).entryInfoList({"*.qml", "*.js", "*.cpp", "*.h"}, QDir::Files)) {
        QFile file(info.filePath());
        if (!file.open(QIODevice::ReadOnly))
            continue;
        const QString code = QString::fromUtf8(file.readAll());
        qsizetype i = 0;
        auto literal = [&](QString *text) {
            const QChar quote = code[i++];
            for (; i < code.size() && code[i] != quote; ++i) {
                if (code[i] == '\\' && i + 1 < code.size()) {
                    const QChar escaped = code[++i];
                    const int digits = escaped == 'u' ? 4 : escaped == 'x' ? 2 : 0;
                    bool hex = false;
                    const ushort unit = code.mid(i + 1, digits).toUShort(&hex, 16);
                    if (digits && hex) {
                        *text += QChar(unit);
                        i += digits;
                    } else {
                        *text += escaped == 'n' ? QChar('\n') : escaped == 't' ? QChar('\t') : escaped;
                    }
                } else {
                    *text += code[i];
                }
            }
            ++i;
        };
        auto skipSpace = [&] {
            while (i < code.size() && code[i].isSpace())
                ++i;
        };
        while (i < code.size()) {
            const QChar c = code[i];
            if (code.mid(i, 2) == "//") {
                i = code.indexOf('\n', i);
                if (i < 0)
                    break;
            } else if (code.mid(i, 2) == "/*") {
                i = code.indexOf("*/", i + 2);
                if (i < 0)
                    break;
                i += 2;
            } else if (c == '"' || c == '\'') {
                QString skipped;
                literal(&skipped);
            } else if (c.isLetter() || c == '_') {
                const qsizetype start = i;
                while (i < code.size() && (code[i].isLetterOrNumber() || code[i] == '_'))
                    ++i;
                const QString word = code.mid(start, i - start);
                skipSpace();
                if ((word != "qsTr" && word != "tr") || i >= code.size() || code[i] != '(')
                    continue;
                ++i;
                skipSpace();
                if (i >= code.size() || (code[i] != '"' && code[i] != '\'')) {
                    *problems << info.fileName() + ": not a literal: " + code.mid(start, 40);
                    continue;
                }
                QString text;
                do {
                    literal(&text);
                    skipSpace();
                } while (i < code.size() && code[i] == '"');
                int depth = 0, commas = 0;
                while (i < code.size()) {
                    const QChar d = code[i];
                    if (d == '"' || d == '\'') {
                        QString skipped;
                        literal(&skipped);
                        continue;
                    }
                    if (d == '(' || d == '[' || d == '{')
                        ++depth;
                    else if ((d == ')' || d == ']' || d == '}') && depth-- == 0)
                        break;
                    else if (d == ',' && depth == 0)
                        ++commas;
                    ++i;
                }
                found[text] = found.value(text) || commas >= 2;
            } else {
                ++i;
            }
        }
    }
    return found;
}

class FakeClipboardAdapter : public ClipboardAdapter {
public:
    struct State {
        QString text;
        QString lastMime;
        QByteArray lastMimeValue;
        int clearCount = 0;
    };

    explicit FakeClipboardAdapter(std::shared_ptr<State> state) : m_state(std::move(state)) {}

    void setSecret(const QString &text, const QString &hintMime, const QByteArray &hintValue) override {
        m_state->text = text;
        m_state->lastMime = hintMime;
        m_state->lastMimeValue = hintValue;
    }

    QString currentText() const override { return m_state->text; }

    void clear() override {
        m_state->text.clear();
        m_state->clearCount++;
    }

private:
    std::shared_ptr<State> m_state;
};

FakeVaultClient *makeTestClient(QObject *parent = nullptr) {
    auto *client = new FakeVaultClient(parent);
    client->addVault("personal", "open-sesame");

    VaultItemDetail mail;
    mail.title = "Example Mail";
    mail.itemType = "login";
    mail.fields = {
        {"username", "user@example.com"},
        {"url", "https://mail.example.com"},
        {"totp", "JBSWY3DPEHPK3PXP"},
    };
    mail.passwords = {"pw-alpha-1"};
    mail.otp = {true, "482910", 25, 30, 6, "SHA1"};
    client->seedItem("personal", mail);

    VaultItemDetail note;
    note.title = "Recovery Note";
    note.itemType = "note";
    note.fields = {{"notes", "Offline sheet"}};
    client->seedItem("personal", note);
    return client;
}

struct EnvGuard {
    QByteArray name;
    bool hadValue = false;
    QByteArray previous;

    explicit EnvGuard(const char *varName)
        : name(varName), hadValue(qEnvironmentVariableIsSet(varName)), previous(qgetenv(varName)) {}

    ~EnvGuard() {
        if (hadValue)
            qputenv(name.constData(), previous);
        else
            qunsetenv(name.constData());
    }
};

void typeText(QWindow *window, const QString &text) {
    for (const QChar ch : text)
        QTest::keyClick(window, ch.toLatin1());
}

} // namespace

class VaultTests : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QQuickStyle::setStyle("Material"); }

    void unlockFailsWithWrongPassphrase() {
        auto *client = makeTestClient(this);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.vaults(), QStringList{"personal"});

        backend.unlock("wrong-pass");
        QTRY_VERIFY(!backend.errorMessage().isEmpty());
        QVERIFY(!backend.unlocked());
        QVERIFY(!backend.hasCachedPassphrase());
        QVERIFY(backend.filteredItems().isEmpty());
    }

    void lockWipesStateAndPassphrase() {
        auto *client = makeTestClient(this);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));

        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.unlocked());
        QTRY_VERIFY(backend.hasDetail());
        QVERIFY(backend.hasCachedPassphrase());
        QCOMPARE(backend.detailTitle(), QString("Example Mail"));
        QCOMPARE(backend.detailUsername(), QString("user@example.com"));
        QCOMPARE(backend.detailPasswords(), QStringList{"pw-alpha-1"});
        QVERIFY(backend.hasTotp());

        backend.togglePasswordRevealed();
        QVERIFY(backend.passwordRevealed());
        backend.setSearchQuery("mail");
        QCOMPARE(backend.searchQuery(), QString("mail"));

        backend.lock();
        QVERIFY(!backend.unlocked());
        QVERIFY(!backend.hasCachedPassphrase());
        QVERIFY(!backend.hasDetail());
        QVERIFY(backend.filteredItems().isEmpty());
        QVERIFY(backend.detailTitle().isEmpty());
        QVERIFY(backend.detailUsername().isEmpty());
        QVERIFY(backend.detailPasswords().isEmpty());
        QVERIFY(backend.detailFields().isEmpty());
        QVERIFY(!backend.passwordRevealed());
        QVERIFY(!backend.hasTotp());
        QVERIFY(backend.totpCode().isEmpty());
        QVERIFY(backend.searchQuery().isEmpty());
        QVERIFY(backend.selectedTitle().isEmpty());
    }

    void idleAutoLockWipesPassphraseAndActivityExtendsIt() {
        auto *client = makeTestClient(this);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);
        backend.setIdleTimeoutMs(180);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.unlocked());
        QVERIFY(backend.hasCachedPassphrase());

        // Activity restarts the idle timer before it expires.
        QTest::qWait(100);
        backend.noteActivity();
        QTest::qWait(100);
        QVERIFY(backend.unlocked());
        QVERIFY(backend.hasCachedPassphrase());

        // Letting the timer elapse locks the vault and wipes the passphrase.
        QTRY_VERIFY_WITH_TIMEOUT(!backend.unlocked(), 1000);
        QVERIFY(!backend.hasCachedPassphrase());
        QVERIFY(!backend.hasDetail());
        QVERIFY(backend.filteredItems().isEmpty());
        QVERIFY(!backend.statusMessage().isEmpty());
    }

    void clipboardClearsOnlyWhenUnchangedAndSetsHintMime() {
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        SecretClipboard clipboard(std::make_unique<FakeClipboardAdapter>(clipState), 80);

        // Copying sets the password-manager hint MIME type and clears after timeout.
        clipboard.copySecret("s3cret-value");
        QCOMPARE(clipState->text, QString("s3cret-value"));
        QCOMPARE(clipState->lastMime, QString("x-kde-passwordManagerHint"));
        QCOMPARE(clipState->lastMimeValue, QByteArray("secret"));
        QVERIFY(clipboard.hasPendingClear());

        QTRY_VERIFY_WITH_TIMEOUT(!clipboard.hasPendingClear(), 1000);
        QVERIFY(clipState->text.isEmpty());
        QCOMPARE(clipState->clearCount, 1);

        // If another app overwrites the clipboard before timeout, do not clear it.
        clipboard.copySecret("second-secret");
        QCOMPARE(clipState->text, QString("second-secret"));
        clipState->text = "user copied something else";
        QTRY_VERIFY_WITH_TIMEOUT(!clipboard.hasPendingClear(), 1000);
        QCOMPARE(clipState->text, QString("user copied something else"));
        QCOMPARE(clipState->clearCount, 1);
    }

    void searchAddEditRemoveAndCopyActionsWork() {
        auto *client = makeTestClient(this);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_COMPARE(backend.filteredItems().size(), 2);
        QTRY_VERIFY(backend.hasDetail());

        // Copy username, password, and TOTP all go through SecretClipboard with hint MIME.
        backend.copyUsername();
        QCOMPARE(clipState->text, QString("user@example.com"));
        QCOMPARE(clipState->lastMime, QString("x-kde-passwordManagerHint"));

        backend.copyPassword(0);
        QCOMPARE(clipState->text, QString("pw-alpha-1"));

        backend.copyTotp();
        QCOMPARE(clipState->text, QString("482910"));

        // Search filters items case-insensitively.
        backend.setSearchQuery("recovery");
        QCOMPARE(backend.filteredItems().size(), 1);
        QTRY_COMPARE(backend.detailTitle(), QString("Recovery Note"));

        backend.setSearchQuery("");
        QCOMPARE(backend.filteredItems().size(), 2);

        // Add item.
        backend.addItem("VPN", "login", "vpn-user", "vpn-pass", "", "https://vpn.example.com", "");
        QTRY_COMPARE(backend.filteredItems().size(), 3);
        QTRY_COMPARE(backend.detailTitle(), QString("VPN"));
        QCOMPARE(backend.detailUsername(), QString("vpn-user"));
        QCOMPARE(backend.detailPasswords(), QStringList{"vpn-pass"});

        // Edit item.
        QVariantList updatedFields{
            QVariantMap{{"key", "username"}, {"value", "vpn-admin"}},
            QVariantMap{{"key", "url"}, {"value", "https://vpn2.example.com"}},
        };
        backend.editItem("VPN", "login", updatedFields, "vpn-pass-2");
        QTRY_COMPARE(backend.detailUsername(), QString("vpn-admin"));
        QTRY_COMPARE(backend.detailPasswords(), QStringList{"vpn-pass-2"});

        // Remove item.
        backend.removeItem("VPN");
        QTRY_COMPARE(backend.filteredItems().size(), 2);
    }

    void vaultListCallbackGuardedAfterBackendDestruction() {
        auto *client = makeTestClient(this);
        client->setDelayMs(30);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        {
            Backend backend(client, clip);
            backend.loadVaults();
        }
        // Let the delayed callback fire after Backend is destroyed.
        QTest::qWait(80);
    }

    void loadVaultsRelocksWhenUnlockedVaultDisappears() {
        auto *client = makeTestClient(this);
        client->addVault("work", "work-pass");
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.unlocked());
        QTRY_VERIFY(backend.hasDetail());

        client->removeVault("personal");
        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("work"));
        QVERIFY(!backend.unlocked());
        QVERIFY(!backend.hasCachedPassphrase());
        QVERIFY(!backend.hasCachedDetailSecrets());
        QVERIFY(backend.filteredItems().isEmpty());
    }

    void switchingVaultInvalidatesPendingUnlock() {
        auto *client = makeTestClient(this);
        client->addVault("work", "work-pass");
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));

        client->setDelayMs(60);
        backend.unlock("open-sesame");
        QVERIFY(backend.busy());
        backend.setSelectedVault("work");
        QCOMPARE(backend.selectedVault(), QString("work"));
        QVERIFY(!backend.busy());

        QTest::qWait(120);
        QVERIFY(!backend.unlocked());
        QVERIFY(!backend.hasCachedPassphrase());
        QVERIFY(backend.filteredItems().isEmpty());
    }

    void filteringPreservesDetailWithoutRefetching() {
        auto *client = makeTestClient(this);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());

        client->resetCallCounts();
        backend.setSearchQuery("E");
        backend.setSearchQuery("Ex");
        backend.setSearchQuery("Exa");
        QTest::qWait(30);
        QCOMPARE(backend.detailTitle(), QString("Example Mail"));
        QCOMPARE(client->getItemCallCount(), 0);

        // Changing selection via search loads the new item.
        backend.setSearchQuery("Recovery");
        QTRY_COMPARE(backend.detailTitle(), QString("Recovery Note"));
        QCOMPARE(client->getItemCallCount(), 1);

        // Editing still triggers an explicit detail reload.
        client->resetCallCounts();
        backend.editItem("Recovery Note", "note",
                         {QVariantMap{{"key", "notes"}, {"value", "Updated sheet"}}}, "");
        QTRY_VERIFY(client->getItemCallCount() >= 1);
    }

    void lockWipesSoleBackingStorageInPlace() {
        // Verify in-place zeroing on live QByteArray storage before release.
        QByteArray liveBytes("top-secret-field-value");
        QVERIFY(liveBytes.isDetached());
        const auto origByteAddr = reinterpret_cast<quintptr>(liveBytes.constData());
        const qsizetype origByteLen = liveBytes.size();
        QCOMPARE(liveBytes.at(0), 't');
        SecureBuffer::overwriteInPlace(liveBytes);
        QCOMPARE(reinterpret_cast<quintptr>(liveBytes.constData()), origByteAddr);
        QCOMPARE(liveBytes.size(), origByteLen);
        for (qsizetype i = 0; i < origByteLen; ++i)
            QCOMPARE(liveBytes.at(i), '\0');

        // Verify in-place zeroing on live QString storage before release.
        QString liveText = QString::fromUtf8("top-secret-string");
        QVERIFY(liveText.isDetached());
        const auto origCharAddr = reinterpret_cast<quintptr>(liveText.constData());
        const qsizetype origCharLen = liveText.size();
        SecureBuffer::overwriteInPlace(liveText);
        QCOMPARE(reinterpret_cast<quintptr>(liveText.constData()), origCharAddr);
        QCOMPARE(liveText.size(), origCharLen);
        for (qsizetype i = 0; i < origCharLen; ++i)
            QCOMPARE(liveText.at(i), QChar(0));

        // Verify wipe releases storage and leaves buffers empty.
        QByteArray secret("release-me-secret");
        SecureBuffer::wipe(secret);
        QVERIFY(secret.isEmpty());
        QCOMPARE(secret.capacity(), 0);

        QString secretText = QStringLiteral("release-me-text");
        SecureBuffer::wipe(secretText);
        QVERIFY(secretText.isEmpty());
        QCOMPARE(secretText.capacity(), 0);

        auto *client = makeTestClient(this);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());
        QVERIFY(backend.hasCachedDetailSecrets());

        // The one-time code row stands for the TOTP secret, so detailFields
        // never lists it, masked or revealed.
        auto listsTotp = [&backend] {
            for (const QVariant &v : backend.detailFields())
                if (v.toMap().value("key").toString() == "totp")
                    return true;
            return false;
        };
        QVERIFY(backend.hasTotp());
        QVERIFY(!listsTotp());
        backend.togglePasswordRevealed();
        QVERIFY(!listsTotp());

        backend.lock();
        QVERIFY(!backend.hasCachedPassphrase());
        QVERIFY(!backend.hasCachedDetailSecrets());
        QVERIFY(backend.detailFields().isEmpty());
        QVERIFY(backend.editableFields().isEmpty());
    }

    void ambiguousAndUntitledItemsRefusedSafely() {
        auto *client = makeTestClient(this);
        VaultItemDetail dup1;
        dup1.itemId = "dup-1";
        dup1.title = "Shared Mail";
        dup1.fields = {{"username", "first@example.com"}};
        client->seedItem("personal", dup1);

        VaultItemDetail dup2;
        dup2.itemId = "dup-2";
        dup2.title = "Shared Mail";
        dup2.fields = {{"username", "second@example.com"}};
        client->seedItem("personal", dup2);

        VaultItemDetail untitled;
        untitled.itemId = "no-title-id";
        untitled.title = "";
        untitled.fields = {{"notes", "orphan"}};
        client->seedItem("personal", untitled);

        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());

        // Selecting a duplicate title refuses to open it and clears detail.
        backend.selectItemById("dup-2");
        QVERIFY(!backend.hasDetail());
        QVERIFY(!backend.detailReady());
        QVERIFY(backend.errorMessage().contains("Shared Mail"));

        // Editing or removing an ambiguous title is refused without touching the vault.
        QSignalSpy editFailSpy(&backend, &Backend::editFailed);
        backend.editItem("Shared Mail", "login",
                         {QVariantMap{{"key", "username"}, {"value", "changed"}}}, "");
        QCOMPARE(editFailSpy.count(), 1);

        backend.removeItem("Shared Mail");
        QCOMPARE(backend.totalItemCount(), 5);

        // Selecting an untitled item refuses safely.
        backend.selectItemById("no-title-id");
        QVERIFY(!backend.hasDetail());
        QVERIFY(!backend.errorMessage().isEmpty());

        // Adding a title that already exists is refused.
        QSignalSpy addFailSpy(&backend, &Backend::addFailed);
        backend.addItem("Example Mail", "login", "x", "y", "", "", "");
        QCOMPARE(addFailSpy.count(), 1);
    }

    void totpPreventsCopyAfterExpiryAndWithdrawsOnRefreshFailure() {
        auto *client = makeTestClient(this);
        client->setTotpOverride("personal", "Example Mail", {true, "111111", 1, 30, 6, "SHA1"});
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);
        backend.setTotpRetryBaseMs(40);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());
        QVERIFY(backend.totpValid());
        QCOMPARE(backend.totpCode(), QString("111111"));

        backend.copyTotp();
        QCOMPARE(clipState->text, QString("111111"));

        // Make refresh fail when rollover happens.
        clipState->text.clear();
        client->setTotpError("transient CLI failure");
        QTRY_VERIFY_WITH_TIMEOUT(backend.totpFailed(), 2500);
        QVERIFY(!backend.totpValid());
        QVERIFY(backend.totpCode().isEmpty());

        // Copying after expiry / failed refresh must not copy the stale code.
        backend.copyTotp();
        QVERIFY(clipState->text.isEmpty());

        // Once CLI recovers, explicit retry restores a fresh valid code.
        client->setTotpError({});
        client->setTotpOverride("personal", "Example Mail", {true, "222222", 25, 30, 6, "SHA1"});
        backend.retryTotp();
        QTRY_COMPARE(backend.totpCode(), QString("222222"));
        QVERIFY(backend.totpValid());
        QVERIFY(!backend.totpFailed());
        backend.copyTotp();
        QCOMPARE(clipState->text, QString("222222"));
    }

    void totpIgnoresStaleOverlappingResponses() {
        class ControlledTotpClient : public FakeVaultClient {
        public:
            using FakeVaultClient::FakeVaultClient;
            QList<std::function<void(VaultResult<TotpInfo>)>> pendingTotp;

            void getTotp(const QString &, QByteArray passphrase, const QString &,
                         std::function<void(VaultResult<TotpInfo>)> callback) override {
                SecureBuffer::wipe(passphrase);
                pendingTotp.append(std::move(callback));
            }
        };

        auto *client = new ControlledTotpClient(this);
        client->addVault("personal", "open-sesame");
        VaultItemDetail mail;
        mail.title = "Example Mail";
        mail.itemType = "login";
        mail.fields = {{"username", "user@example.com"}, {"totp", "JBSWY3DPEHPK3PXP"}};
        mail.otp = {true, "100000", 25, 30, 6, "SHA1"};
        client->seedItem("personal", mail);

        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());

        // Start request 1, then supersede it with request 2.
        backend.retryTotp();
        backend.retryTotp();
        QCOMPARE(client->pendingTotp.size(), 2);

        const qint64 nowMs = VaultClock::monotonicNowMs();
        // Complete newer request 2 first.
        client->pendingTotp[1]({true, {true, "222222", 25, 30, 6, "SHA1", 0, nowMs}, {}});
        QCOMPARE(backend.totpCode(), QString("222222"));

        // Completing older request 1 later must NOT overwrite the newer code.
        client->pendingTotp[0]({true, {true, "111111", 5, 30, 6, "SHA1", 0, nowMs}, {}});
        QCOMPARE(backend.totpCode(), QString("222222"));
    }

    void failedDetailLoadClearsPreviousDetailAndAllowsRetry() {
        class FlakyGetClient : public FakeVaultClient {
        public:
            using FakeVaultClient::FakeVaultClient;
            QString failTitle;
            void getItem(const QString &vault, QByteArray passphrase, const QString &title,
                         std::function<void(VaultResult<VaultItemDetail>)> callback) override {
                if (!failTitle.isEmpty() && title == failTitle) {
                    SecureBuffer::wipe(passphrase);
                    QTimer::singleShot(0, this, [cb = std::move(callback)]() {
                        VaultResult<VaultItemDetail> res;
                        res.error = "simulated detail load error";
                        cb(std::move(res));
                    });
                    return;
                }
                FakeVaultClient::getItem(vault, std::move(passphrase), title, std::move(callback));
            }
        };

        auto *client = new FlakyGetClient(this);
        client->addVault("personal", "open-sesame");
        VaultItemDetail first;
        first.title = "Item A";
        first.itemType = "login";
        first.fields = {{"username", "a@example.com"}};
        first.passwords = {"secret-a"};
        client->seedItem("personal", first);
        VaultItemDetail second;
        second.title = "Item B";
        second.itemType = "note";
        second.fields = {{"notes", "b-notes"}};
        client->seedItem("personal", second);

        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());
        QCOMPARE(backend.detailTitle(), QString("Item A"));

        // Failing to load B clears A's detail and keeps the load error visible.
        client->failTitle = "Item B";
        backend.selectItem("Item B");
        // CLI errors are lowercase; the UI shows them as sentences.
        QTRY_COMPARE(backend.errorMessage(), QString("Simulated detail load error"));
        QCOMPARE(backend.selectedTitle(), QString("Item B"));
        QVERIFY(!backend.hasDetail());
        QVERIFY(!backend.detailReady());
        QVERIFY(backend.detailTitle().isEmpty());
        QVERIFY(!backend.hasCachedDetailSecrets());

        // Retrying B succeeds and clears the load error.
        client->failTitle.clear();
        backend.selectItem("Item B");
        QTRY_VERIFY(backend.detailReady());
        QCOMPARE(backend.detailTitle(), QString("Item B"));
        QVERIFY(backend.errorMessage().isEmpty());
    }

    void totpRefreshWaitsUntilSelectedDetailIsReady() {
        class ControlledClient : public FakeVaultClient {
        public:
            using FakeVaultClient::FakeVaultClient;
            bool holdNextGet = false;
            QList<std::function<void()>> heldGets;
            QStringList totpRequests;

            void getItem(const QString &vault, QByteArray passphrase, const QString &title,
                         std::function<void(VaultResult<VaultItemDetail>)> callback) override {
                if (holdNextGet) {
                    holdNextGet = false;
                    heldGets.append([this, vault, passphrase = std::move(passphrase), title,
                                     cb = std::move(callback)]() mutable {
                        FakeVaultClient::getItem(vault, std::move(passphrase), title, std::move(cb));
                    });
                    return;
                }
                FakeVaultClient::getItem(vault, std::move(passphrase), title, std::move(callback));
            }

            void getTotp(const QString &vault, QByteArray passphrase, const QString &title,
                         std::function<void(VaultResult<TotpInfo>)> callback) override {
                totpRequests << title;
                FakeVaultClient::getTotp(vault, std::move(passphrase), title, std::move(callback));
            }
        };

        auto *client = new ControlledClient(this);
        client->addVault("personal", "open-sesame");
        const qint64 nowEpoch = QDateTime::currentMSecsSinceEpoch();
        VaultItemDetail itemA;
        itemA.title = "Item A";
        itemA.itemType = "login";
        itemA.fields = {{"totp", "JBSWY3DPEHPK3PXP"}};
        itemA.otp = {true, "111111", 30, 30, 6, "SHA1", nowEpoch + 30000, 0};
        client->seedItem("personal", itemA);

        VaultItemDetail itemB;
        itemB.title = "Item B";
        itemB.itemType = "login";
        itemB.fields = {{"totp", "NB2W45DFOIZA"}};
        itemB.otp = {true, "222222", 25, 30, 6, "SHA1", nowEpoch + 25000, 0};
        client->seedItem("personal", itemB);

        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());
        QCOMPARE(backend.totpCode(), QString("111111"));

        // Deactivate window and explicitly replace A's TOTP with an expired result
        // once the fixture is ready so slow workers cannot race setup timing.
        backend.setWindowActive(false);
        client->setTotpOverride(
            "personal", "Item A",
            {true, "111111", 0, 30, 6, "SHA1", QDateTime::currentMSecsSinceEpoch() - 1000, 0});
        backend.retryTotp();
        QTRY_VERIFY(!backend.totpValid() && backend.totpFailed());
        client->totpRequests.clear();

        // Start loading B, and reactivate window before B finishes loading.
        client->holdNextGet = true;
        backend.selectItem("Item B");
        QVERIFY(!backend.detailReady());
        QCOMPARE(client->heldGets.size(), 1);

        backend.setWindowActive(true);
        backend.retryTotp();
        QVERIFY(client->totpRequests.isEmpty());

        // Completing B's detail load exposes B's valid code cleanly.
        auto resumeB = client->heldGets.takeFirst();
        resumeB();
        QTRY_VERIFY(backend.detailReady());
        QCOMPARE(backend.detailTitle(), QString("Item B"));
        QCOMPARE(backend.totpCode(), QString("222222"));
        backend.copyTotp();
        QCOMPARE(clipState->text, QString("222222"));
    }

    void staleRemovalAfterLockAndUnlockRefreshesSameVaultOnly() {
        class ControlledRemoveClient : public FakeVaultClient {
        public:
            using FakeVaultClient::FakeVaultClient;
            bool holdRemove = false;
            bool holdList = false;
            QList<std::function<void()>> heldRemoves;
            QList<std::function<void()>> heldLists;

            void listItems(const QString &vault, QByteArray passphrase,
                           std::function<void(VaultResult<QList<VaultItemSummary>>)> callback) override {
                if (holdList) {
                    holdList = false;
                    // Snapshot current items before a later remove commits.
                    VaultResult<QList<VaultItemSummary>> snapshot;
                    bool captured = false;
                    FakeVaultClient::listItems(vault, std::move(passphrase),
                                               [&](VaultResult<QList<VaultItemSummary>> r) {
                                                   snapshot = std::move(r);
                                                   captured = true;
                                               });
                    QCoreApplication::processEvents();
                    Q_UNUSED(captured);
                    heldLists.append([snapshot = std::move(snapshot), cb = std::move(callback)]() mutable {
                        cb(std::move(snapshot));
                    });
                    return;
                }
                FakeVaultClient::listItems(vault, std::move(passphrase), std::move(callback));
            }

            void removeItem(const QString &vault, QByteArray passphrase, const QString &title,
                            std::function<void(VaultVoidResult)> callback) override {
                if (holdRemove) {
                    holdRemove = false;
                    heldRemoves.append([this, vault, passphrase = std::move(passphrase), title,
                                        cb = std::move(callback)]() mutable {
                        FakeVaultClient::removeItem(vault, std::move(passphrase), title, std::move(cb));
                    });
                    return;
                }
                FakeVaultClient::removeItem(vault, std::move(passphrase), title, std::move(callback));
            }
        };

        auto *client = new ControlledRemoveClient(this);
        client->addVault("personal", "open-sesame");
        client->addVault("work", "work-sesame");
        VaultItemDetail a;
        a.title = "Keep Me";
        a.itemType = "login";
        a.fields = {{"username", "keep"}};
        client->seedItem("personal", a);
        VaultItemDetail b;
        b.title = "Remove Me";
        b.itemType = "note";
        b.fields = {{"notes", "bye"}};
        client->seedItem("personal", b);
        VaultItemDetail w;
        w.title = "Work Item";
        w.itemType = "note";
        w.fields = {{"notes", "office"}};
        client->seedItem("work", w);

        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_COMPARE(backend.totalItemCount(), 2);

        // Case 1: unlock finishes before stale remove commits.
        client->holdRemove = true;
        backend.removeItem("Remove Me");
        QCOMPARE(client->heldRemoves.size(), 1);
        backend.lock();
        backend.unlock("open-sesame");
        QTRY_COMPARE(backend.totalItemCount(), 2);

        auto commitRm1 = client->heldRemoves.takeFirst();
        commitRm1();
        QTRY_COMPARE(backend.totalItemCount(), 1);
        QCOMPARE(backend.detailTitle(), QString("Keep Me"));

        // Case 2: stale remove commits while re-unlock's stale list read is in flight.
        VaultItemDetail b2;
        b2.title = "Remove During Unlock";
        b2.itemType = "note";
        b2.fields = {{"notes", "bye2"}};
        client->seedItem("personal", b2);
        backend.refresh();
        QTRY_COMPARE(backend.totalItemCount(), 2);

        client->holdRemove = true;
        backend.removeItem("Remove During Unlock");
        QCOMPARE(client->heldRemoves.size(), 1);
        backend.lock();

        client->holdList = true;
        backend.unlock("open-sesame");
        QCOMPARE(client->heldLists.size(), 1);

        auto commitRm2 = client->heldRemoves.takeFirst();
        commitRm2();
        QTest::qWait(30);
        auto finishStaleUnlock = client->heldLists.takeFirst();
        finishStaleUnlock();
        QTRY_VERIFY(backend.unlocked());
        QTRY_COMPARE(backend.totalItemCount(), 1);

        // Case 3: stale remove for personal does not disturb a locked session or a different vault.
        VaultItemDetail b3;
        b3.title = "Remove Other Vault";
        b3.itemType = "note";
        client->seedItem("personal", b3);
        backend.refresh();
        QTRY_COMPARE(backend.totalItemCount(), 2);

        client->holdRemove = true;
        backend.removeItem("Remove Other Vault");
        QCOMPARE(client->heldRemoves.size(), 1);
        backend.setSelectedVault("work");
        backend.unlock("work-sesame");
        QTRY_COMPARE(backend.detailTitle(), QString("Work Item"));

        auto commitRm3 = client->heldRemoves.takeFirst();
        commitRm3();
        QTest::qWait(40);
        QVERIFY(backend.unlocked());
        QCOMPARE(backend.selectedVault(), QString("work"));
        QCOMPARE(backend.totalItemCount(), 1);
        QCOMPARE(backend.detailTitle(), QString("Work Item"));
    }

    void outOfOrderRefreshIgnoresStaleListSnapshot() {
        class ControlledListClient : public FakeVaultClient {
        public:
            using FakeVaultClient::FakeVaultClient;
            bool holdNextList = false;
            QList<std::function<void()>> heldLists;

            void listItems(const QString &vault, QByteArray passphrase,
                           std::function<void(VaultResult<QList<VaultItemSummary>>)> callback) override {
                if (holdNextList) {
                    holdNextList = false;
                    VaultResult<QList<VaultItemSummary>> snapshot;
                    FakeVaultClient::listItems(vault, std::move(passphrase),
                                               [&](VaultResult<QList<VaultItemSummary>> r) {
                                                   snapshot = std::move(r);
                                               });
                    QCoreApplication::processEvents();
                    heldLists.append([snapshot = std::move(snapshot), cb = std::move(callback)]() mutable {
                        cb(std::move(snapshot));
                    });
                    return;
                }
                FakeVaultClient::listItems(vault, std::move(passphrase), std::move(callback));
            }
        };

        auto *client = new ControlledListClient(this);
        client->addVault("personal", "open-sesame");
        VaultItemDetail a;
        a.title = "Keep Me";
        a.itemType = "login";
        client->seedItem("personal", a);
        VaultItemDetail b;
        b.title = "Delete Me";
        b.itemType = "note";
        client->seedItem("personal", b);

        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_COMPARE(backend.totalItemCount(), 2);

        // Issue refresh #1 that snapshots both items, then remove "Delete Me"
        // (which triggers refresh #2 returning only "Keep Me").
        client->holdNextList = true;
        backend.refresh();
        QCOMPARE(client->heldLists.size(), 1);

        backend.removeItem("Delete Me");
        QTRY_COMPARE(backend.totalItemCount(), 1);
        QTRY_VERIFY(!backend.busy());
        QCOMPARE(backend.detailTitle(), QString("Keep Me"));

        // Releasing the earlier snapshot must not restore the removed item.
        auto deliverOlderRefresh = client->heldLists.takeFirst();
        deliverOlderRefresh();
        QTest::qWait(30);
        QCOMPARE(backend.totalItemCount(), 1);
        QCOMPARE(backend.detailTitle(), QString("Keep Me"));
    }

    void staleAddAndEditAfterLockAndUnlockRefreshSameVaultOnly() {
        class ControlledWriteClient : public FakeVaultClient {
        public:
            using FakeVaultClient::FakeVaultClient;
            bool holdAdd = false;
            bool holdEdit = false;
            bool holdList = false;
            QList<std::function<void()>> heldAdds;
            QList<std::function<void()>> heldEdits;
            QList<std::function<void()>> heldLists;

            void listItems(const QString &vault, QByteArray passphrase,
                           std::function<void(VaultResult<QList<VaultItemSummary>>)> callback) override {
                if (holdList) {
                    holdList = false;
                    VaultResult<QList<VaultItemSummary>> snapshot;
                    FakeVaultClient::listItems(vault, std::move(passphrase),
                                               [&](VaultResult<QList<VaultItemSummary>> r) {
                                                   snapshot = std::move(r);
                                               });
                    QCoreApplication::processEvents();
                    heldLists.append([snapshot = std::move(snapshot), cb = std::move(callback)]() mutable {
                        cb(std::move(snapshot));
                    });
                    return;
                }
                FakeVaultClient::listItems(vault, std::move(passphrase), std::move(callback));
            }

            void addItem(const QString &vault, QByteArray passphrase, const QString &title,
                         const QString &itemType, const QList<QPair<QString, QString>> &fields,
                         QByteArray password, std::function<void(VaultVoidResult)> callback) override {
                if (holdAdd) {
                    holdAdd = false;
                    heldAdds.append([this, vault, passphrase = std::move(passphrase), title, itemType, fields,
                                     password = std::move(password), cb = std::move(callback)]() mutable {
                        FakeVaultClient::addItem(vault, std::move(passphrase), title, itemType, fields,
                                                 std::move(password), std::move(cb));
                    });
                    return;
                }
                FakeVaultClient::addItem(vault, std::move(passphrase), title, itemType, fields,
                                         std::move(password), std::move(callback));
            }

            void editItem(const QString &vault, QByteArray passphrase, const QString &title,
                          const QString &itemType, const QList<QPair<QString, QString>> &fields,
                          std::function<void(VaultVoidResult)> callback) override {
                if (holdEdit) {
                    holdEdit = false;
                    heldEdits.append([this, vault, passphrase = std::move(passphrase), title, itemType, fields,
                                      cb = std::move(callback)]() mutable {
                        FakeVaultClient::editItem(vault, std::move(passphrase), title, itemType, fields,
                                                  std::move(cb));
                    });
                    return;
                }
                FakeVaultClient::editItem(vault, std::move(passphrase), title, itemType, fields,
                                          std::move(callback));
            }
        };

        auto *client = new ControlledWriteClient(this);
        client->addVault("personal", "open-sesame");
        client->addVault("work", "work-sesame");
        VaultItemDetail seed;
        seed.title = "Base Item";
        seed.itemType = "login";
        seed.fields = {{"username", "old-user"}};
        client->seedItem("personal", seed);
        VaultItemDetail workItem;
        workItem.title = "Work Item";
        workItem.itemType = "note";
        client->seedItem("work", workItem);

        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);
        QSignalSpy addOkSpy(&backend, &Backend::addSucceeded);
        QSignalSpy editOkSpy(&backend, &Backend::editSucceeded);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());
        QCOMPARE(backend.totalItemCount(), 1);

        // 1. Stale Add commits after same vault re-unlocked -> reconciles list without dialog signal.
        client->holdAdd = true;
        backend.addItem("Late Added Login", "login", "u1", "p1", "", "", "", 101);
        QCOMPARE(client->heldAdds.size(), 1);
        backend.lock();
        backend.unlock("open-sesame");
        QTRY_COMPARE(backend.totalItemCount(), 1);

        client->heldAdds.takeFirst()();
        QTRY_COMPARE(backend.totalItemCount(), 2);
        QCOMPARE(addOkSpy.count(), 0);

        // 2. Stale Add commits while re-unlock's stale list snapshot is in flight.
        client->holdAdd = true;
        // Titled to sort after "Base Item", which the steps below expect selected first.
        backend.addItem("Note Added During Unlock", "note", "", "", "", "", "hi", 102);
        QCOMPARE(client->heldAdds.size(), 1);
        backend.lock();

        client->holdList = true;
        backend.unlock("open-sesame");
        QCOMPARE(client->heldLists.size(), 1);

        client->heldAdds.takeFirst()();
        QTest::qWait(30);
        client->heldLists.takeFirst()();
        QTRY_VERIFY(backend.unlocked());
        QTRY_COMPARE(backend.totalItemCount(), 3);
        QCOMPARE(addOkSpy.count(), 0);

        // 3. Stale Edit commits after same vault re-unlocked -> reconciles detail without dialog signal.
        backend.selectItem("Base Item");
        QTRY_VERIFY(backend.detailReady() && backend.detailTitle() == "Base Item");
        client->holdEdit = true;
        backend.editItem("Base Item", "login",
                         {QVariantMap{{"key", "username"}, {"value", "new-user-1"}, {"originalValue", "old-user"}}},
                         "", 201);
        QCOMPARE(client->heldEdits.size(), 1);
        backend.lock();
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());
        QCOMPARE(backend.detailUsername(), QString("old-user"));

        client->heldEdits.takeFirst()();
        QTRY_COMPARE(backend.detailUsername(), QString("new-user-1"));
        QCOMPARE(editOkSpy.count(), 0);

        // 4. Stale Edit commits while re-unlock's stale list snapshot is in flight.
        client->holdEdit = true;
        backend.editItem("Base Item", "login",
                         {QVariantMap{{"key", "username"}, {"value", "new-user-2"}, {"originalValue", "new-user-1"}}},
                         "", 202);
        QCOMPARE(client->heldEdits.size(), 1);
        backend.lock();

        client->holdList = true;
        backend.unlock("open-sesame");
        QCOMPARE(client->heldLists.size(), 1);

        client->heldEdits.takeFirst()();
        QTest::qWait(30);
        client->heldLists.takeFirst()();
        QTRY_VERIFY(backend.unlocked());
        QTRY_COMPARE(backend.detailUsername(), QString("new-user-2"));
        QCOMPARE(editOkSpy.count(), 0);

        // 5. Stale Add and Edit for personal do not disturb a reopened different vault.
        client->holdAdd = true;
        backend.addItem("Personal Only", "note", "", "", "", "", "", 103);
        client->holdEdit = true;
        backend.editItem("Base Item", "login",
                         {QVariantMap{{"key", "username"}, {"value", "new-user-3"}, {"originalValue", "new-user-2"}}},
                         "", 203);
        backend.setSelectedVault("work");
        backend.unlock("work-sesame");
        QTRY_COMPARE(backend.detailTitle(), QString("Work Item"));

        client->heldAdds.takeFirst()();
        client->heldEdits.takeFirst()();
        QTest::qWait(40);
        QCOMPARE(backend.selectedVault(), QString("work"));
        QCOMPARE(backend.totalItemCount(), 1);
        QCOMPARE(backend.detailTitle(), QString("Work Item"));
        QCOMPARE(addOkSpy.count(), 0);
        QCOMPARE(editOkSpy.count(), 0);
    }

    void fakeClientSeedBeforeAddVaultRegistersVaultOnce() {
        auto *client = new FakeVaultClient(this);
        VaultItemDetail seeded;
        seeded.title = "Pre-Seeded";
        seeded.itemType = "note";
        seeded.fields = {{"notes", "kept"}};
        client->seedItem("personal", seeded);
        client->addVault("personal", "pw-1");
        client->addVault("personal", "pw-1");

        QStringList listedVaults;
        bool vaultsDone = false;
        client->listVaults([&](VaultResult<QStringList> r) {
            QVERIFY(r.ok);
            listedVaults = r.value;
            vaultsDone = true;
        });
        QTRY_VERIFY(vaultsDone);
        QCOMPARE(listedVaults, QStringList{"personal"});

        // Empty vault selector resolves to personal and preserves seeded items.
        QList<VaultItemSummary> listedItems;
        bool itemsDone = false;
        client->listItems({}, QByteArray("pw-1"), [&](VaultResult<QList<VaultItemSummary>> r) {
            QVERIFY(r.ok);
            listedItems = r.value;
            itemsDone = true;
        });
        QTRY_VERIFY(itemsDone);
        QCOMPARE(listedItems.size(), 1);
        QCOMPARE(listedItems.first().title, QString("Pre-Seeded"));

        // Changing passphrase rotates recordId while preserving items and single registration.
        client->setDelayMs(40);
        bool staleFailed = false;
        client->listItems("personal", QByteArray("pw-1"), [&](VaultResult<QList<VaultItemSummary>> r) {
            staleFailed = !r.ok;
        });
        client->addVault("personal", "pw-2");
        QTRY_VERIFY(staleFailed);
        client->setDelayMs(0);

        vaultsDone = false;
        client->listVaults([&](VaultResult<QStringList> r) {
            listedVaults = r.value;
            vaultsDone = true;
        });
        QTRY_VERIFY(vaultsDone);
        QCOMPARE(listedVaults, QStringList{"personal"});

        itemsDone = false;
        client->listItems("personal", QByteArray("pw-2"), [&](VaultResult<QList<VaultItemSummary>> r) {
            QVERIFY(r.ok);
            listedItems = r.value;
            itemsDone = true;
        });
        QTRY_VERIFY(itemsDone);
        QCOMPARE(listedItems.size(), 1);
        QCOMPARE(listedItems.first().title, QString("Pre-Seeded"));
    }

    void editRejectsReservedKeysAndSubmitsOnlyChangedFields() {
        auto *client = makeTestClient(this);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());

        // Reserved internal keys and '=' are rejected with editFailed.
        QSignalSpy failSpy(&backend, &Backend::editFailed);
        for (const char *badKey : {"__deleted__", "__type__", "title", "password", "a=b"}) {
            backend.editItem("Example Mail", "login",
                             {QVariantMap{{"key", QString::fromLatin1(badKey)}, {"value", "1"}, {"isNew", true}}}, "");
        }
        QCOMPARE(failSpy.count(), 5);
        QCOMPARE(backend.totalItemCount(), 2);

        // Ordinary double-underscore keys such as __custom__ remain editable and persist.
        auto detailFieldValue = [&backend](const QString &key) -> QString {
            for (const QVariant &v : backend.detailFields()) {
                const QVariantMap row = v.toMap();
                if (row.value("key").toString() == key)
                    return row.value("value").toString();
            }
            return {};
        };

        QSignalSpy customOkSpy(&backend, &Backend::editSucceeded);
        backend.editItem("Example Mail", "login",
                         {QVariantMap{{"key", "__custom__"}, {"value", "ordinary-value"}, {"isNew", true}}}, "");
        QTRY_COMPARE(customOkSpy.count(), 1);
        QTRY_COMPARE(detailFieldValue("__custom__"), QString("ordinary-value"));

        // Existing fields with leading/trailing spaces preserve their exact key
        // without overwriting a distinct trimmed sibling key, while new keys trim.
        client->updateItemField("personal", "Example Mail", "team", "core");
        client->updateItemField("personal", "Example Mail", " team ", "padded-old");
        backend.refresh();
        QTRY_COMPARE(detailFieldValue(" team "), QString("padded-old"));

        QSignalSpy keyOkSpy(&backend, &Backend::editSucceeded);
        backend.editItem(
            "Example Mail", "login",
            {
                QVariantMap{{"key", " team "}, {"value", "padded-new"}, {"originalValue", "padded-old"}, {"isNew", false}},
                QVariantMap{{"key", "  fresh_key  "}, {"value", "normalized"}, {"originalValue", ""}, {"isNew", true}},
            },
            "");
        QTRY_COMPARE(keyOkSpy.count(), 1);
        QTRY_COMPARE(detailFieldValue(" team "), QString("padded-new"));
        QCOMPARE(detailFieldValue("team"), QString("core"));
        QCOMPARE(detailFieldValue("fresh_key"), QString("normalized"));

        // Simulate an external CLI update to `url` while editor holds the old snapshot.
        client->updateItemField("personal", "Example Mail", "url", "https://cli-updated.example.com");

        QSignalSpy okSpy(&backend, &Backend::editSucceeded);
        QVariantList editorRows{
            QVariantMap{{"key", "username"}, {"value", "edited@example.com"}, {"originalValue", "user@example.com"}, {"isNew", false}},
            QVariantMap{{"key", "url"}, {"value", "https://mail.example.com"}, {"originalValue", "https://mail.example.com"}, {"isNew", false}},
        };
        backend.editItem("Example Mail", "login", editorRows, "");
        QTRY_COMPARE(okSpy.count(), 1);
        QTRY_COMPARE(backend.detailUsername(), QString("edited@example.com"));

        // The unchanged URL must not have overwritten the external CLI update.
        bool sawUpdatedUrl = false;
        for (const QVariant &v : backend.detailFields()) {
            const QVariantMap row = v.toMap();
            if (row.value("key").toString() == "url") {
                QCOMPARE(row.value("value").toString(), QString("https://cli-updated.example.com"));
                sawUpdatedUrl = true;
            }
        }
        QVERIFY(sawUpdatedUrl);
    }

    void processClientPassesSecretsOnlyOverStdinAndNotArgvOrEnv() {
        QTemporaryDir dir;
        const QString fakeBin = dir.filePath("fake-vault");
        const QString argvLog = dir.filePath("argv.txt");
        const QString stdinLog = dir.filePath("stdin.txt");
        const QString envLog = dir.filePath("env.txt");

        // Stub CLI that records argv, stdin, and any VAULT_PASSPHRASE env vars,
        // and replies with a valid --json envelope.
        const QByteArray script =
            "#!/bin/bash\n"
            "printf '%s\\n' \"$@\" > '" + argvLog.toUtf8() + "'\n"
            "cat > '" + stdinLog.toUtf8() + "'\n"
            "printf '%s|%s\\n' \"${VAULT_PASSPHRASE:-}\" \"${VAULT_PASSPHRASE_FILE:-}\" > '" + envLog.toUtf8() + "'\n"
            "printf '{\"ok\":true,\"title\":\"My Login\",\"itemId\":\"id1\",\"itemType\":\"login\"}\\n'\n";
        QVERIFY(writeFile(fakeBin, script));
        QFile::setPermissions(fakeBin, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);

        EnvGuard passGuard("VAULT_PASSPHRASE");
        EnvGuard passFileGuard("VAULT_PASSPHRASE_FILE");
        qputenv("VAULT_PASSPHRASE", "ambient-must-not-leak");
        qputenv("VAULT_PASSPHRASE_FILE", "/tmp/ambient-passphrase-file");
        ProcessVaultClient client(fakeBin);
        bool called = false;
        VaultVoidResult outcome;
        client.addItem("personal", QByteArray("top-secret-pass"), "My Login", "login",
                       {{"username", "alice"}, {"pin", "9988"}}, QByteArray("item-pw-xyz"),
                       [&](VaultVoidResult r) {
                           outcome = r;
                           called = true;
                       });
        QTRY_VERIFY(called);

        QVERIFY2(outcome.ok, qPrintable(outcome.error));

        QFile argvFile(argvLog);
        QVERIFY(argvFile.open(QIODevice::ReadOnly));
        const QByteArray argvBytes = argvFile.readAll();
        QVERIFY(argvBytes.contains("--json"));
        QVERIFY(argvBytes.contains("--passphrase-stdin"));
        QVERIFY(argvBytes.contains("--field-stdin"));
        QVERIFY(argvBytes.contains("--password"));
        QVERIFY(!argvBytes.contains("top-secret-pass"));
        QVERIFY(!argvBytes.contains("item-pw-xyz"));
        QVERIFY(!argvBytes.contains("9988"));

        QFile envFile(envLog);
        QVERIFY(envFile.open(QIODevice::ReadOnly));
        QCOMPARE(envFile.readAll().trimmed(), QByteArray("|"));

        QFile stdinFile(stdinLog);
        QVERIFY(stdinFile.open(QIODevice::ReadOnly));
        QCOMPARE(stdinFile.readAll(),
                 QByteArray("top-secret-pass\nusername=alice\npin=9988\nitem-pw-xyz\n"));

        // A rename is a title=... line on the edit, like any field: never on argv.
        called = false;
        client.editItem("personal", QByteArray("top-secret-pass"), "My Login", "",
                        {{"title", "Renamed Login"}}, [&](VaultVoidResult r) {
                            outcome = r;
                            called = true;
                        });
        QTRY_VERIFY(called);
        QVERIFY2(outcome.ok, qPrintable(outcome.error));
        argvFile.close();
        QVERIFY(argvFile.open(QIODevice::ReadOnly));
        const QByteArray editArgv = argvFile.readAll();
        QVERIFY(editArgv.contains("edit\n"));
        QVERIFY(editArgv.endsWith("--\nMy Login\n"));
        QVERIFY(!editArgv.contains("Renamed Login"));
        stdinFile.close();
        QVERIFY(stdinFile.open(QIODevice::ReadOnly));
        QCOMPARE(stdinFile.readAll(), QByteArray("top-secret-pass\ntitle=Renamed Login\n"));
    }

    void processClientResolvesBareBinaryViaPathAndRejectsReservedFields() {
        QTemporaryDir pathDir;
        QTemporaryDir cwdDir;
        const QString pathBin = pathDir.filePath("custom-vault-cli");
        const QString cwdBin = cwdDir.filePath("custom-vault-cli");
        QVERIFY(writeFile(pathBin, "#!/bin/bash\nprintf '{\"ok\":true}\\n'\n"));
        QVERIFY(writeFile(cwdBin, "#!/bin/bash\nexit 99\n"));
        QFile::setPermissions(pathBin, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        QFile::setPermissions(cwdBin, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);

        const QString origCwd = QDir::currentPath();
        struct CwdGuard {
            QString orig;
            ~CwdGuard() { QDir::setCurrent(orig); }
        } cwdGuard{origCwd};
        QVERIFY(QDir::setCurrent(cwdDir.path()));

        EnvGuard pathGuard("PATH");
        EnvGuard binGuard("VAULT_BIN");
        qputenv("PATH", pathDir.path().toUtf8());
        qunsetenv("VAULT_BIN");

        ProcessVaultClient bareClient("custom-vault-cli");
        QCOMPARE(bareClient.resolveBinary(), QFileInfo(pathBin).absoluteFilePath());

        qputenv("VAULT_BIN", "custom-vault-cli");
        ProcessVaultClient envClient;
        QCOMPARE(envClient.resolveBinary(), QFileInfo(pathBin).absoluteFilePath());

        // A bare name not on PATH must fail even if an executable with that name is in CWD.
        qputenv("PATH", "");
        QVERIFY(bareClient.resolveBinary().isEmpty());

        // Reserved internal keys and '=' are rejected before launching the CLI.
        ProcessVaultClient guardedClient(pathBin);
        bool done = false;
        VaultVoidResult res;
        guardedClient.editItem("personal", QByteArray("pw"), "Item", "login",
                               {{"__deleted__", "1"}}, [&](VaultVoidResult r) {
                                   res = r;
                                   done = true;
                               });
        QTRY_VERIFY(done);
        QVERIFY(!res.ok);

        done = false;
        guardedClient.editItem("personal", QByteArray("pw"), "Item", "login",
                               {{"work=email", "a@b.com"}}, [&](VaultVoidResult r) {
                                   res = r;
                                   done = true;
                               });
        QTRY_VERIFY(done);
        QVERIFY(!res.ok);
    }

    void processClientValidatesAbsoluteExpiryAndDisablesChildCoreDumps() {
        QTemporaryDir dir;
        const QString fakeBin = dir.filePath("fake-vault-otp");
        const QString responseFile = dir.filePath("response.json");
        const QString limitsFile = dir.filePath("limits.txt");

        const QByteArray script =
            "#!/bin/bash\n"
            "cat >/dev/null\n"
            "printf '%s|%s\\n' \"$(ulimit -Sc)\" \"$(ulimit -Hc)\" > '" + limitsFile.toUtf8() + "'\n"
            "cat '" + responseFile.toUtf8() + "'\n";
        QVERIFY(writeFile(fakeBin, script));
        QFile::setPermissions(fakeBin, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);

        ProcessVaultClient client(fakeBin);
        auto runOtp = [&](const QByteArray &json, VaultResult<TotpInfo> *out) {
            QVERIFY(writeFile(responseFile, json));
            bool done = false;
            VaultResult<TotpInfo> res;
            client.getTotp("personal", QByteArray("pw"), "Item", [&](VaultResult<TotpInfo> r) {
                res = std::move(r);
                done = true;
            });
            QTRY_VERIFY_WITH_TIMEOUT(done, 5000);
            *out = std::move(res);
        };

        // Out-of-range, non-integral, and negative absolute expiry values are rejected,
        // preserving the relative expiresIn fallback.
        for (const QByteArray &badPayload : {
                 QByteArray(R"({"ok":true,"code":"123456","expiresIn":20,"expiresAtMs":1e20})"),
                 QByteArray(R"({"ok":true,"code":"123456","expiresIn":20,"expiresAtMs":1700000000.5})"),
                 QByteArray(R"({"ok":true,"code":"123456","expiresIn":20,"expiresAtMs":-5})"),
                 QByteArray(R"({"ok":true,"code":"123456","expiresIn":20,"expiresAt":1e20})"),
                 QByteArray(R"({"ok":true,"code":"123456","expiresIn":20,"expiresAt":1700000000.25})"),
             }) {
            VaultResult<TotpInfo> res;
            runOtp(badPayload, &res);
            QVERIFY2(res.ok, qPrintable(res.error));
            QCOMPARE(res.value.expiresAtMs, 0);
            QCOMPARE(res.value.expiresIn, 20);
        }

        // Valid epoch ms and epoch seconds are preserved.
        VaultResult<TotpInfo> msRes;
        runOtp(R"({"ok":true,"code":"123456","expiresIn":20,"expiresAtMs":1700000030000})", &msRes);
        QVERIFY2(msRes.ok, qPrintable(msRes.error));
        QCOMPARE(msRes.value.expiresAtMs, 1700000030000LL);

        VaultResult<TotpInfo> secRes;
        runOtp(R"({"ok":true,"code":"123456","expiresIn":20,"expiresAt":1700000030})", &secRes);
        QVERIFY2(secRes.ok, qPrintable(secRes.error));
        QCOMPARE(secRes.value.expiresAtMs, 1700000030000LL);

        // Invalid expiresAtMs falls back to a valid expiresAt when present.
        VaultResult<TotpInfo> fallbackRes;
        runOtp(R"({"ok":true,"code":"123456","expiresIn":20,"expiresAtMs":1e20,"expiresAt":1700000045})",
               &fallbackRes);
        QVERIFY2(fallbackRes.ok, qPrintable(fallbackRes.error));
        QCOMPARE(fallbackRes.value.expiresAtMs, 1700000045000LL);

#if defined(__linux__)
        // Child CLI process inherits/receives RLIMIT_CORE = 0.
        QFile limFile(limitsFile);
        QVERIFY(limFile.open(QIODevice::ReadOnly));
        QCOMPARE(limFile.readAll().trimmed(), QByteArray("0|0"));
#endif
    }

    void screenshotModeFailsIfShortcutQuitsBeforeCapture() {
#ifdef VAULTUI_APP_BIN
        const QString appBin = QString::fromUtf8(VAULTUI_APP_BIN);
        QVERIFY2(QFile::exists(appBin), qPrintable("Missing app binary: " + appBin));

        QTemporaryDir dir;
        const QString shotPath = dir.filePath("shot.png");

        QProcess proc;
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        env.insert("QT_QPA_PLATFORM", "offscreen");
        env.insert("OMARCHY_LOOK_SCREENSHOT", shotPath);
        env.insert("OMARCHY_LOOK_KEYS", "Ctrl+Q");
        env.insert("OMARCHY_LOOK_DELAY_MS", "300");
        proc.setProcessEnvironment(env);
        proc.start(appBin, {"--demo"});
        QVERIFY(proc.waitForStarted(5000));
        QVERIFY(proc.waitForFinished(10000));
        QCOMPARE(proc.exitStatus(), QProcess::NormalExit);
        QVERIFY(proc.exitCode() != 0);
        QVERIFY(!QFile::exists(shotPath));
#endif
    }

    void fakeClientClearsTotpWhenSecretCleared() {
        auto *client = makeTestClient(this);
        bool done = false;
        VaultVoidResult editRes;
        client->editItem("personal", QByteArray("open-sesame"), "Example Mail", "login",
                         {{"username", "keep-totp@example.com"}}, [&](VaultVoidResult r) {
                             editRes = r;
                             done = true;
                         });
        QTRY_VERIFY(done);
        QVERIFY(editRes.ok);

        // Editing another field preserves the fixture TOTP.
        done = false;
        VaultResult<TotpInfo> otpRes;
        client->getTotp("personal", QByteArray("open-sesame"), "Example Mail", [&](VaultResult<TotpInfo> r) {
            otpRes = r;
            done = true;
        });
        QTRY_VERIFY(done);
        QVERIFY(otpRes.ok);
        QCOMPARE(otpRes.value.code, QString("482910"));

        // Clearing the totp field removes the derived OTP code.
        done = false;
        client->editItem("personal", QByteArray("open-sesame"), "Example Mail", "login",
                         {{"totp", ""}}, [&](VaultVoidResult r) {
                             editRes = r;
                             done = true;
                         });
        QTRY_VERIFY(done);
        QVERIFY(editRes.ok);

        done = false;
        client->getTotp("personal", QByteArray("open-sesame"), "Example Mail", [&](VaultResult<TotpInfo> r) {
            otpRes = r;
            done = true;
        });
        QTRY_VERIFY(done);
        QVERIFY(!otpRes.ok);
    }

    void fakeClientKeepsDelayedOpsBoundToAuthenticatedVault() {
        auto *client = new FakeVaultClient(this);
        client->addVault("personal", "pass-personal");
        client->addVault("work", "pass-work");

        VaultItemDetail pItem;
        pItem.title = "Shared Title";
        pItem.fields = {{"username", "personal-user"}};
        client->seedItem("personal", pItem);

        VaultItemDetail wItem;
        wItem.title = "Shared Title";
        wItem.fields = {{"username", "work-user"}};
        client->seedItem("work", wItem);

        // Unchanged vault completes delayed operations normally.
        client->setDelayMs(20);
        bool unchangedDone = false;
        VaultResult<VaultItemDetail> unchangedRes;
        client->getItem("", QByteArray("pass-personal"), "Shared Title", [&](VaultResult<VaultItemDetail> r) {
            unchangedRes = std::move(r);
            unchangedDone = true;
        });
        QTRY_VERIFY(unchangedDone);
        QVERIFY(unchangedRes.ok);
        QCOMPARE(unchangedRes.value.fields.value("username"), QString("personal-user"));

        // Removing the authenticated vault before dispatch fails both empty-target getItem
        // and named/empty-target addItem without leaking work's item or recreating personal.
        client->setDelayMs(40);
        bool getDone = false;
        bool addNamedDone = false;
        bool addDefaultDone = false;
        VaultResult<VaultItemDetail> getRes;
        VaultVoidResult addNamedRes;
        VaultVoidResult addDefaultRes;

        client->getItem("", QByteArray("pass-personal"), "Shared Title", [&](VaultResult<VaultItemDetail> r) {
            getRes = std::move(r);
            getDone = true;
        });
        client->addItem("personal", QByteArray("pass-personal"), "Ghost Named", "login", {}, {},
                        [&](VaultVoidResult r) {
                            addNamedRes = std::move(r);
                            addNamedDone = true;
                        });
        client->addItem("", QByteArray("pass-personal"), "Ghost Default", "login", {}, {},
                        [&](VaultVoidResult r) {
                            addDefaultRes = std::move(r);
                            addDefaultDone = true;
                        });

        client->removeVault("personal");

        QTRY_VERIFY(getDone && addNamedDone && addDefaultDone);
        QVERIFY(!getRes.ok);
        QVERIFY(!addNamedRes.ok);
        QVERIFY(!addDefaultRes.ok);

        // Confirm personal was not recreated and work was not modified.
        client->setDelayMs(0);
        bool listDone = false;
        VaultResult<QStringList> vaultsRes;
        client->listVaults([&](VaultResult<QStringList> r) {
            vaultsRes = std::move(r);
            listDone = true;
        });
        QTRY_VERIFY(listDone);
        QCOMPARE(vaultsRes.value, QStringList{"work"});

        bool workListDone = false;
        VaultResult<QList<VaultItemSummary>> workItemsRes;
        client->listItems("work", QByteArray("pass-work"), [&](VaultResult<QList<VaultItemSummary>> r) {
            workItemsRes = std::move(r);
            workListDone = true;
        });
        QTRY_VERIFY(workListDone);
        QCOMPARE(workItemsRes.value.size(), 1);

        // Replacing a vault with a new record (different passphrase) invalidates pending ops.
        client->setDelayMs(40);
        bool replacedGetDone = false;
        VaultResult<VaultItemDetail> replacedGetRes;
        client->getItem("work", QByteArray("pass-work"), "Shared Title", [&](VaultResult<VaultItemDetail> r) {
            replacedGetRes = std::move(r);
            replacedGetDone = true;
        });
        client->removeVault("work");
        client->addVault("work", "new-work-pass");
        client->seedItem("work", wItem);

        QTRY_VERIFY(replacedGetDone);
        QVERIFY(!replacedGetRes.ok);
    }

    void themeFallsBack() {
        QTemporaryDir dir;
        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#FFD60A"));
        QCOMPARE(theme.accentForeground(), QColor("black"));
        QVERIFY(!theme.light());
        QCOMPARE(theme.radius(), 0);
    }

    void themeReadsThePalette() {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath("theme"));
        QVERIFY(writeFile(dir.path() + "/theme/colors.toml", "mode = \"light\"\n"
                                                             "theme_type = \"dark\"\n"
                                                             "accent = \"#112233\"\n"
                                                             "bg = #fafafa # paper\n"
                                                             "foreground = '#202020'\n"
                                                             "color1 = \"#aa0000\"\n"));

        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#112233"));
        QCOMPARE(theme.accentForeground(), QColor("white"));
        QCOMPARE(theme.background(), QColor("#fafafa"));
        QCOMPARE(theme.foreground(), QColor("#202020"));
        QCOMPARE(theme.colors().value("red").value<QColor>(), QColor("#aa0000"));
        QVERIFY(theme.light());
    }

    void themeHonorsExplicitLightModeWithoutCustomColors() {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath("theme"));
        QVERIFY(writeFile(dir.path() + "/theme/colors.toml", "mode = \"light\"\n"));

        Theme theme(dir.path());
        QVERIFY(theme.light());
    }

    void themeReadsShellTextScaleAndDerivedColors() {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath("theme"));
        QVERIFY(writeFile(dir.path() + "/theme/colors.toml", "mode = \"dark\"\n"
                                                             "background = \"#1a1b26\"\n"
                                                             "dark_background = \"#13141c\"\n"
                                                             "foreground = \"#a9b1d6\"\n"
                                                             "bright_foreground = \"#c0caf5\"\n"
                                                             "red = \"#f7768e\"\n"));
        QVERIFY(writeFile(dir.path() + "/theme/shell.toml", "[font]\nbase-size = 15\n"));

        Theme theme(dir.path());
        QCOMPARE(theme.darkBackground(), QColor("#13141c"));
        QCOMPARE(theme.brightForeground(), QColor("#c0caf5"));
        QVERIFY(theme.secondaryForeground() != theme.background());
        QVERIFY(theme.secondaryForeground() != theme.foreground());
        QVERIFY(!theme.fontFamily().isEmpty());
        QCOMPARE(theme.textScale(), 1.25);

        // User override beside the theme directory wins over theme's shell.toml.
        QVERIFY(writeFile(dir.path() + "/shell.toml", "[font]\nbase-size = 18 # larger\n"));
        QTRY_COMPARE(theme.textScale(), 1.5);
    }

    void themeAsksHyprlandAgainOnlyWhenItReloads() {
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(writeFile(hypr.filePath("response.json"), "{\"int\":4}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));

        Theme theme(dir.path(), nullptr, command, events.fullServerName());
        QTRY_VERIFY(events.hasPendingConnections());
        QLocalSocket *hyprland = events.nextPendingConnection();
        QTRY_COMPARE(countLines(hypr.filePath("calls")), 2);
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(writeFile(hypr.filePath("response.json"), "{\"int\":10}"));
        QTest::qWait(300);
        QCOMPARE(countLines(hypr.filePath("calls")), 2);
        hyprland->write("activewindow>>kitty,~\nconfigrel");
        hyprland->flush();
        QTest::qWait(100);
        QCOMPARE(countLines(hypr.filePath("calls")), 2);
        hyprland->write("oaded>>\n");
        QTRY_COMPARE(theme.radius(), 10);
        QCOMPARE(countLines(hypr.filePath("calls")), 3);
    }

    void themeReachesHyprlandOnceItListens() {
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(writeFile(hypr.filePath("response.json"), "{\"int\":4}"));
        Theme theme(dir.path(), nullptr, command, hypr.filePath("events.sock"));
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(writeFile(hypr.filePath("response.json"), "{\"int\":8}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));
        QTRY_VERIFY_WITH_TIMEOUT(events.hasPendingConnections(), 5000);
        QTRY_COMPARE(theme.radius(), 8);
    }

    void translatorFallsBackToEnglish() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("en"));
        QVERIFY(translator.translate("Main", "Save").isNull());
    }

    void translatorFollowsTheLanguageFile() {
        QTemporaryDir dir;
        QVERIFY(writeFile(dir.path() + "/language", "pt-BR\n"));
        QVERIFY(writeFile(dir.path() + "/pt.json", R"({"Save": "Guardar", "Open": "Abrir"})"));
        QVERIFY(writeFile(dir.path() + "/pt-BR.json", R"({"Save": "Salvar"})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("pt-BR"));
        QCOMPARE(translator.translate("Main", "Save"), QString("Salvar"));
        QCOMPARE(translator.translate("Main", "Open"), QString("Abrir"));
        QVERIFY(translator.translate("Main", "Quit").isNull());
    }

    void translatorSeesAFirstPick() {
        QTemporaryDir dir;
        QVERIFY(writeFile(dir.path() + "/da.json", R"({"Save": "Gem"})"));
        Translator translator(dir.path() + "/omarchy/language", dir.path());
        QVERIFY(QDir(dir.path()).mkpath("omarchy"));
        QVERIFY(writeFile(dir.path() + "/omarchy/language", "da\n"));
        QTRY_COMPARE(translator.translate("Main", "Save"), QString("Gem"));
    }

    void translatorPicksPluralForms() {
        QTemporaryDir dir;
        QVERIFY(writeFile(dir.path() + "/language", "ru\n"));
        QVERIFY(writeFile(dir.path() + "/en.json",
                          R"({"%n clips": {"one": "%n clip", "other": "%n clips"},
                              "%n files": {"one": "%n file", "other": "%n files"}})"));
        QVERIFY(writeFile(dir.path() + "/ru.json",
                          R"({"%n clips": {"one": "%n клип", "few": "%n клипа", "many": "%n клипов", "other": "%n клипа"}})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 21), QString("%n клип"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 22), QString("%n клипа"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 25), QString("%n клипов"));
        QCOMPARE(translator.translate("Main", "%n files", nullptr, 21), QString("%n files"));
    }

    void englishCatalogListsEveryString() {
        const QString sources = QFileInfo(QFINDTESTDATA("../src/Main.qml")).absolutePath();
        QStringList problems;
        const QMap<QString, bool> used = translatables(sources, &problems);
        const QJsonObject english = readCatalog(sources + "/i18n/en.json");
        for (auto it = used.begin(); it != used.end(); ++it) {
            const QJsonValue value = english.value(it.key());
            if (value.isUndefined())
                problems << "missing from en.json: " + it.key();
            else if (it.value() && (value.toObject().keys() != QStringList{"one", "other"}
                                    || value.toObject().value("other").toString() != it.key()))
                problems << "counted, so needs its one and other forms: " + it.key();
            else if (!it.value() && value.toString() != it.key())
                problems << "should be itself: " + it.key();
        }
        for (const QString &key : english.keys())
            if (!used.contains(key))
                problems << "in en.json but no source translates it: " + key;
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void catalogsMatchTheEnglishOne() {
        const QString folder = QFileInfo(QFINDTESTDATA("../src/i18n/en.json")).absolutePath();
        const QJsonObject english = readCatalog(folder + "/en.json");
        QStringList problems;
        for (const QFileInfo &file : QDir(folder).entryInfoList({"*.json"}, QDir::Files)) {
            const QString code = file.completeBaseName();
            const QJsonObject catalog = readCatalog(file.filePath());
            if (catalog.isEmpty())
                problems << code + ": not a JSON object, or empty";
            QSet<QString> categories{"other", Translator::pluralCategory(code, 1000000)};
            for (long long n = 0; n <= 1000; ++n)
                categories << Translator::pluralCategory(code, n);
            for (auto it = catalog.begin(); it != catalog.end(); ++it) {
                const QString where = code + ": " + it.key() + ": ";
                const QJsonValue source = english.value(it.key());
                if (source.isUndefined()) {
                    problems << where + "not in en.json";
                } else if (source.isString()) {
                    if (!it.value().isString() || it.value().toString().isEmpty())
                        problems << where + "needs a translation";
                    else if (placeholders(it.value().toString()) != placeholders(it.key()))
                        problems << where + "has other placeholders than the English";
                } else {
                    const QJsonObject forms = it.value().toObject();
                    const QStringList wanted = placeholders(source.toObject().value("other").toString());
                    for (const QString &category : categories)
                        if (forms.value(category).toString().isEmpty())
                            problems << where + "needs its " + category + " form";
                    for (auto form = forms.begin(); form != forms.end(); ++form) {
                        const QStringList has = placeholders(form.value().toString());
                        QStringList needed = wanted;
                        if (form.key() != "other")
                            needed.removeIf([&](const QString &p) { return p.endsWith('n') && !has.contains(p); });
                        if (has != needed)
                            problems << where + form.key() + " has other placeholders than the English";
                    }
                }
            }
        }
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void windowLoadsAndAnswersTheKeyboard() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());

        auto *client = makeTestClient(this);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        backend.loadVaults();
        QTRY_VERIFY(backend.hasVaults());

        // Type passphrase and press Return to unlock.
        auto *passField = item(window->contentItem(), "passphraseField");
        QVERIFY(passField);
        passField->forceActiveFocus();
        typeText(window, "open-sesame");
        QTest::keyClick(window, Qt::Key_Return);
        QTRY_VERIFY(backend.unlocked());
        QTRY_VERIFY(backend.hasDetail());
        QCOMPARE(passField->property("text").toString(), QString());

        // Password starts masked; Ctrl+R reveals it.
        auto *pwLabel = item(window->contentItem(), "detailPasswordValue");
        QVERIFY(pwLabel);
        QCOMPARE(pwLabel->property("text").toString(), QString("••••••••••"));
        QTest::keyClick(window, Qt::Key_R, Qt::ControlModifier);
        QTRY_COMPARE(pwLabel->property("text").toString(), QString("pw-alpha-1"));

        // Ctrl+P copies the password with the hint MIME type.
        QTest::keyClick(window, Qt::Key_P, Qt::ControlModifier);
        QTRY_COMPARE(clipState->text, QString("pw-alpha-1"));
        QCOMPARE(clipState->lastMime, QString("x-kde-passwordManagerHint"));

        // Type-to-search filters the list.
        auto *searchField = item(window->contentItem(), "searchField");
        QVERIFY(searchField);
        searchField->forceActiveFocus();
        typeText(window, "Recovery");
        QTRY_COMPARE(backend.filteredItems().size(), 1);
        QTRY_COMPARE(backend.detailTitle(), QString("Recovery Note"));

        // F1 opens the shortcuts overlay; Escape closes it.
        auto *help = window->findChild<QObject *>("help");
        QVERIFY(help);
        QTest::keyClick(window, Qt::Key_F1);
        QTRY_VERIFY(help->property("opened").toBool());
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!help->property("visible").toBool());

        // Ctrl+L locks the vault and wipes state.
        QTest::keyClick(window, Qt::Key_L, Qt::ControlModifier);
        QTRY_VERIFY(!backend.unlocked());
        QVERIFY(!backend.hasCachedPassphrase());

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }

    void windowDialogsDraftsScrollingPlainTextAndShortcuts() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());

        auto *client = new FakeVaultClient(this);
        client->addVault("personal", "open-sesame");

        VaultItemDetail markupItem;
        markupItem.title = "<b>Markup Mail</b>";
        markupItem.itemType = "login";
        markupItem.fields = {
            {"username", "<i>alice@example.com</i>"},
            {"notes", "<img src=\"http://example.invalid/x.png\">literal"},
        };
        markupItem.passwords = {"<b>pw</b>"};
        client->seedItem("personal", markupItem);

        VaultItemDetail manyFields;
        manyFields.title = "Many Fields";
        manyFields.itemType = "note";
        for (int i = 1; i <= 30; ++i)
            manyFields.fields.insert(QString("field_%1").arg(i, 2, 10, QLatin1Char('0')),
                                     QString("value-%1").arg(i));
        client->seedItem("personal", manyFields);

        for (int i = 1; i <= 20; ++i) {
            VaultItemDetail extra;
            extra.title = QString("Extra Item %1").arg(i, 2, 10, QLatin1Char('0'));
            extra.itemType = "note";
            extra.fields = {{"notes", "extra"}};
            client->seedItem("personal", extra);
        }

        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        window->resize(680, 480);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        backend.loadVaults();
        QTRY_VERIFY(backend.hasVaults());
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());

        // PlainText format on labels displaying stored vault data (Text.PlainText == 0).
        auto *detailTitle = item(window->contentItem(), "detailTitle");
        auto *detailUser = item(window->contentItem(), "detailUsernameValue");
        auto *detailPw = item(window->contentItem(), "detailPasswordValue");
        auto *detailNotes = item(window->contentItem(), "detailFieldValue_notes");
        auto *statusBar = item(window->contentItem(), "statusBarMessage");
        QVERIFY(detailTitle && detailUser && detailPw && detailNotes && statusBar);
        QCOMPARE(detailTitle->property("textFormat").toInt(), 0);
        QCOMPARE(detailUser->property("textFormat").toInt(), 0);
        QCOMPARE(detailPw->property("textFormat").toInt(), 0);
        QCOMPARE(detailNotes->property("textFormat").toInt(), 0);
        QCOMPARE(statusBar->property("textFormat").toInt(), 0);

        // Keyboard Down navigation scrolls the item list when moving offscreen.
        auto *itemList = item(window->contentItem(), "itemList");
        QVERIFY(itemList);
        QCOMPARE(itemList->property("contentY").toReal(), 0.0);
        for (int i = 0; i < 18; ++i)
            QTest::keyClick(window, Qt::Key_Down);
        QTRY_VERIFY(itemList->property("contentY").toReal() > 0.0);

        // Selecting a new item disables detail actions while loading.
        client->setDelayMs(120);
        backend.selectItem("Many Fields");
        QVERIFY(!backend.detailReady());
        auto *editBtn = item(window->contentItem(), "editButton");
        auto *delBtn = item(window->contentItem(), "deleteButton");
        QVERIFY(editBtn && delBtn);
        QVERIFY(!editBtn->isEnabled());
        QVERIFY(!delBtn->isEnabled());

        QTRY_VERIFY_WITH_TIMEOUT(backend.detailReady(), 2000);
        QCOMPARE(backend.detailTitle(), QString("Many Fields"));
        QVERIFY(editBtn->isEnabled());
        QVERIFY(delBtn->isEnabled());
        client->setDelayMs(0);

        // Edit dialog with 30 fields at 680x480 scrolls fields and keeps Save visible onscreen.
        auto *editDialog = window->findChild<QObject *>("editDialog");
        QVERIFY(editDialog);
        QMetaObject::invokeMethod(editDialog, "open");
        QTRY_VERIFY(editDialog->property("opened").toBool());
        QCOMPARE(editDialog->property("targetTitle").toString(), QString("Many Fields"));

        auto *editScroll = editDialog->findChild<QQuickItem *>("editFieldsScroll");
        auto *editSaveBtn = editDialog->findChild<QQuickItem *>("editSaveButton");
        QVERIFY(editScroll && editSaveBtn);
        QTRY_VERIFY(editScroll->property("contentHeight").toReal() > editScroll->height());
        const QPointF saveBottomRight = editSaveBtn->mapToScene(QPointF(editSaveBtn->width(), editSaveBtn->height()));
        QVERIFY2(saveBottomRight.y() <= window->height(),
                 qPrintable(QString("Save button bottom %1 exceeds window height %2")
                                .arg(saveBottomRight.y())
                                .arg(window->height())));

        // Edit failure keeps the dialog open, displays the error, and preserves the draft.
        auto *newKey = editDialog->findChild<QQuickItem *>("editNewKeyField");
        auto *newVal = editDialog->findChild<QQuickItem *>("editNewValueField");
        auto *addFieldBtn = editDialog->findChild<QQuickItem *>("editAddFieldButton");
        auto *editErr = editDialog->findChild<QQuickItem *>("editErrorLabel");
        QVERIFY(newKey && newVal && addFieldBtn && editErr);

        // Reserved key rejected inline in Edit dialog.
        newKey->setProperty("text", "__deleted__");
        newVal->setProperty("text", "1");
        QMetaObject::invokeMethod(addFieldBtn, "clicked");
        QVERIFY(!editDialog->property("errorText").toString().isEmpty());

        // Add a valid custom field, fail the async write, and verify draft is kept.
        newKey->setProperty("text", "custom_note");
        newVal->setProperty("text", "keep-me");
        QMetaObject::invokeMethod(addFieldBtn, "clicked");
        QVERIFY(editDialog->property("errorText").toString().isEmpty());

        client->setEditError("simulated edit error");
        QMetaObject::invokeMethod(editSaveBtn, "clicked");
        QTRY_COMPARE(editDialog->property("errorText").toString(), QString("Simulated edit error"));
        QVERIFY(editDialog->property("opened").toBool());
        QVERIFY(editSaveBtn->isEnabled());
        auto *customNoteInput = item(editScroll, "editFieldInput_custom_note");
        QVERIFY(customNoteInput);
        QCOMPARE(customNoteInput->property("text").toString(), QString("keep-me"));

        // Succeeding on retry closes Edit and persists the change.
        client->setEditError({});
        QMetaObject::invokeMethod(editSaveBtn, "clicked");
        QTRY_VERIFY(!editDialog->property("opened").toBool());
        QTRY_VERIFY(backend.detailReady());
        QTRY_VERIFY([&]() {
            for (const QVariant &v : backend.detailFields()) {
                const QVariantMap row = v.toMap();
                if (row.value("key").toString() == "custom_note")
                    return row.value("value").toString() == "keep-me";
            }
            return false;
        }());
        bool persistedReadDone = false;
        VaultResult<VaultItemDetail> persistedDetail;
        client->getItem("personal", QByteArray("open-sesame"), "Many Fields",
                        [&](VaultResult<VaultItemDetail> r) {
                            persistedDetail = std::move(r);
                            persistedReadDone = true;
                        });
        QTRY_VERIFY(persistedReadDone);
        QVERIFY(persistedDetail.ok);
        QCOMPARE(persistedDetail.value.fields.value("custom_note"), QString("keep-me"));

        // Reopen Edit, type a secret into pending new-field inputs, and lock via Ctrl+L while open.
        QMetaObject::invokeMethod(editDialog, "open");
        QTRY_VERIFY(editDialog->property("opened").toBool());
        newKey->setProperty("text", "pending_key");
        newVal->setProperty("text", "pending_secret");
        QTest::keyClick(window, Qt::Key_L, Qt::ControlModifier);
        QTRY_VERIFY(!backend.unlocked());
        QTRY_VERIFY(!editDialog->property("opened").toBool());
        QCOMPARE(newKey->property("text").toString(), QString());
        QCOMPARE(newVal->property("text").toString(), QString());

        // Unlock again, test Add dialog preserves draft on async failure and closes on success.
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());
        auto *addDialog = window->findChild<QObject *>("addDialog");
        QVERIFY(addDialog);
        QMetaObject::invokeMethod(addDialog, "open");
        QTRY_VERIFY(addDialog->property("opened").toBool());

        auto *addTitle = addDialog->findChild<QQuickItem *>("addTitleField");
        auto *addUser = addDialog->findChild<QQuickItem *>("addUsernameField");
        auto *addSubmit = addDialog->findChild<QQuickItem *>("addSubmitButton");
        QVERIFY(addTitle && addUser && addSubmit);
        addTitle->setProperty("text", "Draft Entry");
        addUser->setProperty("text", "draft-user");

        client->setAddError("simulated add error");
        QMetaObject::invokeMethod(addSubmit, "clicked");
        QTRY_COMPARE(addDialog->property("errorText").toString(), QString("Simulated add error"));
        QVERIFY(addDialog->property("opened").toBool());
        QCOMPARE(addTitle->property("text").toString(), QString("Draft Entry"));
        QCOMPARE(addUser->property("text").toString(), QString("draft-user"));

        client->setAddError({});
        QMetaObject::invokeMethod(addSubmit, "clicked");
        QTRY_VERIFY(!addDialog->property("opened").toBool());
        QTRY_COMPARE(backend.detailTitle(), QString("Draft Entry"));

        // Delete dialog captures targetTitle and renders plain text.
        auto *deleteDialog = window->findChild<QObject *>("deleteDialog");
        QVERIFY(deleteDialog);
        QMetaObject::invokeMethod(deleteDialog, "open");
        QTRY_VERIFY(deleteDialog->property("opened").toBool());
        QCOMPARE(deleteDialog->property("targetTitle").toString(), QString("Draft Entry"));
        auto *deletePrompt = deleteDialog->findChild<QQuickItem *>("deletePromptLabel");
        QVERIFY(deletePrompt);
        QCOMPARE(deletePrompt->property("textFormat").toInt(), 0);
        QMetaObject::invokeMethod(deleteDialog, "reject");
        QTRY_VERIFY(!deleteDialog->property("visible").toBool());

        // Ctrl+L locks even while the help overlay is open and dismisses help.
        auto *help = window->findChild<QObject *>("help");
        QVERIFY(help);
        QTest::keyClick(window, Qt::Key_F1);
        QTRY_VERIFY(help->property("opened").toBool());
        QTest::keyClick(window, Qt::Key_L, Qt::ControlModifier);
        QTRY_VERIFY(!backend.unlocked());
        QTRY_VERIFY(!help->property("opened").toBool());

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }

    void windowDialogsIsolateStaleWritesAndAllowOrdinaryDoubleUnderscoreKeys() {
        // editableFields is an invokable snapshot rather than a repeatedly-read Q_PROPERTY.
        QCOMPARE(Backend::staticMetaObject.indexOfProperty("editableFields"), -1);
        QVERIFY(Backend::staticMetaObject.indexOfMethod("editableFields()") >= 0);

        class ControlledWriteClient : public FakeVaultClient {
        public:
            using FakeVaultClient::FakeVaultClient;
            bool holdAdd = false;
            bool holdEdit = false;
            QList<std::function<void(bool, QString)>> heldAdds;
            QList<std::function<void(bool, QString)>> heldEdits;

            void addItem(const QString &vault, QByteArray passphrase, const QString &title,
                         const QString &itemType, const QList<QPair<QString, QString>> &fields,
                         QByteArray password, std::function<void(VaultVoidResult)> callback) override {
                if (holdAdd) {
                    holdAdd = false;
                    heldAdds.append([this, vault, passphrase = std::move(passphrase), title, itemType, fields,
                                     password = std::move(password),
                                     cb = std::move(callback)](bool ok, const QString &err) mutable {
                        if (!ok) {
                            SecureBuffer::wipe(passphrase);
                            SecureBuffer::wipe(password);
                            cb({false, err});
                            return;
                        }
                        FakeVaultClient::addItem(vault, std::move(passphrase), title, itemType, fields,
                                                 std::move(password), std::move(cb));
                    });
                    return;
                }
                FakeVaultClient::addItem(vault, std::move(passphrase), title, itemType, fields,
                                         std::move(password), std::move(callback));
            }

            void editItem(const QString &vault, QByteArray passphrase, const QString &title,
                          const QString &itemType, const QList<QPair<QString, QString>> &fields,
                          std::function<void(VaultVoidResult)> callback) override {
                if (holdEdit) {
                    holdEdit = false;
                    heldEdits.append([this, vault, passphrase = std::move(passphrase), title, itemType, fields,
                                      cb = std::move(callback)](bool ok, const QString &err) mutable {
                        if (!ok) {
                            SecureBuffer::wipe(passphrase);
                            cb({false, err});
                            return;
                        }
                        FakeVaultClient::editItem(vault, std::move(passphrase), title, itemType, fields,
                                                  std::move(cb));
                    });
                    return;
                }
                FakeVaultClient::editItem(vault, std::move(passphrase), title, itemType, fields,
                                          std::move(callback));
            }
        };

        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());

        auto *client = new ControlledWriteClient(this);
        client->addVault("personal", "open-sesame");
        VaultItemDetail seed;
        seed.title = "Base Item";
        seed.itemType = "login";
        seed.fields = {{"username", "base@example.com"}};
        client->seedItem("personal", seed);

        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        backend.loadVaults();
        QTRY_VERIFY(backend.hasVaults());
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());

        auto *addDialog = window->findChild<QObject *>("addDialog");
        auto *addTitle = addDialog->findChild<QQuickItem *>("addTitleField");
        auto *addUser = addDialog->findChild<QQuickItem *>("addUsernameField");
        auto *addSubmit = addDialog->findChild<QQuickItem *>("addSubmitButton");
        QVERIFY(addDialog && addTitle && addUser && addSubmit);

        // 1. Submit Add draft 1, cancel while CLI is running, open draft 2.
        // Late success from draft 1 must NOT close or clear draft 2.
        QMetaObject::invokeMethod(addDialog, "open");
        QTRY_VERIFY(addDialog->property("opened").toBool());
        addTitle->setProperty("text", "First Draft");
        addUser->setProperty("text", "first-user");
        client->holdAdd = true;
        QMetaObject::invokeMethod(addSubmit, "clicked");
        QCOMPARE(client->heldAdds.size(), 1);

        QMetaObject::invokeMethod(addDialog, "reject");
        QTRY_VERIFY(!addDialog->property("opened").toBool());
        QMetaObject::invokeMethod(addDialog, "open");
        QTRY_VERIFY(addDialog->property("opened").toBool());
        addTitle->setProperty("text", "Fresh Draft");
        addUser->setProperty("text", "fresh-user");

        auto finishAdd1 = client->heldAdds.takeFirst();
        finishAdd1(true, {});
        QTRY_VERIFY(!backend.busy());
        QVERIFY(addDialog->property("opened").toBool());
        QCOMPARE(addTitle->property("text").toString(), QString("Fresh Draft"));
        QCOMPARE(addUser->property("text").toString(), QString("fresh-user"));
        QVERIFY(addDialog->property("errorText").toString().isEmpty());

        // 2. Late failure from a cancelled Add draft must NOT stamp its error onto a fresh draft.
        client->holdAdd = true;
        QMetaObject::invokeMethod(addSubmit, "clicked");
        QCOMPARE(client->heldAdds.size(), 1);
        QMetaObject::invokeMethod(addDialog, "reject");
        QTRY_VERIFY(!addDialog->property("opened").toBool());
        QMetaObject::invokeMethod(addDialog, "open");
        QTRY_VERIFY(addDialog->property("opened").toBool());
        addTitle->setProperty("text", "Third Draft");

        auto failAdd2 = client->heldAdds.takeFirst();
        failAdd2(false, "stale add failure");
        QTRY_VERIFY(!backend.busy());
        QVERIFY(addDialog->property("opened").toBool());
        QCOMPARE(addTitle->property("text").toString(), QString("Third Draft"));
        QVERIFY(addDialog->property("errorText").toString().isEmpty());

        QMetaObject::invokeMethod(addDialog, "reject");
        QTRY_VERIFY(!addDialog->property("opened").toBool());

        // 3. Edit dialog: allow __custom__ while rejecting __type__/__deleted__,
        // and ensure late edit results do not affect a reopened draft.
        backend.selectItem("Base Item");
        QTRY_COMPARE(backend.detailTitle(), QString("Base Item"));
        QTRY_VERIFY(backend.detailReady());

        auto *editDialog = window->findChild<QObject *>("editDialog");
        auto *newKey = editDialog->findChild<QQuickItem *>("editNewKeyField");
        auto *newVal = editDialog->findChild<QQuickItem *>("editNewValueField");
        auto *addFieldBtn = editDialog->findChild<QQuickItem *>("editAddFieldButton");
        auto *editSaveBtn = editDialog->findChild<QQuickItem *>("editSaveButton");
        auto *editScroll = editDialog->findChild<QQuickItem *>("editFieldsScroll");
        QVERIFY(editDialog && newKey && newVal && addFieldBtn && editSaveBtn && editScroll);

        QMetaObject::invokeMethod(editDialog, "open");
        QTRY_VERIFY(editDialog->property("opened").toBool());

        // __type__ is rejected inline; __custom__ is accepted.
        newKey->setProperty("text", "__type__");
        newVal->setProperty("text", "x");
        QMetaObject::invokeMethod(addFieldBtn, "clicked");
        QVERIFY(!editDialog->property("errorText").toString().isEmpty());

        newKey->setProperty("text", "__custom__");
        newVal->setProperty("text", "custom-val");
        QMetaObject::invokeMethod(addFieldBtn, "clicked");
        QVERIFY(editDialog->property("errorText").toString().isEmpty());

        client->holdEdit = true;
        QMetaObject::invokeMethod(editSaveBtn, "clicked");
        QCOMPARE(client->heldEdits.size(), 1);

        QMetaObject::invokeMethod(editDialog, "reject");
        QTRY_VERIFY(!editDialog->property("opened").toBool());
        QMetaObject::invokeMethod(editDialog, "open");
        QTRY_VERIFY(editDialog->property("opened").toBool());
        newKey->setProperty("text", "fresh_edit");
        newVal->setProperty("text", "keep-draft");
        QMetaObject::invokeMethod(addFieldBtn, "clicked");

        auto finishEdit1 = client->heldEdits.takeFirst();
        finishEdit1(true, {});
        QTRY_VERIFY(!backend.busy());
        QVERIFY(editDialog->property("opened").toBool());
        QVERIFY(editDialog->property("errorText").toString().isEmpty());
        auto *freshEditInput = item(editScroll, "editFieldInput_fresh_edit");
        QVERIFY(freshEditInput);
        QCOMPARE(freshEditInput->property("text").toString(), QString("keep-draft"));

        // Lock remains available while a write is pending.
        client->holdEdit = true;
        QMetaObject::invokeMethod(editSaveBtn, "clicked");
        QCOMPARE(client->heldEdits.size(), 1);
        QTest::keyClick(window, Qt::Key_L, Qt::ControlModifier);
        QTRY_VERIFY(!backend.unlocked());
        QTRY_VERIFY(!editDialog->property("opened").toBool());
        auto finishLockedEdit = client->heldEdits.takeFirst();
        finishLockedEdit(false, "ignored after lock");

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }

    void windowDialogsKeyboardTabAndComboRtlHighlight() {
        QTemporaryDir dir;
        const QString langFile = dir.path() + "/language";
        Translator translator(langFile);
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());

        auto *client = makeTestClient(this);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        backend.loadVaults();
        QTRY_VERIFY(backend.hasVaults());

        // VaultCombo reserves chevron padding on the right in LTR and on the left in RTL.
        auto *vaultCombo = item(window->contentItem(), "vaultCombo");
        QVERIFY(vaultCombo);
        QVERIFY(vaultCombo->property("rightPadding").toReal() > vaultCombo->property("leftPadding").toReal());

        QVERIFY(writeFile(langFile, "ar\n"));
        QTRY_COMPARE(QGuiApplication::layoutDirection(), Qt::RightToLeft);
        QTRY_VERIFY(vaultCombo->property("leftPadding").toReal() > vaultCombo->property("rightPadding").toReal());

        QVERIFY(writeFile(langFile, "en\n"));
        QTRY_COMPARE(QGuiApplication::layoutDirection(), Qt::LeftToRight);
        QTRY_VERIFY(vaultCombo->property("rightPadding").toReal() > vaultCombo->property("leftPadding").toReal());

        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());

        auto tabUntilFocused = [&](QQuickItem *target, int maxTabs) {
            for (int i = 0; i < maxTabs; ++i) {
                if (target->hasActiveFocus())
                    return true;
                QTest::keyClick(window, Qt::Key_Tab);
                QCoreApplication::processEvents();
            }
            return target->hasActiveFocus();
        };

        // 1. Add dialog: Tab reaches Add button and Return submits it.
        auto *addDialog = window->findChild<QObject *>("addDialog");
        auto *addTitle = addDialog->findChild<QQuickItem *>("addTitleField");
        auto *addType = addDialog->findChild<QQuickItem *>("addTypeCombo");
        auto *addSubmit = addDialog->findChild<QQuickItem *>("addSubmitButton");
        QVERIFY(addDialog && addTitle && addType && addSubmit);

        QTest::keyClick(window, Qt::Key_N, Qt::ControlModifier);
        QTRY_VERIFY(addDialog->property("opened").toBool());
        addTitle->setProperty("text", "Keyboard Item");

        // Verify keyboard highlight in VaultCombo popup distinguishes highlighted row from current row.
        QVERIFY(tabUntilFocused(addType, 4));
        auto *popup = addType->property("popup").value<QObject *>();
        QVERIFY(popup);
        QMetaObject::invokeMethod(popup, "open");
        QTRY_VERIFY(popup->property("visible").toBool());
        QCOMPARE(addType->property("currentIndex").toInt(), 0);
        QTest::keyClick(window, Qt::Key_Down);
        QTRY_COMPARE(addType->property("highlightedIndex").toInt(), 1);
        QCOMPARE(addType->property("currentIndex").toInt(), 0);
        auto *listView = popup->property("contentItem").value<QQuickItem *>();
        QVERIFY(listView);
        QTRY_VERIFY(item(listView, "comboRow_0") && item(listView, "comboRow_1"));
        auto *row0 = item(listView, "comboRow_0");
        auto *row1 = item(listView, "comboRow_1");
        QVERIFY(row0 && row1);
        QVERIFY(!row0->property("highlighted").toBool());
        QVERIFY(row1->property("highlighted").toBool());
        auto *bg0 = row0->property("background").value<QQuickItem *>();
        auto *bg1 = row1->property("background").value<QQuickItem *>();
        QVERIFY(bg0 && bg1);
        QVERIFY(bg1->property("color").value<QColor>().alphaF() > 0.0);
        QVERIFY(bg1->property("color").value<QColor>() != bg0->property("color").value<QColor>());
        QMetaObject::invokeMethod(popup, "close");
        QTRY_VERIFY(!popup->property("visible").toBool());

        addTitle->forceActiveFocus();
        QVERIFY(tabUntilFocused(addSubmit, 16));
        QTest::keyClick(window, Qt::Key_Return);
        QTRY_VERIFY(!addDialog->property("visible").toBool());
        QTRY_COMPARE(backend.detailTitle(), QString("Keyboard Item"));
        QTRY_VERIFY(backend.detailReady());

        // 2. Edit dialog: Tab reaches Save button and Return submits it.
        auto *editDialog = window->findChild<QObject *>("editDialog");
        auto *editSave = editDialog->findChild<QQuickItem *>("editSaveButton");
        QVERIFY(editDialog && editSave);
        QTest::keyClick(window, Qt::Key_E, Qt::ControlModifier);
        QTRY_VERIFY(editDialog->property("opened").toBool());
        QVERIFY(tabUntilFocused(editSave, 16));
        QTest::keyClick(window, Qt::Key_Return);
        QTRY_VERIFY(!editDialog->property("visible").toBool());

        // 3. Delete dialog: Tab reaches Remove button and Return confirms removal.
        auto *deleteDialog = window->findChild<QObject *>("deleteDialog");
        auto *confirmDelete = deleteDialog->findChild<QQuickItem *>("confirmDeleteButton");
        QVERIFY(deleteDialog && confirmDelete);
        QTest::keyClick(window, Qt::Key_Backspace, Qt::ControlModifier);
        QTRY_VERIFY(deleteDialog->property("opened").toBool());
        QVERIFY(tabUntilFocused(confirmDelete, 8));
        QTest::keyClick(window, Qt::Key_Return);
        QTRY_VERIFY(!deleteDialog->property("visible").toBool());
        QTRY_COMPARE(backend.totalItemCount(), 2);

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }

    void windowRevealTotpWithoutPasswordAndRejectDuplicateEditKey() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());

        auto *client = new FakeVaultClient(this);
        client->addVault("personal", "open-sesame");

        VaultItemDetail totpOnly;
        totpOnly.title = "TOTP Only";
        totpOnly.itemType = "login";
        totpOnly.fields = {
            {"username", "seed-user"},
            {"totp", "JBSWY3DPEHPK3PXP"},
        };
        totpOnly.otp = {true, "482910", 25, 30, 6, "SHA1"};
        client->seedItem("personal", totpOnly);

        // A secret the CLI can't turn into a code: no code row, so it stays listed.
        VaultItemDetail brokenTotp;
        brokenTotp.title = "Broken TOTP";
        brokenTotp.itemType = "login";
        brokenTotp.fields = {{"totp", "not-a-base32-secret"}};
        client->seedItem("personal", brokenTotp);

        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        backend.loadVaults();
        QTRY_VERIFY(backend.hasVaults());
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());
        // A to Z puts "Broken TOTP" first.
        QCOMPARE(backend.detailTitle(), QString("Broken TOTP"));
        QVERIFY(!backend.hasTotp());
        QVERIFY(backend.detailPasswords().isEmpty());

        // 1. An unusable TOTP seed is listed masked and can be revealed via button or Ctrl+R
        //    without a password, on one line that never wraps.
        auto totpText = [&]() -> QString {
            auto *label = item(window->contentItem(), "detailFieldValue_totp");
            return label ? label->property("text").toString() : QString();
        };
        auto *revealTotpBtn = item(window->contentItem(), "revealFieldButton_totp");
        QVERIFY(revealTotpBtn);
        QVERIFY(revealTotpBtn->isVisible());
        QVERIFY(revealTotpBtn->isEnabled());
        QCOMPARE(revealTotpBtn->property("keyHint").toString(), QString("Ctrl+R"));
        QCOMPARE(totpText(), QString("••••••••••"));

        QMetaObject::invokeMethod(revealTotpBtn, "clicked");
        QTRY_COMPARE(totpText(), QString("not-a-base32-secret"));

        QTest::keyClick(window, Qt::Key_R, Qt::ControlModifier);
        QTRY_COMPARE(totpText(), QString("••••••••••"));

        QTest::keyClick(window, Qt::Key_R, Qt::ControlModifier);
        QTRY_COMPARE(totpText(), QString("not-a-base32-secret"));
        QCOMPARE(item(window->contentItem(), "detailFieldValue_totp")->property("wrapMode").toInt(), kTextNoWrap);

        // A usable seed shows only as the code: no second, raw totp row.
        backend.selectItem("TOTP Only");
        QTRY_VERIFY(backend.detailReady() && backend.detailTitle() == "TOTP Only");
        QVERIFY(backend.hasTotp());
        QTRY_VERIFY(!item(window->contentItem(), "detailFieldValue_totp"));
        QVERIFY(!item(window->contentItem(), "revealFieldButton_totp"));

        // 2. Backend::editItem rejects duplicate keys directly as defense-in-depth.
        QSignalSpy editFailSpy(&backend, &Backend::editFailed);
        backend.editItem("TOTP Only", "login",
                         {QVariantMap{{"key", "username"}, {"value", "C"}, {"originalValue", "seed-user"}, {"isNew", false}},
                          QVariantMap{{"key", " username "}, {"value", "B"}, {"originalValue", ""}, {"isNew", true}}},
                         "", 42);
        QCOMPARE(editFailSpy.count(), 1);
        QCOMPARE(backend.detailUsername(), QString("seed-user"));

        // 3. Edit dialog rejects duplicate draft keys (trimmed), directs focus to the existing row,
        //    preserves the edit on Save, and still allows distinct keys.
        auto *editDialog = window->findChild<QObject *>("editDialog");
        auto *editScroll = editDialog->findChild<QQuickItem *>("editFieldsScroll");
        auto *newKey = editDialog->findChild<QQuickItem *>("editNewKeyField");
        auto *newVal = editDialog->findChild<QQuickItem *>("editNewValueField");
        auto *addFieldBtn = editDialog->findChild<QQuickItem *>("editAddFieldButton");
        auto *editSaveBtn = editDialog->findChild<QQuickItem *>("editSaveButton");
        QVERIFY(editDialog && editScroll && newKey && newVal && addFieldBtn && editSaveBtn);

        QMetaObject::invokeMethod(editDialog, "open");
        QTRY_VERIFY(editDialog->property("opened").toBool());

        auto *userInput = editDialog->findChild<QQuickItem *>("editUsernameField");
        QVERIFY(userInput);
        QCOMPARE(userInput->property("text").toString(), QString("seed-user"));
        userInput->setProperty("text", "C");

        // The TOTP secret is masked in the edit form like the password, until revealed.
        auto *totpInput = editDialog->findChild<QQuickItem *>("editTotpField");
        auto *totpReveal = editDialog->findChild<QQuickItem *>("editTotpRevealButton");
        QVERIFY(totpInput && totpReveal);
        QCOMPARE(totpInput->property("text").toString(), QString("JBSWY3DPEHPK3PXP"));
        QCOMPARE(totpInput->property("echoMode").toInt(), kEchoPassword);
        QMetaObject::invokeMethod(totpReveal, "clicked");
        QCOMPARE(totpInput->property("echoMode").toInt(), kEchoNormal);

        // Adding " username " duplicates existing "username": rejected, focuses existing row.
        newKey->setProperty("text", " username ");
        newVal->setProperty("text", "B");
        QMetaObject::invokeMethod(addFieldBtn, "clicked");
        QVERIFY(!editDialog->property("errorText").toString().isEmpty());
        QVERIFY(userInput->hasActiveFocus());

        // Distinct key succeeds after trimming, then adding that same key again is rejected.
        newKey->setProperty("text", "  region  ");
        newVal->setProperty("text", "eu-west");
        QMetaObject::invokeMethod(addFieldBtn, "clicked");
        QVERIFY(editDialog->property("errorText").toString().isEmpty());
        auto *regionInput = item(editScroll, "editFieldInput_region");
        QVERIFY(regionInput);
        QCOMPARE(regionInput->property("text").toString(), QString("eu-west"));

        newKey->setProperty("text", "region");
        newVal->setProperty("text", "us-east");
        QMetaObject::invokeMethod(addFieldBtn, "clicked");
        QVERIFY(!editDialog->property("errorText").toString().isEmpty());
        QVERIFY(regionInput->hasActiveFocus());

        // Saving persists the user's edit "C" and distinct key "region", not overwritten by "B".
        QMetaObject::invokeMethod(editSaveBtn, "clicked");
        QTRY_VERIFY(!editDialog->property("visible").toBool());
        QTRY_COMPARE(backend.detailUsername(), QString("C"));
        QTRY_VERIFY([&]() {
            for (const QVariant &v : backend.detailFields()) {
                const QVariantMap row = v.toMap();
                if (row.value("key").toString() == "region")
                    return row.value("value").toString() == "eu-west";
            }
            return false;
        }());

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }

    void itemsSortAToZIgnoringCase() {
        auto *client = new FakeVaultClient(this);
        client->addVault("personal", "open-sesame");
        for (const char *title : {"zeta", "Item 10", "Alpha", "Item 9", "beta"}) {
            VaultItemDetail detail;
            detail.title = title;
            detail.itemType = "note";
            client->seedItem("personal", detail);
        }
        auto *clip = new SecretClipboard(
            std::make_unique<FakeClipboardAdapter>(std::make_shared<FakeClipboardAdapter::State>()), 5000, this);
        Backend backend(client, clip);
        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());

        auto titles = [&backend] {
            QStringList out;
            for (const QVariant &row : backend.filteredItems())
                out << row.toMap().value("title").toString();
            return out;
        };
        QCOMPARE(titles(), (QStringList{"Alpha", "beta", "Item 9", "Item 10", "zeta"}));
        QCOMPARE(backend.detailTitle(), QString("Alpha"));

        backend.setSearchQuery("item");
        QCOMPARE(titles(), (QStringList{"Item 9", "Item 10"}));
    }

    void generatedPasswordsUseEveryClass() {
        const QString symbols = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
        QSet<QString> seen;
        for (int i = 0; i < 200; ++i) {
            const QString password = PasswordGenerator::generate();
            QCOMPARE(password.size(), PasswordGenerator::kDefaultLength);
            bool lower = false, upper = false, digit = false, symbol = false;
            for (const QChar c : password) {
                lower |= c.isLower();
                upper |= c.isUpper();
                digit |= c.isDigit();
                symbol |= symbols.contains(c);
                QVERIFY2(c.isLetterOrNumber() || symbols.contains(c), qPrintable(password));
            }
            QVERIFY2(lower && upper && digit && symbol, qPrintable(password));
            seen.insert(password);
        }
        QCOMPARE(seen.size(), 200);
        QCOMPARE(PasswordGenerator::generate(3).size(), PasswordGenerator::kMinimumLength);
        QCOMPARE(PasswordGenerator::generate(1000).size(), PasswordGenerator::kMaximumLength);

        Backend backend(makeTestClient(this));
        QCOMPARE(backend.generatePassword().size(), PasswordGenerator::kDefaultLength);
    }

    void editRenamesItemAndRejectsTakenTitle() {
        auto *client = makeTestClient(this);
        auto *clip = new SecretClipboard(
            std::make_unique<FakeClipboardAdapter>(std::make_shared<FakeClipboardAdapter::State>()), 5000, this);
        Backend backend(client, clip);
        backend.loadVaults();
        QTRY_COMPARE(backend.selectedVault(), QString("personal"));
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());
        QCOMPARE(backend.detailTitle(), QString("Example Mail"));
        const QString itemId = backend.selectedItemId();

        QSignalSpy failed(&backend, &Backend::editFailed);
        QSignalSpy succeeded(&backend, &Backend::editSucceeded);
        backend.editItem("Example Mail", "", {}, "", 7, "Recovery Note");
        QCOMPARE(failed.count(), 1);
        QCOMPARE(failed.first().at(1).toInt(), 7);
        QCOMPARE(backend.detailTitle(), QString("Example Mail"));

        // The same title, or one that only differs by padding, is not a rename.
        backend.editItem("Example Mail", "", {}, "", 8, " Example Mail ");
        QCOMPARE(succeeded.count(), 1);

        backend.editItem("Example Mail", "", {}, "", 9, "  Webmail  ");
        QTRY_COMPARE(succeeded.count(), 2);
        QCOMPARE(succeeded.last().at(0).toString(), QString("Webmail"));
        QTRY_VERIFY(backend.detailReady() && backend.detailTitle() == "Webmail");
        QCOMPARE(backend.selectedItemId(), itemId);
        QCOMPARE(backend.detailUsername(), QString("user@example.com"));
        QCOMPARE(backend.detailPasswords(), QStringList{"pw-alpha-1"});
    }

    void windowShortcutsBeatSearchAndDialogsAnswerEnterAndEscape() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());

        auto *client = makeTestClient(this);
        auto clipState = std::make_shared<FakeClipboardAdapter::State>();
        auto *clip = new SecretClipboard(std::make_unique<FakeClipboardAdapter>(clipState), 5000, this);
        Backend backend(client, clip);

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        window->resize(680, 480);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        backend.loadVaults();
        QTRY_VERIFY(backend.hasVaults());
        backend.unlock("open-sesame");
        QTRY_VERIFY(backend.detailReady());
        QCOMPARE(backend.detailTitle(), QString("Example Mail"));

        // 1. The search field has focus after unlock and would claim Ctrl+U and
        //    Ctrl+Backspace for itself; the app's shortcuts win and the text stays.
        auto *search = item(window->contentItem(), "searchField");
        QVERIFY(search);
        QTRY_VERIFY(search->hasActiveFocus());
        typeText(window, "ex");
        QTRY_COMPARE(backend.searchQuery(), QString("ex"));
        QTRY_VERIFY(backend.detailReady());

        QTest::keyClick(window, Qt::Key_U, Qt::ControlModifier);
        QTRY_COMPARE(clipState->text, QString("user@example.com"));
        QCOMPARE(search->property("text").toString(), QString("ex"));

        auto *deleteDialog = window->findChild<QObject *>("deleteDialog");
        auto *deleteCancel = deleteDialog->findChild<QQuickItem *>("deleteCancelButton");
        QVERIFY(deleteDialog && deleteCancel);
        QTest::keyClick(window, Qt::Key_Backspace, Qt::ControlModifier);
        QTRY_VERIFY(deleteDialog->property("opened").toBool());
        QCOMPARE(search->property("text").toString(), QString("ex"));
        // Cancel holds the default focus, so Return keeps the item.
        QTRY_VERIFY(deleteCancel->hasActiveFocus());
        QTest::keyClick(window, Qt::Key_Return);
        QTRY_VERIFY(!deleteDialog->property("visible").toBool());
        QCOMPARE(backend.totalItemCount(), 2);

        // Escape in the search field still clears the search.
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_COMPARE(backend.searchQuery(), QString());

        // 2. New item: secrets masked, Generate fills a password, Return in a field
        //    submits only once the form is valid, Escape cancels.
        auto *addDialog = window->findChild<QObject *>("addDialog");
        auto *addTitle = addDialog->findChild<QQuickItem *>("addTitleField");
        auto *addPassword = addDialog->findChild<QQuickItem *>("addPasswordField");
        auto *addTotp = addDialog->findChild<QQuickItem *>("addTotpField");
        auto *generate = addDialog->findChild<QQuickItem *>("addGeneratePasswordButton");
        QVERIFY(addTitle && addPassword && addTotp && generate);

        QTest::keyClick(window, Qt::Key_N, Qt::ControlModifier);
        QTRY_VERIFY(addDialog->property("opened").toBool());
        QTRY_VERIFY(addTitle->hasActiveFocus());
        QCOMPARE(addPassword->property("echoMode").toInt(), kEchoPassword);
        QCOMPARE(addTotp->property("echoMode").toInt(), kEchoPassword);

        QTest::keyClick(window, Qt::Key_Return);
        QTest::qWait(50);
        QVERIFY(addDialog->property("opened").toBool());

        typeText(window, "Discard me");
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!addDialog->property("visible").toBool());
        QCOMPARE(backend.totalItemCount(), 2);

        QTest::keyClick(window, Qt::Key_N, Qt::ControlModifier);
        QTRY_VERIFY(addDialog->property("opened").toBool());
        QTRY_VERIFY(addTitle->hasActiveFocus());
        QCOMPARE(addTitle->property("text").toString(), QString());
        QMetaObject::invokeMethod(generate, "clicked");
        const QString generated = addPassword->property("text").toString();
        QCOMPARE(generated.size(), PasswordGenerator::kDefaultLength);
        typeText(window, "Typed Item");
        QTest::keyClick(window, Qt::Key_Return);
        QTRY_VERIFY(!addDialog->property("visible").toBool());
        QTRY_VERIFY(backend.detailReady() && backend.detailTitle() == "Typed Item");
        QCOMPARE(backend.detailPasswords(), QStringList{generated});

        // 3. A revealed password stays on one line at the narrowest window.
        QTest::keyClick(window, Qt::Key_R, Qt::ControlModifier);
        auto *passwordLabel = item(window->contentItem(), "detailPasswordValue");
        QVERIFY(passwordLabel);
        QTRY_COMPARE(passwordLabel->property("text").toString(), generated);
        QCOMPARE(passwordLabel->property("wrapMode").toInt(), kTextNoWrap);
        QCOMPARE(passwordLabel->property("lineCount").toInt(), 1);

        // 4. Edit shows the add form, filled in; Return in a field saves, renaming the item.
        backend.selectItem("Example Mail");
        QTRY_VERIFY(backend.detailReady() && backend.detailTitle() == "Example Mail");
        auto *editDialog = window->findChild<QObject *>("editDialog");
        auto *editTitle = editDialog->findChild<QQuickItem *>("editTitleField");
        auto *editUser = editDialog->findChild<QQuickItem *>("editUsernameField");
        auto *editPassword = editDialog->findChild<QQuickItem *>("editPasswordField");
        auto *editTotp = editDialog->findChild<QQuickItem *>("editTotpField");
        auto *editUrl = editDialog->findChild<QQuickItem *>("editUrlField");
        QVERIFY(editTitle && editUser && editPassword && editTotp && editUrl);
        QVERIFY(!editDialog->findChild<QQuickItem *>("editFieldInput_totp"));
        QVERIFY(!editDialog->findChild<QQuickItem *>("editFieldInput_username"));

        QTest::keyClick(window, Qt::Key_E, Qt::ControlModifier);
        QTRY_VERIFY(editDialog->property("opened").toBool());
        QTRY_VERIFY(editTitle->hasActiveFocus());
        QCOMPARE(editTitle->property("text").toString(), QString("Example Mail"));
        QCOMPARE(editUser->property("text").toString(), QString("user@example.com"));
        QCOMPARE(editPassword->property("text").toString(), QString("pw-alpha-1"));
        QCOMPARE(editPassword->property("echoMode").toInt(), kEchoPassword);
        QCOMPARE(editTotp->property("text").toString(), QString("JBSWY3DPEHPK3PXP"));
        QCOMPARE(editTotp->property("echoMode").toInt(), kEchoPassword);
        QCOMPARE(editUrl->property("text").toString(), QString("https://mail.example.com"));

        editTitle->setProperty("text", "Mail Renamed");
        QTest::keyClick(window, Qt::Key_Return);
        QTRY_VERIFY(!editDialog->property("visible").toBool());
        QTRY_VERIFY(backend.detailReady() && backend.detailTitle() == "Mail Renamed");
        QCOMPARE(backend.detailPasswords(), QStringList{"pw-alpha-1"});
        QCOMPARE(backend.detailUsername(), QString("user@example.com"));

        // Escape cancels an edit without saving.
        QTest::keyClick(window, Qt::Key_E, Qt::ControlModifier);
        QTRY_VERIFY(editDialog->property("opened").toBool());
        editTitle->setProperty("text", "Never Saved");
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!editDialog->property("visible").toBool());
        QTest::qWait(50);
        QCOMPARE(backend.detailTitle(), QString("Mail Renamed"));

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }
};

QTEST_MAIN(VaultTests)
#include "vaultui_tests.moc"
