#include <QDir>
#include <QImage>
#include <QProcess>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QTemporaryDir>
#include <QtTest>

#include <memory>

#include "backend.h"
#include "cli_test_env.h"
#include "processvaultclient.h"
#include "secretclipboard.h"
#include "theme.h"
#include "translator.h"

namespace {

QQuickItem *findItem(QQuickItem *from, const QString &name) {
    if (!from)
        return nullptr;
    for (auto *child : from->childItems()) {
        if (child->objectName() == name)
            return child;
        if (auto *found = findItem(child, name))
            return found;
    }
    return nullptr;
}

void typeText(QWindow *window, const QString &text) {
    for (const QChar ch : text)
        QTest::keyClick(window, ch.toLatin1());
}

class InMemoryClipboardAdapter : public ClipboardAdapter {
public:
    struct State {
        QString text;
        QString lastMime;
        QByteArray lastMimeValue;
        int clearCount = 0;
    };

    explicit InMemoryClipboardAdapter(std::shared_ptr<State> state) : m_state(std::move(state)) {}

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

} // namespace

// Test-only offscreen UI capture against the real vault CLI. Registered by
// CMake only when VAULT_BIN and VAULTUI_CAPTURE_DIR are set. Drives Main.qml
// against an isolated temporary vault containing three fake logins and writes
// numbered PNG frames into VAULTUI_CAPTURE_DIR.
class VaultCaptureTest : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QQuickStyle::setStyle("Material"); }

    void captureRealCliWalkthrough() {
        const QString bin = qEnvironmentVariable("VAULT_BIN");
        const QString captureDir = qEnvironmentVariable("VAULTUI_CAPTURE_DIR");
        QVERIFY2(!bin.isEmpty(), "VAULT_BIN must be set for vaultui_capture_test");
        QVERIFY2(!captureDir.isEmpty(), "VAULTUI_CAPTURE_DIR must be set for vaultui_capture_test");

        QDir outDir(captureDir);
        QVERIFY(outDir.mkpath("."));
        for (const QString &existing : outDir.entryList({"frame_*.png"}, QDir::Files))
            QVERIFY(outDir.remove(existing));

        QTemporaryDir sandbox;
        QVERIFY(sandbox.isValid());
        ScopedIsolatedEnv isolated(sandbox.path());
        QVERIFY(isolated.isReady());

        const QByteArray passphrase("throwaway-capture-passphrase");
        const QString vaultName = "demo-vault";

        // Initialize a throwaway vault under the isolated sandbox.
        QProcess initProc;
        initProc.setProcessEnvironment(isolated.processEnvironment());
        initProc.start(bin, {"--json", "--passphrase-stdin", "--vault", vaultName, "init"});
        QVERIFY(initProc.waitForStarted(5000));
        initProc.write(passphrase + "\n");
        initProc.closeWriteChannel();
        QVERIFY(initProc.waitForFinished(30000));
        QCOMPARE(initProc.exitCode(), 0);

        auto *client = new ProcessVaultClient(bin, isolated.vaultHome(), {}, this);

        struct FakeLogin {
            QString title;
            QList<QPair<QString, QString>> fields;
            QByteArray password;
        };
        const QList<FakeLogin> fakeLogins = {
            {"Example Cloud",
             {{"username", "cloud@example.test"},
              {"url", "https://cloud.example.test"},
              {"totp", "JBSWY3DPEHPK3PXP"},
              {"notes", "Staging sandbox account"}},
             "example-cloud-pw-9421"},
            {"Sample Forge",
             {{"username", "dev@sample.test"},
              {"url", "https://forge.sample.test"},
              {"totp", "GEZDGNBVGY3TQOJQ"},
              {"notes", "Demo git repository login"}},
             "sample-forge-pw-7183"},
            {"Test Bank",
             {{"username", "demo@testbank.invalid"},
              {"url", "https://testbank.invalid"},
              {"notes", "Throwaway test account"}},
             "test-bank-pw-3509"},
        };

        for (const FakeLogin &login : fakeLogins) {
            bool added = false;
            VaultVoidResult res;
            client->addItem(vaultName, passphrase, login.title, "login", login.fields, login.password,
                            [&](VaultVoidResult r) {
                                res = std::move(r);
                                added = true;
                            });
            QTRY_VERIFY_WITH_TIMEOUT(added, 15000);
            QVERIFY2(res.ok, qPrintable(res.error));
        }

        Translator translator(sandbox.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(sandbox.path() + "/theme");

        auto clipState = std::make_shared<InMemoryClipboardAdapter::State>();
        auto *clipboard = new SecretClipboard(std::make_unique<InMemoryClipboardAdapter>(clipState), 600, this);
        Backend backend(client, clipboard);

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &err : errors)
                warnings << err.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());

        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst());
        QVERIFY(window);
        window->resize(960, 680);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        int frameNumber = 0;
        auto grab = [&](const char *label) {
            QTest::qWait(120);
            const QImage image = window->grabWindow();
            QVERIFY2(!image.isNull(), label);
            const QString file = outDir.filePath(QString("frame_%1.png").arg(++frameNumber, 3, 10, QLatin1Char('0')));
            QVERIFY2(image.save(file), qPrintable(QString("Failed saving %1 (%2)").arg(file, label)));
        };

        backend.loadVaults();
        QTRY_COMPARE_WITH_TIMEOUT(backend.vaults(), QStringList{vaultName}, 15000);
        QCOMPARE(backend.selectedVault(), vaultName);

        // 1. Locked screen ready for passphrase.
        grab("locked");

        // 2. Typing the throwaway passphrase into the real TextField.
        auto *passField = findItem(window->contentItem(), "passphraseField");
        QVERIFY(passField);
        passField->forceActiveFocus();
        typeText(window, QString::fromUtf8(passphrase));
        grab("passphrase-typed");

        // 3. Submit unlock via Return and wait for real CLI list + initial detail.
        QTest::keyClick(window, Qt::Key_Return);
        QTRY_VERIFY_WITH_TIMEOUT(backend.unlocked(), 15000);
        QTRY_COMPARE_WITH_TIMEOUT(backend.totalItemCount(), 3, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(backend.detailReady(), 15000);
        grab("unlocked-all-three");

        // 4. Type-to-search (partial query, then full query).
        auto *searchField = findItem(window->contentItem(), "searchField");
        QVERIFY(searchField);
        searchField->forceActiveFocus();
        typeText(window, "Sam");
        QTRY_COMPARE_WITH_TIMEOUT(backend.filteredItems().size(), 1, 15000);
        grab("search-partial");

        typeText(window, "ple");
        QTRY_COMPARE_WITH_TIMEOUT(backend.filteredItems().size(), 1, 15000);

        // 5. Open detail for Sample Forge (password masked, real TOTP loaded).
        QTRY_VERIFY_WITH_TIMEOUT(backend.detailReady(), 15000);
        QCOMPARE(backend.detailTitle(), QString("Sample Forge"));
        auto *pwLabel = findItem(window->contentItem(), "detailPasswordValue");
        QVERIFY(pwLabel);
        QCOMPARE(pwLabel->property("text").toString(), QString("••••••••••"));
        grab("detail-open-masked");

        // 6. Reveal password with Ctrl+R.
        QTest::keyClick(window, Qt::Key_R, Qt::ControlModifier);
        QTRY_COMPARE(pwLabel->property("text").toString(), QString("sample-forge-pw-7183"));
        grab("password-revealed");

        // 7. Copy password with Ctrl+P.
        QTest::keyClick(window, Qt::Key_P, Qt::ControlModifier);
        QTRY_COMPARE(clipState->text, QString("sample-forge-pw-7183"));
        QCOMPARE(clipState->lastMime, QString("x-kde-passwordManagerHint"));
        QVERIFY(backend.clipboardPending());
        grab("password-copied");

        // 8. In-between frame while clipboard auto-clear countdown is pending.
        QTest::qWait(150);
        if (backend.clipboardPending())
            grab("clipboard-pending");

        // 9. Wait for automatic clipboard clearing.
        QTRY_VERIFY_WITH_TIMEOUT(!backend.clipboardPending(), 5000);
        QVERIFY(clipState->text.isEmpty());
        QCOMPARE(clipState->clearCount, 1);
        grab("clipboard-cleared");

        // 10. Clear search with Escape and open another fake login before locking.
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_COMPARE_WITH_TIMEOUT(backend.filteredItems().size(), 3, 15000);
        backend.selectItem("Test Bank");
        QTRY_VERIFY_WITH_TIMEOUT(backend.detailReady() && backend.detailTitle() == "Test Bank", 15000);
        grab("detail-test-bank");

        // 11. Ctrl+L locks the vault and wipes secrets.
        QTest::keyClick(window, Qt::Key_L, Qt::ControlModifier);
        QTRY_VERIFY(!backend.unlocked());
        QVERIFY(!backend.hasCachedPassphrase());
        QVERIFY(!backend.hasCachedDetailSecrets());
        grab("locked-after-ctrl-l");

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }
};

QTEST_MAIN(VaultCaptureTest)
#include "vaultui_capture_test.moc"
