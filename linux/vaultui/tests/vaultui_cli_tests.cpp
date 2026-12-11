#include <QProcess>
#include <QTemporaryDir>
#include <QtTest>

#include "cli_test_env.h"
#include "processvaultclient.h"

// Real-CLI integration test. Only built and registered by CMake when VAULT_BIN
// is supplied at configure time. Uses an isolated temporary HOME/XDG/VAULT_HOME
// and a throwaway passphrase; never reads ~/.config/vault.
class VaultCliTests : public QObject {
    Q_OBJECT

private slots:
    void roundTripAgainstRealCli() {
        const QString bin = qEnvironmentVariable("VAULT_BIN");
        QVERIFY2(!bin.isEmpty(), "VAULT_BIN must be set for vaultui_cli_tests");

        QTemporaryDir sandbox;
        QVERIFY(sandbox.isValid());
        ScopedIsolatedEnv isolated(sandbox.path());
        QVERIFY(isolated.isReady());

        const QByteArray passphrase("throwaway-integration-passphrase");
        const QString vaultName = "testvault";

        // Initialize a fresh throwaway vault under the isolated temp VAULT_HOME.
        QProcess initProc;
        initProc.setProcessEnvironment(isolated.processEnvironment());
        initProc.start(bin, {"--json", "--passphrase-stdin", "--vault", vaultName, "init"});
        QVERIFY(initProc.waitForStarted(5000));
        initProc.write(passphrase + "\n");
        initProc.closeWriteChannel();
        QVERIFY(initProc.waitForFinished(30000));
        QCOMPARE(initProc.exitCode(), 0);

        ProcessVaultClient client(bin, isolated.vaultHome());

        // vaults
        bool done = false;
        VaultResult<QStringList> vaultsRes;
        client.listVaults([&](VaultResult<QStringList> r) {
            vaultsRes = std::move(r);
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY2(vaultsRes.ok, qPrintable(vaultsRes.error));
        QVERIFY(vaultsRes.value.contains(vaultName));

        // wrong passphrase fails
        done = false;
        VaultResult<QList<VaultItemSummary>> badRes;
        client.listItems(vaultName, QByteArray("wrong-pass"), [&](VaultResult<QList<VaultItemSummary>> r) {
            badRes = std::move(r);
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY(!badRes.ok);

        // add item with fields, TOTP secret, and password over stdin
        done = false;
        VaultVoidResult addRes;
        client.addItem(vaultName, passphrase, "Sample Login", "login",
                       {{"username", "user@example.com"}, {"totp", "JBSWY3DPEHPK3PXP"}},
                       QByteArray("sample-secret-pw"),
                       [&](VaultVoidResult r) {
                           addRes = std::move(r);
                           done = true;
                       });
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY2(addRes.ok, qPrintable(addRes.error));

        // list items
        done = false;
        VaultResult<QList<VaultItemSummary>> listRes;
        client.listItems(vaultName, passphrase, [&](VaultResult<QList<VaultItemSummary>> r) {
            listRes = std::move(r);
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY2(listRes.ok, qPrintable(listRes.error));
        QCOMPARE(listRes.value.size(), 1);
        QCOMPARE(listRes.value.first().title, QString("Sample Login"));

        // get item
        done = false;
        VaultResult<VaultItemDetail> getRes;
        client.getItem(vaultName, passphrase, "Sample Login", [&](VaultResult<VaultItemDetail> r) {
            getRes = std::move(r);
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY2(getRes.ok, qPrintable(getRes.error));
        QCOMPARE(getRes.value.fields.value("username"), QString("user@example.com"));
        QCOMPARE(getRes.value.passwords, QStringList{"sample-secret-pw"});
        QVERIFY(getRes.value.otp.valid);

        // totp
        done = false;
        VaultResult<TotpInfo> totpRes;
        client.getTotp(vaultName, passphrase, "Sample Login", [&](VaultResult<TotpInfo> r) {
            totpRes = std::move(r);
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY2(totpRes.ok, qPrintable(totpRes.error));
        QCOMPARE(totpRes.value.code.size(), 6);

        // edit item (including ordinary __custom__ field)
        done = false;
        VaultVoidResult editRes;
        client.editItem(vaultName, passphrase, "Sample Login", "login",
                        {{"username", "updated@example.com"}, {"__custom__", "ordinary-field"}},
                        [&](VaultVoidResult r) {
                            editRes = std::move(r);
                            done = true;
                        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY2(editRes.ok, qPrintable(editRes.error));

        // read back edited item to verify persistence
        done = false;
        VaultResult<VaultItemDetail> afterEditRes;
        client.getItem(vaultName, passphrase, "Sample Login", [&](VaultResult<VaultItemDetail> r) {
            afterEditRes = std::move(r);
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY2(afterEditRes.ok, qPrintable(afterEditRes.error));
        QCOMPARE(afterEditRes.value.fields.value("username"), QString("updated@example.com"));
        QCOMPARE(afterEditRes.value.fields.value("__custom__"), QString("ordinary-field"));

        // remove item
        done = false;
        VaultVoidResult rmRes;
        client.removeItem(vaultName, passphrase, "Sample Login", [&](VaultVoidResult r) {
            rmRes = std::move(r);
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY2(rmRes.ok, qPrintable(rmRes.error));

        // list items again to verify removal persisted
        done = false;
        VaultResult<QList<VaultItemSummary>> afterRmRes;
        client.listItems(vaultName, passphrase, [&](VaultResult<QList<VaultItemSummary>> r) {
            afterRmRes = std::move(r);
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY2(afterRmRes.ok, qPrintable(afterRmRes.error));
        QVERIFY(afterRmRes.value.isEmpty());
    }
};

QTEST_MAIN(VaultCliTests)
#include "vaultui_cli_tests.moc"
