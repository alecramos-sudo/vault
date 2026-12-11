#pragma once

#include "vaultclient.h"

#include <QJsonObject>

// Runs the repo's Swift `vault` CLI asynchronously over QProcess with `--json`.
// Passphrases, field values, and item passwords travel exclusively over stdin
// (`--passphrase-stdin`, `--field-stdin`, `--password`), never in argv or the
// child environment.
class ProcessVaultClient : public VaultClient {
    Q_OBJECT

public:
    explicit ProcessVaultClient(const QString &binaryPath = {}, const QString &vaultHome = {},
                                const QString &dbPath = {}, QObject *parent = nullptr);

    QString resolveBinary() const;

    void listVaults(std::function<void(VaultResult<QStringList>)> callback) override;

    void listItems(const QString &vault, QByteArray passphrase,
                   std::function<void(VaultResult<QList<VaultItemSummary>>)> callback) override;

    void getItem(const QString &vault, QByteArray passphrase, const QString &title,
                 std::function<void(VaultResult<VaultItemDetail>)> callback) override;

    void getTotp(const QString &vault, QByteArray passphrase, const QString &title,
                 std::function<void(VaultResult<TotpInfo>)> callback) override;

    void addItem(const QString &vault, QByteArray passphrase, const QString &title,
                 const QString &itemType, const QList<QPair<QString, QString>> &fields,
                 QByteArray password, std::function<void(VaultVoidResult)> callback) override;

    void editItem(const QString &vault, QByteArray passphrase, const QString &title,
                  const QString &itemType, const QList<QPair<QString, QString>> &fields,
                  std::function<void(VaultVoidResult)> callback) override;

    void removeItem(const QString &vault, QByteArray passphrase, const QString &title,
                    std::function<void(VaultVoidResult)> callback) override;

private:
    struct CommandOutcome {
        bool ok = false;
        QJsonObject object;
        QString error;
    };

    void runCommand(const QString &vault, bool includeVaultSelector, bool usesStdinSecrets,
                    const QStringList &subArgs, QByteArray stdinPayload, bool holdEventLoop,
                    std::function<void(CommandOutcome)> callback);

    static bool containsLineBreak(const QByteArray &data);
    static bool containsLineBreak(const QString &text);
    static TotpInfo parseOtp(const QJsonObject &obj, qint64 fetchedAtMs);

    QString m_binaryPath;
    QString m_vaultHome;
    QString m_dbPath;
};
