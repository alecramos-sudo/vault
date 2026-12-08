#pragma once

#include "vaultclient.h"

#include <QHash>

// In-memory VaultClient for unit tests, window tests, and offscreen visual
// checks. Never touches disk or spawns a subprocess.
class FakeVaultClient : public VaultClient {
    Q_OBJECT

public:
    explicit FakeVaultClient(QObject *parent = nullptr);

    void addVault(const QString &name, const QByteArray &passphrase);
    void seedItem(const QString &vault, const VaultItemDetail &detail);
    void setListVaultsError(const QString &error) { m_listVaultsError = error; }
    void setTotpOverride(const QString &vault, const QString &title, const TotpInfo &otp);
    void setDelayMs(int ms) { m_delayMs = ms; }

    // Populates a self-contained demo vault with made-up credentials for look checks.
    static FakeVaultClient *createDemo(QObject *parent = nullptr);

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
    struct VaultRecord {
        QByteArray passphrase;
        QList<VaultItemDetail> items;
    };

    bool checkAuth(const QString &vault, const QByteArray &passphrase, QString *error) const;
    void dispatch(std::function<void()> fn);

    QStringList m_vaultOrder;
    QHash<QString, VaultRecord> m_vaults;
    QString m_listVaultsError;
    int m_nextId = 1;
    int m_delayMs = 0;
};
