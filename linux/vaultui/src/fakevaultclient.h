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
    void removeVault(const QString &name);
    void seedItem(const QString &vault, const VaultItemDetail &detail);
    void updateItemField(const QString &vault, const QString &title, const QString &key, const QString &value);
    void setListVaultsError(const QString &error) { m_listVaultsError = error; }
    void setTotpOverride(const QString &vault, const QString &title, const TotpInfo &otp);
    void setTotpError(const QString &error) { m_totpError = error; }
    void setAddError(const QString &error) { m_addError = error; }
    void setEditError(const QString &error) { m_editError = error; }
    void setDelayMs(int ms) { m_delayMs = ms; }
    int getItemCallCount() const { return m_getItemCallCount; }
    int getTotpCallCount() const { return m_getTotpCallCount; }
    void resetCallCounts() {
        m_getItemCallCount = 0;
        m_getTotpCallCount = 0;
    }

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
        quint64 recordId = 0;
        QByteArray passphrase;
        QList<VaultItemDetail> items;
    };

    bool checkAuth(const QString &vault, const QByteArray &passphrase, QString *resolvedVault,
                   quint64 *recordId, QString *error) const;
    void dispatch(std::function<void()> fn);

    QStringList m_vaultOrder;
    QHash<QString, VaultRecord> m_vaults;
    QString m_listVaultsError;
    QString m_totpError;
    QString m_addError;
    QString m_editError;
    quint64 m_nextRecordId = 0;
    int m_nextId = 1;
    int m_delayMs = 0;
    int m_getItemCallCount = 0;
    int m_getTotpCallCount = 0;
};
