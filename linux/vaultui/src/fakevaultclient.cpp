#include "fakevaultclient.h"
#include "securebuffer.h"

#include <QTimer>

FakeVaultClient::FakeVaultClient(QObject *parent) : VaultClient(parent) {}

void FakeVaultClient::addVault(const QString &name, const QByteArray &passphrase) {
    if (!m_vaults.contains(name))
        m_vaultOrder << name;
    m_vaults[name].passphrase = passphrase;
}

void FakeVaultClient::seedItem(const QString &vault, const VaultItemDetail &detail) {
    auto &record = m_vaults[vault];
    VaultItemDetail copy = detail;
    if (copy.itemId.isEmpty())
        copy.itemId = QString("item-%1").arg(m_nextId++);
    if (copy.itemType.isEmpty())
        copy.itemType = "login";
    copy.fields.insert("title", copy.title);
    record.items.append(std::move(copy));
}

void FakeVaultClient::setTotpOverride(const QString &vault, const QString &title, const TotpInfo &otp) {
    auto it = m_vaults.find(vault);
    if (it == m_vaults.end())
        return;
    for (VaultItemDetail &item : it->items) {
        if (item.title == title) {
            item.otp = otp;
            return;
        }
    }
}

FakeVaultClient *FakeVaultClient::createDemo(QObject *parent) {
    auto *client = new FakeVaultClient(parent);
    client->addVault("personal", "demo-passphrase");
    client->addVault("work", "work-passphrase");

    VaultItemDetail mail;
    mail.title = "Example Mail";
    mail.itemType = "login";
    mail.fields = {
        {"username", "user@example.com"},
        {"url", "https://mail.example.com"},
        {"totp", "JBSWY3DPEHPK3PXP"},
        {"notes", "Primary mailbox account"},
    };
    mail.passwords = {"c0rrect-h0rse-battery"};
    mail.otp = {true, "482910", 24, 30, 6, "SHA1"};
    client->seedItem("personal", mail);

    VaultItemDetail git;
    git.title = "Code Forge";
    git.itemType = "login";
    git.fields = {
        {"username", "dev-account"},
        {"url", "https://git.example.org"},
        {"totp", "NB2W45DFOIZA"},
    };
    git.passwords = {"s3cure-f0rge-key"};
    git.otp = {true, "739204", 19, 30, 6, "SHA1"};
    client->seedItem("personal", git);

    VaultItemDetail wifi;
    wifi.title = "Studio Wi-Fi";
    wifi.itemType = "note";
    wifi.fields = {
        {"ssid", "Studio-Guest"},
        {"notes", "Guest network passphrase rotates monthly"},
    };
    wifi.passwords = {"autumn-river-42"};
    client->seedItem("personal", wifi);

    VaultItemDetail backup;
    backup.title = "Recovery Codes";
    backup.itemType = "note";
    backup.fields = {
        {"notes", "Stored in offline paper archive"},
    };
    client->seedItem("personal", backup);

    return client;
}

bool FakeVaultClient::checkAuth(const QString &vault, const QByteArray &passphrase, QString *error) const {
    const QString target = vault.isEmpty() && !m_vaultOrder.isEmpty() ? m_vaultOrder.first() : vault;
    const auto it = m_vaults.constFind(target);
    if (it == m_vaults.constEnd()) {
        *error = "vault is not initialized";
        return false;
    }
    if (passphrase.isEmpty() || it->passphrase != passphrase) {
        *error = "wrong passphrase";
        return false;
    }
    return true;
}

void FakeVaultClient::dispatch(std::function<void()> fn) {
    QTimer::singleShot(m_delayMs, this, std::move(fn));
}

void FakeVaultClient::listVaults(std::function<void(VaultResult<QStringList>)> callback) {
    dispatch([this, cb = std::move(callback)]() {
        VaultResult<QStringList> result;
        if (!m_listVaultsError.isEmpty()) {
            result.error = m_listVaultsError;
            cb(std::move(result));
            return;
        }
        result.ok = true;
        result.value = m_vaultOrder;
        cb(std::move(result));
    });
}

void FakeVaultClient::listItems(const QString &vault, QByteArray passphrase,
                                std::function<void(VaultResult<QList<VaultItemSummary>>)> callback) {
    QString err;
    const bool authed = checkAuth(vault, passphrase, &err);
    SecureBuffer::wipe(passphrase);

    dispatch([this, vault, authed, err, cb = std::move(callback)]() {
        VaultResult<QList<VaultItemSummary>> result;
        if (!authed) {
            result.error = err;
            cb(std::move(result));
            return;
        }
        const QString target = vault.isEmpty() && !m_vaultOrder.isEmpty() ? m_vaultOrder.first() : vault;
        for (const VaultItemDetail &item : m_vaults.value(target).items)
            result.value.append({item.itemId, item.title, item.itemType});
        result.ok = true;
        cb(std::move(result));
    });
}

void FakeVaultClient::getItem(const QString &vault, QByteArray passphrase, const QString &title,
                              std::function<void(VaultResult<VaultItemDetail>)> callback) {
    QString err;
    const bool authed = checkAuth(vault, passphrase, &err);
    SecureBuffer::wipe(passphrase);

    dispatch([this, vault, title, authed, err, cb = std::move(callback)]() {
        VaultResult<VaultItemDetail> result;
        if (!authed) {
            result.error = err;
            cb(std::move(result));
            return;
        }
        const QString target = vault.isEmpty() && !m_vaultOrder.isEmpty() ? m_vaultOrder.first() : vault;
        for (const VaultItemDetail &item : m_vaults.value(target).items) {
            if (item.title == title) {
                result.ok = true;
                result.value = item;
                cb(std::move(result));
                return;
            }
        }
        result.error = QString("no such item: %1").arg(title);
        cb(std::move(result));
    });
}

void FakeVaultClient::getTotp(const QString &vault, QByteArray passphrase, const QString &title,
                              std::function<void(VaultResult<TotpInfo>)> callback) {
    QString err;
    const bool authed = checkAuth(vault, passphrase, &err);
    SecureBuffer::wipe(passphrase);

    dispatch([this, vault, title, authed, err, cb = std::move(callback)]() {
        VaultResult<TotpInfo> result;
        if (!authed) {
            result.error = err;
            cb(std::move(result));
            return;
        }
        const QString target = vault.isEmpty() && !m_vaultOrder.isEmpty() ? m_vaultOrder.first() : vault;
        for (const VaultItemDetail &item : m_vaults.value(target).items) {
            if (item.title == title) {
                if (item.otp.valid) {
                    result.ok = true;
                    result.value = item.otp;
                } else {
                    result.error = "item has no totp field";
                }
                cb(std::move(result));
                return;
            }
        }
        result.error = QString("no such item: %1").arg(title);
        cb(std::move(result));
    });
}

void FakeVaultClient::addItem(const QString &vault, QByteArray passphrase, const QString &title,
                              const QString &itemType, const QList<QPair<QString, QString>> &fields,
                              QByteArray password, std::function<void(VaultVoidResult)> callback) {
    QString err;
    const bool authed = checkAuth(vault, passphrase, &err);
    SecureBuffer::wipe(passphrase);

    QString passwordText = QString::fromUtf8(password);
    SecureBuffer::wipe(password);

    dispatch([this, vault, title, itemType, fields, passwordText = std::move(passwordText), authed, err,
              cb = std::move(callback)]() mutable {
        if (!authed) {
            SecureBuffer::wipe(passwordText);
            cb({false, err});
            return;
        }
        const QString target = vault.isEmpty() && !m_vaultOrder.isEmpty() ? m_vaultOrder.first() : vault;
        VaultItemDetail item;
        item.itemId = QString("item-%1").arg(m_nextId++);
        item.title = title;
        item.itemType = itemType.isEmpty() ? "login" : itemType;
        item.fields.insert("title", title);
        for (const auto &entry : fields)
            item.fields.insert(entry.first, entry.second);
        if (!passwordText.isEmpty())
            item.passwords << passwordText;
        if (item.fields.contains("totp") && !item.fields.value("totp").isEmpty())
            item.otp = {true, "654321", 30, 30, 6, "SHA1"};
        SecureBuffer::wipe(passwordText);

        m_vaults[target].items.append(std::move(item));
        cb({true, {}});
    });
}

void FakeVaultClient::editItem(const QString &vault, QByteArray passphrase, const QString &title,
                               const QString &itemType, const QList<QPair<QString, QString>> &fields,
                               std::function<void(VaultVoidResult)> callback) {
    QString err;
    const bool authed = checkAuth(vault, passphrase, &err);
    SecureBuffer::wipe(passphrase);

    dispatch([this, vault, title, itemType, fields, authed, err, cb = std::move(callback)]() {
        if (!authed) {
            cb({false, err});
            return;
        }
        const QString target = vault.isEmpty() && !m_vaultOrder.isEmpty() ? m_vaultOrder.first() : vault;
        for (VaultItemDetail &item : m_vaults[target].items) {
            if (item.title == title) {
                if (!itemType.isEmpty())
                    item.itemType = itemType;
                for (const auto &entry : fields) {
                    if (entry.first == "password") {
                        item.passwords = entry.second.isEmpty() ? QStringList{} : QStringList{entry.second};
                    } else {
                        item.fields.insert(entry.first, entry.second);
                    }
                }
                if (item.fields.contains("totp") && !item.fields.value("totp").isEmpty()) {
                    if (!item.otp.valid)
                        item.otp = {true, "654321", 30, 30, 6, "SHA1"};
                }
                cb({true, {}});
                return;
            }
        }
        cb({false, QString("no such item: %1").arg(title)});
    });
}

void FakeVaultClient::removeItem(const QString &vault, QByteArray passphrase, const QString &title,
                                 std::function<void(VaultVoidResult)> callback) {
    QString err;
    const bool authed = checkAuth(vault, passphrase, &err);
    SecureBuffer::wipe(passphrase);

    dispatch([this, vault, title, authed, err, cb = std::move(callback)]() {
        if (!authed) {
            cb({false, err});
            return;
        }
        const QString target = vault.isEmpty() && !m_vaultOrder.isEmpty() ? m_vaultOrder.first() : vault;
        auto &items = m_vaults[target].items;
        for (qsizetype i = 0; i < items.size(); ++i) {
            if (items[i].title == title) {
                items.removeAt(i);
                cb({true, {}});
                return;
            }
        }
        cb({false, QString("no such item: %1").arg(title)});
    });
}
