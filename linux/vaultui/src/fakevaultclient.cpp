#include "fakevaultclient.h"
#include "securebuffer.h"

#include <QTimer>
#include <algorithm>

FakeVaultClient::FakeVaultClient(QObject *parent) : VaultClient(parent) {}

void FakeVaultClient::addVault(const QString &name, const QByteArray &passphrase) {
    const auto it = m_vaults.find(name);
    if (it == m_vaults.end()) {
        m_vaultOrder << name;
        VaultRecord rec;
        rec.recordId = ++m_nextRecordId;
        rec.passphrase = passphrase;
        m_vaults.insert(name, std::move(rec));
        return;
    }
    if (!m_vaultOrder.contains(name))
        m_vaultOrder << name;
    if (it->recordId == 0 || it->passphrase != passphrase) {
        it->recordId = ++m_nextRecordId;
        it->passphrase = passphrase;
    }
}

void FakeVaultClient::removeVault(const QString &name) {
    m_vaults.remove(name);
    m_vaultOrder.removeAll(name);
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

void FakeVaultClient::updateItemField(const QString &vault, const QString &title, const QString &key,
                                      const QString &value) {
    auto it = m_vaults.find(vault);
    if (it == m_vaults.end())
        return;
    for (VaultItemDetail &item : it->items) {
        if (item.title == title) {
            item.fields.insert(key, value);
            return;
        }
    }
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

bool FakeVaultClient::checkAuth(const QString &vault, const QByteArray &passphrase, QString *resolvedVault,
                                quint64 *recordId, QString *error) const {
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
    if (resolvedVault)
        *resolvedVault = target;
    if (recordId)
        *recordId = it->recordId;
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
    QString target;
    quint64 authRecordId = 0;
    QString err;
    const bool authed = checkAuth(vault, passphrase, &target, &authRecordId, &err);
    SecureBuffer::wipe(passphrase);

    dispatch([this, target, authRecordId, authed, err, cb = std::move(callback)]() {
        VaultResult<QList<VaultItemSummary>> result;
        if (!authed) {
            result.error = err;
            cb(std::move(result));
            return;
        }
        const auto it = m_vaults.constFind(target);
        if (it == m_vaults.constEnd() || it->recordId != authRecordId) {
            result.error = "vault is not initialized";
            cb(std::move(result));
            return;
        }
        for (const VaultItemDetail &item : it->items)
            result.value.append({item.itemId, item.title, item.itemType});
        result.ok = true;
        cb(std::move(result));
    });
}

void FakeVaultClient::getItem(const QString &vault, QByteArray passphrase, const QString &title,
                              std::function<void(VaultResult<VaultItemDetail>)> callback) {
    ++m_getItemCallCount;
    QString target;
    quint64 authRecordId = 0;
    QString err;
    const bool authed = checkAuth(vault, passphrase, &target, &authRecordId, &err);
    SecureBuffer::wipe(passphrase);
    const qint64 startedAtMs = VaultClock::monotonicNowMs();

    dispatch([this, target, authRecordId, title, authed, err, startedAtMs, cb = std::move(callback)]() {
        VaultResult<VaultItemDetail> result;
        if (!authed) {
            result.error = err;
            cb(std::move(result));
            return;
        }
        const auto it = m_vaults.constFind(target);
        if (it == m_vaults.constEnd() || it->recordId != authRecordId) {
            result.error = "vault is not initialized";
            cb(std::move(result));
            return;
        }
        for (const VaultItemDetail &item : it->items) {
            if (item.title == title) {
                result.ok = true;
                result.value = item;
                if (result.value.otp.valid && result.value.otp.fetchedAtMs == 0)
                    result.value.otp.fetchedAtMs = startedAtMs;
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
    ++m_getTotpCallCount;
    QString target;
    quint64 authRecordId = 0;
    QString err;
    const bool authed = checkAuth(vault, passphrase, &target, &authRecordId, &err);
    SecureBuffer::wipe(passphrase);
    const qint64 startedAtMs = VaultClock::monotonicNowMs();

    dispatch([this, target, authRecordId, title, authed, err, startedAtMs, cb = std::move(callback)]() {
        VaultResult<TotpInfo> result;
        if (!authed) {
            result.error = err;
            cb(std::move(result));
            return;
        }
        if (!m_totpError.isEmpty()) {
            result.error = m_totpError;
            cb(std::move(result));
            return;
        }
        const auto it = m_vaults.constFind(target);
        if (it == m_vaults.constEnd() || it->recordId != authRecordId) {
            result.error = "vault is not initialized";
            cb(std::move(result));
            return;
        }
        for (const VaultItemDetail &item : it->items) {
            if (item.title == title) {
                if (item.otp.valid) {
                    result.ok = true;
                    result.value = item.otp;
                    if (result.value.fetchedAtMs == 0)
                        result.value.fetchedAtMs = startedAtMs;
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
    QString target;
    quint64 authRecordId = 0;
    QString err;
    const bool authed = checkAuth(vault, passphrase, &target, &authRecordId, &err);
    SecureBuffer::wipe(passphrase);

    QString passwordText = QString::fromUtf8(password);
    SecureBuffer::wipe(password);

    dispatch([this, target, authRecordId, title, itemType, fields, passwordText = std::move(passwordText),
              authed, err, cb = std::move(callback)]() mutable {
        if (!authed) {
            SecureBuffer::wipe(passwordText);
            cb({false, err});
            return;
        }
        if (!m_addError.isEmpty()) {
            SecureBuffer::wipe(passwordText);
            cb({false, m_addError});
            return;
        }
        const auto it = m_vaults.find(target);
        if (it == m_vaults.end() || it->recordId != authRecordId) {
            SecureBuffer::wipe(passwordText);
            cb({false, "vault is not initialized"});
            return;
        }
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

        it->items.append(std::move(item));
        cb({true, {}});
    });
}

void FakeVaultClient::editItem(const QString &vault, QByteArray passphrase, const QString &title,
                               const QString &itemType, const QList<QPair<QString, QString>> &fields,
                               std::function<void(VaultVoidResult)> callback) {
    QString target;
    quint64 authRecordId = 0;
    QString err;
    const bool authed = checkAuth(vault, passphrase, &target, &authRecordId, &err);
    SecureBuffer::wipe(passphrase);

    dispatch([this, target, authRecordId, title, itemType, fields, authed, err, cb = std::move(callback)]() {
        if (!authed) {
            cb({false, err});
            return;
        }
        if (!m_editError.isEmpty()) {
            cb({false, m_editError});
            return;
        }
        const auto it = m_vaults.find(target);
        if (it == m_vaults.end() || it->recordId != authRecordId) {
            cb({false, "vault is not initialized"});
            return;
        }
        for (VaultItemDetail &item : it->items) {
            if (item.title == title) {
                if (!itemType.isEmpty())
                    item.itemType = itemType;
                for (const auto &entry : fields) {
                    if (entry.first == "password") {
                        item.passwords = entry.second.isEmpty() ? QStringList{} : QStringList{entry.second};
                    } else if (entry.first == "title") {
                        item.title = entry.second;
                        item.fields.insert("title", entry.second);
                    } else {
                        item.fields.insert(entry.first, entry.second);
                    }
                }
                const bool totpEdited = std::any_of(fields.cbegin(), fields.cend(),
                                                    [](const auto &entry) { return entry.first == "totp"; });
                if (totpEdited) {
                    if (item.fields.value("totp").isEmpty())
                        item.otp = {};
                    else if (!item.otp.valid)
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
    QString target;
    quint64 authRecordId = 0;
    QString err;
    const bool authed = checkAuth(vault, passphrase, &target, &authRecordId, &err);
    SecureBuffer::wipe(passphrase);

    dispatch([this, target, authRecordId, title, authed, err, cb = std::move(callback)]() {
        if (!authed) {
            cb({false, err});
            return;
        }
        const auto it = m_vaults.find(target);
        if (it == m_vaults.end() || it->recordId != authRecordId) {
            cb({false, "vault is not initialized"});
            return;
        }
        auto &items = it->items;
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
