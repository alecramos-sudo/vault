#include "backend.h"
#include "processvaultclient.h"
#include "securebuffer.h"

#include <QEvent>
#include <QVariantMap>

namespace {

constexpr int kStatusClearMs = 4000;
constexpr qint64 kMouseMoveActivityThrottleMs = 1000;

} // namespace

Backend::Backend(VaultClient *client, SecretClipboard *clipboard, QObject *parent)
    : QObject(parent),
      m_client(client ? client : new ProcessVaultClient({}, {}, {}, this)),
      m_clipboard(clipboard ? clipboard : new SecretClipboard({}, SecretClipboard::kDefaultClearDelayMs, this)) {
    m_idleTimer.setSingleShot(true);
    m_idleTimer.setInterval(kDefaultIdleTimeoutMs);
    connect(&m_idleTimer, &QTimer::timeout, this, [this] { lockInternal(true); });

    m_totpTimer.setInterval(1000);
    connect(&m_totpTimer, &QTimer::timeout, this, [this] {
        if (!m_unlocked || !m_hasTotp) {
            m_totpTimer.stop();
            return;
        }
        if (m_totpRemaining > 1) {
            --m_totpRemaining;
            emit totpChanged();
        } else {
            m_totpRemaining = 0;
            emit totpChanged();
            refreshTotp();
        }
    });

    m_statusTimer.setSingleShot(true);
    m_statusTimer.setInterval(kStatusClearMs);
    connect(&m_statusTimer, &QTimer::timeout, this, [this] { setStatus(StatusKind::None); });

    connect(m_clipboard, &SecretClipboard::pendingChanged, this, &Backend::clipboardPendingChanged);
    connect(m_clipboard, &SecretClipboard::cleared, this, [this] {
        setStatus(StatusKind::ClipboardCleared);
    });
}

Backend::~Backend() {
    m_idleTimer.stop();
    m_totpTimer.stop();
    m_statusTimer.stop();
    wipeAllSecrets();
}

void Backend::setIdleTimeoutMs(int ms) {
    m_idleTimer.setInterval(ms);
    if (m_unlocked)
        m_idleTimer.start();
}

void Backend::setBusy(bool busy) {
    if (m_busy == busy)
        return;
    m_busy = busy;
    emit busyChanged();
}

void Backend::setError(const QString &error) {
    if (m_errorMessage == error)
        return;
    m_errorMessage = error;
    emit errorMessageChanged();
}

void Backend::clearError() {
    setError({});
}

QString Backend::formatStatus() const {
    switch (m_statusKind) {
    case StatusKind::None:
        return {};
    case StatusKind::AutoLocked:
        return tr("Locked after inactivity");
    case StatusKind::CopiedUsername:
        return tr("Copied username (clears in 30 s)");
    case StatusKind::CopiedPassword:
        return tr("Copied password (clears in 30 s)");
    case StatusKind::CopiedTotp:
        return tr("Copied one-time code (clears in 30 s)");
    case StatusKind::CopiedField:
        return tr("Copied %1 (clears in 30 s)").arg(m_statusArg);
    case StatusKind::ClipboardCleared:
        return tr("Clipboard cleared");
    case StatusKind::ItemAdded:
        return tr("Added %1").arg(m_statusArg);
    case StatusKind::ItemSaved:
        return tr("Saved %1").arg(m_statusArg);
    case StatusKind::ItemRemoved:
        return tr("Removed %1").arg(m_statusArg);
    }
    return {};
}

void Backend::setStatus(StatusKind kind, const QString &arg, bool autoClear) {
    m_statusKind = kind;
    m_statusArg = arg;
    const QString formatted = formatStatus();
    if (m_statusMessage != formatted) {
        m_statusMessage = formatted;
        emit statusMessageChanged();
    }
    if (kind == StatusKind::None || !autoClear)
        m_statusTimer.stop();
    else
        m_statusTimer.start();
}

void Backend::retranslate() {
    const QString formatted = formatStatus();
    if (m_statusMessage != formatted) {
        m_statusMessage = formatted;
        emit statusMessageChanged();
    }
}

void Backend::loadVaults() {
    setError({});
    const quint64 gen = m_sessionGeneration;
    m_client->listVaults([this, gen](VaultResult<QStringList> result) {
        if (gen != m_sessionGeneration && m_unlocked)
            return;
        if (!result.ok) {
            m_vaults.clear();
            emit vaultsChanged();
            setError(result.error);
            return;
        }
        m_vaults = result.value;
        emit vaultsChanged();
        if (m_selectedVault.isEmpty() || !m_vaults.contains(m_selectedVault)) {
            const QString next = m_vaults.isEmpty() ? QString() : m_vaults.first();
            if (m_selectedVault != next) {
                m_selectedVault = next;
                emit selectedVaultChanged();
            }
        }
    });
}

void Backend::setSelectedVault(const QString &vault) {
    if (m_selectedVault == vault)
        return;
    // Each vault has its own passphrase, so switching vaults re-locks first.
    if (m_unlocked)
        lock();
    m_selectedVault = vault;
    emit selectedVaultChanged();
}

void Backend::unlock(const QString &passphrase) {
    if (m_busy || passphrase.isEmpty())
        return;

    QByteArray candidate = passphrase.toUtf8();
    QByteArray forClient = candidate;
    setBusy(true);
    setError({});
    setStatus(StatusKind::None);

    const quint64 gen = m_sessionGeneration;
    const QString vault = m_selectedVault;
    m_client->listItems(vault, std::move(forClient),
                        [this, gen, candidate = std::move(candidate)](
                            VaultResult<QList<VaultItemSummary>> result) mutable {
                            if (gen != m_sessionGeneration) {
                                SecureBuffer::wipe(candidate);
                                return;
                            }
                            setBusy(false);
                            if (!result.ok) {
                                SecureBuffer::wipe(candidate);
                                SecureBuffer::wipe(m_passphrase);
                                setError(result.error);
                                return;
                            }

                            SecureBuffer::wipe(m_passphrase);
                            m_passphrase = std::move(candidate);
                            m_items = std::move(result.value);
                            m_unlocked = true;
                            m_idleTimer.start();
                            m_lastActivityTick.start();
                            emit unlockedChanged();

                            rebuildFilteredItems();
                        });
}

void Backend::lock() {
    lockInternal(false);
}

void Backend::lockInternal(bool dueToIdle) {
    ++m_sessionGeneration;
    ++m_detailGeneration;
    m_idleTimer.stop();
    m_totpTimer.stop();

    const bool wasUnlocked = m_unlocked;
    m_unlocked = false;
    setBusy(false);
    setError({});

    wipeAllSecrets();
    m_items.clear();
    m_filteredItems.clear();
    m_searchQuery.clear();
    m_selectedTitle.clear();
    m_detailLoading = false;
    m_hasDetail = false;
    m_passwordRevealed = false;
    m_hasTotp = false;
    m_totpRemaining = 0;

    if (wasUnlocked)
        emit unlockedChanged();
    emit searchQueryChanged();
    emit itemsChanged();
    emit selectedTitleChanged();
    emit detailChanged();
    emit passwordRevealedChanged();
    emit totpChanged();

    if (dueToIdle)
        setStatus(StatusKind::AutoLocked, {}, false);
    else
        setStatus(StatusKind::None);
}

void Backend::wipeAllSecrets() {
    SecureBuffer::wipe(m_passphrase);
    SecureBuffer::wipe(m_detailPasswords);
    SecureBuffer::wipe(m_detailUsername);
    SecureBuffer::wipe(m_totpCode);
    for (auto it = m_rawDetailFields.begin(); it != m_rawDetailFields.end(); ++it)
        SecureBuffer::wipe(it.value());
    m_rawDetailFields.clear();
    m_detailFields.clear();
    m_editableFields.clear();
    m_detailTitle.clear();
    m_detailItemId.clear();
    m_detailItemType.clear();
}

void Backend::refresh() {
    if (!m_unlocked || m_passphrase.isEmpty())
        return;
    noteActivity();
    setBusy(true);
    setError({});

    const quint64 gen = m_sessionGeneration;
    const QString keepTitle = m_selectedTitle;
    m_client->listItems(m_selectedVault, m_passphrase,
                        [this, gen, keepTitle](VaultResult<QList<VaultItemSummary>> result) {
                            if (gen != m_sessionGeneration || !m_unlocked)
                                return;
                            setBusy(false);
                            if (!result.ok) {
                                setError(result.error);
                                return;
                            }
                            m_items = std::move(result.value);
                            rebuildFilteredItems(keepTitle);
                        });
}

void Backend::setSearchQuery(const QString &query) {
    if (m_searchQuery == query)
        return;
    noteActivity();
    m_searchQuery = query;
    emit searchQueryChanged();
    rebuildFilteredItems(m_selectedTitle);
}

void Backend::rebuildFilteredItems(const QString &preferredTitle) {
    const QString needle = m_searchQuery.trimmed();
    m_filteredItems.clear();
    QStringList visibleTitles;

    for (const VaultItemSummary &item : m_items) {
        const QString title = item.displayTitle();
        if (!needle.isEmpty() && !title.contains(needle, Qt::CaseInsensitive)
            && !item.itemType.contains(needle, Qt::CaseInsensitive)) {
            continue;
        }
        QVariantMap row;
        row.insert("itemId", item.itemId);
        row.insert("title", title);
        row.insert("itemType", item.itemType);
        m_filteredItems.append(row);
        visibleTitles << title;
    }
    emit itemsChanged();

    if (visibleTitles.isEmpty()) {
        if (!m_selectedTitle.isEmpty()) {
            m_selectedTitle.clear();
            emit selectedTitleChanged();
        }
        clearDetail();
        return;
    }

    const QString nextTitle = (!preferredTitle.isEmpty() && visibleTitles.contains(preferredTitle))
                                  ? preferredTitle
                                  : visibleTitles.first();
    const bool selectionChanged = (m_selectedTitle != nextTitle);
    m_selectedTitle = nextTitle;
    if (selectionChanged)
        emit selectedTitleChanged();
    loadDetail(nextTitle);
}

void Backend::selectItem(const QString &title) {
    if (!m_unlocked || title.isEmpty())
        return;
    noteActivity();
    if (m_selectedTitle != title) {
        m_selectedTitle = title;
        emit selectedTitleChanged();
    }
    loadDetail(title);
}

void Backend::selectIndex(int index) {
    if (index < 0 || index >= m_filteredItems.size())
        return;
    const QString title = m_filteredItems.at(index).toMap().value("title").toString();
    selectItem(title);
}

void Backend::clearDetail() {
    ++m_detailGeneration;
    m_totpTimer.stop();
    m_detailLoading = false;
    m_hasDetail = false;
    m_detailTitle.clear();
    m_detailItemId.clear();
    m_detailItemType.clear();
    SecureBuffer::wipe(m_detailUsername);
    SecureBuffer::wipe(m_detailPasswords);
    SecureBuffer::wipe(m_totpCode);
    for (auto it = m_rawDetailFields.begin(); it != m_rawDetailFields.end(); ++it)
        SecureBuffer::wipe(it.value());
    m_rawDetailFields.clear();
    m_detailFields.clear();
    m_editableFields.clear();
    if (m_passwordRevealed) {
        m_passwordRevealed = false;
        emit passwordRevealedChanged();
    }
    m_hasTotp = false;
    m_totpRemaining = 0;
    emit detailChanged();
    emit totpChanged();
}

void Backend::loadDetail(const QString &title) {
    if (!m_unlocked || m_passphrase.isEmpty() || title.isEmpty())
        return;

    const quint64 sessionGen = m_sessionGeneration;
    const quint64 detailGen = ++m_detailGeneration;

    m_totpTimer.stop();
    m_detailLoading = true;
    if (m_passwordRevealed) {
        m_passwordRevealed = false;
        emit passwordRevealedChanged();
    }
    emit detailChanged();

    m_client->getItem(m_selectedVault, m_passphrase, title,
                      [this, sessionGen, detailGen](VaultResult<VaultItemDetail> result) {
                          if (sessionGen != m_sessionGeneration || detailGen != m_detailGeneration || !m_unlocked)
                              return;

                          m_detailLoading = false;
                          if (!result.ok) {
                              setError(result.error);
                              emit detailChanged();
                              return;
                          }

                          SecureBuffer::wipe(m_detailPasswords);
                          SecureBuffer::wipe(m_detailUsername);
                          SecureBuffer::wipe(m_totpCode);
                          for (auto it = m_rawDetailFields.begin(); it != m_rawDetailFields.end(); ++it)
                              SecureBuffer::wipe(it.value());
                          m_rawDetailFields.clear();
                          m_detailFields.clear();
                          m_editableFields.clear();

                          const VaultItemDetail &d = result.value;
                          m_hasDetail = true;
                          m_detailTitle = d.title;
                          m_detailItemId = d.itemId;
                          m_detailItemType = d.itemType;
                          m_rawDetailFields = d.fields;
                          m_detailUsername = d.fields.value("username");
                          m_detailPasswords = d.passwords;

                          for (auto it = d.fields.constBegin(); it != d.fields.constEnd(); ++it) {
                              if (it.key() == "title")
                                  continue;
                              QVariantMap editRow;
                              editRow.insert("key", it.key());
                              editRow.insert("value", it.value());
                              m_editableFields.append(editRow);

                              if (it.key() == "username")
                                  continue;
                              QVariantMap displayRow;
                              displayRow.insert("key", it.key());
                              displayRow.insert("value", it.value());
                              displayRow.insert("sensitive", it.key() == "totp");
                              m_detailFields.append(displayRow);
                          }

                          m_hasTotp = d.otp.valid;
                          m_totpCode = d.otp.valid ? d.otp.code : QString();
                          m_totpRemaining = d.otp.valid ? d.otp.expiresIn : 0;
                          m_totpPeriod = d.otp.valid && d.otp.period > 0 ? d.otp.period : 30;

                          emit detailChanged();
                          emit totpChanged();
                          updateTotpTimer();
                      });
}

void Backend::refreshTotp() {
    if (!m_unlocked || !m_hasDetail || !m_hasTotp || m_selectedTitle.isEmpty())
        return;

    const quint64 sessionGen = m_sessionGeneration;
    const quint64 detailGen = m_detailGeneration;
    m_client->getTotp(m_selectedVault, m_passphrase, m_selectedTitle,
                      [this, sessionGen, detailGen](VaultResult<TotpInfo> result) {
                          if (sessionGen != m_sessionGeneration || detailGen != m_detailGeneration || !m_unlocked)
                              return;
                          if (!result.ok) {
                              m_totpTimer.stop();
                              return;
                          }
                          SecureBuffer::wipe(m_totpCode);
                          m_totpCode = result.value.code;
                          m_totpRemaining = result.value.expiresIn;
                          m_totpPeriod = result.value.period > 0 ? result.value.period : 30;
                          m_hasTotp = result.value.valid;
                          emit totpChanged();
                          updateTotpTimer();
                      });
}

void Backend::updateTotpTimer() {
    if (m_unlocked && m_hasTotp && m_windowActive)
        m_totpTimer.start();
    else
        m_totpTimer.stop();
}

void Backend::togglePasswordRevealed() {
    if (!m_unlocked || !m_hasDetail)
        return;
    noteActivity();
    m_passwordRevealed = !m_passwordRevealed;
    emit passwordRevealedChanged();
}

void Backend::copyUsername() {
    if (!m_unlocked || m_detailUsername.isEmpty())
        return;
    noteActivity();
    m_clipboard->copySecret(m_detailUsername);
    setStatus(StatusKind::CopiedUsername);
}

void Backend::copyPassword(int index) {
    if (!m_unlocked || index < 0 || index >= m_detailPasswords.size())
        return;
    noteActivity();
    m_clipboard->copySecret(m_detailPasswords.at(index));
    setStatus(StatusKind::CopiedPassword);
}

void Backend::copyTotp() {
    if (!m_unlocked || !m_hasTotp || m_totpCode.isEmpty())
        return;
    noteActivity();
    m_clipboard->copySecret(m_totpCode);
    setStatus(StatusKind::CopiedTotp);
}

void Backend::copyField(const QString &key) {
    if (!m_unlocked || !m_rawDetailFields.contains(key))
        return;
    const QString value = m_rawDetailFields.value(key);
    if (value.isEmpty())
        return;
    noteActivity();
    m_clipboard->copySecret(value);
    setStatus(StatusKind::CopiedField, key);
}

void Backend::addItem(const QString &title, const QString &itemType, const QString &username,
                      const QString &password, const QString &totp, const QString &url,
                      const QString &notes) {
    const QString trimmedTitle = title.trimmed();
    if (!m_unlocked || trimmedTitle.isEmpty())
        return;
    noteActivity();
    setBusy(true);
    setError({});

    QList<QPair<QString, QString>> fields;
    if (!username.isEmpty())
        fields.append({"username", username});
    if (!url.trimmed().isEmpty())
        fields.append({"url", url.trimmed()});
    if (!totp.trimmed().isEmpty())
        fields.append({"totp", totp.trimmed()});
    if (!notes.isEmpty())
        fields.append({"notes", notes});

    QByteArray pwBytes = password.toUtf8();
    const quint64 gen = m_sessionGeneration;
    m_client->addItem(m_selectedVault, m_passphrase, trimmedTitle, itemType.isEmpty() ? "login" : itemType,
                      fields, std::move(pwBytes),
                      [this, gen, trimmedTitle](VaultVoidResult result) {
                          if (gen != m_sessionGeneration || !m_unlocked)
                              return;
                          setBusy(false);
                          if (!result.ok) {
                              setError(result.error);
                              return;
                          }
                          m_selectedTitle = trimmedTitle;
                          emit selectedTitleChanged();
                          setStatus(StatusKind::ItemAdded, trimmedTitle);
                          emit itemSaved(trimmedTitle);
                          refresh();
                      });
}

void Backend::editItem(const QString &title, const QString &itemType, const QVariantList &fields,
                       const QString &newPassword) {
    if (!m_unlocked || title.isEmpty())
        return;
    noteActivity();
    setBusy(true);
    setError({});

    QList<QPair<QString, QString>> pairs;
    for (const QVariant &entry : fields) {
        const QVariantMap map = entry.toMap();
        const QString key = map.value("key").toString().trimmed();
        const QString value = map.value("value").toString();
        if (!key.isEmpty() && key != "title")
            pairs.append({key, value});
    }
    if (!newPassword.isEmpty())
        pairs.append({"password", newPassword});

    const quint64 gen = m_sessionGeneration;
    m_client->editItem(m_selectedVault, m_passphrase, title, itemType, pairs,
                       [this, gen, title](VaultVoidResult result) {
                           if (gen != m_sessionGeneration || !m_unlocked)
                               return;
                           setBusy(false);
                           if (!result.ok) {
                               setError(result.error);
                               return;
                           }
                           setStatus(StatusKind::ItemSaved, title);
                           emit itemSaved(title);
                           refresh();
                       });
}

void Backend::removeItem(const QString &title) {
    if (!m_unlocked || title.isEmpty())
        return;
    noteActivity();
    setBusy(true);
    setError({});

    const quint64 gen = m_sessionGeneration;
    m_client->removeItem(m_selectedVault, m_passphrase, title,
                         [this, gen, title](VaultVoidResult result) {
                             if (gen != m_sessionGeneration || !m_unlocked)
                                 return;
                             setBusy(false);
                             if (!result.ok) {
                                 setError(result.error);
                                 return;
                             }
                             if (m_selectedTitle == title) {
                                 m_selectedTitle.clear();
                                 emit selectedTitleChanged();
                                 clearDetail();
                             }
                             setStatus(StatusKind::ItemRemoved, title);
                             refresh();
                         });
}

void Backend::noteActivity() {
    if (!m_unlocked)
        return;
    m_idleTimer.start();
    m_lastActivityTick.restart();
}

void Backend::setWindowActive(bool active) {
    if (m_windowActive == active)
        return;
    m_windowActive = active;
    if (active && m_unlocked && m_hasTotp)
        refreshTotp();
    updateTotpTimer();
}

bool Backend::eventFilter(QObject *watched, QEvent *event) {
    if (m_unlocked && event) {
        switch (event->type()) {
        case QEvent::KeyPress:
        case QEvent::MouseButtonPress:
        case QEvent::Wheel:
        case QEvent::TouchBegin:
            noteActivity();
            break;
        case QEvent::MouseMove:
            if (!m_lastActivityTick.isValid()
                || m_lastActivityTick.elapsed() >= kMouseMoveActivityThrottleMs) {
                noteActivity();
            }
            break;
        default:
            break;
        }
    }
    return QObject::eventFilter(watched, event);
}
