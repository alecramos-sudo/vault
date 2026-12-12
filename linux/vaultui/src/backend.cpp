#include "backend.h"
#include "passwordgenerator.h"
#include "processvaultclient.h"
#include "securebuffer.h"

#include <QCollator>
#include <QDateTime>
#include <QEvent>
#include <QPointer>
#include <QSet>
#include <QVariantMap>
#include <algorithm>

namespace {

constexpr int kStatusClearMs = 4000;
constexpr int kTotpPollIntervalMs = 250;
constexpr qint64 kMouseMoveActivityThrottleMs = 1000;

bool containsLineBreak(const QString &text) {
    return text.contains(QLatin1Char('\n')) || text.contains(QLatin1Char('\r'));
}

void wipeDetailValue(VaultItemDetail &detail) {
    for (auto it = detail.fields.begin(); it != detail.fields.end(); ++it)
        SecureBuffer::wipe(it.value());
    detail.fields.clear();
    SecureBuffer::wipe(detail.passwords);
    SecureBuffer::wipe(detail.otp.code);
}

} // namespace

Backend::Backend(VaultClient *client, SecretClipboard *clipboard, QObject *parent)
    : QObject(parent),
      m_client(client ? client : new ProcessVaultClient({}, {}, {}, this)),
      m_clipboard(clipboard ? clipboard : new SecretClipboard({}, SecretClipboard::kDefaultClearDelayMs, this)) {
    m_idleTimer.setSingleShot(true);
    m_idleTimer.setInterval(kDefaultIdleTimeoutMs);
    connect(&m_idleTimer, &QTimer::timeout, this, [this] { lockInternal(true); });

    m_totpTimer.setInterval(kTotpPollIntervalMs);
    connect(&m_totpTimer, &QTimer::timeout, this, [this] {
        if (!m_unlocked || !m_hasTotp) {
            m_totpTimer.stop();
            return;
        }
        const qint64 remMs = totpRemainingMs();
        if (remMs <= 0) {
            clearTotpCode();
            m_totpTimer.stop();
            emit totpChanged();
            refreshTotp(false);
            return;
        }
        const int secs = static_cast<int>((remMs + 999) / 1000);
        if (secs != m_totpRemaining) {
            m_totpRemaining = secs;
            emit totpChanged();
        }
    });

    m_totpRetryTimer.setSingleShot(true);
    connect(&m_totpRetryTimer, &QTimer::timeout, this, [this] {
        if (detailReady() && m_hasTotp)
            refreshTotp(false);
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
    m_totpRetryTimer.stop();
    m_statusTimer.stop();
    wipeAllSecrets();
}

bool Backend::detailReady() const {
    return m_unlocked && m_hasDetail && !m_detailLoading && !m_selectedItemId.isEmpty()
        && m_detailItemId == m_selectedItemId;
}

QString Backend::detailUsername() const {
    const auto it = m_rawDetailFields.constFind("username");
    return it == m_rawDetailFields.constEnd() ? QString() : QString::fromUtf8(it.value());
}

QVariantList Backend::detailFields() const {
    QVariantList rows;
    for (auto it = m_rawDetailFields.constBegin(); it != m_rawDetailFields.constEnd(); ++it) {
        if (it.key() == "title" || it.key() == "username")
            continue;
        // The one-time code row stands for the secret; only a secret the CLI
        // could not turn into a code stays listed, masked, so it can be fixed.
        if (it.key() == "totp" && m_hasTotp)
            continue;
        const bool sensitive = (it.key() == "totp");
        QVariantMap row;
        row.insert("key", it.key());
        row.insert("value", (sensitive && !m_passwordRevealed) ? QString() : QString::fromUtf8(it.value()));
        row.insert("sensitive", sensitive);
        rows.append(row);
    }
    return rows;
}

QVariantList Backend::editableFields() const {
    QVariantList rows;
    for (auto it = m_rawDetailFields.constBegin(); it != m_rawDetailFields.constEnd(); ++it) {
        if (it.key() == "title")
            continue;
        QVariantMap row;
        row.insert("key", it.key());
        row.insert("value", QString::fromUtf8(it.value()));
        rows.append(row);
    }
    return rows;
}

QStringList Backend::detailPasswords() const {
    QStringList out;
    out.reserve(m_rawDetailPasswords.size());
    for (const QByteArray &pw : m_rawDetailPasswords)
        out.append(QString::fromUtf8(pw));
    return out;
}

bool Backend::hasCachedDetailSecrets() const {
    return !m_rawDetailFields.isEmpty() || !m_rawDetailPasswords.isEmpty() || !m_totpCode.isEmpty();
}

qint64 Backend::totpRemainingMs() const {
    if (!m_hasTotp || m_totpCode.isEmpty())
        return 0;
    if (m_totpHasAbsoluteExpiry)
        return m_totpExpiresAtEpochMs - QDateTime::currentMSecsSinceEpoch();
    if (m_totpExpiresAtMonotonicMs > 0)
        return m_totpExpiresAtMonotonicMs - VaultClock::monotonicNowMs();
    return 0;
}

bool Backend::totpValid() const {
    return m_unlocked && m_hasTotp && !m_totpCode.isEmpty() && totpRemainingMs() > 0;
}

QString Backend::totpCode() const {
    return totpValid() ? QString::fromUtf8(m_totpCode) : QString();
}

int Backend::totpRemaining() const {
    const qint64 remMs = totpRemainingMs();
    if (!m_unlocked || !m_hasTotp || m_totpCode.isEmpty() || remMs <= 0)
        return 0;
    return static_cast<int>((remMs + 999) / 1000);
}

void Backend::clearTotpCode() {
    SecureBuffer::wipe(m_totpCode);
    m_totpRemaining = 0;
    m_totpHasAbsoluteExpiry = false;
    m_totpExpiresAtEpochMs = 0;
    m_totpExpiresAtMonotonicMs = 0;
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
    // The CLI reports errors in lowercase ("incorrect passphrase"); the UI
    // shows them as sentences.
    QString sentence = error;
    if (!sentence.isEmpty())
        sentence[0] = sentence.at(0).toUpper();
    if (m_errorMessage == sentence)
        return;
    m_errorMessage = sentence;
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

int Backend::countItemsWithTitle(const QString &title) const {
    if (title.isEmpty())
        return 0;
    int count = 0;
    for (const VaultItemSummary &item : m_items) {
        if (item.title == title)
            ++count;
    }
    return count;
}

const VaultItemSummary *Backend::findItemById(const QString &itemId) const {
    if (itemId.isEmpty())
        return nullptr;
    for (const VaultItemSummary &item : m_items) {
        if (item.itemId == itemId)
            return &item;
    }
    return nullptr;
}

void Backend::loadVaults() {
    setError({});
    const quint64 gen = m_sessionGeneration;
    QPointer<Backend> self(this);
    m_client->listVaults([self, gen](VaultResult<QStringList> result) {
        if (!self || gen != self->m_sessionGeneration)
            return;
        if (!result.ok) {
            self->m_vaults.clear();
            emit self->vaultsChanged();
            self->setError(result.error);
            return;
        }
        self->m_vaults = result.value;
        emit self->vaultsChanged();
        if (self->m_selectedVault.isEmpty() || !self->m_vaults.contains(self->m_selectedVault)) {
            const QString next = self->m_vaults.isEmpty() ? QString() : self->m_vaults.first();
            self->setSelectedVault(next);
        }
    });
}

void Backend::setSelectedVault(const QString &vault) {
    if (m_selectedVault == vault)
        return;
    // Each vault has its own passphrase, so switching vaults re-locks or
    // invalidates any in-flight unlock for the previous vault.
    if (m_unlocked) {
        lock();
    } else if (m_unlockInFlight) {
        ++m_sessionGeneration;
        m_unlockInFlight = false;
        m_refreshAfterUnlock = false;
        setBusy(false);
        setError({});
    }
    m_selectedVault = vault;
    emit selectedVaultChanged();
}

void Backend::unlock(const QString &passphrase) {
    if (m_busy || passphrase.isEmpty())
        return;

    QByteArray candidate = passphrase.toUtf8();
    QByteArray forClient = candidate;
    m_unlockInFlight = true;
    m_refreshAfterUnlock = false;
    setBusy(true);
    setError({});
    setStatus(StatusKind::None);

    const quint64 gen = m_sessionGeneration;
    const QString vault = m_selectedVault;
    QPointer<Backend> self(this);
    m_client->listItems(vault, std::move(forClient),
                        [self, gen, candidate = std::move(candidate)](
                            VaultResult<QList<VaultItemSummary>> result) mutable {
                            if (!self || gen != self->m_sessionGeneration) {
                                SecureBuffer::wipe(candidate);
                                return;
                            }
                            self->m_unlockInFlight = false;
                            self->setBusy(false);
                            if (!result.ok) {
                                self->m_refreshAfterUnlock = false;
                                SecureBuffer::wipe(candidate);
                                SecureBuffer::wipe(self->m_passphrase);
                                self->setError(result.error);
                                return;
                            }

                            SecureBuffer::wipe(self->m_passphrase);
                            self->m_passphrase = std::move(candidate);
                            self->m_items = std::move(result.value);
                            self->m_unlocked = true;
                            self->m_idleTimer.start();
                            self->m_lastActivityTick.start();
                            emit self->unlockedChanged();

                            self->rebuildFilteredItems({}, {}, true);
                            if (self->m_refreshAfterUnlock) {
                                self->m_refreshAfterUnlock = false;
                                self->refresh();
                            }
                        });
}

void Backend::lock() {
    lockInternal(false);
}

void Backend::lockInternal(bool dueToIdle) {
    ++m_sessionGeneration;
    ++m_refreshSequence;
    ++m_detailGeneration;
    ++m_totpGeneration;
    m_idleTimer.stop();
    m_totpTimer.stop();
    m_totpRetryTimer.stop();

    const bool wasUnlocked = m_unlocked;
    m_unlocked = false;
    m_unlockInFlight = false;
    m_refreshAfterUnlock = false;
    setBusy(false);
    setError({});

    wipeAllSecrets();
    m_items.clear();
    m_filteredItems.clear();
    m_searchQuery.clear();
    m_selectedTitle.clear();
    m_selectedItemId.clear();
    m_detailLoading = false;
    m_loadingItemId.clear();
    m_hasDetail = false;
    m_passwordRevealed = false;
    m_hasTotp = false;
    m_totpInFlight = false;
    m_totpFailed = false;
    m_totpRetryCount = 0;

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
    for (QByteArray &pw : m_rawDetailPasswords)
        SecureBuffer::wipe(pw);
    m_rawDetailPasswords.clear();
    for (auto it = m_rawDetailFields.begin(); it != m_rawDetailFields.end(); ++it)
        SecureBuffer::wipe(it.value());
    m_rawDetailFields.clear();
    clearTotpCode();
    m_detailTitle.clear();
    m_detailItemId.clear();
    m_detailItemType.clear();
}

void Backend::reconcileStaleWrite(const QString &vault, bool ok) {
    if (!ok || m_selectedVault != vault)
        return;
    if (m_unlocked)
        refresh();
    else if (m_unlockInFlight)
        m_refreshAfterUnlock = true;
}

void Backend::refresh() {
    if (!m_unlocked || m_passphrase.isEmpty())
        return;
    noteActivity();
    setBusy(true);
    setError({});

    const quint64 gen = m_sessionGeneration;
    const quint64 seq = ++m_refreshSequence;
    const QString keepItemId = m_selectedItemId;
    const QString keepTitle = m_selectedTitle;
    QPointer<Backend> self(this);
    m_client->listItems(m_selectedVault, m_passphrase,
                        [self, gen, seq, keepItemId, keepTitle](VaultResult<QList<VaultItemSummary>> result) {
                            if (!self || gen != self->m_sessionGeneration || !self->m_unlocked
                                || seq != self->m_refreshSequence) {
                                return;
                            }
                            self->setBusy(false);
                            if (!result.ok) {
                                self->setError(result.error);
                                return;
                            }
                            self->m_items = std::move(result.value);
                            self->rebuildFilteredItems(keepItemId, keepTitle, true);
                        });
}

void Backend::setSearchQuery(const QString &query) {
    if (m_searchQuery == query)
        return;
    noteActivity();
    m_searchQuery = query;
    emit searchQueryChanged();
    rebuildFilteredItems(m_selectedItemId, m_selectedTitle, false);
}

void Backend::rebuildFilteredItems(const QString &preferredItemId, const QString &preferredTitle,
                                   bool forceReloadDetail) {
    const QString needle = m_searchQuery.trimmed();
    m_filteredItems.clear();
    QList<const VaultItemSummary *> visible;

    for (const VaultItemSummary &item : m_items) {
        const QString title = item.displayTitle();
        if (!needle.isEmpty() && !title.contains(needle, Qt::CaseInsensitive)
            && !item.itemType.contains(needle, Qt::CaseInsensitive)) {
            continue;
        }
        visible.append(&item);
    }

    // A to Z regardless of case, numbers in numeric order, ties by ID so the
    // order never depends on what the CLI returned first.
    QCollator collator;
    collator.setCaseSensitivity(Qt::CaseInsensitive);
    collator.setNumericMode(true);
    std::stable_sort(visible.begin(), visible.end(),
                     [&collator](const VaultItemSummary *a, const VaultItemSummary *b) {
                         const int order = collator.compare(a->displayTitle(), b->displayTitle());
                         return order != 0 ? order < 0 : a->itemId < b->itemId;
                     });

    for (const VaultItemSummary *item : visible) {
        QVariantMap row;
        row.insert("itemId", item->itemId);
        row.insert("title", item->displayTitle());
        row.insert("itemType", item->itemType);
        m_filteredItems.append(row);
    }
    emit itemsChanged();

    if (visible.isEmpty()) {
        if (!m_selectedTitle.isEmpty() || !m_selectedItemId.isEmpty()) {
            m_selectedTitle.clear();
            m_selectedItemId.clear();
            emit selectedTitleChanged();
        }
        clearDetail();
        return;
    }

    const VaultItemSummary *chosen = nullptr;
    if (!preferredItemId.isEmpty()) {
        for (const VaultItemSummary *item : visible) {
            if (item->itemId == preferredItemId) {
                chosen = item;
                break;
            }
        }
    }
    if (!chosen && !preferredTitle.isEmpty()) {
        for (const VaultItemSummary *item : visible) {
            if (item->displayTitle() == preferredTitle || item->title == preferredTitle) {
                chosen = item;
                break;
            }
        }
    }
    if (!chosen)
        chosen = visible.first();

    const QString nextId = chosen->itemId;
    const QString nextDisplayTitle = chosen->displayTitle();
    const bool selectionChanged = (m_selectedItemId != nextId || m_selectedTitle != nextDisplayTitle);
    m_selectedItemId = nextId;
    m_selectedTitle = nextDisplayTitle;
    if (selectionChanged) {
        emit selectedTitleChanged();
        emit detailChanged();
    }

    const bool sameDetailReady = m_hasDetail && !m_detailLoading && m_detailItemId == nextId;
    const bool sameDetailPending = m_detailLoading && m_loadingItemId == nextId;
    if (forceReloadDetail || selectionChanged || (!sameDetailReady && !sameDetailPending))
        loadDetail(chosen->itemId, chosen->title);
}

void Backend::selectItem(const QString &title) {
    if (!m_unlocked || title.isEmpty())
        return;
    noteActivity();
    const VaultItemSummary *match = nullptr;
    for (const VaultItemSummary &item : m_items) {
        if (item.title == title || item.displayTitle() == title) {
            match = &item;
            break;
        }
    }
    if (match) {
        selectItemById(match->itemId);
        return;
    }
    if (m_selectedTitle != title || !m_selectedItemId.isEmpty()) {
        m_selectedTitle = title;
        m_selectedItemId.clear();
        emit selectedTitleChanged();
        emit detailChanged();
    }
    loadDetail({}, title);
}

void Backend::selectItemById(const QString &itemId) {
    if (!m_unlocked || itemId.isEmpty())
        return;
    noteActivity();
    const VaultItemSummary *item = findItemById(itemId);
    if (!item)
        return;
    const QString displayTitle = item->displayTitle();
    const bool selectionChanged = (m_selectedItemId != item->itemId || m_selectedTitle != displayTitle);
    m_selectedItemId = item->itemId;
    m_selectedTitle = displayTitle;
    if (selectionChanged) {
        emit selectedTitleChanged();
        emit detailChanged();
    }
    loadDetail(item->itemId, item->title);
}

void Backend::selectIndex(int index) {
    if (index < 0 || index >= m_filteredItems.size())
        return;
    const QVariantMap row = m_filteredItems.at(index).toMap();
    const QString itemId = row.value("itemId").toString();
    if (!itemId.isEmpty()) {
        selectItemById(itemId);
        return;
    }
    selectItem(row.value("title").toString());
}

void Backend::clearDetailData() {
    m_hasDetail = false;
    m_detailTitle.clear();
    m_detailItemId.clear();
    m_detailItemType.clear();
    for (QByteArray &pw : m_rawDetailPasswords)
        SecureBuffer::wipe(pw);
    m_rawDetailPasswords.clear();
    for (auto it = m_rawDetailFields.begin(); it != m_rawDetailFields.end(); ++it)
        SecureBuffer::wipe(it.value());
    m_rawDetailFields.clear();
    clearTotpCode();
    if (m_passwordRevealed) {
        m_passwordRevealed = false;
        emit passwordRevealedChanged();
    }
    m_hasTotp = false;
    m_totpInFlight = false;
    m_totpFailed = false;
    m_totpRetryCount = 0;
}

void Backend::clearDetail() {
    ++m_detailGeneration;
    ++m_totpGeneration;
    m_totpTimer.stop();
    m_totpRetryTimer.stop();
    m_detailLoading = false;
    m_loadingItemId.clear();
    clearDetailData();
    emit detailChanged();
    emit totpChanged();
}

void Backend::loadDetail(const QString &itemId, const QString &rawTitle) {
    if (!m_unlocked || m_passphrase.isEmpty())
        return;

    if (rawTitle.isEmpty()) {
        clearDetail();
        setError(tr("Untitled items cannot be opened until the vault CLI supports selecting by ID."));
        return;
    }
    if (countItemsWithTitle(rawTitle) > 1) {
        clearDetail();
        setError(tr("Multiple items share the title \"%1\". Rename duplicates in the vault CLI before opening or editing.")
                     .arg(rawTitle));
        return;
    }

    const quint64 sessionGen = m_sessionGeneration;
    const quint64 detailGen = ++m_detailGeneration;
    ++m_totpGeneration;

    m_totpTimer.stop();
    m_totpRetryTimer.stop();
    m_totpInFlight = false;
    m_totpFailed = false;
    m_totpRetryCount = 0;
    const bool switchingItem = m_hasDetail && (m_detailItemId != itemId || m_detailTitle != rawTitle);
    if (switchingItem)
        clearDetailData();
    m_detailLoading = true;
    m_loadingItemId = itemId;
    if (m_passwordRevealed) {
        m_passwordRevealed = false;
        emit passwordRevealedChanged();
    }
    emit detailChanged();
    if (switchingItem)
        emit totpChanged();

    QPointer<Backend> self(this);
    m_client->getItem(m_selectedVault, m_passphrase, rawTitle,
                      [self, sessionGen, detailGen, expectedId = itemId](VaultResult<VaultItemDetail> result) mutable {
                          auto cleanup = [&result]() { wipeDetailValue(result.value); };
                          if (!self || sessionGen != self->m_sessionGeneration
                              || detailGen != self->m_detailGeneration || !self->m_unlocked) {
                              cleanup();
                              return;
                          }

                          self->m_detailLoading = false;
                          self->m_loadingItemId.clear();
                          if (!result.ok) {
                              cleanup();
                              self->clearDetail();
                              self->setError(result.error);
                              return;
                          }

                          const VaultItemDetail &d = result.value;
                          if (!expectedId.isEmpty() && !d.itemId.isEmpty() && d.itemId != expectedId) {
                              cleanup();
                              self->clearDetail();
                              self->setError(tr("Loaded item ID did not match the selected item."));
                              return;
                          }

                          ++self->m_totpGeneration;
                          self->setError({});
                          for (QByteArray &pw : self->m_rawDetailPasswords)
                              SecureBuffer::wipe(pw);
                          self->m_rawDetailPasswords.clear();
                          for (auto it = self->m_rawDetailFields.begin(); it != self->m_rawDetailFields.end(); ++it)
                              SecureBuffer::wipe(it.value());
                          self->m_rawDetailFields.clear();
                          self->clearTotpCode();

                          self->m_hasDetail = true;
                          self->m_detailTitle = d.title;
                          self->m_detailItemId = d.itemId;
                          self->m_detailItemType = d.itemType;

                          for (auto it = d.fields.constBegin(); it != d.fields.constEnd(); ++it)
                              self->m_rawDetailFields.insert(it.key(), it.value().toUtf8());
                          self->m_rawDetailPasswords.reserve(d.passwords.size());
                          for (const QString &pw : d.passwords)
                              self->m_rawDetailPasswords.append(pw.toUtf8());

                          self->m_hasTotp = d.otp.valid;
                          self->m_totpFailed = false;
                          self->m_totpRetryCount = 0;
                          if (d.otp.valid)
                              self->applyTotpInfo(d.otp);

                          cleanup();

                          emit self->detailChanged();
                          emit self->totpChanged();
                          self->updateTotpTimer();

                          if (self->m_hasTotp && !self->totpValid())
                              self->refreshTotp(false);
                      });
}

void Backend::applyTotpInfo(const TotpInfo &otp) {
    clearTotpCode();
    m_totpFailed = false;
    if (!otp.valid || otp.code.isEmpty())
        return;

    m_totpPeriod = otp.period > 0 ? otp.period : 30;
    if (otp.expiresAtMs > 0) {
        m_totpHasAbsoluteExpiry = true;
        m_totpExpiresAtEpochMs = otp.expiresAtMs;
    } else if (otp.expiresIn > 0) {
        const qint64 anchor = otp.fetchedAtMs > 0 ? otp.fetchedAtMs : VaultClock::monotonicNowMs();
        m_totpExpiresAtMonotonicMs = anchor + static_cast<qint64>(otp.expiresIn) * 1000;
    }

    QByteArray codeBytes = otp.code.toUtf8();
    m_totpCode = std::move(codeBytes);
    const qint64 remMs = totpRemainingMs();
    if (remMs <= 0) {
        clearTotpCode();
        return;
    }
    m_totpRemaining = static_cast<int>((remMs + 999) / 1000);
}

void Backend::scheduleTotpRetry() {
    if (m_totpRetryCount >= kMaxTotpRetries)
        return;
    ++m_totpRetryCount;
    const int delayMs = m_totpRetryBaseMs * (1 << (m_totpRetryCount - 1));
    m_totpRetryTimer.start(delayMs);
}

void Backend::refreshTotp(bool force) {
    if (!detailReady() || !m_hasTotp || m_detailTitle.isEmpty())
        return;
    if (!force && m_totpInFlight)
        return;
    if (countItemsWithTitle(m_detailTitle) > 1) {
        clearTotpCode();
        m_totpFailed = true;
        m_totpTimer.stop();
        emit totpChanged();
        return;
    }

    m_totpRetryTimer.stop();
    m_totpInFlight = true;
    const quint64 sessionGen = m_sessionGeneration;
    const quint64 detailGen = m_detailGeneration;
    const quint64 totpGen = ++m_totpGeneration;

    QPointer<Backend> self(this);
    m_client->getTotp(m_selectedVault, m_passphrase, m_detailTitle,
                      [self, sessionGen, detailGen, totpGen](VaultResult<TotpInfo> result) mutable {
                          auto wipeOtp = [&result]() { SecureBuffer::wipe(result.value.code); };
                          if (!self || sessionGen != self->m_sessionGeneration
                              || detailGen != self->m_detailGeneration
                              || totpGen != self->m_totpGeneration || !self->m_unlocked) {
                              wipeOtp();
                              return;
                          }
                          self->m_totpInFlight = false;
                          if (!result.ok || !result.value.valid) {
                              wipeOtp();
                              self->clearTotpCode();
                              self->m_totpFailed = true;
                              self->m_totpTimer.stop();
                              emit self->totpChanged();
                              self->scheduleTotpRetry();
                              return;
                          }
                          self->applyTotpInfo(result.value);
                          wipeOtp();
                          if (self->totpValid()) {
                              self->m_totpRetryCount = 0;
                              self->m_totpFailed = false;
                              emit self->totpChanged();
                              self->updateTotpTimer();
                          } else {
                              self->m_totpFailed = true;
                              self->m_totpTimer.stop();
                              emit self->totpChanged();
                              self->scheduleTotpRetry();
                          }
                      });
}

void Backend::retryTotp() {
    if (!detailReady() || !m_hasTotp)
        return;
    noteActivity();
    m_totpRetryCount = 0;
    m_totpFailed = false;
    emit totpChanged();
    refreshTotp(true);
}

void Backend::updateTotpTimer() {
    if (detailReady() && m_hasTotp && m_windowActive && totpValid())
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
    emit detailChanged();
}

void Backend::copyUsername() {
    if (!detailReady())
        return;
    const auto it = m_rawDetailFields.constFind("username");
    if (it == m_rawDetailFields.constEnd() || it.value().isEmpty())
        return;
    noteActivity();
    QString value = QString::fromUtf8(it.value());
    m_clipboard->copySecret(value);
    SecureBuffer::wipe(value);
    setStatus(StatusKind::CopiedUsername);
}

void Backend::copyPassword(int index) {
    if (!detailReady() || index < 0 || index >= m_rawDetailPasswords.size())
        return;
    noteActivity();
    QString value = QString::fromUtf8(m_rawDetailPasswords.at(index));
    m_clipboard->copySecret(value);
    SecureBuffer::wipe(value);
    setStatus(StatusKind::CopiedPassword);
}

void Backend::copyTotp() {
    if (!detailReady() || !totpValid())
        return;
    noteActivity();
    QString value = QString::fromUtf8(m_totpCode);
    m_clipboard->copySecret(value);
    SecureBuffer::wipe(value);
    setStatus(StatusKind::CopiedTotp);
}

void Backend::copyField(const QString &key) {
    if (!detailReady())
        return;
    const auto it = m_rawDetailFields.constFind(key);
    if (it == m_rawDetailFields.constEnd() || it.value().isEmpty())
        return;
    noteActivity();
    QString value = QString::fromUtf8(it.value());
    m_clipboard->copySecret(value);
    SecureBuffer::wipe(value);
    setStatus(StatusKind::CopiedField, key);
}

void Backend::addItem(const QString &title, const QString &itemType, const QString &username,
                      const QString &password, const QString &totp, const QString &url,
                      const QString &notes, int requestId) {
    auto fail = [this, requestId](const QString &msg) {
        setError(msg);
        emit addFailed(msg, requestId);
    };

    const QString trimmedTitle = title.trimmed();
    if (!m_unlocked || trimmedTitle.isEmpty())
        return;
    if (countItemsWithTitle(trimmedTitle) >= 1) {
        fail(tr("An item named \"%1\" already exists.").arg(trimmedTitle));
        return;
    }
    if (containsLineBreak(password)) {
        fail(tr("Password cannot contain line breaks."));
        return;
    }
    if (containsLineBreak(username) || containsLineBreak(url) || containsLineBreak(totp)
        || containsLineBreak(notes)) {
        fail(tr("Field names and values cannot contain line breaks."));
        return;
    }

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
    const QString vault = m_selectedVault;
    QPointer<Backend> self(this);
    m_client->addItem(vault, m_passphrase, trimmedTitle, itemType.isEmpty() ? "login" : itemType,
                      fields, std::move(pwBytes),
                      [self, gen, vault, trimmedTitle, requestId](VaultVoidResult result) {
                          if (!self)
                              return;
                          if (gen != self->m_sessionGeneration) {
                              self->reconcileStaleWrite(vault, result.ok);
                              return;
                          }
                          if (!self->m_unlocked)
                              return;
                          self->setBusy(false);
                          if (!result.ok) {
                              self->setError(result.error);
                              emit self->addFailed(self->m_errorMessage, requestId);
                              return;
                          }
                          self->m_selectedItemId.clear();
                          self->m_selectedTitle = trimmedTitle;
                          emit self->selectedTitleChanged();
                          self->setStatus(StatusKind::ItemAdded, trimmedTitle);
                          emit self->itemSaved(trimmedTitle);
                          emit self->addSucceeded(trimmedTitle, requestId);
                          self->refresh();
                      });
}

void Backend::editItem(const QString &title, const QString &itemType, const QVariantList &fields,
                       const QString &newPassword, int requestId, const QString &newTitle) {
    auto fail = [this, requestId](const QString &msg) {
        setError(msg);
        emit editFailed(msg, requestId);
    };

    if (!m_unlocked || title.isEmpty())
        return;
    if (countItemsWithTitle(title) > 1) {
        fail(tr("Multiple items share the title \"%1\". Rename duplicates in the vault CLI before opening or editing.")
                 .arg(title));
        return;
    }
    if (containsLineBreak(newPassword)) {
        fail(tr("Password cannot contain line breaks."));
        return;
    }

    // The CLI keeps the title as an ordinary field, so a rename is one more
    // title=... pair on the same edit.
    const QString renamedTitle = newTitle.trimmed();
    const bool renaming = !renamedTitle.isEmpty() && renamedTitle != title;
    if (renaming) {
        if (containsLineBreak(renamedTitle)) {
            fail(tr("Field names and values cannot contain line breaks."));
            return;
        }
        if (countItemsWithTitle(renamedTitle) >= 1) {
            fail(tr("An item named \"%1\" already exists.").arg(renamedTitle));
            return;
        }
    }

    QList<QPair<QString, QString>> pairs;
    if (renaming)
        pairs.append({"title", renamedTitle});
    QSet<QString> seenKeys;
    const bool matchesLoadedDetail = (m_hasDetail && m_detailTitle == title);
    for (const QVariant &entry : fields) {
        const QVariantMap map = entry.toMap();
        const bool isNew = map.value("isNew").toBool();
        const QString rawKey = map.value("key").toString();
        const QString key = isNew ? rawKey.trimmed() : rawKey;
        const QString value = map.value("value").toString();

        if (containsLineBreak(key) || containsLineBreak(value)) {
            fail(tr("Field names and values cannot contain line breaks."));
            return;
        }
        const bool emptyOrUnbackedBlank =
            key.isEmpty() || (!isNew && key.trimmed().isEmpty() && (!matchesLoadedDetail || !m_rawDetailFields.contains(key)));
        if (emptyOrUnbackedBlank || key.contains(QLatin1Char('='))) {
            fail(tr("Field names cannot be empty or contain '='."));
            return;
        }
        if (VaultFields::isReservedInternalKey(key) || key == QLatin1String("title")
            || key == QLatin1String("password")) {
            fail(tr("Reserved internal field names cannot be edited."));
            return;
        }
        if (seenKeys.contains(key)) {
            fail(tr("Field \"%1\" already exists. Edit the existing row instead.").arg(key));
            return;
        }
        seenKeys.insert(key);

        if (map.contains("originalValue") && !isNew) {
            if (value == map.value("originalValue").toString())
                continue;
        } else if (matchesLoadedDetail && m_rawDetailFields.contains(key)) {
            if (value.toUtf8() == m_rawDetailFields.value(key))
                continue;
        }

        pairs.append({key, value});
    }
    if (!newPassword.isEmpty())
        pairs.append({"password", newPassword});

    const QString effectiveType = (!itemType.isEmpty() && (!matchesLoadedDetail || itemType != m_detailItemType))
                                      ? itemType
                                      : QString();

    if (pairs.isEmpty() && effectiveType.isEmpty()) {
        emit editSucceeded(title, requestId);
        return;
    }

    noteActivity();
    setBusy(true);
    setError({});

    const quint64 gen = m_sessionGeneration;
    const QString vault = m_selectedVault;
    QPointer<Backend> self(this);
    const QString savedTitle = renaming ? renamedTitle : title;
    m_client->editItem(vault, m_passphrase, title, effectiveType, pairs,
                       [self, gen, vault, savedTitle, renaming, requestId](VaultVoidResult result) {
                           if (!self)
                               return;
                           if (gen != self->m_sessionGeneration) {
                               self->reconcileStaleWrite(vault, result.ok);
                               return;
                           }
                           if (!self->m_unlocked)
                               return;
                           self->setBusy(false);
                           if (!result.ok) {
                               self->setError(result.error);
                               emit self->editFailed(self->m_errorMessage, requestId);
                               return;
                           }
                           if (renaming && !self->m_selectedTitle.isEmpty()) {
                               self->m_selectedTitle = savedTitle;
                               emit self->selectedTitleChanged();
                           }
                           self->setStatus(StatusKind::ItemSaved, savedTitle);
                           emit self->itemSaved(savedTitle);
                           emit self->editSucceeded(savedTitle, requestId);
                           self->refresh();
                       });
}

void Backend::removeItem(const QString &title) {
    if (!m_unlocked || title.isEmpty())
        return;
    if (countItemsWithTitle(title) > 1) {
        setError(tr("Multiple items share the title \"%1\". Rename duplicates in the vault CLI before opening or editing.")
                     .arg(title));
        return;
    }
    noteActivity();
    setBusy(true);
    setError({});

    const quint64 gen = m_sessionGeneration;
    const QString vault = m_selectedVault;
    QPointer<Backend> self(this);
    m_client->removeItem(vault, m_passphrase, title,
                         [self, gen, vault, title](VaultVoidResult result) {
                             if (!self)
                                 return;
                             if (gen != self->m_sessionGeneration) {
                                 self->reconcileStaleWrite(vault, result.ok);
                                 return;
                             }
                             if (!self->m_unlocked)
                                 return;
                             self->setBusy(false);
                             if (!result.ok) {
                                 self->setError(result.error);
                                 return;
                             }
                             if (self->m_selectedTitle == title) {
                                 self->m_selectedTitle.clear();
                                 self->m_selectedItemId.clear();
                                 emit self->selectedTitleChanged();
                                 self->clearDetail();
                             }
                             self->setStatus(StatusKind::ItemRemoved, title);
                             self->refresh();
                         });
}

QString Backend::generatePassword() const {
    return PasswordGenerator::generate();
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
    if (active && detailReady() && m_hasTotp) {
        if (!totpValid()) {
            clearTotpCode();
            emit totpChanged();
            refreshTotp(true);
        } else {
            m_totpRemaining = totpRemaining();
            emit totpChanged();
        }
    }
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
