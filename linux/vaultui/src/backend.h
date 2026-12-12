#pragma once

#include "secretclipboard.h"
#include "vaultclient.h"

#include <QByteArray>
#include <QElapsedTimer>
#include <QObject>
#include <QTimer>
#include <QVariantList>

// Application state and vault actions exposed to QML as `backend`.
// Holds the session passphrase in memory only while unlocked, wipes all secret
// buffers on lock or idle timeout, and delegates every vault operation to the
// injected VaultClient asynchronously.
class Backend : public QObject {
    Q_OBJECT

    Q_PROPERTY(bool unlocked READ unlocked NOTIFY unlockedChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(QStringList vaults READ vaults NOTIFY vaultsChanged)
    Q_PROPERTY(bool hasVaults READ hasVaults NOTIFY vaultsChanged)
    Q_PROPERTY(QString selectedVault READ selectedVault WRITE setSelectedVault NOTIFY selectedVaultChanged)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY errorMessageChanged)
    Q_PROPERTY(QString statusMessage READ statusMessage NOTIFY statusMessageChanged)

    Q_PROPERTY(QString searchQuery READ searchQuery WRITE setSearchQuery NOTIFY searchQueryChanged)
    Q_PROPERTY(QVariantList filteredItems READ filteredItems NOTIFY itemsChanged)
    Q_PROPERTY(int totalItemCount READ totalItemCount NOTIFY itemsChanged)
    Q_PROPERTY(QString selectedTitle READ selectedTitle NOTIFY selectedTitleChanged)
    Q_PROPERTY(QString selectedItemId READ selectedItemId NOTIFY selectedTitleChanged)

    Q_PROPERTY(bool detailLoading READ detailLoading NOTIFY detailChanged)
    Q_PROPERTY(bool hasDetail READ hasDetail NOTIFY detailChanged)
    Q_PROPERTY(bool detailReady READ detailReady NOTIFY detailChanged)
    Q_PROPERTY(QString detailTitle READ detailTitle NOTIFY detailChanged)
    Q_PROPERTY(QString detailItemId READ detailItemId NOTIFY detailChanged)
    Q_PROPERTY(QString detailItemType READ detailItemType NOTIFY detailChanged)
    Q_PROPERTY(QString detailUsername READ detailUsername NOTIFY detailChanged)
    Q_PROPERTY(QVariantList detailFields READ detailFields NOTIFY detailChanged)
    Q_PROPERTY(QStringList detailPasswords READ detailPasswords NOTIFY detailChanged)
    Q_PROPERTY(bool passwordRevealed READ passwordRevealed NOTIFY passwordRevealedChanged)
    Q_PROPERTY(bool hasTotp READ hasTotp NOTIFY totpChanged)
    Q_PROPERTY(bool totpValid READ totpValid NOTIFY totpChanged)
    Q_PROPERTY(bool totpFailed READ totpFailed NOTIFY totpChanged)
    Q_PROPERTY(QString totpCode READ totpCode NOTIFY totpChanged)
    Q_PROPERTY(int totpRemaining READ totpRemaining NOTIFY totpChanged)
    Q_PROPERTY(int totpPeriod READ totpPeriod NOTIFY totpChanged)
    Q_PROPERTY(bool clipboardPending READ clipboardPending NOTIFY clipboardPendingChanged)

public:
    static constexpr int kDefaultIdleTimeoutMs = 5 * 60 * 1000;
    static constexpr int kDefaultTotpRetryBaseMs = 2000;
    static constexpr int kMaxTotpRetries = 3;

    explicit Backend(VaultClient *client = nullptr, SecretClipboard *clipboard = nullptr,
                     QObject *parent = nullptr);
    ~Backend() override;

    bool unlocked() const { return m_unlocked; }
    bool busy() const { return m_busy; }
    QStringList vaults() const { return m_vaults; }
    bool hasVaults() const { return !m_vaults.isEmpty(); }
    QString selectedVault() const { return m_selectedVault; }
    QString errorMessage() const { return m_errorMessage; }
    QString statusMessage() const { return m_statusMessage; }

    QString searchQuery() const { return m_searchQuery; }
    QVariantList filteredItems() const { return m_filteredItems; }
    int totalItemCount() const { return static_cast<int>(m_items.size()); }
    QString selectedTitle() const { return m_selectedTitle; }
    QString selectedItemId() const { return m_selectedItemId; }

    bool detailLoading() const { return m_detailLoading; }
    bool hasDetail() const { return m_hasDetail; }
    bool detailReady() const;
    QString detailTitle() const { return m_detailTitle; }
    QString detailItemId() const { return m_detailItemId; }
    QString detailItemType() const { return m_detailItemType; }
    QString detailUsername() const;
    QVariantList detailFields() const;
    Q_INVOKABLE QVariantList editableFields() const;
    QStringList detailPasswords() const;
    bool passwordRevealed() const { return m_passwordRevealed; }
    bool hasTotp() const { return m_hasTotp; }
    bool totpValid() const;
    bool totpFailed() const { return m_totpFailed; }
    QString totpCode() const;
    int totpRemaining() const;
    int totpPeriod() const { return m_totpPeriod; }
    bool clipboardPending() const { return m_clipboard && m_clipboard->hasPendingClear(); }

    int idleTimeoutMs() const { return m_idleTimer.interval(); }
    void setIdleTimeoutMs(int ms);
    void setTotpRetryBaseMs(int ms) { m_totpRetryBaseMs = ms; }
    bool hasCachedPassphrase() const { return !m_passphrase.isEmpty(); }
    bool hasCachedDetailSecrets() const;

    Q_INVOKABLE void loadVaults();
    Q_INVOKABLE void setSelectedVault(const QString &vault);
    Q_INVOKABLE void unlock(const QString &passphrase);
    Q_INVOKABLE void lock();
    Q_INVOKABLE void refresh();

    Q_INVOKABLE void setSearchQuery(const QString &query);
    Q_INVOKABLE void selectItem(const QString &title);
    Q_INVOKABLE void selectItemById(const QString &itemId);
    Q_INVOKABLE void selectIndex(int index);
    Q_INVOKABLE void togglePasswordRevealed();
    Q_INVOKABLE void retryTotp();

    Q_INVOKABLE void copyUsername();
    Q_INVOKABLE void copyPassword(int index = 0);
    Q_INVOKABLE void copyTotp();
    Q_INVOKABLE void copyField(const QString &key);

    Q_INVOKABLE void addItem(const QString &title, const QString &itemType, const QString &username,
                             const QString &password, const QString &totp, const QString &url,
                             const QString &notes, int requestId = 0);
    // A non-empty newTitle different from title renames the item.
    Q_INVOKABLE void editItem(const QString &title, const QString &itemType, const QVariantList &fields,
                              const QString &newPassword, int requestId = 0, const QString &newTitle = {});
    Q_INVOKABLE void removeItem(const QString &title);
    Q_INVOKABLE QString generatePassword() const;

    Q_INVOKABLE void noteActivity();
    Q_INVOKABLE void setWindowActive(bool active);
    Q_INVOKABLE void clearError();
    Q_INVOKABLE void retranslate();

    bool eventFilter(QObject *watched, QEvent *event) override;

signals:
    void unlockedChanged();
    void busyChanged();
    void vaultsChanged();
    void selectedVaultChanged();
    void errorMessageChanged();
    void statusMessageChanged();
    void searchQueryChanged();
    void itemsChanged();
    void selectedTitleChanged();
    void detailChanged();
    void passwordRevealedChanged();
    void totpChanged();
    void clipboardPendingChanged();
    void itemSaved(const QString &title);
    void addSucceeded(const QString &title, int requestId = 0);
    void addFailed(const QString &error, int requestId = 0);
    void editSucceeded(const QString &title, int requestId = 0);
    void editFailed(const QString &error, int requestId = 0);

private:
    enum class StatusKind {
        None,
        AutoLocked,
        CopiedUsername,
        CopiedPassword,
        CopiedTotp,
        CopiedField,
        ClipboardCleared,
        ItemAdded,
        ItemSaved,
        ItemRemoved,
    };

    void setBusy(bool busy);
    void setError(const QString &error);
    void setStatus(StatusKind kind, const QString &arg = {}, bool autoClear = true);
    QString formatStatus() const;
    int countItemsWithTitle(const QString &title) const;
    const VaultItemSummary *findItemById(const QString &itemId) const;
    void rebuildFilteredItems(const QString &preferredItemId = {}, const QString &preferredTitle = {},
                              bool forceReloadDetail = true);
    void loadDetail(const QString &itemId, const QString &rawTitle);
    void refreshTotp(bool force = false);
    void applyTotpInfo(const TotpInfo &otp);
    qint64 totpRemainingMs() const;
    void clearTotpCode();
    void scheduleTotpRetry();
    void clearDetailData();
    void clearDetail();
    void wipeAllSecrets();
    void reconcileStaleWrite(const QString &vault, bool ok);
    void lockInternal(bool dueToIdle);
    void updateTotpTimer();

    VaultClient *m_client = nullptr;
    SecretClipboard *m_clipboard = nullptr;

    quint64 m_sessionGeneration = 0;
    quint64 m_refreshSequence = 0;
    quint64 m_detailGeneration = 0;
    quint64 m_totpGeneration = 0;

    bool m_unlocked = false;
    bool m_unlockInFlight = false;
    bool m_refreshAfterUnlock = false;
    bool m_busy = false;
    bool m_windowActive = true;
    QStringList m_vaults;
    QString m_selectedVault;
    QByteArray m_passphrase;

    QString m_errorMessage;
    StatusKind m_statusKind = StatusKind::None;
    QString m_statusArg;
    QString m_statusMessage;

    QList<VaultItemSummary> m_items;
    QVariantList m_filteredItems;
    QString m_searchQuery;
    QString m_selectedTitle;
    QString m_selectedItemId;

    bool m_detailLoading = false;
    QString m_loadingItemId;
    bool m_hasDetail = false;
    QString m_detailTitle;
    QString m_detailItemId;
    QString m_detailItemType;
    // Sole wipeable backing stores for cached secrets (UTF-8 QByteArray, refcount 1).
    QMap<QString, QByteArray> m_rawDetailFields;
    QList<QByteArray> m_rawDetailPasswords;
    bool m_passwordRevealed = false;

    bool m_hasTotp = false;
    bool m_totpInFlight = false;
    bool m_totpFailed = false;
    int m_totpRetryCount = 0;
    int m_totpRetryBaseMs = kDefaultTotpRetryBaseMs;
    QByteArray m_totpCode;
    int m_totpRemaining = 0;
    int m_totpPeriod = 30;
    bool m_totpHasAbsoluteExpiry = false;
    qint64 m_totpExpiresAtEpochMs = 0;
    qint64 m_totpExpiresAtMonotonicMs = 0;

    QTimer m_idleTimer;
    QTimer m_totpTimer;
    QTimer m_totpRetryTimer;
    QTimer m_statusTimer;
    QElapsedTimer m_lastActivityTick;
};
