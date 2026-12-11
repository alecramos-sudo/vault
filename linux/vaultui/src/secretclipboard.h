#pragma once

#include <QByteArray>
#include <QObject>
#include <QString>
#include <QTimer>
#include <memory>

// Thin adapter over QClipboard so unit tests can inspect offered MIME types
// and simulate external clipboard overwrites without touching the desktop's.
class ClipboardAdapter {
public:
    virtual ~ClipboardAdapter() = default;
    virtual void setSecret(const QString &text, const QString &hintMime, const QByteArray &hintValue) = 0;
    virtual QString currentText() const = 0;
    virtual void clear() = 0;
};

// Copies secrets with `x-kde-passwordManagerHint` = `secret` so clipboard
// history tools skip them, and clears the clipboard after 30 seconds only if
// the clipboard still holds that same value. Only a SHA-256 digest of the
// copied secret is retained in memory for the comparison.
class SecretClipboard : public QObject {
    Q_OBJECT

public:
    static constexpr int kDefaultClearDelayMs = 30000;
    static constexpr const char *kPasswordManagerHintMime = "x-kde-passwordManagerHint";
    static constexpr const char *kPasswordManagerHintValue = "secret";

    explicit SecretClipboard(std::unique_ptr<ClipboardAdapter> adapter = {},
                             int clearDelayMs = kDefaultClearDelayMs,
                             QObject *parent = nullptr);
    ~SecretClipboard() override;

    void copySecret(const QString &value);
    void clearIfUnchanged();
    bool hasPendingClear() const { return m_clearTimer.isActive(); }
    int clearDelayMs() const { return m_clearTimer.interval(); }
    void setClearDelayMs(int ms);

signals:
    void pendingChanged();
    void cleared();

private:
    static QByteArray digest(const QString &value);

    std::unique_ptr<ClipboardAdapter> m_adapter;
    QByteArray m_heldDigest;
    QTimer m_clearTimer;
};
