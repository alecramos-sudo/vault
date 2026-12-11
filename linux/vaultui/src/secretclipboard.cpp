#include "secretclipboard.h"
#include "securebuffer.h"

#include <QClipboard>
#include <QCryptographicHash>
#include <QGuiApplication>
#include <QMimeData>

namespace {

class QtClipboardAdapter : public ClipboardAdapter {
public:
    void setSecret(const QString &text, const QString &hintMime, const QByteArray &hintValue) override {
        if (QClipboard *cb = QGuiApplication::clipboard()) {
            auto *mime = new QMimeData;
            mime->setText(text);
            mime->setData(hintMime, hintValue);
            cb->setMimeData(mime);
        }
    }

    QString currentText() const override {
        if (const QClipboard *cb = QGuiApplication::clipboard())
            return cb->text();
        return {};
    }

    void clear() override {
        if (QClipboard *cb = QGuiApplication::clipboard())
            cb->clear();
    }
};

} // namespace

SecretClipboard::SecretClipboard(std::unique_ptr<ClipboardAdapter> adapter, int clearDelayMs, QObject *parent)
    : QObject(parent),
      m_adapter(adapter ? std::move(adapter) : std::make_unique<QtClipboardAdapter>()) {
    m_clearTimer.setSingleShot(true);
    m_clearTimer.setInterval(clearDelayMs);
    connect(&m_clearTimer, &QTimer::timeout, this, &SecretClipboard::clearIfUnchanged);
}

SecretClipboard::~SecretClipboard() {
    m_clearTimer.stop();
    SecureBuffer::wipe(m_heldDigest);
}

void SecretClipboard::setClearDelayMs(int ms) {
    m_clearTimer.setInterval(ms);
}

QByteArray SecretClipboard::digest(const QString &value) {
    QByteArray utf8 = value.toUtf8();
    const QByteArray hash = QCryptographicHash::hash(utf8, QCryptographicHash::Sha256);
    SecureBuffer::wipe(utf8);
    return hash;
}

void SecretClipboard::copySecret(const QString &value) {
    if (value.isEmpty())
        return;

    m_adapter->setSecret(value, QString::fromLatin1(kPasswordManagerHintMime),
                         QByteArray(kPasswordManagerHintValue));
    SecureBuffer::wipe(m_heldDigest);
    m_heldDigest = digest(value);
    m_clearTimer.start();
    emit pendingChanged();
}

void SecretClipboard::clearIfUnchanged() {
    m_clearTimer.stop();
    if (m_heldDigest.isEmpty())
        return;

    QString current = m_adapter->currentText();
    QByteArray currentDigest = digest(current);
    SecureBuffer::wipe(current);

    const bool matches = !currentDigest.isEmpty() && currentDigest == m_heldDigest;
    SecureBuffer::wipe(currentDigest);
    SecureBuffer::wipe(m_heldDigest);

    if (matches) {
        m_adapter->clear();
        emit cleared();
    }
    emit pendingChanged();
}
