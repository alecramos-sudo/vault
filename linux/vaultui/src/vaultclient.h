#pragma once

#include <QByteArray>
#include <QList>
#include <QMap>
#include <QObject>
#include <QPair>
#include <QString>
#include <QStringList>
#include <chrono>
#include <functional>

namespace VaultClock {

inline qint64 monotonicNowMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

} // namespace VaultClock

namespace VaultFields {

inline bool isReservedInternalKey(const QString &key) {
    return key == QLatin1String("__deleted__") || key == QLatin1String("__type__")
        || key.startsWith(QLatin1String("__"));
}

} // namespace VaultFields

struct VaultItemSummary {
    QString itemId;
    QString title;
    QString itemType;

    QString displayTitle() const { return title.isEmpty() ? itemId : title; }
};

struct TotpInfo {
    bool valid = false;
    QString code;
    int expiresIn = 0;
    int period = 30;
    int digits = 6;
    QString algorithm;
    qint64 expiresAtMs = 0;
    qint64 fetchedAtMs = 0;
};

struct VaultItemDetail {
    QString title;
    QString itemId;
    QString itemType;
    QMap<QString, QString> fields;
    QStringList passwords;
    TotpInfo otp;
};

template <typename T>
struct VaultResult {
    bool ok = false;
    T value{};
    QString error;
};

struct VaultVoidResult {
    bool ok = false;
    QString error;
};

// Abstract client boundary between the UI backend and the vault CLI engine.
// Every operation is asynchronous so subprocess work never blocks the GUI thread.
// Passphrases and passwords are passed as QByteArray so implementations can
// wipe their buffers immediately after use.
class VaultClient : public QObject {
    Q_OBJECT

public:
    explicit VaultClient(QObject *parent = nullptr) : QObject(parent) {}
    ~VaultClient() override = default;

    virtual void listVaults(std::function<void(VaultResult<QStringList>)> callback) = 0;

    virtual void listItems(const QString &vault, QByteArray passphrase,
                           std::function<void(VaultResult<QList<VaultItemSummary>>)> callback) = 0;

    virtual void getItem(const QString &vault, QByteArray passphrase, const QString &title,
                         std::function<void(VaultResult<VaultItemDetail>)> callback) = 0;

    virtual void getTotp(const QString &vault, QByteArray passphrase, const QString &title,
                         std::function<void(VaultResult<TotpInfo>)> callback) = 0;

    virtual void addItem(const QString &vault, QByteArray passphrase, const QString &title,
                         const QString &itemType, const QList<QPair<QString, QString>> &fields,
                         QByteArray password, std::function<void(VaultVoidResult)> callback) = 0;

    virtual void editItem(const QString &vault, QByteArray passphrase, const QString &title,
                          const QString &itemType, const QList<QPair<QString, QString>> &fields,
                          std::function<void(VaultVoidResult)> callback) = 0;

    virtual void removeItem(const QString &vault, QByteArray passphrase, const QString &title,
                            std::function<void(VaultVoidResult)> callback) = 0;
};
