#include "processvaultclient.h"
#include "securebuffer.h"

#include <QEventLoopLocker>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcess>
#include <QProcessEnvironment>
#include <QStandardPaths>
#include <QTimer>
#include <cmath>
#include <memory>

#if defined(__linux__)
#include <sys/resource.h>
#endif

namespace {

// Wait at most 30 seconds for a single CLI command (Argon2id unlock plus SQLite
// I/O is well under a second normally; a stalled child must not hang forever).
constexpr int kProcessTimeoutMs = 30000;

QString resolveCandidate(const QString &candidate) {
    if (candidate.isEmpty())
        return {};
    if (candidate.contains(QLatin1Char('/'))) {
        const QFileInfo info(candidate);
        return (info.isFile() && info.isExecutable()) ? info.absoluteFilePath() : QString();
    }
    return QStandardPaths::findExecutable(candidate);
}

bool parsePositiveInt64(const QJsonValue &val, qint64 *out) {
    if (!val.isDouble())
        return false;
    const double d = val.toDouble();
    // 2^63 is the first double outside signed 64-bit integer range; every finite
    // integral double in [1.0, 2^63) converts to qint64 without UB.
    constexpr double kInt64UpperExclusive = 9223372036854775808.0;
    if (!std::isfinite(d) || std::trunc(d) != d || d < 1.0 || d >= kInt64UpperExclusive)
        return false;
    *out = static_cast<qint64>(d);
    return true;
}

} // namespace

ProcessVaultClient::ProcessVaultClient(const QString &binaryPath, const QString &vaultHome,
                                       const QString &dbPath, QObject *parent)
    : VaultClient(parent), m_binaryPath(binaryPath), m_vaultHome(vaultHome), m_dbPath(dbPath) {}

QString ProcessVaultClient::resolveBinary() const {
    if (!m_binaryPath.isEmpty())
        return resolveCandidate(m_binaryPath);
    const QString fromEnv = qEnvironmentVariable("VAULT_BIN");
    if (!fromEnv.isEmpty())
        return resolveCandidate(fromEnv);
    return QStandardPaths::findExecutable("vault");
}

bool ProcessVaultClient::containsLineBreak(const QByteArray &data) {
    return data.contains('\n') || data.contains('\r');
}

bool ProcessVaultClient::containsLineBreak(const QString &text) {
    return text.contains(QLatin1Char('\n')) || text.contains(QLatin1Char('\r'));
}

TotpInfo ProcessVaultClient::parseOtp(const QJsonObject &obj, qint64 fetchedAtMs) {
    TotpInfo info;
    if (obj.isEmpty())
        return info;
    info.code = obj.value("code").toString();
    info.expiresIn = obj.value("expiresIn").toInt(0);
    info.period = obj.value("period").toInt(30);
    info.digits = obj.value("digits").toInt(6);
    info.algorithm = obj.value("algorithm").toString();
    qint64 absExpiry = 0;
    if (parsePositiveInt64(obj.value("expiresAtMs"), &absExpiry)) {
        info.expiresAtMs = absExpiry;
    } else if (parsePositiveInt64(obj.value("expiresAt"), &absExpiry)) {
        info.expiresAtMs = (absExpiry < 100000000000LL) ? absExpiry * 1000 : absExpiry;
    }
    info.fetchedAtMs = fetchedAtMs;
    info.valid = !info.code.isEmpty();
    return info;
}

void ProcessVaultClient::runCommand(const QString &vault, bool includeVaultSelector,
                                    bool usesStdinSecrets, const QStringList &subArgs,
                                    QByteArray stdinPayload, bool holdEventLoop,
                                    std::function<void(CommandOutcome)> callback) {
    const QString binary = resolveBinary();
    if (binary.isEmpty()) {
        SecureBuffer::wipe(stdinPayload);
        QTimer::singleShot(0, this, [cb = std::move(callback)]() {
            CommandOutcome out;
            out.error = tr("Vault CLI binary not found. Put 'vault' on PATH or set VAULT_BIN.");
            cb(std::move(out));
        });
        return;
    }

    QStringList args{"--json"};
    if (usesStdinSecrets)
        args << "--passphrase-stdin";
    if (includeVaultSelector) {
        if (!m_dbPath.isEmpty())
            args << "--db" << m_dbPath;
        else if (!vault.isEmpty())
            args << "--vault" << vault;
    }
    args += subArgs;

    auto *proc = new QProcess(this);
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    // Strip ambient passphrase variables so stdin is the sole secret channel.
    env.remove("VAULT_PASSPHRASE");
    env.remove("VAULT_PASSPHRASE_FILE");
    if (!m_vaultHome.isEmpty())
        env.insert("VAULT_HOME", m_vaultHome);
    proc->setProcessEnvironment(env);
#if defined(__linux__)
    proc->setChildProcessModifier([] {
        rlimit lim{0, 0};
        setrlimit(RLIMIT_CORE, &lim);
    });
#endif

    auto payload = std::make_shared<QByteArray>(std::move(stdinPayload));
    auto done = std::make_shared<bool>(false);
    auto locker = holdEventLoop ? std::make_shared<QEventLoopLocker>() : std::shared_ptr<QEventLoopLocker>();
    auto cbPtr = std::make_shared<std::function<void(CommandOutcome)>>(std::move(callback));

    auto *timeout = new QTimer(proc);
    timeout->setSingleShot(true);
    timeout->setInterval(kProcessTimeoutMs);

    auto finish = [proc, timeout, payload, done, locker, cbPtr](CommandOutcome outcome) mutable {
        if (*done)
            return;
        *done = true;
        timeout->stop();
        SecureBuffer::wipe(*payload);
        auto cb = std::move(*cbPtr);
        proc->deleteLater();
        locker.reset();
        if (cb)
            cb(std::move(outcome));
    };

    connect(timeout, &QTimer::timeout, proc, [proc, finish]() mutable {
        proc->kill();
        CommandOutcome out;
        out.error = tr("Vault command timed out.");
        finish(std::move(out));
    });

    connect(proc, &QProcess::started, proc, [proc, payload, usesStdinSecrets]() {
        if (usesStdinSecrets && !payload->isEmpty())
            proc->write(*payload);
        SecureBuffer::wipe(*payload);
        proc->closeWriteChannel();
    });

    connect(proc, &QProcess::errorOccurred, proc, [proc, finish](QProcess::ProcessError err) mutable {
        if (err == QProcess::FailedToStart) {
            CommandOutcome out;
            out.error = tr("Could not start the vault CLI.");
            finish(std::move(out));
        }
    });

    connect(proc, &QProcess::finished, proc,
            [proc, finish](int exitCode, QProcess::ExitStatus exitStatus) mutable {
                QByteArray rawOut = proc->readAllStandardOutput();
                QByteArray rawErr = proc->readAllStandardError();

                // The CLI emits one JSON envelope per command on stdout.
                QByteArray firstLine;
                for (const QByteArray &line : rawOut.split('\n')) {
                    const QByteArray trimmed = line.trimmed();
                    if (!trimmed.isEmpty()) {
                        firstLine = trimmed;
                        break;
                    }
                }
                SecureBuffer::wipe(rawOut);

                CommandOutcome out;
                if (firstLine.isEmpty()) {
                    const QString errText = QString::fromUtf8(rawErr).trimmed();
                    SecureBuffer::wipe(rawErr);
                    if (exitStatus != QProcess::NormalExit)
                        out.error = tr("Vault CLI exited unexpectedly.");
                    else
                        out.error = errText.isEmpty() ? tr("Vault CLI produced no output.") : errText;
                    finish(std::move(out));
                    return;
                }
                SecureBuffer::wipe(rawErr);

                QJsonParseError parseError;
                const QJsonDocument doc = QJsonDocument::fromJson(firstLine, &parseError);
                SecureBuffer::wipe(firstLine);

                if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
                    out.error = tr("Could not parse vault CLI output.");
                    finish(std::move(out));
                    return;
                }

                const QJsonObject obj = doc.object();
                if (!obj.value("ok").toBool(false)) {
                    const QString msg = obj.value("error").toString();
                    out.error = msg.isEmpty() ? tr("Vault command failed (exit %1).").arg(exitCode) : msg;
                    finish(std::move(out));
                    return;
                }

                out.ok = true;
                out.object = obj;
                finish(std::move(out));
            });

    timeout->start();
    proc->start(binary, args, QIODevice::ReadWrite);
}

void ProcessVaultClient::listVaults(std::function<void(VaultResult<QStringList>)> callback) {
    runCommand({}, false, false, {"vaults"}, {}, false,
               [cb = std::move(callback)](CommandOutcome outcome) {
                   VaultResult<QStringList> result;
                   if (!outcome.ok) {
                       result.error = outcome.error;
                       cb(std::move(result));
                       return;
                   }
                   const QJsonArray arr = outcome.object.value("vaults").toArray();
                   for (const QJsonValue &v : arr) {
                       if (v.isString())
                           result.value << v.toString();
                   }
                   result.ok = true;
                   cb(std::move(result));
               });
}

void ProcessVaultClient::listItems(const QString &vault, QByteArray passphrase,
                                   std::function<void(VaultResult<QList<VaultItemSummary>>)> callback) {
    if (containsLineBreak(passphrase)) {
        SecureBuffer::wipe(passphrase);
        QTimer::singleShot(0, this, [cb = std::move(callback)]() {
            VaultResult<QList<VaultItemSummary>> result;
            result.error = tr("Passphrase cannot contain line breaks.");
            cb(std::move(result));
        });
        return;
    }

    QByteArray payload = std::move(passphrase);
    payload.append('\n');

    runCommand(vault, true, true, {"list"}, std::move(payload), false,
               [cb = std::move(callback)](CommandOutcome outcome) {
                   VaultResult<QList<VaultItemSummary>> result;
                   if (!outcome.ok) {
                       result.error = outcome.error;
                       cb(std::move(result));
                       return;
                   }
                   const QJsonArray arr = outcome.object.value("items").toArray();
                   for (const QJsonValue &v : arr) {
                       const QJsonObject obj = v.toObject();
                       VaultItemSummary summary;
                       summary.itemId = obj.value("itemId").toString();
                       summary.title = obj.value("title").toString();
                       summary.itemType = obj.value("itemType").toString("login");
                       result.value.append(std::move(summary));
                   }
                   result.ok = true;
                   cb(std::move(result));
               });
}

void ProcessVaultClient::getItem(const QString &vault, QByteArray passphrase, const QString &title,
                                 std::function<void(VaultResult<VaultItemDetail>)> callback) {
    if (containsLineBreak(passphrase)) {
        SecureBuffer::wipe(passphrase);
        QTimer::singleShot(0, this, [cb = std::move(callback)]() {
            VaultResult<VaultItemDetail> result;
            result.error = tr("Passphrase cannot contain line breaks.");
            cb(std::move(result));
        });
        return;
    }

    QByteArray payload = std::move(passphrase);
    payload.append('\n');

    const qint64 startedAtMs = VaultClock::monotonicNowMs();
    runCommand(vault, true, true, {"get", "--", title}, std::move(payload), false,
               [cb = std::move(callback), startedAtMs](CommandOutcome outcome) {
                   VaultResult<VaultItemDetail> result;
                   if (!outcome.ok) {
                       result.error = outcome.error;
                       cb(std::move(result));
                       return;
                   }
                   VaultItemDetail detail;
                   detail.title = outcome.object.value("title").toString();
                   detail.itemId = outcome.object.value("itemId").toString();
                   detail.itemType = outcome.object.value("itemType").toString("login");

                   const QJsonObject fieldsObj = outcome.object.value("fields").toObject();
                   for (auto it = fieldsObj.begin(); it != fieldsObj.end(); ++it)
                       detail.fields.insert(it.key(), it.value().toString());

                   const QJsonArray pwArr = outcome.object.value("passwords").toArray();
                   for (const QJsonValue &v : pwArr) {
                       if (v.isString())
                           detail.passwords << v.toString();
                   }

                   if (outcome.object.value("otp").isObject())
                       detail.otp = parseOtp(outcome.object.value("otp").toObject(), startedAtMs);

                   result.ok = true;
                   result.value = std::move(detail);
                   cb(std::move(result));
               });
}

void ProcessVaultClient::getTotp(const QString &vault, QByteArray passphrase, const QString &title,
                                 std::function<void(VaultResult<TotpInfo>)> callback) {
    if (containsLineBreak(passphrase)) {
        SecureBuffer::wipe(passphrase);
        QTimer::singleShot(0, this, [cb = std::move(callback)]() {
            VaultResult<TotpInfo> result;
            result.error = tr("Passphrase cannot contain line breaks.");
            cb(std::move(result));
        });
        return;
    }

    QByteArray payload = std::move(passphrase);
    payload.append('\n');

    const qint64 startedAtMs = VaultClock::monotonicNowMs();
    runCommand(vault, true, true, {"totp", "--", title}, std::move(payload), false,
               [cb = std::move(callback), startedAtMs](CommandOutcome outcome) {
                   VaultResult<TotpInfo> result;
                   if (!outcome.ok) {
                       result.error = outcome.error;
                       cb(std::move(result));
                       return;
                   }
                   result.value = parseOtp(outcome.object, startedAtMs);
                   result.ok = result.value.valid;
                   if (!result.ok)
                       result.error = tr("No TOTP code returned.");
                   cb(std::move(result));
               });
}

void ProcessVaultClient::addItem(const QString &vault, QByteArray passphrase, const QString &title,
                                 const QString &itemType, const QList<QPair<QString, QString>> &fields,
                                 QByteArray password, std::function<void(VaultVoidResult)> callback) {
    auto failEarly = [this, &passphrase, &password, &callback](const QString &message) {
        SecureBuffer::wipe(passphrase);
        SecureBuffer::wipe(password);
        QTimer::singleShot(0, this, [cb = std::move(callback), message]() {
            cb({false, message});
        });
    };

    if (containsLineBreak(passphrase)) {
        failEarly(tr("Passphrase cannot contain line breaks."));
        return;
    }
    if (containsLineBreak(password)) {
        failEarly(tr("Password cannot contain line breaks."));
        return;
    }
    for (const auto &entry : fields) {
        if (containsLineBreak(entry.first) || containsLineBreak(entry.second)) {
            failEarly(tr("Field names and values cannot contain line breaks."));
            return;
        }
        if (entry.first.isEmpty() || entry.first.contains(QLatin1Char('='))) {
            failEarly(tr("Field names cannot be empty or contain '='."));
            return;
        }
        if (VaultFields::isReservedInternalKey(entry.first) || entry.first == QLatin1String("title")
            || entry.first == QLatin1String("password")) {
            failEarly(tr("Reserved internal field names cannot be edited."));
            return;
        }
    }

    QStringList args{"add"};
    if (!itemType.isEmpty())
        args << "--type" << itemType;

    QByteArray payload = std::move(passphrase);
    payload.append('\n');

    if (!fields.isEmpty()) {
        args << "--field-stdin" << QString::number(fields.size());
        for (const auto &entry : fields) {
            payload.append(entry.first.toUtf8());
            payload.append('=');
            payload.append(entry.second.toUtf8());
            payload.append('\n');
        }
    }

    if (!password.isEmpty()) {
        args << "--password";
        payload.append(password);
        payload.append('\n');
    }
    SecureBuffer::wipe(password);

    args << "--" << title;

    runCommand(vault, true, true, args, std::move(payload), true,
               [cb = std::move(callback)](CommandOutcome outcome) {
                   cb({outcome.ok, outcome.error});
               });
}

void ProcessVaultClient::editItem(const QString &vault, QByteArray passphrase, const QString &title,
                                  const QString &itemType, const QList<QPair<QString, QString>> &fields,
                                  std::function<void(VaultVoidResult)> callback) {
    auto failEarly = [this, &passphrase, &callback](const QString &message) {
        SecureBuffer::wipe(passphrase);
        QTimer::singleShot(0, this, [cb = std::move(callback), message]() {
            cb({false, message});
        });
    };

    if (containsLineBreak(passphrase)) {
        failEarly(tr("Passphrase cannot contain line breaks."));
        return;
    }
    for (const auto &entry : fields) {
        if (containsLineBreak(entry.first) || containsLineBreak(entry.second)) {
            failEarly(tr("Field names and values cannot contain line breaks."));
            return;
        }
        if (entry.first.isEmpty() || entry.first.contains(QLatin1Char('='))) {
            failEarly(tr("Field names cannot be empty or contain '='."));
            return;
        }
        // title=... is how the CLI renames an item, so only the internal keys are refused.
        if (VaultFields::isReservedInternalKey(entry.first)) {
            failEarly(tr("Reserved internal field names cannot be edited."));
            return;
        }
    }

    QStringList args{"edit"};
    if (!itemType.isEmpty())
        args << "--type" << itemType;

    QByteArray payload = std::move(passphrase);
    payload.append('\n');

    if (!fields.isEmpty()) {
        args << "--field-stdin" << QString::number(fields.size());
        for (const auto &entry : fields) {
            payload.append(entry.first.toUtf8());
            payload.append('=');
            payload.append(entry.second.toUtf8());
            payload.append('\n');
        }
    }

    args << "--" << title;

    runCommand(vault, true, true, args, std::move(payload), true,
               [cb = std::move(callback)](CommandOutcome outcome) {
                   cb({outcome.ok, outcome.error});
               });
}

void ProcessVaultClient::removeItem(const QString &vault, QByteArray passphrase, const QString &title,
                                    std::function<void(VaultVoidResult)> callback) {
    if (containsLineBreak(passphrase)) {
        SecureBuffer::wipe(passphrase);
        QTimer::singleShot(0, this, [cb = std::move(callback)]() {
            cb({false, tr("Passphrase cannot contain line breaks.")});
        });
        return;
    }

    QByteArray payload = std::move(passphrase);
    payload.append('\n');

    runCommand(vault, true, true, {"rm", "--", title}, std::move(payload), true,
               [cb = std::move(callback)](CommandOutcome outcome) {
                   cb({outcome.ok, outcome.error});
               });
}
