#pragma once

#include <QByteArray>
#include <QDir>
#include <QMap>
#include <QProcessEnvironment>
#include <QString>

// Isolates every vault child process (both direct QProcess calls and
// ProcessVaultClient) to subdirectories of a temporary root so the CLI never
// sees ~/.config/vault or any real user state.
class ScopedIsolatedEnv {
public:
    explicit ScopedIsolatedEnv(const QString &root)
        : m_home(root + "/home"),
          m_config(root + "/config"),
          m_data(root + "/data"),
          m_state(root + "/state"),
          m_cache(root + "/cache"),
          m_vaultHome(root + "/vault") {
        QDir dir;
        for (const QString &path : {m_home, m_config, m_data, m_state, m_cache, m_vaultHome})
            m_ready = m_ready && dir.mkpath(path);

        setVar("HOME", m_home);
        setVar("XDG_CONFIG_HOME", m_config);
        setVar("XDG_DATA_HOME", m_data);
        setVar("XDG_STATE_HOME", m_state);
        setVar("XDG_CACHE_HOME", m_cache);
        setVar("VAULT_HOME", m_vaultHome);
        unsetVar("VAULT_PASSPHRASE");
        unsetVar("VAULT_PASSPHRASE_FILE");
        unsetVar("VAULT_RELAY_TOKEN");
        unsetVar("VAULT_ORG_KEY");
    }

    ~ScopedIsolatedEnv() {
        for (auto it = m_saved.cbegin(); it != m_saved.cend(); ++it) {
            if (it.value().present)
                qputenv(it.key().constData(), it.value().value);
            else
                qunsetenv(it.key().constData());
        }
    }

    bool isReady() const { return m_ready; }
    QString home() const { return m_home; }
    QString configHome() const { return m_config; }
    QString vaultHome() const { return m_vaultHome; }

    QProcessEnvironment processEnvironment() const {
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        env.insert("HOME", m_home);
        env.insert("XDG_CONFIG_HOME", m_config);
        env.insert("XDG_DATA_HOME", m_data);
        env.insert("XDG_STATE_HOME", m_state);
        env.insert("XDG_CACHE_HOME", m_cache);
        env.insert("VAULT_HOME", m_vaultHome);
        env.remove("VAULT_PASSPHRASE");
        env.remove("VAULT_PASSPHRASE_FILE");
        env.remove("VAULT_RELAY_TOKEN");
        env.remove("VAULT_ORG_KEY");
        return env;
    }

private:
    struct SavedVar {
        bool present = false;
        QByteArray value;
    };

    void saveOnce(const QByteArray &name) {
        if (m_saved.contains(name))
            return;
        SavedVar entry;
        entry.present = qEnvironmentVariableIsSet(name.constData());
        if (entry.present)
            entry.value = qgetenv(name.constData());
        m_saved.insert(name, entry);
    }

    void setVar(const QByteArray &name, const QString &value) {
        saveOnce(name);
        qputenv(name.constData(), value.toUtf8());
    }

    void unsetVar(const QByteArray &name) {
        saveOnce(name);
        qunsetenv(name.constData());
    }

    bool m_ready = true;
    QString m_home;
    QString m_config;
    QString m_data;
    QString m_state;
    QString m_cache;
    QString m_vaultHome;
    QMap<QByteArray, SavedVar> m_saved;
};
