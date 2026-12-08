// vaultui — desktop password manager client for the vault CLI.

#include <QGuiApplication>
#include <QIcon>
#include <QKeySequence>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QStringList>
#include <QTimer>
#include <QUrl>

#include <cstdio>

#if defined(__linux__)
#include <sys/prctl.h>
#include <sys/resource.h>
#endif

#include "backend.h"
#include "fakevaultclient.h"
#include "theme.h"
#include "translator.h"

namespace {

bool disableCoreDumps() {
#if defined(__linux__)
    rlimit lim{0, 0};
    if (setrlimit(RLIMIT_CORE, &lim) != 0)
        return false;
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
        return false;
#endif
    return true;
}

} // namespace

int main(int argc, char *argv[]) {
    if (!disableCoreDumps()) {
        std::fprintf(stderr, "vaultui: refusing to start because core dumps could not be disabled\n");
        return 1;
    }

    QGuiApplication app(argc, argv);
    app.setApplicationName("vaultui");
    app.setApplicationVersion("0.1.0");

    // Matches the window to vaultui.desktop, so the compositor (Wayland app_id)
    // and the launcher pick up the installed icon. The compiled-in copy covers
    // a run from build/, and needs qt6-svg's icon engine.
    app.setDesktopFileName("vaultui");
    app.setWindowIcon(QIcon::fromTheme("vaultui", QIcon(":/vaultui.svg")));

    QQuickStyle::setStyle("Material");

    // Installed before anything is translated, and every qsTr() binding is
    // re-evaluated when the Omarchy language changes.
    Translator translator;
    app.installTranslator(&translator);

    Theme theme;

    const QStringList args = app.arguments();
    const bool demoLocked = args.contains("--demo");
    const bool demoUnlocked = args.contains("--demo-unlocked");

    VaultClient *client = (demoLocked || demoUnlocked) ? FakeVaultClient::createDemo(&app) : nullptr;
    Backend backend(client);
    app.installEventFilter(&backend);
    QObject::connect(&translator, &Translator::changed, &backend, &Backend::retranslate);

    QQmlApplicationEngine engine;
    QObject::connect(&translator, &Translator::changed, &engine, &QQmlEngine::retranslate);
    engine.rootContext()->setContextProperty("translator", &translator);
    engine.rootContext()->setContextProperty("theme", &theme);
    engine.rootContext()->setContextProperty("backend", &backend);
    engine.load(QUrl("qrc:/Main.qml"));
    if (engine.rootObjects().isEmpty())
        return 1;

    backend.loadVaults();
    if (demoUnlocked) {
        QTimer::singleShot(100, &backend, [&backend] {
            backend.setSelectedVault("personal");
            backend.unlock("demo-passphrase");
        });
    }

    // `omarchy agent look app` runs the app offscreen with these set, to see
    // the window without a display: size it to OMARCHY_LOOK_SIZE when given,
    // press the keys in OMARCHY_LOOK_KEYS through the window's Shortcuts,
    // save it once it has settled, and quit.
    bool screenshotMode = false;
    bool screenshotSaved = false;
    if (const QString shot = qEnvironmentVariable("OMARCHY_LOOK_SCREENSHOT"); !shot.isEmpty()) {
        screenshotMode = true;
        const QStringList size = qEnvironmentVariable("OMARCHY_LOOK_SIZE").split('x');
        if (auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst()); window && size.size() == 2)
            window->resize(size[0].toInt(), size[1].toInt());
        const QStringList keys = qEnvironmentVariable("OMARCHY_LOOK_KEYS").split(' ', Qt::SkipEmptyParts);
        for (int i = 0; i < keys.size(); ++i) {
            QTimer::singleShot(800 + i * 300, &app, [&engine, key = QKeySequence(keys[i])] {
                for (QObject *shortcut : engine.rootObjects().constFirst()->findChildren<QObject *>()) {
                    if (qstrcmp(shortcut->metaObject()->className(), "QQuickShortcut") == 0
                        && shortcut->property("enabled").toBool()
                        && QKeySequence(shortcut->property("sequence").toString()) == key) {
                        QMetaObject::invokeMethod(shortcut, "activated");
                        break;
                    }
                }
            });
        }
        const int delay = qEnvironmentVariableIsSet("OMARCHY_LOOK_DELAY_MS") ? qEnvironmentVariableIntValue("OMARCHY_LOOK_DELAY_MS") : 1500;
        QTimer::singleShot(800 + keys.size() * 300 + delay, &app, [&engine, shot, &screenshotSaved] {
            auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst());
            screenshotSaved = window && window->grabWindow().save(shot);
            QCoreApplication::exit(screenshotSaved ? 0 : 1);
        });
    }

    const int rc = app.exec();
    if (screenshotMode && !screenshotSaved)
        return 1;
    return rc;
}
