#include "passwordgenerator.h"

#include <QRandomGenerator>
#include <QStringView>
#include <algorithm>

namespace PasswordGenerator {

namespace {

// No space, quote or backslash, so a generated password survives being pasted
// into a shell, a config file or a form that trims.
constexpr QStringView kLower = u"abcdefghijklmnopqrstuvwxyz";
constexpr QStringView kUpper = u"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
constexpr QStringView kDigits = u"0123456789";
constexpr QStringView kSymbols = u"!#$%&()*+,-./:;<=>?@[]^_{|}~";

QChar pick(QRandomGenerator *rng, QStringView set) {
    return set.at(static_cast<qsizetype>(rng->bounded(static_cast<quint32>(set.size()))));
}

} // namespace

QString generate(int length) {
    length = std::clamp(length, kMinimumLength, kMaximumLength);
    QRandomGenerator *rng = QRandomGenerator::system();
    QString all;
    for (QStringView set : {kLower, kUpper, kDigits, kSymbols})
        all.append(set);

    QString out;
    out.reserve(length);
    out += pick(rng, kLower);
    out += pick(rng, kUpper);
    out += pick(rng, kDigits);
    out += pick(rng, kSymbols);
    while (out.size() < length)
        out += pick(rng, all);

    // Fisher-Yates, so the guaranteed classes don't always lead.
    for (qsizetype i = out.size() - 1; i > 0; --i) {
        const auto j = static_cast<qsizetype>(rng->bounded(static_cast<quint32>(i + 1)));
        std::swap(out[i], out[j]);
    }
    return out;
}

} // namespace PasswordGenerator
