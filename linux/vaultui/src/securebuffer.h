#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <cstdint>
#include <cstring>

#if defined(__linux__) || defined(__GLIBC__)
#include <strings.h>
#endif

namespace SecureBuffer {

// Overwrite a byte buffer in place before releasing it so secrets do not linger
// in freed heap memory.
inline void wipe(QByteArray &bytes) {
    if (!bytes.isEmpty()) {
        char *data = bytes.data();
        const size_t size = static_cast<size_t>(bytes.size());
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
        explicit_bzero(data, size);
#else
        volatile unsigned char *p = reinterpret_cast<volatile unsigned char *>(data);
        for (size_t i = 0; i < size; ++i)
            p[i] = 0;
#endif
    }
    bytes.clear();
}

// Overwrite a QString's detached UTF-16 buffer in place before clearing it.
// Qt's implicit sharing means another reference may still exist if copied
// earlier, so callers should avoid unnecessary copies of secrets.
inline void wipe(QString &text) {
    if (!text.isEmpty()) {
        QChar *data = text.data();
        const qsizetype size = text.size();
        volatile uint16_t *p = reinterpret_cast<volatile uint16_t *>(data);
        for (qsizetype i = 0; i < size; ++i)
            p[i] = 0;
    }
    text.clear();
}

inline void wipe(QStringList &list) {
    for (QString &entry : list)
        wipe(entry);
    list.clear();
}

} // namespace SecureBuffer
