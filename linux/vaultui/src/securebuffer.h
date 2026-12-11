#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <cstddef>

#if defined(__linux__) || defined(__GLIBC__)
#include <strings.h>
#endif

namespace SecureBuffer {

// Overwrite raw memory through byte access so strict aliasing holds for any
// trivially copyable backing storage (QByteArray char or QString char16_t).
inline void zeroBytes(void *data, size_t size) {
    if (!data || size == 0)
        return;
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
    explicit_bzero(data, size);
#else
    volatile unsigned char *p = static_cast<volatile unsigned char *>(data);
    for (size_t i = 0; i < size; ++i)
        p[i] = 0;
#endif
}

// Overwrite a byte buffer in place without releasing its storage.
inline void overwriteInPlace(QByteArray &bytes) {
    if (!bytes.isEmpty())
        zeroBytes(bytes.data(), static_cast<size_t>(bytes.size()));
}

// Overwrite a byte buffer in place before releasing it so secrets do not linger
// in freed heap memory.
inline void wipe(QByteArray &bytes) {
    overwriteInPlace(bytes);
    bytes.clear();
}

// Overwrite a QString's detached UTF-16 buffer in place without releasing it.
inline void overwriteInPlace(QString &text) {
    if (!text.isEmpty())
        zeroBytes(text.data(), static_cast<size_t>(text.size()) * sizeof(QChar));
}

// Overwrite a QString's detached UTF-16 buffer in place before clearing it.
// Qt's implicit sharing means another reference may still exist if copied
// earlier, so callers should avoid unnecessary copies of secrets.
inline void wipe(QString &text) {
    overwriteInPlace(text);
    text.clear();
}

inline void wipe(QStringList &list) {
    for (QString &entry : list)
        wipe(entry);
    list.clear();
}

} // namespace SecureBuffer
