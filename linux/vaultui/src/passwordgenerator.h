#pragma once

#include <QString>

namespace PasswordGenerator {

constexpr int kDefaultLength = 24;
constexpr int kMinimumLength = 8;
constexpr int kMaximumLength = 128;

// A random password drawn from the operating system's CSPRNG, with at least
// one lowercase letter, uppercase letter, digit and symbol. The length is
// clamped to [kMinimumLength, kMaximumLength].
QString generate(int length = kDefaultLength);

} // namespace PasswordGenerator
