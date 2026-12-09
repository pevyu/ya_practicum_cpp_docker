#include <gtest/gtest.h>

#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include "crypto_guard_ctx.h"

using CryptoGuard::CryptoGuardCtx;

// Хелперы для шифровальных тестов
namespace {

constexpr std::string_view kPassword = "12341234";

// Прогон одного направления: шифрование (encrypt=true) или расшифровка.
std::string RunCipher(const std::string &data, std::string_view password, bool encrypt) {
    std::istringstream in(data);
    std::ostringstream out;
    CryptoGuardCtx ctx;
    if (encrypt) {
        ctx.Encrypt(in, out, password);
    } else {
        ctx.Decrypt(in, out, password);
    }
    return out.str();
}

// Полный цикл: зашифровать и расшифровать тем же паролем.
std::string Roundtrip(const std::string &plaintext, std::string_view password) {
    const auto ciphertext = RunCipher(plaintext, password, true);
    return RunCipher(ciphertext, password, false);
}

}  // namespace

// Интерфейс не допускает копирования, но поддерживает noexcept-перемещение
static_assert(!std::is_copy_constructible_v<CryptoGuardCtx>);
static_assert(!std::is_copy_assignable_v<CryptoGuardCtx>);
static_assert(std::is_move_constructible_v<CryptoGuardCtx>);
static_assert(std::is_nothrow_move_constructible_v<CryptoGuardCtx>);

TEST(CryptoGuardCtx, ObjectCanBeCreatedAndMoved) {
    CryptoGuardCtx ctx;
    CryptoGuardCtx moved = std::move(ctx);
    CryptoGuardCtx target;
    target = std::move(moved);
}

// ---------- Checksum ----------

TEST(CryptoGuardCtx, ChecksumMatchesKnownSha256) {
    CryptoGuardCtx ctx;
    std::stringstream data("abc");
    EXPECT_EQ(ctx.CalculateChecksum(data), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(CryptoGuardCtx, ChecksumMatchesKnownSha256Empty) {
    CryptoGuardCtx ctx;
    std::stringstream data;
    EXPECT_EQ(ctx.CalculateChecksum(data), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST(CryptoGuardCtx, ChecksumHandlesDataLargerThanBuffer) {
    CryptoGuardCtx ctx;
    std::stringstream data(std::string(1'000'000, 'a'));
    EXPECT_EQ(ctx.CalculateChecksum(data), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

TEST(CryptoGuardCtx, ChecksumIsStableAcrossCalls) {
    CryptoGuardCtx ctx;
    std::stringstream first("abc");
    EXPECT_EQ(ctx.CalculateChecksum(first), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    std::stringstream second("abc");
    EXPECT_EQ(ctx.CalculateChecksum(second), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(CryptoGuardCtx, ChecksumThrowsOnBadStream) {
    CryptoGuardCtx ctx;
    std::stringstream data;
    data.setstate(std::ios::badbit);
    EXPECT_THROW(ctx.CalculateChecksum(data), std::runtime_error);
}

// ---------- Encrypt / Decrypt ----------

TEST(CryptoGuardCtx, RoundtripPreservesText) {
    const std::string plaintext = "Hello, CryptoGuard!";
    EXPECT_EQ(Roundtrip(plaintext, kPassword), plaintext);
}

// Пустой вход: CBC добавляет один блок чистого padding
TEST(CryptoGuardCtx, RoundtripPreservesEmptyInput) {
    const auto ciphertext = RunCipher("", kPassword, true);
    EXPECT_EQ(ciphertext.size(), 16);
    EXPECT_EQ(Roundtrip("", kPassword), "");
}

// Все 256 значений байта: нулевой и старшие байты — ловушка для
// strlen-обработки и знакового char в прослойке между потоками и EVP
TEST(CryptoGuardCtx, RoundtripPreservesBinaryData) {
    std::string plaintext;
    for (int byte = 0; byte < 256; ++byte) {
        plaintext.push_back(static_cast<char>(byte));
    }
    EXPECT_EQ(Roundtrip(plaintext, kPassword), plaintext);
}

// Данные больше буфера чтения: проверка корректности сборки результата
TEST(CryptoGuardCtx, RoundtripBigData) {
    const std::string plaintext(100'000, 'x');
    EXPECT_EQ(Roundtrip(plaintext, kPassword), plaintext);
}

// Предустановленный badbit: негодный поток роняется fail-fast'ом CheckStreams
// ещё до всякого шифрования
TEST(CryptoGuardCtx, EncryptThrowsOnBadInputStream) {
    std::istringstream in;
    in.setstate(std::ios::badbit);
    std::ostringstream out;
    CryptoGuardCtx ctx;
    ASSERT_ANY_THROW(ctx.Encrypt(in, out, kPassword));
}

TEST(CryptoGuardCtx, EncryptThrowsOnBadOutputStream) {
    std::istringstream in("data");
    std::ostringstream out;
    out.setstate(std::ios::badbit);
    CryptoGuardCtx ctx;
    ASSERT_ANY_THROW(ctx.Encrypt(in, out, kPassword));
}

// failbit: без проверки перед циклом это давало бы ТИХИЙ 16-байтовый
// шифртекст из чистого padding — реальный случай «ifstream не открыл файл»
TEST(CryptoGuardCtx, EncryptThrowsOnFailedInputStream) {
    std::istringstream in;
    in.setstate(std::ios::failbit);
    std::ostringstream out;
    CryptoGuardCtx ctx;
    ASSERT_ANY_THROW(ctx.Encrypt(in, out, kPassword));
}

// eofbit: без проверки перед циклом тело цикла пропускается целиком
// и шифруется «ничего»
TEST(CryptoGuardCtx, EncryptThrowsOnExhaustedInputStream) {
    std::istringstream in("data");
    in.setstate(std::ios::eofbit);
    std::ostringstream out;
    CryptoGuardCtx ctx;
    ASSERT_ANY_THROW(ctx.Encrypt(in, out, kPassword));
}

// Усечённый шифртекст (не кратен 16 байтам): CBC не может разобрать
// неполный финальный блок — детерминированно роняется Final_ex
TEST(CryptoGuardCtx, DecryptThrowsOnTruncatedCiphertext) {
    auto ciphertext = RunCipher("Hello, CryptoGuard!", kPassword, true);
    ciphertext.resize(8);
    ASSERT_ANY_THROW(RunCipher(ciphertext, kPassword, false));
}

// Чужой пароль: последний блок шифртекста расшифровывается в случайные
// байты. PKCS#7 padding оказывается валидным лишь с вероятностью ~1/255,
// поэтому в 99,6% случаев Final_ex бросает "bad decrypt". Тест должен
// проходить в обоих исходах: основной — throw, редкий — мусор,
// не совпадающий с оригиналом.
TEST(CryptoGuardCtx, DecryptWithWrongPasswordDoesNotReturnPlaintext) {
    const std::string plaintext = "Hello, CryptoGuard!";
    const auto ciphertext = RunCipher(plaintext, kPassword, true);

    try {
        const auto garbage = RunCipher(ciphertext, "wrong-password", false);
        // Редкая ветка (~0,4%): padding случайно совпал, расшифровка прошла.
        // Чужой пароль не должен давать доступ к данным — результат обязан
        // отличаться от оригинала.
        ASSERT_NE(garbage, plaintext) << "Wrong password returned the plaintext!";
    } catch (const std::exception &) {
        // Основная ветка (~99,6%): padding не сошёлся — приемлемый исход.
        SUCCEED();
    }
}

// Checksum до шифрования совпадает с checksum после полного раундтрипа
TEST(CryptoGuardCtx, ChecksumUnchangedAfterRoundtrip) {
    CryptoGuardCtx ctx;
    const std::string plaintext = "Hello, CryptoGuard!";

    std::stringstream before(plaintext);
    const auto expected = ctx.CalculateChecksum(before);

    const auto ciphertext = RunCipher(plaintext, kPassword, true);
    const auto restored = RunCipher(ciphertext, kPassword, false);

    std::stringstream after(restored);
    EXPECT_EQ(ctx.CalculateChecksum(after), expected);
}
