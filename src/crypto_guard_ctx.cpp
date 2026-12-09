#include "crypto_guard_ctx.h"

#include <cstddef>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <array>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>

namespace CryptoGuard {
namespace {
// Размер куска, передаваемого хешу за один Update.
// Значение непринципиально (это не размер блока SHA-256), влияет только
// на количество системных вызовов чтения.
inline constexpr std::size_t kReadChunkSize = 4096;

// Гарантия освобождения ресурсов.
// EVP_MD_CTX освобождается только с помощью EVP_MD_CTX_free
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

// В соответствии с документацией deleter-ом для EVP_CIPHER_CTX
// может выступать только EVP_CIPHER_CTX_free, поэтому передаётся явно
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

// Безопасно извлекает ошибку OpenSSL из очереди потока.
std::string GetOpenSslError() {
    char buf[256];
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    return buf;
}

// EVP-функции возвращают 1 при успехе. Приводим контракт C-API к исключению C++.
void CheckOpenSsl(int ok, const char *what) {
    if (ok != 1) {
        throw std::runtime_error(std::string(what) + " failed: " + GetOpenSslError());
    }
}

// Параметры AES-256-CBC из шаблона main.cpp
struct AesCipherParams {
    static constexpr std::size_t KEY_SIZE = 32;  // AES-256 key size
    static constexpr std::size_t IV_SIZE = 16;   // AES block size (IV length)
    const EVP_CIPHER *cipher = EVP_aes_256_cbc();

    int encrypt;                              // 1 for encryption, 0 for decryption
    std::array<unsigned char, KEY_SIZE> key;  // Encryption key
    std::array<unsigned char, IV_SIZE> iv;    // Initialization vector
};

// Проверка потоков до начала работы. Ошибки, возникающие посреди передачи, здесь не ловятся —
// их ловят проверки in.bad()/!out внутри цикла.
void CheckStreams(const std::istream &in, const std::ostream &out) {
    if (!in.good() || !out.good()) {
        throw std::runtime_error("Input or output stream is in a bad state");
    }
}

}  // namespace

struct CryptoGuardCtx::PImpl {
    PImpl() { OpenSSL_add_all_algorithms(); }  // инициализация EVP
    ~PImpl() { EVP_cleanup(); }                // очистка глобальной таблицы алгоритмов

    // Вывод ключа и IV из пароля. Соль и число итераций фиксированы шаблоном,
    // всё, что зашифровано этой функцией, должно расшифровываться точно такой же
    static AesCipherParams CreateCipherParamsFromPassword(std::string_view password) {
        AesCipherParams params;
        constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4', '5', '6', '7', '8'};

        const int result = EVP_BytesToKey(params.cipher, EVP_sha256(), salt.data(),
                                          reinterpret_cast<const unsigned char *>(password.data()), password.size(), 1,
                                          params.key.data(), params.iv.data());
        if (result == 0) {
            throw std::runtime_error{"Failed to create a key from password"};
        }
        return params;
    }

    void Encrypt(std::istream &in, std::ostream &out, std::string_view password) const { Cipher(in, out, password, 1); }

    void Decrypt(std::istream &in, std::ostream &out, std::string_view password) const { Cipher(in, out, password, 0); }

    // Общий конвейер Encrypt/Decrypt: до Final_ex оба направления идентичны,
    // различается только направление (encrypt = 1/0). Final_ex — точка, где
    // CBC проверяет padding: чужой пароль или испорченный файл падают здесь.
    void Cipher(std::istream &in, std::ostream &out, std::string_view password, int encrypt) const {
        CheckStreams(in, out);

        auto params = CreateCipherParamsFromPassword(password);
        params.encrypt = encrypt;

        CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
        CheckOpenSsl(ctx != nullptr, "EVP_CIPHER_CTX_new");
        CheckOpenSsl(
            EVP_CipherInit_ex(ctx.get(), params.cipher, nullptr, params.key.data(), params.iv.data(), params.encrypt),
            "EVP_CipherInit_ex");

        std::array<char, kReadChunkSize> inBuf{};

        // Запас EVP_MAX_BLOCK_LENGTH - на финальный блок с padding (пишет Final_ex).
        std::array<unsigned char, kReadChunkSize + EVP_MAX_BLOCK_LENGTH> outBuf{};

        while (!in.eof()) {
            in.read(inBuf.data(), static_cast<std::streamsize>(inBuf.size()));
            if (in.bad()) {
                throw std::runtime_error("Failed to read input stream");
            }
            const auto bytesRead = static_cast<int>(in.gcount());
            if (bytesRead == 0) {
                break;
            }

            int outLen = 0;
            CheckOpenSsl(EVP_CipherUpdate(ctx.get(), outBuf.data(), &outLen,
                                          reinterpret_cast<const unsigned char *>(inBuf.data()), bytesRead),
                         "EVP_CipherUpdate");
            out.write(reinterpret_cast<const char *>(outBuf.data()), outLen);
            if (!out) {
                throw std::runtime_error("Failed to write output stream");
            }
        }

        int outLen = 0;
        CheckOpenSsl(EVP_CipherFinal_ex(ctx.get(), outBuf.data(), &outLen), "EVP_CipherFinal_ex");
        if (outLen > 0) {
            out.write(reinterpret_cast<const char *>(outBuf.data()), outLen);
            if (!out) {
                throw std::runtime_error("Failed to write output stream");
            }
        }
    }

    // Параметры выбраны под EVP-конвейер: Init -> Update(цикл) -> Final
    std::string CalculateChecksum(std::istream &in) const {
        if (!in.good()) {
            throw std::runtime_error("Input stream is not in a good state");
        }

        MdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);

        // EVP_MD_CTX_new при неудаче возвращает NULL (обычно из-за нехватки памяти),
        // не бросая исключений. Поэтому провал нужно поймать явно до первого использования.
        CheckOpenSsl(ctx != nullptr, "EVP_MD_CTX_new");

        CheckOpenSsl(EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr), "EVP_DigestInit_ex");

        std::array<char, kReadChunkSize> buffer;
        while (!in.eof()) {
            in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
            // read на конце файла ставит failbit.
            // О реальной проблеме ввода-вывода сигнализирует только bad().
            if (in.bad()) {
                throw std::runtime_error("Error while reading input stream");
            }
            const auto bytesRead = static_cast<std::size_t>(in.gcount());
            if (bytesRead > 0) {
                CheckOpenSsl(EVP_DigestUpdate(ctx.get(), buffer.data(), bytesRead), "EVP_DigestUpdate");
            }
        }

        // Размер не привязываем к конкретному алгоритму: EVP_MAX_MD_SIZE гарантирует
        // вместимость дайджеста любого поддерживаемого хеша, так что смена
        // EVP_sha256() на другой алгоритм не потребует правки здесь.
        // Фактическую длину возвращает hashLen.
        std::array<unsigned char, EVP_MAX_MD_SIZE> hash{};
        unsigned int hashLen = 0;
        CheckOpenSsl(EVP_DigestFinal_ex(ctx.get(), hash.data(), &hashLen), "EVP_DigestFinal_ex");

        std::stringstream ss;
        ss << std::hex << std::setfill('0');
        for (unsigned int i = 0; i < hashLen; ++i) {
            // setw действует только на следующий вывод, поэтому внутри цикла;
            // без static_cast<int> байт выводится как символ, а не как число
            ss << std::setw(2) << static_cast<int>(hash[i]);
        }
        return ss.str();
    }
};

CryptoGuardCtx::CryptoGuardCtx() : pimpl_(std::make_unique<PImpl>()) {}

CryptoGuardCtx::~CryptoGuardCtx() = default;

CryptoGuardCtx::CryptoGuardCtx(CryptoGuardCtx &&) noexcept = default;

CryptoGuardCtx &CryptoGuardCtx::operator=(CryptoGuardCtx &&) noexcept = default;

void CryptoGuardCtx::Encrypt(std::istream &in, std::ostream &out, std::string_view key) const {
    pimpl_->Encrypt(in, out, key);
}

void CryptoGuardCtx::Decrypt(std::istream &in, std::ostream &out, std::string_view key) const {
    pimpl_->Decrypt(in, out, key);
}

std::string CryptoGuardCtx::CalculateChecksum(std::istream &in) const { return pimpl_->CalculateChecksum(in); }

}  // namespace CryptoGuard
