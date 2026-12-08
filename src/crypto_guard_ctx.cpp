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

}  // namespace

struct CryptoGuardCtx::PImpl {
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

void CryptoGuardCtx::Encrypt(std::iostream &, std::iostream &, std::string_view) const {}

void CryptoGuardCtx::Decrypt(std::iostream &, std::iostream &, std::string_view) const {}

std::string CryptoGuardCtx::CalculateChecksum(std::iostream &in) const { return pimpl_->CalculateChecksum(in); }

}  // namespace CryptoGuard
