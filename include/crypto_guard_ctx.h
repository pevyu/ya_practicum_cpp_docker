#pragma once

#include <istream>
#include <memory>
#include <ostream>
#include <string>
#include <string_view>

namespace CryptoGuard {

class CryptoGuardCtx {
private:
    struct PImpl;
    std::unique_ptr<PImpl> pimpl_;

public:
    CryptoGuardCtx();
    ~CryptoGuardCtx();

    // копирование запрещено: владение PImpl уникально
    CryptoGuardCtx(const CryptoGuardCtx &) = delete;
    CryptoGuardCtx &operator=(const CryptoGuardCtx &) = delete;

    // перемещение: передача владения PImpl
    CryptoGuardCtx(CryptoGuardCtx &&) noexcept;
    CryptoGuardCtx &operator=(CryptoGuardCtx &&) noexcept;

    void Encrypt(std::istream &inStream, std::ostream &outStream, std::string_view key) const;
    void Decrypt(std::istream &inStream, std::ostream &outStream, std::string_view key) const;
    std::string CalculateChecksum(std::istream &inStream) const;
};

}  // namespace CryptoGuard
