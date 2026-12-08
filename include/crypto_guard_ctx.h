#pragma once

#include <iostream>
#include <memory>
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

    void Encrypt(std::iostream &inStream, std::iostream &outStream, std::string_view key) const;
    void Decrypt(std::iostream &inStream, std::iostream &outStream, std::string_view key) const;
    std::string CalculateChecksum(std::iostream &inStream) const;
};

}  // namespace CryptoGuard
