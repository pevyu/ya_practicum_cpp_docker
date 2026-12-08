#include "crypto_guard_ctx.h"

struct CryptoGuardCtx::PImpl {};

CryptoGuardCtx::CryptoGuardCtx() : pimpl_(std::make_unique<PImpl>()) {}

CryptoGuardCtx::~CryptoGuardCtx() = default;

CryptoGuardCtx::CryptoGuardCtx(CryptoGuardCtx &&) noexcept = default;

CryptoGuardCtx &CryptoGuardCtx::operator=(CryptoGuardCtx &&) noexcept = default;

void CryptoGuardCtx::Encrypt(std::iostream &, std::iostream &, std::string_view) const {}

void CryptoGuardCtx::Decrypt(std::iostream &, std::iostream &, std::string_view) const {}

std::string CryptoGuardCtx::CalculateChecksum(std::iostream &) const { return {}; }
