#include <gtest/gtest.h>

#include <sstream>
#include <string>
#include <type_traits>
#include <utility>

#include "crypto_guard_ctx.h"

using CryptoGuard::CryptoGuardCtx;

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
