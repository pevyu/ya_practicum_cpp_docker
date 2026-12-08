#include <gtest/gtest.h>

#include <sstream>
#include <type_traits>
#include <utility>

#include "crypto_guard_ctx.h"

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
