# unit_tests — шаблонный тест с собственным main, поэтому gtest_main не нужен
add_executable(unit_tests unit_tests.cpp)

target_link_libraries(unit_tests
    PRIVATE
        GTest::gtest
        ${PROJECT_NAME}_impl)

# тесты ниже — без своего main, его даёт GTest::gtest_main.
# Реализация линкуется из ${PROJECT_NAME}_impl (статическая библиотека),
# ручная компиляция исходников из src/ больше не нужна.

add_executable(cmd_options_test cmd_options_test.cpp)

target_link_libraries(cmd_options_test
    PRIVATE
        GTest::gtest
        GTest::gtest_main
        ${PROJECT_NAME}_impl)

add_executable(crypto_guard_ctx_test crypto_guard_ctx_test.cpp)

target_link_libraries(crypto_guard_ctx_test
    PRIVATE
        GTest::gtest
        GTest::gtest_main
        ${PROJECT_NAME}_impl)


add_test(NAME unit_tests COMMAND unit_tests)
add_test(NAME cmd_options_test COMMAND cmd_options_test)
add_test(NAME crypto_guard_ctx_test COMMAND crypto_guard_ctx_test)
