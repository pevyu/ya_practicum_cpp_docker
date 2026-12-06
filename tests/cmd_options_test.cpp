#include <cstdio>
#include <fstream>
#include <string>

#include <gtest/gtest.h>

#include "program_options.hpp"

namespace {

constexpr char kExistingFile[] = "input.tmp";

// Временный файл для тестов, которым нужен существующий входной файл.
// Создаётся в конструкторе, удаляется в деструкторе — гарантия очистки
// при любом выходе из теста, включая сработавший ассерт.
class TempFile {
public:
    TempFile() {
        std::ofstream file(kExistingFile);
        file << "test data";
    }
    ~TempFile() { std::remove(kExistingFile); }
};

}  // namespace

TEST(ProgramOptions, HelpPrintsUsage) {
    ProgramOptions options;
    const char *argv[] = {"app", "--help"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    // справка печатается в stdout, ошибки — в cerr
    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::HELP);
    // шапка справки присутствует в выводе
    EXPECT_NE(out.find("Использование:"), std::string::npos);
    // каждая опция присутствует в справке (контракт options_description)
    EXPECT_NE(out.find("--command"), std::string::npos);
    EXPECT_NE(out.find("--input"), std::string::npos);
    EXPECT_NE(out.find("--output"), std::string::npos);
    EXPECT_NE(out.find("--password"), std::string::npos);
    EXPECT_NE(out.find("--help"), std::string::npos);
    // справка не должна течь в поток ошибок
    EXPECT_TRUE(err.empty());
}

TEST(ProgramOptions, HelpWithShortAlias) {
    ProgramOptions options;
    const char *argv[] = {"app", "-h"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStdout();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string out = testing::internal::GetCapturedStdout();

    EXPECT_EQ(result, COMMAND_TYPE::HELP);
    EXPECT_NE(out.find("Использование:"), std::string::npos);
}

TEST(ProgramOptions, ParsesEncryptCommand) {
    TempFile file;
    ProgramOptions options;
    const char *argv[] = {"app",      "--command", "encrypt",    "--input", kExistingFile,
                          "--output", "out.bin",   "--password", "secret"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_EQ(options.Parse(argc, argv), COMMAND_TYPE::ENCRYPT);
    EXPECT_EQ(options.GetInputFile(), kExistingFile);
    EXPECT_EQ(options.GetOutputFile(), "out.bin");
    EXPECT_EQ(options.GetPassword(), "secret");
}

TEST(ProgramOptions, ParsesDecryptCommandWithShortAliases) {
    TempFile file;
    ProgramOptions options;
    const char *argv[] = {"app", "--command", "decrypt", "-i", kExistingFile, "-o", "out.bin", "-p", "1234"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_EQ(options.Parse(argc, argv), COMMAND_TYPE::DECRYPT);
    EXPECT_EQ(options.GetPassword(), "1234");
}

TEST(ProgramOptions, ParsesChecksumCommandWithoutPassword) {
    TempFile file;
    ProgramOptions options;
    const char *argv[] = {"app", "--command", "checksum", "-i", kExistingFile, "-o", "sum.txt"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_EQ(options.Parse(argc, argv), COMMAND_TYPE::CHECKSUM);
    EXPECT_EQ(options.GetPassword(), "");
}

TEST(ProgramOptions, RejectsMissingCommand) {
    TempFile file;
    ProgramOptions options;
    const char *argv[] = {"app", "-i", kExistingFile, "-o", "out.bin"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::NONE);
}

TEST(ProgramOptions, RejectsUnknownCommand) {
    TempFile file;
    ProgramOptions options;
    const char *argv[] = {"app", "--command", "compress", "-i", kExistingFile, "-o", "out"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::NONE);
}

TEST(ProgramOptions, RejectsMissingPasswordForEncrypt) {
    TempFile file;
    ProgramOptions options;
    const char *argv[] = {"app", "--command", "encrypt", "-i", kExistingFile, "-o", "out.bin"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::NONE);
}

TEST(ProgramOptions, RejectsPasswordWithChecksum) {
    TempFile file;
    ProgramOptions options;
    const char *argv[] = {"app", "--command", "checksum", "-i", kExistingFile, "-o", "out.txt", "-p", "secret"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::NONE);
}

TEST(ProgramOptions, RejectsMissingInputFile) {
    ProgramOptions options;
    const char *argv[] = {"app", "--command", "encrypt", "-i", "no_such_file.bin", "-o", "out.bin", "-p", "pass"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::NONE);
}

TEST(ProgramOptions, RejectsMissingRequiredOption) {
    TempFile file;
    ProgramOptions options;
    const char *argv[] = {"app", "--command", "checksum", "-i", kExistingFile};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::NONE);
}

TEST(ProgramOptions, RejectsUnknownOption) {
    ProgramOptions options;
    const char *argv[] = {"app", "--abrakadabra", "value"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::NONE);
}

TEST(ProgramOptions, RejectsOptionWithoutValue) {
    ProgramOptions options;
    const char *argv[] = {"app", "--command"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::NONE);
}

TEST(ProgramOptions, RejectsEmptyArguments) {
    ProgramOptions options;
    const char *argv[] = {"app"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::NONE);
}

TEST(ProgramOptions, RejectsValueWithoutOption) {
    ProgramOptions options;
    const char *argv[] = {"app", "encrypt", "checksum"};
    const int argc = sizeof(argv) / sizeof(argv[0]);

    testing::internal::CaptureStderr();
    const COMMAND_TYPE result = options.Parse(argc, argv);
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(result, COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::NONE);
}

TEST(ProgramOptions, SecondParseClearsStalePassword) {
    TempFile file;
    ProgramOptions options;
    const char *encrypt_argv[] = {"app", "--command", "encrypt", "-i", kExistingFile, "-o", "out.bin", "-p", "secret"};
    ASSERT_EQ(options.Parse(9, encrypt_argv), COMMAND_TYPE::ENCRYPT);

    const char *checksum_argv[] = {"app", "--command", "checksum", "-i", kExistingFile, "-o", "sum.txt"};
    EXPECT_EQ(options.Parse(7, checksum_argv), COMMAND_TYPE::CHECKSUM);
    EXPECT_EQ(options.GetPassword(), "");
}
