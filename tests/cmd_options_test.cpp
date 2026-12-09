#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "program_options.hpp"

using CryptoGuard::COMMAND_TYPE;
using CryptoGuard::ProgramOptions;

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

// Превращает строковые литералы в изменяемый массив char**: Parse принимает
// char* argv[], а тип литерала — const char[N], присвоить его в char* нельзя.
class Argv {
public:
    Argv(std::initializer_list<const char *> args) {
        for (const char *arg : args) {
            strings_.emplace_back(arg);
        }
        pointers_.reserve(strings_.size());
        for (std::string &s : strings_) {
            pointers_.push_back(s.data());
        }
    }

    int Argc() const { return static_cast<int>(pointers_.size()); }
    char **Get() { return pointers_.data(); }

private:
    std::vector<std::string> strings_;
    std::vector<char *> pointers_;
};

}  // namespace

TEST(ProgramOptions, HelpPrintsUsage) {
    ProgramOptions options;
    Argv argv{"app", "--help"};

    // справка печатается в stdout, ошибки — в cerr
    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::HELP);
    // шапка справки присутствует в выводе
    EXPECT_NE(out.find("Использование:"), std::string::npos);
    // каждая опция присутствует в справке (контракт options_description)
    EXPECT_NE(out.find("--command"), std::string::npos);
    EXPECT_NE(out.find("--input"), std::string::npos);
    EXPECT_NE(out.find("--output"), std::string::npos);
    EXPECT_NE(out.find("--password"), std::string::npos);
    EXPECT_NE(out.find("--help"), std::string::npos);
    // справка не должна попадать в поток ошибок
    EXPECT_TRUE(err.empty());
}

TEST(ProgramOptions, HelpWithShortAlias) {
    ProgramOptions options;
    Argv argv{"app", "-h"};

    testing::internal::CaptureStdout();
    options.Parse(argv.Argc(), argv.Get());
    const std::string out = testing::internal::GetCapturedStdout();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::HELP);
    EXPECT_NE(out.find("Использование:"), std::string::npos);
}

TEST(ProgramOptions, ParsesEncryptCommand) {
    TempFile file;
    ProgramOptions options;
    Argv argv{"app", "--command", "encrypt", "--input", kExistingFile, "--output", "out.bin", "--password", "secret"};

    options.Parse(argv.Argc(), argv.Get());

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ENCRYPT);
    EXPECT_EQ(options.GetInputFile(), kExistingFile);
    EXPECT_EQ(options.GetOutputFile(), "out.bin");
    EXPECT_EQ(options.GetPassword(), "secret");
}

TEST(ProgramOptions, ParsesDecryptCommandWithShortAliases) {
    TempFile file;
    ProgramOptions options;
    Argv argv{"app", "--command", "decrypt", "-i", kExistingFile, "-o", "out.bin", "-p", "1234"};

    options.Parse(argv.Argc(), argv.Get());

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::DECRYPT);
    EXPECT_EQ(options.GetPassword(), "1234");
}

TEST(ProgramOptions, ParseChecksumCommand) {
    TempFile file;
    ProgramOptions options;
    Argv argv{"app", "--command", "checksum", "-i", kExistingFile};

    options.Parse(argv.Argc(), argv.Get());

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::CHECKSUM);
    EXPECT_TRUE(options.GetOutputFile().empty());
    EXPECT_EQ(options.GetPassword(), "");
}

TEST(ProgramOptions, RejectsMissingCommand) {
    TempFile file;
    ProgramOptions options;
    Argv argv{"app", "-i", kExistingFile, "-o", "out.bin"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_TRUE(options.GetInputFile().empty());
}

TEST(ProgramOptions, RejectsUnknownCommand) {
    TempFile file;
    ProgramOptions options;
    Argv argv{"app", "--command", "compress", "-i", kExistingFile, "-o", "out"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_TRUE(options.GetInputFile().empty());
}

TEST(ProgramOptions, RejectsMissingPasswordForEncrypt) {
    TempFile file;
    ProgramOptions options;
    Argv argv{"app", "--command", "encrypt", "-i", kExistingFile, "-o", "out.bin"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_TRUE(options.GetInputFile().empty());
}

TEST(ProgramOptions, RejectsPasswordWithChecksum) {
    TempFile file;
    ProgramOptions options;
    Argv argv{"app", "--command", "checksum", "-i", kExistingFile, "-p", "secret"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_TRUE(options.GetInputFile().empty());
}

TEST(ProgramOptions, RejectsOutputWithChecksum) {
    TempFile file;
    ProgramOptions options;
    Argv argv{"app", "--command", "checksum", "-i", kExistingFile, "-o", "out.txt"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_TRUE(options.GetInputFile().empty());
}

TEST(ProgramOptions, RejectsMissingInputFile) {
    ProgramOptions options;
    Argv argv{"app", "--command", "encrypt", "-i", "no_such_file.bin", "-o", "out.bin", "-p", "pass"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
}

TEST(ProgramOptions, RejectsMissingRequiredOption) {
    TempFile file;
    ProgramOptions options;
    Argv argv{"app", "--command", "encrypt", "-i", kExistingFile, "-p", "secret"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
    EXPECT_TRUE(options.GetInputFile().empty());
}

TEST(ProgramOptions, RejectsUnknownOption) {
    ProgramOptions options;
    Argv argv{"app", "--abrakadabra", "value"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
}

TEST(ProgramOptions, RejectsOptionWithoutValue) {
    ProgramOptions options;
    Argv argv{"app", "--command"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
}

TEST(ProgramOptions, RejectsEmptyArguments) {
    ProgramOptions options;
    Argv argv{"app"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
}

TEST(ProgramOptions, RejectsValueWithoutOption) {
    ProgramOptions options;
    Argv argv{"app", "encrypt", "checksum"};

    testing::internal::CaptureStderr();
    options.Parse(argv.Argc(), argv.Get());
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::ERROR);
    EXPECT_FALSE(err.empty());
}

TEST(ProgramOptions, SecondParseResetsStalePassword) {
    TempFile file;
    ProgramOptions options;
    Argv encrypt_argv{"app", "--command", "encrypt", "-i", kExistingFile, "-o", "out.bin", "-p", "secret"};

    options.Parse(encrypt_argv.Argc(), encrypt_argv.Get());
    ASSERT_EQ(options.GetCommand(), COMMAND_TYPE::ENCRYPT);

    Argv checksum_argv{"app", "--command", "checksum", "-i", kExistingFile};
    options.Parse(checksum_argv.Argc(), checksum_argv.Get());

    EXPECT_EQ(options.GetCommand(), COMMAND_TYPE::CHECKSUM);
    EXPECT_EQ(options.GetPassword(), "");
}
