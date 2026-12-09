#include "program_options.hpp"

#include <filesystem>
#include <iostream>

namespace CryptoGuard {

namespace {

constexpr char kUsage[] = "Использование:\n"
                          "  app encrypt | decrypt   --input <файл> --output <файл> --password <пароль>\n"
                          "  app checksum            --input <файл>";

}  // namespace

ProgramOptions::ProgramOptions() : desc_("Доступные опции") {
    namespace po = boost::program_options;

    desc_.add_options()("help,h", "показать справку")("command,c", po::value<std::string>(),
                                                      "encrypt | decrypt | checksum")(
        "input,i", po::value<std::string>(), "входной файл")("output,o", po::value<std::string>(), "выходной файл")(
        "password,p", po::value<std::string>(), "пароль (для encrypt и decrypt)");
}

void ProgramOptions::Parse(int argc, char *argv[]) {
    namespace po = boost::program_options;

    // Печатает диагностику в cerr и помечает разбор как ошибочный.
    const auto fail = [this](const std::string &message) {
        std::cerr << "Ошибка: " << message << "\n";
        command_ = COMMAND_TYPE::ERROR;
    };

    po::variables_map vm;
    try {
        po::store(po::parse_command_line(argc, argv, desc_), vm);
        po::notify(vm);
    } catch (const std::exception &e) {
        fail(std::string("разбор аргументов: ") + e.what());
        return;
    }

    if (vm.count("help") != 0) {
        std::cout << kUsage << "\n" << desc_ << "\n";
        command_ = COMMAND_TYPE::HELP;
        return;
    }

    if (vm.count("command") == 0) {
        fail("обязательна опция --command");
        return;
    }
    const std::string cmd = vm["command"].as<std::string>();

    COMMAND_TYPE command = COMMAND_TYPE::NONE;
    if (cmd == "encrypt") {
        command = COMMAND_TYPE::ENCRYPT;
    } else if (cmd == "decrypt") {
        command = COMMAND_TYPE::DECRYPT;
    } else if (cmd == "checksum") {
        command = COMMAND_TYPE::CHECKSUM;
    } else {
        fail("неизвестная команда \"" + cmd + "\"");
        return;
    }

    if (vm.count("input") == 0) {
        fail("обязательна опция --input");
        return;
    }

    if (command == COMMAND_TYPE::CHECKSUM && vm.count("output") != 0) {
        fail("опция --output не используется для checksum");
        return;
    }
    if (command != COMMAND_TYPE::CHECKSUM && vm.count("output") == 0) {
        fail("для encrypt и decrypt обязательна опция --output");
        return;
    }

    if (command == COMMAND_TYPE::CHECKSUM && vm.count("password") != 0) {
        fail("опция --password не используется для checksum");
        return;
    }

    if (command != COMMAND_TYPE::CHECKSUM && vm.count("password") == 0) {
        fail("для encrypt и decrypt обязателен --password");
        return;
    }

    const std::string input = vm["input"].as<std::string>();
    if (!std::filesystem::exists(input)) {
        fail("входной файл \"" + input + "\" не существует");
        return;
    }

    // промежуточные переменные для изменения полей класса только при полном успехе
    const std::string output = vm.count("output") != 0 ? vm["output"].as<std::string>() : std::string{};
    const std::string password = vm.count("password") != 0 ? vm["password"].as<std::string>() : std::string{};

    command_ = command;
    input_file_ = input;
    output_file_ = output;
    password_ = password;
}

COMMAND_TYPE ProgramOptions::GetCommand() const { return command_; }
std::string ProgramOptions::GetInputFile() const { return input_file_; }
std::string ProgramOptions::GetOutputFile() const { return output_file_; }
std::string ProgramOptions::GetPassword() const { return password_; }

}  // namespace CryptoGuard
