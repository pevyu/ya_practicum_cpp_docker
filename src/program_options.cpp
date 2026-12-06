#include "program_options.hpp"

#include <filesystem>
#include <iostream>

namespace {

constexpr char kUsage[] = "Использование: app --command encrypt|decrypt|checksum "
                          "--input <файл> --output <файл> [-p <пароль>]";

}  // namespace

ProgramOptions::ProgramOptions() : desc_("Доступные опции") {
    namespace po = boost::program_options;

    desc_.add_options()("help,h", "показать справку")("command,c", po::value<std::string>(),
                                                      "encrypt | decrypt | checksum")(
        "input,i", po::value<std::string>(), "входной файл")("output,o", po::value<std::string>(), "выходной файл")(
        "password,p", po::value<std::string>(), "пароль (для encrypt и decrypt)");
}

COMMAND_TYPE ProgramOptions::Parse(int argc, const char **argv) {
    namespace po = boost::program_options;

    // Печатает диагностику в cerr и возвращает ERROR
    static constexpr auto fail = [](const std::string &message) {
        std::cerr << "Ошибка: " << message << "\n";
        return COMMAND_TYPE::ERROR;
    };

    po::variables_map vm;
    try {
        po::store(po::parse_command_line(argc, argv, desc_), vm);
        po::notify(vm);
    } catch (const std::exception &e) {
        return fail(std::string("разбор аргументов: ") + e.what());
    }

    if (vm.count("help") != 0) {
        std::cout << kUsage << "\n" << desc_ << "\n";
        return COMMAND_TYPE::HELP;
    }

    if (vm.count("command") == 0) {
        return fail("обязательна опция --command");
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
        return fail("неизвестная команда \"" + cmd + "\"");
    }

    if (vm.count("input") == 0 || vm.count("output") == 0) {
        return fail("обязательны опции --input и --output");
    }

    if (command == COMMAND_TYPE::CHECKSUM && vm.count("password") != 0) {
        return fail("опция --password не используется для checksum");
    }

    if (command != COMMAND_TYPE::CHECKSUM && vm.count("password") == 0) {
        return fail("для encrypt и decrypt обязателен --password");
    }

    const std::string input = vm["input"].as<std::string>();
    if (!std::filesystem::exists(input)) {
        return fail("входной файл \"" + input + "\" не существует");
    }

    // промежуточные переменные для обеспечения изменения
    // локальных переменных класса только при полном успехе
    const std::string output = vm["output"].as<std::string>();
    const std::string password = vm.count("password") != 0 ? vm["password"].as<std::string>() : std::string{};

    // сохранение значений без падающих операций.
    command_ = command;
    input_file_ = input;
    output_file_ = output;
    password_ = password;
    return command_;
}

COMMAND_TYPE ProgramOptions::GetCommand() const { return command_; }
std::string ProgramOptions::GetInputFile() const { return input_file_; }
std::string ProgramOptions::GetOutputFile() const { return output_file_; }
std::string ProgramOptions::GetPassword() const { return password_; }
