#pragma once

#include <boost/program_options.hpp>
#include <string>

namespace CryptoGuard {
// Результат разбора аргументов командной строки: команда или служебный
// исход — HELP (справка) и ERROR (ошибка разбора).
enum class COMMAND_TYPE { NONE, HELP, ENCRYPT, DECRYPT, CHECKSUM, ERROR };

// Выполняет разбор и валидацию аргументов командной строки.
// Хранит параметры запуска: выбранную команду, пути к файлам и пароль.
class ProgramOptions {
public:
    // Настраивает парсер: регистрирует опции help, command, input, output,
    // password с короткими алиасами h, c, i, o, p.
    ProgramOptions();

    // Разбирает argv (формат: program --command encrypt|decrypt|checksum
    //   --input <файл> --output <файл> [-p <пароль>]).
    // Исход доступен через GetCommand():
    //   HELP — справка напечатана в stdout;
    //   ENCRYPT | DECRYPT | CHECKSUM — аргументы валидны, пути и пароль сохранены;
    //   ERROR — ошибка разбора, текст сообщения выведен в cerr;
    //   NONE после Parse() не встречается.
    // Пути к файлам и пароль перезаписываются только при полном успехе.
    void Parse(int argc, char *argv[]);

    COMMAND_TYPE GetCommand() const;
    std::string GetInputFile() const;
    std::string GetOutputFile() const;
    // Нужен только для encrypt/decrypt; после checksum остаётся пустым
    // (пароль вместе с checksum отвергается валидацией).
    std::string GetPassword() const;

private:
    boost::program_options::options_description desc_;

    // NONE до первого успешного Parse().
    COMMAND_TYPE command_ = COMMAND_TYPE::NONE;

    std::string input_file_;
    std::string output_file_;
    std::string password_;
};

}  // namespace CryptoGuard
