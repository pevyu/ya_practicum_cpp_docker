#include <exception>
#include <fstream>
#include <iostream>
#include <print>

#include "crypto_guard_ctx.h"
#include "program_options.hpp"

using COMMAND_TYPE = CryptoGuard::COMMAND_TYPE;

int main(int argc, char *argv[]) {
    try {
        CryptoGuard::ProgramOptions options;
        options.Parse(argc, argv);

        CryptoGuard::CryptoGuardCtx cryptoCtx;

        switch (options.GetCommand()) {
        case COMMAND_TYPE::ENCRYPT: {
            std::ifstream in(options.GetInputFile(), std::ios::binary);
            std::ofstream out(options.GetOutputFile(), std::ios::binary);
            cryptoCtx.Encrypt(in, out, options.GetPassword());
            std::print("File encoded successfully\n");
            break;
        }

        case COMMAND_TYPE::DECRYPT: {
            std::ifstream in(options.GetInputFile(), std::ios::binary);
            std::ofstream out(options.GetOutputFile(), std::ios::binary);
            cryptoCtx.Decrypt(in, out, options.GetPassword());
            std::print("File decoded successfully\n");
            break;
        }

        case COMMAND_TYPE::CHECKSUM: {
            std::ifstream in(options.GetInputFile(), std::ios::binary);
            std::print("Checksum: {}\n", cryptoCtx.CalculateChecksum(in));
            break;
        }

        case COMMAND_TYPE::HELP:
            // Parse уже напечатал справку — выходим с кодом успеха.
            break;

        case COMMAND_TYPE::ERROR:
        case COMMAND_TYPE::NONE:
            // Parse уже напечатал сообщение об ошибке.
            return 1;
        }

    } catch (const std::exception &e) {
        std::print(std::cerr, "Error: {}\n", e.what());
        return 1;
    }

    return 0;
}
