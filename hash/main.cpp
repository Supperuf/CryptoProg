#include <cryptopp/files.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/sha.h>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    if (argc == 1 || (argc == 2 && (std::string(argv[1]) == "-h" ||
                                    std::string(argv[1]) == "--help"))) {
        std::cout << "Usage: hash FILE\n";
        return 0;
    }
    if (argc != 2) {
        std::cerr << "Usage: hash FILE\n";
        return 1;
    }
    try {
        CryptoPP::SHA256 sha;
        std::string digest;
        CryptoPP::FileSource source(argv[1], true,
            new CryptoPP::HashFilter(sha,
                new CryptoPP::HexEncoder(new CryptoPP::StringSink(digest), false)));
        std::cout << digest << '\n';
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << '\n';
        return 1;
    }
}
