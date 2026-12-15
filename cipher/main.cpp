#include <cryptopp/aes.h>
#include <cryptopp/filters.h>
#include <cryptopp/hmac.h>
#include <cryptopp/modes.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/secblock.h>
#include <cryptopp/sha.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>

using namespace CryptoPP;
namespace fs = std::filesystem;

constexpr size_t SALT_SIZE = 16;
constexpr size_t IV_SIZE = AES::BLOCKSIZE;
constexpr size_t KEY_SIZE = 32;
constexpr size_t TAG_SIZE = SHA256::DIGESTSIZE;
constexpr unsigned ITERATIONS = 200000;
const std::string MAGIC = "CP01";

const byte* bytes(const std::string& s) {
    return reinterpret_cast<const byte*>(s.data());
}

std::string readFile(const std::string& name) {
    std::ifstream in(name, std::ios::binary);
    if (!in) throw std::runtime_error("Cannot open input file");
    std::string data{std::istreambuf_iterator<char>(in),
                     std::istreambuf_iterator<char>()};
    if (in.bad()) throw std::runtime_error("Read error");
    return data;
}

void writeFile(const std::string& name, const std::string& data) {
    std::ofstream out(name, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("Cannot open output file");
    out.write(data.data(), data.size());
    out.close();
    if (!out) throw std::runtime_error("Write error");
}

// Derive independent AES-256 and HMAC-SHA-256 keys from one password.
SecByteBlock deriveKeys(const std::string& password, const byte* salt) {
    SecByteBlock keys(2 * KEY_SIZE);
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
    pbkdf.DeriveKey(keys.data(), keys.size(), 0, bytes(password),
                    password.size(), salt, SALT_SIZE, ITERATIONS);
    return keys;
}

std::string encrypt(const std::string& plain, const std::string& password) {
    AutoSeededRandomPool rng;
    SecByteBlock salt(SALT_SIZE), iv(IV_SIZE);
    rng.GenerateBlock(salt.data(), salt.size());
    rng.GenerateBlock(iv.data(), iv.size());
    auto keys = deriveKeys(password, salt.data());

    CBC_Mode<AES>::Encryption aes;
    aes.SetKeyWithIV(keys.data(), KEY_SIZE, iv.data());
    std::string encrypted;
    StringSource source(plain, true,
        new StreamTransformationFilter(aes, new StringSink(encrypted),
            StreamTransformationFilter::PKCS_PADDING));

    std::string result = MAGIC;
    result.append(reinterpret_cast<const char*>(salt.data()), salt.size());
    result.append(reinterpret_cast<const char*>(iv.data()), iv.size());
    result += encrypted;

    // Authenticate the header and ciphertext before any decryption.
    HMAC<SHA256> hmac(keys.data() + KEY_SIZE, KEY_SIZE);
    SecByteBlock tag(TAG_SIZE);
    hmac.CalculateDigest(tag.data(), bytes(result), result.size());
    result.append(reinterpret_cast<const char*>(tag.data()), tag.size());
    return result;
}

std::string decrypt(const std::string& input, const std::string& password) {
    const size_t header = MAGIC.size() + SALT_SIZE + IV_SIZE;
    if (input.size() < header + AES::BLOCKSIZE + TAG_SIZE ||
        input.compare(0, MAGIC.size(), MAGIC) != 0 ||
        (input.size() - header - TAG_SIZE) % AES::BLOCKSIZE != 0)
        throw std::runtime_error("Invalid encrypted file format");

    const byte* salt = bytes(input) + MAGIC.size();
    const byte* iv = salt + SALT_SIZE;
    auto keys = deriveKeys(password, salt);
    const size_t authenticated = input.size() - TAG_SIZE;
    HMAC<SHA256> hmac(keys.data() + KEY_SIZE, KEY_SIZE);
    if (!hmac.VerifyDigest(bytes(input) + authenticated, bytes(input),
                           authenticated))
        throw std::runtime_error("Wrong password or damaged file");

    CBC_Mode<AES>::Decryption aes;
    aes.SetKeyWithIV(keys.data(), KEY_SIZE, iv);
    std::string plain;
    StringSource source(bytes(input) + header, authenticated - header, true,
        new StreamTransformationFilter(aes, new StringSink(plain),
            StreamTransformationFilter::PKCS_PADDING));
    return plain;
}

void help() {
    std::cout << "Usage:\n"
              << "  cipher -e INPUT OUTPUT PASSWORD\n"
              << "  cipher -d INPUT OUTPUT PASSWORD\n"
              << "  -e, --encrypt   Encrypt file\n"
              << "  -d, --decrypt   Decrypt file\n";
}

int main(int argc, char* argv[]) {
    if (argc == 1 || (argc == 2 && (std::string(argv[1]) == "-h" ||
                                    std::string(argv[1]) == "--help"))) {
        help();
        return 0;
    }
    if (argc != 5) { help(); return 1; }
    try {
        const std::string mode = argv[1], input = argv[2], output = argv[3];
        const std::string password = argv[4];
        if (password.empty()) throw std::runtime_error("Empty password");
        if (fs::exists(output) && fs::equivalent(input, output))
            throw std::runtime_error("Input and output must be different files");
        if (mode != "-e" && mode != "--encrypt" && mode != "-d" &&
            mode != "--decrypt") throw std::runtime_error("Unknown mode");

        const std::string data = readFile(input);
        if (mode == "-e" || mode == "--encrypt") {
            writeFile(output, encrypt(data, password));
            std::cout << "Encryption completed\n";
        } else {
            writeFile(output, decrypt(data, password));
            std::cout << "Decryption completed\n";
        }
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
