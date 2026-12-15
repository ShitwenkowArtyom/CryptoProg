#include <iostream>
#include <string>
#include <stdexcept>
#include <cryptopp/sha.h>
#include <cryptopp/hex.h>
#include <cryptopp/filters.h>
#include <cryptopp/files.h>

int main(int argc, char* argv[])
{
    if (argc != 2) {
        std::cerr << "Использование: " << argv[0] << " <файл>\n"
                  << "Вычисляет SHA-256 содержимого файла и печатает hex-строку.\n";
        return 1;
    }
    try {
        CryptoPP::SHA256 hash;
        std::string digest;
        // false у HexEncoder = строчные hex-цифры (как у sha256sum)
        CryptoPP::FileSource(argv[1], true,
            new CryptoPP::HashFilter(hash,
                new CryptoPP::HexEncoder(
                    new CryptoPP::StringSink(digest), false)));
        std::cout << digest << '\n';
    }
    catch (const CryptoPP::Exception& e) {
        std::cerr << "Ошибка Crypto++: " << e.what() << '\n';
        return 2;
    }
    catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << '\n';
        return 2;
    }
    return 0;
}
